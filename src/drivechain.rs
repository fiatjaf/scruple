//! BIP-300-style drivechain peg as a soft fork (no BMM, 6 fixed sidechain slots).
//!
//! All sidechain money sits in ONE treasury UTXO paying the v2 address
//! `1-of-2 {K, STAT(H(state))}`, where `K` is a public, hardcoded SQIsign key whose secret is
//! derivable by anyone (old nodes see an anyone-can-spend output) and `STAT(..)` is an 83-byte
//! fake key carrying the hash of the drivechain state. New nodes track the state and enforce:
//!
//! - The treasury moves at most once per block, in the "treasury tx" (the tx spending it).
//! - The treasury tx's other inputs are deposit (`DC_D`) and peg-out candidate
//!   (`DC_W`) outputs, each a `1-of-N {K, tagged_keys.., [refund]}` whose fake keys are revealed
//!   in the spending auth. A deposit has one `DC_D` key; a candidate is a bundle of up to
//!   `MAX_BUNDLE` receivers, one `DC_W` key each, that are voted on and paid together. Spending a
//!   tagged output anywhere else is invalid, except by its creator signing with `refund`.
//! - Its outputs are exactly the new treasury plus the payouts of the approved peg-outs.
//! - No transaction may pay the plain `K` address. A tx spending tagged outputs to plain `K` is
//!   an "announcement": never valid in a block, it is relayed only so that every miner learns
//!   the tagged keys from its auth and can include those outputs in its own treasury tx,
//!   which adds them to the drivechain state.
//! - Each slot holds up to `MAX_CANDIDATES` peg-out candidates (bundles, identified by their
//!   hash). A block votes per slot
//!   (abstain, down on all, or up on one, which is down on the others). Including a new candidate
//!   is the slot's vote: up on it, down on the others. Votes are not written
//!   anywhere: nodes try every combination (at most `5^6`) until the new treasury address matches.
//! - Each candidate has its own voting window, starting at the block that includes it. It is
//!   approved as soon as it reaches the threshold, and kicked once it can't reach it in the
//!   blocks it has left, or when it is at 0 votes and `KICK_AGE` blocks old.
//! - The state advances on every block, treasury tx or not: every block starts by approving the
//!   candidates that reached the threshold (moving their amounts from the slot balances to
//!   `owed`) and ends by kicking the hopeless ones. The next treasury tx must pay everything
//!   `owed`.

use std::sync::OnceLock;

use zeroize::Zeroizing;

use crate::codec::{CodecError, CodecResult, Decoder, Encoder};
use crate::crypto::{
    address_hash_from_pubkey, blake3_domain, generate_keypair_from_seed, multisig_address_hash,
    sign_message, Hash32, PK_LEN,
};
use crate::params::{
    is_supported_addr_version, NetworkParams, ADDR_VERSION_MULTISIG_SQISIGN_L1,
    ADDR_VERSION_SQISIGN_L1, DUST_FLOOR, MAX_MULTISIG_KEYS, MIN_RELAY_FEE_PER_BYTE,
};
use crate::types::{OutPoint, Output, Transaction, TxAuth, Utxo};

/// Number of fixed sidechain slots.
pub const SLOTS: usize = 6;
/// Live peg-out candidates a slot can hold at once.
pub const MAX_CANDIDATES: usize = 3;
/// Most receivers in one peg-out bundle: with `K` and a refund key they fill a multisig.
pub const MAX_BUNDLE: usize = MAX_MULTISIG_KEYS - 2;
/// A candidate at 0 votes is dropped once it is this many blocks old.
pub const KICK_AGE: u64 = 10;
/// Minimum amount of a peg-out candidate output. It is credited to the slot balance when it is
/// added to the drivechain state, and if the bundle is approved the slot pays it back to the
/// candidate's refund key alongside the bundle (see [`Candidate::bond`]), so only a failed
/// proposal loses it.
pub const PROPOSAL_BOND: u64 = 100_000;

/// 4-byte tag prefixing a fake key that proposes a peg-out candidate.
pub const TAG_W: [u8; 4] = *b"DC_W";
/// 4-byte tag prefixing a fake key that deposits into a sidechain slot.
pub const TAG_D: [u8; 4] = *b"DC_D";
/// 4-byte tag prefixing the fake key that commits to the drivechain state hash.
pub const TAG_S: [u8; 4] = *b"DC_S";

/// The public treasury keypair `K`; its secret is derived from a fixed public seed.
pub fn treasury_key() -> &'static ([u8; PK_LEN], Zeroizing<Vec<u8>>) {
    static KEY: OnceLock<([u8; PK_LEN], Zeroizing<Vec<u8>>)> = OnceLock::new();
    KEY.get_or_init(|| generate_keypair_from_seed(blake3_domain(b"scruple-drivechain-key-v2", b"")))
}

/// Whether `o` pays the plain single-sig address of `K` (consensus-invalid).
pub fn pays_plain_k(o: &Output) -> bool {
    static ADDR: OnceLock<Hash32> = OnceLock::new();
    o.addr_version == ADDR_VERSION_SQISIGN_L1
        && o.addr_hash == *ADDR.get_or_init(|| address_hash_from_pubkey(&treasury_key().0))
}

/// A block's vote on the candidates of one slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Vote {
    #[default]
    Abstain,
    /// `-1` to every candidate.
    Down,
    /// `+1` to the candidate at this index, `-1` to the others.
    Up(u8),
}

/// A miner's vote on a slot, as asked for in a block template. `Up` names the candidate by its
/// bundle id, since indices shift as candidates come and go; while that
/// candidate is not live, the miner adds the bundle's proposal to the drivechain state, which
/// downvotes the others, or abstains if it can't.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum LocalVote {
    #[default]
    Abstain,
    Down,
    Up(Hash32),
}

/// The receivers of a peg-out candidate, approved and paid together: 1 to `MAX_BUNDLE` distinct
/// outputs with supported versions and non-zero amounts, sorted, whose total fits a `u64`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bundle {
    receivers: Vec<Output>,
}

impl Bundle {
    pub fn new(mut receivers: Vec<Output>) -> Option<Self> {
        receivers.sort();
        let valid = (1..=MAX_BUNDLE).contains(&receivers.len())
            && receivers.windows(2).all(|w| w[0] != w[1])
            && receivers
                .iter()
                .all(|r| r.amount > 0 && is_supported_addr_version(r.addr_version))
            && receivers
                .iter()
                .try_fold(0u64, |a, r| a.checked_add(r.amount))
                .is_some();
        valid.then_some(Self { receivers })
    }

    pub fn receivers(&self) -> &[Output] {
        &self.receivers
    }

    /// Sum of the receivers' amounts.
    pub fn total(&self) -> u64 {
        self.receivers.iter().map(|r| r.amount).sum()
    }

    /// The hash that identifies the bundle.
    pub fn id(&self) -> Hash32 {
        let mut enc = Encoder::new();
        self.encode(&mut enc);
        blake3_domain(b"scruple-dc-bundle-v1", enc.as_slice())
    }

    pub(crate) fn encode(&self, enc: &mut Encoder) {
        enc.write_u8(self.receivers.len() as u8);
        for r in &self.receivers {
            enc.write_u8(r.addr_version);
            enc.write_bytes(&r.addr_hash);
            enc.write_u64_le(r.amount);
        }
    }

    pub(crate) fn decode(dec: &mut Decoder<'_>) -> CodecResult<Self> {
        let n = dec.read_u8()? as usize;
        let receivers = (0..n)
            .map(|_| read_output(dec))
            .collect::<CodecResult<_>>()?;
        Self::new(receivers).ok_or_else(|| CodecError::OutOfBounds("drivechain bundle".into()))
    }

    /// A bundle of one receiver, as written before bundles existed.
    fn decode_single(dec: &mut Decoder<'_>) -> CodecResult<Self> {
        Self::new(vec![read_output(dec)?])
            .ok_or_else(|| CodecError::OutOfBounds("drivechain receiver".into()))
    }
}

pub(crate) fn write_bond(enc: &mut Encoder, bond: &Option<Output>) {
    match bond {
        None => enc.write_u8(0),
        Some(o) => {
            enc.write_u8(1);
            enc.write_u8(o.addr_version);
            enc.write_bytes(&o.addr_hash);
            enc.write_u64_le(o.amount);
        }
    }
}

pub(crate) fn read_bond(dec: &mut Decoder<'_>) -> CodecResult<Option<Output>> {
    match dec.read_u8()? {
        0 => Ok(None),
        _ => read_output(dec).map(Some),
    }
}

fn read_output(dec: &mut Decoder<'_>) -> CodecResult<Output> {
    Ok(Output {
        addr_version: dec.read_u8()?,
        addr_hash: dec.read_array::<32>()?,
        amount: dec.read_u64_le()?,
    })
}

/// Data carried by a revealed tagged fake key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaggedKey {
    /// `DC_W | slot | receiver_version | receiver_hash[32] | amount u64le | 0-pad`
    Withdraw { slot: u8, receiver: Output },
    /// `DC_D | slot | sidechain_dest[32] | 0-pad`
    Deposit { slot: u8, dest: Hash32 },
    /// `DC_S | state_hash[32] | 0-pad`
    State { state_hash: Hash32 },
}

impl TaggedKey {
    pub fn to_key(&self) -> [u8; PK_LEN] {
        let mut k = [0u8; PK_LEN];
        match self {
            TaggedKey::Withdraw { slot, receiver } => {
                k[..4].copy_from_slice(&TAG_W);
                k[4] = *slot;
                k[5] = receiver.addr_version;
                k[6..38].copy_from_slice(&receiver.addr_hash);
                k[38..46].copy_from_slice(&receiver.amount.to_le_bytes());
            }
            TaggedKey::Deposit { slot, dest } => {
                k[..4].copy_from_slice(&TAG_D);
                k[4] = *slot;
                k[5..37].copy_from_slice(dest);
            }
            TaggedKey::State { state_hash } => {
                k[..4].copy_from_slice(&TAG_S);
                k[4..36].copy_from_slice(state_hash);
            }
        }
        k
    }

    /// Parse a revealed key. Returns `None` for anything that is not a canonical tagged key
    /// (unknown tag, slot `>= SLOTS`, unsupported receiver version, zero amount, non-zero
    /// padding), so every parsed withdraw/deposit key is one the treasury tx can include.
    pub fn parse(k: &[u8; PK_LEN]) -> Option<Self> {
        let tag: [u8; 4] = k[..4].try_into().unwrap();
        if tag != TAG_S && k[4] as usize >= SLOTS {
            return None;
        }
        let parsed = if tag == TAG_W {
            let receiver = Output {
                addr_version: k[5],
                addr_hash: k[6..38].try_into().unwrap(),
                amount: u64::from_le_bytes(k[38..46].try_into().unwrap()),
            };
            if !is_supported_addr_version(receiver.addr_version) || receiver.amount == 0 {
                return None;
            }
            TaggedKey::Withdraw {
                slot: k[4],
                receiver,
            }
        } else if tag == TAG_D {
            TaggedKey::Deposit {
                slot: k[4],
                dest: k[5..37].try_into().unwrap(),
            }
        } else if tag == TAG_S {
            TaggedKey::State {
                state_hash: k[4..36].try_into().unwrap(),
            }
        } else {
            return None;
        };
        (parsed.to_key() == *k).then_some(parsed)
    }

    /// Whether `k` is a withdraw/deposit key, which may only be revealed inside the treasury tx.
    pub fn is_restricted(k: &[u8; PK_LEN]) -> bool {
        // A full canonical parse, not a prefix test: a real pubkey starts with a 4-byte tag with
        // probability 2^-32, but also matching the zero padding is negligible.
        matches!(
            Self::parse(k),
            Some(TaggedKey::Withdraw { .. } | TaggedKey::Deposit { .. })
        )
    }

    /// The `1-of-2 {K, self}` v2 address hash.
    pub fn address(&self) -> Hash32 {
        self.output(None).address()
    }

    /// Build the auth entry spending a `1-of-2 {K, self}` output, signed by `K`.
    pub fn sign_auth(&self, sighash: &Hash32) -> Option<TxAuth> {
        self.output(None).sign_auth(sighash)
    }

    /// The output of this key alone (a withdraw key is a bundle of one receiver).
    pub fn output(&self, refund: Option<[u8; PK_LEN]>) -> TaggedOutput {
        TaggedOutput {
            keys: vec![self.clone()],
            refund,
        }
    }
}

/// The key set of a tagged output: `1-of-N {K, keys..}`, or `1-of-N {K, keys.., refund}` whose
/// creator can take it back by signing with `refund` until a treasury tx includes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaggedOutput {
    /// One `DC_D` or `DC_S` key, or the `DC_W` keys of a bundle (one slot, sorted by receiver).
    keys: Vec<TaggedKey>,
    pub refund: Option<[u8; PK_LEN]>,
}

impl TaggedOutput {
    /// The output carrying `keys`: a single deposit/state key or the withdraw keys of a valid
    /// bundle in one slot, in any order.
    pub fn new(keys: Vec<TaggedKey>, refund: Option<[u8; PK_LEN]>) -> Option<Self> {
        match keys.as_slice() {
            [TaggedKey::Withdraw { slot, .. }, ..] => {
                let receivers = keys
                    .iter()
                    .map(|k| match k {
                        TaggedKey::Withdraw { slot: s, receiver } if s == slot => {
                            Some(receiver.clone())
                        }
                        _ => None,
                    })
                    .collect::<Option<Vec<_>>>()?;
                Some(Self::withdraw(*slot, &Bundle::new(receivers)?, refund))
            }
            [k] => Some(k.output(refund)),
            _ => None,
        }
    }

    /// The peg-out candidate output proposing `bundle` from `slot`.
    pub fn withdraw(slot: u8, bundle: &Bundle, refund: Option<[u8; PK_LEN]>) -> Self {
        Self {
            keys: bundle
                .receivers
                .iter()
                .map(|r| TaggedKey::Withdraw {
                    slot,
                    receiver: r.clone(),
                })
                .collect(),
            refund,
        }
    }

    pub fn keys(&self) -> &[TaggedKey] {
        &self.keys
    }

    /// The slot of a deposit or peg-out candidate.
    pub fn slot(&self) -> Option<usize> {
        match self.keys.first()? {
            TaggedKey::Withdraw { slot, .. } | TaggedKey::Deposit { slot, .. } => {
                Some(*slot as usize)
            }
            TaggedKey::State { .. } => None,
        }
    }

    /// The bundle of a peg-out candidate.
    pub fn bundle(&self) -> Option<Bundle> {
        let receivers = self
            .keys
            .iter()
            .map(|k| match k {
                TaggedKey::Withdraw { receiver, .. } => Some(receiver.clone()),
                _ => None,
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Bundle { receivers })
    }

    /// Whether this is a deposit or peg-out candidate, which only the treasury tx may include.
    pub fn is_restricted(&self) -> bool {
        self.slot().is_some()
    }

    /// The sorted pubkeys of the address.
    pub fn pubkeys(&self) -> Vec<[u8; PK_LEN]> {
        let mut keys = vec![treasury_key().0];
        keys.extend(self.keys.iter().map(TaggedKey::to_key));
        keys.extend(self.refund);
        keys.sort();
        keys
    }

    /// The v2 address hash.
    pub fn address(&self) -> Hash32 {
        multisig_address_hash(1, &self.pubkeys()).expect("distinct keys")
    }

    /// Build the auth entry spending this output, signed by `K`.
    pub fn sign_auth(&self, sighash: &Hash32) -> Option<TxAuth> {
        let (k_pk, k_sk) = treasury_key();
        let pubkeys = self.pubkeys();
        let k_idx = pubkeys.iter().position(|p| p == k_pk)? as u8;
        let sig = sign_message(k_sk, sighash).ok()?;
        Some(TxAuth::multisig(1, pubkeys, vec![(k_idx, sig)]))
    }
}

/// Whether `k` can be a tagged output's refund key: neither `K` nor a tagged key.
pub fn is_valid_refund_key(k: &[u8; PK_LEN]) -> bool {
    *k != treasury_key().0 && TaggedKey::parse(k).is_none()
}

/// If `auth` is a `1-of-N {K, tagged keys.., [refund]}` whose tagged keys make a valid
/// `TaggedOutput`, return it.
pub fn auth_tagged_key(auth: &TxAuth) -> Option<TaggedOutput> {
    let TxAuth::Multisig {
        threshold: 1,
        pubkeys,
        ..
    } = auth
    else {
        return None;
    };
    if !pubkeys.contains(&treasury_key().0) {
        return None;
    }
    let mut keys = Vec::new();
    let mut refund = None;
    for p in pubkeys.iter().filter(|p| **p != treasury_key().0) {
        // Whatever does not parse as tagged is a valid refund key; there can be one.
        match TaggedKey::parse(p) {
            Some(k) => keys.push(k),
            None if refund.is_none() => refund = Some(*p),
            None => return None,
        }
    }
    TaggedOutput::new(keys, refund)
}

/// Whether `auth` reveals a withdraw/deposit key alongside `K`. Tagged keys next to anything
/// else (such as the `K` of an earlier version of the peg) are just a multisig.
pub fn reveals_restricted(auth: &TxAuth) -> bool {
    let keys = auth_pubkeys(auth);
    keys.contains(&treasury_key().0) && keys.iter().any(TaggedKey::is_restricted)
}

/// Whether `auth` is the creator taking back a `1-of-3 {K, X, refund}` output: every signature
/// is by the refund key. This is the only valid spend of a tagged output outside the treasury tx.
pub fn is_refund_spend(auth: &TxAuth) -> bool {
    let TxAuth::Multisig { pubkeys, sigs, .. } = auth else {
        return false;
    };
    let Some(refund) = auth_tagged_key(auth).and_then(|o| o.refund) else {
        return false;
    };
    !sigs.is_empty()
        && sigs
            .iter()
            .all(|(i, _)| pubkeys.get(*i as usize) == Some(&refund))
}

/// If `tx` is an announcement (every auth spends a `DC_W`/`DC_D` tagged output and the only
/// output pays plain `K`), return the announced outputs.
pub fn announced_keys(tx: &Transaction) -> Option<Vec<TaggedOutput>> {
    if tx.coinbase_height.is_some() || tx.outputs.len() != 1 || !pays_plain_k(&tx.outputs[0]) {
        return None;
    }
    let keys: Vec<TaggedOutput> = tx
        .auth
        .iter()
        .map(|a| auth_tagged_key(a).filter(TaggedOutput::is_restricted))
        .collect::<Option<_>>()?;
    (!keys.is_empty()).then_some(keys)
}

/// Build (and sign with `K`) an announcement spending `inputs`, the confirmed outputs paying
/// each tagged output's address, to plain `K` at the minimum relay fee. Returns `None` if the
/// inputs cannot cover the dust floor plus that fee.
pub fn build_announcement(inputs: &[(OutPoint, Utxo, TaggedOutput)]) -> Option<Transaction> {
    let k_addr = Output::new_v1(address_hash_from_pubkey(&treasury_key().0), 0);
    build_spend(inputs, k_addr, MIN_RELAY_FEE_PER_BYTE, |o, h| {
        o.sign_auth(h)
    })
}

/// Build the creator's refund of `inputs`, tagged outputs whose refund keys have their secrets in
/// `secrets`, to `to` (its amount is ignored) at `fee_rate` grains per byte. Returns `None` if a
/// secret is missing or the inputs cannot cover the dust floor plus the fee.
pub fn build_refund(
    inputs: &[(OutPoint, Utxo, TaggedOutput)],
    secrets: &[([u8; PK_LEN], Zeroizing<Vec<u8>>)],
    to: Output,
    fee_rate: u64,
) -> Option<Transaction> {
    build_spend(inputs, to, fee_rate, |o, sighash| {
        let refund = o.refund?;
        let (_, sk) = secrets.iter().find(|(pk, _)| *pk == refund)?;
        let pubkeys = o.pubkeys();
        let idx = pubkeys.iter().position(|p| *p == refund)? as u8;
        let sig = sign_message(sk, sighash).ok()?;
        Some(TxAuth::multisig(1, pubkeys, vec![(idx, sig)]))
    })
}

/// Spend every tagged output in `inputs` to a single output paying `to` the total minus the fee,
/// with one auth per distinct address from `sign`.
fn build_spend(
    inputs: &[(OutPoint, Utxo, TaggedOutput)],
    to: Output,
    fee_rate: u64,
    sign: impl Fn(&TaggedOutput, &Hash32) -> Option<TxAuth>,
) -> Option<Transaction> {
    let mut inputs = inputs.to_vec();
    inputs.sort_by_key(|(op, _, _)| *op);
    inputs.dedup_by_key(|(op, _, _)| *op);
    let total = inputs
        .iter()
        .try_fold(0u64, |acc, (_, u, _)| acc.checked_add(u.output.amount))?;
    let spent: Vec<Utxo> = inputs.iter().map(|(_, u, _)| u.clone()).collect();
    let build = |amount: u64| -> Option<Transaction> {
        let mut tx = Transaction {
            coinbase_height: None,
            inputs: inputs.iter().map(|(op, _, _)| *op).collect(),
            outputs: vec![Output::new(to.addr_version, to.addr_hash, amount)],
            auth: Vec::new(),
        };
        let sighash = tx.sighash(&spent);
        let mut auth: Vec<TxAuth> = Vec::new();
        for (_, _, o) in &inputs {
            if !auth.iter().any(|x| x.addr_hash() == o.address()) {
                auth.push(sign(o, &sighash)?);
            }
        }
        auth.sort_by_key(|a| (a.addr_version(), a.addr_hash()));
        tx.auth = auth;
        Some(tx)
    };
    // Signature sizes vary slightly, so leave some slack over the measured size.
    let size = build(total)?.to_bytes().len() as u64 + 64;
    let amount = total.checked_sub(size.checked_mul(fee_rate)?)?;
    if amount < DUST_FLOOR {
        return None;
    }
    build(amount)
}

/// A pending peg-out: the bundle of who gets paid how much, its current vote count, and the
/// height of the block that added it to the drivechain state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub bundle: Bundle,
    pub votes: u32,
    pub height: u64,
    /// The bond paid back if the bundle is approved: the whole output that first added it to
    /// the state, to its refund key's single-sig address (`None` without a refund key). It is not
    /// part of the bundle id, so anyone can propose a bundle and get their own bond back, nor of
    /// the state hash: every node reads it from the treasury tx and votes can't change it.
    pub bond: Option<Output>,
}

impl Candidate {
    /// Height of the block that ends the voting window: only votes in earlier blocks count, and
    /// at its start the candidate has its last chance to be approved.
    pub fn deadline(&self, params: &NetworkParams) -> u64 {
        self.height.saturating_add(params.drivechain_period)
    }

    /// Whether the candidate is to be dropped once the block at `height` has voted: it is stale
    /// (at 0 votes and `KICK_AGE` blocks old), it can't reach the threshold even if upvoted in
    /// every block it has left, or its window is over (it had the votes, but its slot never had
    /// the balance).
    fn is_hopeless(&self, params: &NetworkParams, height: u64) -> bool {
        let deadline = self.deadline(params);
        let blocks_left = deadline.saturating_sub(height.saturating_add(1));
        (self.votes == 0 && height >= self.height.saturating_add(KICK_AGE))
            || u64::from(self.votes).saturating_add(blocks_left)
                < u64::from(params.drivechain_threshold)
            || height >= deadline
    }
}

/// The output paying a candidate's bond back to its refund key.
pub fn bond_refund(refund: Option<[u8; PK_LEN]>, amount: u64) -> Option<Output> {
    refund.map(|p| Output::new_v1(address_hash_from_pubkey(&p), amount))
}

/// A peg-out approved and not paid yet: the slot it came from, its bundle and the
/// proposer's bond refund (see [`Candidate::bond`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owed {
    pub slot: usize,
    pub bundle: Bundle,
    pub bond: Option<Output>,
}

impl Owed {
    /// Every output the treasury tx must pay for this peg-out.
    pub fn outputs(&self) -> impl Iterator<Item = &Output> {
        self.bundle.receivers().iter().chain(&self.bond)
    }

    /// What the peg-out takes from its slot (saturating, so an impossible sum is never
    /// approved).
    pub fn total(&self) -> u64 {
        self.bundle
            .total()
            .saturating_add(self.bond.as_ref().map_or(0, |b| b.amount))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Slot {
    pub balance: u64,
    /// At most `MAX_CANDIDATES`, in the order they were added.
    pub candidates: Vec<Candidate>,
}

/// Full drivechain state after a block.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DrivechainState {
    /// The canonical treasury UTXO, once bootstrapped.
    pub treasury: Option<OutPoint>,
    pub slots: [Slot; SLOTS],
    /// Peg-outs approved and not paid yet. Their amounts are already out of the
    /// slot balances; the next treasury tx must pay all of their receivers and bonds.
    pub owed: Vec<Owed>,
    /// The state hash the treasury's address commits to: this state's hash as of the last
    /// treasury tx (or the bootstrap). The state may have advanced since, but the treasury's
    /// spender still reveals `DC_S(committed)`.
    pub committed: Hash32,
}

impl DrivechainState {
    /// Hash committed to by the `DC_S` fake key: everything a vote can influence plus the
    /// balances. The treasury outpoint and `owed` (always empty right after a treasury
    /// tx, which is when the hash is committed) are tracked locally and not committed.
    pub fn hash(&self) -> Hash32 {
        let mut enc = Encoder::new();
        self.encode_slots(&mut enc);
        blake3_domain(b"scruple-dc-state-v2", enc.as_slice())
    }

    pub fn stat_key(&self) -> TaggedKey {
        TaggedKey::State {
            state_hash: self.hash(),
        }
    }

    /// The v2 address hash the treasury must pay to in order to commit to this state.
    pub fn treasury_address(&self) -> Hash32 {
        self.stat_key().address()
    }

    /// The `DC_S` key the current treasury UTXO commits to (see `committed`).
    pub fn committed_key(&self) -> TaggedKey {
        TaggedKey::State {
            state_hash: self.committed,
        }
    }

    fn encode_slots(&self, enc: &mut Encoder) {
        for s in &self.slots {
            enc.write_u64_le(s.balance);
            enc.write_u8(s.candidates.len() as u8);
            for c in &s.candidates {
                c.bundle.encode(enc);
                enc.write_u32_le(c.votes);
                enc.write_u64_le(c.height);
            }
        }
    }

    pub fn encode(&self, enc: &mut Encoder) {
        match &self.treasury {
            None => enc.write_u8(0),
            Some(op) => {
                enc.write_u8(1);
                op.encode(enc);
            }
        }
        self.encode_slots(enc);
        // Bonds come after the slots, which are encoded as in the state hash.
        for c in self.slots.iter().flat_map(|s| &s.candidates) {
            write_bond(enc, &c.bond);
        }
        enc.write_u8(self.owed.len() as u8);
        for o in &self.owed {
            enc.write_u8(o.slot as u8);
            o.bundle.encode(enc);
            write_bond(enc, &o.bond);
        }
        enc.write_bytes(&self.committed);
    }

    pub fn decode(dec: &mut Decoder<'_>) -> CodecResult<Self> {
        Self::decode_versioned(dec, true, true, true, false)
    }

    /// Decode a state, with `owed` and `committed` or (`with_owed == false`) in the format
    /// written before they existed, when the state only changed in treasury txs. Without
    /// `with_bundles`, every candidate and owed payout is a single receiver; without
    /// `with_bonds`, none has a bond. `with_period` states start with the number of the global
    /// voting period that existed before each candidate had its own window; it is ignored.
    pub fn decode_versioned(
        dec: &mut Decoder<'_>,
        with_owed: bool,
        with_bundles: bool,
        with_bonds: bool,
        with_period: bool,
    ) -> CodecResult<Self> {
        let read_bundle = if with_bundles {
            Bundle::decode
        } else {
            Bundle::decode_single
        };
        if with_period {
            dec.read_u64_le()?;
        }
        let treasury = match dec.read_u8()? {
            0 => None,
            _ => Some(OutPoint::decode(dec)?),
        };
        let mut slots: [Slot; SLOTS] = Default::default();
        for s in slots.iter_mut() {
            s.balance = dec.read_u64_le()?;
            let n = dec.read_u8()? as usize;
            if n > MAX_CANDIDATES {
                return Err(CodecError::OutOfBounds(format!(
                    "{n} drivechain candidates in one slot"
                )));
            }
            for _ in 0..n {
                s.candidates.push(Candidate {
                    bundle: read_bundle(dec)?,
                    votes: dec.read_u32_le()?,
                    height: dec.read_u64_le()?,
                    bond: None,
                });
            }
        }
        if with_bonds {
            for c in slots.iter_mut().flat_map(|s| &mut s.candidates) {
                c.bond = read_bond(dec)?;
            }
        }
        let mut owed = Vec::new();
        let mut committed = None;
        if with_owed {
            let n = dec.read_u8()? as usize;
            if n > SLOTS * MAX_CANDIDATES {
                return Err(CodecError::OutOfBounds(format!(
                    "{n} owed drivechain payouts"
                )));
            }
            for _ in 0..n {
                let slot = dec.read_u8()? as usize;
                if slot >= SLOTS {
                    return Err(CodecError::OutOfBounds(format!(
                        "owed payout in slot {slot}"
                    )));
                }
                let bundle = read_bundle(dec)?;
                let bond = if with_bonds { read_bond(dec)? } else { None };
                owed.push(Owed { slot, bundle, bond });
            }
            committed = Some(dec.read_array::<32>()?);
        }
        let mut state = Self {
            treasury,
            slots,
            owed,
            committed: [0u8; 32],
        };
        state.committed = committed.unwrap_or_else(|| state.hash());
        Ok(state)
    }

    /// Approve every candidate that has reached the threshold and can be paid, with its bond, from
    /// its slot: move the payout from the slot balance to `owed`. Its rivals stay.
    pub(crate) fn approve_winners(&mut self, params: &NetworkParams) {
        for (slot, s) in self.slots.iter_mut().enumerate() {
            let (balance, owed) = (&mut s.balance, &mut self.owed);
            s.candidates.retain(|c| {
                if c.votes < params.drivechain_threshold {
                    return true;
                }
                let o = Owed {
                    slot,
                    bundle: c.bundle.clone(),
                    bond: c.bond.clone(),
                };
                let Some(rest) = balance.checked_sub(o.total()) else {
                    return true;
                };
                *balance = rest;
                owed.push(o);
                false
            });
        }
    }

    fn apply_votes(&mut self, votes: &[Vote; SLOTS]) -> Result<(), String> {
        for (i, (s, v)) in self.slots.iter_mut().zip(votes).enumerate() {
            let up = match *v {
                Vote::Abstain => continue,
                Vote::Down => None,
                Vote::Up(j) if (j as usize) < s.candidates.len() => Some(j as usize),
                Vote::Up(j) => return Err(format!("drivechain: no candidate {j} in slot {i}")),
            };
            for (j, c) in s.candidates.iter_mut().enumerate() {
                c.votes = if up == Some(j) {
                    c.votes.saturating_add(1)
                } else {
                    c.votes.saturating_sub(1)
                };
            }
        }
        Ok(())
    }

    /// Drop the candidates that are hopeless after the votes of the block at `height`.
    fn kick_hopeless(&mut self, params: &NetworkParams, height: u64) {
        for s in self.slots.iter_mut() {
            s.candidates.retain(|c| !c.is_hopeless(params, height));
        }
    }

    /// Resolve a template's votes against this state (after its approvals).
    fn resolve_votes(&self, local: &[LocalVote; SLOTS]) -> [Vote; SLOTS] {
        std::array::from_fn(|i| {
            let cands = &self.slots[i].candidates;
            match &local[i] {
                LocalVote::Down if !cands.is_empty() => Vote::Down,
                LocalVote::Up(id) => cands
                    .iter()
                    .position(|c| c.bundle.id() == *id)
                    .map_or(Vote::Abstain, |j| Vote::Up(j as u8)),
                _ => Vote::Abstain,
            }
        })
    }
}

/// State in effect at genesis (height 0), before any block applies.
pub fn initial_state() -> DrivechainState {
    let mut state = DrivechainState::default();
    state.committed = state.hash();
    state
}

/// What the treasury tx contributes besides votes: new candidates (distinct bundles, each with
/// the bond of the first input carrying it) and credits (deposits plus proposal bonds) per slot.
#[derive(Debug, Default)]
struct TreasuryInputs {
    candidates: [Vec<(Bundle, Option<Output>)>; SLOTS],
    deposits: [u64; SLOTS],
    treasury_amount: u64,
}

/// Validate the drivechain rules of one block and return the new state.
///
/// `txs` are the block's non-coinbase transactions paired with their resolved spent UTXOs (same
/// order as `tx.inputs`); `tx_index` of each is its position in the block (coinbase is 0).
pub fn apply_block(
    params: &NetworkParams,
    prev: &DrivechainState,
    height: u64,
    txs: &[(usize, &Transaction, &[Utxo])],
) -> Result<DrivechainState, String> {
    // Approvals come first and depend only on the previous blocks, so what the treasury tx owes is
    // the same for every vote combination.
    let mut state = prev.clone();
    state.approve_winners(params);
    let base = state.clone();
    let mut treasury_tx_seen = false;

    for &(tx_index, tx, spent) in txs {
        if tx.outputs.iter().any(pays_plain_k) {
            return Err("drivechain: tx pays the plain treasury key".into());
        }
        let is_treasury_tx = base.treasury.is_some_and(|op| tx.inputs.contains(&op));
        if !is_treasury_tx {
            if tx
                .auth
                .iter()
                .any(|a| reveals_restricted(a) && !is_refund_spend(a))
            {
                return Err(
                    "drivechain: deposit/candidate output spent outside the treasury tx".into(),
                );
            }
            continue;
        }
        treasury_tx_seen = true;
        state = apply_treasury_tx(params, &base, height, tx_index, tx, spent)?;
    }

    // No movement: every slot abstained and anything owed stays owed.
    if !treasury_tx_seen && state.treasury.is_none() {
        state.treasury = find_bootstrap_output(&state, height, txs);
        if state.treasury.is_some() {
            state.committed = state.hash();
        }
    }
    // Every block ends by dropping hopeless candidates, whether or not a treasury tx voted.
    state.kick_hopeless(params, height);
    Ok(state)
}

fn auth_pubkeys(a: &TxAuth) -> &[[u8; PK_LEN]] {
    match a {
        TxAuth::SingleSig { pubkey, .. } => std::slice::from_ref(pubkey),
        TxAuth::Multisig { pubkeys, .. } => pubkeys,
    }
}

/// Before the treasury exists, the first non-coinbase output paying the initial state's
/// treasury address becomes the treasury.
fn find_bootstrap_output(
    state: &DrivechainState,
    height: u64,
    txs: &[(usize, &Transaction, &[Utxo])],
) -> Option<OutPoint> {
    let addr = state.treasury_address();
    txs.iter().find_map(|&(tx_index, tx, _)| {
        tx.outputs
            .iter()
            .position(|o| o.addr_version == ADDR_VERSION_MULTISIG_SQISIGN_L1 && o.addr_hash == addr)
            .map(|out_index| OutPoint {
                height,
                tx_index: tx_index as u32,
                out_index: out_index as u32,
            })
    })
}

fn collect_treasury_inputs(
    prev: &DrivechainState,
    tx: &Transaction,
    spent: &[Utxo],
) -> Result<TreasuryInputs, String> {
    let treasury_op = prev.treasury.expect("treasury tx implies a treasury");
    let mut ti = TreasuryInputs::default();
    for (op, utxo) in tx.inputs.iter().zip(spent) {
        if *op == treasury_op {
            ti.treasury_amount = utxo.output.amount;
            continue;
        }
        let auth = tx
            .auth
            .iter()
            .find(|a| {
                a.addr_version() == utxo.output.addr_version
                    && a.addr_hash() == utxo.output.addr_hash
            })
            .ok_or("drivechain: missing auth for treasury tx input")?;
        let tagged = auth_tagged_key(auth);
        let slot = tagged
            .as_ref()
            .and_then(TaggedOutput::slot)
            .ok_or("drivechain: treasury tx input is not a deposit or a peg-out candidate")?;
        if let Some(bundle) = tagged.as_ref().and_then(TaggedOutput::bundle) {
            if utxo.output.amount < PROPOSAL_BOND {
                return Err(format!(
                    "drivechain: peg-out candidate below the {PROPOSAL_BOND}-grain bond"
                ));
            }
            let c = &mut ti.candidates[slot];
            if !c.iter().any(|(b, _)| *b == bundle) {
                let bond = bond_refund(tagged.as_ref().and_then(|o| o.refund), utxo.output.amount);
                c.push((bundle, bond));
            }
        }
        let d = &mut ti.deposits[slot];
        *d = d
            .checked_add(utxo.output.amount)
            .ok_or("drivechain: deposit overflow")?;
    }
    Ok(ti)
}

/// The state after a treasury tx on `base` (after its approvals) at `height`: it receives
/// `votes` (ignored in slots getting a new candidate, whose inclusion is their vote), drops
/// hopeless candidates, gets the new candidates and deposits, and has paid `owed`.
fn next_state(
    params: &NetworkParams,
    base: &DrivechainState,
    height: u64,
    votes: &[Vote; SLOTS],
    ti: &TreasuryInputs,
) -> Result<DrivechainState, String> {
    let mut s = base.clone();
    s.owed.clear();
    // Including a bundle is the slot's vote: an upvote on it, so a downvote on the live ones.
    let mut votes = *votes;
    for (i, cands) in ti.candidates.iter().enumerate() {
        if cands.is_empty() {
            continue;
        }
        if cands.len() > 1 {
            return Err(format!("drivechain: several new candidates in slot {i}"));
        }
        // Checked before the votes, which could kick the live one and restart its window.
        if s.slots[i].candidates.iter().any(|c| c.bundle == cands[0].0) {
            return Err(format!("drivechain: candidate already live in slot {i}"));
        }
        votes[i] = Vote::Down;
    }
    s.apply_votes(&votes)?;
    s.kick_hopeless(params, height);
    for (i, cands) in ti.candidates.iter().enumerate() {
        for (bundle, bond) in cands {
            let live = &mut s.slots[i].candidates;
            if live.len() >= MAX_CANDIDATES {
                return Err(format!("drivechain: slot {i} has no room for a candidate"));
            }
            live.push(Candidate {
                bundle: bundle.clone(),
                votes: 1,
                height,
                bond: bond.clone(),
            });
        }
    }
    for (i, d) in ti.deposits.iter().enumerate() {
        s.slots[i].balance = s.slots[i]
            .balance
            .checked_add(*d)
            .ok_or("drivechain: balance overflow")?;
    }
    Ok(s)
}

/// Every vote a block including the candidates of `ti` may have cast. There is nothing to choose
/// in slots with no live candidates or getting a new one.
fn all_vote_combinations(state: &DrivechainState, ti: &TreasuryInputs) -> Vec<[Vote; SLOTS]> {
    let mut combos = vec![[Vote::Abstain; SLOTS]];
    for i in 0..SLOTS {
        let n = state.slots[i].candidates.len();
        if n == 0 || !ti.candidates[i].is_empty() {
            continue;
        }
        let options: Vec<Vote> = [Vote::Abstain, Vote::Down]
            .into_iter()
            .chain((0..n as u8).map(Vote::Up))
            .collect();
        combos = combos
            .into_iter()
            .flat_map(|c| {
                options.iter().map(move |&v| {
                    let mut c = c;
                    c[i] = v;
                    c
                })
            })
            .collect();
    }
    combos
}

/// Validate the treasury tx of a block at `height` on `base` (the parent's state, after this
/// block's approvals) and return the state after it.
fn apply_treasury_tx(
    params: &NetworkParams,
    base: &DrivechainState,
    height: u64,
    tx_index: usize,
    tx: &Transaction,
    spent: &[Utxo],
) -> Result<DrivechainState, String> {
    let ti = collect_treasury_inputs(base, tx, spent)?;
    let payouts = &base.owed;

    // Outputs = payouts (exact) + exactly one new treasury output.
    let mut remaining: Vec<(usize, &Output)> = tx.outputs.iter().enumerate().collect();
    for p in payouts.iter().flat_map(Owed::outputs) {
        let pos = remaining
            .iter()
            .position(|(_, o)| *o == p)
            .ok_or("drivechain: approved peg-out not paid")?;
        remaining.remove(pos);
    }
    let [(out_index, new_treasury)] = remaining[..] else {
        return Err("drivechain: treasury tx must have exactly one non-payout output".into());
    };
    let deposits: u64 = ti.deposits.iter().sum();
    let paid: u64 = payouts.iter().map(Owed::total).sum();
    let expected_amount = ti
        .treasury_amount
        .checked_add(deposits)
        .and_then(|a| a.checked_sub(paid))
        .ok_or("drivechain: treasury amount overflow")?;
    if new_treasury.addr_version != ADDR_VERSION_MULTISIG_SQISIGN_L1
        || new_treasury.amount != expected_amount
    {
        return Err(format!(
            "drivechain: new treasury must be a v2 output of {expected_amount} grains"
        ));
    }

    for votes in all_vote_combinations(base, &ti) {
        let Ok(mut s) = next_state(params, base, height, &votes, &ti) else {
            continue;
        };
        if s.treasury_address() == new_treasury.addr_hash {
            s.committed = s.hash();
            s.treasury = Some(OutPoint {
                height,
                tx_index: tx_index as u32,
                out_index: out_index as u32,
            });
            return Ok(s);
        }
    }
    // Surface the specific error (e.g. occupied slot) when no combination is even buildable.
    next_state(params, base, height, &[Vote::Abstain; SLOTS], &ti)?;
    Err("drivechain: new treasury address matches no vote combination".into())
}

/// A deposit or peg-out candidate output the local miner knows the key set of.
#[derive(Debug, Clone)]
pub struct PendingInput {
    pub outpoint: OutPoint,
    pub utxo: Utxo,
    pub output: TaggedOutput,
}

/// Build (and sign with `K`) the treasury tx for a block at `height` on top of `prev`, adding
/// `pending` to the drivechain state and casting `votes`. Being included counts as a candidate's
/// first upvote, so a proposal is only included if its slot's vote is an upvote on that very
/// bundle. If several outputs propose it, only the first is included, so the others can still get
/// their bonds back. Returns `None` when there is nothing to do or no treasury yet.
pub fn build_treasury_tx(
    params: &NetworkParams,
    prev: &DrivechainState,
    treasury_utxo: &Utxo,
    height: u64,
    pending: &[PendingInput],
    votes: &[LocalVote; SLOTS],
) -> Option<Transaction> {
    let treasury_op = prev.treasury?;
    let mut base = prev.clone();
    base.approve_winners(params);
    let payouts = base.owed.clone();
    let effective_votes = base.resolve_votes(votes);

    // Room for a new candidate is what is left after its inclusion downvotes the live ones.
    let mut downvoted = base.clone();
    downvoted.apply_votes(&[Vote::Down; SLOTS]).ok()?;
    downvoted.kick_hopeless(params, height);

    let mut ti = TreasuryInputs {
        treasury_amount: treasury_utxo.output.amount,
        ..Default::default()
    };
    let mut chosen: Vec<&PendingInput> = Vec::new();
    // In a fixed order, whatever order the outputs were learned in.
    let mut pending: Vec<&PendingInput> = pending.iter().collect();
    pending.sort_by_key(|p| p.outpoint);
    for p in pending {
        let Some(i) = p.output.slot().filter(|i| *i < SLOTS) else {
            continue;
        };
        if let Some(bundle) = p.output.bundle() {
            if votes[i] != LocalVote::Up(bundle.id()) || p.utxo.output.amount < PROPOSAL_BOND {
                continue;
            }
            let new = &mut ti.candidates[i];
            if !new.is_empty()
                || base.slots[i].candidates.iter().any(|c| c.bundle == bundle)
                || downvoted.slots[i].candidates.len() >= MAX_CANDIDATES
            {
                continue;
            }
            new.push((bundle, bond_refund(p.output.refund, p.utxo.output.amount)));
        }
        ti.deposits[i] = ti.deposits[i].checked_add(p.utxo.output.amount)?;
        chosen.push(p);
    }

    if chosen.is_empty() && payouts.is_empty() && effective_votes == [Vote::Abstain; SLOTS] {
        return None;
    }

    let next = next_state(params, &base, height, &effective_votes, &ti).ok()?;
    let deposits: u64 = ti.deposits.iter().sum();
    let paid: u64 = payouts.iter().map(Owed::total).sum();
    let amount = ti
        .treasury_amount
        .checked_add(deposits)?
        .checked_sub(paid)?;

    let mut inputs: Vec<(OutPoint, Utxo)> = vec![(treasury_op, treasury_utxo.clone())];
    inputs.extend(chosen.iter().map(|p| (p.outpoint, p.utxo.clone())));
    inputs.sort_by_key(|(op, _)| *op);

    let mut outputs: Vec<Output> = payouts.iter().flat_map(Owed::outputs).cloned().collect();
    outputs.push(Output::new_v2(next.treasury_address(), amount));
    outputs.sort();

    let mut tx = Transaction {
        coinbase_height: None,
        inputs: inputs.iter().map(|(op, _)| *op).collect(),
        outputs,
        auth: Vec::new(),
    };
    let spent: Vec<Utxo> = inputs.into_iter().map(|(_, u)| u).collect();
    let sighash = tx.sighash(&spent);

    let mut keys: Vec<TaggedOutput> = vec![prev.committed_key().output(None)];
    keys.extend(chosen.iter().map(|p| p.output.clone()));
    let mut auth: Vec<TxAuth> = Vec::new();
    for k in keys {
        let a = k.sign_auth(&sighash)?;
        if !auth.iter().any(|x| x.addr_hash() == a.addr_hash()) {
            auth.push(a);
        }
    }
    auth.sort_by_key(|a| (a.addr_version(), a.addr_hash()));
    tx.auth = auth;
    Some(tx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::Network;

    #[test]
    fn tagged_keys_roundtrip_and_reject_noncanonical() {
        let cand = TaggedKey::Withdraw {
            slot: 3,
            receiver: Output::new_v1([7u8; 32], 123_456_789),
        };
        let depo = TaggedKey::Deposit {
            slot: 5,
            dest: [9u8; 32],
        };
        let stat = TaggedKey::State {
            state_hash: [1u8; 32],
        };
        for k in [&cand, &depo, &stat] {
            assert_eq!(TaggedKey::parse(&k.to_key()).as_ref(), Some(k));
        }
        let mut bad = cand.to_key();
        bad[PK_LEN - 1] = 1;
        assert_eq!(TaggedKey::parse(&bad), None);
        let mut bad_slot = cand.to_key();
        bad_slot[4] = SLOTS as u8;
        assert_eq!(TaggedKey::parse(&bad_slot), None);
        assert!(!TaggedKey::is_restricted(&bad_slot));
        let zero_amount = TaggedKey::Withdraw {
            slot: 0,
            receiver: Output::new_v1([7u8; 32], 0),
        };
        assert_eq!(TaggedKey::parse(&zero_amount.to_key()), None);
        assert!(TaggedKey::is_restricted(&cand.to_key()));
        assert!(TaggedKey::is_restricted(&depo.to_key()));
        assert!(!TaggedKey::is_restricted(&stat.to_key()));
    }

    #[test]
    fn state_encoding_roundtrips() {
        let mut s = DrivechainState {
            treasury: Some(OutPoint {
                height: 10,
                tx_index: 2,
                out_index: 1,
            }),
            ..Default::default()
        };
        s.slots[2].balance = 55;
        for (i, votes) in [7, 0].into_iter().enumerate() {
            s.slots[2].candidates.push(Candidate {
                bundle: Bundle::new(vec![
                    Output::new_v2([i as u8; 32], 50),
                    Output::new_v1([9u8; 32], 5),
                ])
                .unwrap(),
                votes,
                height: 9,
                bond: bond_refund((i == 0).then_some([0x55u8; PK_LEN]), 10_000),
            });
        }
        s.owed.push(Owed {
            slot: 2,
            bundle: Bundle::new(vec![Output::new_v2([3u8; 32], 40)]).unwrap(),
            bond: Some(Output::new_v1([6u8; 32], 12_000)),
        });
        s.committed = [8u8; 32];
        let mut enc = Encoder::new();
        s.encode(&mut enc);
        let bytes = enc.into_bytes();
        let mut dec = Decoder::new(&bytes);
        assert_eq!(DrivechainState::decode(&mut dec).unwrap(), s);
        dec.ensure_eof().unwrap();

        // Bonds are not part of the state hash.
        let mut unbonded = s.clone();
        unbonded.slots[2].candidates[0].bond = None;
        assert_eq!(unbonded.hash(), s.hash());

        // Records from before `owed` end right after the slots; before bundles, each candidate
        // was a single receiver. They start with a voting period number.
        let mut old_enc = Encoder::new();
        old_enc.write_u64_le(4);
        old_enc.write_u8(1);
        s.treasury.unwrap().encode(&mut old_enc);
        for (i, slot) in s.slots.iter().enumerate() {
            old_enc.write_u64_le(slot.balance);
            old_enc.write_u8(u8::from(i == 2));
            if i == 2 {
                let r = Output::new_v2([4u8; 32], 50);
                old_enc.write_u8(r.addr_version);
                old_enc.write_bytes(&r.addr_hash);
                old_enc.write_u64_le(r.amount);
                old_enc.write_u32_le(3);
                old_enc.write_u64_le(9);
            }
        }
        let old_bytes = old_enc.into_bytes();
        let mut dec = Decoder::new(&old_bytes);
        let old = DrivechainState::decode_versioned(&mut dec, false, false, false, true).unwrap();
        dec.ensure_eof().unwrap();
        assert!(old.owed.is_empty());
        assert_eq!(old.committed, old.hash());
        assert_eq!(
            old.slots[2].candidates[0].bundle.receivers(),
            [Output::new_v2([4u8; 32], 50)]
        );
    }

    #[test]
    fn bundles_are_canonical_and_bounded() {
        let r = |b: u8, amount: u64| Output::new_v1([b; 32], amount);
        let a = Bundle::new(vec![r(2, 5), r(1, 7)]).unwrap();
        let b = Bundle::new(vec![r(1, 7), r(2, 5)]).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.id(), b.id());
        assert_eq!(a.total(), 12);
        assert_ne!(a.id(), Bundle::new(vec![r(1, 7)]).unwrap().id());
        assert!(Bundle::new(vec![]).is_none());
        assert!(Bundle::new(vec![r(1, 7), r(1, 7)]).is_none());
        assert!(Bundle::new(vec![r(1, 0)]).is_none());
        assert!(Bundle::new(vec![r(1, u64::MAX), r(2, 1)]).is_none());
        let full: Vec<Output> = (0..MAX_BUNDLE as u8).map(|i| r(i, 1)).collect();
        let full = Bundle::new(full).unwrap();
        let mut over = full.receivers().to_vec();
        over.push(r(200, 1));
        assert!(Bundle::new(over).is_none());

        // A full bundle with a refund key fills the multisig, and its auth parses back.
        let refund = [0x55u8; PK_LEN];
        let out = TaggedOutput::withdraw(4, &full, Some(refund));
        assert_eq!(out.pubkeys().len(), MAX_MULTISIG_KEYS);
        let auth = out.sign_auth(&[0u8; 32]).unwrap();
        assert_eq!(auth_tagged_key(&auth), Some(out.clone()));
        assert_eq!(out.slot(), Some(4));
        assert_eq!(out.bundle(), Some(full));

        // Keys of different slots or kinds don't make an output.
        let w = |slot: u8, b: u8| TaggedKey::Withdraw {
            slot,
            receiver: r(b, 1),
        };
        assert!(TaggedOutput::new(vec![w(1, 1), w(2, 2)], None).is_none());
        let d = TaggedKey::Deposit {
            slot: 1,
            dest: [0u8; 32],
        };
        assert!(TaggedOutput::new(vec![w(1, 1), d.clone()], None).is_none());
        assert!(TaggedOutput::new(vec![d.clone(), d], None).is_none());
        assert_eq!(
            TaggedOutput::new(vec![w(1, 2), w(1, 1)], None).unwrap(),
            TaggedOutput::new(vec![w(1, 1), w(1, 2)], None).unwrap()
        );
    }

    #[test]
    fn vote_combinations_cover_only_live_slots() {
        let mut s = DrivechainState::default();
        let mut ti = TreasuryInputs::default();
        assert_eq!(all_vote_combinations(&s, &ti).len(), 1);
        let cand = |b: u8| Candidate {
            bundle: Bundle::new(vec![Output::new_v1([b; 32], 1)]).unwrap(),
            votes: 1,
            height: 0,
            bond: None,
        };
        s.slots[0].candidates.push(cand(0));
        s.slots[4].candidates = vec![cand(1), cand(2)];
        // abstain/down/up per live candidate: 3 x 4.
        assert_eq!(all_vote_combinations(&s, &ti).len(), 12);
        // Including a candidate is the slot's only possible vote.
        ti.candidates[4].push((cand(3).bundle, None));
        assert_eq!(all_vote_combinations(&s, &ti).len(), 3);
    }

    #[test]
    fn up_is_down_on_the_rival_and_stale_zeros_are_kicked() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut s = DrivechainState::default();
        for (b, height) in [(1u8, 0u64), (2, 5)] {
            s.slots[3].candidates.push(Candidate {
                bundle: Bundle::new(vec![Output::new_v1([b; 32], 1)]).unwrap(),
                votes: 1,
                height,
                bond: None,
            });
        }
        let mut votes = [Vote::Abstain; SLOTS];
        votes[3] = Vote::Up(0);
        s.apply_votes(&votes).unwrap();
        let v: Vec<u32> = s.slots[3].candidates.iter().map(|c| c.votes).collect();
        assert_eq!(v, [2, 0]);
        votes[3] = Vote::Up(2);
        assert!(s.apply_votes(&votes).is_err());

        // The rival is at 0 but only 9 blocks old at height 14; at 15 it is dropped.
        // The other one has enough votes to still win.
        s.slots[3].candidates[0].votes = 9;
        s.kick_hopeless(&params, 14);
        assert_eq!(s.slots[3].candidates.len(), 2);
        s.kick_hopeless(&params, 15);
        assert_eq!(s.slots[3].candidates.len(), 1);
        assert_eq!(s.slots[3].candidates[0].votes, 9);
    }

    #[test]
    fn a_live_bundle_cannot_be_included_again_until_it_leaves_the_slot() {
        let params = NetworkParams::for_network(Network::Devnet);
        let bundle = Bundle::new(vec![Output::new_v1([1; 32], 30)]).unwrap();
        // Another output proposing the same bundle, with its own bond.
        let include = |slot: usize| {
            let mut ti = TreasuryInputs::default();
            let bond = bond_refund(Some([0x55; PK_LEN]), PROPOSAL_BOND);
            ti.candidates[slot].push((bundle.clone(), bond));
            ti
        };
        let mut s = DrivechainState::default();
        s.slots[1].balance = 1_000;
        s.slots[1].candidates.push(Candidate {
            bundle: bundle.clone(),
            votes: params.drivechain_threshold - 1,
            height: 5,
            bond: None,
        });
        // Invalid whatever the block votes, even if that upvote reaches the threshold.
        for votes in all_vote_combinations(&s, &TreasuryInputs::default()) {
            let err = next_state(&params, &s, 6, &votes, &include(1)).unwrap_err();
            assert!(err.contains("already live"), "{err}");
        }
        let abstain = [Vote::Abstain; SLOTS];
        assert!(next_state(&params, &s, 6, &abstain, &include(2)).is_ok());

        // Nor when the inclusion's downvote would kick the live one, restarting its window.
        let mut weak = s.clone();
        weak.slots[1].candidates[0].votes = 1;
        let err = next_state(&params, &weak, 15, &abstain, &include(1)).unwrap_err();
        assert!(err.contains("already live"), "{err}");

        // Once approved it is no longer live, so it can be proposed again.
        s.slots[1].candidates[0].votes += 1;
        s.approve_winners(&params);
        assert_eq!(s.owed.len(), 1);
        let s = next_state(&params, &s, 7, &abstain, &include(1)).unwrap();
        assert_eq!(s.slots[1].candidates.len(), 1);
        assert_eq!(s.slots[1].candidates[0].votes, 1);
    }

    #[test]
    fn including_a_candidate_is_the_vote_of_its_slot() {
        let params = NetworkParams::for_network(Network::Devnet);
        let bundle = |b: u8| Bundle::new(vec![Output::new_v1([b; 32], 30)]).unwrap();
        let cand = |b: u8, votes: u32, height: u64| Candidate {
            bundle: bundle(b),
            votes,
            height,
            bond: None,
        };
        let mut s = DrivechainState::default();
        s.slots[1].candidates = vec![cand(1, 7, 10), cand(2, 1, 9), cand(3, 6, 9)];
        s.slots[2].candidates = vec![cand(1, 7, 5)];
        let mut ti = TreasuryInputs::default();
        ti.candidates[1].push((bundle(4), None));
        let mut votes = [Vote::Abstain; SLOTS];

        // The slot is full at height 18. At 19 the inclusion's downvote kicks the second candidate,
        // stale at 0 votes, which makes room.
        assert!(next_state(&params, &s, 18, &votes, &ti)
            .unwrap_err()
            .contains("no room"));
        let expected = [cand(1, 6, 10), cand(3, 5, 9), cand(4, 1, 19)];
        // No other vote can be cast in that slot, but the other slots still vote.
        for v in [Vote::Abstain, Vote::Down, Vote::Up(0)] {
            votes[1] = v;
            let next = next_state(&params, &s, 19, &votes, &ti).unwrap();
            assert_eq!(next.slots[1].candidates, expected);
        }

        // Two different bundles in one slot would be two votes.
        ti.candidates[1].push((bundle(5), None));
        assert!(next_state(&params, &s, 19, &votes, &ti)
            .unwrap_err()
            .contains("several new candidates"));
    }

    #[test]
    fn each_candidate_has_its_own_window_and_is_kicked_once_it_cannot_win() {
        let params = NetworkParams::for_network(Network::Devnet);
        let (period, threshold) = (params.drivechain_period, params.drivechain_threshold);
        let cand = |b: u8, votes: u32, height: u64| Candidate {
            bundle: Bundle::new(vec![Output::new_v1([b; 32], 30)]).unwrap(),
            votes,
            height,
            bond: None,
        };
        for height in [0, 7, period - 1, period, 1_000] {
            // Upvoted in every one of its last `threshold - votes` blocks it would just make it.
            for votes in [1, 5, threshold - 1] {
                let last_chance = height + period - 1 - u64::from(threshold - votes);
                let c = cand(1, votes, height);
                assert!(!c.is_hopeless(&params, last_chance), "{height} {votes}");
                assert!(c.is_hopeless(&params, last_chance + 1), "{height} {votes}");
            }
            // With the votes but not the balance, it stays until its window is over.
            let c = cand(1, threshold, height);
            assert!(!c.is_hopeless(&params, height + period - 1));
            assert!(c.is_hopeless(&params, height + period));
        }

        // Approval needs the votes and the balance, and leaves the rivals alone.
        let mut s = DrivechainState::default();
        s.slots[1].balance = 29;
        s.slots[1].candidates = vec![
            cand(1, threshold - 1, 3),
            cand(2, threshold, 5),
            cand(3, 1, 9),
        ];
        s.approve_winners(&params);
        assert!(s.owed.is_empty());
        assert_eq!(s.slots[1].candidates.len(), 3);
        s.slots[1].balance = 50;
        s.approve_winners(&params);
        assert_eq!(s.owed.len(), 1);
        assert_eq!(s.owed[0].bundle, cand(2, 0, 0).bundle);
        assert_eq!(s.slots[1].balance, 20);
        assert_eq!(
            s.slots[1].candidates,
            [cand(1, threshold - 1, 3), cand(3, 1, 9)]
        );
    }
}
