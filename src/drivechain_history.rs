//! What every active block did to the drivechain, slot by slot: deposits, peg-out proposals and
//! what became of them, refunds and votes.
//!
//! The treasury tx doesn't say which slot it pays from, and nothing in a block says which
//! candidates it dropped or voted for, so all this is derived from the states before and after a
//! block that was already validated. It can't affect consensus. The node stores it next to the
//! active chain, from genesis on and even for pruned blocks, and serves it over RPC to sidechain
//! nodes (see [`SlotBlock`]) and block explorers.

use crate::codec::{CodecError, CodecResult, Decoder, Encoder};
use crate::crypto::Hash32;
use crate::drivechain::{
    auth_tagged_key, bond_refund, initial_state, is_refund_spend, read_bond, write_bond, Bundle,
    Candidate, DrivechainState, TaggedKey, TaggedOutput, KICK_AGE, SLOTS,
};
use crate::params::NetworkParams;
use crate::types::{Block, OutPoint, Output, Utxo};

/// Why a candidate was dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    /// Its voting window ended.
    Expired,
    /// It was left without votes.
    NoVotes,
    /// Not even an upvote in every block it had left would have been enough.
    Hopeless,
}

impl DropReason {
    pub fn name(self) -> &'static str {
        match self {
            DropReason::Expired => "expired",
            DropReason::NoVotes => "no_votes",
            DropReason::Hopeless => "hopeless",
        }
    }
}

/// What a refunded output would have been, had a treasury tx included it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refunded {
    Deposit(Hash32),
    Proposal(Bundle),
}

/// Something that happened to one slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventKind {
    /// Coins entered the slot for a sidechain destination.
    Deposit {
        dest: Hash32,
        amount: u64,
        outpoint: OutPoint,
    },
    /// A bundle became a candidate, with its first vote. The slot was credited its whole bond,
    /// which goes back to `refund` if it is approved.
    Proposed {
        bundle: Bundle,
        bond: u64,
        refund: Option<Output>,
        outpoint: OutPoint,
    },
    /// Another output proposing the bundle included in the same block: its bond stays in the slot.
    ExtraBond {
        bundle: Bundle,
        amount: u64,
        outpoint: OutPoint,
    },
    /// A candidate reached the threshold: its amount left the slot, to be paid by the next
    /// treasury tx (usually in the same block).
    Approved {
        bundle: Bundle,
        bond: Option<Output>,
        votes: u32,
    },
    /// The treasury tx paid an approved bundle, and its bond.
    Paid {
        bundle: Bundle,
        bond: Option<Output>,
    },
    /// A candidate was dropped. `votes` are the ones it had before this block.
    Dropped {
        bundle: Bundle,
        reason: DropReason,
        votes: u32,
    },
    /// The creator of a deposit or proposal took it back before any treasury tx included it.
    Refunded {
        what: Refunded,
        amount: u64,
        outpoint: OutPoint,
    },
}

impl EventKind {
    pub const NAMES: [&'static str; 7] = [
        "deposit",
        "proposed",
        "extra_bond",
        "approved",
        "paid",
        "dropped",
        "refunded",
    ];

    pub fn name(&self) -> &'static str {
        Self::NAMES[self.tag() as usize]
    }

    fn tag(&self) -> u8 {
        match self {
            EventKind::Deposit { .. } => 0,
            EventKind::Proposed { .. } => 1,
            EventKind::ExtraBond { .. } => 2,
            EventKind::Approved { .. } => 3,
            EventKind::Paid { .. } => 4,
            EventKind::Dropped { .. } => 5,
            EventKind::Refunded { .. } => 6,
        }
    }

    /// The peg-out bundle this is about, if it is about one.
    pub fn bundle(&self) -> Option<&Bundle> {
        match self {
            EventKind::Deposit { .. } => None,
            EventKind::Proposed { bundle, .. }
            | EventKind::ExtraBond { bundle, .. }
            | EventKind::Approved { bundle, .. }
            | EventKind::Paid { bundle, .. }
            | EventKind::Dropped { bundle, .. } => Some(bundle),
            EventKind::Refunded { what, .. } => match what {
                Refunded::Deposit(_) => None,
                Refunded::Proposal(b) => Some(b),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub slot: u8,
    /// The tx that did it. Approvals and drops are the block's doing, not a tx's.
    pub txid: Option<Hash32>,
    pub kind: EventKind,
}

/// The vote a block cast on a slot with candidates. Votes aren't written in blocks, only their
/// effect on the candidates that are still live is known: a downvote on candidates at 0 votes shows
/// as an abstention, and there is no vote for a slot that lost all its candidates in the block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotVote {
    pub slot: u8,
    pub cast: Cast,
    /// Every live candidate's bundle id and votes after the block.
    pub tally: Vec<(Hash32, u32)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cast {
    Abstain,
    Down,
    /// Up on this bundle, down on the others. Including a proposal is an upvote on it.
    Up(Hash32),
}

/// A slot's running totals since genesis, as of some block. All the coins of a slot are accounted
/// for: `deposited + bonds == paid + bonds_returned + balance + what is approved but not paid`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SlotTotals {
    pub balance: u64,
    pub deposits: u64,
    pub deposited: u64,
    pub proposals: u64,
    pub bonds: u64,
    pub payouts: u64,
    /// Coins paid to the receivers of peg-outs, without the bonds.
    pub paid: u64,
    pub bonds_returned: u64,
    pub dropped: u64,
}

impl SlotTotals {
    fn fields(&self) -> [u64; 9] {
        [
            self.balance,
            self.deposits,
            self.deposited,
            self.proposals,
            self.bonds,
            self.payouts,
            self.paid,
            self.bonds_returned,
            self.dropped,
        ]
    }

    fn add(&mut self, kind: &EventKind) {
        match kind {
            EventKind::Deposit { amount, .. } => {
                self.deposits += 1;
                self.deposited += amount;
            }
            EventKind::Proposed { bond, .. } => {
                self.proposals += 1;
                self.bonds += bond;
            }
            EventKind::ExtraBond { amount, .. } => self.bonds += amount,
            EventKind::Paid { bundle, bond } => {
                self.payouts += 1;
                self.paid += bundle.total();
                self.bonds_returned += bond.as_ref().map_or(0, |b| b.amount);
            }
            EventKind::Dropped { .. } => self.dropped += 1,
            EventKind::Approved { .. } | EventKind::Refunded { .. } => {}
        }
    }
}

pub type Totals = [SlotTotals; SLOTS];

/// What one block did to the drivechain.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockHistory {
    /// Whether this block created the treasury.
    pub treasury_created: bool,
    pub events: Vec<Event>,
    pub votes: Vec<SlotVote>,
    /// Totals after the block.
    pub totals: Totals,
}

impl BlockHistory {
    /// Compare the drivechain states `before` and `after` the valid `block` at `height`, whose
    /// spent outputs are `spent`. States are `None` until the treasury exists. `totals` are the
    /// ones before the block.
    pub fn derive(
        params: &NetworkParams,
        height: u64,
        block: &Block,
        spent: &[(OutPoint, Utxo)],
        before: Option<&DrivechainState>,
        after: Option<&DrivechainState>,
        totals: Totals,
    ) -> Self {
        let mut h = Self {
            totals,
            ..Default::default()
        };
        // As in `drivechain::apply_block`, a block starts by approving the candidates with enough
        // votes.
        let old = before.cloned().unwrap_or_else(initial_state);
        let mut base = old.clone();
        base.approve_winners(params);
        h.treasury_created = base.treasury.is_none() && after.is_some();

        for o in &base.owed[old.owed.len()..] {
            let votes = find(&old.slots[o.slot].candidates, &o.bundle).map_or(0, |c| c.votes);
            h.push(
                o.slot,
                None,
                EventKind::Approved {
                    bundle: o.bundle.clone(),
                    bond: o.bond.clone(),
                    votes,
                },
            );
        }
        for tx in block.transactions.iter().skip(1) {
            let is_treasury = base.treasury.is_some_and(|op| tx.inputs.contains(&op));
            let keys: Vec<TaggedOutput> = tx
                .auth
                .iter()
                // Whoever signs, whatever the treasury tx spends is included and anything else is
                // a refund.
                .filter(|a| is_treasury || is_refund_spend(a))
                .filter_map(auth_tagged_key)
                .filter(TaggedOutput::is_restricted)
                .collect();
            if !is_treasury && keys.is_empty() {
                continue;
            }
            let txid = Some(tx.txid());
            if is_treasury {
                for o in &base.owed {
                    h.push(
                        o.slot,
                        txid,
                        EventKind::Paid {
                            bundle: o.bundle.clone(),
                            bond: o.bond.clone(),
                        },
                    );
                }
            }
            for op in &tx.inputs {
                let Some((_, utxo)) = spent.iter().find(|(o, _)| o == op) else {
                    continue;
                };
                let Some(key) = keys.iter().find(|k| k.address() == utxo.output.addr_hash) else {
                    continue;
                };
                let Some(slot) = key.slot() else { continue };
                let (amount, outpoint) = (utxo.output.amount, *op);
                let dest = key.keys().iter().find_map(|k| match k {
                    TaggedKey::Deposit { dest, .. } => Some(*dest),
                    _ => None,
                });
                let kind = match (dest, key.bundle()) {
                    (Some(dest), _) if is_treasury => EventKind::Deposit {
                        dest,
                        amount,
                        outpoint,
                    },
                    (Some(dest), _) => EventKind::Refunded {
                        what: Refunded::Deposit(dest),
                        amount,
                        outpoint,
                    },
                    (None, Some(bundle)) if !is_treasury => EventKind::Refunded {
                        what: Refunded::Proposal(bundle),
                        amount,
                        outpoint,
                    },
                    // A block includes at most one new bundle per slot.
                    (None, Some(bundle))
                        if h.events.iter().any(|e| {
                            e.slot as usize == slot && matches!(e.kind, EventKind::Proposed { .. })
                        }) =>
                    {
                        EventKind::ExtraBond {
                            bundle,
                            amount,
                            outpoint,
                        }
                    }
                    (None, Some(bundle)) => EventKind::Proposed {
                        bundle,
                        bond: amount,
                        refund: bond_refund(key.refund, amount),
                        outpoint,
                    },
                    (None, None) => continue,
                };
                h.push(slot, txid, kind);
            }
        }

        let Some(after) = after else {
            return h;
        };
        for slot in 0..SLOTS {
            let (old, new) = (&base.slots[slot].candidates, &after.slots[slot].candidates);
            for c in old {
                if find(new, &c.bundle).is_none() {
                    h.push(
                        slot,
                        None,
                        EventKind::Dropped {
                            bundle: c.bundle.clone(),
                            reason: drop_reason(params, c, height),
                            votes: c.votes,
                        },
                    );
                }
            }
            let mut cast = Cast::Abstain;
            for c in new {
                match find(old, &c.bundle).map(|o| c.votes.cmp(&o.votes)) {
                    None | Some(std::cmp::Ordering::Greater) => cast = Cast::Up(c.bundle.id()),
                    Some(std::cmp::Ordering::Less) if cast == Cast::Abstain => cast = Cast::Down,
                    _ => {}
                }
            }
            if !new.is_empty() {
                h.votes.push(SlotVote {
                    slot: slot as u8,
                    cast,
                    tally: new.iter().map(|c| (c.bundle.id(), c.votes)).collect(),
                });
            }
            h.totals[slot].balance = after.slots[slot].balance;
        }
        h
    }

    fn push(&mut self, slot: usize, txid: Option<Hash32>, kind: EventKind) {
        self.totals[slot].add(&kind);
        self.events.push(Event {
            slot: slot as u8,
            txid,
            kind,
        });
    }

    pub(crate) fn has_events(&self) -> bool {
        self.treasury_created || !self.events.is_empty()
    }

    /// Everything but the votes, which are stored apart.
    pub(crate) fn encode_events(&self) -> Vec<u8> {
        let mut enc = Encoder::new();
        enc.write_u8(self.treasury_created.into());
        for t in self.totals.iter().flat_map(SlotTotals::fields) {
            enc.write_varint(t);
        }
        enc.write_varint(self.events.len() as u64);
        for e in &self.events {
            enc.write_u8(e.kind.tag());
            enc.write_u8(e.slot);
            enc.write_u8(e.txid.is_some().into());
            if let Some(id) = &e.txid {
                enc.write_bytes(id);
            }
            encode_kind(&mut enc, &e.kind);
        }
        enc.into_bytes()
    }

    pub(crate) fn decode_events(bytes: &[u8]) -> CodecResult<Self> {
        let dec = &mut Decoder::new(bytes);
        let mut h = Self {
            treasury_created: dec.read_u8()? != 0,
            ..Default::default()
        };
        for t in &mut h.totals {
            *t = SlotTotals {
                balance: dec.read_varint()?,
                deposits: dec.read_varint()?,
                deposited: dec.read_varint()?,
                proposals: dec.read_varint()?,
                bonds: dec.read_varint()?,
                payouts: dec.read_varint()?,
                paid: dec.read_varint()?,
                bonds_returned: dec.read_varint()?,
                dropped: dec.read_varint()?,
            };
        }
        for _ in 0..dec.read_varint()? {
            let tag = dec.read_u8()?;
            let slot = dec.read_u8()?;
            let txid = match dec.read_u8()? {
                0 => None,
                _ => Some(dec.read_array::<32>()?),
            };
            let kind = decode_kind(dec, tag)?;
            h.events.push(Event { slot, txid, kind });
        }
        dec.ensure_eof()?;
        Ok(h)
    }

    pub(crate) fn encode_votes(votes: &[SlotVote]) -> Vec<u8> {
        let mut enc = Encoder::new();
        enc.write_u8(votes.len() as u8);
        for v in votes {
            enc.write_u8(v.slot);
            enc.write_u8(v.tally.len() as u8);
            for (id, votes) in &v.tally {
                enc.write_bytes(id);
                enc.write_u32_le(*votes);
            }
            match &v.cast {
                Cast::Abstain => enc.write_u8(0),
                Cast::Down => enc.write_u8(1),
                Cast::Up(id) => {
                    enc.write_u8(2);
                    enc.write_bytes(id);
                }
            }
        }
        enc.into_bytes()
    }

    pub(crate) fn decode_votes(bytes: &[u8]) -> CodecResult<Vec<SlotVote>> {
        let dec = &mut Decoder::new(bytes);
        let mut votes = Vec::new();
        for _ in 0..dec.read_u8()? {
            let slot = dec.read_u8()?;
            let mut tally = Vec::new();
            for _ in 0..dec.read_u8()? {
                tally.push((dec.read_array::<32>()?, dec.read_u32_le()?));
            }
            let cast = match dec.read_u8()? {
                0 => Cast::Abstain,
                1 => Cast::Down,
                2 => Cast::Up(dec.read_array::<32>()?),
                n => return Err(CodecError::OutOfBounds(format!("drivechain vote {n}"))),
            };
            votes.push(SlotVote { slot, cast, tally });
        }
        dec.ensure_eof()?;
        Ok(votes)
    }
}

fn encode_kind(enc: &mut Encoder, kind: &EventKind) {
    match kind {
        EventKind::Deposit {
            dest,
            amount,
            outpoint,
        } => {
            enc.write_bytes(dest);
            enc.write_varint(*amount);
            outpoint.encode(enc);
        }
        EventKind::Proposed {
            bundle,
            bond,
            refund,
            outpoint,
        } => {
            bundle.encode(enc);
            enc.write_varint(*bond);
            write_bond(enc, refund);
            outpoint.encode(enc);
        }
        EventKind::ExtraBond {
            bundle,
            amount,
            outpoint,
        } => {
            bundle.encode(enc);
            enc.write_varint(*amount);
            outpoint.encode(enc);
        }
        EventKind::Approved {
            bundle,
            bond,
            votes,
        } => {
            bundle.encode(enc);
            write_bond(enc, bond);
            enc.write_u32_le(*votes);
        }
        EventKind::Paid { bundle, bond } => {
            bundle.encode(enc);
            write_bond(enc, bond);
        }
        EventKind::Dropped {
            bundle,
            reason,
            votes,
        } => {
            bundle.encode(enc);
            enc.write_u8(*reason as u8);
            enc.write_u32_le(*votes);
        }
        EventKind::Refunded {
            what,
            amount,
            outpoint,
        } => {
            match what {
                Refunded::Deposit(dest) => {
                    enc.write_u8(0);
                    enc.write_bytes(dest);
                }
                Refunded::Proposal(bundle) => {
                    enc.write_u8(1);
                    bundle.encode(enc);
                }
            }
            enc.write_varint(*amount);
            outpoint.encode(enc);
        }
    }
}

fn decode_kind(dec: &mut Decoder<'_>, tag: u8) -> CodecResult<EventKind> {
    Ok(match tag {
        0 => EventKind::Deposit {
            dest: dec.read_array::<32>()?,
            amount: dec.read_varint()?,
            outpoint: OutPoint::decode(dec)?,
        },
        1 => EventKind::Proposed {
            bundle: Bundle::decode(dec)?,
            bond: dec.read_varint()?,
            refund: read_bond(dec)?,
            outpoint: OutPoint::decode(dec)?,
        },
        2 => EventKind::ExtraBond {
            bundle: Bundle::decode(dec)?,
            amount: dec.read_varint()?,
            outpoint: OutPoint::decode(dec)?,
        },
        3 => EventKind::Approved {
            bundle: Bundle::decode(dec)?,
            bond: read_bond(dec)?,
            votes: dec.read_u32_le()?,
        },
        4 => EventKind::Paid {
            bundle: Bundle::decode(dec)?,
            bond: read_bond(dec)?,
        },
        5 => EventKind::Dropped {
            bundle: Bundle::decode(dec)?,
            reason: match dec.read_u8()? {
                0 => DropReason::Expired,
                1 => DropReason::NoVotes,
                2 => DropReason::Hopeless,
                n => return Err(CodecError::OutOfBounds(format!("drop reason {n}"))),
            },
            votes: dec.read_u32_le()?,
        },
        6 => EventKind::Refunded {
            what: match dec.read_u8()? {
                0 => Refunded::Deposit(dec.read_array::<32>()?),
                _ => Refunded::Proposal(Bundle::decode(dec)?),
            },
            amount: dec.read_varint()?,
            outpoint: OutPoint::decode(dec)?,
        },
        n => return Err(CodecError::OutOfBounds(format!("drivechain event {n}"))),
    })
}

fn find<'a>(cands: &'a [Candidate], bundle: &Bundle) -> Option<&'a Candidate> {
    cands.iter().find(|c| c.bundle == *bundle)
}

/// Why the block at `height` dropped `c`, given as it was before that block's votes.
fn drop_reason(params: &NetworkParams, c: &Candidate, height: u64) -> DropReason {
    let deadline = c.deadline(params);
    // The fewest votes it may have been left with.
    let votes = u64::from(c.votes.saturating_sub(1));
    let blocks_left = deadline.saturating_sub(height.saturating_add(1));
    if height >= deadline {
        DropReason::Expired
    } else if votes == 0
        && height >= c.height.saturating_add(KICK_AGE)
        && blocks_left >= u64::from(params.drivechain_threshold)
    {
        DropReason::NoVotes
    } else {
        DropReason::Hopeless
    }
}

/// Where a proposal that made it into the drivechain state is now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PegoutStatus {
    Voting,
    Approved,
    Paid,
    Dropped,
}

impl PegoutStatus {
    pub const ALL: [Self; 4] = [Self::Voting, Self::Approved, Self::Paid, Self::Dropped];

    pub fn name(self) -> &'static str {
        match self {
            Self::Voting => "voting",
            Self::Approved => "approved",
            Self::Paid => "paid",
            Self::Dropped => "dropped",
        }
    }
}

/// The life of one peg-out proposal. A slot gets at most one new candidate per block, so
/// `(slot, proposed_height)` identifies it, while the same bundle can be proposed again later.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pegout {
    pub slot: u8,
    pub bundle: Bundle,
    pub bond: u64,
    pub refund: Option<Output>,
    pub proposed_height: u64,
    pub proposed_txid: Option<Hash32>,
    pub approved_height: Option<u64>,
    pub paid: Option<(u64, Option<Hash32>)>,
    pub dropped: Option<(u64, DropReason)>,
    /// The votes it ended with, or `None` while it is being voted on.
    pub final_votes: Option<u32>,
}

impl Pegout {
    pub fn status(&self) -> PegoutStatus {
        if self.paid.is_some() {
            PegoutStatus::Paid
        } else if self.dropped.is_some() {
            PegoutStatus::Dropped
        } else if self.approved_height.is_some() {
            PegoutStatus::Approved
        } else {
            PegoutStatus::Voting
        }
    }
}

/// Puts the events of each proposal together. Feed it every block's events from the tip down.
#[derive(Default)]
pub struct PegoutTracker {
    ends: std::collections::HashMap<(u8, Hash32), Ending>,
}

#[derive(Default)]
struct Ending {
    approved: Option<(u64, u32)>,
    paid: Option<(u64, Option<Hash32>)>,
    dropped: Option<(u64, DropReason, u32)>,
}

impl PegoutTracker {
    /// The proposals that the block at `height` included.
    pub fn add_block(&mut self, height: u64, block: &BlockHistory) -> Vec<Pegout> {
        let mut out = Vec::new();
        for e in block.events.iter().rev() {
            let Some(id) = e.kind.bundle().map(Bundle::id) else {
                continue;
            };
            let key = (e.slot, id);
            match &e.kind {
                EventKind::Approved { votes, .. } => {
                    self.ends.entry(key).or_default().approved = Some((height, *votes));
                }
                EventKind::Paid { .. } => {
                    self.ends.entry(key).or_default().paid = Some((height, e.txid));
                }
                EventKind::Dropped { reason, votes, .. } => {
                    self.ends.entry(key).or_default().dropped = Some((height, *reason, *votes));
                }
                EventKind::Proposed {
                    bundle,
                    bond,
                    refund,
                    ..
                } => {
                    let end = self.ends.remove(&key).unwrap_or_default();
                    out.push(Pegout {
                        slot: e.slot,
                        bundle: bundle.clone(),
                        bond: *bond,
                        refund: refund.clone(),
                        proposed_height: height,
                        proposed_txid: e.txid,
                        approved_height: end.approved.map(|(h, _)| h),
                        paid: end.paid,
                        dropped: end.dropped.map(|(h, r, _)| (h, r)),
                        final_votes: end
                            .approved
                            .map(|(_, v)| v)
                            .or(end.dropped.map(|(_, _, v)| v)),
                    });
                }
                _ => {}
            }
        }
        out
    }
}

/// A scruple block as the sidechain pegged to one slot sees it, read from the reply to the
/// `drivechain_block` RPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotBlock {
    pub height: u64,
    pub hash: Hash32,
    pub prev_hash: Hash32,
    pub timestamp: u64,
    /// `(sidechain destination, grains)` of every deposit, in the treasury tx's input order.
    pub deposits: Vec<(Hash32, u64)>,
    /// What the slot paid to the receivers of its peg-outs. Bonds and other slots' peg-outs are
    /// not here, even if they pay the same address the same amount.
    pub payouts: Vec<Output>,
}

impl SlotBlock {
    /// `None` if `v` isn't a well-formed reply: never read that as nothing having happened.
    pub fn from_json(v: &serde_json::Value, slot: u8) -> Option<Self> {
        let hash = |v: &serde_json::Value| -> Option<Hash32> {
            hex::decode(v.as_str()?).ok()?.try_into().ok()
        };
        let mut b = Self {
            height: v["height"].as_u64()?,
            hash: hash(&v["hash"])?,
            prev_hash: hash(&v["prev_hash"])?,
            timestamp: v["timestamp"].as_u64()?,
            deposits: Vec::new(),
            payouts: Vec::new(),
        };
        for e in v["events"].as_array()? {
            let kind = e["kind"].as_str()?;
            if e["slot"].as_u64()? != u64::from(slot) {
                continue;
            }
            match kind {
                "deposit" => b.deposits.push((hash(&e["dest"])?, e["amount"].as_u64()?)),
                "paid" => {
                    for r in e["receivers"].as_array()? {
                        let (version, h) =
                            crate::crypto::parse_address(r["receiver"].as_str()?).ok()?;
                        b.payouts
                            .push(Output::new(version, h, r["amount"].as_u64()?));
                    }
                }
                _ => {}
            }
        }
        Some(b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::Network;
    use crate::types::{BlockHeader, Transaction, TxAuth};

    fn cand(b: u8, votes: u32, height: u64) -> Candidate {
        Candidate {
            bundle: bundle(b),
            votes,
            height,
            bond: None,
        }
    }

    fn bundle(b: u8) -> Bundle {
        Bundle::new(vec![Output::new_v1([b; 32], 1_000)]).unwrap()
    }

    #[test]
    fn dropped_candidates_say_why() {
        let mut params = NetworkParams::for_network(Network::Devnet);
        assert_eq!(
            drop_reason(&params, &cand(1, 10, 5), 25),
            DropReason::Expired
        );
        assert_eq!(
            drop_reason(&params, &cand(1, 1, 5), 16),
            DropReason::Hopeless
        );
        // Only with a window longer than on devnet can a candidate at 0 votes still win when stale.
        params.drivechain_period = 40;
        assert_eq!(
            drop_reason(&params, &cand(1, 1, 5), 15),
            DropReason::NoVotes
        );
    }

    fn all_events() -> Vec<Event> {
        let outpoint = OutPoint {
            height: 9,
            tx_index: 1,
            out_index: 2,
        };
        let refund = Some(Output::new_v1([9; 32], 100_000));
        [
            EventKind::Deposit {
                dest: [3; 32],
                amount: 5_000,
                outpoint,
            },
            EventKind::Proposed {
                bundle: bundle(1),
                bond: 100_000,
                refund: refund.clone(),
                outpoint,
            },
            EventKind::ExtraBond {
                bundle: bundle(1),
                amount: 100_000,
                outpoint,
            },
            EventKind::Approved {
                bundle: bundle(1),
                bond: refund.clone(),
                votes: 10,
            },
            EventKind::Paid {
                bundle: bundle(1),
                bond: refund,
            },
            EventKind::Dropped {
                bundle: bundle(2),
                reason: DropReason::Hopeless,
                votes: 4,
            },
            EventKind::Refunded {
                what: Refunded::Deposit([4; 32]),
                amount: 7,
                outpoint,
            },
            EventKind::Refunded {
                what: Refunded::Proposal(bundle(3)),
                amount: 8,
                outpoint,
            },
        ]
        .into_iter()
        .enumerate()
        .map(|(i, kind)| Event {
            slot: (i % SLOTS) as u8,
            txid: (i % 2 == 0).then_some([i as u8; 32]),
            kind,
        })
        .collect()
    }

    #[test]
    fn records_survive_being_stored() {
        let mut h = BlockHistory {
            treasury_created: true,
            events: all_events(),
            ..Default::default()
        };
        h.totals[5].balance = u64::MAX;
        h.totals[2].dropped = 3;
        assert_eq!(BlockHistory::decode_events(&h.encode_events()).unwrap(), h);
        let names: std::collections::BTreeSet<_> = h.events.iter().map(|e| e.kind.name()).collect();
        assert_eq!(names, EventKind::NAMES.into_iter().collect());

        let votes = vec![
            SlotVote {
                slot: 0,
                cast: Cast::Abstain,
                tally: vec![([1; 32], 0)],
            },
            SlotVote {
                slot: 3,
                cast: Cast::Up([2; 32]),
                tally: vec![([1; 32], 4), ([2; 32], 7)],
            },
            SlotVote {
                slot: 5,
                cast: Cast::Down,
                tally: vec![([1; 32], 1)],
            },
        ];
        let bytes = BlockHistory::encode_votes(&votes);
        assert_eq!(BlockHistory::decode_votes(&bytes).unwrap(), votes);
    }

    /// A tx spending `inputs`, each to its own output of 1 grain.
    fn tx(
        inputs: &[(OutPoint, &TaggedOutput)],
        sign: impl Fn(&TaggedOutput) -> TxAuth,
    ) -> Transaction {
        Transaction {
            coinbase_height: None,
            inputs: inputs.iter().map(|(op, _)| *op).collect(),
            outputs: vec![Output::new_v1([1; 32], 1)],
            auth: inputs.iter().map(|(_, o)| sign(o)).collect(),
        }
    }

    #[test]
    fn a_treasury_tx_is_told_apart_slot_by_slot() {
        let params = NetworkParams::for_network(Network::Devnet);
        let op = |i| OutPoint {
            height: 1,
            tx_index: i,
            out_index: 0,
        };
        let refund = [0x55; crate::crypto::PK_LEN];
        let by_refund_key = |o: &TaggedOutput| {
            let pubkeys = o.pubkeys();
            let i = pubkeys.iter().position(|p| *p == refund).unwrap();
            let sig = crate::crypto::sign_message(
                &crate::crypto::generate_keypair_from_seed([1; 32]).1,
                &[0; 32],
            );
            TxAuth::multisig(1, pubkeys, vec![(i as u8, sig.unwrap())])
        };
        let deposit = |slot, refund| {
            TaggedKey::Deposit {
                slot,
                dest: [slot; 32],
            }
            .output(refund)
        };
        let proposal = |refund| TaggedOutput::withdraw(1, &bundle(7), refund);
        let state = TaggedKey::State {
            state_hash: [0; 32],
        }
        .output(None);

        // Slots 2 and 3 owe the same coins to the same address.
        let mut before = initial_state();
        before.treasury = Some(op(0));
        for slot in [2, 3] {
            before.slots[slot].balance = 1_000;
            before.slots[slot].candidates = vec![cand(9, 10, 5)];
        }
        let mut after = before.clone();
        after.treasury = Some(op(99));
        for slot in [2, 3] {
            after.slots[slot] = Default::default();
        }
        after.slots[1].candidates = vec![cand(7, 1, 8)];

        let (d4, d5) = (deposit(4, Some(refund)), deposit(5, Some(refund)));
        let (p1, p2) = (proposal(None), proposal(Some(refund)));
        // Spent by the treasury tx, a deposit is a deposit, even if its creator signed.
        let mut treasury_tx = tx(&[(op(0), &state), (op(1), &p1), (op(2), &p2)], |o| {
            o.sign_auth(&[0; 32]).unwrap()
        });
        treasury_tx.inputs.push(op(3));
        treasury_tx.auth.push(by_refund_key(&d4));
        let refund_tx = tx(&[(op(4), &d5)], by_refund_key);
        let spent: Vec<(OutPoint, Utxo)> = [(0, &state), (1, &p1), (2, &p2), (3, &d4), (4, &d5)]
            .map(|(i, o)| {
                let utxo = Utxo {
                    txid: [0; 32],
                    output: Output::new_v2(o.address(), 100_000 + u64::from(i)),
                    is_coinbase: false,
                };
                (op(i), utxo)
            })
            .to_vec();
        let block = Block {
            header: BlockHeader {
                version: 1,
                prev_hash: [0; 32],
                merkle_root: [0; 32],
                timestamp: 0,
                target_bits: 0,
                nonce: 0,
            },
            transactions: vec![
                Transaction::new_coinbase(8, [0; 32], 1),
                treasury_tx.clone(),
                refund_tx.clone(),
            ],
        };
        let h = BlockHistory::derive(
            &params,
            8,
            &block,
            &spent,
            Some(&before),
            Some(&after),
            Totals::default(),
        );
        let got: Vec<_> = h
            .events
            .iter()
            .map(|e| (e.slot, e.kind.name(), e.txid))
            .collect();
        let (t, r) = (Some(treasury_tx.txid()), Some(refund_tx.txid()));
        assert_eq!(
            got,
            [
                (2, "approved", None),
                (3, "approved", None),
                (2, "paid", t),
                (3, "paid", t),
                (1, "proposed", t),
                (1, "extra_bond", t),
                (4, "deposit", t),
                (5, "refunded", r),
            ]
        );
        assert_eq!(h.totals[1].bonds, 200_003);
        assert_eq!(h.totals[4].deposited, 100_003);
        assert_eq!((h.totals[2].paid, h.totals[3].paid), (1_000, 1_000));
        assert_eq!(h.totals[5], SlotTotals::default());
    }

    #[test]
    fn each_proposal_of_a_bundle_gets_its_own_ending() {
        let at = |slot, kind| BlockHistory {
            events: vec![Event {
                slot,
                txid: None,
                kind,
            }],
            ..Default::default()
        };
        let proposed = || EventKind::Proposed {
            bundle: bundle(1),
            bond: 100_000,
            refund: None,
            outpoint: OutPoint {
                height: 1,
                tx_index: 1,
                out_index: 0,
            },
        };
        let dropped = EventKind::Dropped {
            bundle: bundle(1),
            reason: DropReason::Hopeless,
            votes: 1,
        };
        let paid = EventKind::Paid {
            bundle: bundle(1),
            bond: None,
        };
        // The same bundle is dropped in slot 1, then paid there, and still being voted on in 2.
        let mut t = PegoutTracker::default();
        let mut got = Vec::new();
        for (h, b) in [
            (50, at(1, paid)),
            (40, at(2, proposed())),
            (30, at(1, proposed())),
            (20, at(1, dropped)),
            (10, at(1, proposed())),
        ] {
            got.extend(t.add_block(h, &b));
        }
        let got: Vec<_> = got
            .iter()
            .map(|p| (p.slot, p.proposed_height, p.status()))
            .collect();
        assert_eq!(
            got,
            [
                (2, 40, PegoutStatus::Voting),
                (1, 30, PegoutStatus::Paid),
                (1, 10, PegoutStatus::Dropped),
            ]
        );
    }

    #[test]
    fn a_slot_only_sees_its_own_deposits_and_payouts() {
        let addr = crate::crypto::format_address_bech32m(Network::Devnet, 1, &[7; 32]);
        let pay = |slot, amount: u64| {
            serde_json::json!({
                "kind": "paid", "slot": slot,
                "receivers": [{ "receiver": addr, "amount": amount }],
                "bond": { "receiver": addr, "amount": 100_000 },
            })
        };
        let deposit = |slot| {
            serde_json::json!({
                "kind": "deposit", "slot": slot, "dest": "0a".repeat(32), "amount": 9,
            })
        };
        let mut v = serde_json::json!({
            "height": 5, "hash": "01".repeat(32), "prev_hash": "02".repeat(32), "timestamp": 77,
            "events": [pay(3, 999), deposit(2), pay(2, 1_000), deposit(3)],
        });
        let b = SlotBlock::from_json(&v, 2).unwrap();
        assert_eq!((b.height, b.timestamp), (5, 77));
        assert_eq!(b.payouts, [Output::new_v1([7; 32], 1_000)]);
        assert_eq!(b.deposits, [([10; 32], 9)]);
        assert!(SlotBlock::from_json(&v, 1).unwrap().payouts.is_empty());
        v.as_object_mut().unwrap().remove("events");
        assert!(SlotBlock::from_json(&v, 2).is_none());
    }
}
