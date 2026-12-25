//! End-to-end devnet tests for the BIP-300-style drivechain soft fork: treasury bootstrap,
//! deposits, peg-out proposals, grind-recovered votes, approved payouts, candidate kicks
//! and the consensus restrictions on tagged outputs.

use std::cell::RefCell;

use scruple::chain::{now_unix_secs, ChainError, ChainState, TemplateOptions};
use scruple::crypto::{address_hash_from_pubkey, generate_keypair_from_seed, sign_message, Hash32};
use scruple::drivechain::{initial_state, Bundle, LocalVote, Owed, TaggedKey, TaggedOutput, SLOTS};
use scruple::drivechain_history::{BlockHistory, Cast, EventKind, Refunded, SlotTotals};
use scruple::params::{
    Network, NetworkParams, ADDR_VERSION_MULTISIG_SQISIGN_L1, ADDR_VERSION_SQISIGN_L1,
};
use scruple::pow::RandomXEngine;
use scruple::types::{Block, OutPoint, Output, Transaction, TxAuth};
use zeroize::Zeroizing;

struct Miner {
    pk: [u8; 83],
    sk: Zeroizing<Vec<u8>>,
    addr: Hash32,
}

fn miner() -> Miner {
    let (pk, sk) = generate_keypair_from_seed([0x11; 32]);
    Miner {
        addr: address_hash_from_pubkey(&pk),
        pk,
        sk,
    }
}

/// Spend `op` (owned by `m`) into `outputs` plus change back to `m`, paying `fee`.
fn spend(
    chain: &ChainState,
    m: &Miner,
    op: OutPoint,
    mut outputs: Vec<Output>,
    fee: u64,
) -> Transaction {
    let utxo = chain.get_utxo(&op).unwrap();
    let sent: u64 = outputs.iter().map(|o| o.amount).sum();
    outputs.push(Output::new_v1(m.addr, utxo.output.amount - sent - fee));
    outputs.sort();
    let mut tx = Transaction {
        coinbase_height: None,
        inputs: vec![op],
        outputs,
        auth: Vec::new(),
    };
    let sig = sign_message(&m.sk, &tx.sighash(&[utxo])).unwrap();
    tx.auth = vec![TxAuth::single_sig(m.pk, sig)];
    tx
}

/// Devnet with minimum difficulty and a back-dated genesis so blocks can be timestamped at the
/// target spacing (keeps LWMA from ramping difficulty while the test mines in a tight loop).
fn devnet() -> NetworkParams {
    let mut params = NetworkParams::for_network(Network::Devnet);
    params.initial_target_bits = 0x207f_ffff;
    params.max_target_bits = 0x207f_ffff;
    params.genesis_timestamp = now_unix_secs() - 100 * params.target_block_time_secs;
    params
}

fn solve(chain: &ChainState, block: &mut Block, seed: Hash32, pow: &mut RandomXEngine) {
    let height = chain.height() + 1;
    block.header.timestamp =
        chain.params.genesis_timestamp + height * chain.params.target_block_time_secs;
    block.header.merkle_root = Block::compute_merkle_root(&block.transactions);
    while !pow.verify_header(seed, &block.header).unwrap() {
        block.header.nonce = block.header.nonce.wrapping_add(1);
    }
}

thread_local! {
    /// The votes every template in this test casts (each test runs on its own thread).
    static VOTES: RefCell<[LocalVote; SLOTS]> = RefCell::default();
}

fn set_vote(slot: usize, vote: LocalVote) {
    VOTES.with(|v| v.borrow_mut()[slot] = vote);
}

/// The bundle paying just `receiver`.
fn single(receiver: &Output) -> Bundle {
    Bundle::new(vec![receiver.clone()]).unwrap()
}

/// An upvote on the bundle paying just `receiver`.
fn up(receiver: &Output) -> LocalVote {
    LocalVote::Up(single(receiver).id())
}

/// The node's template paying `(version, addr)` and casting the test's votes.
fn template(chain: &ChainState, version: u8, addr: Hash32) -> (Block, Hash32, u64) {
    let opts = TemplateOptions {
        votes: VOTES.with(|v| v.borrow().clone()),
        merge_mine: None,
    };
    chain
        .try_build_block_template_with(version, addr, &opts)
        .unwrap()
}

/// Mine the node's own template (including its treasury tx) paying `(version, addr)`.
fn mine_to(chain: &mut ChainState, version: u8, addr: Hash32, pow: &mut RandomXEngine) {
    let (mut block, seed, _) = template(chain, version, addr);
    solve(chain, &mut block, seed, pow);
    chain.add_block(block, pow).unwrap();
}

fn mine(chain: &mut ChainState, m: &Miner, pow: &mut RandomXEngine) {
    mine_to(chain, ADDR_VERSION_SQISIGN_L1, m.addr, pow);
}

/// The votes and events logged for the last added block.
fn logged(chain: &mut ChainState) -> (String, Vec<String>) {
    let mut reports = chain.take_block_reports();
    assert_eq!(reports.len(), 1);
    let r = reports.remove(0);
    assert_eq!((r.height, r.hash), (chain.height(), chain.tip_hash()));
    (r.votes, r.events)
}

/// What each active block did, checking that every slot's coins are accounted for after each one.
fn history(chain: &ChainState) -> Vec<BlockHistory> {
    let state = chain.drivechain_state().unwrap_or_default();
    let blocks: Vec<BlockHistory> = (0..=chain.height())
        .map(|h| chain.drivechain_history_at(h).unwrap())
        .collect();
    let mut owed = [0u64; SLOTS];
    for (h, b) in blocks.iter().enumerate() {
        for e in &b.events {
            let total = |b: &Bundle, bond: &Option<Output>| {
                b.total() + bond.as_ref().map_or(0, |o| o.amount)
            };
            match &e.kind {
                EventKind::Approved { bundle, bond, .. } => {
                    owed[e.slot as usize] += total(bundle, bond)
                }
                EventKind::Paid { bundle, bond } => owed[e.slot as usize] -= total(bundle, bond),
                _ => {}
            }
        }
        for (slot, t) in b.totals.iter().enumerate() {
            assert_eq!(
                t.deposited + t.bonds,
                t.paid + t.bonds_returned + t.balance + owed[slot],
                "height {h} slot {slot}"
            );
        }
    }
    for (slot, s) in state.slots.iter().enumerate() {
        assert_eq!(blocks.last().unwrap().totals[slot].balance, s.balance);
    }
    blocks
}

/// `(height, slot, kind)` of every event so far.
fn event_list(chain: &ChainState) -> Vec<(u64, u8, &'static str)> {
    (0..)
        .zip(history(chain))
        .flat_map(|(h, b)| {
            b.events
                .into_iter()
                .map(move |e| (h, e.slot, e.kind.name()))
        })
        .collect()
}

/// Mine the node's template with its treasury tx left out. It pays no fee, so the coinbase still
/// adds up.
fn mine_skipping_treasury(chain: &mut ChainState, m: &Miner, pow: &mut RandomXEngine) {
    let treasury = chain.drivechain_state().unwrap().treasury.unwrap();
    let (mut block, seed, _) = template(chain, ADDR_VERSION_SQISIGN_L1, m.addr);
    block
        .transactions
        .retain(|tx| !tx.inputs.contains(&treasury));
    solve(chain, &mut block, seed, pow);
    chain.add_block(block, pow).unwrap();
}

fn coinbase_op(height: u64) -> OutPoint {
    OutPoint {
        height,
        tx_index: 0,
        out_index: 0,
    }
}

/// Mine a block whose transactions are the template's plus `extra`, with the coinbase fixed up.
fn mine_with(
    chain: &mut ChainState,
    m: &Miner,
    extra: Vec<Transaction>,
    pow: &mut RandomXEngine,
) -> Block {
    let (mut block, seed, height) = template(chain, ADDR_VERSION_SQISIGN_L1, m.addr);
    block.transactions.extend(extra);
    let mut fees = 0;
    for tx in &block.transactions[1..] {
        let inp: u64 = tx
            .inputs
            .iter()
            .map(|op| chain.get_utxo(op).unwrap().output.amount)
            .sum();
        fees += inp - tx.outputs.iter().map(|o| o.amount).sum::<u64>();
    }
    block.transactions[0] =
        Transaction::new_coinbase(height, m.addr, scruple::params::BLOCK_REWARD + fees);
    solve(chain, &mut block, seed, pow);
    block
}

#[test]
fn drivechain_full_lifecycle_on_devnet() {
    let params = devnet();
    assert_eq!(
        (params.drivechain_period, params.drivechain_threshold),
        (20, 10)
    );
    let mut pow = RandomXEngine::new();
    let mut chain = ChainState::new_in_memory(params);
    let m = miner();

    // Heights 1..=3: plain blocks; drivechain is active with no treasury yet.
    for _ in 0..3 {
        mine(&mut chain, &m, &mut pow);
    }
    let st = chain.drivechain_state();
    assert!(
        st.is_none(),
        "no drivechain state until the treasury is funded"
    );

    // Height 4: bootstrap the treasury with a normal relayed tx paying the initial state address.
    let bootstrap = initial_state().treasury_address();
    let tx = spend(
        &chain,
        &m,
        coinbase_op(1),
        vec![Output::new_v2(bootstrap, 10_000)],
        5_000,
    );
    chain.add_to_mempool(tx).unwrap();
    mine(&mut chain, &m, &mut pow);
    let st = chain.drivechain_state().unwrap();
    let treasury = st.treasury.expect("treasury bootstrapped");
    assert_eq!(
        logged(&mut chain),
        (String::new(), vec!["treasury created".to_string()])
    );
    assert_eq!(treasury.height, 4);
    assert_eq!(chain.get_utxo(&treasury).unwrap().output.amount, 10_000);

    // Height 5: deposit 1 XSL into slot 2 (a coinbase paid straight to the deposit address).
    let depo = TaggedKey::Deposit {
        slot: 2,
        dest: [0xd5; 32],
    };
    chain.drivechain_register(depo.output(None));
    mine_to(
        &mut chain,
        ADDR_VERSION_MULTISIG_SQISIGN_L1,
        depo.address(),
        &mut pow,
    );

    // Height 6: propose paying 0.4 XSL from slot 2 to `receiver`, funded with a 200k-grain output.
    let receiver = Output::new_v1([0xee; 32], 40_000_000);
    let cand = TaggedKey::Withdraw {
        slot: 2,
        receiver: receiver.clone(),
    };
    chain.drivechain_register(cand.output(None));
    let tx = spend(
        &chain,
        &m,
        coinbase_op(2),
        vec![Output::new_v2(cand.address(), 200_000)],
        5_000,
    );
    chain.add_to_mempool(tx).unwrap();
    mine(&mut chain, &m, &mut pow);
    // The proposal output is sitting in the UTXO set; nothing else moved the treasury yet.
    assert_eq!(chain.drivechain_state().unwrap().treasury, Some(treasury));

    // Height 7: deposit (coinbase@5) matures and the proposal (height 6) is confirmed:
    // both included.
    set_vote(2, up(&receiver));
    mine(&mut chain, &m, &mut pow);
    let st = chain.drivechain_state().unwrap();
    let id = hex::encode(single(&receiver).id());
    let (votes, events) = logged(&mut chain);
    assert_eq!(votes, format!("2:up:{}..(1/10)", &id[..12]));
    let dest = "d5".repeat(32);
    assert_eq!(
        events[0],
        format!("deposit: slot=2 amount=100000000 dest={dest}")
    );
    assert!(events[1].starts_with(&format!(
        "peg-out proposal included: slot=2 bundle={id} total=40000000 pays="
    )));
    assert_eq!(events.len(), 2);
    // The deposit plus the proposal's bond.
    assert_eq!(st.slots[2].balance, 100_000_000 + 200_000);
    let c = &st.slots[2].candidates[0];
    assert_eq!(c.bundle, single(&receiver));
    assert_eq!(
        c.votes, 1,
        "proposal counts as the first vote; votes apply before it"
    );
    let treasury_utxo = chain.get_utxo(&st.treasury.unwrap()).unwrap();
    assert_eq!(treasury_utxo.output.amount, 10_000 + 100_000_000 + 200_000);
    assert_eq!(treasury_utxo.output.addr_hash, st.treasury_address());

    // Spending a candidate output outside the treasury tx is rejected by the mempool...
    let cand_op = chain.utxos_for_addresses(&[cand.address()]);
    assert!(cand_op.is_empty(), "included");

    // Heights 8..=16: upvote every block up to the threshold.
    while chain.height() < 16 {
        mine(&mut chain, &m, &mut pow);
    }
    let st = chain.drivechain_state().unwrap();
    assert_eq!(st.slots[2].candidates[0].votes, 1 + 9);
    assert!(chain.utxos_for_addresses(&[receiver.addr_hash]).is_empty());

    assert_eq!(
        logged(&mut chain),
        (format!("2:up:{}..(10/10)", &id[..12]), vec![])
    );

    // Height 17: the peg-out is approved at once, and must be paid by the treasury tx.
    mine(&mut chain, &m, &mut pow);
    let (votes, events) = logged(&mut chain);
    assert_eq!((votes.as_str(), events.len()), ("", 1));
    assert!(events[0].starts_with(&format!("peg-out paid: slot=2 bundle={id} ")));
    let st = chain.drivechain_state().unwrap();
    assert!(st.slots[2].candidates.is_empty());
    assert_eq!(st.slots[2].balance, 60_200_000);
    let paid = chain.utxos_for_addresses(&[receiver.addr_hash]);
    assert_eq!(paid.len(), 1);
    assert_eq!(paid[0].1.output, receiver);
    let treasury_utxo = chain.get_utxo(&st.treasury.unwrap()).unwrap();
    assert_eq!(treasury_utxo.output.amount, 10_000 + 60_200_000);

    let blocks = history(&chain);
    assert!(blocks[4].treasury_created);
    assert_eq!(
        event_list(&chain),
        [
            (7, 2, "deposit"),
            (7, 2, "proposed"),
            (17, 2, "approved"),
            (17, 2, "paid"),
        ]
    );
    let paid = &blocks[17].events[1];
    let tx = chain.get_block_by_height(17).unwrap().transactions[1].txid();
    assert_eq!(paid.txid, Some(tx));
    assert_eq!(blocks[17].events[0].txid, None);
    assert_eq!(
        blocks[17].totals[2],
        SlotTotals {
            balance: 60_200_000,
            deposits: 1,
            deposited: 100_000_000,
            proposals: 1,
            bonds: 200_000,
            payouts: 1,
            paid: 40_000_000,
            bonds_returned: 0,
            dropped: 0,
        }
    );
    for (h, block) in (7u32..).zip(&blocks[7..17]) {
        let v = &block.votes[..];
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].cast, Cast::Up(single(&receiver).id()));
        assert_eq!(v[0].tally, [(single(&receiver).id(), h - 6)]);
    }
    assert!(blocks[17].votes.is_empty());
}

#[test]
fn drivechain_invalid_treasury_movements_and_zero_vote_candidates() {
    let params = devnet();
    let mut pow = RandomXEngine::new();
    let mut chain = ChainState::new_in_memory(params);
    let m = miner();
    for _ in 0..3 {
        mine(&mut chain, &m, &mut pow);
    }
    let bootstrap = initial_state().treasury_address();
    let tx = spend(
        &chain,
        &m,
        coinbase_op(1),
        vec![Output::new_v2(bootstrap, 10_000)],
        5_000,
    );
    chain.add_to_mempool(tx).unwrap();
    mine(&mut chain, &m, &mut pow); // h4

    // Proposal funded at h5, included at h6.
    let cand = TaggedKey::Withdraw {
        slot: 0,
        receiver: Output::new_v1([0xab; 32], 1_000),
    };
    let tx = spend(
        &chain,
        &m,
        coinbase_op(2),
        vec![Output::new_v2(cand.address(), 200_000)],
        5_000,
    );
    chain.add_to_mempool(tx).unwrap();
    mine(&mut chain, &m, &mut pow); // h5
    let cand_op = chain.utxos_for_addresses(&[cand.address()])[0].0;

    // A block spending the candidate output outside the treasury tx is consensus-invalid.
    let utxo = chain.get_utxo(&cand_op).unwrap();
    let mut thief = Transaction {
        coinbase_height: None,
        inputs: vec![cand_op],
        outputs: vec![Output::new_v1(m.addr, utxo.output.amount)],
        auth: Vec::new(),
    };
    thief.auth = vec![cand.sign_auth(&thief.sighash(&[utxo])).unwrap()];
    let bad = mine_with(&mut chain, &m, vec![thief.clone()], &mut pow);
    match chain.add_block(bad, &mut pow) {
        Err(ChainError::InvalidTx(e)) => assert!(e.contains("outside the treasury tx"), "{e}"),
        other => panic!("expected drivechain rejection, got {other:?}"),
    }
    assert!(chain.add_to_mempool(thief).is_err());

    let TaggedKey::Withdraw { receiver, .. } = &cand else {
        unreachable!()
    };
    chain.drivechain_register(cand.output(None));
    set_vote(0, up(receiver));
    mine(&mut chain, &m, &mut pow); // h6: included, votes = 1
    set_vote(0, LocalVote::Abstain);
    let st = chain.drivechain_state().unwrap();
    assert_eq!(st.slots[0].candidates[0].votes, 1);

    // Treasury movements that don't commit to a valid next state make the block invalid, and
    // none of them is accepted by the mempool.
    let treasury_op = st.treasury.unwrap();
    let treasury_utxo = chain.get_utxo(&treasury_op).unwrap();
    let mut theft = Transaction {
        coinbase_height: None,
        inputs: vec![treasury_op],
        outputs: vec![Output::new_v1(m.addr, treasury_utxo.output.amount)],
        auth: Vec::new(),
    };
    theft.auth = vec![st
        .committed_key()
        .sign_auth(&theft.sighash(&[treasury_utxo]))
        .unwrap()];
    match chain.add_to_mempool(theft.clone()) {
        Err(ChainError::InvalidTx(e)) => assert!(e.contains("drivechain"), "{e}"),
        other => panic!("expected mempool rejection, got {other:?}"),
    }
    let bad = mine_with(&mut chain, &m, vec![theft], &mut pow);
    match chain.add_block(bad, &mut pow) {
        Err(ChainError::InvalidTx(e)) => assert!(e.contains("new treasury must be"), "{e}"),
        other => panic!("expected treasury theft rejection, got {other:?}"),
    }

    set_vote(0, up(receiver));
    let corrupt_template = |chain: &mut ChainState,
                            pow: &mut RandomXEngine,
                            f: &dyn Fn(&mut Output)|
     -> Result<(u64, bool), ChainError> {
        let (mut block, seed, _) = template(chain, ADDR_VERSION_SQISIGN_L1, m.addr);
        let ttx = &mut block.transactions[1];
        assert!(ttx.inputs.contains(&treasury_op));
        f(ttx
            .outputs
            .iter_mut()
            .find(|o| o.addr_version == ADDR_VERSION_MULTISIG_SQISIGN_L1)
            .unwrap());
        assert!(chain.add_to_mempool(ttx.clone()).is_err());
        solve(chain, &mut block, seed, pow);
        chain.add_block(block, pow)
    };
    // Committing to a state no vote combination produces.
    match corrupt_template(&mut chain, &mut pow, &|o| o.addr_hash = [0x77; 32]) {
        Err(ChainError::InvalidTx(e)) => assert!(e.contains("no vote combination"), "{e}"),
        other => panic!("expected vote-grind rejection, got {other:?}"),
    }
    // Skimming one grain off the treasury.
    match corrupt_template(&mut chain, &mut pow, &|o| o.amount -= 1) {
        Err(ChainError::InvalidTx(e)) => assert!(e.contains("new treasury must be"), "{e}"),
        other => panic!("expected treasury amount rejection, got {other:?}"),
    }

    // Downvotes floor the candidate at 0; it keeps its place until it is KICK_AGE blocks old.
    set_vote(0, LocalVote::Down);
    mine(&mut chain, &m, &mut pow); // h7: 1 -> 0
    mine(&mut chain, &m, &mut pow); // h8: stays 0
    let st = chain.drivechain_state().unwrap();
    assert_eq!(st.slots[0].candidates[0].votes, 0);

    // Two more proposals for the slot are included next to it, each in a block that upvotes it.
    let rival_receiver = Output::new_v1([0xcd; 32], 2_000);
    let rival = TaggedKey::Withdraw {
        slot: 0,
        receiver: rival_receiver.clone(),
    };
    let filler_receiver = Output::new_v1([0xce; 32], 2_500);
    let filler = TaggedKey::Withdraw {
        slot: 0,
        receiver: filler_receiver.clone(),
    };
    chain.drivechain_register(rival.output(None));
    chain.drivechain_register(filler.output(None));
    let tx = spend(
        &chain,
        &m,
        coinbase_op(3),
        vec![
            Output::new_v2(rival.address(), 200_000),
            Output::new_v2(filler.address(), 200_000),
        ],
        5_000,
    );
    chain.add_to_mempool(tx).unwrap();
    mine(&mut chain, &m, &mut pow); // h9: funded
    set_vote(0, up(&rival_receiver));
    mine(&mut chain, &m, &mut pow); // h10: only the rival is included
    let st = chain.drivechain_state().unwrap();
    let votes: Vec<(u32, u64)> = st.slots[0]
        .candidates
        .iter()
        .map(|c| (c.votes, c.height))
        .collect();
    assert_eq!(votes, [(0, 6), (1, 10)]);

    // A fourth one waits while the slot is full, and is not included with less than the bond.
    let last_receiver = Output::new_v1([0xef; 32], 3_000);
    let third = TaggedKey::Withdraw {
        slot: 0,
        receiver: last_receiver.clone(),
    };
    let cheap = TaggedKey::Withdraw {
        slot: 1,
        receiver: last_receiver.clone(),
    };
    chain.drivechain_register(third.output(None));
    chain.drivechain_register(cheap.output(None));
    let tx = spend(
        &chain,
        &m,
        coinbase_op(4),
        vec![
            Output::new_v2(third.address(), 200_000),
            Output::new_v2(cheap.address(), 9_999),
        ],
        5_000,
    );
    chain.add_to_mempool(tx).unwrap();
    set_vote(0, up(&filler_receiver));
    mine(&mut chain, &m, &mut pow); // h11: funded, and the filler included
    set_vote(0, up(&last_receiver));
    set_vote(1, up(&last_receiver));
    mine(&mut chain, &m, &mut pow); // h12: upvoted, but no room or not enough bond
    let st = chain.drivechain_state().unwrap();
    let votes: Vec<(u32, u64)> = st.slots[0]
        .candidates
        .iter()
        .map(|c| (c.votes, c.height))
        .collect();
    // Including the filler downvoted the rival; failing to include the last one did nothing.
    assert_eq!(votes, [(0, 6), (0, 10), (1, 11)]);
    set_vote(0, up(&rival_receiver));
    while chain.height() < 15 {
        mine(&mut chain, &m, &mut pow);
    }
    let st = chain.drivechain_state().unwrap();
    assert_eq!(st.slots[0].candidates.len(), 3);
    assert_eq!(chain.utxos_for_addresses(&[third.address()]).len(), 1);

    // h16: the first candidate is at 0 and 10 blocks old, so it is kicked and the fourth takes
    // its place in the same block. Upvoting the rival kept the others at 0.
    set_vote(0, up(&last_receiver));
    mine(&mut chain, &m, &mut pow);
    let st = chain.drivechain_state().unwrap();
    let mut live: Vec<(u64, u32)> = st.slots[0]
        .candidates
        .iter()
        .map(|c| (c.bundle.total(), c.votes))
        .collect();
    live.sort();
    assert_eq!(live, [(2_000, 3 - 1), (2_500, 0), (3_000, 1)]);
    assert!(st.slots[1].candidates.is_empty());
    assert_eq!(chain.utxos_for_addresses(&[cheap.address()]).len(), 1);
    // Every included bond went to slot 0.
    assert_eq!(st.slots[0].balance, 4 * 200_000);
}

#[test]
fn drivechain_state_follows_reorgs() {
    let params = devnet();
    let mut pow = RandomXEngine::new();
    let mut a = ChainState::new_in_memory(params);
    let mut b = ChainState::new_in_memory(params);
    let m = miner();
    let depo = TaggedKey::Deposit {
        slot: 1,
        dest: [0x42; 32],
    };

    // Shared history: h1..h3 plain, h4 bootstrap, h5 deposit coinbase, h6 plain.
    for _ in 0..3 {
        mine(&mut a, &m, &mut pow);
    }
    let bootstrap = initial_state().treasury_address();
    let tx = spend(
        &a,
        &m,
        coinbase_op(1),
        vec![Output::new_v2(bootstrap, 10_000)],
        5_000,
    );
    a.add_to_mempool(tx).unwrap();
    mine(&mut a, &m, &mut pow);
    mine_to(
        &mut a,
        ADDR_VERSION_MULTISIG_SQISIGN_L1,
        depo.address(),
        &mut pow,
    );
    mine(&mut a, &m, &mut pow);
    for h in 1..=6 {
        b.add_block(a.get_block_by_height(h).unwrap(), &mut pow)
            .unwrap();
    }
    let treasury_h4 = a.drivechain_state().unwrap().treasury.unwrap();

    // `a` includes the deposit at h7; `b` ignores it and builds a longer branch.
    a.drivechain_register(depo.output(None));
    mine(&mut a, &m, &mut pow);
    assert_eq!(a.drivechain_state().unwrap().slots[1].balance, 100_000_000);
    assert_eq!(event_list(&a), [(7, 1, "deposit")]);
    let lost = a.tip_hash();
    mine(&mut b, &m, &mut pow);
    mine(&mut b, &m, &mut pow);

    for h in 7..=8 {
        a.add_block(b.get_block_by_height(h).unwrap(), &mut pow)
            .unwrap();
        // The side block reports nothing until the reorg connects it.
        let heights: Vec<u64> = a.take_block_reports().iter().map(|r| r.height).collect();
        assert_eq!(heights, if h == 7 { vec![] } else { vec![7, 8] });
    }
    assert_eq!(a.tip_hash(), b.tip_hash());
    let st = a.drivechain_state().unwrap();
    assert_eq!(st, b.drivechain_state().unwrap());
    assert_eq!(st.slots[1].balance, 0);
    assert_eq!(st.treasury, Some(treasury_h4));
    // The history forgets the losing branch.
    assert_eq!(event_list(&a), []);
    assert_eq!(history(&a), history(&b));
    assert_eq!(a.active_height_of(&lost), None);

    // The deposit output is unspent again on the winning branch and gets included next block.
    mine(&mut a, &m, &mut pow);
    assert_eq!(a.drivechain_state().unwrap().slots[1].balance, 100_000_000);
    assert_eq!(event_list(&a), [(9, 1, "deposit")]);
}

#[test]
fn drivechain_announcements_let_any_miner_include_outputs() {
    let params = devnet();
    let mut pow = RandomXEngine::new();
    let mut chain = ChainState::new_in_memory(params);
    let m = miner();
    for _ in 0..3 {
        mine(&mut chain, &m, &mut pow);
    }
    let bootstrap = initial_state().treasury_address();
    let tx = spend(
        &chain,
        &m,
        coinbase_op(1),
        vec![Output::new_v2(bootstrap, 10_000)],
        5_000,
    );
    chain.add_to_mempool(tx).unwrap();
    mine(&mut chain, &m, &mut pow); // h4

    // Fund a proposal and a deposit; this node's miner was never told their fake keys.
    let receiver = Output::new_v1([0xab; 32], 1_000);
    let cand = TaggedKey::Withdraw {
        slot: 1,
        receiver: receiver.clone(),
    };
    let depo = TaggedKey::Deposit {
        slot: 3,
        dest: [0xd3; 32],
    };
    let tx = spend(
        &chain,
        &m,
        coinbase_op(2),
        vec![
            Output::new_v2(cand.address(), 200_000),
            Output::new_v2(depo.address(), 1_000_000),
        ],
        5_000,
    );
    chain.add_to_mempool(tx).unwrap();
    mine(&mut chain, &m, &mut pow); // h5
    mine(&mut chain, &m, &mut pow); // h6: nothing included without the keys
    assert_eq!(
        chain
            .utxos_for_addresses(&[cand.address(), depo.address()])
            .len(),
        2
    );

    // Paying plain `K` is invalid outside announcements, in the mempool and in blocks.
    let k_addr = address_hash_from_pubkey(&scruple::drivechain::treasury_key().0);
    let to_k = spend(
        &chain,
        &m,
        coinbase_op(3),
        vec![Output::new_v1(k_addr, 10_000)],
        5_000,
    );
    assert!(chain.add_to_mempool(to_k.clone()).is_err());
    let bad = mine_with(&mut chain, &m, vec![to_k], &mut pow);
    match chain.add_block(bad, &mut pow) {
        Err(ChainError::InvalidTx(e)) => assert!(e.contains("plain treasury key"), "{e}"),
        other => panic!("expected plain-K rejection, got {other:?}"),
    }

    // The announcement spends both tagged outputs to plain `K`, revealing their keys.
    let inputs: Vec<_> = chain
        .utxos_for_addresses(&[cand.address(), depo.address()])
        .into_iter()
        .map(|(op, u)| {
            let k = if u.output.addr_hash == cand.address() {
                cand.clone()
            } else {
                depo.clone()
            };
            (op, u, k.output(None))
        })
        .collect();
    let ann = scruple::drivechain::build_announcement(&inputs).unwrap();
    let mut keys: Vec<TaggedKey> = scruple::drivechain::announced_keys(&ann)
        .unwrap()
        .iter()
        .flat_map(|o| o.keys().to_vec())
        .collect();
    keys.sort_by_key(|k| k.to_key());
    let mut expected = vec![cand.clone(), depo.clone()];
    expected.sort_by_key(|k| k.to_key());
    assert_eq!(keys, expected);

    // It is consensus-invalid in a block...
    let bad = mine_with(&mut chain, &m, vec![ann.clone()], &mut pow);
    match chain.add_block(bad, &mut pow) {
        Err(ChainError::InvalidTx(e)) => assert!(e.contains("drivechain"), "{e}"),
        other => panic!("expected drivechain rejection, got {other:?}"),
    }

    // ...but relayed by the mempool, and the miner replaces it with its treasury tx.
    chain.add_to_mempool(ann.clone()).unwrap();
    let (block, _, _) = template(&chain, ADDR_VERSION_SQISIGN_L1, m.addr);
    assert!(!block.transactions.contains(&ann));
    mine(&mut chain, &m, &mut pow); // h7
    let st = chain.drivechain_state().unwrap();
    assert_eq!(st.slots[3].balance, 1_000_000);
    assert!(chain.utxos_for_addresses(&[depo.address()]).is_empty());
    assert!(
        !chain.mempool_contains(&ann.txid()),
        "conflicting announcement evicted"
    );
    // The deposit was included without a vote, but not the proposal.
    assert!(st.slots[1].candidates.is_empty());

    // Announced on its own, the proposal waits until a miner upvotes that very bundle.
    let inputs: Vec<_> = chain
        .utxos_for_addresses(&[cand.address()])
        .into_iter()
        .map(|(op, u)| (op, u, cand.output(None)))
        .collect();
    assert_eq!(inputs.len(), 1);
    let ann = scruple::drivechain::build_announcement(&inputs).unwrap();
    chain.add_to_mempool(ann.clone()).unwrap();
    let other = Output::new_v1([0xab; 32], 1_001);
    for vote in [LocalVote::Abstain, LocalVote::Down, up(&other)] {
        set_vote(1, vote);
        mine(&mut chain, &m, &mut pow); // h8..=h10
        assert!(chain.drivechain_state().unwrap().slots[1]
            .candidates
            .is_empty());
        assert!(chain.mempool_contains(&ann.txid()));
    }
    set_vote(1, up(&receiver));
    mine(&mut chain, &m, &mut pow); // h11
    let st = chain.drivechain_state().unwrap();
    assert_eq!(st.slots[1].candidates[0].bundle, single(&receiver));
    assert_eq!(st.slots[1].candidates[0].votes, 1);
    assert_eq!(st.slots[1].balance, 200_000);
    assert!(chain.utxos_for_addresses(&[cand.address()]).is_empty());
    assert!(!chain.mempool_contains(&ann.txid()));
}

#[test]
fn drivechain_refund_path_lets_the_creator_take_back_outputs_not_yet_included() {
    use scruple::drivechain::{build_announcement, build_refund};
    let params = devnet();
    let mut pow = RandomXEngine::new();
    let mut chain = ChainState::new_in_memory(params);
    let m = miner();
    for _ in 0..3 {
        mine(&mut chain, &m, &mut pow);
    }
    let bootstrap = initial_state().treasury_address();
    let tx = spend(
        &chain,
        &m,
        coinbase_op(1),
        vec![Output::new_v2(bootstrap, 10_000)],
        5_000,
    );
    chain.add_to_mempool(tx).unwrap();
    mine(&mut chain, &m, &mut pow); // h4

    // Two proposals paying `1-of-3 {K, DC_W, P}` for the creator's key `P`.
    let (p_pk, p_sk) = generate_keypair_from_seed([0x22; 32]);
    let secrets = vec![(p_pk, p_sk)];
    let refunded = TaggedKey::Withdraw {
        slot: 0,
        receiver: Output::new_v1([0xa1; 32], 1_000),
    }
    .output(Some(p_pk));
    let kept = TaggedKey::Withdraw {
        slot: 1,
        receiver: Output::new_v1([0xa2; 32], 1_000),
    }
    .output(Some(p_pk));
    let tx = spend(
        &chain,
        &m,
        coinbase_op(2),
        vec![
            Output::new_v2(refunded.address(), 200_000),
            Output::new_v2(kept.address(), 200_000),
        ],
        5_000,
    );
    chain.add_to_mempool(tx).unwrap();
    mine(&mut chain, &m, &mut pow); // h5
    let utxo_of = |chain: &ChainState, o: &scruple::drivechain::TaggedOutput| {
        let (op, u) = chain.utxos_for_addresses(&[o.address()]).remove(0);
        (op, u, o.clone())
    };

    // Signing with `K` still only works inside the treasury tx.
    let (op, u, _) = utxo_of(&chain, &refunded);
    let mut thief = Transaction {
        coinbase_height: None,
        inputs: vec![op],
        outputs: vec![Output::new_v1(m.addr, u.output.amount)],
        auth: Vec::new(),
    };
    thief.auth = vec![refunded.sign_auth(&thief.sighash(&[u])).unwrap()];
    assert!(chain.add_to_mempool(thief.clone()).is_err());
    let bad = mine_with(&mut chain, &m, vec![thief], &mut pow);
    match chain.add_block(bad, &mut pow) {
        Err(ChainError::InvalidTx(e)) => assert!(e.contains("outside the treasury tx"), "{e}"),
        other => panic!("expected drivechain rejection, got {other:?}"),
    }

    // The creator's refund is relayed, and a miner that would include the output leaves it alone.
    chain.drivechain_register(refunded.clone());
    let dest = Output::new_v1([0xde; 32], 0);
    let refund = build_refund(&[utxo_of(&chain, &refunded)], &secrets, dest.clone(), 1).unwrap();
    chain.add_to_mempool(refund).unwrap();

    // The other proposal is announced and included as usual, with its refund key.
    let ann = build_announcement(&[utxo_of(&chain, &kept)]).unwrap();
    chain.add_to_mempool(ann).unwrap();
    set_vote(0, up(&Output::new_v1([0xa1; 32], 1_000)));
    set_vote(1, up(&Output::new_v1([0xa2; 32], 1_000)));
    mine(&mut chain, &m, &mut pow); // h6

    let st = chain.drivechain_state().unwrap();
    assert!(st.slots[0].candidates.is_empty());
    assert_eq!(st.slots[1].candidates.len(), 1);
    assert_eq!(st.slots[1].balance, 200_000);
    assert!(chain
        .utxos_for_addresses(&[refunded.address(), kept.address()])
        .is_empty());
    let paid = chain.utxos_for_addresses(&[dest.addr_hash]);
    assert_eq!(paid.len(), 1);
    assert!(paid[0].1.output.amount > 18_000);
    let got = &history(&chain)[6].events;
    let refund = got.iter().find(|e| e.slot == 0).unwrap();
    assert_eq!(
        refund.kind,
        EventKind::Refunded {
            what: Refunded::Proposal(refunded.bundle().unwrap()),
            amount: 200_000,
            outpoint: op,
        }
    );
    assert_eq!(event_list(&chain).len(), 2);
}

#[test]
fn drivechain_state_survives_a_restart() {
    let params = devnet();
    let dir = std::env::temp_dir().join(format!(
        "scruple_dc_restart_{}_{}",
        std::process::id(),
        now_unix_secs()
    ));
    let m = miner();
    let mut pow = RandomXEngine::new();
    let receiver = Output::new_v1([0xee; 32], 1_000);
    let cand = TaggedKey::Withdraw {
        slot: 4,
        receiver: receiver.clone(),
    };
    let before = {
        let mut chain = ChainState::open(params, &dir, &mut pow).unwrap();
        for _ in 0..3 {
            mine(&mut chain, &m, &mut pow);
        }
        let bootstrap = initial_state().treasury_address();
        let tx = spend(
            &chain,
            &m,
            coinbase_op(1),
            vec![
                Output::new_v2(bootstrap, 10_000),
                Output::new_v2(cand.address(), 200_000),
            ],
            5_000,
        );
        chain.add_to_mempool(tx).unwrap();
        mine(&mut chain, &m, &mut pow); // h4: treasury and proposal funded
        chain.drivechain_register(cand.output(None));
        set_vote(4, up(&receiver));
        mine(&mut chain, &m, &mut pow); // h5: included
        mine(&mut chain, &m, &mut pow); // h6: upvoted
        chain.drivechain_state().unwrap()
    };
    assert_eq!(before.slots[4].candidates[0].votes, 2);

    // Reopened from disk, the node has the same state and keeps applying votes on top of it.
    let mut chain = ChainState::open(params, &dir, &mut pow).unwrap();
    assert_eq!(chain.drivechain_state().unwrap(), before);
    assert_eq!(event_list(&chain), [(5, 4, "proposed")]);
    set_vote(4, up(&receiver));
    mine(&mut chain, &m, &mut pow);
    assert_eq!(
        chain.drivechain_state().unwrap().slots[4].candidates[0].votes,
        3
    );
    drop(chain);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Bootstrap the treasury (h4) and, from `first` on, have a 0.4 XSL peg-out from slot 2 voted up
/// to the threshold at h16, so that h17 approves it. Returns its receiver.
fn approved_peg_out(chain: &mut ChainState, m: &Miner, pow: &mut RandomXEngine) -> Output {
    for _ in 0..3 {
        mine(chain, m, pow);
    }
    let bootstrap = initial_state().treasury_address();
    let tx = spend(
        chain,
        m,
        coinbase_op(1),
        vec![Output::new_v2(bootstrap, 10_000)],
        5_000,
    );
    chain.add_to_mempool(tx).unwrap();
    mine(chain, m, pow); // h4
    let depo = TaggedKey::Deposit {
        slot: 2,
        dest: [0xd5; 32],
    };
    chain.drivechain_register(depo.output(None));
    mine_to(chain, ADDR_VERSION_MULTISIG_SQISIGN_L1, depo.address(), pow); // h5
    let receiver = Output::new_v1([0xee; 32], 40_000_000);
    let cand = TaggedKey::Withdraw {
        slot: 2,
        receiver: receiver.clone(),
    };
    chain.drivechain_register(cand.output(None));
    let tx = spend(
        chain,
        m,
        coinbase_op(2),
        vec![Output::new_v2(cand.address(), 200_000)],
        5_000,
    );
    chain.add_to_mempool(tx).unwrap();
    mine(chain, m, pow); // h6
    set_vote(2, up(&receiver));
    while chain.height() < 16 {
        mine(chain, m, pow);
    }
    set_vote(2, LocalVote::Abstain);
    assert_eq!(
        chain.drivechain_state().unwrap().slots[2].candidates[0].votes,
        10
    );
    receiver
}

/// A named change to a treasury tx's outputs.
type Tamper<'a> = (&'a str, &'a dyn Fn(&mut Vec<Output>));

#[test]
fn peg_outs_are_approved_at_the_threshold_even_without_a_treasury_tx() {
    let mut pow = RandomXEngine::new();
    let mut chain = ChainState::new_in_memory(devnet());
    let m = miner();
    let receiver = approved_peg_out(&mut chain, &m, &mut pow);
    let treasury = chain.drivechain_state().unwrap().treasury.unwrap();

    // h17 doesn't move the treasury, yet the winner is approved and owed: its amount leaves the
    // slot balance and it is no longer a candidate.
    mine_skipping_treasury(&mut chain, &m, &mut pow);
    let (_, events) = logged(&mut chain);
    assert_eq!(events.len(), 1);
    assert!(events[0].starts_with("peg-out approved, to be paid by the next treasury tx: slot=2"));
    let st = chain.drivechain_state().unwrap();
    assert_eq!(st.treasury, Some(treasury));
    assert!(st.slots[2].candidates.is_empty());
    assert_eq!(
        st.owed,
        vec![Owed {
            slot: 2,
            bundle: single(&receiver),
            bond: None,
        }]
    );
    assert_eq!(st.slots[2].balance, 100_200_000 - 40_000_000);
    assert!(chain.utxos_for_addresses(&[receiver.addr_hash]).is_empty());

    // A treasury tx must pay what is owed, exactly.
    let tampered =
        |chain: &mut ChainState, pow: &mut RandomXEngine, f: &dyn Fn(&mut Vec<Output>)| {
            let (mut block, seed, _) = template(chain, ADDR_VERSION_SQISIGN_L1, m.addr);
            let ttx = block
                .transactions
                .iter_mut()
                .find(|tx| tx.inputs.contains(&treasury))
                .expect("the template pays what is owed");
            assert!(ttx.outputs.contains(&receiver));
            f(&mut ttx.outputs);
            ttx.outputs.sort();
            solve(chain, &mut block, seed, pow);
            chain.add_block(block, pow)
        };
    let treasury_out = |outs: &mut Vec<Output>| -> usize {
        outs.iter()
            .position(|o| o.addr_version == ADDR_VERSION_MULTISIG_SQISIGN_L1)
            .unwrap()
    };
    let cases: [Tamper; 3] = [
        ("keep it in the treasury", &|outs| {
            outs.retain(|o| *o != receiver);
            let t = treasury_out(outs);
            outs[t].amount += receiver.amount;
        }),
        ("underpay it", &|outs| {
            let p = outs.iter().position(|o| *o == receiver).unwrap();
            outs[p].amount -= 1;
            let t = treasury_out(outs);
            outs[t].amount += 1;
        }),
        ("redirect it", &|outs| {
            let p = outs.iter().position(|o| *o == receiver).unwrap();
            outs[p].addr_hash = [0x99; 32];
        }),
    ];
    for (what, f) in cases {
        match tampered(&mut chain, &mut pow, f) {
            Err(ChainError::InvalidTx(e)) => assert!(e.contains("not paid"), "{what}: {e}"),
            other => panic!("{what}: expected rejection, got {other:?}"),
        }
    }

    // Stalling longer changes nothing: the debt waits for the next treasury tx, which pays it.
    for _ in 0..6 {
        mine_skipping_treasury(&mut chain, &m, &mut pow);
        assert!(logged(&mut chain).1.is_empty(), "only logged once");
    }
    assert_eq!(chain.drivechain_state().unwrap().owed.len(), 1);
    mine(&mut chain, &m, &mut pow); // h24
    assert!(logged(&mut chain).1[0].starts_with("peg-out paid: slot=2"));
    let st = chain.drivechain_state().unwrap();
    assert!(st.owed.is_empty());
    assert_eq!(st.slots[2].balance, 60_200_000);
    let paid = chain.utxos_for_addresses(&[receiver.addr_hash]);
    assert_eq!(paid.len(), 1);
    assert_eq!(paid[0].1.output, receiver);
    let treasury_utxo = chain.get_utxo(&st.treasury.unwrap()).unwrap();
    assert_eq!(treasury_utxo.output.amount, 10_000 + 60_200_000);
    assert_eq!(treasury_utxo.output.addr_hash, st.treasury_address());
    assert_eq!(
        event_list(&chain)[2..],
        [(17, 2, "approved"), (24, 2, "paid")]
    );
}

#[test]
fn stale_candidates_are_kicked_without_a_treasury_tx() {
    let mut pow = RandomXEngine::new();
    let mut chain = ChainState::new_in_memory(devnet());
    let m = miner();
    for _ in 0..3 {
        mine(&mut chain, &m, &mut pow);
    }
    let bootstrap = initial_state().treasury_address();
    let tx = spend(
        &chain,
        &m,
        coinbase_op(1),
        vec![Output::new_v2(bootstrap, 10_000)],
        5_000,
    );
    chain.add_to_mempool(tx).unwrap();
    mine(&mut chain, &m, &mut pow); // h4
    let receiver = Output::new_v1([0xab; 32], 15_000);
    let cand = TaggedKey::Withdraw {
        slot: 0,
        receiver: receiver.clone(),
    };
    chain.drivechain_register(cand.output(None));
    let tx = spend(
        &chain,
        &m,
        coinbase_op(2),
        vec![Output::new_v2(cand.address(), 150_000)],
        5_000,
    );
    chain.add_to_mempool(tx).unwrap();
    mine(&mut chain, &m, &mut pow); // h5: funded
    set_vote(0, up(&receiver));
    mine(&mut chain, &m, &mut pow); // h6: included with 1 vote
    set_vote(0, LocalVote::Down);
    mine(&mut chain, &m, &mut pow); // h7: down to 0
    set_vote(0, LocalVote::Abstain);
    let st = chain.drivechain_state().unwrap();
    assert_eq!(st.slots[0].candidates[0].votes, 0);
    let treasury = st.treasury;

    // Nothing to vote or include: these blocks carry no treasury tx, yet the candidate is dropped
    // at height 6 + KICK_AGE all the same.
    while chain.height() < 15 {
        mine(&mut chain, &m, &mut pow);
    }
    let st = chain.drivechain_state().unwrap();
    assert_eq!(st.treasury, treasury, "no treasury tx so far");
    assert_eq!(st.slots[0].candidates.len(), 1, "15 < 6 + KICK_AGE");
    mine(&mut chain, &m, &mut pow); // h16
    let st = chain.drivechain_state().unwrap();
    assert_eq!(st.treasury, treasury, "still no treasury tx");
    assert!(st.slots[0].candidates.is_empty());
    assert_eq!(st.slots[0].balance, 150_000, "the bond stays in the slot");
    assert_eq!(event_list(&chain), [(6, 0, "proposed"), (16, 0, "dropped")]);
    assert_eq!(history(&chain)[7].votes[0].cast, Cast::Down);
    assert_eq!(history(&chain)[8].votes[0].cast, Cast::Abstain);
}

#[test]
fn bundled_peg_outs_are_announced_voted_and_paid_together() {
    let mut pow = RandomXEngine::new();
    let mut chain = ChainState::new_in_memory(devnet());
    let m = miner();
    for _ in 0..3 {
        mine(&mut chain, &m, &mut pow);
    }
    let bootstrap = initial_state().treasury_address();
    let tx = spend(
        &chain,
        &m,
        coinbase_op(1),
        vec![Output::new_v2(bootstrap, 10_000)],
        5_000,
    );
    chain.add_to_mempool(tx).unwrap();
    mine(&mut chain, &m, &mut pow); // h4
    let depo = TaggedKey::Deposit {
        slot: 2,
        dest: [0xd5; 32],
    };
    chain.drivechain_register(depo.output(None));
    mine_to(
        &mut chain,
        ADDR_VERSION_MULTISIG_SQISIGN_L1,
        depo.address(),
        &mut pow,
    ); // h5

    // h6: fund a bundle of three receivers, with a refund key to get the bond back, without
    // registering it with this miner.
    let (refund_key, _) = generate_keypair_from_seed([0x55; 32]);
    let receivers = vec![
        Output::new_v1([0xe1; 32], 10_000_000),
        Output::new_v2([0xe2; 32], 20_000_000),
        Output::new_v1([0xe3; 32], 5_000_000),
    ];
    let bundle = Bundle::new(receivers.clone()).unwrap();
    let out = TaggedOutput::withdraw(2, &bundle, Some(refund_key));
    assert_eq!(out.keys().len(), 3);
    let bond = Output::new_v1(address_hash_from_pubkey(&refund_key), 200_000);
    let tx = spend(
        &chain,
        &m,
        coinbase_op(2),
        vec![Output::new_v2(out.address(), 200_000)],
        5_000,
    );
    chain.add_to_mempool(tx).unwrap();
    mine(&mut chain, &m, &mut pow); // h6
    assert!(chain.drivechain_state().unwrap().slots[2]
        .candidates
        .is_empty());

    // h7: its announcement reveals all three keys, and the miner includes it as one candidate.
    let inputs: Vec<_> = chain
        .utxos_for_addresses(&[out.address()])
        .into_iter()
        .map(|(op, u)| (op, u, out.clone()))
        .collect();
    let ann = scruple::drivechain::build_announcement(&inputs).unwrap();
    assert_eq!(
        scruple::drivechain::announced_keys(&ann).unwrap(),
        vec![out.clone()]
    );
    chain.add_to_mempool(ann).unwrap();
    set_vote(2, LocalVote::Up(bundle.id()));
    mine(&mut chain, &m, &mut pow); // h7
    let st = chain.drivechain_state().unwrap();
    assert_eq!(st.slots[2].candidates.len(), 1);
    assert_eq!(st.slots[2].candidates[0].bundle, bundle);
    // The bond is in the slot balance, and the candidate remembers whom to pay it back to.
    assert_eq!(st.slots[2].candidates[0].bond, Some(bond.clone()));
    assert_eq!(st.slots[2].balance, 100_200_000);

    // Upvoting the bundle id (which doesn't cover the bond) approves the whole bundle once
    // at the threshold, and the treasury tx of the next block pays every receiver and the bond back.
    while chain.height() < 16 {
        mine(&mut chain, &m, &mut pow);
    }
    set_vote(2, LocalVote::Abstain);
    assert_eq!(
        chain.drivechain_state().unwrap().slots[2].candidates[0].votes,
        10
    );
    mine(&mut chain, &m, &mut pow); // h17
    let st = chain.drivechain_state().unwrap();
    assert!(st.owed.is_empty());
    assert!(st.slots[2].candidates.is_empty());
    assert_eq!(st.slots[2].balance, 100_200_000 - 35_000_000 - 200_000);
    for r in receivers.iter().chain([&bond]) {
        let paid = chain.utxos_for_addresses(&[r.addr_hash]);
        assert_eq!(paid.len(), 1);
        assert_eq!(paid[0].1.output, *r);
    }
}

#[test]
fn late_proposals_get_a_full_window_and_hopeless_ones_are_kicked() {
    let mut pow = RandomXEngine::new();
    let mut chain = ChainState::new_in_memory(devnet());
    let m = miner();
    for _ in 0..3 {
        mine(&mut chain, &m, &mut pow);
    }
    let bootstrap = initial_state().treasury_address();
    let tx = spend(
        &chain,
        &m,
        coinbase_op(1),
        vec![Output::new_v2(bootstrap, 10_000)],
        5_000,
    );
    chain.add_to_mempool(tx).unwrap();
    mine(&mut chain, &m, &mut pow); // h4
    let propose = |chain: &mut ChainState, receiver: &Output, coinbase: u64| {
        let cand = TaggedKey::Withdraw {
            slot: 0,
            receiver: receiver.clone(),
        };
        chain.drivechain_register(cand.output(None));
        let tx = spend(
            chain,
            &m,
            coinbase_op(coinbase),
            vec![Output::new_v2(cand.address(), 150_000)],
            5_000,
        );
        chain.add_to_mempool(tx).unwrap();
    };

    // Included at h6 and never voted on again: it keeps its first vote, so it isn't stale, but
    // after h17 its window has 8 blocks left (h18..=h25), not enough for the 9 votes it lacks.
    let ignored = Output::new_v1([0xab; 32], 15_000);
    propose(&mut chain, &ignored, 2);
    mine(&mut chain, &m, &mut pow); // h5: funded
    set_vote(0, up(&ignored));
    mine(&mut chain, &m, &mut pow); // h6: included
    set_vote(0, LocalVote::Abstain);
    while chain.height() < 16 {
        mine(&mut chain, &m, &mut pow);
    }
    let st = chain.drivechain_state().unwrap();
    assert_eq!(st.slots[0].candidates.len(), 1);
    assert_eq!(
        (
            st.slots[0].candidates[0].votes,
            st.slots[0].candidates[0].height
        ),
        (1, 6)
    );
    let treasury = st.treasury;
    assert_eq!(logged(&mut chain), ("0:abstain".to_string(), vec![]));
    mine(&mut chain, &m, &mut pow); // h17
    let (_, events) = logged(&mut chain);
    assert_eq!(events.len(), 1);
    assert!(events[0].starts_with("peg-out dropped, can't reach the threshold anymore: slot=0"));
    let st = chain.drivechain_state().unwrap();
    assert!(st.slots[0].candidates.is_empty());
    assert_eq!(st.treasury, treasury, "kicked without a treasury tx");

    // Included at h19, right before a multiple of the window length: its votes keep counting past
    // it, and it is paid right after reaching the threshold at h28.
    let late = Output::new_v1([0xcd; 32], 20_000);
    propose(&mut chain, &late, 3);
    mine(&mut chain, &m, &mut pow); // h18: funded
    set_vote(0, up(&late));
    mine(&mut chain, &m, &mut pow); // h19: included
    while chain.height() < 28 {
        mine(&mut chain, &m, &mut pow);
    }
    let st = chain.drivechain_state().unwrap();
    assert_eq!(
        (
            st.slots[0].candidates[0].votes,
            st.slots[0].candidates[0].height
        ),
        (10, 19)
    );
    assert!(chain.utxos_for_addresses(&[late.addr_hash]).is_empty());
    mine(&mut chain, &m, &mut pow); // h29
    let paid = chain.utxos_for_addresses(&[late.addr_hash]);
    assert_eq!(paid.len(), 1);
    assert_eq!(paid[0].1.output, late);
    let st = chain.drivechain_state().unwrap();
    assert!(st.slots[0].candidates.is_empty() && st.owed.is_empty());
    assert_eq!(st.slots[0].balance, 2 * 150_000 - 20_000);
    assert!(chain.utxos_for_addresses(&[ignored.addr_hash]).is_empty());
}

#[test]
fn only_one_output_is_included_per_bundle_so_the_others_can_be_refunded() {
    let mut pow = RandomXEngine::new();
    let mut chain = ChainState::new_in_memory(devnet());
    let m = miner();
    for _ in 0..3 {
        mine(&mut chain, &m, &mut pow);
    }
    let receiver = Output::new_v1([0xab; 32], 15_000);
    let cand = TaggedKey::Withdraw {
        slot: 0,
        receiver: receiver.clone(),
    };
    // The same bundle proposed by two people, one of them twice.
    let (pk1, _) = generate_keypair_from_seed([0x21; 32]);
    let (pk2, sk2) = generate_keypair_from_seed([0x22; 32]);
    let outs = [cand.output(Some(pk1)), cand.output(Some(pk2))];
    let tx = spend(
        &chain,
        &m,
        coinbase_op(1),
        vec![
            Output::new_v2(initial_state().treasury_address(), 10_000),
            Output::new_v2(outs[0].address(), 150_000),
            Output::new_v2(outs[1].address(), 160_000),
            Output::new_v2(outs[1].address(), 170_000),
        ],
        5_000,
    );
    chain.add_to_mempool(tx).unwrap();
    mine(&mut chain, &m, &mut pow); // h4: funded
    for o in &outs {
        chain.drivechain_register(o.clone());
    }
    assert_eq!(chain.drivechain_pending().unwrap().len(), 3);

    set_vote(0, up(&receiver));
    mine(&mut chain, &m, &mut pow); // h5: one is included
    mine(&mut chain, &m, &mut pow); // h6: upvoted, and the others still wait
    let st = chain.drivechain_state().unwrap();
    assert_eq!(st.slots[0].candidates.len(), 1);
    assert_eq!(st.slots[0].candidates[0].votes, 2);
    let bond = st.slots[0].candidates[0].bond.clone().unwrap();
    assert_eq!(st.slots[0].balance, bond.amount);
    let left = chain.drivechain_pending().unwrap();
    assert_eq!(left.len(), 2);

    // One that was not included can still be taken back.
    let mine_back = left.iter().find(|p| p.output == outs[1]).unwrap();
    let refund = scruple::drivechain::build_refund(
        &[(
            mine_back.outpoint,
            mine_back.utxo.clone(),
            mine_back.output.clone(),
        )],
        &[(pk2, sk2)],
        Output::new_v1([0xde; 32], 0),
        1,
    )
    .unwrap();
    chain.add_to_mempool(refund).unwrap();
    assert_eq!(chain.drivechain_pending().unwrap().len(), 1);
    mine(&mut chain, &m, &mut pow); // h7
    assert_eq!(chain.utxos_for_addresses(&[[0xde; 32]]).len(), 1);
}
