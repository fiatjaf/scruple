//! Two devnet nodes connected over P2P, driven through their RPCs and the `scruple drivechain`
//! CLI: sidechain deposits, peg-out proposals announced by one node and included by the other, a
//! round of votes where one candidate is withdrawn and the others fail, and a refund.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use scruple::chain::{now_unix_secs, ChainState};
use scruple::crypto::{
    address_hash_from_pubkey, format_address_bech32m, generate_keypair_from_seed, parse_address,
    sign_message, Hash32,
};
use scruple::p2p::{start_p2p_with_addr, NodeContext};
use scruple::params::{Network, NetworkParams, ADDR_VERSION_SQISIGN_L1};
use scruple::pow::RandomXEngine;
use scruple::rpc::{call_rpc, start_rpc_with_addr};
use scruple::types::{Block, OutPoint, Output, Transaction, TxAuth};
use scruple::wallet::Wallet;
use zeroize::Zeroizing;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("scruple_dc_{tag}_{}_{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cond() {
            return true;
        }
        thread::sleep(Duration::from_millis(30));
    }
    cond()
}

/// Devnet with minimum difficulty and a genesis back-dated far enough that every block of the
/// test can be timestamped at the target spacing.
fn devnet() -> NetworkParams {
    let mut params = NetworkParams::for_network(Network::Devnet);
    params.initial_target_bits = 0x207f_ffff;
    params.max_target_bits = 0x207f_ffff;
    params.genesis_timestamp = now_unix_secs() - 200 * params.target_block_time_secs;
    params
}

struct Node {
    ctx: Arc<NodeContext>,
    rpc: String,
    cookie: String,
    _dir: PathBuf,
}

impl Node {
    fn start(tag: &str, params: NetworkParams, peers: Vec<String>) -> (Node, String) {
        let dir = temp_dir(tag);
        let ctx = NodeContext::new(
            ChainState::new_in_memory(params),
            "127.0.0.1:0".into(),
            peers,
        );
        let p2p = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();
        let (rpc, cookie) = start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &dir).unwrap();
        let node = Node {
            ctx,
            rpc: rpc.to_string(),
            cookie,
            _dir: dir,
        };
        (node, p2p.to_string())
    }

    fn call(&self, method: &str, params: serde_json::Value) -> serde_json::Value {
        call_rpc(&self.rpc, method, params, Some(&self.cookie))
            .unwrap_or_else(|e| panic!("{method}: {e}"))
    }

    fn height(&self) -> u64 {
        self.ctx.chain.lock().unwrap().height()
    }

    fn info(&self) -> serde_json::Value {
        self.call("drivechain_info", serde_json::json!({}))
    }

    fn utxos(&self, addr: Hash32) -> Vec<Output> {
        self.ctx
            .chain
            .lock()
            .unwrap()
            .utxos_for_addresses(&[addr])
            .into_iter()
            .map(|(_, u)| u.output)
            .collect()
    }
}

/// Mine the next block on `node` from its `get_block_template` (treasury tx included) casting
/// `votes`, broadcast it and wait until `other` has it too.
fn mine(
    node: &Node,
    other: &Node,
    reward: Hash32,
    votes: &serde_json::Value,
    pow: &mut RandomXEngine,
) {
    let tpl = node.call(
        "get_block_template",
        serde_json::json!({
            "address": format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &reward),
            "votes": votes,
        }),
    );
    let raw = hex::decode(tpl["block_hex"].as_str().unwrap()).unwrap();
    let mut block = Block::from_bytes(&raw).unwrap();
    let seed: Hash32 = hex::decode(tpl["seed_hash"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let height = tpl["height"].as_u64().unwrap();
    let block = {
        let mut chain = node.ctx.chain.lock().unwrap();
        block.header.timestamp =
            chain.params.genesis_timestamp + height * chain.params.target_block_time_secs;
        block.header.merkle_root = Block::compute_merkle_root(&block.transactions);
        while !pow.verify_header(seed, &block.header).unwrap() {
            block.header.nonce = block.header.nonce.wrapping_add(1);
        }
        chain.add_block(block.clone(), pow).unwrap();
        block
    };
    node.ctx.broadcast_block(&block);
    let h = node.height();
    assert!(
        wait_until(Duration::from_secs(30), || other.height() == h),
        "block {h} did not propagate"
    );
}

struct Payer {
    pk: [u8; 83],
    sk: Zeroizing<Vec<u8>>,
    addr: Hash32,
}

/// Spend the coinbase of block `height` (paid to `payer`) into `outputs` plus change, submit it
/// to `node` and wait until `other`'s mempool has it.
fn pay(node: &Node, other: &Node, payer: &Payer, height: u64, mut outputs: Vec<Output>) {
    let op = OutPoint {
        height,
        tx_index: 0,
        out_index: 0,
    };
    let utxo = node.ctx.chain.lock().unwrap().get_utxo(&op).unwrap();
    let sent: u64 = outputs.iter().map(|o| o.amount).sum();
    outputs.push(Output::new_v1(
        payer.addr,
        utxo.output.amount - sent - 5_000,
    ));
    outputs.sort();
    let mut tx = Transaction {
        coinbase_height: None,
        inputs: vec![op],
        outputs,
        auth: Vec::new(),
    };
    let sig = sign_message(&payer.sk, &tx.sighash(&[utxo])).unwrap();
    tx.auth = vec![TxAuth::single_sig(payer.pk, sig)];
    node.call(
        "submit_tx",
        serde_json::json!({ "tx_hex": hex::encode(tx.to_bytes()), "fast_fluff": true }),
    );
    wait_for_mempool(other, tx.txid());
}

fn wait_for_mempool(node: &Node, txid: Hash32) {
    assert!(
        wait_until(Duration::from_secs(30), || node
            .ctx
            .chain
            .lock()
            .unwrap()
            .mempool_contains(&txid)),
        "tx did not reach the other node"
    );
}

fn addr_hash(v: &serde_json::Value) -> Hash32 {
    parse_address(v["address"].as_str().unwrap()).unwrap().1
}

/// Announce the requests returned by `drivechain_deposit`/`drivechain_propose`.
fn announce(node: &Node, requests: &[&serde_json::Value]) -> serde_json::Value {
    let requests: Vec<_> = requests
        .iter()
        .map(|r| serde_json::json!({ "fake_keys": r["fake_keys"], "refund_key": r["refund_key"] }))
        .collect();
    node.call(
        "drivechain_announce",
        serde_json::json!({ "requests": requests }),
    )
}

fn slot(info: &serde_json::Value, i: usize) -> &serde_json::Value {
    &info["slots"][i]
}

/// `(amount, votes)` of a slot's candidates, largest first: the order they are included in follows
/// their funding outputs, which depends on their addresses.
fn candidate_amounts(info: &serde_json::Value, i: usize) -> Vec<(u64, u64)> {
    let mut v: Vec<(u64, u64)> = slot(info, i)["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (c["amount"].as_u64().unwrap(), c["votes"].as_u64().unwrap()))
        .collect();
    v.sort_by(|a, b| b.cmp(a));
    v
}

fn run_cli(args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_scruple"))
        .args(args)
        .env_remove("SCRUPLE_PASSPHRASE")
        .env_remove("SCRUPLE_RPC_TOKEN")
        .stdin(Stdio::null())
        .output()
        .expect("spawn scruple CLI");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "scruple {args:?} failed: {stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    stdout
}

/// The `scruple drivechain ... <action> ...` command the CLI printed for later.
fn printed_command(stdout: &str, action: &str) -> String {
    stdout
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("scruple drivechain") && l.contains(&format!(" {action} ")))
        .unwrap_or_else(|| panic!("no {action} command in {stdout}"))
        .to_string()
}

/// Run a printed command, with `extra` args appended.
fn run_printed(cmd: &str, extra: &[&str]) -> String {
    let mut args: Vec<&str> = cmd.split_whitespace().skip(1).collect();
    args.extend(extra);
    run_cli(&args)
}

fn cli_field<'a>(stdout: &'a str, label: &str) -> &'a str {
    stdout
        .lines()
        .find_map(|l| l.strip_prefix(label))
        .unwrap_or_else(|| panic!("no {label:?} in {stdout}"))
        .trim()
}

#[test]
fn drivechain_deposits_votes_withdrawals_and_refunds_across_nodes() {
    let params = devnet();
    assert_eq!(
        (params.drivechain_period, params.drivechain_threshold),
        (20, 10)
    );
    let mut pow = RandomXEngine::new();
    let net = params.network;
    let (pk, sk) = generate_keypair_from_seed([0x11; 32]);
    let payer = Payer {
        addr: address_hash_from_pubkey(&pk),
        pk,
        sk,
    };
    let user_refund_pk = generate_keypair_from_seed([0x33; 32]).0;
    let user_refund = hex::encode(user_refund_pk);
    let bond_back = address_hash_from_pubkey(&user_refund_pk);

    // Requests are only included once announced: node A announces them, node B learns about them
    // from the relayed announcements.
    let (a, a_p2p) = Node::start("a", params, vec![]);
    let (b, _) = Node::start("b", params, vec![a_p2p]);
    // Odd heights are mined by A, even heights by B, each casting its own votes.
    let a_votes = std::cell::RefCell::new(serde_json::json!([]));
    let b_votes = std::cell::RefCell::new(serde_json::json!([]));
    let mine_next = |pow: &mut RandomXEngine| {
        if (a.height() + 1) % 2 == 1 {
            mine(&a, &b, payer.addr, &a_votes.borrow(), pow)
        } else {
            mine(&b, &a, payer.addr, &b_votes.borrow(), pow)
        }
    };
    for _ in 0..3 {
        mine_next(&mut pow);
    }

    // Bootstrap the treasury (h4, mined by B from the relayed tx).
    let bootstrap = parse_address(a.info()["bootstrap_address"].as_str().unwrap())
        .unwrap()
        .1;
    pay(&a, &b, &payer, 1, vec![Output::new_v2(bootstrap, 10_000)]);
    mine_next(&mut pow);
    assert!(b.info()["treasury_outpoint"].is_object());

    // Sidechain deposits: 0.6 XSL into slot 0 and 0.3 XSL into slot 1, funded at h5, announced
    // by A and included by B at h6.
    let dep0 = a.call(
        "drivechain_deposit",
        serde_json::json!({ "slot": 0, "dest": "d0".repeat(32), "refund_key": user_refund }),
    );
    let dep1 = a.call(
        "drivechain_deposit",
        serde_json::json!({ "slot": 1, "dest": "d1".repeat(32), "refund_key": user_refund }),
    );
    pay(
        &a,
        &b,
        &payer,
        2,
        vec![
            Output::new_v2(addr_hash(&dep0), 60_000_000),
            Output::new_v2(addr_hash(&dep1), 30_000_000),
        ],
    );
    mine_next(&mut pow); // h5 (A)
    let ann = announce(&a, &[&dep0, &dep1]);
    wait_for_mempool(
        &b,
        hex::decode(ann["txid"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
    );
    mine_next(&mut pow); // h6 (B)
    for node in [&a, &b] {
        let info = node.info();
        assert_eq!(slot(&info, 0)["balance"], 60_000_000);
        assert_eq!(slot(&info, 1)["balance"], 30_000_000);
    }

    // Proposals can go in at any height: two competing peg-outs from
    // slot 0 and one from slot 1, each funded with the bond at h21. The rival in slot 0 is
    // announced separately, as no miner can include both in one block.
    while a.height() < 20 {
        mine_next(&mut pow);
    }
    let receiver = |b: u8| Output::new_v1([b; 32], 0).addr_hash;
    let (r0, r0b, r1) = (receiver(0xa0), receiver(0xab), receiver(0xa1));
    let mut bonds = Vec::new();
    let mut proposals = Vec::new();
    for (slot_i, r, amount) in [
        (0, r0, 40_000_000u64),
        (0, r0b, 30_000_000),
        (1, r1, 20_000_000),
    ] {
        let v = a.call(
            "drivechain_propose",
            serde_json::json!({
                "slot": slot_i,
                "receivers": [{ "receiver": format_address_bech32m(net, 1, &r), "amount": amount }],
                "refund_key": user_refund,
            }),
        );
        bonds.push(Output::new_v2(addr_hash(&v), 100_000));
        proposals.push(v);
    }
    pay(&a, &b, &payer, 3, bonds);
    mine_next(&mut pow); // h21 (A)
    for reqs in [vec![&proposals[0], &proposals[2]], vec![&proposals[1]]] {
        let ann = announce(&a, &reqs);
        wait_for_mempool(
            &b,
            hex::decode(ann["txid"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
        );
    }
    let up = |slot: usize, proposal: usize| serde_json::json!({ "slot": slot, "vote": "up", "bundle": proposals[proposal]["bundle"]["bundle"] });
    // B includes the proposals it votes for at h22, and A the rival at h23. Slot 1 is contested: A
    // votes it down, B votes it up.
    *a_votes.borrow_mut() = serde_json::json!([up(0, 1), { "slot": 1, "vote": "down" }]);
    *b_votes.borrow_mut() = serde_json::json!([up(0, 0), up(1, 2)]);
    // B sees the announced proposals, and whom they pay, before including any.
    let pending = |node: &Node| {
        let mut v: Vec<(u64, u64, String, bool)> = node.info()["proposals"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| {
                assert_eq!(p["bond"]["amount"], 100_000);
                (
                    p["slot"].as_u64().unwrap(),
                    p["amount"].as_u64().unwrap(),
                    p["receivers"][0]["receiver"].as_str().unwrap().to_string(),
                    p["live"].as_bool().unwrap(),
                )
            })
            .collect();
        v.sort();
        v
    };
    let to = |r: &Hash32| format_address_bech32m(net, 1, r);
    let rival = (0, 30_000_000, to(&r0b), false);
    assert_eq!(
        pending(&b),
        [
            rival.clone(),
            (0, 40_000_000, to(&r0), false),
            (1, 20_000_000, to(&r1), false)
        ]
    );
    mine_next(&mut pow); // h22 (B)
    assert_eq!(pending(&a), [rival]);
    let info = b.info();
    assert_eq!(candidate_amounts(&info, 0), [(40_000_000, 1)]);
    assert_eq!(candidate_amounts(&info, 1), [(20_000_000, 1)]);
    mine_next(&mut pow); // h23 (A)
    assert!(pending(&a).is_empty());
    let info = b.info();
    assert_eq!(
        candidate_amounts(&info, 0),
        [(40_000_000, 0), (30_000_000, 1)],
        "including the rival is a vote against the other"
    );
    assert_eq!(candidate_amounts(&info, 1), [(20_000_000, 0)]);
    assert_eq!(slot(&info, 0)["balance"], 60_000_000 + 200_000);
    assert_eq!(a.info()["state_hash"], info["state_hash"]);

    // From now on both miners back the 0.4 XSL peg-out in slot 0, which pushes its rival down.
    *a_votes.borrow_mut() = serde_json::json!([up(0, 0), { "slot": 1, "vote": "down" }]);

    // The rival drops to 0 at h24, so it is kicked at h33, when it is 10 blocks old.
    // The winner reaches the threshold in that block, and nothing is paid before that.
    while a.height() < 32 {
        mine_next(&mut pow);
    }
    let info = a.info();
    assert_eq!(
        candidate_amounts(&info, 0),
        [(40_000_000, 9), (30_000_000, 0)]
    );
    assert_eq!(slot(&info, 0)["candidates"][0]["deadline"], 22 + 20);
    assert!(a.utxos(r0).is_empty());

    let slot1 = candidate_amounts(&info, 1);
    mine_next(&mut pow); // h33 (A)
    assert_eq!(candidate_amounts(&a.info(), 0), [(40_000_000, 10)]);
    assert!(a.utxos(r0).is_empty());

    // Slot 1 flips between 0 (after A's downvotes) and 1 (after B's upvotes); at h33 it is at 0
    // and 11 blocks old, so it is kicked: no one withdraws from slot 1.
    assert_eq!(slot1, [(20_000_000, 1)]);
    assert!(candidate_amounts(&a.info(), 1).is_empty());

    mine_next(&mut pow); // h34 (B)

    // h34 approves the winner: it is paid to its receiver on both nodes, and its bond back to the
    // proposer's refund key.
    for node in [&a, &b] {
        let info = node.info();
        assert_eq!(
            node.utxos(r0),
            [Output::new_v1(r0, 40_000_000)],
            "peg-out paid"
        );
        assert_eq!(
            node.utxos(bond_back),
            [Output::new_v1(bond_back, 100_000)],
            "bond paid back"
        );
        assert!(node.utxos(r0b).is_empty() && node.utxos(r1).is_empty());
        assert!(candidate_amounts(&info, 0).is_empty());
        // Slot 0 keeps the kicked rival's bond; slot 1 keeps the failed proposal's bond.
        assert_eq!(
            slot(&info, 0)["balance"],
            60_000_000 + 200_000 - 40_000_000 - 100_000
        );
        assert_eq!(slot(&info, 1)["balance"], 30_000_000 + 100_000);
    }
    assert_eq!(a.info()["state_hash"], b.info()["state_hash"]);

    // Refund through the CLI: propose a two-receiver bundle with a refund key from a wallet, fund
    // the bond, and take it back before anyone announces it.
    while a.height() < 41 {
        mine_next(&mut pow); // plain blocks
    }
    let wallet_dir = temp_dir("wallet");
    let wallet_path = wallet_dir.join("wallet.json");
    Wallet::create_new().0.save(&wallet_path).unwrap();
    let wallet_arg = wallet_path.to_str().unwrap();
    let r2 = format_address_bech32m(net, 1, &receiver(0xa2));
    let r3 = format_address_bech32m(net, 1, &receiver(0xa3));
    let out = run_cli(&[
        "drivechain",
        "--rpc",
        &a.rpc,
        "--cookie",
        &a.cookie,
        "propose",
        "--slot",
        "2",
        "--pay",
        &format!("{r2}:1000"),
        "--pay",
        &format!("{r3}:2000"),
        "--wallet",
        wallet_arg,
    ]);
    assert!(
        cli_field(&out, "proposal:").ends_with("paying 3000 grains"),
        "{out}"
    );
    let fake_keys: Vec<String> = out
        .lines()
        .filter_map(|l| l.strip_prefix("fake key:"))
        .map(|k| k.trim().to_string())
        .collect();
    assert_eq!(fake_keys.len(), 2, "{out}");
    assert!(!cli_field(&out, "refund key:").is_empty());
    let proposal = parse_address(cli_field(&out, "proposal address:"))
        .unwrap()
        .1;
    pay(&a, &b, &payer, 4, vec![Output::new_v2(proposal, 200_000)]);
    mine_next(&mut pow); // h42 (B): funded
    assert_eq!(a.utxos(proposal).len(), 1);

    let back = receiver(0xbb);
    let back_addr = format_address_bech32m(net, 1, &back);
    let refund_cmd = printed_command(&out, "refund");
    assert!(
        fake_keys
            .iter()
            .all(|k| refund_cmd.contains(&format!("--key {k}")))
            && refund_cmd.ends_with(&format!("--wallet {wallet_arg}")),
        "{refund_cmd}"
    );
    let out = run_printed(&refund_cmd, &["--cookie", &a.cookie, "--to", &back_addr]);
    assert!(out.starts_with("refund tx:"), "{out}");
    mine_next(&mut pow); // h43 (A)
    for node in [&a, &b] {
        assert!(node.utxos(proposal).is_empty());
        let paid = node.utxos(back);
        assert_eq!(paid.len(), 1);
        assert!(paid[0].amount > 150_000);
        assert!(candidate_amounts(&node.info(), 2).is_empty());
    }

    // Deposit through the CLI, then announce it with the command it printed (nothing is stored).
    let dest3 = "d3".repeat(32);
    let out = run_cli(&[
        "drivechain",
        "--rpc",
        &a.rpc,
        "--cookie",
        &a.cookie,
        "deposit",
        "--slot",
        "3",
        "--dest",
        &dest3,
        "--wallet",
        wallet_arg,
    ]);
    let deposit = parse_address(cli_field(&out, "deposit address:"))
        .unwrap()
        .1;
    let announce_cmd = printed_command(&out, "announce");
    assert!(
        announce_cmd.contains(&format!("--key {}", cli_field(&out, "fake key:")))
            && announce_cmd.contains(&format!("--refund-key {}", cli_field(&out, "refund key:"))),
        "{out}"
    );
    pay(&a, &b, &payer, 5, vec![Output::new_v2(deposit, 1_000_000)]);
    mine_next(&mut pow); // h44 (B): funded
    let out = run_printed(&announce_cmd, &["--cookie", &a.cookie]);
    assert_eq!(out.matches("announced output:").count(), 1, "{out}");
    wait_for_mempool(
        &b,
        hex::decode(cli_field(&out, "announcement tx:"))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    mine_next(&mut pow); // h45 (A)
    for node in [&a, &b] {
        assert!(node.utxos(deposit).is_empty());
        assert_eq!(slot(&node.info(), 3)["balance"], 1_000_000);
    }
}
