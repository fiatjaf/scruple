//! Human-readable log lines of what a block did to the drivechain state.
//!
//! Everything here is derived from the states before and after a block that was already validated,
//! so it can't affect consensus.

use crate::crypto::{format_address_bech32m, Hash32};
use crate::drivechain::{
    announced_keys, auth_tagged_key, initial_state, Bundle, Candidate, DrivechainState, Owed,
    TaggedKey, TaggedOutput, KICK_AGE, SLOTS,
};
use crate::params::{Network, NetworkParams};
use crate::types::{Block, OutPoint, Output, Transaction, Utxo};

/// What a block connected to the active chain did to the drivechain state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockReport {
    pub height: u64,
    pub hash: Hash32,
    /// The vote on every slot with live candidates, like `0:up:<bundle>..(5/144) 1:down`, or empty
    /// if there was nothing to vote on. Votes aren't written in blocks, only their effect on the
    /// candidates that are still live is known: a downvote on candidates at 0 votes shows as an
    /// abstention, and a slot that lost all its candidates in this block is left out.
    pub votes: String,
    /// Deposits, new candidates, approvals, payouts and dropped candidates, one line each.
    pub events: Vec<String>,
}

impl BlockReport {
    /// Suffix for the block's own log line.
    pub fn votes_suffix(&self) -> String {
        if self.votes.is_empty() {
            String::new()
        } else {
            format!(" drivechain votes: {}", self.votes)
        }
    }

    pub fn print_events(&self) {
        for e in &self.events {
            eprintln!("[drivechain] height={} {e}", self.height);
        }
    }
}

/// Compare the drivechain states `before` and `after` the valid `block` at `height`, whose spent
/// outputs are `spent`. States are `None` until the treasury exists.
pub fn report_block(
    params: &NetworkParams,
    height: u64,
    hash: Hash32,
    block: &Block,
    spent: &[(OutPoint, Utxo)],
    before: Option<&DrivechainState>,
    after: Option<&DrivechainState>,
) -> BlockReport {
    let mut report = BlockReport {
        height,
        hash,
        votes: String::new(),
        events: Vec::new(),
    };
    let Some(after) = after else {
        return report;
    };
    let events = &mut report.events;
    // As in `apply_block`, a block starts by approving the candidates with enough votes.
    let mut base = before.cloned().unwrap_or_else(initial_state);
    let owed_before = base.owed.len();
    base.approve_winners(params);

    if base.treasury.is_none() {
        events.push("treasury created".into());
    }
    let moved = base.treasury.is_some() && base.treasury != after.treasury;
    if let Some(op) = base.treasury.filter(|_| moved) {
        let tx = block.transactions.iter().find(|tx| tx.inputs.contains(&op));
        for (slot, dest, amount) in tx.map(|tx| deposits(tx, spent)).unwrap_or_default() {
            events.push(format!(
                "deposit: slot={slot} amount={amount} dest={}",
                hex::encode(dest)
            ));
        }
    }
    // A treasury tx pays everything owed; without one, new approvals wait for the next.
    if moved {
        for o in &base.owed {
            events.push(format!("peg-out paid: {}", owed(params.network, o)));
        }
    } else {
        for o in &base.owed[owed_before..] {
            events.push(format!(
                "peg-out approved, to be paid by the next treasury tx: {}",
                owed(params.network, o)
            ));
        }
    }

    let mut votes = Vec::new();
    for slot in 0..SLOTS {
        let (old, new) = (&base.slots[slot].candidates, &after.slots[slot].candidates);
        for c in old {
            if find(new, &c.bundle).is_none() {
                events.push(format!(
                    "peg-out dropped, {}: slot={slot} bundle={} votes_before={}/{}",
                    drop_reason(params, c, height),
                    hex::encode(c.bundle.id()),
                    c.votes,
                    params.drivechain_threshold
                ));
            }
        }
        // Including a candidate is an upvote on it.
        let mut up = None;
        let mut down = false;
        for c in new {
            match find(old, &c.bundle) {
                None => {
                    events.push(format!(
                        "peg-out proposal included: slot={slot} {} deadline={}",
                        bundle(params.network, &c.bundle, c.bond.as_ref()),
                        c.deadline(params)
                    ));
                    up = Some(c);
                }
                Some(o) if c.votes > o.votes => up = Some(c),
                Some(o) => down |= c.votes < o.votes,
            }
        }
        if let Some(c) = up {
            votes.push(format!(
                "{slot}:up:{}..({}/{})",
                hex::encode(&c.bundle.id()[..6]),
                c.votes,
                params.drivechain_threshold
            ));
        } else if down {
            votes.push(format!("{slot}:down"));
        } else if !new.is_empty() {
            votes.push(format!("{slot}:abstain"));
        }
    }
    report.votes = votes.join(" ");
    report
}

/// Print the deposits and peg-out proposals that `tx` announces, if it is an announcement. `utxo`
/// looks up the outputs it spends.
pub fn print_announcement(
    network: Network,
    tx: &Transaction,
    utxo: impl Fn(&OutPoint) -> Option<Utxo>,
) {
    for line in announcement_lines(network, tx, utxo) {
        eprintln!("[drivechain] {line}");
    }
}

fn announcement_lines(
    network: Network,
    tx: &Transaction,
    utxo: impl Fn(&OutPoint) -> Option<Utxo>,
) -> Vec<String> {
    let Some(keys) = announced_keys(tx) else {
        return Vec::new();
    };
    tx.inputs
        .iter()
        .filter_map(|op| {
            let u = utxo(op)?;
            let key = keys.iter().find(|k| k.address() == u.output.addr_hash)?;
            let slot = key.slot()?;
            let amount = u.output.amount;
            if let Some(b) = key.bundle() {
                return Some(format!(
                    "announced peg-out proposal: slot={slot} {} bond={amount}",
                    bundle(network, &b, None)
                ));
            }
            let dest = deposit_dest(key)?;
            Some(format!(
                "announced deposit: slot={slot} amount={amount} dest={}",
                hex::encode(dest)
            ))
        })
        .collect()
}

fn find<'a>(cands: &'a [Candidate], bundle: &Bundle) -> Option<&'a Candidate> {
    cands.iter().find(|c| c.bundle == *bundle)
}

fn deposit_dest(o: &TaggedOutput) -> Option<Hash32> {
    o.keys().iter().find_map(|k| match k {
        TaggedKey::Deposit { dest, .. } => Some(*dest),
        _ => None,
    })
}

/// The `(slot, dest, amount)` of each deposit the treasury tx takes in.
fn deposits(tx: &Transaction, spent: &[(OutPoint, Utxo)]) -> Vec<(usize, Hash32, u64)> {
    let keys: Vec<TaggedOutput> = tx.auth.iter().filter_map(auth_tagged_key).collect();
    tx.inputs
        .iter()
        .filter_map(|op| {
            let (_, u) = spent.iter().find(|(o, _)| o == op)?;
            let key = keys.iter().find(|k| k.address() == u.output.addr_hash)?;
            Some((key.slot()?, deposit_dest(key)?, u.output.amount))
        })
        .collect()
}

/// Why the block at `height` dropped `c`, given as it was before that block's votes.
fn drop_reason(params: &NetworkParams, c: &Candidate, height: u64) -> &'static str {
    let deadline = c.deadline(params);
    // The fewest votes it may have been left with.
    let votes = u64::from(c.votes.saturating_sub(1));
    let blocks_left = deadline.saturating_sub(height.saturating_add(1));
    if height >= deadline {
        "voting window over"
    } else if votes == 0
        && height >= c.height.saturating_add(KICK_AGE)
        && blocks_left >= u64::from(params.drivechain_threshold)
    {
        "no votes left"
    } else {
        "can't reach the threshold anymore"
    }
}

fn owed(network: Network, o: &Owed) -> String {
    format!(
        "slot={} {}",
        o.slot,
        bundle(network, &o.bundle, o.bond.as_ref())
    )
}

/// The full bundle id (what a miner votes with), who it pays, and its bond refund.
fn bundle(network: Network, b: &Bundle, bond: Option<&Output>) -> String {
    let pay = |o: &Output| {
        format!(
            "{}:{}",
            format_address_bech32m(network, o.addr_version, &o.addr_hash),
            o.amount
        )
    };
    let receivers: Vec<String> = b.receivers().iter().map(pay).collect();
    format!(
        "bundle={} total={} pays={}{}",
        hex::encode(b.id()),
        b.total(),
        receivers.join(","),
        bond.map_or(String::new(), |o| format!(" bond_refund={}", pay(o)))
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::drivechain::build_announcement;
    use crate::types::{Block, BlockHeader};

    fn cand(b: u8, votes: u32, height: u64) -> Candidate {
        Candidate {
            bundle: Bundle::new(vec![Output::new_v1([b; 32], 1_000)]).unwrap(),
            votes,
            height,
            bond: None,
        }
    }

    fn report(height: u64, old: Vec<Candidate>, new: Vec<Candidate>) -> BlockReport {
        let params = NetworkParams::for_network(Network::Devnet);
        let block = Block {
            header: BlockHeader {
                version: 1,
                prev_hash: [0; 32],
                merkle_root: [0; 32],
                timestamp: 0,
                target_bits: 0,
                nonce: 0,
            },
            transactions: Vec::new(),
        };
        let state = |candidates| {
            let mut s = initial_state();
            s.treasury = Some(OutPoint {
                height: 1,
                tx_index: 1,
                out_index: 0,
            });
            s.slots[3].candidates = candidates;
            s
        };
        let (old, new) = (state(old), state(new));
        report_block(
            &params,
            height,
            [0; 32],
            &block,
            &[],
            Some(&old),
            Some(&new),
        )
    }

    #[test]
    fn votes_are_read_from_their_effect_on_the_candidates() {
        let id = |b| hex::encode(&cand(b, 0, 0).bundle.id()[..6]);
        let old = || vec![cand(1, 3, 5), cand(2, 2, 5)];
        let votes = |new| report(8, old(), new).votes;
        assert_eq!(votes(old()), "3:abstain");
        assert_eq!(votes(vec![cand(1, 2, 5), cand(2, 1, 5)]), "3:down");
        assert_eq!(
            votes(vec![cand(1, 2, 5), cand(2, 3, 5)]),
            format!("3:up:{}..(3/10)", id(2))
        );
        // Including a new one is an upvote on it.
        let r = report(8, old(), vec![cand(1, 2, 5), cand(2, 1, 5), cand(7, 1, 8)]);
        assert_eq!(r.votes, format!("3:up:{}..(1/10)", id(7)));
        assert_eq!(r.events.len(), 1);
        assert!(r.events[0].starts_with("peg-out proposal included: slot=3 bundle="));
        assert!(r.events[0].ends_with("deadline=28"), "{}", r.events[0]);

        let empty = report(8, Vec::new(), Vec::new());
        assert_eq!(empty.votes_suffix(), "");
        assert!(empty.events.is_empty());
    }

    #[test]
    fn dropped_candidates_say_why() {
        let mut params = NetworkParams::for_network(Network::Devnet);
        assert_eq!(
            drop_reason(&params, &cand(1, 10, 5), 25),
            "voting window over"
        );
        assert_eq!(
            drop_reason(&params, &cand(1, 1, 5), 16),
            "can't reach the threshold anymore"
        );
        // Only with a window longer than on devnet can a candidate at 0 votes still win when stale.
        params.drivechain_period = 40;
        assert_eq!(drop_reason(&params, &cand(1, 1, 5), 15), "no votes left");
    }

    #[test]
    fn announcements_show_what_they_ask_for() {
        let deposit = TaggedKey::Deposit {
            slot: 1,
            dest: [0xd1; 32],
        }
        .output(None);
        let receiver = Output::new_v1([0xaa; 32], 15_000);
        let proposal = TaggedKey::Withdraw { slot: 2, receiver }.output(None);
        let inputs: Vec<(OutPoint, Utxo, TaggedOutput)> = [(deposit, 50_000), (proposal, 100_000)]
            .into_iter()
            .enumerate()
            .map(|(i, (o, amount))| {
                let op = OutPoint {
                    height: 1,
                    tx_index: 1,
                    out_index: i as u32,
                };
                let utxo = Utxo {
                    txid: [0; 32],
                    output: Output::new_v2(o.address(), amount),
                    is_coinbase: false,
                };
                (op, utxo, o)
            })
            .collect();
        let mut tx = build_announcement(&inputs).unwrap();
        let find = |op: &OutPoint| {
            let (_, u, _) = inputs.iter().find(|(o, ..)| o == op)?;
            Some(u.clone())
        };
        let lines = announcement_lines(Network::Devnet, &tx, find);
        assert_eq!(lines.len(), 2);
        assert_eq!(
            lines[0],
            format!(
                "announced deposit: slot=1 amount=50000 dest={}",
                "d1".repeat(32)
            )
        );
        assert!(lines[1].starts_with("announced peg-out proposal: slot=2 bundle="));
        assert!(lines[1].contains(":15000") && lines[1].ends_with("bond=100000"));

        tx.outputs[0].addr_hash = [1; 32];
        assert!(announcement_lines(Network::Devnet, &tx, find).is_empty());
    }
}
