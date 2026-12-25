//! Human-readable log lines of what a block did to the drivechain state.
//!
//! The lines are written from the same [`BlockHistory`] the node stores.

use crate::crypto::{format_address_bech32m, Hash32};
use crate::drivechain::{announced_keys, Bundle, TaggedKey, TaggedOutput};
use crate::drivechain_history::{
    BlockHistory, Cast, DropReason, Event, EventKind, Refunded, SlotVote,
};
use crate::params::{Network, NetworkParams};
use crate::types::{OutPoint, Output, Transaction, Utxo};

/// What a block connected to the active chain did to the drivechain state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockReport {
    pub height: u64,
    pub hash: Hash32,
    /// The vote on every slot with live candidates, like `0:up:<bundle>..(5/144) 1:down`, or empty
    /// if there was nothing to vote on (see [`SlotVote`] for what can't be told).
    pub votes: String,
    /// Deposits, new candidates, approvals, payouts, refunds and dropped candidates, one line each.
    pub events: Vec<String>,
}

impl BlockReport {
    pub fn new(params: &NetworkParams, height: u64, hash: Hash32, h: &BlockHistory) -> Self {
        let mut events = Vec::new();
        if h.treasury_created {
            events.push("treasury created".into());
        }
        events.extend(h.events.iter().filter_map(|e| {
            // Paid right away: the payment says it all.
            let is_paid = matches!(e.kind, EventKind::Approved { .. })
                && h.events.iter().any(|p| {
                    p.slot == e.slot
                        && matches!(p.kind, EventKind::Paid { .. })
                        && p.kind.bundle() == e.kind.bundle()
                });
            (!is_paid).then(|| event_line(params, height, e))
        }));
        let votes: Vec<String> = h.votes.iter().map(|v| vote(params, v)).collect();
        Self {
            height,
            hash,
            votes: votes.join(" "),
            events,
        }
    }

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

fn vote(params: &NetworkParams, v: &SlotVote) -> String {
    match v.cast {
        Cast::Abstain => format!("{}:abstain", v.slot),
        Cast::Down => format!("{}:down", v.slot),
        Cast::Up(id) => {
            let votes = v.tally.iter().find(|(b, _)| *b == id).map_or(0, |t| t.1);
            format!(
                "{}:up:{}..({votes}/{})",
                v.slot,
                hex::encode(&id[..6]),
                params.drivechain_threshold
            )
        }
    }
}

fn event_line(params: &NetworkParams, height: u64, e: &Event) -> String {
    let (net, slot) = (params.network, e.slot);
    match &e.kind {
        EventKind::Deposit { dest, amount, .. } => {
            format!(
                "deposit: slot={slot} amount={amount} dest={}",
                hex::encode(dest)
            )
        }
        EventKind::Proposed {
            bundle: b, refund, ..
        } => format!(
            "peg-out proposal included: slot={slot} {} deadline={}",
            bundle(net, b, refund.as_ref()),
            height.saturating_add(params.drivechain_period)
        ),
        EventKind::ExtraBond {
            bundle: b, amount, ..
        } => format!(
            "extra bond for the same proposal: slot={slot} bundle={} amount={amount}",
            hex::encode(b.id())
        ),
        EventKind::Approved {
            bundle: b, bond, ..
        } => format!(
            "peg-out approved, to be paid by the next treasury tx: slot={slot} {}",
            bundle(net, b, bond.as_ref())
        ),
        EventKind::Paid { bundle: b, bond } => {
            format!(
                "peg-out paid: slot={slot} {}",
                bundle(net, b, bond.as_ref())
            )
        }
        EventKind::Dropped {
            bundle: b,
            reason,
            votes,
        } => format!(
            "peg-out dropped, {}: slot={slot} bundle={} votes_before={votes}/{}",
            match reason {
                DropReason::Expired => "voting window over",
                DropReason::NoVotes => "no votes left",
                DropReason::Hopeless => "can't reach the threshold anymore",
            },
            hex::encode(b.id()),
            params.drivechain_threshold
        ),
        EventKind::Refunded { what, amount, .. } => match what {
            Refunded::Deposit(dest) => format!(
                "deposit refunded: slot={slot} amount={amount} dest={}",
                hex::encode(dest)
            ),
            Refunded::Proposal(b) => format!(
                "peg-out proposal refunded: slot={slot} {} amount={amount}",
                bundle(net, b, None)
            ),
        },
    }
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

fn deposit_dest(o: &TaggedOutput) -> Option<Hash32> {
    o.keys().iter().find_map(|k| match k {
        TaggedKey::Deposit { dest, .. } => Some(*dest),
        _ => None,
    })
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
    use crate::drivechain::{build_announcement, initial_state, Candidate};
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
        let h = BlockHistory::derive(
            &params,
            height,
            &block,
            &[],
            Some(&old),
            Some(&new),
            Default::default(),
        );
        BlockReport::new(&params, height, [0; 32], &h)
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

        let empty = report(8, Vec::new(), Vec::new());
        assert_eq!(empty.votes_suffix(), "");
        assert!(empty.events.is_empty());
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
