# Drivechain history API

A scruple node keeps a record of everything that happened to every drivechain slot since genesis: deposits, peg-out proposals and how they ended, refunds, and how each block voted. It is written together with each block, follows reorgs, and survives pruning. It is what sidechain nodes use to follow their slot, and what a block explorer needs for a drivechain section.

The treasury transaction alone is not enough for either: it pays the peg-outs of every slot, and bonds, as plain outputs that don't say which slot they came from, and nothing in a block says what was voted for or dropped.

All methods are JSON-RPC methods like any other (`{"method": ..., "params": {...}}`, with the cookie). Amounts are in grains. Everything is about the active chain.

| method               | what it returns                                                       |
| ---                  | ---                                                                   |
| `drivechain_info`    | the current state: balances, totals, live candidates, announced proposals |
| `drivechain_pegouts` | every proposal that became a candidate and what became of it          |
| `drivechain_history` | the events of all blocks, filtered and paged                          |
| `drivechain_votes`   | how each block voted                                                  |
| `drivechain_block`   | everything about one block                                            |

## Events

Every event has a `kind`, a `slot` and a `txid`, which is `null` for what the block does by itself (approvals and drops). The ones about a peg-out have its `bundle` id, `receivers: [{receiver, amount}]` and their total `amount`.

| `kind`       | meaning                                                                            | more fields |
| ---          | ---                                                                                | --- |
| `deposit`    | coins entered the slot                                                             | `dest`, `amount`, `outpoint` |
| `proposed`   | a bundle became a candidate, with its first vote                                   | `bond`, `bond_amount`, `deadline`, `outpoint` |
| `extra_bond` | another output proposing the same bundle in the same block: its bond is lost        | `bond_amount`, `outpoint` |
| `approved`   | it got enough votes: its coins left the slot                                       | `bond`, `votes` |
| `paid`       | the treasury tx paid it, usually in the block that approved it                      | `bond` |
| `dropped`    | it lost: `reason` is `expired`, `no_votes` or `hopeless` (it couldn't win anymore) | `votes` before the block |
| `refunded`   | its creator took back a deposit or proposal before it was included; `what` is `deposit` or `proposal` | `dest` and `amount`, or `bond_amount`; `outpoint` |

`bond` is who gets the bond back, `{receiver, amount}`, or `null` if nobody does. `bond_amount` is what the proposal's output carried.

An output that was funded but neither announced nor refunded is not here: until it is spent, nobody can tell it from any other output.

**A bundle id is only who gets paid and how much.** The same bundle can be proposed for several slots, and again for the same slot after it was dropped, so always show the slot next to it. `(slot, proposed.height)` identifies a single proposal.

## Methods

### `drivechain_block {height | hash}`

`{height, hash, prev_hash, timestamp, confirmations, treasury_created, events, votes, slots}`. `slots` has each slot's totals after the block. It is an error if the block is not in the active chain.

Sidechain nodes written in Rust can read the reply with `scruple::drivechain_history::SlotBlock::from_json(&reply, slot)`, which gives the slot's deposits and payouts, and nothing if the reply is malformed.

### `drivechain_history {slot?, bundle?, kinds?, from_height?, to_height?, oldest_first?, limit?, cursor?}`

`{tip_height, events, next_cursor}`. Newest first by default. Each event also has its block's `height`, `hash` and `timestamp`, its `index` in the block, and `slot_balance`, the slot's balance after the block.

### `drivechain_pegouts {slot?, bundle?, status?, height?, from_height?, to_height?, limit?, cursor?}`

`{tip_height, period_blocks, threshold, pegouts, next_cursor}`, newest first. Heights are the ones that included the proposal, and `status` is an array of `voting`, `approved` (not paid yet), `paid` and `dropped`. Each has:

```json
{
  "slot": 3,
  "status": "paid",
  "bundle": "6dff...f5f4", "amount": 999999, "receivers": [{ "receiver": "txsl1...", "amount": 999999 }],
  "bond": { "receiver": "txsl1...", "amount": 100000 }, "bond_amount": 100000,
  "votes": 144, "deadline": 3651,
  "proposed": { "height": 3363, "hash": "...", "timestamp": 1798029980, "txid": "..." },
  "approved": { "height": 3507, "hash": "...", "timestamp": 1798065000, "txid": null },
  "paid": { "height": 3507, "hash": "...", "timestamp": 1798065000, "txid": "..." },
  "dropped": null
}
```

`votes` are the current ones while voting, and the ones it ended with after that. `dropped` also has a `reason`.

### `drivechain_votes {slot?, bundle?, from_height?, to_height?, oldest_first?, limit?, cursor?}`

`{tip_height, threshold, votes, next_cursor}`. One entry per block and slot that had candidates: `{height, hash, timestamp, slot, vote, bundle, tally}`, where `vote` is `up` (on `bundle`), `down` or `abstain`, and `tally` is `[{bundle, votes}]` after the block. With `bundle`, only the blocks in which it was a candidate, whatever they voted.

Votes aren't written in blocks, only their effect is known. So a downvote on candidates that are already at 0 shows as `abstain`, and a slot whose last candidate is gone has no entry for that block.

### `drivechain_info`

Each of its `slots` has `totals` since genesis: `balance`, `deposits` (how many) and `deposited` (coins), `proposals`, `bonds` (coins they brought), `payouts` (how many) and `paid` (coins, without bonds), `bonds_returned` and `dropped`. The coins always add up:

```text
deposited + bonds = paid + bonds_returned + balance + approved but not paid yet
```

### Paging

`limit` is 100 by default and at most 1,000. If `next_cursor` is not `null` there is more: repeat the request with it as `cursor`. With newest first, blocks that arrive in the meantime don't shift the pages.

## Building an explorer section

- **Overview:** `drivechain_info` for a card per slot with its balance and totals, plus the live candidates (a bar of `votes` over `threshold`, and `deadline - tip_height` blocks left) and the announced `proposals` nobody included yet. Below it, `drivechain_history {limit: 20}` as recent activity.
- **Slot page:** the slot's card, `drivechain_pegouts {slot}` as a table, and `drivechain_history {slot, kinds: ["deposit"]}` as another.
- **Balance chart:** `drivechain_history {slot, oldest_first: true}`, plotting `slot_balance` over `timestamp` as steps.
- **Peg-out page**, at `/drivechain/<slot>/<height>`: `drivechain_pegouts {slot, height}` for its timeline from `proposed` to `paid` or `dropped`, and `drivechain_votes {slot, bundle, from_height: proposed.height, to_height: <where it ended>, oldest_first: true}` to chart its votes.
- **Search by bundle id:** `drivechain_pegouts {bundle}`, which may find several. If there are none, `drivechain_history {bundle}` can still find a refunded one.
- **Block page:** `drivechain_block {hash}`, with its events and votes.
- **Transaction page:** the events of `drivechain_block` for its block whose `txid` matches label a treasury tx's inputs and outputs, or tell that it is a refund.
- **Updates:** `wait_tip` tells when to refresh.
