# Merge-Mining with Scruple

Another chain can accept scruple's RandomX work as its own proof of work, the way Namecoin and RSK accept Bitcoin's. A scruple miner who also runs that chain spends every hash on both chains at once. That chain is the **aux chain**, and scruple is the **parent chain**.

Scruple consensus doesn't change. The miner's coinbase just pays a particular kind of address. The only scruple rule involved is a mempool policy, so that the miner can later spend that reward.

The code lives in `src/mergemine.rs`. Example aux chains (`toychain`, `lotterychain`) live in the separate `sidechains` workspace.

## 1. The commitment

Scruple has no `OP_RETURN`, so the commitment goes inside an address. The miner pays its block reward to the v2 multisig address

```text
1-of-2 {P, DC_M(aux_root)}
```

- `P` is the miner's own SQIsign public key. It is the only key that can sign, so the reward stays the miner's.
- `DC_M(aux_root)` is an 83-byte fake key: `"DC_M" | aux_root [32] | 51 zero bytes`. Nobody can sign with it, and it only carries data.

The output's `addr_hash = multisig_address_hash(1, sorted[P, DC_M(aux_root)])` commits to `aux_root`. Nothing on the scruple chain reveals `aux_root`. An aux chain gets the preimage (`P` and `aux_root`) in its proof and recomputes the hash.

### Many aux chains at once

`aux_root` is a merkle root over one leaf per aux chain:

```text
leaf     = BLAKE3("scruple-mm-leaf-v1" || chain_id [32] || aux_block_hash [32])
aux_root = merkle_root(leaves)          // the same tree scruple uses for blocks
```

`chain_id` is a 32-byte constant each aux chain picks for itself. Putting it in the leaf means one chain's block hash can't be passed off as another's. The order of the leaves doesn't matter: each proof carries its leaf's index and branch.

## 2. The proof (`AuxProof`)

An aux block includes an `AuxProof` of the scruple work behind it:

| field | meaning |
|---|---|
| `height` | scruple height of the header (it selects the RandomX seed) |
| `header` | the 85-byte scruple block header |
| `coinbase` | the scruple coinbase transaction |
| `coinbase_branch` | merkle siblings from the coinbase txid (index 0) to the block's txid root |
| `wtxid_root` | the block's wtxid root, the other half of `header.merkle_root` |
| `miner_pk` | `P` |
| `aux_index`, `aux_branch` | this chain's leaf position and merkle siblings in the aux tree |

The proof is a few hundred bytes plus one hash per tree level. It doesn't grow with the size of the scruple block.

### Verifying it

`AuxProof::verify_commitment(chain_id, aux_block_hash)` checks:

1. `coinbase.coinbase_height == height`.
2. `root_from_branch(leaf(chain_id, aux_block_hash), aux_index, aux_branch)` gives some `aux_root`, and some coinbase output pays the v2 address `commitment_address(miner_pk, aux_root)`.
3. `root_from_branch(coinbase.txid(), 0, coinbase_branch)` with `wtxid_root` rebuilds `header.merkle_root`, so the coinbase really is in that header.

The aux chain then checks the work itself:

4. `RandomX(seed(height), header) <= aux_target`. The seed follows scruple's epoch rule (`randomx_seed_height`): before the first epoch it is the genesis seed, and after that it is the hash of the scruple block at the seed height. An aux node gets the seed from its scruple node.

The header doesn't need to meet scruple's own target, and the scruple block doesn't need to end up on scruple's best chain. Each aux chain sets its own target, usually easier than scruple's, so it accepts headers that were "near misses" on scruple. That is the normal merge-mining arrangement: any hash that meets the aux target counts there, whatever happens on scruple.

## 3. Mining loop

For each aux block the miner wants to produce:

1. Build the aux candidate block and compute its hash.
2. Call scruple's `get_block_template` with a `merge_mine` param:

   ```json
   { "address": "<reward address>",
     "merge_mine": { "miner_pk": "<hex P>", "aux": [{ "chain_id": "...", "block_hash": "..." }], "amount": 5000 } }
   ```

   The node computes the leaves and `aux_root` (in `aux` order, returned as `aux_leaves` and `aux_root`). The coinbase pays `amount` grains to `1-of-2 {P, DC_M(aux_root)}` and the rest to `address`, or everything to the commitment if `amount` is omitted. Passing `aux_root` instead of `aux` works too.
3. Hash nonces with RandomX:
   - if the hash meets **scruple's** target, `submit_block` it to scruple;
   - if it meets the **aux chain's** target, build the `AuxProof` from this block and publish the aux block;
   - if either happened, or the template is stale, start again from step 1.

The same hash can meet both targets.

## 4. Spending the reward

The reward UTXO pays `1-of-2 {P, DC_M(aux_root)}`. The miner spends it with an ordinary multisig auth: both pubkeys and a signature by `P`. That reveals `DC_M(aux_root)` as the non-signing cosigner.

Scruple's mempool normally rejects a non-signing cosigner that isn't a valid SQIsign curve, as an anti-inscription rule. It makes an exception for **canonical `DC_M` keys** (tag, 32 bytes, zero padding), so this spend relays. Consensus never had a problem with it. The 32 bytes it exposes are no worse than any output's `addr_hash`.

The miner has to keep `aux_root` (or the aux block hashes) for each block it mined, because without it the reward can't be spent. The example sidechains keep the seed of `P` in their data directory for this.

## 5. Trade-offs

- **Miners run the aux chains.** Validating aux blocks is the miner's job. This is the difference from BIP-301 blind merge-mining, where sidechain block producers bid for scruple miners to commit hashes they never validate.
- **Aux chains need RandomX and a scruple node,** for the seeds. A drivechain sidechain needs a scruple node anyway.
- **Security is the share of scruple's hashrate that merge-mines the aux chain,** not all of it.
- **No scruple consensus change, and no extra UTXOs.** The commitment rides on the reward output the block creates anyway.

## 6. Examples

The separate `sidechains` workspace has two tiny merge-mined chains built on `scruple::mergemine` and pegged to drivechain slots:

- **toychain** (slot 1): secp256k1 accounts with sequence numbers, transfers and withdrawals whose fees go to whoever merge-mines the block, deposits read from scruple treasury txs, and miners voting on withdrawals.
- **lotterychain** (slot 2): the same base, with one block per hour of scruple time and a fair lottery among all accounts in every block.

Its README walks through running them against devnet nodes. That walkthrough covers deposits, transfers, a peg-out voted in by miners, and the payout landing in a scruple wallet.
