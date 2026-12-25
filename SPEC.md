# Scruple (`XSL` / `℈`) Protocol Specification

**Version:** 1.0 (Mainnet)  
**Status:** Frozen Consensus Rules — Production Launch Specification  
**Units:** `1 ℈` (`1 XSL`) = `100,000,000 grains` (`10^8`)

---

## 1. Design Goals & Frozen Consensus Constants

Scruple is a minimalist, post-quantum, CPU-mineable UTXO cryptocurrency designed for long-term ossification, bounded hardware requirements, and fair public launch.

| Parameter | Value | Notes |
| --- | --- | --- |
| Name / Ticker / Symbol | Scruple / `XSL` / `℈` (U+2108) | Base unit: `grains` |
| Subdivisions | `100,000,000` (`10^8`) grains / XSL | `u64` amounts |
| Block Subsidy (`BLOCK_REWARD`) | `100,000,000` grains (`1 XSL`) | Fixed tail emission forever; no halvings, no premine (~105,120 XSL/year) |
| Target Block Time (`T`) | `300` seconds (5 minutes) | Mainnet, Testnet, and Devnet |
| Maximum Block Size (`MAX_BLOCK_SIZE`) | `1,000,000` bytes (1 MB decimal) | Hard cap on full serialized block bytes; 1:1 weight (no witness discount) |
| Maximum Transaction Size (`MAX_TX_SIZE`) | `100,000` bytes | Full serialized transaction bytes |
| Maximum Inputs / Outputs / Auth (`MAX_TX_IO`) | `1,024` | Per transaction |
| Maximum Transactions per Block | `10,000` | Wire decode upper bound |
| Consensus Minimum Output (`CONSENSUS_MIN_OUTPUT`) | `1` grain (`0.00000001 XSL`) | Strict consensus floor on all normal and coinbase outputs (non-consensus mempool/wallet dust policy `DUST_FLOOR = 5,000` grains) |
| Block Version (`BLOCK_VERSION`) | `1` | Strict equality required |
| Address Versions (`ADDR_VERSION_SQISIGN_L1` / `ADDR_VERSION_MULTISIG_SQISIGN_L1`) | `1` / `2` | Checksummed Bech32m (`xsl1p...`/`xsl1z...` Mainnet, `txsl1...` Testnet, `dxsl1...` Devnet) & legacy `xsl1:<64-hex>` / `xsl2:<64-hex>` |
| Max Multisig Keys (`MAX_MULTISIG_KEYS`) | `15` | Upper bound `N` per `v2` multisig output / `TxAuth::Multisig` |
| Coinbase Maturity | Mainnet: `24` (~2 hr) · Testnet: `6` (~30m) · Devnet: `2` | Spendable when `spend_height >= outpoint.height + coinbase_maturity` |
| LWMA Window (`LWMA_WINDOW`) | `60` blocks | Per-block difficulty adjustment |
| RandomX Epoch Length (`RANDOMX_EPOCH_LENGTH`) | `2,048` blocks | Automatic PoW seed rotation (~7.1 days) |
| RandomX Epoch Lag (`RANDOMX_EPOCH_LAG`) | `64` blocks | Stabilization window before new seed activates |
| Max Future Block Time (`MAX_FUTURE_BLOCK_TIME`) | `1,200` seconds (20 minutes) | Relative to local node wall clock |
| Mainnet Initial / Max Target Bits | `0x1e0fffff` / `0x1f7fffff` | Compact Bitcoin-style `nBits` |
| Testnet Initial / Max Target Bits | `0x1f0fffff` / `0x207fffff` | Fast public testnet start (~4k RandomX hashes), then LWMA adapts |
| Devnet Initial / Max Target Bits | `0x200fffff` / `0x207fffff` | Fast local testing target |
| P2P Protocol Magic (`p2p_magic`) | Mainnet: `"XSL1"` (`58534C31`) · Testnet: `"XSLT"` (`58534C54`) · Devnet: `"XSLD"` (`58534C44`) | Per-network 4-byte transport frame prefix; cross-network peers reject immediately |
| Default P2P / RPC Ports | Mainnet & Devnet: `18333` / `18332` · Testnet: `28333` / `28332` | Used automatically when `--p2p` / `--rpc` are omitted |

No general-purpose scripting VM, no `OP_RETURN`, and no witness discount exist in consensus.

---

## 2. Cryptographic Primitives & Domain Separation

### 2.1 Domain-Separated BLAKE3

All consensus hashing uses BLAKE3-256 with explicit ASCII domain prefix concatenation:

```text
H(domain, data) = BLAKE3(domain || data)
```

| Domain Tag (ASCII bytes) | Input (`data`) | Purpose |
| --- | --- | --- |
| `scruple-addr-v1` | `pubkey` (83 B) | 32-byte v1 single-key address hash |
| `scruple-addr-v2` | `threshold (1 B) \|\| n (1 B) \|\| pubkey_0 (83 B) \|\| ... \|\| pubkey_{n-1} (83 B)` | 32-byte v2 M-of-N multisig address hash (`1 <= threshold <= n <= 15`, strictly ascending pubkeys) |
| `scruple-txid-v1` | `encode_body(tx)` | Non-malleable transaction ID (excludes `auth`) |
| `scruple-wtxid-v1` | `encode(tx)` | Full witness transaction ID (includes `auth`) |
| `scruple-sighash-v1` | `txid \|\| Σ(utxo.txid \|\| encode(utxo.output))` | Reorg-safe signature digest |
| `scruple-merkle-leaf` | `leaf_hash` (32 B) | Binary Merkle tree leaf node |
| `scruple-merkle-node` | `left_32 \|\| right_32` (64 B) | Binary Merkle tree internal node |
| `scruple-block-root-v1` | `tx_root_32 \|\| wt_root_32` (64 B) | Dual Merkle root committed in block header |
| `scruple-header-v1` | `header_bytes` (85 B) | Canonical 32-byte block hash / identifier |
| `scruple-genesis-v1` | `genesis_seed \|\| genesis_timestamp (u64_le)` | Genesis block `prev_hash` commitment & burn output |
| `scruple-rx-genesis` | `genesis_seed \|\| genesis_timestamp (u64_le)` | RandomX Epoch-0 seed hash |
| `scruple-hd-v1` | `master_seed (64 B) \|\| index (u32_le)` | Deterministic HD child seed derivation (wallet standard) |
| `scruple-rbf-shrink-v1` | `old_txid (32 B) \|\| new_txid (32 B)` | Non-consensus Ownership-Proven FSS-RBF change-shrink proof (`MSG_TX_BUMP`) |

### 2.2 SQIsign Round-3 Level 1 (Compressed Format)

Scruple uses pure-Rust NIST Round-3 SQIsign Security Level 1:

- **Public Key (`PK_LEN`):** exactly `83` bytes (`PublicKey::<Level1>::to_bytes()`).
- **Compressed Signature (`SIG_LEN`):** exactly `176` bytes (`Signature::compress().to_bytes()`).
- **Tagged Auth Footprint:** `260` bytes (`1 B tag + 83 B pk + 176 B sig`) per unique `v1` signing address; `4 + 83*N + 177*M` bytes per unique `v2` M-of-N multisig address (e.g. `607` bytes for 2-of-3).
- **Address Derivation (`v1` Single-Key):**
  ```text
  addr_hash = BLAKE3("scruple-addr-v1" || pubkey_83)
  bech32m   = bech32m_encode(hrp, witness_ver=1, addr_hash)   // xsl1p... / txsl1p... / dxsl1p...
  legacy    = "xsl1:" || lowercase_hex(addr_hash)
  ```
- **Address Derivation (`v2` Native M-of-N Multisig):**
  Requires `1 <= threshold <= N <= 15` (`MAX_MULTISIG_KEYS`) and strictly ascending `pubkeys[0] < pubkeys[1] < ... < pubkeys[N-1]` (lexicographical byte order):
  ```text
  addr_hash = BLAKE3("scruple-addr-v2" || u8(threshold) || u8(N) || pubkeys[0] || ... || pubkeys[N-1])
  bech32m   = bech32m_encode(hrp, witness_ver=2, addr_hash)   // xsl1z... / txsl1z... / dxsl1z...
  legacy    = "xsl2:" || lowercase_hex(addr_hash)
  ```
  Bech32m (BIP-350) carries a 6-character BCH checksum and network HRP (`xsl` Mainnet, `txsl` Testnet, `dxsl` Devnet) so typos and cross-network sends are rejected client-side; legacy `xsl1:`/`xsl2:` hex remains accepted for backward compatibility.
- **Non-SUF-CMA Immunity:** Because SQIsign signatures are not strongly unforgeable under chosen message attacks (an observer could potentially transform one valid signature into another valid signature for the same message), Scruple completely excludes the `auth` section from `txid`, while still committing to full signatures via `wtxid` inside the block header's `merkle_root`.

---

## 3. Canonical Binary Wire Format

Every consensus object has a **single canonical byte representation**. Non-canonical encodings and trailing bytes are consensus-invalid and MUST be rejected during decoding.

### 3.1 Primitive Types

- `u8`: 1 byte unsigned integer.
- `u32_le`: 4-byte little-endian unsigned integer.
- `u64_le`: 8-byte little-endian unsigned integer.
- `varint`: Canonical unsigned LEB128 (`u64`):
  - Emits 7 bits per byte (LSB first); bit 7 (`0x80`) is `1` on all bytes except the final byte.
  - **Strict minimality rule:** A multi-byte varint MUST NOT end in a `0x00` byte (e.g. `[0x80, 0x00]` is rejected as `NonCanonicalVarint`).
  - **Overflow rule:** At most 10 bytes; in the 10th byte (`shift == 63`), payload bits MUST be `<= 1` (otherwise `VarintOverflow`).
- **EOF rule:** Decoding a standalone `Transaction` or `Block` MUST consume every byte in the buffer; any trailing bytes are rejected (`TrailingBytes`).

### 3.2 Block Header (`85` Bytes Fixed)

| Offset | Length | Field | Type | Description |
| --- | --- | --- | --- | --- |
| `0` | `1` | `version` | `u8` | Must be `1` (`BLOCK_VERSION`) |
| `1` | `32` | `prev_hash` | `[u8; 32]` | Parent block's `block_hash` (`genesis_commitment(params)` for genesis) |
| `33` | `32` | `merkle_root` | `[u8; 32]` | Dual `txid`/`wtxid` Merkle commitment |
| `65` | `8` | `timestamp` | `u64_le` | Unix timestamp (seconds) |
| `73` | `4` | `target_bits` | `u32_le` | Compact PoW target (`nBits`) |
| `77` | `8` | `nonce` | `u64_le` | PoW nonce |

- **Block Identifier:** `block_hash = BLAKE3("scruple-header-v1" || header[0..85])`.
- **PoW Input:** RandomX hashes the exact same 85-byte serialized header (`header[0..85]`).

### 3.3 Compact `OutPoint`

Instead of 36-byte `(txid, vout)` pointers, Scruple references UTXOs by their immutable chain position (~3–5 bytes on-chain):

```text
OutPoint :=
    height    : varint(u64)   // block height creating the UTXO
    tx_index  : varint(u32)   // transaction index within that block (0 = coinbase)
    out_index : varint(u32)   // output index within that transaction
```

Ordering of `OutPoint` is lexicographical on `(height, tx_index, out_index)`.

### 3.4 `Output`

```text
Output :=
    addr_version : u8          // must be 1 (xsl1 single-key) or 2 (xsl2 M-of-N multisig)
    addr_hash    : [u8; 32]    // scruple-addr-v1 or scruple-addr-v2 commitment
    amount       : varint(u64) // grains; consensus >= 1 (mempool/wallet policy >= 5,000)
```

Ordering of `Output` is lexicographical on `(addr_version, addr_hash, amount)`.

### 3.5 `TxAuth` (Tagged Canonical Encoding)

Each `TxAuth` entry begins with a 1-byte version tag matching the spent output's `addr_version`:

```text
TxAuth :=
    tag : u8
    if tag == 1:                                     // SingleSig (260 bytes fixed)
        pubkey     : [u8; 83]                        // SQIsign Round-3 Level 1 public key
        sig        : [u8; 176]                       // SQIsign Round-3 Level 1 compressed signature
    else if tag == 2:                                // Multisig (4 + 83*n + 177*m bytes)
        threshold  : u8                              // 1 <= threshold <= n
        n          : u8                              // 1 <= n <= 15 (MAX_MULTISIG_KEYS)
        pubkeys    : [u8; 83][n]                     // strictly ascending lexicographical order
        m          : u8                              // must equal threshold (m == threshold)
        sigs       : (signer_idx: u8, sig: [u8; 176])[m] // strictly ascending signer_idx < n
    else:
        INVALID
```

Strict canonical decode rules (enforced during wire decoding AND consensus validation):
1. Unknown `tag` values (anything other than `1` or `2`) are rejected.
2. For `tag == 2`, `threshold == 0`, `n == 0`, `n > 15`, `threshold > n`, and `m != threshold` are rejected.
3. Remaining input bytes MUST cover `n * 83 + 1 + threshold * 177` before allocating vectors.
4. `pubkeys` MUST be strictly ascending (`pubkeys[i-1] < pubkeys[i]`, forbidding duplicates and permutations).
5. `signer_idx` values MUST satisfy `signer_idx < n` and be strictly ascending (`signer_idx[i-1] < signer_idx[i]`, forbidding duplicate signer reuse and permutation malleability).

### 3.6 `Transaction`

```text
TransactionBody :=
    flag : u8                                   // 1 = coinbase, 0 = normal spend
    if flag == 1:
        coinbase_height : varint(u64)
    else if flag == 0:
        input_count     : varint(usize <= 1024)
        inputs          : OutPoint[input_count]
    else:
        INVALID
    output_count        : varint(usize <= 1024)
    outputs             : Output[output_count]

Transaction :=
    body : TransactionBody
    if flag == 0:
        auth_count      : varint(usize <= 1024)
        auth            : TxAuth[auth_count]
```

Coinbase transactions (`flag == 1`) serialize **no** `inputs` and **no** `auth` trailer.

### 3.7 `Block`

```text
Block :=
    header       : BlockHeader (85 bytes)
    tx_count     : varint(usize <= 10000)
    transactions : Transaction[tx_count]
```

Total serialized `Block` length MUST satisfy `block.to_bytes().len() <= 1,000,000`.

---

## 4. Transaction Identifiers, Sighash, Merkle Tree & Canonical Sorting

### 4.1 Non-Malleable `txid` and Witness `wtxid`

```text
txid(tx)  = BLAKE3("scruple-txid-v1"  || encode_body(tx))
wtxid(tx) = BLAKE3("scruple-wtxid-v1" || encode(tx))
```

### 4.2 Reorg-Safe Sighash (Zero Extra On-Chain Bytes)

Because compact `OutPoint(height, tx_index, out_index)` pointers are positional, a deep chain reorganization could otherwise map the same coordinates to a different UTXO. Scruple eliminates this completely with zero extra on-chain bytes by binding every spent UTXO's exact creating `txid` and full `Output` into the signed digest:

```text
sighash(tx, spent_utxos) = BLAKE3(
    "scruple-sighash-v1"
    || txid(tx)
    || spent_utxos[0].txid || encode(spent_utxos[0].output)
    || spent_utxos[1].txid || encode(spent_utxos[1].output)
    || ...
    || spent_utxos[m-1].txid || encode(spent_utxos[m-1].output)
)
```

This simultaneously guarantees:
1. **100% Reorg Safety:** A signature cannot be replayed against a different UTXO at the same `(height, tx_index, out_index)`.
2. **Exact Fee Commitment:** Every input amount and every output amount (via `txid`) is cryptographically bound, protecting hardware/offline signers against fee-drain attacks.

### 4.3 Dual Block Merkle Root

Given a non-empty list of 32-byte leaves `L[0..k]`:
1. Transform each leaf: `N[i] = BLAKE3("scruple-merkle-leaf" || L[i])`.
2. While `N.len() > 1`, pair adjacent nodes `(left, right)` (duplicating the last node if `N.len()` is odd) and replace with `BLAKE3("scruple-merkle-node" || left || right)`.
3. For an empty list, return `[0u8; 32]`.

The block header commits to both `txid` and `wtxid` trees:

```text
tx_root     = merkle_root([tx.txid()  for tx in block.transactions])
wt_root     = merkle_root([tx.wtxid() for tx in block.transactions])
merkle_root = BLAKE3("scruple-block-root-v1" || tx_root || wt_root)
```

### 4.4 Mandatory Canonical Sorting & Signature Deduplication

Every non-coinbase transaction MUST satisfy all of the following consensus rules:

1. **Size & Bounds:** `encode(tx).len() <= 100,000`; `1 <= inputs.len() <= 1,024`; `1 <= outputs.len() <= 1,024`; `1 <= auth.len() <= inputs.len()`.
2. **Strict Ascending Inputs:** For all `i`, `inputs[i] < inputs[i+1]`. This guarantees canonical ordering and forbids duplicate inputs in a single pass.
3. **Non-Decreasing Outputs:** For all `i`, `outputs[i] <= outputs[i+1]`. Eliminates change-position wallet fingerprinting.
4. **Output Validity:** Every output has `addr_version` in `{1, 2}`, `amount >= 1` (`CONSENSUS_MIN_OUTPUT`), and `sum(outputs.amount)` does not overflow `u64`. (Mempool relay and wallet builders enforce the higher non-consensus policy floor `DUST_FLOOR = 5,000` grains.)
5. **UTXO Resolution & Maturity:** Every `OutPoint` exists in the active UTXO set; if `utxo.is_coinbase`, then `spend_height >= outpoint.height + coinbase_maturity`; `sum(inputs.amount)` does not overflow `u64` and `sum(inputs.amount) >= sum(outputs.amount)`.
6. **Deduplicated, Strictly Sorted Auth (Mixed `v1`/`v2` Supported):** Compute the sorted unique set of `(addr_version, addr_hash)` pairs across all spent UTXOs. For every `a` in `tx.auth`, validate its canonical structure (for `v2` multisig: `1 <= threshold <= pubkeys.len() <= 15`, strictly ascending `pubkeys`, `sigs.len() == threshold`, strictly ascending `signer_idx < pubkeys.len()`) and derive `(a.addr_version(), a.addr_hash())`. The resulting list MUST be strictly ascending (`auth_addr[i] < auth_addr[i+1]`) and MUST equal the sorted unique spent `(addr_version, addr_hash)` set 1-to-1. Spending multiple UTXOs belonging to the same `xsl1:` or `xsl2:` address requires only **one** `TxAuth` entry, and a single transaction may cleanly mix `xsl1:` and `xsl2:` inputs.
7. **SQIsign Verification:** For every `a` in `tx.auth`, verify over `sighash`:
   - `SingleSig`: `verify_compressed(a.pubkey, sighash, a.sig)` MUST succeed.
   - `Multisig`: for all `M = a.threshold` pairs `(signer_idx, sig)` in `a.sigs`, `verify_compressed(a.pubkeys[signer_idx], sighash, sig)` MUST succeed.
8. **Fee:** `fee = sum(inputs.amount) - sum(outputs.amount)`.

### 4.5 Block Validation Rules

For a candidate block at `height = parent.height + 1`:
1. `block.to_bytes().len() <= 1,000,000`.
2. `header.version == 1`.
3. `header.prev_hash` refers to a known valid block (`parent`).
4. **Timestamp:** `header.timestamp > MTP_11(parent)` (where `MTP_11` is the element at `len / 2` of the sorted timestamps of up to 11 consecutive ancestors ending at `parent`), and `header.timestamp <= local_unix_time + 1,200`.
5. **Difficulty:** `header.target_bits == next_target_bits(params, recent_headers(parent, 61))`.
6. **Proof-of-Work:** `RandomX(seed(height, parent), header[0..85]) <= bits_to_target(header.target_bits)`.
7. **Merkle Root:** `transactions` is non-empty and `header.merkle_root == Block::compute_merkle_root(&transactions)`.
8. **Coinbase (`transactions[0]`):** `coinbase_height == Some(height)`, `inputs` and `auth` are empty, `1 <= outputs.len() <= 1,024`, every output has `addr_version` in `{1, 2}` (allowing mining directly to an `xsl2:` multisig vault) and `amount >= 1` (`CONSENSUS_MIN_OUTPUT`), and `sum(cb.outputs) <= BLOCK_REWARD + total_fees` (checked `u64`).
9. **Non-Coinbase Transactions (`transactions[1..]`):** Validated sequentially against the pre-block UTXO set at `spend_height = height`. Spent inputs are removed immediately upon validating each transaction (preventing intra-block double spends), while newly created coinbase and transaction outputs are inserted into the UTXO set only **after** all transactions in the block succeed (prohibiting intra-block unconfirmed chaining).
10. **Fork Choice:** Cumulative work `cum_work(B) = cum_work(parent) + work_from_bits(B.target_bits)` (saturating `U256`). The active chain is the valid chain with strictly greatest `cum_work`.

---

## 5. RandomX Proof-of-Work & Epoch Rotation

### 5.1 Compact Target (`target_bits`) and Work

`target_bits` is a 32-bit unsigned compact encoding:
- `exp = bits >> 24` — MUST satisfy `1 <= exp <= 32`.
- `mant = bits & 0x00ff_ffff` — MUST satisfy `mant != 0` and `(mant & 0x0080_0000) == 0`.
- The 3 big-endian bytes of `mant` are placed starting at byte index `32 - exp` of a 32-byte zero-initialized big-endian buffer (truncated at index 32 if `exp < 3`), yielding a 256-bit unsigned integer `target`.
- A 32-byte RandomX hash `H` (interpreted as a big-endian 256-bit unsigned integer) satisfies PoW iff `H <= target`.
- Block work is defined deterministically as:
  ```text
  work(target) = floor(2^256 / (target + 1))
               = floor((2^256 - 1 - target) / (target + 1)) + 1
  ```
  (with `work(2^256 - 1) = 1`).

### 5.2 Automatic Epoch Rotation (No PoW Hard Forks)

RandomX uses a 32-byte seed key that rotates every `2,048` blocks with a `64`-block lag so nodes can pre-initialize the next epoch's cache/dataset without stalling:

```text
if height < 2048 + 64:                      // heights 1 ..= 2111
    seed = genesis_randomx_seed(params)
else:                                       // height >= 2112
    seed_height = floor((height - 64) / 2048) * 2048
    seed        = ancestor_block_hash(parent, seed_height)
```

Because `seed` is looked up along the candidate header's own ancestor chain, competing forks compute their RandomX keys deterministically without consensus ambiguity.

- **Validating nodes** run RandomX in **Light Mode** (~256 MB RAM).
- **Solo miners** may enable **Full-Memory Mode** (~2 GB shared `RandomXDataset` across `N` worker threads) for ~10x higher CPU hashrate on identical consensus rules.

---

## 6. Per-Block LWMA Difficulty Adjustment

Difficulty is recalculated for every block using an integer Linearly Weighted Moving Average (LWMA) over up to `LWMA_WINDOW = 60` preceding intervals (`N + 1` headers `H[0..=N]` ordered oldest to newest, where `H[N]` is the parent tip):

1. If `headers.len() < 2` (i.e. mining Block 1 on top of Genesis): return `params.initial_target_bits`.
2. Let `N = min(headers.len() - 1, 60)` and `T = 300`.
3. Initialize `prev_ts = H[0].timestamp`. For `k = 1 ..= N`:
   - `this_ts_k = max(H[k].timestamp, prev_ts.saturating_add(1))`
   - `dt_k = clamp(this_ts_k - prev_ts, 1, 6 * T)`  (clamped to `[1, 1800]` seconds with monotonic `prev_ts` to resist timestamp-alternation manipulation).
   - `prev_ts = this_ts_k`
   - `weighted_solvetimes += k * dt_k` (saturating `u64`).
   - `sum_work += work_from_bits(H[k].target_bits)` (saturating `U256`).
4. Compute target work using exact 320-bit intermediate multiplication (`U256::mul_div_u64`) to prevent intermediate overflow:
   ```text
   expected_weighted = T * N * (N + 1) / 2
   avg_work          = floor(sum_work / N)
   next_work         = floor((avg_work * expected_weighted) / max(weighted_solvetimes, 1))
   ```
5. Convert back to target:
   ```text
   raw_target = max_target                               if next_work == 0
              = max(floor((2^256 - 1) / next_work), 1)   otherwise
   ```
6. Apply single-block smooth clamp relative to the tip (`tip_target = min(bits_to_target(H[N].target_bits), max_target)`):
   ```text
   min_step = min(max(floor(tip_target / 2), 1), max_target)
   max_step = max(min(tip_target * 2, max_target), min_step)
   clamped  = min(clamp(raw_target, min_step, max_step), max_target)
   ```
7. Return `target_to_bits(clamped)`.

All arithmetic is exact unsigned integer math (`u64` / `U256`) with zero floating-point operations.

---

## 7. Deterministic Genesis Block & Epoch-0 Seed

Each network (`mainnet`, `testnet`, `devnet`) derives a deterministic, hardcoded Genesis Block (`Height 0`) and RandomX Epoch-0 Seed (`Heights 1..=2111`) directly from its network seed and genesis timestamp with zero external dependencies.

### 7.1 Genesis Commitment & Epoch-0 Seed Derivation

Let `genesis_seed` be the ASCII network seed (`"scruple-mainnet-genesis-v1"` for Mainnet, `"scruple-testnet-genesis-v1"` for Testnet, `"scruple-devnet-genesis-v1"` for Devnet) and `genesis_timestamp` be the `u64` Unix timestamp (little-endian; `1796421600` for Mainnet — `2026-12-04 22:00:00 UTC` / `2026-12-04 17:00:00 EST` — and `1796256000` for Testnet and Devnet):

```text
genesis_preimage     = genesis_seed || genesis_timestamp (u64_le)

genesis_commitment   = BLAKE3("scruple-genesis-v1" || genesis_preimage)
genesis_randomx_seed = BLAKE3("scruple-rx-genesis" || genesis_preimage)
```

The deterministic **Genesis Block (Height 0)** is constructed as:
- `transactions = [Transaction::new_coinbase(height=0, reward_addr=genesis_commitment, amount=100_000_000)]` (unspendable burn output; never inserted into the active UTXO set)
- `header.version = 1`
- `header.prev_hash = genesis_commitment`
- `header.merkle_root = Block::compute_merkle_root(&transactions)`
- `header.timestamp = genesis_timestamp`
- `header.target_bits = params.initial_target_bits`
- `header.nonce = 0`
- `genesis_hash = header.block_hash() = BLAKE3("scruple-header-v1" || header[0..85])`

### 7.2 Inspecting the Genesis Block

Run the deterministic genesis inspector locally for any network:

```bash
scruple genesis --network mainnet
```

Confirm that the printed `genesis_hash` and `randomx_epoch0_seed` match the running node (`scruple info`) bit-for-bit.

---

## 8. Non-Consensus Node Policy & Transport Overview

The following rules are **local node/network policy** (not consensus-critical, so nodes may tune limits without forking):

- **Mempool Anti-DoS, Policy Dust, Ownership-Proven FSS-RBF & 0-Conf Protection:**
  - Minimum relay fee rate: `1 grain / byte` (`MIN_RELAY_FEE_PER_BYTE`).
  - Mempool/wallet dust floor: `5,000` grains (`DUST_FLOOR`, `0.00005 XSL`), enforced on mempool acceptance and wallet coin selection while keeping consensus minimum output at `1` grain so fee-market changes never require a consensus fork.
  - Anti-inscription standardness policy: mempool/relay and wallet builders cap standard transactions at `64` outputs (`MAX_STANDARD_TX_OUTPUTS`, leaving consensus `MAX_TX_IO = 1,024` unchanged so input consolidation still supports up to 1,024 inputs), and mempool admission validates that **every** cosigner public key in `TxAuth::Multisig` (including the `N - M` non-signing keys) encodes a genuine SQIsign Level 1 supersingular curve with canonical `hint_pk` and full `E[2^f]` torsion basis. Non-standard rejections never penalize or ban relaying peers, and consensus-valid blocks containing non-standard transactions remain accepted.
  - Bounded mempool memory cap: `50,000,000` bytes (`MAX_MEMPOOL_BYTES`), evicting lowest fee-rate transactions when full, plus a 72-hour expiration TTL (`DEFAULT_MEMPOOL_TTL_SECS = 259,200`) and periodic 5-minute rebroadcast of aged unconfirmed transactions.
  - **Ownership-Proven First-Seen-Safe RBF (`MSG_TX_BUMP = 12`):** Stuck unconfirmed transactions can be fee-bumped without compromising 0-conf commerce. A `TxBump { tx, shrink_proofs }` replaces conflicting mempool transaction(s) iff: (a) `tx` strictly raises both the fee rate (`>= max_old_rate + 1 gr/B`) and total fee (`>= sum_old_fees + new_size * 1 gr/B`); (b) every output of every conflicted mempool transaction is preserved at its exact original `(addr_version, addr_hash, amount)` (exact multiset match), EXCEPT any output modified or removed MUST be accompanied by a valid `TxAuth` signature over `BLAKE3("scruple-rbf-shrink-v1" || old_txid || new_txid)` proving the *output recipient* (i.e. the sender's own change key) authorized modifying or shrinking it (capped at `MAX_RBF_SHRINK_PROOFS = 4`). A sender with a single UTXO can shrink their own change to bump the fee, or add extra confirmed UTXOs (0 shrink proofs) for 1-output Send Max txs, while merchants' 0-conf outputs can **never** be reduced, redirected, or removed on honest nodes.
  - **Zero-Conf Double-Spend Proofs (`MSG_DSPROOF = 13`):** Whenever a node receives a cryptographically valid conflicting transaction that attempts an unauthorized double-spend (without valid FSS-RBF shrink proofs), it rejects the conflict, constructs a compact `DoubleSpendProof { outpoint, original_txid, conflicting_tx }`, broadcasts it to all peers via `MSG_DSPROOF`, and exposes `"double_spend_detected": true` on `get_tx` and the `dsproofs` RPC endpoint.
- **Persistent Storage, Pruning, Ever-Seen Address Index & Transaction Index:**
  - Disk-backed embedded database (`redb`) storing headers, height index, cumulative work, active UTXO set, raw block bytes, per-block undo logs (for fast, bounded-RAM restarts and reorgs), a compact `seen_addrs` table (32 B per ever-confirmed `addr_hash`, surviving spends and pruning so HD gap-limit recovery never stops early across 20+ spent addresses), and an optional `tx_index` table (`txid [32 B] -> (height u64_le, tx_index u32_le)`).
  - Optional pruning (`--prune <N>`, CLI/GUI minimum `288` blocks) retains all headers, the full active UTXO set, and `seen_addrs` while discarding raw block bodies and undo logs older than the most recent `N` blocks.
  - Optional `--txindex` maintains `tx_index` atomically across tip extensions and chain reorganizations (backfilling from unpruned blocks on startup if needed) and is mutually exclusive with `--prune` / pruned databases.
- **P2P Transport, Discovery & Privacy:**
  - Framed TCP (`[4B p2p_magic][1B kind][4B len_le][payload]`, `MAX_FRAME_LEN = MAX_BLOCK_SIZE + 128`) where `p2p_magic` is per-network (`"XSL1"` Mainnet, `"XSLT"` Testnet, `"XSLD"` Devnet), so peers from different networks reject each other immediately at the 4-byte framing header.
  - Persistent peer connections with `Ping`/`Pong` keepalives, bounded slots (`MAX_OUTBOUND = 8`, default `MAX_INBOUND = 128`, configurable via `--max-inbound` up to `1,024`), `/16` IPv4 and `/32` IPv6 outbound subnet diversity for all gossiped/DNS/persisted peers (while operator-specified `--peer` / RPC `add_peer` targets bypass subnet diversity to permit home-LAN full-mesh clusters), `GetPeers`/`Peers` gossip with reachability feeler verification for wildcard/NAT-forwarded listeners, headers-first sync with global cross-peer in-flight block deduplication (`GetHeaders` → `Headers` → `GetBlock` → `Block`), and misbehavior ban scoring (threshold `100` → 1-hour IP ban).
  - **Default Discoverable P2P & `--no-listen` / `--external-addr`:** Both `scruple node` and `scruple-gui` bind P2P to `0.0.0.0:<default_p2p_port>` and announce by default (peers verify reachability via a short `MSG_HELLO` feeler dial on `remote_ip:<port>` before gossiping; hairpin-NAT self-dials are caught automatically via an initial 64-bit `MSG_PING` nonce). Pass `--no-listen` to opt out (outbound-only private mode: `max_inbound = 0`, empty `MSG_HELLO` address). `--external-addr <PUBLIC_IP>:<port>` remains available as an optional explicit override.
  - **DNS Seed Bootstrapping & `peers.json` Persistence:** Built-in DNS seeds (`seed{1,2,3}.scruple.money:18333` on Mainnet, `seed{1,2,3}.testnet.scruple.money:28333` on Testnet, disabled via `--no-dns-seeds`) are resolved asynchronously via `ToSocketAddrs` on startup and periodically when isolated (`0` connected peers), expanding all returned `A`/`AAAA` records into candidate peers; DNS failures log gently and never panic or ban. Healthy non-banned peers are persisted atomically to `<data-dir>/peers.json` (mode `0600`, capped at `256` entries) periodically and on clean shutdown, and reloaded on restart.
  - **Dandelion++ & Fast-Fluff POS Mode:** Originated transactions enter a stem phase routed along a per-epoch (10-minute) relay peer with an embargo timer (20 seconds) that automatically falls back to fluff broadcast if the transaction is not observed fluffed (and defers flushing while a node has `0` peers so locally submitted transactions are never silently dropped during brief disconnects). Senders may pass `fast_fluff: true` (CLI `--fast-fluff`) on `submit_tx` to bypass stem delay for instant 0-conf POS commerce.
- **JSON-RPC Authentication & Explorer Endpoints:**
  - Local HTTP JSON-RPC server generates a fresh 32-byte random hex `.cookie` file (Unix mode `0600`) in `--data-dir` on every node startup/restart (replacing any previous token) and requires valid `X-Scruple-Cookie` or HTTP Basic (`__cookie__:<hex>`) authentication using constant-time comparison on every request.
  - `info` reports chain/mempool/peer status including `txindex: bool`, `clock_skew_warnings: u64`, and `dsproof_count: usize`.
  - `wait_tip` (`{"tip_hash": "<hex>", "timeout_ms": N}`) long polls: it answers with the `info` fields plus `changed`, `waited_ms`, `timeout_ms_applied` and `timeout_clamped` as soon as the active tip differs from `tip_hash` (a reorg or an equal height tip change included), or when `timeout_ms` passes with the tip unchanged. `timeout_ms` is clamped to `RPC_REQUEST_DEADLINE` (15 s) and to what is left of the request deadline (omitted or `null` means the 15 s cap, and `timeout_clamped` is true only when `timeout_ms` asked for more than 15000), `tip_hash` must be a known header, and at most 32 waiters in total and 8 per non-loopback IP are served at once (loopback callers share only the 32; beyond that the usual `503` text). Shutdown releases every waiter with `node is shutting down`. It needs the same cookie as every call.
  - `seen_addresses` (`{"addr_hashes": [...]}`) returns the subset of address hashes ever confirmed on-chain (including spent/pruned outputs) or currently present in the mempool.
  - `bump_tx` (`{"bump_hex": "<hex>"}`) validates and relays an Ownership-Proven FSS-RBF `TxBump`.
  - `dsproofs` lists active 0-conf double-spend proofs; `get_tx` also reports `"double_spend_detected": bool`.
  - `get_tx` (`{"txid": "<64-hex>"}`) returns decoded transaction details, resolved input prevouts (`address`, `amount`), `fee`, `fee_per_byte`, `confirmations`, `double_spend_detected`, and `raw_hex` for mempool transactions (always available) and confirmed transactions (requires `--txindex`).
  - `get_block` (`{"height": <u64>}` or `{"hash": "<64-hex>"}`, optional `"verbose": true`) returns block metadata and raw hex; when `verbose: true`, also includes decoded `"txs"` with resolved inputs, outputs, and fees.
  - `get_headers` (optional `"from_height"`, optional `"count"` defaulting to `100` and capped at `2000`; omitting `from_height` returns the most recent `count` headers ending at tip) returns `{ tip_height, headers }` including per-block PoW `work` (64-char hex), `tx_count`, and `bytes`.
- **HD Encrypted Wallet Standard:**
  - 24-word BIP-39 mnemonic (from OS RNG or Bring-Your-Own-Entropy dice rolls `scruple-byoe-dice-v1`, coin flips `scruple-byoe-coins-v1`, 64-char hex `scruple-byoe-hex-v1`, or text `scruple-byoe-text-v1`) → 64-byte seed → `child_seed = BLAKE3("scruple-hd-v1" || master_seed_64 || index_u32_le)` → `ChaCha20Rng::from_seed(child_seed)` → deterministic SQIsign Round-3 Level 1 keypairs, supporting gap-limit (`DEFAULT_GAP_LIMIT = 20`) UTXO recovery across all receiving and change addresses.
  - Optional at-rest encryption using Argon2id KDF (`m=19456 KiB, t=2, p=1`) + ChaCha20-Poly1305 AEAD with atomic `0600` file writes and secret zeroization on drop, pending outgoing UTXO tracking, per-UTXO freezing (`frozen_outpoints`), address/UTXO labeling (`labels`), and exact byte-rate coin control & Send Max sweeps.

---

## 9. Drivechain Peg (BIP-300-Style Soft Fork, Experimental)

Drivechain is always active from genesis. There are `6` fixed sidechain slots, a voting window of `drivechain_period` blocks for each peg-out candidate (Mainnet `26,280` ≈ 3 months, Testnet `288` = 24 hours, Devnet `20`) and a payout threshold of `drivechain_threshold` net upvotes (Mainnet `13,140`, Testnet `144`, Devnet `10`). Old nodes see ordinary `1-of-2` multisig outputs whose only signing key has a public secret.

### 9.1 Keys

- **Treasury key `K`:** `generate_keypair_from_seed(BLAKE3("scruple-drivechain-key-v2"))`. Anyone can sign with it.
- **Tagged fake keys** (83 bytes, zero padded). A key is tagged only if it parses canonically: zero padding, `slot < 6`, and for `DC_W` a supported receiver version and `amount >= 1`. Anything else, including a real pubkey that happens to start with a tag, is an ordinary key.

```text
DC_W | slot u8 | receiver_version u8 | receiver_hash [32] | amount u64_le   // peg-out candidate
DC_D | slot u8 | sidechain_dest [32]                                         // deposit
DC_S | state_hash [32]                                                       // treasury state commitment
```

Every drivechain output pays the v2 address `1-of-N {K, X..}`, or `1-of-N {K, X.., P}` where `P` is the creator's **refund key** (any key other than `K` or a tagged key). `X..` is either a single `DC_D` (or `DC_S`) key, or the `DC_W` keys of a **bundle**: `1` to `13` distinct receivers of the same slot, one key each, whose amounts sum to at most `u64::MAX` (with `K` and `P` that fills a `15`-key multisig). The tagged keys become public when the output is spent, because multisig auth reveals all pubkeys.

A bundle's receivers are approved and paid together. It is identified by `bundle_id = BLAKE3("scruple-dc-bundle-v1" || bundle)`, where `bundle = count u8 || for each receiver, sorted by (version, hash, amount): receiver_version receiver_hash amount_u64_le`.

### 9.2 State

```text
State := treasury Option<OutPoint>, slots[6] := (balance u64, candidates [<= 3] (bundle, votes u32, height u64, bond Option<Output>)),
         owed [(slot, bundle, bond Option<Output>)], committed Hash32
state_hash = BLAKE3("scruple-dc-state-v2" || for each slot: balance u64_le || count u8 || for each candidate: bundle votes_u32_le height_u64_le)
```

A candidate's `height` is the height of the block that added it to the drivechain state. Its voting window ends at its **deadline**, `height + drivechain_period`. Candidates keep the order they were added in. Its `bond` is the refund of the proposal bond: the whole amount of the first treasury tx input carrying the bundle (in input order), to the v1 address of that output's refund key `P`, or none if it has no `P`. The bond is not part of `bundle_id`, so the bundle is only who gets paid, and anyone can propose it and get their own bond back. Nor is it part of `state_hash`: every node reads it from the treasury tx and votes can't change it.

The state advances on every block, but the treasury only moves in treasury txs. So the treasury UTXO pays `1-of-2 {K, DC_S(committed)}`, where `committed` is the `state_hash` right after the last treasury tx. `owed` lists approved peg-outs not paid yet. Neither `owed` (always empty right after a treasury tx) nor `committed` is part of `state_hash`. Before the treasury exists, the first non-coinbase output paying the initial (empty) state's address becomes the treasury, and `committed` is that state's hash.

### 9.3 Block Rules

1. An input whose auth reveals a `DC_W` or `DC_D` key alongside `K` is valid only in the **treasury tx**, which is the tx spending the canonical treasury UTXO. There is at most one per block. The one exception is a **refund**: a `1-of-3 {K, X, P}` output may be spent anywhere if every signature is by `P`. No transaction may have an output paying the plain single-sig `v1` address of `K`.
2. Every other input of the treasury tx must be a deposit `1-of-N {K, DC_D, [P]}` or a candidate `1-of-N {K, DC_W.., [P]}` whose `DC_W` keys form a valid bundle. The slot must be `< 6`, and each receiver must have a supported version and `amount >= 1`. A candidate output must carry at least the **proposal bond** of `100,000` grains, whatever the bundle size. Several inputs may carry the same new bundle.
3. **Approvals**, at the start of **every** block: each candidate, in order, is approved if it has `votes >= threshold` and its bundle's total plus its bond `<= balance`. That amount is debited from its slot, the bundle and bond are appended to `owed`, and it stops being a candidate. Its rivals stay. Approvals depend only on previous blocks, so what is `owed` is the same for every vote combination of step 5.
4. Then, if the block has a treasury tx, in order:
   - **Inclusions:** a slot may get at most one new bundle per block, and including it is the slot's vote: up on the new bundle, so down on every live candidate. If that bundle was already live before this block's votes, or the tx carries two different bundles for the same slot, the tx is invalid.
   - **Votes:** each other slot with live candidates gets one of abstain, down (`-1` to every candidate) or up on candidate `i` (`+1` to it, `-1` to the others). Votes floor at `0`.
   - **Kicks:** a candidate is removed if it is stale (`0` votes and `height - candidate.height >= 10`), if it can't win anymore (`votes + (deadline - 1 - height) < threshold`, i.e. not even with an upvote in every block it has left), or if `height >= deadline` (it had the votes, but its slot never had the balance).
   - **New candidates:** each new bundle is appended to its slot with `1` vote and the current height. A slot that would exceed `3` candidates makes the tx invalid. A bundle that was approved or kicked in the past may be included again. Different bundles may share receivers.
   - **Credits:** deposit and candidate-input amounts are credited to their slot's balance, bonds included. An approved bundle pays its bond back (step 3), so a failed proposal, another input carrying the same new bundle, and a proposal without `P` lose their bonds to the slot.
   - **Payouts:** `owed` is cleared.
5. The treasury tx outputs must be exactly the receivers of every `owed` bundle (`receiver_version | receiver_hash | amount`) and its bond, plus one v2 output of `old_treasury + credits - owed` grains, so it pays no fee. That output's address must equal the treasury address of the resulting state for **some** vote combination, and `committed` becomes that state's hash. Validators try every combination: `n + 2` options for a slot with `n` live candidates, `1` for an empty slot or one getting a new bundle, so at most `5^6 = 15,625`.
6. A block without a treasury tx counts as abstaining in every slot. Anything `owed` stays owed until the next treasury tx.
7. **Kicks**, at the end of **every** block: the same candidates as in step 4 are removed. In a block with a treasury tx this changes nothing (step 4 already kicked), and without one it drops the candidates that went stale or ran out of blocks.

The post-block state is stored with each block's undo record and replayed on reorgs. A node whose database predates them, or the history below, rebuilds both from genesis at startup.

### 9.4 Node Policy & RPC

- **Announcements:** a tx whose every auth spends a deposit or candidate output (with or without `P`) and whose only output pays plain `K`. It is consensus-invalid by both rules above and exists only to be relayed: it publishes the tagged keys, so any miner can include those outputs in the drivechain state (spend them in its treasury tx). Anyone can build one, since `K` signs. The mempool admits announcements and refunds, exempting their tagged keys from the non-signing cosigner curve check, but never puts announcements in templates. Each miner includes the announced deposits, and the announced proposals it votes for, in its treasury tx, which conflicts with the announcement and evicts it once mined. If the announcement had other outputs, they must be announced again, so rival proposals are best announced separately.
- The mempool rejects every tx that spends the treasury, valid or not, and every other tx that reveals a `DC_W`/`DC_D` key or pays plain `K` (`non-standard tx:`, so not-yet-upgraded relaying peers are not banned). This applies at preflight, again at final admission under the chain lock (the treasury may have moved in between), to RBF bumps and to dsproof `conflicting_tx`. Each miner builds its own treasury tx in `build_block_template`, signing every `K` auth.
- `drivechain_info`: params, the current state (with `owed` payouts and the `committed_state_hash` the treasury pays to) and the treasury (or bootstrap) address. Each candidate and owed payout is shown as `{bundle: id, amount: total, receivers: [{receiver, amount}], bond: {receiver, amount} | null}`, and each candidate also has its `votes`, `height` and `deadline`. `proposals` lists the announced peg-outs a miner could include by voting for their bundle, in the same format plus their `slot`, `outpoint` and `live` (whether the same bundle is already a candidate, so it can't be included now). Unconfirmed outputs, ones being refunded and ones below the bond are left out.
- **History:** each node also derives, from the states before and after every active block, what the block did to each slot (deposits, proposals included, approvals, payouts, drops, refunds and votes), and stores it with the block, pruned or not. It isn't consensus, but sidechains should follow their slot with it: a treasury tx's outputs don't say which slot they pay for. It is served by `drivechain_block {height|hash}`, `drivechain_history`, `drivechain_pegouts` and `drivechain_votes`; see [`docs/drivechain-api.md`](docs/drivechain-api.md).
- A miner never includes an output that a mempool tx other than an announcement is spending, so a pending refund wins over the inclusion.
- `drivechain_deposit {slot, dest, refund_key?}` / `drivechain_propose {slot, receivers: [{receiver, amount}], refund_key?}`: stateless; return the tagged output's `{address, fake_keys, refund_key}` (propose also returns the `bundle`) to fund with any wallet. The node remembers nothing, so the output is only added to the drivechain state once announced.
- `drivechain_announce {requests: [{fake_keys, refund_key?}]}`: builds, admits and relays one announcement spending every confirmed, mature output paying any of the requests' outputs (requests without one are skipped) to plain `K` at the minimum relay fee. Each announced output must cover the `5,000`-grain dust floor plus that fee.
- **Votes are template parameters**, not node state: `get_block_template` (and `mine`) take `votes: [{slot, vote: "abstain"|"down"|"up", bundle?, candidate?}]`, and the treasury tx of that template casts them. `up` names the candidate by its `bundle` id (if it isn't live, this adds its announced proposal to the drivechain state, downvoting the slot's other candidates, or abstains if it can't) or by its current `candidate` index. Slots not listed abstain. The response echoes the votes.
- Including a proposal in the drivechain state is the slot's vote (see 9.3), so each miner includes a `DC_W` proposal only if its vote for that slot is `up` on that very bundle, its slot has room (fewer than `3` candidates after this block's votes and kicks) and the output carries the bond. If several outputs propose that bundle it includes only one, so the others keep their bonds and can be refunded. Deposits are always included. Other proposals are left out, and their announcements wait in the mempool.
- CLI: `scruple drivechain info | history [--slot N] [--bundle ID] [--kind KIND]... | pegouts [--slot N] [--bundle ID] | deposit --slot N --dest HEX | propose --slot N --pay ADDR:GRAINS... | announce --key HEX... [--refund-key HEX] | refund --key HEX... [--to ADDR]` (`--pay` and `--key` repeat, once per bundle receiver). Solo miners vote with `scruple mine --vote SLOT:up:BUNDLE_ID | SLOT:down | SLOT:abstain` (repeatable). `deposit` and `propose` take a fresh refund key from `--wallet` unless `--no-refund` is passed. Nothing is stored: they print the `announce` command to run once the funding tx is confirmed (and, with a refund key, the `refund` command), which the user keeps. `refund` signs with whichever wallet key is the refund key of outputs paying those fake keys that aren't in the drivechain state yet.

---

## 10. Merge-Mining (Policy Only)

Other chains may accept scruple RandomX work by committing to their blocks in the coinbase: the reward pays the v2 address `1-of-2 {P, DC_M(aux_root)}`, where `DC_M(aux_root) = "DC_M" | aux_root [32] | 0-pad` is a fake key. No consensus rule involves it. The mempool exempts canonical `DC_M` keys from the non-signing cosigner curve check, so the miner can spend such a reward with `P`. See `MERGE_MINING.md` for the commitment, the `AuxProof` format and verification.
