//! Merge-mining (Namecoin/RSK style): other chains accept scruple RandomX work as their own.
//!
//! A merge-miner pays the block reward to the v2 address `1-of-2 {P, DC_M(aux_root)}`, where `P`
//! is its own key and `DC_M(..)` is an 83-byte fake key carrying the merkle root of the
//! merge-mined chains' blocks. The address hash commits to `aux_root`; a merge-mined chain is
//! handed the preimage in an [`AuxProof`]. Scruple consensus never looks at it: the only rule is
//! the mempool policy letting the miner later spend the reward with `DC_M` as a non-signing
//! cosigner.

use crate::codec::{CodecResult, Decoder, Encoder};
use crate::crypto::{blake3_domain, merkle_root, multisig_address_hash, Hash32, PK_LEN};
use crate::params::{ADDR_VERSION_MULTISIG_SQISIGN_L1, DUST_FLOOR};
use crate::types::{Block, BlockHeader, Output, Transaction};

/// 4-byte tag prefixing the fake key that commits to an aux root.
pub const TAG_M: [u8; 4] = *b"DC_M";

/// `DC_M | aux_root [32] | 0-pad`.
pub fn commitment_key(aux_root: &Hash32) -> [u8; PK_LEN] {
    let mut k = [0u8; PK_LEN];
    k[..4].copy_from_slice(&TAG_M);
    k[4..36].copy_from_slice(aux_root);
    k
}

/// The aux root of a canonical `DC_M` key (zero padding), `None` for anything else.
pub fn parse_commitment_key(k: &[u8; PK_LEN]) -> Option<Hash32> {
    let root: Hash32 = k[4..36].try_into().unwrap();
    (*k == commitment_key(&root)).then_some(root)
}

/// The `1-of-2 {miner_pk, DC_M(aux_root)}` v2 address hash the coinbase pays.
pub fn commitment_address(miner_pk: &[u8; PK_LEN], aux_root: &Hash32) -> Hash32 {
    let mut keys = vec![*miner_pk, commitment_key(aux_root)];
    keys.sort();
    multisig_address_hash(1, &keys).expect("two distinct keys")
}

/// What a block template's coinbase commits to for a merge-miner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeMineCommitment {
    pub miner_pk: [u8; PK_LEN],
    pub aux_root: Hash32,
    /// Grains for the commitment output, the rest going to the reward address. `None` (or an
    /// amount leaving less than the dust floor) puts the whole reward in the commitment output.
    pub amount: Option<u64>,
}

impl MergeMineCommitment {
    pub fn address(&self) -> Hash32 {
        commitment_address(&self.miner_pk, &self.aux_root)
    }

    /// The coinbase outputs, sorted, for a coinbase that would otherwise pay all of `reward`.
    pub fn coinbase_outputs(&self, reward: &Output) -> Vec<Output> {
        let total = reward.amount;
        let mut outs = match self.amount {
            Some(a) if a < total && total - a >= DUST_FLOOR => vec![
                Output::new_v2(self.address(), a),
                Output::new(reward.addr_version, reward.addr_hash, total - a),
            ],
            _ => vec![Output::new_v2(self.address(), total)],
        };
        outs.sort();
        outs
    }
}

/// The aux tree leaf of `block_hash` on the chain identified by `chain_id`.
pub fn aux_leaf(chain_id: &Hash32, block_hash: &Hash32) -> Hash32 {
    let mut data = [0u8; 64];
    data[..32].copy_from_slice(chain_id);
    data[32..].copy_from_slice(block_hash);
    blake3_domain(b"scruple-mm-leaf-v1", &data)
}

/// The aux root over `leaves` (same tree as block merkle roots).
pub fn aux_root(leaves: &[Hash32]) -> Hash32 {
    merkle_root(leaves)
}

fn merkle_node(left: &Hash32, right: &Hash32) -> Hash32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"scruple-merkle-node");
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

/// The sibling hashes from leaf `index` up to [`merkle_root`]`(leaves)`.
pub fn merkle_branch(leaves: &[Hash32], mut index: usize) -> Vec<Hash32> {
    let mut level: Vec<Hash32> = leaves
        .iter()
        .map(|leaf| blake3_domain(b"scruple-merkle-leaf", leaf))
        .collect();
    let mut branch = Vec::new();
    while level.len() > 1 {
        // An odd last node is paired with itself, as in `merkle_root`.
        branch.push(*level.get(index ^ 1).unwrap_or(&level[index]));
        level = level
            .chunks(2)
            .map(|p| merkle_node(&p[0], p.get(1).unwrap_or(&p[0])))
            .collect();
        index /= 2;
    }
    branch
}

/// Recompute [`merkle_root`] from `leaf` at `index` and its `branch`.
pub fn root_from_branch(leaf: &Hash32, mut index: usize, branch: &[Hash32]) -> Hash32 {
    let mut h = blake3_domain(b"scruple-merkle-leaf", leaf);
    for sibling in branch {
        h = if index.is_multiple_of(2) {
            merkle_node(&h, sibling)
        } else {
            merkle_node(sibling, &h)
        };
        index /= 2;
    }
    h
}

/// Proof that a scruple header's work was spent on a merge-mined block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuxProof {
    /// Height of the scruple block (selects the RandomX seed).
    pub height: u64,
    pub header: BlockHeader,
    pub coinbase: Transaction,
    /// Siblings from the coinbase txid (index 0) to the block's txid root.
    pub coinbase_branch: Vec<Hash32>,
    /// The block's wtxid root, the other half of `header.merkle_root`.
    pub wtxid_root: Hash32,
    pub miner_pk: [u8; PK_LEN],
    /// Position and siblings of this chain's leaf in the aux tree.
    pub aux_index: u32,
    pub aux_branch: Vec<Hash32>,
}

impl AuxProof {
    /// Build the proof for `block` (whose coinbase pays the commitment address) at `height`, for
    /// the aux leaf at `aux_index` of `aux_leaves`.
    pub fn build(
        block: &Block,
        height: u64,
        miner_pk: [u8; PK_LEN],
        aux_leaves: &[Hash32],
        aux_index: usize,
    ) -> Self {
        let txids: Vec<Hash32> = block.transactions.iter().map(Transaction::txid).collect();
        let wtxids: Vec<Hash32> = block.transactions.iter().map(Transaction::wtxid).collect();
        AuxProof {
            height,
            header: block.header.clone(),
            coinbase: block.transactions[0].clone(),
            coinbase_branch: merkle_branch(&txids, 0),
            wtxid_root: merkle_root(&wtxids),
            miner_pk,
            aux_index: aux_index as u32,
            aux_branch: merkle_branch(aux_leaves, aux_index),
        }
    }

    /// Check that the header commits to `block_hash` on `chain_id`: the aux branch leads to a
    /// root whose commitment address the coinbase pays, and the coinbase is in the header. The
    /// caller still has to check the header's RandomX hash against its own target.
    pub fn verify_commitment(&self, chain_id: &Hash32, block_hash: &Hash32) -> Result<(), String> {
        if self.coinbase.coinbase_height != Some(self.height) {
            return Err("aux proof: not the coinbase of that height".into());
        }
        let root = root_from_branch(
            &aux_leaf(chain_id, block_hash),
            self.aux_index as usize,
            &self.aux_branch,
        );
        let addr = commitment_address(&self.miner_pk, &root);
        if !self
            .coinbase
            .outputs
            .iter()
            .any(|o| o.addr_version == ADDR_VERSION_MULTISIG_SQISIGN_L1 && o.addr_hash == addr)
        {
            return Err("aux proof: coinbase does not pay the commitment address".into());
        }
        let tx_root = root_from_branch(&self.coinbase.txid(), 0, &self.coinbase_branch);
        let mut combined = [0u8; 64];
        combined[..32].copy_from_slice(&tx_root);
        combined[32..].copy_from_slice(&self.wtxid_root);
        if blake3_domain(b"scruple-block-root-v1", &combined) != self.header.merkle_root {
            return Err("aux proof: coinbase is not in the header".into());
        }
        Ok(())
    }

    pub fn encode(&self, enc: &mut Encoder) {
        enc.write_u64_le(self.height);
        self.header.encode(enc);
        self.coinbase.encode(enc);
        write_hashes(enc, &self.coinbase_branch);
        enc.write_bytes(&self.wtxid_root);
        enc.write_bytes(&self.miner_pk);
        enc.write_u32_le(self.aux_index);
        write_hashes(enc, &self.aux_branch);
    }

    pub fn decode(dec: &mut Decoder<'_>) -> CodecResult<Self> {
        Ok(AuxProof {
            height: dec.read_u64_le()?,
            header: BlockHeader::decode(dec)?,
            coinbase: Transaction::decode(dec)?,
            coinbase_branch: read_hashes(dec)?,
            wtxid_root: dec.read_array::<32>()?,
            miner_pk: dec.read_array::<PK_LEN>()?,
            aux_index: dec.read_u32_le()?,
            aux_branch: read_hashes(dec)?,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut enc = Encoder::new();
        self.encode(&mut enc);
        enc.into_bytes()
    }

    pub fn from_bytes(bytes: &[u8]) -> CodecResult<Self> {
        let mut dec = Decoder::new(bytes);
        let proof = Self::decode(&mut dec)?;
        dec.ensure_eof()?;
        Ok(proof)
    }
}

fn write_hashes(enc: &mut Encoder, hashes: &[Hash32]) {
    enc.write_varint(hashes.len() as u64);
    for h in hashes {
        enc.write_bytes(h);
    }
}

fn read_hashes(dec: &mut Decoder<'_>) -> CodecResult<Vec<Hash32>> {
    // A branch over at most 2^64 leaves.
    let n = dec.read_varint_usize(64)?;
    (0..n).map(|_| dec.read_array::<32>()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branches_match_merkle_root_for_every_leaf() {
        for n in 1..=9u8 {
            let leaves: Vec<Hash32> = (0..n).map(|i| [i; 32]).collect();
            let root = merkle_root(&leaves);
            for (i, leaf) in leaves.iter().enumerate() {
                let branch = merkle_branch(&leaves, i);
                assert_eq!(root_from_branch(leaf, i, &branch), root, "n={n} i={i}");
            }
        }
    }

    #[test]
    fn commitment_keys_are_canonical() {
        let k = commitment_key(&[7u8; 32]);
        assert_eq!(parse_commitment_key(&k), Some([7u8; 32]));
        let mut bad = k;
        bad[PK_LEN - 1] = 1;
        assert_eq!(parse_commitment_key(&bad), None);
    }
}
