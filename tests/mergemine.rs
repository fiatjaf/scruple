//! Merge-mining: a coinbase paying `1-of-2 {P, DC_M(aux_root)}` yields aux proofs that verify,
//! and the miner can later spend that reward through the mempool.

use scruple::chain::{now_unix_secs, ChainState, TemplateOptions};
use scruple::crypto::{address_hash_from_pubkey, generate_keypair_from_seed, sign_message};
use scruple::mergemine::{
    aux_leaf, aux_root, commitment_address, commitment_key, AuxProof, MergeMineCommitment,
};
use scruple::params::{
    Network, NetworkParams, ADDR_VERSION_MULTISIG_SQISIGN_L1, ADDR_VERSION_SQISIGN_L1, BLOCK_REWARD,
};
use scruple::pow::RandomXEngine;
use scruple::types::{Block, OutPoint, Output, Transaction, TxAuth};

fn devnet() -> NetworkParams {
    let mut params = NetworkParams::for_network(Network::Devnet);
    params.initial_target_bits = 0x207f_ffff;
    params.max_target_bits = 0x207f_ffff;
    params.genesis_timestamp = now_unix_secs() - 100 * params.target_block_time_secs;
    params
}

fn mine_to(chain: &mut ChainState, version: u8, addr: [u8; 32], pow: &mut RandomXEngine) -> Block {
    let (mut block, seed, height) = chain.build_block_template_to(version, addr);
    block.header.timestamp =
        chain.params.genesis_timestamp + height * chain.params.target_block_time_secs;
    block.header.merkle_root = Block::compute_merkle_root(&block.transactions);
    while !pow.verify_header(seed, &block.header).unwrap() {
        block.header.nonce = block.header.nonce.wrapping_add(1);
    }
    chain.add_block(block.clone(), pow).unwrap();
    block
}

#[test]
fn merge_mined_coinbase_proves_aux_blocks_and_its_reward_is_spendable() {
    let mut pow = RandomXEngine::new();
    let mut chain = ChainState::new_in_memory(devnet());
    let (pk, sk) = generate_keypair_from_seed([0x44; 32]);
    let plain = address_hash_from_pubkey(&pk);

    // Three merge-mined chains share one commitment; a mempool tx makes the txid tree non-trivial.
    for _ in 0..3 {
        mine_to(&mut chain, 1, plain, &mut pow);
    }
    let ids: Vec<[u8; 32]> = (1..=3u8).map(|i| [i; 32]).collect();
    let hashes: Vec<[u8; 32]> = (10..=12u8).map(|i| [i; 32]).collect();
    let leaves: Vec<[u8; 32]> = ids
        .iter()
        .zip(&hashes)
        .map(|(id, h)| aux_leaf(id, h))
        .collect();
    let root = aux_root(&leaves);
    let commit = commitment_address(&pk, &root);
    let op = OutPoint {
        height: 1,
        tx_index: 0,
        out_index: 0,
    };
    let utxo = chain.get_utxo(&op).unwrap();
    let mut tx = Transaction {
        coinbase_height: None,
        inputs: vec![op],
        outputs: vec![Output::new_v1(plain, utxo.output.amount - 5_000)],
        auth: Vec::new(),
    };
    tx.auth = vec![TxAuth::single_sig(
        pk,
        sign_message(&sk, &tx.sighash(&[utxo])).unwrap(),
    )];
    chain.add_to_mempool(tx).unwrap();
    let block = mine_to(
        &mut chain,
        ADDR_VERSION_MULTISIG_SQISIGN_L1,
        commit,
        &mut pow,
    );
    assert_eq!(block.transactions.len(), 2);

    for (i, (id, h)) in ids.iter().zip(&hashes).enumerate() {
        let proof = AuxProof::build(&block, 4, pk, &leaves, i);
        let proof = AuxProof::from_bytes(&proof.to_bytes()).unwrap();
        proof.verify_commitment(id, h).unwrap();
        // Another chain's block, or this chain's other blocks, are not proven.
        assert!(proof.verify_commitment(id, &[0x99; 32]).is_err());
        assert!(proof.verify_commitment(&[0x98; 32], h).is_err());
    }
    let mut tampered = AuxProof::build(&block, 4, pk, &leaves, 0);
    tampered.coinbase_branch[0][0] ^= 1;
    assert!(tampered.verify_commitment(&ids[0], &hashes[0]).is_err());

    // Once mature, the miner spends the reward with its own key, revealing `DC_M` as the
    // non-signing cosigner; the mempool lets that through.
    mine_to(&mut chain, 1, plain, &mut pow);
    mine_to(&mut chain, 1, plain, &mut pow);
    let op = OutPoint {
        height: 4,
        tx_index: 0,
        out_index: 0,
    };
    let utxo = chain.get_utxo(&op).unwrap();
    assert_eq!(utxo.output.addr_hash, commit);
    let mut keys = vec![pk, commitment_key(&root)];
    keys.sort();
    let pk_idx = keys.iter().position(|k| *k == pk).unwrap() as u8;
    let mut spend = Transaction {
        coinbase_height: None,
        inputs: vec![op],
        outputs: vec![Output::new_v1(plain, utxo.output.amount - 5_000)],
        auth: Vec::new(),
    };
    let sig = sign_message(&sk, &spend.sighash(&[utxo])).unwrap();
    spend.auth = vec![TxAuth::multisig(1, keys, vec![(pk_idx, sig)])];
    chain.add_to_mempool(spend.clone()).unwrap();
    mine_to(&mut chain, 1, plain, &mut pow);
    assert!(chain.get_utxo(&op).is_none());
}

#[test]
fn templates_build_the_commitment_coinbase() {
    let mut pow = RandomXEngine::new();
    let mut chain = ChainState::new_in_memory(devnet());
    let (pk, _) = generate_keypair_from_seed([0x45; 32]);
    let plain = address_hash_from_pubkey(&pk);
    mine_to(&mut chain, 1, plain, &mut pow);
    let leaves = vec![aux_leaf(&[1; 32], &[2; 32])];
    let root = aux_root(&leaves);
    let commit = commitment_address(&pk, &root);

    // A split: the commitment output gets `amount`, the reward address the rest.
    let mut opts = TemplateOptions {
        merge_mine: Some(MergeMineCommitment {
            miner_pk: pk,
            aux_root: root,
            amount: Some(5_000),
        }),
        ..Default::default()
    };
    let (block, _, height) = chain
        .try_build_block_template_with(ADDR_VERSION_SQISIGN_L1, plain, &opts)
        .unwrap();
    let mut expected = vec![
        Output::new_v2(commit, 5_000),
        Output::new_v1(plain, BLOCK_REWARD - 5_000),
    ];
    expected.sort();
    assert_eq!(block.transactions[0].outputs, expected);
    assert_eq!(
        block.header.merkle_root,
        Block::compute_merkle_root(&block.transactions)
    );
    AuxProof::build(&block, height, pk, &leaves, 0)
        .verify_commitment(&[1; 32], &[2; 32])
        .unwrap();

    // Without an amount, everything goes to the commitment output.
    opts.merge_mine.as_mut().unwrap().amount = None;
    let (block, _, _) = chain
        .try_build_block_template_with(ADDR_VERSION_SQISIGN_L1, plain, &opts)
        .unwrap();
    assert_eq!(
        block.transactions[0].outputs,
        vec![Output::new_v2(commit, BLOCK_REWARD)]
    );
}
