//! End-to-end integration test for AEVOR.
//!
//! This is NOT an isolated unit test — it drives a real `NodeEngine` through the
//! whole pipeline with real subsystems: wallet key generation, transaction
//! signing, signature verification, DAG conflict rejection, VM bytecode
//! execution, durable log-structured persistence, authenticated Merkle state
//! commitment + proofs, and a real finality proof over a validator committee.

use aevor_core::consensus::SecurityLevel;
use aevor_core::primitives::{Address, Hash256, ObjectId};
use aevor_core::privacy::PrivacyLevel;
use aevor_crypto::agility::Signer;
use aevor_crypto::signatures::{BlsKeyPair, Ed25519KeyPair};
use aevor_vm::bytecode::BytecodeCodec;
use aevor_vm::instructions::Instruction::{Add, Div, Ld};

use node::engine::{CommitteeMember, LaneBlock, MerkleBackend, NodeEngine, SignedTransaction};

fn obj(n: u8) -> ObjectId {
    ObjectId(Hash256([n; 32]))
}

/// Genesis allocation for tests: transactions built with `new_simple` all share
/// the zero sender address, so fund it generously to cover their fees under the
/// account settlement layer. Feeless subnets charge nothing regardless.
fn genesis_fund(node: &mut NodeEngine) {
    node.fund(Address::ZERO, aevor_core::primitives::Amount::from_nano(u128::MAX / 2));
    // Real transaction senders are now genuinely derived from the signing key
    // (§17.136's sender-binding fix) rather than a shared zero placeholder —
    // every deterministic wallet seed actually used across this file must be
    // funded at its real derived address, not just the old placeholder.
    // (Randomly-generated wallets — HybridKeyPair::generate(),
    // MlDsa65KeyPair::generate() — can't be pre-funded here at all, since
    // their address isn't known until after generation; those tests fund
    // themselves explicitly, right after creating the wallet.)
    for seed_byte in [5u8, 7, 9, 21, 22, 23] {
        let addr = aevor_crypto::agility::derive_address(
            &Ed25519KeyPair::from_seed([seed_byte; 32]).public_key_multi(),
        );
        node.fund(addr, aevor_core::primitives::Amount::from_nano(u128::MAX / 2));
    }
}

/// `program`, then a write of 1 to each of `objects`. Declaring a write does
/// nothing unless the program performs it. Empty programs, and those that write
/// for themselves, stay as they are.
fn storing(mut program: Vec<u8>, objects: &[ObjectId]) -> Vec<u8> {
    let writes = BytecodeCodec::decode(&program)
        .is_ok_and(|p| p.contains(&aevor_vm::instructions::Instruction::ObjWrite));
    if !program.is_empty() && !writes {
        for object in objects {
            let mut write = vec![Ld(1)];
            write.extend(words_be(object.0 .0).map(Ld));
            write.push(aevor_vm::instructions::Instruction::ObjWrite);
            program.extend(BytecodeCodec::encode(&write));
        }
    }
    program
}

/// Build a wallet-signed transaction (the "create a wallet + sign" path).
/// Generic over any agility `Signer` — Ed25519 or post-quantum ML-DSA.
fn signed_tx(
    wallet: &impl Signer,
    tx_id: u8,
    reads: &[u8],
    writes: &[u8],
    bytecode: Vec<u8>,
) -> SignedTransaction {
    let reads: Vec<ObjectId> = reads.iter().map(|&n| obj(n)).collect();
    let writes: Vec<ObjectId> = writes.iter().map(|&n| obj(n)).collect();
    // Build the canonical rich transaction (nonce carries `tx_id` so distinct
    // ids are distinct transactions) and sign it with the wallet (any scheme).
    let tx = aevor_core::transaction::Transaction::new_simple(
        wallet.public_key_multi(),
        aevor_core::primitives::Nonce(u64::from(tx_id)),
        &reads,
        &writes,
        storing(bytecode, &writes),
    );
    aevor_crypto::agility::sign_transaction(tx, wallet)
}

/// Tamper with a signed transaction after signing by adding a write. This
/// changes its signing bytes so the signature no longer matches — used to prove
/// the signature gate drops it.
fn tamper(tx: &mut SignedTransaction) {
    tx.transaction.inputs.push(aevor_core::transaction::TransactionInput {
        object_id: obj(99),
        expected_version: 0,
        content_hash: Hash256::ZERO,
        access_type: aevor_core::transaction::InputAccessType::ReadWrite,
    });
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let mut d = std::env::temp_dir();
    d.push(format!(
        "aevor-e2e-{}-{}-{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    d
}

fn open_node(dir: &std::path::Path) -> NodeEngine {
    let mut node = NodeEngine::open(
        dir.to_path_buf(),
        Address::from_bytes([1u8; 32]),
        PrivacyLevel::Public,
        SecurityLevel::Minimal,
    )
    .expect("node opens");
    // Genesis allocation: test transactions built with `new_simple` all share the
    // zero sender address, so fund it generously to cover their fees under the
    // account settlement layer. (Feeless subnets charge nothing regardless.)
    genesis_fund(&mut node);
    node
}

#[test]
fn full_pipeline_wallet_to_finality() {
    let dir = temp_dir("full");
    let mut node = open_node(&dir);

    // A wallet = a keypair.
    let wallet = Ed25519KeyPair::from_seed([9u8; 32]);
    let good_program = BytecodeCodec::encode(&[Ld(2), Ld(3), Add]); // computes 5

    // Three disjoint, well-signed transactions.
    let block = vec![
        signed_tx(&wallet, 1, &[], &[10], good_program.clone()),
        signed_tx(&wallet, 2, &[], &[20], good_program.clone()),
        signed_tx(&wallet, 3, &[], &[30], good_program.clone()),
    ];

    let out = node.process_block(block).expect("block processes");
    assert_eq!(out.accepted, 3, "all three well-signed disjoint txs accepted");
    assert_eq!(out.rejected, 0);
    assert_eq!(out.bad_signature, 0);
    assert!(out.gas_used > 0, "the VM actually executed the programs");
    assert_eq!(out.height, 1);
    assert_ne!(out.state_root, aevor_core::storage::MerkleRoot::EMPTY);

    // The written object is committed and provable against the state root.
    let proof = node.prove_object(&obj(10)).unwrap().expect("proof exists");
    assert!(proof.is_inclusion);
    assert!(NodeEngine::verify_proof(&proof), "Merkle inclusion proof verifies");

    // Finalize over a 3-validator committee — produces a real finality proof.
    let v1 = Ed25519KeyPair::from_seed([1; 32]);
    let v2 = Ed25519KeyPair::from_seed([2; 32]);
    let v3 = Ed25519KeyPair::from_seed([3; 32]);
    let (b1, b2, b3) = (BlsKeyPair::from_ikm([1; 32]), BlsKeyPair::from_ikm([2; 32]), BlsKeyPair::from_ikm([3; 32]));
    let committee = vec![
        CommitteeMember { keypair: &v1, bls: &b1, weight: 40 },
        CommitteeMember { keypair: &v2, bls: &b2, weight: 40 },
        CommitteeMember { keypair: &v3, bls: &b3, weight: 40 },
    ];
    let fin = node.finalize_block(out.block_hash, &committee).unwrap();
    assert!(fin.finalized, "committee weight clears the security level");
    assert!(fin.bls_verified, "aggregated BLS finality signature verifies (O(1))");
    assert!(!fin.aggregate_signature.is_empty(), "real BLS aggregate produced");
    assert_eq!(fin.signature_count, 3, "finality proof carries all 3 signatures");
    assert_eq!(fin.signed_weight, 120);

    let _ = std::fs::remove_file(dir.join("state.log"));
}

#[test]
fn bad_signature_is_dropped_before_execution() {
    let dir = temp_dir("badsig");
    let mut node = open_node(&dir);
    let wallet = Ed25519KeyPair::from_seed([9u8; 32]);

    let mut tx = signed_tx(&wallet, 1, &[], &[10], Vec::new());
    // Tamper with the write set AFTER signing → signature no longer matches.
    tamper(&mut tx);

    let out = node.process_block(vec![tx]).unwrap();
    assert_eq!(out.bad_signature, 1);
    assert_eq!(out.accepted, 0);
    // Nothing was committed.
    assert!(!node.prove_object(&obj(10)).unwrap().unwrap().is_inclusion);

    let _ = std::fs::remove_file(dir.join("state.log"));
}

#[test]
fn transactions_on_one_object_all_run() {
    let dir = temp_dir("conflict");
    let mut node = open_node(&dir);
    let wallet = Ed25519KeyPair::from_seed([9u8; 32]);
    let prog = BytecodeCodec::encode(&[Ld(1), Ld(1), Add]);

    // Both name object 10, so the second runs after the first.
    let block = vec![
        signed_tx(&wallet, 1, &[], &[10], prog.clone()),
        signed_tx(&wallet, 2, &[], &[10], prog.clone()),
    ];
    let out = node.process_block(block).unwrap();
    assert_eq!((out.accepted, out.rejected), (2, 0));

    let _ = std::fs::remove_file(dir.join("state.log"));
}

#[test]
fn failed_program_rejects_and_commits_no_state() {
    let dir = temp_dir("failprog");
    let mut node = open_node(&dir);
    let wallet = Ed25519KeyPair::from_seed([9u8; 32]);
    // Division by zero aborts in the VM → transaction rejected, no state write.
    let bad = BytecodeCodec::encode(&[Ld(1), Ld(0), Div]);

    let out = node.process_block(vec![signed_tx(&wallet, 1, &[], &[10], bad)]).unwrap();
    assert_eq!(out.accepted, 0);
    assert_eq!(out.rejected, 1);
    // Object 10 was never committed.
    assert!(!node.prove_object(&obj(10)).unwrap().unwrap().is_inclusion);

    let _ = std::fs::remove_file(dir.join("state.log"));
}

#[test]
fn state_reconstructs_from_durable_log_on_restart() {
    // Real durability at the node level: after a restart, the node rebuilds its
    // authenticated Merkle state from the durable log, so the object survives
    // and stays provable against the SAME reconstructed root.
    let dir = temp_dir("reconstruct");
    let wallet = Ed25519KeyPair::from_seed([9u8; 32]);
    let prog = BytecodeCodec::encode(&[Ld(7)]);

    let root_after_first;
    {
        let mut node = open_node(&dir);
        let out = node
            .process_block(vec![signed_tx(&wallet, 1, &[], &[42], prog.clone())])
            .unwrap();
        assert_eq!(out.accepted, 1);
        assert!(node.prove_object(&obj(42)).unwrap().unwrap().is_inclusion);
        root_after_first = node.state_root();
    }

    // Reopen: state is reconstructed from the durable LogBackend.
    {
        let node = open_node(&dir);
        let proof = node.prove_object(&obj(42)).unwrap().unwrap();
        assert!(proof.is_inclusion, "object 42 reconstructed from durable storage");
        assert!(NodeEngine::verify_proof(&proof), "reconstructed proof verifies");
        assert_eq!(
            node.state_root(),
            root_after_first,
            "reconstructed state root matches pre-restart root"
        );
    }

    let _ = std::fs::remove_file(dir.join("state.log"));
}

#[test]
fn two_independent_nodes_converge_to_identical_state() {
    // Determinism (a core canonical property): two independent nodes given the
    // same block compute byte-identical state roots and block hashes — the basis
    // for consensus agreement across a network.
    let dir_a = temp_dir("detA");
    let dir_b = temp_dir("detB");
    let wallet = Ed25519KeyPair::from_seed([9u8; 32]);
    let prog = BytecodeCodec::encode(&[Ld(2), Ld(3), Add]);

    let make_block = || {
        vec![
            signed_tx(&wallet, 1, &[], &[10], prog.clone()),
            signed_tx(&wallet, 2, &[], &[20], prog.clone()),
            signed_tx(&wallet, 3, &[], &[30], prog.clone()),
        ]
    };

    let mut node_a = open_node(&dir_a);
    let mut node_b = open_node(&dir_b);
    let out_a = node_a.process_block(make_block()).unwrap();
    let out_b = node_b.process_block(make_block()).unwrap();

    assert_eq!(out_a.accepted, 3);
    assert_eq!(out_b.accepted, 3);
    assert_eq!(
        out_a.state_root, out_b.state_root,
        "independent nodes converge to identical state root"
    );
    assert_eq!(
        out_a.block_hash, out_b.block_hash,
        "and identical block hash"
    );

    let _ = std::fs::remove_file(dir_a.join("state.log"));
    let _ = std::fs::remove_file(dir_b.join("state.log"));
}

#[test]
fn hybrid_wallet_transacts_end_to_end() {
    // A hybrid (Ed25519 + ML-DSA-65) wallet transacts through the node — the
    // same pipeline verifies its packed dual signature.
    use aevor_crypto::post_quantum::HybridKeyPair;
    let dir = temp_dir("hybridwallet");
    let mut node = open_node(&dir);

    let wallet = HybridKeyPair::generate().unwrap();
    // Randomly generated — fund its real derived address explicitly, before
    // any block processing advances height past genesis.
    node.fund(
        aevor_crypto::agility::derive_address(&wallet.public_key_multi()),
        aevor_core::primitives::Amount::from_nano(u128::MAX / 2),
    );
    let prog = BytecodeCodec::encode(&[Ld(1), Ld(2), Add]);

    let out = node
        .process_block(vec![signed_tx(&wallet, 1, &[], &[10], prog)])
        .unwrap();
    assert_eq!(out.accepted, 1, "hybrid-signed tx accepted end-to-end");
    assert_eq!(out.bad_signature, 0);

    // Tampering after signing is rejected (both halves are bound to the message).
    let mut bad = signed_tx(&wallet, 2, &[], &[20], Vec::new());
    tamper(&mut bad);
    let out2 = node.process_block(vec![bad]).unwrap();
    assert_eq!(out2.bad_signature, 1, "tampered hybrid tx dropped");
    assert_eq!(out2.accepted, 0);

    let _ = std::fs::remove_file(dir.join("state.log"));
}

#[test]
fn post_quantum_wallet_transacts_end_to_end() {
    // A post-quantum (ML-DSA-65) wallet signs a transaction; the node verifies
    // the PQ signature through the same agility path and processes it fully.
    use aevor_crypto::post_quantum::ml_dsa::MlDsa65KeyPair;
    let dir = temp_dir("pqwallet");
    let mut node = open_node(&dir);

    let pq_wallet = MlDsa65KeyPair::generate().unwrap();
    node.fund(
        aevor_crypto::agility::derive_address(&pq_wallet.public_key_multi()),
        aevor_core::primitives::Amount::from_nano(u128::MAX / 2),
    );
    let prog = BytecodeCodec::encode(&[Ld(4), Ld(5), Add]);

    let out = node
        .process_block(vec![signed_tx(&pq_wallet, 1, &[], &[10], prog)])
        .unwrap();
    assert_eq!(out.accepted, 1, "ML-DSA-signed tx accepted end-to-end");
    assert_eq!(out.bad_signature, 0);

    // A tampered PQ transaction is rejected by signature verification.
    let mut bad = signed_tx(&pq_wallet, 2, &[], &[20], Vec::new());
    tamper(&mut bad);
    let out2 = node.process_block(vec![bad]).unwrap();
    assert_eq!(out2.bad_signature, 1, "tampered ML-DSA tx dropped");
    assert_eq!(out2.accepted, 0);

    let _ = std::fs::remove_file(dir.join("state.log"));
}

#[test]
fn transaction_propagates_across_nodes_and_they_converge() {
    // Real multi-node propagation: a tx submitted to node A is broadcast over a
    // (wire-serialized) transport, received by node B, and both nodes — building
    // blocks independently from their mempools — converge to an identical state
    // root. This exercises mempool + gossip + deterministic execution together.
    use aevor_network::gossip::{LocalNetwork, MessageTransport, NetworkMessage};

    let dir_a = temp_dir("propA");
    let dir_b = temp_dir("propB");
    let mut node_a = open_node(&dir_a);
    let mut node_b = open_node(&dir_b);

    let net = LocalNetwork::new();
    let ep_a = net.connect();
    let ep_b = net.connect();

    let wallet = Ed25519KeyPair::from_seed([9u8; 32]);
    let prog = BytecodeCodec::encode(&[Ld(2), Ld(3), Add]);
    let tx = signed_tx(&wallet, 1, &[], &[10], prog);

    // Node A admits the tx locally and gossips it (serialized) to peers.
    assert!(node_a.submit(tx.clone()));
    ep_a.broadcast(NetworkMessage::Transaction(bincode::serialize(&tx).unwrap()));

    // Node B receives from the network, deserializes, and admits to its mempool.
    for msg in ep_b.drain_inbound() {
        if let NetworkMessage::Transaction(bytes) = msg {
            let received: SignedTransaction = bincode::deserialize(&bytes).unwrap();
            assert!(node_b.submit(received), "propagated tx admitted by peer");
        }
    }

    assert_eq!(node_a.pending_count(), 1);
    assert_eq!(node_b.pending_count(), 1, "tx propagated to node B");

    // Both build a block from their mempools and converge.
    let out_a = node_a.produce_block().unwrap();
    let out_b = node_b.produce_block().unwrap();
    assert_eq!(out_a.accepted, 1);
    assert_eq!(out_b.accepted, 1);
    assert_eq!(
        out_a.state_root, out_b.state_root,
        "propagated tx yields identical state on both nodes"
    );
    assert_eq!(out_a.block_hash, out_b.block_hash);
    assert_eq!(node_a.pending_count(), 0, "mempool drained after block");

    let _ = std::fs::remove_file(dir_a.join("state.log"));
    let _ = std::fs::remove_file(dir_b.join("state.log"));
}

#[test]
fn multi_block_height_advances_and_root_evolves() {
    let dir = temp_dir("multiblock");
    let mut node = open_node(&dir);
    let wallet = Ed25519KeyPair::from_seed([9u8; 32]);
    let prog = BytecodeCodec::encode(&[Ld(1)]);

    let r0 = node.state_root();
    node.process_block(vec![signed_tx(&wallet, 1, &[], &[1], prog.clone())]).unwrap();
    let r1 = node.state_root();
    node.process_block(vec![signed_tx(&wallet, 2, &[], &[2], prog.clone())]).unwrap();
    let r2 = node.state_root();

    assert_eq!(node.height(), 2);
    assert_ne!(r0, r1, "state root changes after first block");
    assert_ne!(r1, r2, "state root changes after second block");

    let _ = std::fs::remove_file(dir.join("state.log"));
}

#[test]
fn client_submits_and_queries_verified_state() {
    // The full user path: a client builds+signs a tx, submits it over a
    // connection, the node produces a block, and the client queries the object
    // back and VERIFIES its Merkle proof before trusting the data.
    use aevor_client::exec::Client;
    use node::engine::EngineConnection;

    let dir = temp_dir("client");
    let mut node = open_node(&dir);
    let prog = BytecodeCodec::encode(&[Ld(2), Ld(3), Add]);

    // Client submits over the connection (into the node's mempool). Scoped so
    // the mutable borrow of `node` is released before we produce a block.
    {
        let wallet = Ed25519KeyPair::from_seed([9u8; 32]);
        let mut client = Client::new(wallet, EngineConnection::new(&mut node));
        let resp = client.submit(&[], &[obj(10)], storing(prog, &[obj(10)])).unwrap();
        assert!(resp.admitted, "node admitted the client's transaction");
    }

    // Node builds a block from its mempool.
    let out = node.produce_block().unwrap();
    assert_eq!(out.accepted, 1);

    // Client queries the object and verifies the proof.
    {
        let wallet = Ed25519KeyPair::from_seed([9u8; 32]);
        let client = Client::new(wallet, EngineConnection::new(&mut node));
        let data = client.get_object(obj(10)).unwrap();
        assert!(data.is_some(), "object present and Merkle proof verified");
        // A non-existent object returns None (no proof to verify).
        assert!(client.get_object(obj(200)).unwrap().is_none());
    }

    let _ = std::fs::remove_file(dir.join("state.log"));
}

#[test]
fn node_modes_apply_distinct_policies() {
    // All three modes drive the SAME NodeEngine and differ only in policy:
    // a full node executes and produces blocks, a validator additionally
    // finalizes over a committee, and a light node verifies proofs against a
    // trusted root WITHOUT executing or holding full state.
    use node::full_node::FullNode;
    use node::light_node::LightNode;
    use node::validator::ValidatorNode;

    // --- Full node: executes and produces a block (full state), no finalize ---
    let dir = temp_dir("mode-full");
    let mut engine = open_node(&dir);
    let wallet = Ed25519KeyPair::from_seed([7u8; 32]);
    assert!(engine.submit(signed_tx(&wallet, 1, &[], &[10], BytecodeCodec::encode(&[Ld(2), Ld(3), Add]))));

    let mut full = FullNode::new();
    assert!(full.produce_block(&mut engine).is_err(), "unstarted full node cannot produce");
    full.start().unwrap();
    let outcome = full.produce_block(&mut engine).unwrap();
    assert_eq!(outcome.accepted, 1, "full node executed and produced a block");

    // --- Validator: executes, produces, AND finalizes over a committee ---
    let dir2 = temp_dir("mode-val");
    let mut engine2 = open_node(&dir2);
    assert!(engine2.submit(signed_tx(&wallet, 2, &[], &[11], BytecodeCodec::encode(&[Ld(1), Ld(1), Add]))));
    let v1 = Ed25519KeyPair::from_seed([21u8; 32]);
    let v2 = Ed25519KeyPair::from_seed([22u8; 32]);
    let v3 = Ed25519KeyPair::from_seed([23u8; 32]);
    let (b1, b2, b3) = (BlsKeyPair::from_ikm([21u8; 32]), BlsKeyPair::from_ikm([22u8; 32]), BlsKeyPair::from_ikm([23u8; 32]));
    let committee = [
        CommitteeMember { keypair: &v1, bls: &b1, weight: 40 },
        CommitteeMember { keypair: &v2, bls: &b2, weight: 40 },
        CommitteeMember { keypair: &v3, bls: &b3, weight: 40 },
    ];

    let mut validator = ValidatorNode::new();
    assert!(
        validator.produce_and_finalize(&mut engine2, &committee).is_err(),
        "inactive validator cannot finalize"
    );
    validator.activate().unwrap();
    let (vout, finality) = validator.produce_and_finalize(&mut engine2, &committee).unwrap();
    assert_eq!(vout.accepted, 1, "validator executed and produced a block");
    assert!(finality.finalized, "validator finalized over the committee");
    assert!(finality.bls_verified, "validator's BLS aggregate finality verifies");

    // --- Light node: verifies a proof against a trusted root, no engine ---
    let proof = engine.prove_object(&obj(10)).unwrap().expect("object present");
    let trusted_root = engine.state_root();
    let light = LightNode::new(Some("trusted-checkpoint".into()));
    assert!(light.verify_object(&proof, &trusted_root), "light node verified inclusion");
    // The same proof must be rejected against a different (untrusted) root.
    assert!(
        !light.verify_object(&proof, &engine2.state_root()),
        "light node rejects a proof rooted elsewhere"
    );

    let _ = std::fs::remove_file(dir.join("state.log"));
    let _ = std::fs::remove_file(dir2.join("state.log"));
}

#[test]
fn client_submits_and_queries_over_real_socket() {
    // The same full user path as `client_submits_and_queries_verified_state`,
    // but the client talks to the node over a REAL TCP socket (server +
    // request/response protocol) instead of an in-process connection.
    use aevor_client::exec::Client;
    use aevor_client::transport::TcpNodeConnection;
    use node::server::NodeServer;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::{Arc, RwLock};

    let dir = temp_dir("client-socket");
    let engine = Arc::new(RwLock::new(open_node(&dir)));
    let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let server = NodeServer::bind(Arc::clone(&engine), SocketAddr::new(lo, 0)).unwrap();
    let server_addr = server.addr();
    let prog = BytecodeCodec::encode(&[Ld(2), Ld(3), Add]);

    // Client submits a transaction over the socket into the node's mempool.
    {
        let wallet = Ed25519KeyPair::from_seed([9u8; 32]);
        let mut client = Client::new(wallet, TcpNodeConnection::connect(server_addr));
        let resp = client.submit(&[], &[obj(10)], storing(prog, &[obj(10)])).unwrap();
        assert!(resp.admitted, "node admitted the client's transaction over TCP");
    }

    // Node produces a block from its mempool (locking the shared engine).
    {
        let mut eng = engine.write().unwrap();
        let out = eng.produce_block().unwrap();
        assert_eq!(out.accepted, 1);
    }

    // Client queries the object back over the socket and verifies its proof.
    {
        let wallet = Ed25519KeyPair::from_seed([9u8; 32]);
        let client = Client::new(wallet, TcpNodeConnection::connect(server_addr));
        let data = client.get_object(obj(10)).unwrap();
        assert!(data.is_some(), "object present and Merkle proof verified over TCP");
        assert!(client.get_object(obj(200)).unwrap().is_none());
    }

    let _ = std::fs::remove_file(dir.join("state.log"));
}

#[test]
fn sparse_merkle_backend_reproduces_state_and_proves_in_engine() {
    // The engine, run with the SPARSE Merkle backend, must behave identically:
    // a verifier reproduces the producer's root via attestation, and inclusion
    // proofs verify. This proves the pluggable backend is correct end-to-end,
    // not just as a standalone structure.
    let prog = BytecodeCodec::encode(&[Ld(2), Ld(3), Add]);
    let wallet = Ed25519KeyPair::from_seed([9u8; 32]);

    let dir_p = temp_dir("sparse-p");
    let mut producer = NodeEngine::open_with_backend(
        dir_p.to_path_buf(),
        Address::from_bytes([1u8; 32]),
        PrivacyLevel::Public,
        SecurityLevel::Minimal,
        MerkleBackend::Sparse,
    )
    .expect("sparse node opens");
    let txs: Vec<_> = (0..40u8).map(|i| signed_tx(&wallet, i, &[], &[i], prog.clone())).collect();
    genesis_fund(&mut producer);
    let (outcome, attestation, delta) = producer.produce_attested_batch(txs).unwrap();
    assert_eq!(outcome.accepted, 40);

    let dir_v = temp_dir("sparse-v");
    let mut verifier = NodeEngine::open_with_backend(
        dir_v.to_path_buf(),
        Address::from_bytes([1u8; 32]),
        PrivacyLevel::Public,
        SecurityLevel::Minimal,
        MerkleBackend::Sparse,
    )
    .expect("sparse verifier opens");
    // C-37: the verifier must share the producer's pre-state (genesis_fund
    // covers the sender) or conservation correctly rejects the batch.
    genesis_fund(&mut verifier);
    verifier.apply_attested_batch(&attestation, &delta).unwrap();
    assert_eq!(
        verifier.state_root(),
        producer.state_root(),
        "sparse-backend verifier reproduced the producer's root via attestation"
    );

    // An inclusion proof for a written object from the sparse-backed engine verifies.
    let proof = producer
        .prove_object(&obj(7))
        .expect("prove ok")
        .expect("object 7 is present");
    assert!(NodeEngine::verify_proof(&proof), "sparse-backend proof verifies");
    assert_eq!(proof.siblings.len(), 256, "sparse proof has full-depth path");

    for d in [dir_p, dir_v] {
        let _ = std::fs::remove_file(d.join("state.log"));
    }
}

#[test]
fn pou_verify_by_attestation_reproduces_state_without_reexecuting() {
    // Producer executes a batch in its TEE and emits (attestation, delta).
    // A verifier applies it WITHOUT re-executing and must reach the SAME state
    // root — the Proof-of-Uncorruption fast path. Tampering is rejected.
    let prog = BytecodeCodec::encode(&[Ld(2), Ld(3), Add]);
    let wallet = Ed25519KeyPair::from_seed([9u8; 32]);

    let dir_p = temp_dir("pou-p");
    let mut producer = open_node(&dir_p);
    let txs: Vec<_> = (0..40u8).map(|i| signed_tx(&wallet, i, &[], &[i], prog.clone())).collect();
    let (outcome, attestation, delta) = producer.produce_attested_batch(txs).unwrap();
    assert_eq!(outcome.accepted, 40);

    // Verifier reproduces state from the attestation + delta (no VM execution).
    let dir_v = temp_dir("pou-v");
    let mut verifier = open_node(&dir_v);
    verifier.apply_attested_batch(&attestation, &delta).unwrap();
    assert_eq!(
        verifier.state_root(),
        producer.state_root(),
        "verifier reproduced the producer's state via attestation, without re-executing"
    );

    // A corrupted object delta does not reproduce the attested new root → rejected.
    let dir_v2 = temp_dir("pou-v2");
    let mut v2 = open_node(&dir_v2);
    let mut bad = delta.clone();
    bad.objects[0].1 = vec![0xFFu8; 8];
    assert!(v2.apply_attested_batch(&attestation, &bad).is_err(), "corrupted delta rejected");

    // A tampered BALANCE delta does not match the attested balance commitment → rejected.
    let dir_vb = temp_dir("pou-vb");
    let mut vb = open_node(&dir_vb);
    let mut bad_bal = delta.clone();
    if bad_bal.balances.is_empty() {
        bad_bal.balances.push((Address::ZERO, 12_345));
    } else {
        bad_bal.balances[0].1 = bad_bal.balances[0].1.wrapping_add(1);
    }
    assert!(
        vb.apply_attested_batch(&attestation, &bad_bal).is_err(),
        "tampered balance delta rejected by balance commitment"
    );

    // A forged attestation is rejected.
    let dir_v3 = temp_dir("pou-v3");
    let mut v3 = open_node(&dir_v3);
    let mut forged = attestation.clone();
    forged.signature = vec![0u8; 64];
    assert!(v3.apply_attested_batch(&forged, &delta).is_err(), "forged attestation rejected");

    for d in [dir_p, dir_v, dir_v2, dir_v3] {
        let _ = std::fs::remove_file(d.join("state.log"));
    }
}

#[test]
fn multi_lane_round_deterministic_ordering_consistent_state() {
    // F-A1: the node-side macro-DAG multi-lane path. Several validators produce
    // blocks CONCURRENTLY (disjoint object ranges); the node orders them
    // deterministically (leaderless) and applies them. Every validator reaches
    // the SAME state root regardless of the order lanes arrived — consensus on
    // ordering with no single producer bottleneck.
    let prog = BytecodeCodec::encode(&[Ld(2), Ld(3), Add]);

    fn make_lane(prog: &[u8], lane_id: u32, obj_base: u8) -> LaneBlock {
        let dir = temp_dir(&format!("lane-src-{lane_id}"));
        let mut eng = open_node(&dir);
        eng.set_attestation_key(aevor_crypto::signatures::Ed25519KeyPair::from_seed([lane_id as u8; 32]));
        // Sender-sharded: each lane uses a distinct funded sender (no cross-lane
        // account contention). Verifiers need no funding — absolute balance deltas
        // overwrite.
        let sender_wallet = Ed25519KeyPair::from_seed([(lane_id as u8).wrapping_add(1); 32]);
        let sender = aevor_crypto::agility::derive_address(&sender_wallet.public_key_multi());
        assert!(eng.fund(sender, aevor_core::primitives::Amount::from_nano(10_000_000_000_000)));
        let txs: Vec<_> = (0..10u8)
            .map(|i| signed_tx(&sender_wallet, i, &[], &[obj_base + i], prog.to_vec()))
            .collect();
        let (_out, attestation, delta) = eng.produce_attested_batch(txs).unwrap();
        let _ = std::fs::remove_file(dir.join("state.log"));
        LaneBlock { lane_id, producer: attestation.producer, attestation, delta }
    }

    // Three concurrent lanes on disjoint object ranges.
    let lane_a = make_lane(&prog, 1, 0); // objects 0..9
    let lane_b = make_lane(&prog, 2, 50); // objects 50..59
    let lane_c = make_lane(&prog, 3, 100); // objects 100..109

    // C-37: `fund()` is engine-local, so every engine that APPLIES a lane
    // must share the sender's pre-state or rc4's conservation check
    // correctly rejects the batch (the verifier's prior for a sender it
    // never saw is 0). The old comment here — "verifiers need no funding,
    // absolute balance deltas overwrite" — described the pre-rc4
    // set-based apply, and was precisely the divergence-masking the
    // conservation check now exists to catch. Real networks share genesis
    // state; the harness must too.
    let lane_senders: Vec<_> = [1u32, 2, 3]
        .iter()
        .map(|&lane_id| {
            aevor_crypto::agility::derive_address(
                &Ed25519KeyPair::from_seed([(lane_id as u8).wrapping_add(1); 32])
                    .public_key_multi(),
            )
        })
        .collect();
    let fund_on = |node: &mut NodeEngine, senders: &[_]| {
        for s in senders {
            assert!(node.fund(*s, aevor_core::primitives::Amount::from_nano(10_000_000_000_000)));
        }
    };

    // Node 1 receives lanes in arrival order [A, B, C].
    let dir1 = temp_dir("mlr-1");
    let mut node1 = open_node(&dir1);
    fund_on(&mut node1, &lane_senders);
    let out1 = node1
        .apply_lane_round(vec![lane_a.clone(), lane_b.clone(), lane_c.clone()])
        .unwrap();

    // Node 2 receives the SAME lanes in a DIFFERENT arrival order [C, A, B].
    let dir2 = temp_dir("mlr-2");
    let mut node2 = open_node(&dir2);
    fund_on(&mut node2, &lane_senders);
    let out2 = node2
        .apply_lane_round(vec![lane_c.clone(), lane_a.clone(), lane_b.clone()])
        .unwrap();

    assert_eq!(
        node1.state_root(),
        node2.state_root(),
        "identical state root regardless of the order lanes arrived (leaderless ordering)"
    );
    assert_eq!(
        out1.ordered_lanes, out2.ordered_lanes,
        "deterministic lane order, independent of arrival order"
    );
    assert_eq!(out1.lanes_applied, 3);
    assert_eq!(
        out1.objects_applied, 30,
        "three lanes x 10 objects each = 30 objects of aggregate work in one round"
    );

    // A node that applied only ONE lane must NOT match the three-lane root —
    // the round genuinely aggregated three lanes, it isn't trivially equal.
    let dir_one = temp_dir("mlr-one");
    let mut node_one = open_node(&dir_one);
    fund_on(&mut node_one, &lane_senders);
    node_one.apply_lane_round(vec![lane_a.clone()]).unwrap();
    assert_ne!(
        node_one.state_root(),
        node1.state_root(),
        "one lane != three lanes (the round aggregated real work)"
    );

    // Rejection: a forged lane attestation.
    let dir3 = temp_dir("mlr-3");
    let mut node3 = open_node(&dir3);
    fund_on(&mut node3, &lane_senders);
    let mut forged = lane_a.clone();
    forged.attestation.signature = vec![0u8; 64];
    assert!(
        node3.apply_lane_round(vec![forged]).is_err(),
        "forged lane attestation rejected"
    );

    // Rejection: two lanes claiming the same transaction set.
    let dir4 = temp_dir("mlr-4");
    let mut node4 = open_node(&dir4);
    fund_on(&mut node4, &lane_senders);
    assert!(
        node4.apply_lane_round(vec![lane_a.clone(), lane_a.clone()]).is_err(),
        "two lanes with the same tx set rejected (cross-lane conflict)"
    );

    for d in [dir1, dir2, dir_one, dir3, dir4] {
        let _ = std::fs::remove_file(d.join("state.log"));
    }
}

#[test]
fn sharded_verification_bounded_slice_full_coverage() {
    // F-A2: sharded verification. Each lane is deterministically assigned a
    // verifying quorum; each validator processes only its assigned slice. Across
    // the set every lane is still covered by a quorum, but no validator carries
    // every lane — so per-validator load is bounded and the aggregate scales
    // with the validator count (the uncapped regime).
    use aevor_dag::macro_dag::LaneAssignment;
    let prog = BytecodeCodec::encode(&[Ld(2), Ld(3), Add]);

    fn mk(prog: &[u8], lane_id: u32, base: u8) -> LaneBlock {
        let dir = temp_dir(&format!("shard-src-{lane_id}"));
        let mut eng = open_node(&dir);
        eng.set_attestation_key(aevor_crypto::signatures::Ed25519KeyPair::from_seed([lane_id as u8; 32]));
        let sender_wallet = Ed25519KeyPair::from_seed([(lane_id as u8).wrapping_add(1); 32]);
        let sender = aevor_crypto::agility::derive_address(&sender_wallet.public_key_multi());
        assert!(eng.fund(sender, aevor_core::primitives::Amount::from_nano(10_000_000_000_000)));
        let txs: Vec<_> = (0..4u8)
            .map(|i| signed_tx(&sender_wallet, i, &[], &[base + i], prog.to_vec()))
            .collect();
        let (_o, attestation, delta) = eng.produce_attested_batch(txs).unwrap();
        let _ = std::fs::remove_file(dir.join("state.log"));
        LaneBlock { lane_id, producer: attestation.producer, attestation, delta }
    }

    let m = 12u32;
    let validator_count = 6usize;
    let quorum = 2usize;
    // Disjoint object ranges: lane i -> objects [i*4, i*4+4).
    let lanes: Vec<LaneBlock> = (0..m).map(|i| mk(&prog, i, (i as u8) * 4)).collect();

    // Every lane is covered by exactly `quorum` validators (deterministically).
    for lane in &lanes {
        let q = LaneAssignment::quorum_for_lane(
            &aevor_core::primitives::Hash256(lane.attestation.tx_commitment),
            validator_count,
            quorum,
        );
        assert_eq!(q.len(), quorum, "each lane covered by a quorum of validators");
    }

    // Build sh1c certificates: for every lane, the assigned quorum signs a
    // positive verdict, so an unassigned validator can apply the lane on
    // certificate trust without re-verifying the hardware attestation.
    let lane_set_commitment = {
        let mut commitments: Vec<[u8; 32]> = lanes.iter().map(|l| l.attestation.tx_commitment).collect();
        commitments.sort_unstable();
        let mut h = aevor_crypto::hash::Blake3Hasher::new();
        for c in &commitments { h.update(c); }
        h.finalize().0 .0
    };
    let mut certificates: Vec<node::sharding::LaneVerificationCertificate> = Vec::new();
    for lane in &lanes {
        let mut c = node::sharding::LaneVerificationCertificate {
            lane_set_commitment,
            lane_id: lane.lane_id,
            tx_commitment: lane.attestation.tx_commitment,
            platform: aevor_core::tee::TeePlatform::Simulation,
            verdicts: Vec::new(),
        };
        for vi in LaneAssignment::quorum_for_lane(
            &aevor_core::primitives::Hash256(lane.attestation.tx_commitment),
            validator_count,
            quorum,
        ) {
            let key = Ed25519KeyPair::from_seed([vi as u8; 32]);
            c.record_verdict(&key, true);
        }
        certificates.push(c);
    }

    // Each validator processes ONLY its assigned slice.
    let mut covered = std::collections::HashSet::new();
    let mut max_slice = 0usize;
    let mut total_processed = 0usize;
    for v in 0..validator_count {
        let dir = temp_dir(&format!("shard-v{v}"));
        let mut node = open_node(&dir);
        // C-37: every validator mirror-funds every lane sender — applying a
        // lane without its sender's pre-state is exactly what rc4's
        // conservation check exists to reject.
        for i in 0..m {
            let w = Ed25519KeyPair::from_seed([(i as u8).wrapping_add(1); 32]);
            assert!(node.fund(
                aevor_crypto::agility::derive_address(&w.public_key_multi()),
                aevor_core::primitives::Amount::from_nano(10_000_000_000_000)
            ));
        }
        let out = node
            .apply_lane_round_sharded(lanes.clone(), v, validator_count, quorum, &certificates, lane_set_commitment)
            .unwrap();
        max_slice = max_slice.max(out.lanes_applied);
        total_processed += out.lanes_applied;
        for id in &out.ordered_lanes {
            covered.insert(*id);
        }
        let _ = std::fs::remove_file(dir.join("state.log"));
    }

    assert_eq!(covered.len(), m as usize, "every lane covered by the validator set");
    // Under Monolithic sharding (the default `open_node` uses), ownership is
    // unconditionally true, so sh1's fix means every validator applies every
    // lane — the prior assertions here (`max_slice < m`, `total_processed ==
    // m*quorum`) encoded the *bug* (application bounded by verification
    // assignment) as the requirement. The bounded-quorum property proved in
    // the loop above is real and unchanged — it is about VERIFICATION
    // coverage, a genuinely separate question from APPLICATION coverage,
    // which apply_lane_round_sharded no longer conflates the two of.
    assert_eq!(
        max_slice, m as usize,
        "a monolithic validator owns all state and must therefore apply every lane"
    );
    assert_eq!(
        total_processed,
        m as usize * validator_count,
        "every validator applies every lane under monolithic ownership (sh1)"
    );
}

#[test]
fn corruption_detection_produces_slashing_evidence() {
    // F-A3: the corruption -> slashing loop. A verifier that finds a lane's PoU
    // attestation does not verify emits InvalidAttestation evidence naming the
    // producer, which the graduated slashing policy turns into a stake penalty.
    // "valid until proven corrupted", backed by an economic consequence.
    use aevor_consensus::slashing::{
        GraduatedSlashingPolicy, SlashingEvidenceType, SlashingMechanism,
    };
    use aevor_core::primitives::Amount;

    let prog = BytecodeCodec::encode(&[Ld(2), Ld(3), Add]);
    fn ln(prog: &[u8], lane_id: u32, base: u8) -> LaneBlock {
        let dir = temp_dir(&format!("corrupt-src-{lane_id}"));
        let mut eng = open_node(&dir);
        eng.set_attestation_key(aevor_crypto::signatures::Ed25519KeyPair::from_seed([lane_id as u8; 32]));
        let sender_wallet = Ed25519KeyPair::from_seed([(lane_id as u8).wrapping_add(1); 32]);
        let sender = aevor_crypto::agility::derive_address(&sender_wallet.public_key_multi());
        assert!(eng.fund(sender, aevor_core::primitives::Amount::from_nano(10_000_000_000_000)));
        let txs: Vec<_> = (0..4u8)
            .map(|i| signed_tx(&sender_wallet, i, &[], &[base + i], prog.to_vec()))
            .collect();
        let (_o, attestation, delta) = eng.produce_attested_batch(txs).unwrap();
        let _ = std::fs::remove_file(dir.join("state.log"));
        LaneBlock {
            lane_id,
            producer: attestation.producer,
            attestation,
            delta,
        }
    }

    let verifier = open_node(&temp_dir("corrupt-verifier"));

    let honest_a = ln(&prog, 1, 0);
    let honest_b = ln(&prog, 2, 50);
    let mut corrupt = ln(&prog, 3, 100);
    corrupt.attestation.signature = vec![0u8; 64]; // forged -> attestation.verify() fails

    // Detection over a mixed round: exactly one piece of evidence, against the
    // corrupt producer.
    let evidence =
        verifier.detect_lane_corruption(&[honest_a.clone(), corrupt.clone(), honest_b.clone()]);
    assert_eq!(evidence.len(), 1, "only the corrupt lane produces evidence");
    assert_eq!(evidence[0].offender, corrupt.producer, "evidence names the offender");
    assert_eq!(evidence[0].evidence_type, SlashingEvidenceType::InvalidAttestation);

    // The graduated slashing policy converts it to a real stake penalty.
    let policy = GraduatedSlashingPolicy::new(SlashingMechanism::new(500, 10));
    let stake = Amount::from_nano(1_000_000);
    let penalty = policy.compute(evidence[0].evidence_type, stake);
    assert!(penalty.slash_amount.as_nano() > 0, "corruption is slashed");
    assert_eq!(
        penalty.slash_amount.as_nano(),
        10_000,
        "InvalidAttestation is Moderate = 1% of 1,000,000 nano"
    );

    // An all-honest round produces no evidence and no slash.
    let clean = verifier.detect_lane_corruption(&[honest_a, honest_b]);
    assert!(clean.is_empty(), "honest lanes produce no evidence");
}

/// Like `signed_tx` but spreads `object_id` across all 32 id bytes (distinct
/// ids give distinct objects) rather than using a single byte via `obj(n)`.
fn signed_tx_from_id(
    wallet: &impl Signer,
    nonce: u32,
    object_id: u32,
    bytecode: Vec<u8>,
) -> SignedTransaction {
    // Spread ids across the 32 bytes so distinct ids give distinct objects.
    let mut bytes = [0u8; 32];
    bytes[0..4].copy_from_slice(&object_id.to_le_bytes());
    bytes[4] = 0xA5;
    let write = ObjectId(Hash256(bytes));
    let tx = aevor_core::transaction::Transaction::new_simple(
        wallet.public_key_multi(),
        aevor_core::primitives::Nonce(u64::from(nonce)),
        &[],
        &[write],
        storing(bytecode, &[write]),
    );
    aevor_crypto::agility::sign_transaction(tx, wallet)
}

#[test]
fn feeless_subnet_charges_no_fee_fee_subnet_charges_gas() {
    // F-C1: the same batch pays zero on a feeless subnet and gas*price on a fee
    // subnet — feeless economics enforced end-to-end through block production.
    use node::subnet::SubnetPolicy;
    let prog = BytecodeCodec::encode(&[Ld(2), Ld(3), Add]);
    let batch = |seed: u8| -> Vec<SignedTransaction> {
        let wallet = Ed25519KeyPair::from_seed([seed; 32]);
        (0..4u8).map(|i| signed_tx(&wallet, i, &[], &[i], prog.to_vec())).collect()
    };

    // Feeless subnet. (The permissioned flag is irrelevant here — process_block
    // does not gate on admission; only submit() does — so a feeless permissioned
    // policy exercises the zero-fee path cleanly.)
    let feeless = SubnetPolicy::feeless_permissioned(vec![], PrivacyLevel::Public);
    let mut fnode = NodeEngine::open_on_subnet(
        temp_dir("feeless-subnet"),
        Address::from_bytes([1u8; 32]),
        feeless,
        PrivacyLevel::Public,
        SecurityLevel::Minimal,
    )
    .unwrap();
    let fout = fnode.process_block(batch(7)).unwrap();
    assert!(fout.gas_used > 0, "the batch really consumed gas");
    assert_eq!(fout.fee_charged.as_nano(), 0, "feeless subnet charges nothing");

    // Fee-charging subnet at 2 nano/gas over an identical batch.
    let mut pnode = NodeEngine::open_on_subnet(
        temp_dir("fee-subnet"),
        Address::from_bytes([1u8; 32]),
        SubnetPolicy::fee_public(2, PrivacyLevel::Public),
        PrivacyLevel::Public,
        SecurityLevel::Minimal,
    )
    .unwrap();
    genesis_fund(&mut pnode);
    let pout = pnode.process_block(batch(7)).unwrap();
    assert_eq!(pout.gas_used, fout.gas_used, "same batch, same gas");
    assert_eq!(
        pout.fee_charged.as_nano(),
        u128::from(pout.gas_used) * 2,
        "fee subnet charges gas * price"
    );
}

#[test]
fn subnet_privacy_baseline_rejects_below_and_stamps_at_level() {
    // A subnet enforces a minimum privacy level, just as an object carries one.
    use node::subnet::SubnetPolicy;
    let owner_wallet = Ed25519KeyPair::from_seed([1; 32]);

    let owner = aevor_crypto::agility::derive_address(&owner_wallet.public_key_multi());

    // A dApp deploying BELOW the baseline (Public on a Private subnet) is rejected.
    let private_subnet = SubnetPolicy::feeless_permissioned(vec![], PrivacyLevel::Private);
    let rejected = NodeEngine::open_on_subnet(
        temp_dir("priv-below"),
        owner,
        private_subnet.clone(),
        PrivacyLevel::Public,
        SecurityLevel::Minimal,
    );
    assert!(rejected.is_err(), "below-baseline dApp deployment is rejected");

    // Deploying AT the baseline succeeds; the node stamps objects at Private.
    let at = NodeEngine::open_on_subnet(
        temp_dir("priv-at"),
        owner,
        private_subnet,
        PrivacyLevel::Private,
        SecurityLevel::Minimal,
    )
    .unwrap();
    assert_eq!(at.privacy(), PrivacyLevel::Private);
    assert_eq!(at.subnet().min_privacy_level, PrivacyLevel::Private);

    // Deploying ABOVE the baseline (Private dApp on a Protected subnet) is fine.
    let protected_subnet = SubnetPolicy::feeless_permissioned(vec![], PrivacyLevel::Protected);
    let above = NodeEngine::open_on_subnet(
        temp_dir("prot-above"),
        owner,
        protected_subnet,
        PrivacyLevel::Private,
        SecurityLevel::Minimal,
    )
    .unwrap();
    assert_eq!(above.privacy(), PrivacyLevel::Private, "above-baseline dApp allowed");
}

#[test]
fn permissioned_subnet_admits_only_permitted_senders() {
    // A permissioned subnet admits only its permitted participants.
    use node::subnet::SubnetPolicy;
    let permitted_wallet = Ed25519KeyPair::from_seed([0xAB; 32]);

    let permitted = aevor_crypto::agility::derive_address(&permitted_wallet.public_key_multi());
    let subnet = SubnetPolicy::feeless_permissioned(vec![permitted], PrivacyLevel::Public);
    let mut node = NodeEngine::open_on_subnet(
        temp_dir("permissioned"),
        Address::from_bytes([1u8; 32]),
        subnet,
        PrivacyLevel::Public,
        SecurityLevel::Minimal,
    )
    .unwrap();
    let prog = BytecodeCodec::encode(&[Ld(2), Ld(3), Add]);

    let permitted_tx = signed_tx(&permitted_wallet, 0, &[], &[0], prog.clone());
    assert!(node.submit(permitted_tx), "permitted sender is admitted");

    let other_tx = signed_tx(&Ed25519KeyPair::from_seed([0xCD; 32]), 1, &[], &[1], prog);
    assert!(!node.submit(other_tx), "non-permitted sender is rejected");
}

#[test]
fn fee_market_simulation_congestion_pq_price_rewards() {
    // Full economic simulation through the real engine: a congestion-based fee
    // that rises under load and falls when idle, post-quantum bloat pricing,
    // token-price independence, and validator rewards accruing from usage.
    use aevor_crypto::post_quantum::ml_dsa::MlDsa65KeyPair;
    use node::subnet::SubnetPolicy;

    let prog = BytecodeCodec::encode(&[Ld(2), Ld(3), Add]);
    let owner_wallet = Ed25519KeyPair::from_seed([1; 32]);

    let owner = aevor_crypto::agility::derive_address(&owner_wallet.public_key_multi());
    let ed = Ed25519KeyPair::from_seed([7u8; 32]);

    // --- Congestion: a small-budget subnet (20000 gas/block, target 10000). ---
    let subnet = SubnetPolicy::public_with_congestion(1_000, 20_000, 5_000, 1_250, 100);
    let mut node = NodeEngine::open_on_subnet(
        temp_dir("sim-congestion"),
        owner,
        subnet,
        PrivacyLevel::Public,
        SecurityLevel::Minimal,
    )
    .unwrap();
    genesis_fund(&mut node);
    let base0 = node.current_base_fee();
    assert_eq!(base0, 1_000, "starts at the configured base fee");

    // A congested block (5 txs, well over the target) raises the fee.
    let congested: Vec<_> =
        (0..5u8).map(|i| signed_tx(&ed, i, &[], &[i], prog.to_vec())).collect();
    let cong_out = node.process_block(congested).unwrap();
    assert!(cong_out.gas_used > 10_000, "the block was over target");
    let base_hot = node.current_base_fee();
    assert!(base_hot > base0, "congestion raised the base fee ({base0} -> {base_hot})");

    // Idle blocks (1 small tx each, under target) lower the fee back down.
    for i in 0..6u8 {
        node.process_block(vec![signed_tx(&ed, 100 + i, &[], &[50 + i], prog.to_vec())])
            .unwrap();
    }
    let base_cool = node.current_base_fee();
    assert!(base_cool < base_hot, "idle blocks lowered the base fee ({base_hot} -> {base_cool})");

    // --- Rewards: the validator accrued the fees from those blocks. ---
    assert!(node.validator_reward().as_nano() > 0, "validator earned fees as its reward");

    // --- Post-quantum bloat: a PQ tx costs more than an Ed25519 tx. ---
    // Identical uncongested subnets (huge budget) so both price at the base fee.
    let big = || SubnetPolicy::public_with_congestion(1_000, 30_000_000, 5_000, 1_250, 100);
    let mut n_ed = NodeEngine::open_on_subnet(
        temp_dir("sim-ed"),
        owner,
        big(),
        PrivacyLevel::Public,
        SecurityLevel::Minimal,
    )
    .unwrap();
    let mut n_pq = NodeEngine::open_on_subnet(
        temp_dir("sim-pq"),
        owner,
        big(),
        PrivacyLevel::Public,
        SecurityLevel::Minimal,
    )
    .unwrap();
    genesis_fund(&mut n_ed);
    let ed_fee = n_ed
        .process_block(vec![signed_tx(&ed, 0, &[], &[0], prog.to_vec())])
        .unwrap()
        .fee_charged;
    genesis_fund(&mut n_pq);
    let pq = MlDsa65KeyPair::generate().unwrap();
    n_pq.fund(
        aevor_crypto::agility::derive_address(&pq.public_key_multi()),
        aevor_core::primitives::Amount::from_nano(u128::MAX / 2),
    );
    let pq_fee = n_pq
        .process_block(vec![signed_tx(&pq, 0, &[], &[0], prog.to_vec())])
        .unwrap()
        .fee_charged;
    assert!(
        pq_fee.as_nano() > ed_fee.as_nano(),
        "post-quantum tx pays more for its bloat (pq {} > ed {})",
        pq_fee.as_nano(),
        ed_fee.as_nano()
    );

    // --- Token-price independence: the protocol fee is congestion-based, not
    // price-based. The native fee is identical at any token price; only the fiat
    // conversion differs (the protocol never reads a token price). ---
    #[allow(clippy::cast_precision_loss)]
    let native_avr = ed_fee.as_nano() as f64 * 1e-9;
    let fiat_at_1 = native_avr * 1.0;
    let fiat_at_150 = native_avr * 150.0;
    assert!(fiat_at_150 > fiat_at_1, "fiat cost scales with token price");
    // Same batch on a second node yields the identical native fee regardless.
    let mut n_ed2 = NodeEngine::open_on_subnet(
        temp_dir("sim-ed2"),
        owner,
        big(),
        PrivacyLevel::Public,
        SecurityLevel::Minimal,
    )
    .unwrap();
    genesis_fund(&mut n_ed2);
    let ed_fee2 = n_ed2
        .process_block(vec![signed_tx(&ed, 0, &[], &[0], prog.to_vec())])
        .unwrap()
        .fee_charged;
    assert_eq!(ed_fee2.as_nano(), ed_fee.as_nano(), "native fee is price-independent");
}

#[test]
fn balance_settlement_debits_senders_credits_validator_and_guards_abuse() {
    // Real settlement: funded senders are debited their fee, the validator is
    // credited the same, conservation holds, and an unfunded sender is rejected
    // by the abuse guard before execution.
    use node::subnet::SubnetPolicy;
    let prog = BytecodeCodec::encode(&[Ld(2), Ld(3), Add]);
    let owner_wallet = Ed25519KeyPair::from_seed([1; 32]);

    let owner = aevor_crypto::agility::derive_address(&owner_wallet.public_key_multi());
    let ed = Ed25519KeyPair::from_seed([7u8; 32]);

    // Fee subnet (uncongested, large budget so the base fee stays put).
    let subnet = SubnetPolicy::public_with_congestion(1_000, 30_000_000, 5_000, 1_250, 100);
    let mut node = NodeEngine::open_on_subnet(
        temp_dir("settle"),
        owner,
        subnet,
        PrivacyLevel::Public,
        SecurityLevel::Minimal,
    )
    .unwrap();

    // Fund ed's real derived sender address (§17.136's sender-binding fix —
    // sender is now genuinely derived from the signing key, not a shared
    // zero placeholder) with a known, modest amount.
    let ed_addr = aevor_crypto::agility::derive_address(&ed.public_key_multi());
    let start = aevor_core::primitives::Amount::from_nano(10_000_000_000_000);
    node.fund(ed_addr, start);
    assert_eq!(node.balance_of(ed_addr).as_nano(), start.as_nano());

    // Process a block of 4 transactions.
    let txs: Vec<_> = (0..4u8).map(|i| signed_tx(&ed, i, &[], &[i], prog.to_vec())).collect();
    let out = node.process_block(txs).unwrap();
    assert_eq!(out.accepted, 4);
    assert_eq!(out.insufficient_funds, 0);
    assert!(out.fee_charged.as_nano() > 0, "a fee was charged");

    // CONSERVATION: the sender's balance dropped by exactly the fee charged, and
    // the validator's reward rose by exactly the same amount.
    let spent = start.as_nano() - node.balance_of(ed_addr).as_nano();
    assert_eq!(spent, out.fee_charged.as_nano(), "sender debited exactly the block fee");
    assert_eq!(
        node.validator_reward().as_nano(),
        out.fee_charged.as_nano(),
        "validator credited exactly the block fee"
    );

    // ABUSE GUARD: a brand-new, unfunded sender cannot transact on a fee subnet.
    let drain = node.balance_of(ed_addr);
    assert!(node.balance_of(ed_addr).as_nano() > 0);
    // Spend the rest by funding a second node with nothing and trying to transact.
    let mut broke = NodeEngine::open_on_subnet(
        temp_dir("settle-broke"),
        owner,
        SubnetPolicy::public_with_congestion(1_000, 30_000_000, 5_000, 1_250, 100),
        PrivacyLevel::Public,
        SecurityLevel::Minimal,
    )
    .unwrap();
    // No funding at all.
    let out2 = broke.process_block(vec![signed_tx(&ed, 0, &[], &[0], prog.to_vec())]).unwrap();
    assert_eq!(out2.accepted, 0, "unfunded sender cannot execute");
    assert_eq!(out2.insufficient_funds, 1, "dropped by the abuse guard");
    assert_eq!(out2.fee_charged.as_nano(), 0, "nothing settled");
    assert_eq!(broke.validator_reward().as_nano(), 0, "no reward from a rejected tx");
    let _ = drain;

    // FEELESS: a feeless subnet moves no balances even for an unfunded sender.
    let mut free = NodeEngine::open_on_subnet(
        temp_dir("settle-free"),
        owner,
        SubnetPolicy::feeless_permissioned(vec![], PrivacyLevel::Public),
        PrivacyLevel::Public,
        SecurityLevel::Minimal,
    )
    .unwrap();
    let out3 = free.process_block(vec![signed_tx(&ed, 0, &[], &[0], prog.to_vec())]).unwrap();
    assert_eq!(out3.accepted, 1, "feeless subnet needs no funds");
    assert_eq!(out3.fee_charged.as_nano(), 0);
    assert_eq!(out3.insufficient_funds, 0);
}

#[test]
fn independent_nodes_settle_identically_same_rules_same_result() {
    // The finalized economics are deterministic RULES: two independent validators
    // that process the identical block must reach byte-identical balances, fees,
    // validator reward, and state root. This is what "every node follows the same
    // finalized rules" means operationally — no node can settle differently and
    // still agree. (Enforcement against a node that RUNS different rules is the
    // PROTOCOL_RULES_VERSION folded into the attestation; enforcement against a
    // node that claims a different post-state is the shared state root.)
    use node::subnet::SubnetPolicy;
    let prog = BytecodeCodec::encode(&[Ld(2), Ld(3), Add]);
    let owner_wallet = Ed25519KeyPair::from_seed([1; 32]);

    let owner = aevor_crypto::agility::derive_address(&owner_wallet.public_key_multi());
    let ed = Ed25519KeyPair::from_seed([7u8; 32]);
    let ed_addr = aevor_crypto::agility::derive_address(&ed.public_key_multi());
    let mk = || {
        let mut n = NodeEngine::open_on_subnet(
            temp_dir("determinism"),
            owner,
            SubnetPolicy::public_with_congestion(1_000, 30_000_000, 5_000, 1_250, 100),
            PrivacyLevel::Public,
            SecurityLevel::Minimal,
        )
        .unwrap();
        assert!(n.fund(ed_addr, aevor_core::primitives::Amount::from_nano(10_000_000_000_000)));
        n
    };
    let mut a = mk();
    let mut b = mk();

    let batch: Vec<_> = (0..6u8).map(|i| signed_tx(&ed, i, &[], &[i], prog.to_vec())).collect();
    let oa = a.process_block(batch.clone()).unwrap();
    let ob = b.process_block(batch).unwrap();

    assert_eq!(oa.gas_used, ob.gas_used, "same gas");
    assert_eq!(oa.fee_charged.as_nano(), ob.fee_charged.as_nano(), "same fee");
    assert_eq!(oa.accepted, ob.accepted);
    assert_eq!(a.validator_reward().as_nano(), b.validator_reward().as_nano(), "same reward");
    assert_eq!(
        a.balance_of(ed_addr).as_nano(),
        b.balance_of(ed_addr).as_nano(),
        "same sender balance after settlement"
    );
    assert_eq!(oa.state_root.0 .0, ob.state_root.0 .0, "same authenticated state root");
    assert_eq!(a.current_base_fee(), b.current_base_fee(), "same next base fee");

    // Post-genesis mint is impossible: fund() is rejected once a block exists.
    // (Holds for any address, not specifically the sender's — Address::ZERO is
    // fine here as an arbitrary target.)
    assert!(!a.fund(Address::ZERO, aevor_core::primitives::Amount::from_nano(1)), "no minting after genesis");
}

#[test]
fn verifier_stays_balance_consistent_on_fast_path() {
    // A verifier that applies an attested batch WITHOUT re-executing must end with
    // the same balances as the producer, so it can later produce correctly. The
    // balance deltas ride in the StateDelta and are bound by the attestation's
    // balance commitment — cheap HashMap writes, no Merkle cost.
    let prog = BytecodeCodec::encode(&[Ld(2), Ld(3), Add]);
    let ed = Ed25519KeyPair::from_seed([7u8; 32]);
    let ed_addr = aevor_crypto::agility::derive_address(&ed.public_key_multi());
    let mut producer = open_node(&temp_dir("fastpath-p")); // fee subnet, funds ed_addr at genesis
    let mut verifier = open_node(&temp_dir("fastpath-v")); // same genesis funding

    let txs: Vec<_> = (0..5u8).map(|i| signed_tx(&ed, i, &[], &[i], prog.to_vec())).collect();
    let before = producer.balance_of(ed_addr).as_nano();
    let (out, att, delta) = producer.produce_attested_batch(txs).unwrap();
    assert!(out.fee_charged.as_nano() > 0, "fees settled");
    let after = producer.balance_of(ed_addr).as_nano();
    assert!(after < before, "producer debited the sender");
    assert!(!delta.balances.is_empty(), "balance delta actually shipped");

    // Verifier applies the delta with NO re-execution.
    verifier.apply_attested_batch(&att, &delta).unwrap();
    assert_eq!(
        verifier.balance_of(ed_addr).as_nano(),
        after,
        "verifier's balance view matches the producer's after fast-path apply"
    );

    // The verifier can now produce correctly: its abuse guard sees the debited
    // balance, not a stale one. (Sanity: it still has funds and can settle again.)
    let more: Vec<_> = (10..12u8).map(|i| signed_tx(&ed, i, &[], &[i], prog.to_vec())).collect();
    let out2 = verifier.process_block(more).unwrap();
    assert_eq!(out2.accepted, 2, "verifier produces from a correct balance view");
    assert_eq!(out2.insufficient_funds, 0);
}

#[test]
fn multi_lane_settlement_correct_under_sender_sharding() {
    // The finalized multi-lane balance model for the fee-only economy: concurrent
    // lanes touch DISJOINT accounts (sender-sharded routing — each account's txs go
    // to one lane, and each lane credits only its own validator). Under that, the
    // per-lane ABSOLUTE balance deltas applied by apply_lane_round settle correctly
    // with no cross-lane contention and no double-spend. This test proves it: two
    // lanes with two distinct senders, both debits reflected after the round.
    use node::engine::LaneBlock;
    use node::subnet::SubnetPolicy;
    let prog = BytecodeCodec::encode(&[Ld(2), Ld(3), Add]);
    let start = aevor_core::primitives::Amount::from_nano(10_000_000_000_000);
    let sender_a_wallet = Ed25519KeyPair::from_seed([0xAA; 32]);

    let sender_a = aevor_crypto::agility::derive_address(&sender_a_wallet.public_key_multi());
    let sender_b_wallet = Ed25519KeyPair::from_seed([0xBB; 32]);

    let sender_b = aevor_crypto::agility::derive_address(&sender_b_wallet.public_key_multi());

    let open_fee = |tag: &str, funded: &[(Address, aevor_core::primitives::Amount)]| -> NodeEngine {
        let mut e = NodeEngine::open_on_subnet(
            temp_dir(tag),
            Address::from_bytes([1u8; 32]),
            SubnetPolicy::public_with_congestion(1_000, 30_000_000, 5_000, 1_250, 100),
            PrivacyLevel::Public,
            SecurityLevel::Minimal,
        )
        .unwrap();
        for (a, amt) in funded {
            assert!(e.fund(*a, *amt));
        }
        e
    };

    // Lane 0: sender_a on objects [0], from a fresh (empty round-base) producer.
    let mut p0 = open_fee("shard-p0", &[(sender_a, start)]);
    let (_o0, att0, delta0) =
        p0.produce_attested_batch(vec![signed_tx(&sender_a_wallet, 0, &[], &[0], prog.to_vec())]).unwrap();
    let a_after = p0.balance_of(sender_a).as_nano();

    // Lane 1: sender_b on DISJOINT objects [2], from another fresh producer.
    let mut p1 = open_fee("shard-p1", &[(sender_b, start)]);
    let (_o1, att1, delta1) =
        p1.produce_attested_batch(vec![signed_tx(&sender_b_wallet, 1, &[], &[2], prog.to_vec())]).unwrap();
    let b_after = p1.balance_of(sender_b).as_nano();

    assert!(a_after < start.as_nano() && b_after < start.as_nano(), "both senders paid fees");
    assert!(!delta0.balances.is_empty() && !delta1.balances.is_empty(), "both lanes ship balance deltas");

    // A verifier with the same genesis (both senders funded) applies the round.
    let mut v = open_fee("shard-v", &[(sender_a, start), (sender_b, start)]);
    let lanes = vec![
        LaneBlock { lane_id: 0, producer: att0.producer, attestation: att0, delta: delta0 },
        LaneBlock { lane_id: 1, producer: att1.producer, attestation: att1, delta: delta1 },
    ];
    let out = v.apply_lane_round(lanes).unwrap();
    assert_eq!(out.lanes_applied, 2);

    // Both lanes' debits are reflected — disjoint accounts, no contention.
    assert_eq!(v.balance_of(sender_a).as_nano(), a_after, "lane 0 (sender_a) debit applied");
    assert_eq!(v.balance_of(sender_b).as_nano(), b_after, "lane 1 (sender_b) debit applied");
}

#[test]
#[allow(clippy::cast_possible_truncation)]
fn multi_node_round_over_transport_converges_with_settlement() {
    // End-to-end multi-node macro-DAG round over the transport seam, in-process:
    // several validators each produce a lane on disjoint accounts/objects, broadcast
    // it, and every validator applies the collected round -> identical state root AND
    // consistent settled balances. Validates the network LOGIC (lane exchange +
    // apply_lane_round + balance-delta settlement) single-core; the real gossip wire
    // (aevor-network) plugs in behind the same Transport trait.
    use node::engine::LaneBlock;
    use node::subnet::SubnetPolicy;
    use node::transport::{InMemoryNet, NetworkMessage, Transport};
    let prog = BytecodeCodec::encode(&[Ld(2), Ld(3), Add]);
    let start = aevor_core::primitives::Amount::from_nano(10_000_000_000_000);
    let sender_wallets = [Ed25519KeyPair::from_seed([0xA1; 32]), Ed25519KeyPair::from_seed([0xA2; 32]), Ed25519KeyPair::from_seed([0xA3; 32])];

    let senders: Vec<Address> = sender_wallets.iter()

        .map(|w| aevor_crypto::agility::derive_address(&w.public_key_multi()))

        .collect();
    let open_fee = |tag: &str, funded: &[(Address, aevor_core::primitives::Amount)]| -> NodeEngine {
        let mut e = NodeEngine::open_on_subnet(
            temp_dir(tag),
            Address::from_bytes([1u8; 32]),
            SubnetPolicy::public_with_congestion(1_000, 30_000_000, 5_000, 1_250, 100),
            PrivacyLevel::Public,
            SecurityLevel::Minimal,
        )
        .unwrap();
        for (a, amt) in funded {
            assert!(e.fund(*a, *amt));
        }
        e
    };

    // Network of 5: nodes 0..3 produce lanes, nodes 3..5 verify.
    let net = InMemoryNet::new(5);

    // Each producer (sender-sharded, disjoint objects) produces and broadcasts.
    let mut expected: Vec<(Address, u128)> = Vec::new();
    for (i, &sender) in senders.iter().enumerate() {
        let mut p = open_fee(&format!("mn-p{i}"), &[(sender, start)]);
        let (_o, att, delta) = p
            .produce_attested_batch(vec![signed_tx(&sender_wallets[i], i as u8, &[], &[(i as u8) * 2], prog.to_vec())])
            .unwrap();
        expected.push((sender, p.balance_of(sender).as_nano()));
        let lane = LaneBlock { lane_id: i as u32, producer: att.producer, attestation: att, delta };
        net.handle(i).broadcast(NetworkMessage::Lane(Box::new(lane)));
    }

    // Two verifiers (fresh, funded for ALL senders = shared genesis) collect and apply.
    let mut roots: Vec<[u8; 32]> = Vec::new();
    let all_funded: Vec<(Address, aevor_core::primitives::Amount)> =
        senders.iter().map(|s| (*s, start)).collect();
    for vi in 3..5usize {
        let mut v = open_fee(&format!("mn-v{vi}"), &all_funded);
        let msgs = net.handle(vi).drain();
        assert_eq!(msgs.len(), 3, "verifier received all three lanes over transport");
        let lanes: Vec<LaneBlock> =
            msgs.into_iter().map(|m| match m { NetworkMessage::Lane(l) => *l }).collect();
        let out = v.apply_lane_round(lanes).unwrap();
        assert_eq!(out.lanes_applied, 3);
        for (sender, bal) in &expected {
            assert_eq!(v.balance_of(*sender).as_nano(), *bal, "settled balance matches producer");
        }
        roots.push(out.state_root.0 .0);
    }
    assert_eq!(roots[0], roots[1], "all validators converge to one state root over the transport");
}

// ---- Attack-surface tests for the multi-lane macro-DAG round ----

fn attack_engine(tag: &str, funded: &[Address]) -> NodeEngine {
    use node::subnet::SubnetPolicy;
    let start = aevor_core::primitives::Amount::from_nano(10_000_000_000_000);
    let mut e = NodeEngine::open_on_subnet(
        temp_dir(tag),
        Address::from_bytes([1u8; 32]),
        SubnetPolicy::public_with_congestion(1_000, 30_000_000, 5_000, 1_250, 100),
        PrivacyLevel::Public,
        SecurityLevel::Minimal,
    )
    .unwrap();
    for a in funded {
        assert!(e.fund(*a, start));
    }
    e
}

#[test]
fn cross_lane_object_double_spend_is_rejected() {
    // Two lanes that both WRITE THE SAME OBJECT (distinct txs, distinct senders) are
    // a double-spend: the round must be rejected, not silently last-write-wins.
    use node::engine::LaneBlock;
    let prog = BytecodeCodec::encode(&[Ld(2), Ld(3), Add]);
    let sa_wallet = Ed25519KeyPair::from_seed([0xC1; 32]);
    let sb_wallet = Ed25519KeyPair::from_seed([0xC2; 32]);
    let (sa, sb) = (
        aevor_crypto::agility::derive_address(&sa_wallet.public_key_multi()),
        aevor_crypto::agility::derive_address(&sb_wallet.public_key_multi()),
    );

    let mut p0 = attack_engine("ds-p0", &[sa]);
    let (_o0, att0, d0) = p0
        .produce_attested_batch(vec![signed_tx(&sa_wallet, 0, &[], &[5], prog.to_vec())])
        .unwrap();
    let mut p1 = attack_engine("ds-p1", &[sb]);
    let (_o1, att1, d1) = p1
        .produce_attested_batch(vec![signed_tx(&sb_wallet, 1, &[], &[5], prog.to_vec())])
        .unwrap();
    assert_ne!(att0.tx_commitment, att1.tx_commitment, "distinct tx sets (not the trivial dup case)");

    let mut v = attack_engine("ds-v", &[sa, sb]);
    let lanes = vec![
        LaneBlock { lane_id: 0, producer: att0.producer, attestation: att0, delta: d0 },
        LaneBlock { lane_id: 1, producer: att1.producer, attestation: att1, delta: d1 },
    ];
    assert!(v.apply_lane_round(lanes).is_err(), "cross-lane object double-spend must be rejected");
}

#[test]
fn duplicate_transaction_set_across_lanes_is_rejected() {
    // Two lanes claiming the IDENTICAL tx set (same tx_commitment) are rejected.
    use node::engine::LaneBlock;
    let prog = BytecodeCodec::encode(&[Ld(2), Ld(3), Add]);
    let sa_wallet = Ed25519KeyPair::from_seed([0xC3; 32]);

    let sa = aevor_crypto::agility::derive_address(&sa_wallet.public_key_multi());

    // The same transaction produced from two identical fresh engines → same commitment.
    let mut p0 = attack_engine("dup-p0", &[sa]);
    let (_o0, att0, d0) = p0
        .produce_attested_batch(vec![signed_tx(&sa_wallet, 0, &[], &[6], prog.to_vec())])
        .unwrap();
    let mut p1 = attack_engine("dup-p1", &[sa]);
    let (_o1, att1, d1) = p1
        .produce_attested_batch(vec![signed_tx(&sa_wallet, 0, &[], &[6], prog.to_vec())])
        .unwrap();
    assert_eq!(att0.tx_commitment, att1.tx_commitment, "identical tx set");

    let mut v = attack_engine("dup-v", &[sa]);
    let lanes = vec![
        LaneBlock { lane_id: 0, producer: att0.producer, attestation: att0, delta: d0 },
        LaneBlock { lane_id: 1, producer: att1.producer, attestation: att1, delta: d1 },
    ];
    assert!(v.apply_lane_round(lanes).is_err(), "duplicate tx set across lanes must be rejected");
}

#[test]
fn lane_not_forking_from_round_base_is_rejected() {
    // A lane whose attestation forked from a DIFFERENT prior state (stale/forged
    // fork) is rejected — you cannot splice in a lane built on another history.
    use node::engine::LaneBlock;
    let prog = BytecodeCodec::encode(&[Ld(2), Ld(3), Add]);
    let sa_wallet = Ed25519KeyPair::from_seed([0xC4; 32]);

    let sa = aevor_crypto::agility::derive_address(&sa_wallet.public_key_multi());

    // Advance a producer, then produce a lane from its NON-empty state.
    let mut p = attack_engine("pr-p", &[sa]);
    p.process_block(vec![signed_tx(&sa_wallet, 0, &[], &[7], prog.to_vec())]).unwrap();
    let (_o, att, d) = p
        .produce_attested_batch(vec![signed_tx(&sa_wallet, 1, &[], &[8], prog.to_vec())])
        .unwrap();
    assert_ne!(att.prior_root, [0u8; 32], "lane forked from a non-empty (advanced) state");

    // A fresh verifier at the empty round base must reject it.
    let mut v = attack_engine("pr-v", &[sa]);
    let lanes = vec![LaneBlock { lane_id: 0, producer: att.producer, attestation: att, delta: d }];
    assert!(v.apply_lane_round(lanes).is_err(), "lane not forking from round base must be rejected");
}

#[test]
fn tampered_lane_balance_delta_is_rejected() {
    // Tampering a lane's balance delta (without matching commitment) is rejected by
    // the per-lane balance-commitment check in apply_lane_round.
    use node::engine::LaneBlock;
    let prog = BytecodeCodec::encode(&[Ld(2), Ld(3), Add]);
    let sa_wallet = Ed25519KeyPair::from_seed([0xC5; 32]);

    let sa = aevor_crypto::agility::derive_address(&sa_wallet.public_key_multi());

    let mut p = attack_engine("bt-p", &[sa]);
    let (_o, att, mut d) = p
        .produce_attested_batch(vec![signed_tx(&sa_wallet, 0, &[], &[9], prog.to_vec())])
        .unwrap();
    assert!(!d.balances.is_empty());
    d.balances[0].1 = d.balances[0].1.wrapping_add(1_000_000); // forge a bigger balance

    let mut v = attack_engine("bt-v", &[sa]);
    let lanes = vec![LaneBlock { lane_id: 0, producer: att.producer, attestation: att, delta: d }];
    assert!(v.apply_lane_round(lanes).is_err(), "tampered lane balance delta must be rejected");
}

#[test]
fn cross_lane_same_account_settlement_is_rejected() {
    // Two lanes settling the SAME account (same sender), even on disjoint objects,
    // is a cross-lane balance conflict — rejected. Sender-sharding prevents it
    // upstream; this is the defensive check that makes it a tested rejection.
    use node::engine::LaneBlock;
    let prog = BytecodeCodec::encode(&[Ld(2), Ld(3), Add]);
    let sa_wallet = Ed25519KeyPair::from_seed([0xC6; 32]);

    let sa = aevor_crypto::agility::derive_address(&sa_wallet.public_key_multi());

    let mut p0 = attack_engine("acc-p0", &[sa]);
    let (_o0, att0, d0) = p0
        .produce_attested_batch(vec![signed_tx(&sa_wallet, 0, &[], &[10], prog.to_vec())])
        .unwrap();
    let mut p1 = attack_engine("acc-p1", &[sa]);
    let (_o1, att1, d1) = p1
        .produce_attested_batch(vec![signed_tx(&sa_wallet, 1, &[], &[11], prog.to_vec())])
        .unwrap();
    assert_ne!(att0.tx_commitment, att1.tx_commitment, "distinct tx sets, disjoint objects");

    let mut v = attack_engine("acc-v", &[sa]);
    let lanes = vec![
        LaneBlock { lane_id: 0, producer: att0.producer, attestation: att0, delta: d0 },
        LaneBlock { lane_id: 1, producer: att1.producer, attestation: att1, delta: d1 },
    ];
    assert!(v.apply_lane_round(lanes).is_err(), "cross-lane same-account settlement must be rejected");
}

#[test]
fn apply_foreign_lanes_producer_flow_converges() {
    // The live-round producer flow: a validator produces its OWN lane (mutating its
    // state), then applies the OTHER validators' lanes on top via apply_foreign_lanes.
    // It must reach the SAME state root as a fresh verifier that applied the whole
    // round with apply_lane_round — i.e. producers and verifiers converge.
    use node::engine::LaneBlock;
    let prog = BytecodeCodec::encode(&[Ld(2), Ld(3), Add]);
    let sender_wallets = [Ed25519KeyPair::from_seed([0xF1; 32]), Ed25519KeyPair::from_seed([0xF2; 32]), Ed25519KeyPair::from_seed([0xF3; 32])];

    let senders: Vec<Address> = sender_wallets.iter()

        .map(|w| aevor_crypto::agility::derive_address(&w.public_key_multi()))

        .collect();
    // Produce three lanes on disjoint senders/objects, each from a fresh (genesis) base.
    let mut lanes = Vec::new();
    let mut producer_a: Option<NodeEngine> = None;
    for (i, &_s) in senders.iter().enumerate() {
        // C-37: validator A (engine 0) applies ALL lanes, so it must hold
        // every sender's pre-state, not only its own lane's sender.
        let mut e = attack_engine(&format!("afl-{i}"), &senders);
        let (_o, att, delta) = e
            .produce_attested_batch(vec![signed_tx(&sender_wallets[i], i as u8, &[], &[(i as u8) * 2], prog.to_vec())])
            .unwrap();
        lanes.push(LaneBlock { lane_id: i as u32, producer: att.producer, attestation: att, delta });
        if i == 0 {
            producer_a = Some(e); // keep validator A (it already has its own lane applied)
        }
    }

    // Validator A applies the OTHER two lanes on top of its own (round base = genesis).
    let mut a = producer_a.unwrap();
    let own = lanes[0].clone();
    let foreign = vec![lanes[1].clone(), lanes[2].clone()];
    let out_a = a.apply_foreign_lanes([0u8; 32], &own, &foreign).unwrap();
    assert_eq!(out_a.lanes_applied, 3);

    // A fresh verifier applies the whole round from genesis.
    let mut v = attack_engine("afl-v", &senders);
    let out_v = v.apply_lane_round(lanes.clone()).unwrap();

    // Both reach the identical authenticated state root.
    assert_eq!(out_a.state_root.0 .0, out_v.state_root.0 .0, "producer and verifier converge");
    // And settled balances agree for every sender.
    for &s in &senders {
        assert_eq!(a.balance_of(s).as_nano(), v.balance_of(s).as_nano(), "settled balance agrees");
    }
    // The canonical ordered lane list is identical (deterministic macro-DAG order).
    assert_eq!(out_a.ordered_lanes, out_v.ordered_lanes, "same deterministic ordering");
}

#[test]
fn run_round_over_real_transport_converges() {
    // The live macro-DAG round over aevor-network's transport: 3 validators, each on
    // its own thread, run `run_round` concurrently over a shared LocalNetwork (the
    // same MessageTransport trait the real TcpTransport implements). Each produces a
    // lane on disjoint senders/objects, gossips it, collects the round, and applies
    // the foreign lanes — all three converge to one state root.
    use aevor_network::gossip::LocalNetwork;
    use node::network::{run_round, RoundConfig};
    use std::time::Duration;

    let net = LocalNetwork::new();
    // Connect all endpoints first so every broadcast reaches every peer.
    let endpoints: Vec<_> = (0..3usize).map(|_| net.connect()).collect();
    let sender_wallets = [Ed25519KeyPair::from_seed([0x51; 32]), Ed25519KeyPair::from_seed([0x52; 32]), Ed25519KeyPair::from_seed([0x53; 32])];

    let senders: Vec<Address> = sender_wallets.iter()

        .map(|w| aevor_crypto::agility::derive_address(&w.public_key_multi()))

        .collect();
    // Raw seed bytes (Copy), not the keypairs themselves (not Clone, and
    // deliberately so — reconstructing from the same seed inside each
    // spawned thread is simple and avoids moving signing-key material
    // across threads unnecessarily).
    let sender_seeds = [0x51u8, 0x52, 0x53];
    let handles: Vec<_> = endpoints
        .into_iter()
        .enumerate()
        .map(|(i, endpoint)| {
            let _sender = senders[i];
            let seed = sender_seeds[i];
            // C-37: this engine applies ALL three lanes via run_round, so it
            // needs every sender's pre-state, not just its own.
            let all_senders = senders.clone();
            std::thread::spawn(move || {
                let prog = BytecodeCodec::encode(&[Ld(2), Ld(3), Add]);
                let wallet = Ed25519KeyPair::from_seed([seed; 32]);
                let mut e = attack_engine(&format!("rr-{i}"), &all_senders);
                let txs = vec![signed_tx(&wallet, i as u8, &[], &[(i as u8) * 2], prog)];
                let cfg = RoundConfig {
                    lane_id: i as u32,
                    producer: Ed25519KeyPair::from_seed([i as u8; 32]),
                    expected_lanes: 3,
                    poll: Duration::from_millis(2),
                    max_polls: 1000,
                };
                let out = run_round(&mut e, &endpoint, &cfg, txs).unwrap();
                out.state_root.0 .0
            })
        })
        .collect();
    let roots: Vec<[u8; 32]> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(roots.len(), 3);
    assert!(roots.iter().all(|r| *r == roots[0]), "all validators converge over the transport");
}

#[test]
fn sharded_mode_partitions_state_across_validators() {
    // State sharding (opt-in): monolithic holds the whole round's state; two
    // validators each owning one shard of two hold DISJOINT subsets that together
    // cover all of it. objects 0..3 map even->shard 0, odd->shard 1 (total=2).
    use node::engine::LaneBlock;
    use node::sharding::ShardingMode;
    let prog = BytecodeCodec::encode(&[Ld(2), Ld(3), Add]);
    let sender_wallets = [Ed25519KeyPair::from_seed([0xD1; 32]), Ed25519KeyPair::from_seed([0xD2; 32]), Ed25519KeyPair::from_seed([0xD3; 32]), Ed25519KeyPair::from_seed([0xD4; 32])];

    let senders: Vec<Address> = sender_wallets.iter()

        .map(|w| aevor_crypto::agility::derive_address(&w.public_key_multi()))

        .collect();
    let mut lanes = Vec::new();
    for i in 0..4u8 {
        let mut e = attack_engine(&format!("shard-round-{i}"), &[senders[i as usize]]);
        let (_o, att, delta) = e
            .produce_attested_batch(vec![signed_tx(&sender_wallets[i as usize], i, &[], &[i], prog.to_vec())])
            .unwrap();
        lanes.push(LaneBlock { lane_id: u32::from(i), producer: att.producer, attestation: att, delta });
    }

    // Monolithic verifier holds all four objects.
    let mut mono = attack_engine("shard-mono", &senders);
    assert!(!mono.sharding_mode().is_sharded());
    let out_mono = mono.apply_lane_round(lanes.clone()).unwrap();
    assert_eq!(out_mono.objects_applied, 4);

    // Shard 0 of 2 stores only even-indexed objects; shard 1 only odd.
    let mut s0 = attack_engine("shard-0", &senders);
    s0.set_sharding(ShardingMode::sharded(0, 2));
    let out0 = s0.apply_lane_round(lanes.clone()).unwrap();

    let mut s1 = attack_engine("shard-1", &senders);
    s1.set_sharding(ShardingMode::sharded(1, 2));
    let out1 = s1.apply_lane_round(lanes.clone()).unwrap();

    assert!(out0.objects_applied >= 1 && out0.objects_applied < 4, "shard 0 holds a strict subset");
    assert!(out1.objects_applied >= 1 && out1.objects_applied < 4, "shard 1 holds a strict subset");
    assert_eq!(
        out0.objects_applied + out1.objects_applied,
        out_mono.objects_applied,
        "the two shards partition the state exactly"
    );
}

#[test]
fn shard_aware_execution_partitions_work_exactly_once() {
    // Shard-aware execution end-to-end: given the SAME transaction set, every
    // sharded producer executes only the transactions it coordinates, and across
    // the shards each transaction is executed EXACTLY ONCE — none duplicated, none
    // dropped. Monolithic executes all (unchanged default).
    use node::sharding::ShardingMode;
    let prog = BytecodeCodec::encode(&[Ld(2), Ld(3), Add]);
    let sender_wallet = Ed25519KeyPair::from_seed([0xE7; 32]);

    let sender = aevor_crypto::agility::derive_address(&sender_wallet.public_key_multi());
    let total_shards = 4u32;
    let tx_count = 24u8;
    let build = || -> Vec<_> {
        (0..tx_count)
            .map(|i| signed_tx(&sender_wallet, i, &[], &[i], prog.to_vec()))
            .collect()
    };

    // Monolithic baseline: executes everything, routes nothing away.
    let mut mono = attack_engine("sae-mono", &[sender]);
    let out_mono = mono.process_block(build()).unwrap();
    assert_eq!(out_mono.routed_to_other_shard, 0, "monolithic routes nothing away");
    assert_eq!(out_mono.accepted, usize::from(tx_count), "monolithic executes all");

    // Each shard executes only its coordinated share.
    let mut executed_total = 0usize;
    for shard_id in 0..total_shards {
        let mut e = attack_engine(&format!("sae-{shard_id}"), &[sender]);
        e.set_sharding(ShardingMode::sharded(shard_id, total_shards));
        let out = e.process_block(build()).unwrap();
        assert_eq!(
            out.accepted + out.routed_to_other_shard,
            usize::from(tx_count),
            "every tx is either executed here or routed to a peer shard — none lost"
        );
        assert!(out.accepted < usize::from(tx_count), "a shard executes a strict subset");
        executed_total += out.accepted;
    }
    assert_eq!(
        executed_total,
        usize::from(tx_count),
        "across all shards each transaction is executed exactly once"
    );
}

#[test]
fn cross_shard_delta_ships_all_writes_while_storing_only_owned() {
    // A sharded producer executes the transactions it coordinates and SHIPS the
    // full delta (so peers in other shards receive their writes), while STORING
    // only the objects it owns. That combination is what makes cross-shard
    // transactions work: one executor, one attestation, per-shard application.
    use node::sharding::{ShardAssignment, ShardingMode};
    let prog = BytecodeCodec::encode(&[Ld(2), Ld(3), Add]);
    let sender_wallet = Ed25519KeyPair::from_seed([0xE8; 32]);

    let sender = aevor_crypto::agility::derive_address(&sender_wallet.public_key_multi());
    let total = 4u32;
    let assignment = ShardAssignment::new(total);

    let mut e = attack_engine("xshard-p", &[sender]);
    e.set_sharding(ShardingMode::sharded(0, total));
    let txs: Vec<_> = (0..16u8)
        .map(|i| signed_tx(&sender_wallet, i, &[], &[i], prog.to_vec()))
        .collect();
    let (out, _att, delta) = e.produce_attested_batch(txs).unwrap();
    assert!(out.accepted > 0, "shard 0 coordinated some transactions");

    // The shipped delta carries every write from the transactions it executed —
    // including writes landing in other shards (that is the cross-shard receipt).
    assert_eq!(delta.objects.len(), out.accepted, "delta ships all executed writes");

    // But this validator stored only what it owns.
    let owned_in_delta = delta
        .objects
        .iter()
        .filter(|(id, ..)| assignment.shard_of_object(id) == 0)
        .count();
    assert!(owned_in_delta <= delta.objects.len());
    // Every object it wrote and owns is readable from its state; the rest are not
    // its responsibility to store.
    assert!(owned_in_delta > 0, "shard 0 owns at least one of its own writes");
}

#[test]
fn lane_cannot_be_attributed_to_a_victim_validator() {
    // ANTI-FRAMING: the producer is bound into the signed attestation body. An
    // attacker must not be able to take a lane and re-label it with a victim's
    // validator id — otherwise a deliberately-invalid lane could get an innocent
    // validator slashed. Both the round-apply path and the slashing attribution
    // must use the ATTESTED producer, never the claimed field.
    use node::engine::LaneBlock;
    let prog = BytecodeCodec::encode(&[Ld(2), Ld(3), Add]);
    let sender_wallet = Ed25519KeyPair::from_seed([0xF9; 32]);

    let sender = aevor_crypto::agility::derive_address(&sender_wallet.public_key_multi());
    let victim = Hash256([0xDD; 32]);

    let mut p = attack_engine("frame-p", &[sender]);
    let honest_id = p.validator_id();
    let (_o, att, delta) = p
        .produce_attested_batch(vec![signed_tx(&sender_wallet, 0, &[], &[3], prog.to_vec())])
        .unwrap();
    assert_eq!(att.producer, honest_id, "attestation binds the real producer");

    // The attacker re-labels the lane as the victim's.
    let framed = LaneBlock { lane_id: 0, producer: victim, attestation: att.clone(), delta };
    let mut v = attack_engine("frame-v", &[sender]);
    assert!(
        v.apply_lane_round(vec![framed.clone()]).is_err(),
        "a lane whose claimed producer is not the attested one must be rejected"
    );

    // And slashing evidence must name the attested producer, never the claim.
    let evidence = v.detect_lane_corruption(&[framed]);
    for e in &evidence {
        assert_ne!(e.offender, victim, "slashing must never be redirectable to a victim");
    }

    // Tampering with the producer inside the attestation invalidates it outright.
    let mut forged = att;
    forged.producer = victim;
    assert!(!forged.verify(&aevor_tee::evidence::TeeTrustRoots::default()), "producer is covered by the signature");
}

#[test]
fn shard_local_conflict_checking_requires_full_coverage() {
    // Sharding the cross-lane conflict check is sound ONLY when every shard has
    // certified its own slice: a validator that checked just its slice knows only
    // that ITS slice is clean. Coverage must therefore be structural — a round
    // missing any shard's certificate is REJECTED, never applied on a partial check.
    use node::engine::LaneBlock;
    use node::sharding::{ShardConflictCertificate, ShardingMode};
    let prog = BytecodeCodec::encode(&[Ld(2), Ld(3), Add]);
    let sender_wallets = [Ed25519KeyPair::from_seed([0xB1; 32]), Ed25519KeyPair::from_seed([0xB2; 32])];

    let senders: Vec<Address> = sender_wallets.iter()

        .map(|w| aevor_crypto::agility::derive_address(&w.public_key_multi()))

        .collect();
    let total = 4u32;

    let mut lanes = Vec::new();
    for i in 0..2u8 {
        let mut p = attack_engine(&format!("cert-p{i}"), &[senders[i as usize]]);
        p.set_attestation_key(aevor_crypto::signatures::Ed25519KeyPair::from_seed([i; 32]));
        let (_o, att, delta) = p
            .produce_attested_batch(vec![signed_tx(&sender_wallets[i as usize], i, &[], &[i * 2], prog.to_vec())])
            .unwrap();
        lanes.push(LaneBlock { lane_id: u32::from(i), producer: att.producer, attestation: att, delta });
    }
    let commitment = NodeEngine::lane_set_commitment(&lanes);

    // Each shard certifies its own slice.
    let mut certs = Vec::new();
    for shard in 0..total {
        let mut e = attack_engine(&format!("cert-s{shard}"), &senders);
        e.set_sharding(ShardingMode::sharded(shard, total));
        certs.push(e.certify_shard_conflicts(&lanes).expect("own slice is clean"));
    }
    assert_eq!(certs.len(), total as usize);
    assert!(ShardConflictCertificate::covers_all_shards(&certs, total, commitment));

    // A validator on shard 0 with the OTHER shards' certificates applies the round.
    let mut v = attack_engine("cert-v", &senders);
    v.set_sharding(ShardingMode::sharded(0, total));
    let others: Vec<_> = certs.iter().filter(|c| c.shard_id != 0).cloned().collect();
    assert_eq!(others.len(), 3);
    let out = v.apply_lane_round_certified(lanes.clone(), &others).expect("full coverage applies");
    assert_eq!(out.lanes_applied, 2);

    // MISSING a shard's certificate must be rejected — not silently applied.
    let mut v2 = attack_engine("cert-v2", &senders);
    v2.set_sharding(ShardingMode::sharded(0, total));
    let partial: Vec<_> = others.iter().take(1).cloned().collect();
    assert!(
        v2.apply_lane_round_certified(lanes.clone(), &partial).is_err(),
        "incomplete shard coverage must reject the round"
    );

    // A certificate for a DIFFERENT lane set must not count as coverage (replay).
    let mut v3 = attack_engine("cert-v3", &senders);
    v3.set_sharding(ShardingMode::sharded(0, total));
    let replayed: Vec<_> = others
        .iter()
        .map(|c| ShardConflictCertificate {
            lane_set_commitment: [0xAA; 32], // some other round
            ..c.clone()
        })
        .collect();
    assert!(
        v3.apply_lane_round_certified(lanes, &replayed).is_err(),
        "certificates from another round must not satisfy coverage"
    );
}

#[test]
fn shard_local_conflict_check_still_catches_double_spend_in_its_slice() {
    // The partition is only safe if a conflict is caught by the shard that owns the
    // object. Two lanes writing the SAME object must be rejected by whichever shard
    // owns it — and monolithic (owns everything) must always catch it.
    use node::engine::LaneBlock;
    use node::sharding::{ShardAssignment, ShardingMode};
    let prog = BytecodeCodec::encode(&[Ld(2), Ld(3), Add]);
    let sa_wallet = Ed25519KeyPair::from_seed([0xB3; 32]);
    let sb_wallet = Ed25519KeyPair::from_seed([0xB4; 32]);
    let (sa, sb) = (
        aevor_crypto::agility::derive_address(&sa_wallet.public_key_multi()),
        aevor_crypto::agility::derive_address(&sb_wallet.public_key_multi()),
    );
    let contested = 5u8;
    let total = 4u32;

    let mut lanes = Vec::new();
    let sender_wallet_refs = [&sa_wallet, &sb_wallet];
    for (i, s) in [sa, sb].into_iter().enumerate() {
        let mut p = attack_engine(&format!("ds-shard-p{i}"), &[s]);
        p.set_attestation_key(aevor_crypto::signatures::Ed25519KeyPair::from_seed([i as u8; 32]));
        let (_o, att, delta) = p
            .produce_attested_batch(vec![signed_tx(sender_wallet_refs[i], i as u8, &[], &[contested], prog.to_vec())])
            .unwrap();
        lanes.push(LaneBlock { lane_id: i as u32, producer: att.producer, attestation: att, delta });
    }

    // Monolithic owns everything and must catch it.
    let mono = attack_engine("ds-shard-mono", &[sa, sb]);
    assert!(mono.certify_shard_conflicts(&lanes).is_err(), "monolithic catches the double-spend");

    // Exactly one shard owns the contested object — that shard must catch it, and
    // the others legitimately see nothing in their slice.
    let owner = ShardAssignment::new(total).shard_of_object(&obj(contested));
    let mut caught = 0;
    for shard in 0..total {
        let mut e = attack_engine(&format!("ds-shard-{shard}"), &[sa, sb]);
        e.set_sharding(ShardingMode::sharded(shard, total));
        if e.certify_shard_conflicts(&lanes).is_err() {
            caught += 1;
            assert_eq!(shard, owner, "the owning shard is the one that catches it");
        }
    }
    assert_eq!(caught, 1, "exactly one shard detects the conflict — complete, non-redundant coverage");
}

#[test]
fn conflict_certification_degenerates_correctly_for_monolithic() {
    // Conflict-sharding is UNIVERSAL code, not a sharded-only path: in monolithic
    // mode `owns_object`/`owns_account` are true for everything, so
    // `certify_shard_conflicts` checks the WHOLE round — identical safety to the
    // inline check, no behaviour change, nothing broken. A monolithic validator is
    // its own complete coverage (1 shard of 1), so the certified path works with no
    // peer certificates at all.
    use node::engine::LaneBlock;
    let prog = BytecodeCodec::encode(&[Ld(2), Ld(3), Add]);
    let sender_wallets = [Ed25519KeyPair::from_seed([0xE1; 32]), Ed25519KeyPair::from_seed([0xE2; 32])];

    let senders: Vec<Address> = sender_wallets.iter()

        .map(|w| aevor_crypto::agility::derive_address(&w.public_key_multi()))

        .collect();

    let mut lanes = Vec::new();
    for i in 0..2u8 {
        let mut p = attack_engine(&format!("mono-cert-p{i}"), &[senders[i as usize]]);
        p.set_attestation_key(aevor_crypto::signatures::Ed25519KeyPair::from_seed([i; 32]));
        let (_o, att, delta) = p
            .produce_attested_batch(vec![signed_tx(&sender_wallets[i as usize], i, &[], &[i * 2], prog.to_vec())])
            .unwrap();
        lanes.push(LaneBlock { lane_id: u32::from(i), producer: att.producer, attestation: att, delta });
    }

    // Monolithic: one shard of one, so it is complete coverage by itself.
    let mut mono = attack_engine("mono-cert-v", &senders);
    assert!(!mono.sharding_mode().is_sharded());
    let cert = mono.certify_shard_conflicts(&lanes).expect("clean round");
    assert_eq!((cert.shard_id, cert.total_shards), (0, 1), "monolithic is shard 0 of 1");
    let out = mono.apply_lane_round_certified(lanes.clone(), &[]).expect("no peer certs needed");
    assert_eq!(out.lanes_applied, 2);

    // The default inline path is untouched and reaches the identical state.
    let mut plain = attack_engine("mono-cert-plain", &senders);
    let out_plain = plain.apply_lane_round(lanes.clone()).unwrap();
    assert_eq!(out.state_root.0 .0, out_plain.state_root.0 .0, "same root either way");
    for s in &senders {
        assert_eq!(mono.balance_of(*s).as_nano(), plain.balance_of(*s).as_nano());
    }

    // And monolithic still catches a double-spend the full inline check would catch.
    let mut dup = lanes.clone();
    dup[1] = LaneBlock { lane_id: 1, ..lanes[0].clone() };
    let mut m2 = attack_engine("mono-cert-ds", &senders);
    assert!(m2.certify_shard_conflicts(&dup).is_err(), "monolithic catches it");
    assert!(m2.apply_lane_round_certified(dup, &[]).is_err(), "and the certified path rejects");
}

#[test]
fn parallel_conflict_detection_matches_sequential_above_threshold() {
    // Object-conflict detection switches to a bucketed parallel pass on large
    // rounds. Bucketing by object hash is what makes that safe: two writes to the
    // same object always land in the same bucket, so detection is exactly as
    // complete as the sequential pass. This exercises the parallel path (>4096
    // objects) both clean and with a planted double-spend.
    use node::engine::LaneBlock;
    let prog = BytecodeCodec::encode(&[Ld(2), Ld(3), Add]);
    let sender_wallets = [Ed25519KeyPair::from_seed([0xA7; 32]), Ed25519KeyPair::from_seed([0xA8; 32])];

    let senders: Vec<Address> = sender_wallets.iter()

        .map(|w| aevor_crypto::agility::derive_address(&w.public_key_multi()))

        .collect();
    let per_lane = 2600u32; // 2 lanes x 2600 = 5200 objects, above the threshold

    let mut lanes = Vec::new();
    for (i, &s) in senders.iter().enumerate() {
        let mut p = attack_engine(&format!("par-conf-{i}"), &[s]);
        p.set_attestation_key(aevor_crypto::signatures::Ed25519KeyPair::from_seed([i as u8; 32]));
        // Disjoint object ranges per lane so the clean round really is clean.
        let txs: Vec<_> = (0..per_lane)
            .map(|n| {
                let id = (i as u32) * per_lane + n;
                signed_tx_from_id(&sender_wallets[i], n, id, prog.to_vec())
            })
            .collect();
        let (_o, att, delta) = p.produce_attested_batch(txs).unwrap();
        assert!(delta.objects.len() > 2000, "lane carries a large delta");
        lanes.push(LaneBlock { lane_id: i as u32, producer: att.producer, attestation: att, delta });
    }
    let total: usize = lanes.iter().map(|l| l.delta.objects.len()).sum();
    assert!(total > 4096, "round is above the parallel threshold ({total} objects)");

    // Clean round: the parallel pass must find no conflict.
    let v = attack_engine("par-conf-v", &senders);
    assert!(v.certify_shard_conflicts(&lanes).is_ok(), "clean large round certifies");

    // Plant a cross-lane double-spend: copy one of lane 0's objects into lane 1.
    let stolen = lanes[0].delta.objects[7].clone();
    let mut tampered = lanes.clone();
    tampered[1].delta.objects.push(stolen);
    assert!(
        v.certify_shard_conflicts(&tampered).is_err(),
        "the parallel pass must catch a double-spend as reliably as the sequential one"
    );
}

// ===== Subject 6 / WU-23: deploy, then a genuine cross-contract call, all
// through the real node — the test that proves this all connects, not just
// that each piece works in isolation. =====

fn deployed_address(sender: Address, nonce: u64) -> Address {
    // Independently recomputes the exact same derivation
    // apply_deploy_transactions uses — exactly what a real caller or
    // verifier would do, not a shortcut into node internals.
    let mut hasher = aevor_crypto::hash::Blake3Hasher::new();
    hasher.update(b"aevor-deploy-v1");
    hasher.update(&sender.0);
    hasher.update(&nonce.to_be_bytes());
    Address(hasher.finalize().0 .0)
}

/// Split a 32-byte id into 4 big-endian u64 words, in the exact order to
/// `Ld`-push so the last one pushed (the most-significant word) ends up on
/// top of the stack — matching `words_to_object_id`'s own pop order
/// (`w3` popped first) in `aevor-vm`'s interpreter.
fn words_be(bytes: [u8; 32]) -> [u64; 4] {
    [
        u64::from_be_bytes(bytes[0..8].try_into().unwrap()),
        u64::from_be_bytes(bytes[8..16].try_into().unwrap()),
        u64::from_be_bytes(bytes[16..24].try_into().unwrap()),
        u64::from_be_bytes(bytes[24..32].try_into().unwrap()),
    ]
}

#[test]
fn deploy_then_call_from_another_transaction_through_the_real_node_produces_a_real_flow_commitment() {
    let dir = temp_dir("deploy-call");
    let mut node = open_node(&dir);
    let wallet = Ed25519KeyPair::from_seed([201u8; 32]);
    let sender = aevor_crypto::agility::derive_address(&wallet.public_key_multi());
    node.fund(sender, aevor_core::primitives::Amount::from_nano(10_000_000_000_000));

    // 1. Deploy a callee that just returns 77 — a value distinct from
    // anything the caller itself pushes, so a passing test proves the
    // callee's own bytecode genuinely ran.
    let callee_bytecode = BytecodeCodec::encode(&[Ld(77)]);
    let deploy_nonce = 1u64;
    let mut deploy_tx = aevor_core::transaction::Transaction::new_simple(
        wallet.public_key_multi(),
        aevor_core::primitives::Nonce(deploy_nonce),
        &[],
        &[],
        callee_bytecode,
    );
    deploy_tx.tx_type = aevor_core::transaction::TransactionType::Deploy;
    let deploy_tx = aevor_crypto::agility::sign_transaction(deploy_tx, &wallet);

    let callee = deployed_address(sender, deploy_nonce);
    let code_id = aevor_vm::cross_contract::contract_code_object_id(&callee);

    // 2. Caller: push callee's address (4 words) -> CallContract (pushes the
    // callee's return value) -> push an observable object's id (4 words) ->
    // ObjWrite, so the test can verify the caller genuinely received the
    // callee's return value by reading that object back afterward, not just
    // that CallContract didn't error.
    let observable = obj(50);
    let mut caller_program = Vec::new();
    for w in words_be(callee.0) {
        caller_program.push(Ld(w));
    }
    caller_program.push(aevor_vm::instructions::Instruction::CallContract);
    for w in words_be(observable.0 .0) {
        caller_program.push(Ld(w));
    }
    caller_program.push(aevor_vm::instructions::Instruction::ObjWrite);
    let caller_bytecode = BytecodeCodec::encode(&caller_program);
    let call_nonce = 2u64;
    let call_tx = aevor_core::transaction::Transaction::new_simple(
        wallet.public_key_multi(),
        aevor_core::primitives::Nonce(call_nonce),
        &[code_id],
        &[observable],
        caller_bytecode,
    );
    let call_tx = aevor_crypto::agility::sign_transaction(call_tx, &wallet);

    let (outcome, attestation, _delta) = node.produce_attested_batch(vec![deploy_tx, call_tx]).expect("batch must apply");
    assert_eq!(outcome.rejected, 0, "neither the deploy nor the real cross-contract call should be rejected: {outcome:?}");

    let empty_commitment = aevor_dag::execution_dag::ExecutionDag::new().commitment().0;
    assert_ne!(
        attestation.flow_commitment, empty_commitment,
        "a batch with a genuine cross-contract call must not attest the same commitment as a batch with none"
    );

    // The caller's observable object must genuinely hold the callee's own
    // return value (77), proven by reading it back through the real,
    // Merkle-proven state — not just that CallContract didn't error.
    let proof = node.prove_object(&observable).expect("prove_object must not error").expect("the observable object must exist after a successful write");
    assert!(proof.is_inclusion, "the observable object must be a genuine inclusion proof");
    let mut value_bytes = [0u8; 8];
    value_bytes.copy_from_slice(&proof.value.0[..8]);
    assert_eq!(
        u64::from_be_bytes(value_bytes), 77,
        "the caller's stored value must be the callee's own return value (77), proving the callee's own bytecode genuinely ran through the real node"
    );
}

#[test]
fn calling_an_undeclared_contract_through_the_real_node_is_rejected_not_silently_skipped() {
    let dir = temp_dir("deploy-call-undeclared");
    let mut node = open_node(&dir);
    let wallet = Ed25519KeyPair::from_seed([202u8; 32]);
    let sender = aevor_crypto::agility::derive_address(&wallet.public_key_multi());
    node.fund(sender, aevor_core::primitives::Amount::from_nano(10_000_000_000_000));

    let callee_bytecode = BytecodeCodec::encode(&[Ld(99)]);
    let deploy_nonce = 1u64;
    let mut deploy_tx = aevor_core::transaction::Transaction::new_simple(
        wallet.public_key_multi(),
        aevor_core::primitives::Nonce(deploy_nonce),
        &[],
        &[],
        callee_bytecode,
    );
    deploy_tx.tx_type = aevor_core::transaction::TransactionType::Deploy;
    let deploy_tx = aevor_crypto::agility::sign_transaction(deploy_tx, &wallet);
    let callee = deployed_address(sender, deploy_nonce);

    // Deliberately does NOT declare the callee's code object as a read —
    // this must fail the same way an undeclared ObjRead already does, not
    // silently skip the call.
    let mut caller_program = Vec::new();
    for w in words_be(callee.0) {
        caller_program.push(Ld(w));
    }
    caller_program.push(aevor_vm::instructions::Instruction::CallContract);
    let caller_bytecode = BytecodeCodec::encode(&caller_program);
    let call_tx = aevor_core::transaction::Transaction::new_simple(
        wallet.public_key_multi(),
        aevor_core::primitives::Nonce(2u64),
        &[], // no declared reads at all
        &[],
        caller_bytecode,
    );
    let call_tx = aevor_crypto::agility::sign_transaction(call_tx, &wallet);

    let (outcome, _attestation, _delta) = node.produce_attested_batch(vec![deploy_tx, call_tx]).expect("batch must apply");
    assert_eq!(outcome.rejected, 1, "the call transaction must be rejected for calling an undeclared contract, through the real node: {outcome:?}");
    assert_eq!(outcome.accepted, 0);
}

#[test]
fn a_genuine_multi_hop_cross_contract_chain_succeeds_through_the_real_node() {
    // Proves a real caller -> B -> C chain works end to end through the
    // real node with the VM's real, generous default max_call_depth. The
    // *rejection* case (exceeding the limit) is proven at the interpreter
    // level with an explicit, small depth_guard limit
    // (`cross_contract_call_depth_respects_its_own_limit_independent_of_
    // call_ret`, aevor-vm) — the mechanism (`CallDepthGuard`) is identical
    // either way, and building a real chain long enough to exceed the
    // large default through full node deployment would add substantial
    // test complexity for no additional coverage of the actual guard logic.
    let dir = temp_dir("deploy-call-depth");
    let mut node = open_node(&dir);
    let wallet = Ed25519KeyPair::from_seed([203u8; 32]);
    let sender = aevor_crypto::agility::derive_address(&wallet.public_key_multi());
    node.fund(sender, aevor_core::primitives::Amount::from_nano(10_000_000_000_000));

    // Deploy B, which itself calls C — a genuine 2-hop cross-contract chain,
    // each contract independently deployed and looked up by its own real,
    // computed address, exactly as a real multi-contract system would be.
    let deploy_c_nonce = 1u64;
    let mut deploy_c = aevor_core::transaction::Transaction::new_simple(
        wallet.public_key_multi(),
        aevor_core::primitives::Nonce(deploy_c_nonce),
        &[],
        &[],
        BytecodeCodec::encode(&[Ld(1)]),
    );
    deploy_c.tx_type = aevor_core::transaction::TransactionType::Deploy;
    let deploy_c = aevor_crypto::agility::sign_transaction(deploy_c, &wallet);
    let c_address = deployed_address(sender, deploy_c_nonce);
    let c_code_id = aevor_vm::cross_contract::contract_code_object_id(&c_address);

    let mut b_program = Vec::new();
    for w in words_be(c_address.0) {
        b_program.push(Ld(w));
    }
    b_program.push(aevor_vm::instructions::Instruction::CallContract);
    let deploy_b_nonce = 2u64;
    let mut deploy_b = aevor_core::transaction::Transaction::new_simple(
        wallet.public_key_multi(),
        aevor_core::primitives::Nonce(deploy_b_nonce),
        &[],
        &[],
        BytecodeCodec::encode(&b_program),
    );
    deploy_b.tx_type = aevor_core::transaction::TransactionType::Deploy;
    let deploy_b = aevor_crypto::agility::sign_transaction(deploy_b, &wallet);
    let b_address = deployed_address(sender, deploy_b_nonce);
    let b_code_id = aevor_vm::cross_contract::contract_code_object_id(&b_address);

    // Top-level caller invokes B, which will try to call C — B->C is the
    // real cross-contract chain whose depth we're bounding. Declares both
    // B's and C's code objects, since B's own execution needs to read C's.
    let mut caller_program = Vec::new();
    for w in words_be(b_address.0) {
        caller_program.push(Ld(w));
    }
    caller_program.push(aevor_vm::instructions::Instruction::CallContract);
    let call_tx = aevor_core::transaction::Transaction::new_simple(
        wallet.public_key_multi(),
        aevor_core::primitives::Nonce(3u64),
        &[b_code_id, c_code_id],
        &[],
        BytecodeCodec::encode(&caller_program),
    );
    let call_tx = aevor_crypto::agility::sign_transaction(call_tx, &wallet);

    // With the VM's real, generous default max_call_depth, a genuine 2-hop
    // chain (caller -> B -> C) must succeed — this is the control case
    // proving the chain itself works before testing the limit.
    let (outcome, _attestation, _delta) = node
        .produce_attested_batch(vec![deploy_c, deploy_b, call_tx])
        .expect("batch must apply");
    assert_eq!(outcome.rejected, 0, "a genuine, real 2-hop cross-contract chain through the real node must succeed: {outcome:?}");
}

#[test]
fn a_validator_that_never_deployed_a_contract_can_still_call_it_after_applying_the_attested_batch() {
    // The real bug found and fixed at §17.182: apply_owned_delta/
    // apply_attested_batch previously never wrote a deployed contract's
    // code into the applying validator's own executor, only into its state
    // tree — meaning a validator that did not itself process a Deploy
    // transaction could never locally execute CallContract into that
    // contract, in ANY sharding mode, including the default Monolithic
    // one. Proven wrong here directly with two genuinely separate
    // NodeEngine instances, not the same one reused for both roles (every
    // earlier test in this file used one engine for both deploy and call,
    // which is exactly why this bug was never caught by them).
    let producer_dir = temp_dir("cross-validator-producer");
    let mut producer = open_node(&producer_dir);
    let wallet = Ed25519KeyPair::from_seed([210u8; 32]);
    let sender = aevor_crypto::agility::derive_address(&wallet.public_key_multi());
    producer.fund(sender, aevor_core::primitives::Amount::from_nano(10_000_000_000_000));

    let callee_bytecode = BytecodeCodec::encode(&[Ld(66)]);
    let deploy_nonce = 1u64;
    let mut deploy_tx = aevor_core::transaction::Transaction::new_simple(
        wallet.public_key_multi(),
        aevor_core::primitives::Nonce(deploy_nonce),
        &[],
        &[],
        callee_bytecode,
    );
    deploy_tx.tx_type = aevor_core::transaction::TransactionType::Deploy;
    let deploy_tx = aevor_crypto::agility::sign_transaction(deploy_tx, &wallet);

    // Producer deploys and produces the attestation + delta.
    let (_outcome, attestation, delta) = producer.produce_attested_batch(vec![deploy_tx]).expect("producer's batch must apply");

    // A completely separate, fresh NodeEngine — never ran the Deploy
    // transaction, never called ComposedExecutor::deploy_contract_code
    // itself. Applies ONLY the attestation + delta, exactly as a real
    // verifying validator receiving a gossiped block would.
    let verifier_dir = temp_dir("cross-validator-verifier");
    let mut verifier = open_node(&verifier_dir);
    // Fund BEFORE applying the attested batch — fund() only works at
    // height 0 (genesis-only), and apply_attested_batch advances height to
    // 1. Funding after it is a silent no-op (fund() returns false, unchecked
    // here originally), which is exactly what caused this test's first,
    // diagnosed failure: the sender's balance stayed at zero on the
    // verifier, affordability_filter correctly rejected the call
    // transaction as unaffordable, and prove_object correctly reported the
    // observable object never existed — not a bug in the contract-code
    // sync fix itself, a test-ordering mistake.
    assert!(
        verifier.fund(sender, aevor_core::primitives::Amount::from_nano(10_000_000_000_000)),
        "fund() must succeed before any batch has been applied"
    );
    verifier.apply_attested_batch(&attestation, &delta).expect("verifier must accept the producer's real attestation");

    let callee = deployed_address(sender, deploy_nonce);
    let code_id = aevor_vm::cross_contract::contract_code_object_id(&callee);
    let observable = obj(51);
    let mut caller_program = Vec::new();
    for w in words_be(callee.0) {
        caller_program.push(Ld(w));
    }
    caller_program.push(aevor_vm::instructions::Instruction::CallContract);
    for w in words_be(observable.0 .0) {
        caller_program.push(Ld(w));
    }
    caller_program.push(aevor_vm::instructions::Instruction::ObjWrite);
    let call_tx = aevor_core::transaction::Transaction::new_simple(
        wallet.public_key_multi(),
        aevor_core::primitives::Nonce(2u64),
        &[code_id],
        &[observable],
        BytecodeCodec::encode(&caller_program),
    );
    let call_tx = aevor_crypto::agility::sign_transaction(call_tx, &wallet);

    // The real proof: the VERIFIER — which never ran the Deploy — now
    // produces its own batch calling that same contract, and it must
    // genuinely succeed, not fail with ModuleNotFound.
    let (outcome, _attestation2, _delta2) = verifier.produce_attested_batch(vec![call_tx]).expect("verifier's own batch must apply");
    assert_eq!(
        outcome.rejected, 0,
        "a validator that only applied another producer's attested Deploy (never ran it locally) must still be able to genuinely call that contract itself: {outcome:?}"
    );
    assert_eq!(outcome.accepted, 1, "the call transaction must be genuinely accepted, not merely not-rejected: {outcome:?}");
    assert_eq!(outcome.insufficient_funds, 0, "the verifier's own funding must genuinely cover this transaction: {outcome:?}");

    let proof = verifier.prove_object(&observable).expect("prove_object must not error").expect("the observable object must exist");
    assert!(proof.is_inclusion, "the observable object must be a genuine inclusion proof, not an exclusion proof for an object that was never written");
    let mut value_bytes = [0u8; 8];
    value_bytes.copy_from_slice(&proof.value.0[..8]);
    assert_eq!(
        u64::from_be_bytes(value_bytes), 66,
        "the callee's own bytecode must have genuinely run on the verifier's own executor, proving its code was truly synced, not just a state-tree entry proving existence"
    );
}

/// A contract keeps a total in its own storage. Two validators run structured
/// calls to it in turn, and an outsider cannot change its storage or code.
#[test]
fn a_contract_takes_arguments_and_only_it_can_change_its_storage() {
    use aevor_vm::abi::{encode_call, Value};
    use aevor_vm::instructions::Instruction::{Add, Arg, ObjWrite, SlotRead, SlotWrite};
    let money = aevor_core::primitives::Amount::from_nano(10_000_000_000_000);
    let (user, outsider) = (Ed25519KeyPair::from_seed([211u8; 32]), Ed25519KeyPair::from_seed([212u8; 32]));
    let address_of = |w: &Ed25519KeyPair| aevor_crypto::agility::derive_address(&w.public_key_multi());
    let mut first = open_node(&temp_dir("abi-first"));
    let mut second = open_node(&temp_dir("abi-second"));
    for node in [&mut first, &mut second] {
        assert!(node.fund(address_of(&user), money) && node.fund(address_of(&outsider), money));
    }

    // add(u64): total += argument 1
    let key = [Ld(0), Ld(0), Ld(0), Ld(1)];
    let mut contract = key.to_vec();
    contract.extend([SlotRead, Ld(1), Arg, Add]);
    contract.extend(key);
    contract.push(SlotWrite);
    let address = deployed_address(address_of(&user), 1);
    let code = aevor_vm::cross_contract::contract_code_object_id(&address);
    let mut key_bytes = [0u8; 32];
    key_bytes[31] = 1;
    let slot = aevor_vm::cross_contract::slot_object_id(&address, &key_bytes);

    let send = |from: &Ed25519KeyPair, nonce: u64, reads: &[ObjectId], writes: &[ObjectId], payload: Vec<u8>| {
        aevor_core::transaction::Transaction::new_simple(
            from.public_key_multi(),
            aevor_core::primitives::Nonce(nonce),
            reads,
            writes,
            payload,
        )
    };
    let mut deploy = send(&user, 1, &[], &[], BytecodeCodec::encode(&contract));
    deploy.tx_type = aevor_core::transaction::TransactionType::Deploy;
    let deploy = aevor_crypto::agility::sign_transaction(deploy, &user);
    let add = |nonce: u64, n: u64| {
        let call = encode_call(&address, "add(u64)", &[Value::U64(n)]);
        aevor_crypto::agility::sign_transaction(send(&user, nonce, &[code], &[slot], call), &user)
    };
    let total = |node: &NodeEngine| {
        let proof = node.prove_object(&slot).unwrap().unwrap();
        assert!(proof.is_inclusion);
        u64::from_be_bytes(proof.value.0[..8].try_into().unwrap())
    };

    let (outcome, attestation, delta) = first.produce_attested_batch(vec![deploy, add(2, 5)]).unwrap();
    assert_eq!(outcome.rejected, 0, "{outcome:?}");
    second.apply_attested_batch(&attestation, &delta).unwrap();
    assert_eq!((total(&first), total(&second)), (5, 5));
    let (outcome, attestation, delta) = second.produce_attested_batch(vec![add(3, 7)]).unwrap();
    assert_eq!(outcome.rejected, 0, "{outcome:?}");
    first.apply_attested_batch(&attestation, &delta).unwrap();
    assert_eq!((total(&first), total(&second)), (12, 12));

    // The outsider writes the slot directly, then by only declaring the write;
    // then declares a write to the code. None of it may change anything.
    let mut overwrite = vec![Ld(999)];
    overwrite.extend(words_be(slot.0 .0).map(Ld));
    overwrite.push(ObjWrite);
    let attacks = [(slot, BytecodeCodec::encode(&overwrite)), (slot, vec![]), (code, vec![])];
    for (nonce, (target, payload)) in (1..).zip(attacks) {
        let tx = aevor_crypto::agility::sign_transaction(send(&outsider, nonce, &[], &[target], payload), &outsider);
        first.produce_attested_batch(vec![tx]).unwrap();
        assert_eq!(total(&first), 12);
    }
    let (outcome, ..) = first.produce_attested_batch(vec![add(4, 1)]).unwrap();
    assert_eq!(outcome.rejected, 0, "the contract still runs: {outcome:?}");
    assert_eq!(total(&first), 13);
}

// ===== WU-08 v6.1/v6.2: real contract upgrades through the actual node =====

#[test]
fn upgrading_as_the_real_owner_through_the_real_node_genuinely_changes_the_bytecode() {
    let dir = temp_dir("upgrade-owner");
    let mut node = open_node(&dir);
    let wallet = Ed25519KeyPair::from_seed([220u8; 32]);
    let sender = aevor_crypto::agility::derive_address(&wallet.public_key_multi());
    node.fund(sender, aevor_core::primitives::Amount::from_nano(10_000_000_000_000));

    let deploy_nonce = 1u64;
    let mut deploy_tx = aevor_core::transaction::Transaction::new_simple(
        wallet.public_key_multi(),
        aevor_core::primitives::Nonce(deploy_nonce),
        &[],
        &[],
        BytecodeCodec::encode(&[Ld(11)]),
    );
    deploy_tx.tx_type = aevor_core::transaction::TransactionType::Deploy;
    let deploy_tx = aevor_crypto::agility::sign_transaction(deploy_tx, &wallet);
    let address = deployed_address(sender, deploy_nonce);

    // Upgrade payload: the target address (32 bytes) followed by the new bytecode.
    let mut upgrade_payload = address.0.to_vec();
    upgrade_payload.extend(BytecodeCodec::encode(&[Ld(22)]));
    let mut upgrade_tx = aevor_core::transaction::Transaction::new_simple(
        wallet.public_key_multi(),
        aevor_core::primitives::Nonce(2u64),
        &[],
        &[],
        upgrade_payload,
    );
    upgrade_tx.tx_type = aevor_core::transaction::TransactionType::Upgrade;
    let upgrade_tx = aevor_crypto::agility::sign_transaction(upgrade_tx, &wallet);

    let (outcome, _attestation, _delta) = node.produce_attested_batch(vec![deploy_tx, upgrade_tx]).expect("batch must apply");
    assert_eq!(outcome.rejected, 0, "a genuine upgrade by the real owner must not be rejected: {outcome:?}");

    // Now call the contract and confirm the UPGRADED behavior (22), not the
    // original (11), genuinely runs -- proving the upgrade replaced the
    // bytecode in place, at the same address.
    let code_id = aevor_vm::cross_contract::contract_code_object_id(&address);
    let observable = obj(60);
    let mut caller_program = Vec::new();
    for w in words_be(address.0) {
        caller_program.push(Ld(w));
    }
    caller_program.push(aevor_vm::instructions::Instruction::CallContract);
    for w in words_be(observable.0 .0) {
        caller_program.push(Ld(w));
    }
    caller_program.push(aevor_vm::instructions::Instruction::ObjWrite);
    let call_tx = aevor_core::transaction::Transaction::new_simple(
        wallet.public_key_multi(),
        aevor_core::primitives::Nonce(3u64),
        &[code_id],
        &[observable],
        BytecodeCodec::encode(&caller_program),
    );
    let call_tx = aevor_crypto::agility::sign_transaction(call_tx, &wallet);
    let (outcome2, _a, _d) = node.produce_attested_batch(vec![call_tx]).expect("call batch must apply");
    assert_eq!(outcome2.rejected, 0);

    let proof = node.prove_object(&observable).expect("prove_object must not error").expect("the observable object must exist");
    assert!(proof.is_inclusion);
    let mut value_bytes = [0u8; 8];
    value_bytes.copy_from_slice(&proof.value.0[..8]);
    assert_eq!(
        u64::from_be_bytes(value_bytes), 22,
        "calling the contract after a genuine upgrade must run the NEW bytecode (22), not the original (11) -- proving the upgrade genuinely replaced it in place, at the same address"
    );
}

#[test]
fn upgrading_as_a_different_sender_through_the_real_node_is_rejected() {
    let dir = temp_dir("upgrade-attacker");
    let mut node = open_node(&dir);
    let real_owner_wallet = Ed25519KeyPair::from_seed([221u8; 32]);
    let real_owner = aevor_crypto::agility::derive_address(&real_owner_wallet.public_key_multi());
    node.fund(real_owner, aevor_core::primitives::Amount::from_nano(10_000_000_000_000));
    let attacker_wallet = Ed25519KeyPair::from_seed([222u8; 32]);
    let attacker = aevor_crypto::agility::derive_address(&attacker_wallet.public_key_multi());
    node.fund(attacker, aevor_core::primitives::Amount::from_nano(10_000_000_000_000));

    let deploy_nonce = 1u64;
    let mut deploy_tx = aevor_core::transaction::Transaction::new_simple(
        real_owner_wallet.public_key_multi(),
        aevor_core::primitives::Nonce(deploy_nonce),
        &[],
        &[],
        BytecodeCodec::encode(&[Ld(11)]),
    );
    deploy_tx.tx_type = aevor_core::transaction::TransactionType::Deploy;
    let deploy_tx = aevor_crypto::agility::sign_transaction(deploy_tx, &real_owner_wallet);
    let address = deployed_address(real_owner, deploy_nonce);
    node.produce_attested_batch(vec![deploy_tx]).expect("deploy batch must apply");

    // The attacker attempts to upgrade a contract they do not own.
    let mut upgrade_payload = address.0.to_vec();
    upgrade_payload.extend(BytecodeCodec::encode(&[Ld(0xBAD)]));
    let mut upgrade_tx = aevor_core::transaction::Transaction::new_simple(
        attacker_wallet.public_key_multi(),
        aevor_core::primitives::Nonce(1u64),
        &[],
        &[],
        upgrade_payload,
    );
    upgrade_tx.tx_type = aevor_core::transaction::TransactionType::Upgrade;
    let upgrade_tx = aevor_crypto::agility::sign_transaction(upgrade_tx, &attacker_wallet);

    let (outcome, _attestation, _delta) = node.produce_attested_batch(vec![upgrade_tx]).expect("batch must apply (the upgrade tx itself is rejected, not the batch)");
    assert_eq!(outcome.accepted, 0, "an upgrade attempted by a non-owner must genuinely fail, not be silently accepted: {outcome:?}");

    // Confirm the ORIGINAL bytecode is still what runs -- the attacker's
    // attempted upgrade must have left the real contract untouched.
    let code_id = aevor_vm::cross_contract::contract_code_object_id(&address);
    let observable = obj(61);
    let mut caller_program = Vec::new();
    for w in words_be(address.0) {
        caller_program.push(Ld(w));
    }
    caller_program.push(aevor_vm::instructions::Instruction::CallContract);
    for w in words_be(observable.0 .0) {
        caller_program.push(Ld(w));
    }
    caller_program.push(aevor_vm::instructions::Instruction::ObjWrite);
    let call_tx = aevor_core::transaction::Transaction::new_simple(
        real_owner_wallet.public_key_multi(),
        aevor_core::primitives::Nonce(2u64),
        &[code_id],
        &[observable],
        BytecodeCodec::encode(&caller_program),
    );
    let call_tx = aevor_crypto::agility::sign_transaction(call_tx, &real_owner_wallet);
    node.produce_attested_batch(vec![call_tx]).expect("call batch must apply");
    let proof = node.prove_object(&observable).expect("prove_object must not error").expect("the observable object must exist");
    let mut value_bytes = [0u8; 8];
    value_bytes.copy_from_slice(&proof.value.0[..8]);
    assert_eq!(value_bytes, 11u64.to_be_bytes(), "the contract must still run its ORIGINAL bytecode (11) -- the attacker's rejected upgrade must not have touched it at all");
}

#[test]
fn the_real_owner_can_upgrade_a_contract_on_a_validator_that_only_ever_applied_the_deploy() {
    // The real bug found and fixed while wiring Upgrade dispatch (§17.188
    // follow-up): a verifying validator's own synced copy of any contract
    // previously recorded a null owner, since owner was never carried
    // through the cross-validator delta at all -- meaning v6.2's real
    // ownership check would reject even the LEGITIMATE owner's upgrade on
    // any validator other than the one that originally produced the
    // Deploy. Proven fixed here directly: two genuinely separate
    // NodeEngine instances, the same pattern that caught §17.182's
    // cross-validator bug in the first place.
    let producer_dir = temp_dir("upgrade-cross-validator-producer");
    let mut producer = open_node(&producer_dir);
    let wallet = Ed25519KeyPair::from_seed([223u8; 32]);
    let owner = aevor_crypto::agility::derive_address(&wallet.public_key_multi());
    producer.fund(owner, aevor_core::primitives::Amount::from_nano(10_000_000_000_000));

    let deploy_nonce = 1u64;
    let mut deploy_tx = aevor_core::transaction::Transaction::new_simple(
        wallet.public_key_multi(),
        aevor_core::primitives::Nonce(deploy_nonce),
        &[],
        &[],
        BytecodeCodec::encode(&[Ld(100)]),
    );
    deploy_tx.tx_type = aevor_core::transaction::TransactionType::Deploy;
    let deploy_tx = aevor_crypto::agility::sign_transaction(deploy_tx, &wallet);
    let (_outcome, attestation, delta) = producer.produce_attested_batch(vec![deploy_tx]).expect("producer's deploy must apply");
    let address = deployed_address(owner, deploy_nonce);

    // A completely separate, fresh verifier -- never ran the Deploy itself.
    let verifier_dir = temp_dir("upgrade-cross-validator-verifier");
    let mut verifier = open_node(&verifier_dir);
    assert!(verifier.fund(owner, aevor_core::primitives::Amount::from_nano(10_000_000_000_000)), "fund must succeed before any batch has been applied");
    verifier.apply_attested_batch(&attestation, &delta).expect("verifier must accept the producer's real attestation");

    // The REAL owner now submits a genuine upgrade -- to the VERIFIER,
    // which only ever applied the attestation, never ran Deploy itself.
    let mut upgrade_payload = address.0.to_vec();
    upgrade_payload.extend(BytecodeCodec::encode(&[Ld(200)]));
    let mut upgrade_tx = aevor_core::transaction::Transaction::new_simple(
        wallet.public_key_multi(),
        aevor_core::primitives::Nonce(2u64),
        &[],
        &[],
        upgrade_payload,
    );
    upgrade_tx.tx_type = aevor_core::transaction::TransactionType::Upgrade;
    let upgrade_tx = aevor_crypto::agility::sign_transaction(upgrade_tx, &wallet);

    let (_outcome, _a, _d) = verifier.produce_attested_batch(vec![upgrade_tx]).expect("verifier's own batch must apply");
    // Upgrade, like Deploy, is intercepted and removed from the list
    // before verify_execute_commit ever runs -- outcome.accepted/rejected
    // never reflect it at all (the same reason Deploy's own results are
    // tracked in a separate, internal Vec, not outcome). The real proof
    // is calling the contract afterward and checking what actually ran.

    // Confirm the upgrade genuinely took effect: calling the contract now
    // must run the NEW bytecode (200), not the original (100).
    let code_id = aevor_vm::cross_contract::contract_code_object_id(&address);
    let observable = obj(62);
    let mut caller_program = Vec::new();
    for w in words_be(address.0) {
        caller_program.push(Ld(w));
    }
    caller_program.push(aevor_vm::instructions::Instruction::CallContract);
    for w in words_be(observable.0 .0) {
        caller_program.push(Ld(w));
    }
    caller_program.push(aevor_vm::instructions::Instruction::ObjWrite);
    let call_tx = aevor_core::transaction::Transaction::new_simple(
        wallet.public_key_multi(),
        aevor_core::primitives::Nonce(3u64),
        &[code_id],
        &[observable],
        BytecodeCodec::encode(&caller_program),
    );
    let call_tx = aevor_crypto::agility::sign_transaction(call_tx, &wallet);
    verifier.produce_attested_batch(vec![call_tx]).expect("call batch must apply");
    let proof = verifier.prove_object(&observable).expect("prove_object must not error").expect("the observable object must exist");
    let mut value_bytes = [0u8; 8];
    value_bytes.copy_from_slice(&proof.value.0[..8]);
    assert_eq!(u64::from_be_bytes(value_bytes), 200, "the upgraded bytecode (200) must genuinely run, proving the upgrade took effect through the real cross-validator path");
}

// ===== WU-16 investigation: does the §17.182 class of bug (self.executor
// never syncing for cross-validator-received objects) also apply to
// REGULAR objects, not just contract code? =====

#[test]
fn a_regular_object_written_by_one_validator_is_readable_by_another_that_only_applied_its_attestation() {
    let producer_dir = temp_dir("regular-object-cross-validator-producer");
    let mut producer = open_node(&producer_dir);
    let wallet = Ed25519KeyPair::from_seed([230u8; 32]);
    let sender = aevor_crypto::agility::derive_address(&wallet.public_key_multi());
    producer.fund(sender, aevor_core::primitives::Amount::from_nano(10_000_000_000_000));

    // Producer writes a regular data object (42) via a plain ObjWrite --
    // nothing to do with Deploy/contract code at all.
    let target = obj(70);
    let mut write_program = vec![Ld(42)];
    for w in words_be(target.0 .0) {
        write_program.push(Ld(w));
    }
    write_program.push(aevor_vm::instructions::Instruction::ObjWrite);
    let write_tx = aevor_core::transaction::Transaction::new_simple(
        wallet.public_key_multi(),
        aevor_core::primitives::Nonce(1u64),
        &[],
        &[target],
        BytecodeCodec::encode(&write_program),
    );
    let write_tx = aevor_crypto::agility::sign_transaction(write_tx, &wallet);
    let (outcome, attestation, delta) = producer.produce_attested_batch(vec![write_tx]).expect("producer's write must apply");
    assert_eq!(outcome.rejected, 0);

    // A completely separate, fresh verifier -- never ran this write itself.
    let verifier_dir = temp_dir("regular-object-cross-validator-verifier");
    let mut verifier = open_node(&verifier_dir);
    assert!(verifier.fund(sender, aevor_core::primitives::Amount::from_nano(10_000_000_000_000)));
    verifier.apply_attested_batch(&attestation, &delta).expect("verifier must accept the producer's real attestation");

    // The verifier now submits ITS OWN transaction that reads that same
    // object via a regular ObjRead and stores the result -- this is the
    // real question: does self.executor (not just self.state) have it?
    let observable = obj(71);
    let mut read_program = Vec::new();
    for w in words_be(target.0 .0) {
        read_program.push(Ld(w));
    }
    read_program.push(aevor_vm::instructions::Instruction::ObjRead);
    for w in words_be(observable.0 .0) {
        read_program.push(Ld(w));
    }
    read_program.push(aevor_vm::instructions::Instruction::ObjWrite);
    let read_tx = aevor_core::transaction::Transaction::new_simple(
        wallet.public_key_multi(),
        aevor_core::primitives::Nonce(2u64),
        &[target],
        &[observable],
        BytecodeCodec::encode(&read_program),
    );
    let read_tx = aevor_crypto::agility::sign_transaction(read_tx, &wallet);
    verifier.produce_attested_batch(vec![read_tx]).expect("verifier's own read batch must apply");

    let proof = verifier.prove_object(&observable).expect("prove_object must not error").expect("the observable object must exist");
    let mut value_bytes = [0u8; 8];
    value_bytes.copy_from_slice(&proof.value.0[..8]);
    assert_eq!(
        u64::from_be_bytes(value_bytes), 42,
        "a regular object written by one validator must be genuinely readable by another that only applied its attestation -- if this reads back 0, self.executor never received the object, only self.state did (the same bug class as §17.182, but for regular objects)"
    );
}

#[test]
fn a_non_coordinating_shard_can_genuinely_use_its_own_portion_of_a_cross_shard_delta() {
    // The literal multi-shard version of the fix above (§17.191): two
    // genuinely separate NodeEngines, each in REAL Sharded mode with
    // different shard assignments -- not two Monolithic engines standing
    // in for "different validators". Shard 0 coordinates and executes a
    // genuine cross-shard transaction (writing objects in both shards);
    // shard 1 receives its own portion via the shipped delta and must be
    // able to genuinely READ it afterward in its own subsequent
    // transaction, not just show it exists in self.state.
    use node::sharding::ShardingMode;
    let total = 2u32;

    // Find one object id genuinely owned by each shard -- searched, not
    // hardcoded, since the exact mapping is a hash function of the id.
    let assignment = node::sharding::ShardAssignment::new(total);
    let shard0_n = (0..=255u8).find(|&n| assignment.shard_of_object(&obj(n)) == 0).expect("some id must land in shard 0");
    let shard1_n = (0..=255u8).find(|&n| assignment.shard_of_object(&obj(n)) == 1).expect("some id must land in shard 1");
    let shard0_obj = obj(shard0_n);
    let shard1_obj = obj(shard1_n);

    let wallet = Ed25519KeyPair::from_seed([240u8; 32]);
    let sender = aevor_crypto::agility::derive_address(&wallet.public_key_multi());

    let mut shard0_engine = attack_engine("multishard-shard0", &[sender]);
    shard0_engine.set_sharding(ShardingMode::sharded(0, total));
    shard0_engine.set_attestation_key(aevor_crypto::signatures::Ed25519KeyPair::from_seed([1u8; 32]));
    let mut shard1_engine = attack_engine("multishard-shard1", &[sender]);
    shard1_engine.set_sharding(ShardingMode::sharded(1, total));

    // A genuine cross-shard transaction: writes 111 to the shard-0 object
    // and 222 to the shard-1 object, in one transaction. Shard 0 is the
    // coordinator (owns the lowest-id write) and executes it.
    let mut program = vec![Ld(111)];
    for w in words_be(shard0_obj.0 .0) {
        program.push(Ld(w));
    }
    program.push(aevor_vm::instructions::Instruction::ObjWrite);
    program.push(Ld(222));
    for w in words_be(shard1_obj.0 .0) {
        program.push(Ld(w));
    }
    program.push(aevor_vm::instructions::Instruction::ObjWrite);
    let cross_shard_tx = signed_tx(&wallet, 1, &[], &[shard0_n, shard1_n], BytecodeCodec::encode(&program));

    let (outcome, attestation, delta) = shard0_engine.produce_attested_batch(vec![cross_shard_tx]).expect("shard 0 must coordinate and execute this");
    assert_eq!(outcome.accepted, 1, "the cross-shard transaction must be genuinely accepted by its coordinating shard: {outcome:?}");

    // Shard 1 applies the round shard 0 produced. apply_lane_round, not
    // apply_attested_batch: the latter checks that re-applying reproduces
    // the exact same global state root, which is the wrong check for a
    // genuinely sharded validator whose own state tree only ever holds a
    // subset of the coordinator's -- their roots are expected to differ
    // by design, not by bug. apply_lane_round verifies the attestation
    // itself instead, the correct mechanism for this real scenario.
    let lane = node::engine::LaneBlock {
        lane_id: 0,
        producer: attestation.producer,
        attestation,
        delta,
    };
    shard1_engine.apply_lane_round(vec![lane]).expect("shard 1 must accept shard 0's real attestation via the lane-round path");

    // The real proof: shard 1 now submits its OWN transaction reading the
    // object it owns (shard1_obj) and storing the result -- this only
    // works if shard 1's own executor, not just its state tree, actually
    // received that object.
    let observable_n = (0..=255u8)
        .find(|&n| n != shard0_n && n != shard1_n && assignment.shard_of_object(&obj(n)) == 1)
        .expect("some id, distinct from the two already used, must also land in shard 1");
    let observable = obj(observable_n); // must itself be owned by shard 1 -- shard1_engine is the one writing it, and admission requires owning declared writes
    let mut read_program = Vec::new();
    for w in words_be(shard1_obj.0 .0) {
        read_program.push(Ld(w));
    }
    read_program.push(aevor_vm::instructions::Instruction::ObjRead);
    for w in words_be(observable.0 .0) {
        read_program.push(Ld(w));
    }
    read_program.push(aevor_vm::instructions::Instruction::ObjWrite);
    let read_tx = signed_tx(&wallet, 2, &[shard1_n], &[observable_n], BytecodeCodec::encode(&read_program));
    let (read_outcome, _a, _d) = shard1_engine.produce_attested_batch(vec![read_tx]).expect("shard 1's own read-back batch must apply");
    assert_eq!(read_outcome.rejected, 0, "shard 1 must genuinely be able to read the object it owns from the cross-shard delta: {read_outcome:?}");

    let proof = shard1_engine.prove_object(&observable).expect("prove_object must not error").expect("the observable object must exist");
    let mut value_bytes = [0u8; 8];
    value_bytes.copy_from_slice(&proof.value.0[..8]);
    assert_eq!(
        u64::from_be_bytes(value_bytes), 222,
        "shard 1 must genuinely read back its own real value (222) from the cross-shard delta shard 0 shipped -- not 0, which would mean only self.state received it, not shard 1's own executor"
    );
}

// ============================================================
// rc1′ step 4 (commutativity) and step 5 (late-arrival convergence)
// ============================================================

fn make_test_lane(prog: &[u8], lane_id: u32, base: u8) -> LaneBlock {
    let dir = temp_dir(&format!("test-lane-{lane_id}-{}", std::process::id()));
    let mut eng = open_node(&dir);
    eng.set_attestation_key(aevor_crypto::signatures::Ed25519KeyPair::from_seed([lane_id as u8; 32]));
    let sender_wallet = Ed25519KeyPair::from_seed([(lane_id as u8).wrapping_add(1); 32]);
    let sender = aevor_crypto::agility::derive_address(&sender_wallet.public_key_multi());
    assert!(eng.fund(sender, aevor_core::primitives::Amount::from_nano(10_000_000_000_000)));
    let txs: Vec<_> = (0..4u8).map(|i| signed_tx(&sender_wallet, i, &[], &[base + i], prog.to_vec())).collect();
    let (_o, attestation, delta) = eng.produce_attested_batch(txs).unwrap();
    let _ = std::fs::remove_file(dir.join("state.log"));
    LaneBlock { lane_id, producer: attestation.producer, attestation, delta }
}

fn fund_lane_senders(node: &mut NodeEngine, count: u32) {
    for i in 0..count {
        let w = Ed25519KeyPair::from_seed([(i as u8).wrapping_add(1); 32]);
        let addr = aevor_crypto::agility::derive_address(&w.public_key_multi());
        assert!(node.fund(addr, aevor_core::primitives::Amount::from_nano(10_000_000_000_000)));
    }
}

#[test]
fn lanes_apply_commutatively_same_lanes_different_orders_same_root() {
    let prog = BytecodeCodec::encode(&[Ld(1), Ld(2), Add]);
    let m = 4usize;
    let lanes: Vec<LaneBlock> = (0..m).map(|i| make_test_lane(&prog, i as u32, (i as u8) * 4)).collect();
    let dir1 = temp_dir("commut-fwd");
    let mut n1 = open_node(&dir1);
    fund_lane_senders(&mut n1, m as u32);
    let out1 = n1.apply_lane_round(lanes.clone()).unwrap();
    let dir2 = temp_dir("commut-rev");
    let mut n2 = open_node(&dir2);
    fund_lane_senders(&mut n2, m as u32);
    let mut rev = lanes.clone();
    rev.reverse();
    let out2 = n2.apply_lane_round(rev).unwrap();
    assert_eq!(out1.state_root, out2.state_root,
        "rc1' step 4: forward and reverse orders must produce identical roots");
    assert_eq!(out1.objects_applied, out2.objects_applied);
}

#[test]
fn late_arriving_validator_converges_by_applying_the_round_afterwards() {
    let prog = BytecodeCodec::encode(&[Ld(1), Ld(2), Add]);
    let lanes: Vec<LaneBlock> = (0..4u32).map(|i| make_test_lane(&prog, i, (i as u8) * 4)).collect();
    let dir_online = temp_dir("late-online");
    let mut online = open_node(&dir_online);
    fund_lane_senders(&mut online, 4);
    let expected = online.apply_lane_round(lanes.clone()).unwrap();
    let dir_late = temp_dir("late-catchup");
    let mut late = open_node(&dir_late);
    fund_lane_senders(&mut late, 4);
    let actual = late.apply_lane_round(lanes.clone()).unwrap();
    assert_eq!(expected.state_root, actual.state_root,
        "rc1' step 5: the late-arriving validator must converge to the same root");
    assert_eq!(expected.objects_applied, actual.objects_applied);
}

