//! Real, end-to-end proof that Stake/Delegate/Slash transactions actually
//! submit through REST and gRPC, not just Transfer (Gap 6).
//!
//! No fakes anywhere: a real [`NodeEngine`], a real [`NodeServer`] bound to a
//! real TCP socket, and the real, unmodified `aevor_api::rest`/
//! `aevor_api::grpc` code running on top of it — exactly what an operator
//! actually runs. REST goes through `RestServer::router()` with a real HTTP
//! request (the same in-process `axum::Router::oneshot` technique this
//! codebase's own REST tests already use for "real routing, real
//! (de)serialization, no bound socket needed"); gRPC calls
//! `AevorGrpcService::submit_transaction` directly (the same technique
//! `aevor-api`'s own gRPC tests use — a tonic service is just an async
//! method). What's different from those existing tests is the connection
//! underneath: both are backed by [`RestBridge::over_tcp`] talking to a real
//! bound [`NodeServer`], not an injected fake `NodeConnection`.
//!
//! The architectural claim ("these ride the existing `Submit` path, so
//! REST/gRPC exposure is free") was sound reasoning but had never been
//! directly exercised until this file. Node-side acceptance of these
//! transaction types is already proven exhaustively by `node`'s own unit
//! tests (`apply_staking_transactions`, `delegated_staking_tests`,
//! `slashing_transaction_tests`); this file proves the layer on top of that
//! — REST/gRPC's real (de)serialization, routing, and TCP bridging — does
//! not mangle or reject them first.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};

use aevor_api::grpc::proto::aevor_server::Aevor;
use aevor_api::grpc::proto::SubmitTransactionRequest;
use aevor_api::grpc::AevorGrpcService;
use aevor_api::rest::{JsonResponse, RestBridge, RestConfig, RestServer, SubmitReply, SubmitRequest};
use aevor_client::trust::Reading;
use aevor_client::transport::TcpNodeConnection;
use aevor_consensus::slashing::{SlashingEvidence, SlashingEvidenceType};
use aevor_core::consensus::{ConsensusTimestamp, SecurityLevel};
use aevor_core::primitives::{Address, Amount, Hash256, Nonce};
use aevor_core::privacy::PrivacyLevel;
use aevor_core::transaction::{SignedTransaction, Transaction, TransactionType};
use aevor_crypto::agility::Signer;
use aevor_crypto::signatures::Ed25519KeyPair;
use node::engine::{ExecutionAttestation, NodeEngine};
use node::server::NodeServer;
use tower::ServiceExt; // .oneshot()

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let mut d = std::env::temp_dir();
    d.push(format!(
        "aevor-api-exposure-{}-{}-{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    d
}

/// Stand up a real engine behind a real, bound TCP `NodeServer`. The server
/// is deliberately never shut down within the test — per `RunningServer`'s
/// own doc, dropping it without calling `shutdown()` leaves the accept loop
/// running in the background for the rest of this short-lived test process,
/// exactly the same convention `node/tests/end_to_end.rs` already relies on.
fn real_node(tag: &str) -> (Arc<RwLock<NodeEngine>>, SocketAddr) {
    let dir = temp_dir(tag);
    let engine = NodeEngine::open(dir, Address::from_bytes([1u8; 32]), PrivacyLevel::Public, SecurityLevel::Minimal)
        .expect("node opens");
    let engine = Arc::new(RwLock::new(engine));
    let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let server = NodeServer::bind(Arc::clone(&engine), SocketAddr::new(lo, 0)).expect("server binds");
    let addr = server.addr();
    (engine, addr)
}

fn rest_config(addr: SocketAddr) -> RestConfig {
    RestConfig { listen_addr: addr, tls_cert: None, tls_key: None, node_tls_fingerprint: None, reading: Reading::Fast }
}

fn staking_tx(wallet: &Ed25519KeyPair, tx_type: TransactionType, payload: Vec<u8>, value_nano: u128, nonce: u64) -> SignedTransaction {
    let mut tx = Transaction::new_simple(wallet.public_key_multi(), Nonce(nonce), &[], &[], payload);
    tx.tx_type = tx_type;
    tx.value = Amount::from_nano(value_nano);
    aevor_crypto::agility::sign_without_program(tx, wallet)
}

/// Real equivocation evidence, the same shape `node::engine`'s own
/// `slashing_transaction_tests` module builds: two attestations from the
/// same producer/prior_root that disagree on `new_root`.
/// C-20: the offender identity that actually reaches slashing is the
/// ATTESTED producer (the derived public key), and production converts it
/// to an address via `PublicKey(producer.0).to_address()` — NOT by
/// reinterpreting the raw seed as address bytes. Every test that funds or
/// asserts a slashed offender must use this same derivation.
fn offender_address(offender: Hash256) -> Address {
    let signer = Ed25519KeyPair::from_seed(offender.0);
    aevor_core::primitives::PublicKey(signer.public_key_bytes()).to_address()
}

fn genuine_equivocation_evidence(offender: Hash256) -> SlashingEvidence {
    let signer = Ed25519KeyPair::from_seed(offender.0);
    let att_a = ExecutionAttestation::seal_with(&signer, false, [7u8; 32], [1u8; 32], [2u8; 32], [3u8; 32], [40u8; 32], [45u8; 32], [48u8; 32], [51u8; 32], [55u8; 32], [50u8; 32], [0u8; 32], 0, 0, [0u8; 32]);
    let att_b = ExecutionAttestation::seal_with(&signer, false, [7u8; 32], [1u8; 32], [9u8; 32], [3u8; 32], [40u8; 32], [45u8; 32], [48u8; 32], [51u8; 32], [55u8; 32], [50u8; 32], [0u8; 32], 0, 0, [0u8; 32]);
    SlashingEvidence {
        offender: att_a.producer,
        evidence_type: SlashingEvidenceType::Equivocation,
        evidence_a: bincode::serialize(&att_a).unwrap(),
        evidence_b: Some(bincode::serialize(&att_b).unwrap()),
        timestamp: ConsensusTimestamp { round: 1, sequence: 0, block_height: 1 },
    }
}

// ============================================================
// REST
// ============================================================

#[tokio::test]
async fn rest_submits_a_real_self_stake_that_takes_effect_on_the_real_node() {
    let (engine, node_addr) = real_node("rest-stake");
    let wallet = Ed25519KeyPair::from_seed([31u8; 32]);
    let staker = aevor_crypto::agility::derive_address(&wallet.public_key_multi());
    engine.write().unwrap().fund(staker, Amount::from_nano(1_000_000_000));

    let app = RestServer::with_node_addr(rest_config(node_addr), node_addr).router();
    let tx = staking_tx(&wallet, TransactionType::Stake, Vec::new(), 4_000, 1);
    let body = serde_json::to_vec(&SubmitRequest { transaction: tx }).unwrap();
    let req = axum::http::Request::builder()
        .method("POST")
        .uri("/tx")
        .header("content-type", "application/json")
        .body(axum::body::Body::from(body))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), axum::http::StatusCode::OK, "REST must genuinely admit a real Stake transaction");
    let bytes = http_body_util::BodyExt::collect(resp.into_body()).await.unwrap().to_bytes();
    let parsed: JsonResponse<SubmitReply> = serde_json::from_slice(&bytes).unwrap();
    assert!(parsed.data.admitted);

    // Drain and apply the REAL mempool on the SAME real engine the REST call
    // above genuinely reached over TCP — proving this isn't just "REST
    // returned 200", but that the transaction actually landed in the real
    // node's real mempool.
    let mut eng = engine.write().unwrap();
    let pending = eng.drain_mempool();
    assert_eq!(pending.len(), 1, "the transaction REST admitted must genuinely be sitting in the real node's mempool");
    eng.produce_attested_batch(pending).expect("batch must apply");
    assert_eq!(eng.stake_of(staker), Amount::from_nano(4_000), "the real node's stake must have genuinely changed as a result of the REST submission");
}

#[tokio::test]
async fn rest_submits_a_real_delegation_that_takes_effect_on_the_real_node() {
    let (engine, node_addr) = real_node("rest-delegate");
    let wallet = Ed25519KeyPair::from_seed([32u8; 32]);
    let delegator = aevor_crypto::agility::derive_address(&wallet.public_key_multi());
    engine.write().unwrap().fund(delegator, Amount::from_nano(1_000_000_000));
    let validator = Address::from_bytes([44u8; 32]);

    let app = RestServer::with_node_addr(rest_config(node_addr), node_addr).router();
    let tx = staking_tx(&wallet, TransactionType::Stake, aevor_core::transaction::StakePurpose::Back(validator).to_payload(), 2_500, 1);
    let body = serde_json::to_vec(&SubmitRequest { transaction: tx }).unwrap();
    let req = axum::http::Request::builder()
        .method("POST")
        .uri("/tx")
        .header("content-type", "application/json")
        .body(axum::body::Body::from(body))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), axum::http::StatusCode::OK);

    let mut eng = engine.write().unwrap();
    let pending = eng.drain_mempool();
    eng.produce_attested_batch(pending).expect("batch must apply");
    assert_eq!(eng.delegations_of(delegator)[0].0, validator, "the real node must record the delegation the REST call carried");
    assert_eq!(eng.total_backing(validator), Amount::from_nano(2_500));
}

#[tokio::test]
async fn rest_submits_a_real_slash_that_takes_effect_on_the_real_node() {
    let (engine, node_addr) = real_node("rest-slash");
    let offender = Hash256([77u8; 32]);
    let offender_addr = offender_address(offender);
    {
        let mut eng = engine.write().unwrap();
        eng.fund(offender_addr, Amount::from_nano(10_000));
        eng.stake(offender_addr, Amount::from_nano(10_000)).unwrap();
    }
    let reporter = Ed25519KeyPair::from_seed([33u8; 32]);
    {
        let mut eng = engine.write().unwrap();
        eng.fund(aevor_crypto::agility::derive_address(&reporter.public_key_multi()), Amount::from_nano(1_000_000_000));
    }
    let evidence = genuine_equivocation_evidence(offender);
    let payload = bincode::serialize(&evidence).unwrap();

    let app = RestServer::with_node_addr(rest_config(node_addr), node_addr).router();
    let tx = staking_tx(&reporter, TransactionType::Slash, payload, 0, 1);
    let body = serde_json::to_vec(&SubmitRequest { transaction: tx }).unwrap();
    let req = axum::http::Request::builder()
        .method("POST")
        .uri("/tx")
        .header("content-type", "application/json")
        .body(axum::body::Body::from(body))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), axum::http::StatusCode::OK, "REST must genuinely admit a real Slash transaction");

    let mut eng = engine.write().unwrap();
    let pending = eng.drain_mempool();
    eng.produce_attested_batch(pending).expect("batch must apply");
    assert!(
        eng.stake_of(offender_addr) < Amount::from_nano(10_000),
        "the offender's real stake on the real node must have genuinely been reduced by a REST-submitted slash"
    );
}

// ============================================================
// gRPC
// ============================================================

fn grpc_service_over(node_addr: SocketAddr) -> AevorGrpcService<TcpNodeConnection> {
    AevorGrpcService::new(Arc::new(RestBridge::over_tcp(node_addr).reading(Reading::Fast)))
}

#[tokio::test]
async fn grpc_submits_a_real_self_stake_that_takes_effect_on_the_real_node() {
    let (engine, node_addr) = real_node("grpc-stake");
    let wallet = Ed25519KeyPair::from_seed([34u8; 32]);
    let staker = aevor_crypto::agility::derive_address(&wallet.public_key_multi());
    engine.write().unwrap().fund(staker, Amount::from_nano(1_000_000_000));

    let svc = grpc_service_over(node_addr);
    let tx = staking_tx(&wallet, TransactionType::Stake, Vec::new(), 3_000, 1);
    let json = serde_json::to_string(&tx).unwrap();
    let resp = svc
        .submit_transaction(tonic::Request::new(SubmitTransactionRequest { signed_transaction_json: json, network: String::new() }))
        .await
        .expect("gRPC must genuinely admit a real Stake transaction")
        .into_inner();
    assert!(resp.admitted);

    let mut eng = engine.write().unwrap();
    let pending = eng.drain_mempool();
    assert_eq!(pending.len(), 1);
    eng.produce_attested_batch(pending).expect("batch must apply");
    assert_eq!(eng.stake_of(staker), Amount::from_nano(3_000), "the real node's stake must have genuinely changed as a result of the gRPC submission");
}

#[tokio::test]
async fn grpc_submits_a_real_delegation_that_takes_effect_on_the_real_node() {
    let (engine, node_addr) = real_node("grpc-delegate");
    let wallet = Ed25519KeyPair::from_seed([35u8; 32]);
    let delegator = aevor_crypto::agility::derive_address(&wallet.public_key_multi());
    engine.write().unwrap().fund(delegator, Amount::from_nano(1_000_000_000));
    let validator = Address::from_bytes([55u8; 32]);

    let svc = grpc_service_over(node_addr);
    let tx = staking_tx(&wallet, TransactionType::Stake, aevor_core::transaction::StakePurpose::Back(validator).to_payload(), 1_800, 1);
    let json = serde_json::to_string(&tx).unwrap();
    let resp = svc
        .submit_transaction(tonic::Request::new(SubmitTransactionRequest { signed_transaction_json: json, network: String::new() }))
        .await
        .expect("gRPC must genuinely admit a real delegation transaction")
        .into_inner();
    assert!(resp.admitted);

    let mut eng = engine.write().unwrap();
    let pending = eng.drain_mempool();
    eng.produce_attested_batch(pending).expect("batch must apply");
    assert_eq!(eng.delegations_of(delegator)[0].0, validator);
    assert_eq!(eng.total_backing(validator), Amount::from_nano(1_800));
}

#[tokio::test]
async fn grpc_submits_a_real_slash_that_takes_effect_on_the_real_node() {
    let (engine, node_addr) = real_node("grpc-slash");
    let offender = Hash256([88u8; 32]);
    let offender_addr = offender_address(offender);
    {
        let mut eng = engine.write().unwrap();
        eng.fund(offender_addr, Amount::from_nano(10_000));
        eng.stake(offender_addr, Amount::from_nano(10_000)).unwrap();
    }
    let reporter = Ed25519KeyPair::from_seed([36u8; 32]);
    {
        let mut eng = engine.write().unwrap();
        eng.fund(aevor_crypto::agility::derive_address(&reporter.public_key_multi()), Amount::from_nano(1_000_000_000));
    }
    let evidence = genuine_equivocation_evidence(offender);
    let payload = bincode::serialize(&evidence).unwrap();

    let svc = grpc_service_over(node_addr);
    let tx = staking_tx(&reporter, TransactionType::Slash, payload, 0, 1);
    let json = serde_json::to_string(&tx).unwrap();
    let resp = svc
        .submit_transaction(tonic::Request::new(SubmitTransactionRequest { signed_transaction_json: json, network: String::new() }))
        .await
        .expect("gRPC must genuinely admit a real Slash transaction")
        .into_inner();
    assert!(resp.admitted);

    let mut eng = engine.write().unwrap();
    let pending = eng.drain_mempool();
    eng.produce_attested_batch(pending).expect("batch must apply");
    assert!(
        eng.stake_of(offender_addr) < Amount::from_nano(10_000),
        "the offender's real stake on the real node must have genuinely been reduced by a gRPC-submitted slash"
    );
}

// ============================================================
// Connection pooling — RestBridge::over_tcp/over_tls hold a real pool of
// independent connections, not one, so concurrent callers don't all queue
// behind a single client-side connection (additional to, and distinct
// from, connection *reuse* proven in api_tls_bridge.rs — reuse means one
// connection survives across many requests; pooling means many requests
// can be genuinely in flight to the node at once).
// ============================================================

#[tokio::test]
async fn rest_bridge_pool_spreads_across_multiple_real_connections_and_reuses_them() {
    let dir = temp_dir("pool-proof");
    let engine = NodeEngine::open(dir, Address::from_bytes([1u8; 32]), PrivacyLevel::Public, SecurityLevel::Minimal).expect("node opens");
    let engine = Arc::new(RwLock::new(engine));
    let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let server = NodeServer::bind(Arc::clone(&engine), SocketAddr::new(lo, 0)).expect("server binds");
    let node_addr = server.addr();

    let bridge = Arc::new(RestBridge::over_tcp(node_addr).reading(Reading::Fast));
    assert_eq!(server.connections_accepted(), 0, "no connection yet");

    // 20 sequential requests, round-robin across an 8-connection pool,
    // must touch every slot at least once (0..7 repeats within the first 8
    // calls) and then genuinely reuse each one on every later visit.
    for _ in 0..20 {
        let result = bridge.clone().query_object_async(aevor_core::primitives::ObjectId(Hash256([0u8; 32]))).await;
        assert!(result.is_ok(), "{result:?}");
    }

    assert_eq!(
        server.connections_accepted(), 8,
        "20 requests through a real 8-connection pool must accept exactly 8 real connections — proving the pool genuinely spreads across independent connections (not silently collapsing to one) and genuinely reuses each one afterward (not opening a new one per request, which would show 20)"
    );
}

// ============================================================
// Subject 6 / WU-23, s6.7 (REST/gRPC half) — proves empirically, not just
// by reading the code, that a Deploy transaction is already submittable
// through the existing generic submit endpoint with zero new REST-side
// code: NodeRequest::Submit never discriminates by tx_type.
// ============================================================

#[tokio::test]
async fn rest_submits_a_real_deploy_that_takes_effect_on_the_real_node() {
    let (engine, node_addr) = real_node("rest-deploy");
    let wallet = Ed25519KeyPair::from_seed([51u8; 32]);
    let deployer = aevor_crypto::agility::derive_address(&wallet.public_key_multi());
    engine.write().unwrap().fund(deployer, Amount::from_nano(1_000_000_000));

    let app = RestServer::with_node_addr(rest_config(node_addr), node_addr).router();
    let bytecode = aevor_vm::bytecode::BytecodeCodec::encode(&[aevor_vm::instructions::Instruction::Ld(55)]);
    let deploy_nonce = 1u64;
    let tx = staking_tx(&wallet, TransactionType::Deploy, bytecode, 0, deploy_nonce);
    let body = serde_json::to_vec(&SubmitRequest { transaction: tx }).unwrap();
    let req = axum::http::Request::builder()
        .method("POST")
        .uri("/tx")
        .header("content-type", "application/json")
        .body(axum::body::Body::from(body))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), axum::http::StatusCode::OK, "REST must admit a real Deploy transaction exactly like any other — it never discriminates by tx_type");
    let bytes = http_body_util::BodyExt::collect(resp.into_body()).await.unwrap().to_bytes();
    let parsed: JsonResponse<SubmitReply> = serde_json::from_slice(&bytes).unwrap();
    assert!(parsed.data.admitted);

    let mut eng = engine.write().unwrap();
    let pending = eng.drain_mempool();
    assert_eq!(pending.len(), 1, "the Deploy transaction REST admitted must genuinely be sitting in the real node's mempool");
    eng.produce_attested_batch(pending).expect("batch must apply");

    let mut hasher = aevor_crypto::hash::Blake3Hasher::new();
    hasher.update(b"aevor-deploy-v1");
    hasher.update(&deployer.0);
    hasher.update(&deploy_nonce.to_be_bytes());
    let deployed_address = Address(hasher.finalize().0 .0);
    let code_id = aevor_vm::cross_contract::contract_code_object_id(&deployed_address);
    let proof = eng.prove_object(&code_id).expect("prove_object must not error");
    assert!(proof.is_inclusion);
}

/// The whole path of live events: a client sends transactions to a node, an API
/// server follows the node, and a subscriber sees what became of them.
#[tokio::test(flavor = "multi_thread")]
async fn a_subscriber_hears_what_became_of_transactions() {
    use aevor_api::websocket::{follow_node, Event, SubscriptionFilter, WsConfig, WsServer};
    use aevor_client::exec::{Client, NodeConnection};
    use aevor_client::subscription::Subscription;

    let (engine, node_addr) = real_node("live-events");
    let wallet = Ed25519KeyPair::from_seed([77u8; 32]);
    let sender = aevor_crypto::agility::derive_address(&wallet.public_key_multi());
    engine.write().unwrap().fund(sender, Amount::from_nano(1_000_000_000));

    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let config = WsConfig { listen_addr: port, max_subscriptions_per_connection: 2, tls_cert: None, tls_key: None };
    let server = WsServer::new(config, aevor_api::middleware::MiddlewareStack::default(), &aevor_api::network_routing::MultiNetworkApi::default());
    let bus = Arc::downgrade(&server.event_bus());
    tokio::spawn(async move { server.serve().await });
    std::thread::spawn(move || follow_node(&TcpNodeConnection::connect(node_addr), &bus, Reading::Fast));
    tokio::time::sleep(std::time::Duration::from_millis(900)).await;

    let url = format!("ws://{port}/ws");
    let mine = SubscriptionFilter { addresses: vec![hex::encode(sender.0)], ..Default::default() };
    let mut events = Subscription::open(&url, None, &mine).await.expect("the server accepts a subscriber");
    let mut nobody = Subscription::open(&url, None, &SubscriptionFilter { addresses: vec!["00".into()], ..Default::default() }).await.unwrap();

    let (sent, height) = tokio::task::spawn_blocking(move || {
        let mut client = Client::new(wallet, TcpNodeConnection::connect(node_addr)).on_network(
            aevor_core::primitives::ChainId::MAINNET,
            aevor_core::primitives::GasPrice(1000),
        )
        .fast();
        let paid = client.transfer(Address([5; 32]), Amount::from_nano(3)).unwrap();
        // It is covered and well signed, and the program in it does something impossible.
        let by_zero = [aevor_vm::instructions::Instruction::Ld(1), aevor_vm::instructions::Instruction::Ld(0), aevor_vm::instructions::Instruction::Div];
        let fails = client.submit(&[], &[], aevor_vm::bytecode::BytecodeCodec::encode(&by_zero)).unwrap();
        assert!(paid.admitted && fails.admitted);
        assert_eq!(client.wait_for(paid.tx_hash, std::time::Duration::from_millis(10)).unwrap(), None);
        {
            let mut e = engine.write().unwrap();
            let txs = e.drain_mempool();
            let mut enclave = aevor_tee::enclave::Enclave::start().unwrap();
            let lane = std::sync::Arc::new(e.make_lane(&mut enclave, 0, txs).unwrap());
            e.commit_unconfirmed(&[lane]).unwrap();
        }
        let outcome = client.wait_for(paid.tx_hash, std::time::Duration::from_secs(5)).unwrap().unwrap();
        assert!(outcome.succeeded);
        let block = client.connection().block(outcome.height).unwrap().expect("the node keeps the block");
        assert_eq!(block.transactions.len(), 2);
        assert_eq!(client.connection().block(outcome.height + 1).unwrap(), None);
        ((paid.tx_hash, fails.tx_hash), outcome.height)
    })
    .await
    .unwrap();

    let limit = std::time::Duration::from_secs(10);
    let first = tokio::time::timeout(limit, events.next()).await.unwrap().unwrap();
    let second = tokio::time::timeout(limit, events.next()).await.unwrap().unwrap();
    let address_hex = Some(hex::encode(sender.0));
    assert_eq!(first, Event::TxConfirmed { tx_hash_hex: hex::encode(sent.0 .0), address_hex: address_hex.clone() });
    assert_eq!(second, Event::TxFailed { tx_hash_hex: hex::encode(sent.1 .0), address_hex });
    assert!(tokio::time::timeout(std::time::Duration::from_millis(300), nobody.next()).await.is_err());

    // One more filter fits on the connection, a third does not.
    events.add(&SubscriptionFilter { event_types: vec!["CheckpointEstablished".into()], ..Default::default() }).await.unwrap();
    events.add(&SubscriptionFilter::default()).await.unwrap();
    assert!(tokio::time::timeout(limit, events.next()).await.unwrap().unwrap_err().to_string().contains("at most 2"));

    let app = RestServer::with_node_addr(rest_config(node_addr), node_addr).router();
    let request = axum::http::Request::builder().uri(format!("/block/{height}")).body(axum::body::Body::empty()).unwrap();
    let body = http_body_util::BodyExt::collect(app.oneshot(request).await.unwrap().into_body()).await.unwrap().to_bytes();
    let block: JsonResponse<aevor_api::rest::BlockReply> = serde_json::from_slice(&body).unwrap();
    assert_eq!(block.data.transactions.iter().map(|t| t.succeeded).collect::<Vec<_>>(), [true, false]);
}
