//! Live macro-DAG round over the network.
//!
//! **Production is the default.** A live validator runs
//! [`ValidatorNetwork::bind`], which binds a real `TcpTransport` and gossips with
//! peers across machines — this is the norm. [`run_round`] is the generic engine
//! underneath (it works over any [`aevor_network::gossip::MessageTransport`]); the
//! in-process [`aevor_network::gossip::LocalNetwork`] is a **test-only** injection
//! used to exercise the round logic on one machine. The flow is identical whether
//! a message crosses a process (tests) or the globe (production):
//!
//! 1. produce this validator's lane from its transactions (execute + settle +
//!    attest) — this applies the lane to the validator's own state;
//! 2. broadcast the lane to peers;
//! 3. collect the round's other lanes until quorum (or the poll budget elapses);
//! 4. apply the collected foreign lanes on top of our own
//!    ([`NodeEngine::apply_foreign_lanes`]) — verified, conflict-checked
//!    (double-spend defenses), and settled — and converge.
//!
//! Lanes cross the wire as bincode-serialized [`LaneBlock`]s inside
//! `NetworkMessage::Block` payloads (transport-agnostic bytes). Production round
//! coordination (round numbers, equivocation handling, view changes) layers on
//! top of this exchange primitive; convergence, settlement, and the cross-lane
//! double-spend defenses are already enforced by `apply_foreign_lanes`.

use aevor_core::transaction::SignedTransaction;
use aevor_network::gossip::{MessageTransport, NetworkMessage};

use crate::engine::{LaneBlock, LaneRoundOutcome, NodeEngine};
use crate::{NodeError, NodeResult};

/// Serialize a lane for the wire.
#[must_use]
pub fn encode_lane(lane: &LaneBlock) -> Vec<u8> {
    bincode::serialize(lane).unwrap_or_default()
}

/// Deserialize a lane from the wire, or `None` if the bytes are malformed.
#[must_use]
pub fn decode_lane(bytes: &[u8]) -> Option<LaneBlock> {
    bincode::deserialize(bytes).ok()
}

/// How this validator participates in one macro-DAG round.
pub struct RoundConfig {
    /// This validator's lane id for the round.
    pub lane_id: u32,
    /// This validator's attestation **keypair** — the producer of its lane
    /// (D-9). `ExecutionAttestation::seal` derives the producer id from the
    /// key that signs the body, so configuring an identity here now requires
    /// holding the key for it, not merely naming it.
    pub producer: aevor_crypto::signatures::Ed25519KeyPair,
    /// Total lanes expected in the round (this validator + peers).
    pub expected_lanes: usize,
    /// Delay between empty inbox polls while waiting for peers' lanes.
    pub poll: std::time::Duration,
    /// Maximum number of empty polls before the round is abandoned.
    pub max_polls: usize,
}

/// Run one macro-DAG round over `transport`. See the module docs for the flow.
///
/// # Errors
/// Propagates production/apply errors, and returns an error if fewer than
/// `cfg.expected_lanes` lanes are gathered within the poll budget (no quorum).
pub fn run_round<T: MessageTransport>(
    engine: &mut NodeEngine,
    transport: &T,
    cfg: &RoundConfig,
    my_txs: Vec<SignedTransaction>,
) -> NodeResult<LaneRoundOutcome> {
    // Record the round base BEFORE producing — the common fork point every lane
    // in the round shares.
    let round_base = engine.state_root().0 .0;

    // 1. Produce our lane (applies it to our own state) and 2. broadcast it.
    //    The configured identity is what this validator ATTESTS as, so the lane's
    //    producer comes from the signed attestation rather than being carried
    //    alongside it as mutable metadata.
    engine.set_attestation_key(cfg.producer.clone());
    let (_out, attestation, delta) = engine.produce_attested_batch(my_txs)?;
    let own = LaneBlock { lane_id: cfg.lane_id, producer: attestation.producer, attestation, delta };
    transport.broadcast(NetworkMessage::Block(encode_lane(&own)));

    // 3. Collect foreign lanes until quorum (dedup by tx_commitment; ignore echoes
    //    of our own lane — by producer identity, not content).
    let mut foreign: std::collections::HashMap<[u8; 32], LaneBlock> =
        std::collections::HashMap::new();
    let mut polls = 0usize;
    while foreign.len() + 1 < cfg.expected_lanes && polls < cfg.max_polls {
        let mut progressed = false;
        for msg in transport.drain_inbound() {
            let NetworkMessage::Block(bytes) = msg else { continue };
            let Some(lane) = decode_lane(&bytes) else { continue };
            // Echo suppression by producer identity (D-4), not by
            // `tx_commitment`. The prior comparison silently discarded a
            // genuine peer lane whenever two validators happened to hold
            // identical mempools — a permanent, no-attacker-needed fork,
            // since `foreign` would then never reach quorum. Comparing
            // producers is sound only because `attestation.producer` is now
            // derived from the signing key and verified against it (D-9),
            // so it cannot be spoofed to impersonate our own echo. Two
            // lanes with identical content but different producers are two
            // real lanes; only our own id means our own broadcast.
            // Filed by producer: idle validators all carry the same
            // `tx_commitment`, and a round takes one lane per producer.
            if lane.attestation.producer != own.attestation.producer {
                if let std::collections::hash_map::Entry::Vacant(slot) =
                    foreign.entry(lane.attestation.producer.0)
                {
                    slot.insert(lane);
                    progressed = true;
                }
            }
        }
        if !progressed {
            std::thread::sleep(cfg.poll);
            polls += 1;
        }
    }
    if foreign.len() + 1 < cfg.expected_lanes {
        return Err(NodeError::SubsystemCrash {
            subsystem: "macro_dag".to_string(),
            reason: format!(
                "round gathered {} of {} expected lanes before timeout",
                foreign.len() + 1,
                cfg.expected_lanes
            ),
        });
    }

    // 4. Apply the foreign lanes on top of our own and converge.
    let foreign_vec: Vec<LaneBlock> = foreign.into_values().collect();
    engine.apply_foreign_lanes(round_base, &own, &foreign_vec)
}

/// Production validator networking: bind real TCP transport and run rounds.
///
/// This is the default path for a live validator — it owns a real
/// [`aevor_network::gossip::TcpTransport`] bound to this validator's address and
/// connected to the peer set. Tests that run on one machine construct a
/// [`aevor_network::gossip::LocalNetwork`] and call [`run_round`] directly with an
/// endpoint instead; production uses this.
pub struct ValidatorNetwork {
    transport: aevor_network::gossip::TcpTransport,
}

impl ValidatorNetwork {
    /// Bind this validator's listener at `bind_addr` and target `peers` — the
    /// production entry point for live multi-machine operation.
    ///
    /// # Errors
    /// Returns an error if the listener cannot bind.
    pub fn bind(
        bind_addr: std::net::SocketAddr,
        peers: Vec<std::net::SocketAddr>,
    ) -> NodeResult<Self> {
        let transport = aevor_network::gossip::TcpTransport::bind(bind_addr, peers).map_err(|e| {
            NodeError::SubsystemCrash {
                subsystem: "network".to_string(),
                reason: format!("failed to bind transport: {e}"),
            }
        })?;
        Ok(Self { transport })
    }

    /// The bound local address (useful when binding to port 0).
    #[must_use]
    pub fn local_addr(&self) -> std::net::SocketAddr {
        self.transport.local_addr()
    }

    /// Run one macro-DAG round over the real network.
    ///
    /// # Errors
    /// Propagates production/apply errors and quorum-timeout from [`run_round`].
    pub fn run_round(
        &self,
        engine: &mut NodeEngine,
        cfg: &RoundConfig,
        my_txs: Vec<SignedTransaction>,
    ) -> NodeResult<LaneRoundOutcome> {
        run_round(engine, &self.transport, cfg, my_txs)
    }

    /// Drive continuous rounds against `engine` in a background thread — real,
    /// live peer-to-peer sync (§17.154), not a description of intended
    /// future behavior. Every `round_interval`, drains whatever transactions
    /// are pending in `engine`'s mempool and runs one round with them (an
    /// empty batch is still a valid round — it keeps the chain progressing
    /// and lets this validator receive and apply peers' lanes even when it
    /// has nothing of its own to propose).
    ///
    /// # Known limitation, stated honestly rather than hidden
    /// Each round holds `engine`'s lock for its *entire* duration, including
    /// [`run_round`]'s internal poll-and-wait for peers' lanes — so any other
    /// caller sharing the same `Arc<RwLock<NodeEngine>>` (notably the RPC
    /// server, `node::server::NodeServer`) is blocked from handling requests
    /// for up to `cfg.poll * cfg.max_polls` per round. Splitting `run_round`
    /// into a produce-and-broadcast phase (needs the lock only briefly) and a
    /// collect-and-apply phase (needs it again only at the end) would remove
    /// this, but that is a real, separate change to already-tested round
    /// logic, not attempted here.
    ///
    /// Returns a [`SyncHandle`] with real, joinable shutdown — the same
    /// pattern [`crate::server::RunningServer::shutdown`] uses (§17.153):
    /// `shutdown()` does not return until the round loop has genuinely
    /// observed the stop signal and exited.
    #[must_use]
    pub fn run_continuous(
        self,
        engine: std::sync::Arc<std::sync::RwLock<NodeEngine>>,
        cfg: RoundConfig,
        round_interval: std::time::Duration,
    ) -> SyncHandle {
        let should_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let should_stop_thread = should_stop.clone();
        let thread = std::thread::spawn(move || {
            let network = self;
            loop {
                for _ in 0..10 {
                    if should_stop_thread.load(std::sync::atomic::Ordering::SeqCst) {
                        return;
                    }
                    std::thread::sleep(round_interval / 10);
                }
                if should_stop_thread.load(std::sync::atomic::Ordering::SeqCst) {
                    return;
                }
                let my_txs = {
                    let mut e = engine.write().unwrap_or_else(std::sync::PoisonError::into_inner);
                    e.drain_mempool()
                };
                let mut e = engine.write().unwrap_or_else(std::sync::PoisonError::into_inner);
                let submitted = my_txs.len();
                match network.run_round(&mut e, &cfg, my_txs) {
                    Ok(outcome) if submitted > 0 || outcome.objects_applied > 0 => tracing::info!(
                        height = e.height(),
                        lanes = outcome.lanes_applied,
                        submitted,
                        objects = outcome.objects_applied,
                        state_root = %hex::encode(outcome.state_root.0 .0),
                        "round converged"
                    ),
                    Ok(outcome) => tracing::debug!(
                        height = e.height(),
                        lanes = outcome.lanes_applied,
                        state_root = %hex::encode(outcome.state_root.0 .0),
                        "empty round converged"
                    ),
                    Err(error) => tracing::warn!(
                        height = e.height(),
                        submitted,
                        %error,
                        "round failed; this node's own lane stays applied and its transactions are not retried"
                    ),
                }
            }
        });
        SyncHandle { should_stop, thread: Some(thread) }
    }
}

/// A running continuous-sync loop (§17.154) — real, joinable shutdown,
/// the same shape [`crate::server::RunningServer`] uses.
pub struct SyncHandle {
    should_stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl SyncHandle {
    /// Stop the round loop and wait for it to genuinely exit.
    pub fn shutdown(mut self) {
        self.should_stop.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{ExecutionAttestation, StateDelta};

    #[test]
    fn lane_wire_round_trip() {
        let signer = aevor_crypto::signatures::Ed25519KeyPair::from_seed([9u8; 32]);
        let attestation = ExecutionAttestation::seal(
            &signer,
            [1u8; 32],
            [2u8; 32],
            [3u8; 32],
            [4u8; 32],
            [5u8; 32],
            [6u8; 32],
            [8u8; 32],
            [9u8; 32],
            [7u8; 32],
            [0u8; 32],
            0,
            0,
            [0u8; 32],
        );
        let lane = LaneBlock {
            lane_id: 7,
            producer: attestation.producer,
            attestation,
            delta: StateDelta::default(),
        };
        let bytes = encode_lane(&lane);
        let back = decode_lane(&bytes).expect("decodes");
        assert_eq!(back.lane_id, lane.lane_id);
        assert_eq!(back.attestation, lane.attestation);
        assert_eq!(back.delta, lane.delta);
        assert!(decode_lane(&[0xFF, 0x00, 0x01]).is_none() || decode_lane(&[]).is_none());
    }

    // ===== §17.154 — real continuous peer-to-peer sync, over real TCP =====

    fn temp_engine(tag: &str) -> NodeEngine {
        NodeEngine::open(
            std::env::temp_dir().join(format!("aevor-sync-{tag}-{}", std::process::id())),
            aevor_core::primitives::Address::from_bytes([1u8; 32]),
            aevor_core::privacy::PrivacyLevel::Public,
            aevor_core::consensus::SecurityLevel::Minimal,
        )
        .unwrap()
    }

    #[test]
    fn two_validators_over_real_tcp_converge_via_run_continuous() {
        use aevor_crypto::agility::Signer;
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);

        // Pre-computed, known ports for BOTH sides before binding either —
        // TcpTransport's accept loop is a detached thread (by its own
        // documented design), so a bind-then-drop-then-rebind-at-the-same-
        // address approach doesn't work: the first listener's thread stays
        // alive and holds the port. Deriving from the process id keeps
        // concurrent test runs from colliding with each other.
        let base_port = 40_000 + (std::process::id() % 10_000) as u16;
        let addr_a = SocketAddr::new(lo, base_port);
        let addr_b = SocketAddr::new(lo, base_port + 1);

        let net_a = ValidatorNetwork::bind(addr_a, vec![addr_b]).unwrap();
        let net_b = ValidatorNetwork::bind(addr_b, vec![addr_a]).unwrap();

        let engine_a = std::sync::Arc::new(std::sync::RwLock::new(temp_engine("conv-a")));
        let engine_b = std::sync::Arc::new(std::sync::RwLock::new(temp_engine("conv-b")));

        // Fund a wallet identically on both, matching what a shared genesis
        // would provide in a real deployment.
        let wallet = aevor_crypto::signatures::Ed25519KeyPair::from_seed([70u8; 32]);
        let addr = aevor_crypto::agility::derive_address(&wallet.public_key_multi());
        engine_a.write().unwrap().fund(addr, aevor_core::primitives::Amount::from_nano(1_000));
        engine_b.write().unwrap().fund(addr, aevor_core::primitives::Amount::from_nano(1_000));

        let round_interval = std::time::Duration::from_millis(50);
        let cfg_a = RoundConfig {
            lane_id: 0,
            producer: aevor_crypto::signatures::Ed25519KeyPair::from_seed([0xAA; 32]),
            expected_lanes: 2,
            poll: std::time::Duration::from_millis(30),
            max_polls: 20,
        };
        let cfg_b = RoundConfig {
            lane_id: 1,
            producer: aevor_crypto::signatures::Ed25519KeyPair::from_seed([0xBB; 32]),
            expected_lanes: cfg_a.expected_lanes,
            poll: cfg_a.poll,
            max_polls: cfg_a.max_polls,
        };

        // Give A a real, signed transaction to propose in its first round.
        let tx = {
            aevor_crypto::agility::sign_transaction(
                aevor_core::transaction::Transaction::new_simple(
                    wallet.public_key_multi(),
                    aevor_core::primitives::Nonce(0),
                    &[],
                    &[aevor_core::primitives::ObjectId(aevor_core::primitives::Hash256([200u8; 32]))],
                    Vec::new(),
                ),
                &wallet,
            )
        };
        assert!(engine_a.write().unwrap().submit(tx), "the wallet's transaction must be genuinely admitted to A's mempool");

        let handle_a = net_a.run_continuous(engine_a.clone(), cfg_a, round_interval);
        let handle_b = net_b.run_continuous(engine_b.clone(), cfg_b, round_interval);

        // Real wall-clock wait for real rounds to actually run and converge
        // over real sockets — not a fixed single-shot call.
        std::thread::sleep(std::time::Duration::from_millis(1500));

        handle_a.shutdown();
        handle_b.shutdown();

        let root_a = engine_a.write().unwrap().state_root();
        let root_b = engine_b.write().unwrap().state_root();
        assert_eq!(root_a, root_b, "two validators driven purely by run_continuous over real TCP must converge to the same state root");
        // The two loops are stopped one after the other, so one node can run a
        // last round alone and keep its own lane (CHECKLIST R-03).
        let height_a = engine_a.write().unwrap().height();
        let height_b = engine_b.write().unwrap().height();
        assert!(height_a.abs_diff(height_b) <= 1, "heights {height_a} and {height_b} diverged");
    }

    #[test]
    fn idle_validators_complete_every_round() {
        let net = aevor_network::gossip::LocalNetwork::new();
        let endpoints = [net.connect(), net.connect(), net.connect()];
        let workers: Vec<_> = endpoints
            .into_iter()
            .enumerate()
            .map(|(i, endpoint)| {
                std::thread::spawn(move || {
                    let mut engine = temp_engine(&format!("idle-{i}"));
                    let cfg = RoundConfig {
                        lane_id: u32::try_from(i).unwrap(),
                        producer: aevor_crypto::signatures::Ed25519KeyPair::from_seed([40 + i as u8; 32]),
                        expected_lanes: 3,
                        poll: std::time::Duration::from_millis(20),
                        max_polls: 100,
                    };
                    run_round(&mut engine, &endpoint, &cfg, Vec::new())
                        .expect("a round with no transactions must still converge")
                        .lanes_applied
                })
            })
            .collect();
        for worker in workers {
            assert_eq!(worker.join().unwrap(), 3);
        }
    }

    #[test]
    fn shutdown_of_a_continuous_sync_handle_genuinely_stops_the_loop() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let net = ValidatorNetwork::bind(SocketAddr::new(lo, 0), vec![]).unwrap();
        let engine = std::sync::Arc::new(std::sync::RwLock::new(temp_engine("shutdown-proof")));
        let cfg = RoundConfig {
            lane_id: 0,
            producer: aevor_crypto::signatures::Ed25519KeyPair::from_seed([1u8; 32]),
            expected_lanes: 1, // just this validator — always "converges" alone
            poll: std::time::Duration::from_millis(10),
            max_polls: 3,
        };
        let handle = net.run_continuous(engine.clone(), cfg, std::time::Duration::from_millis(20));
        std::thread::sleep(std::time::Duration::from_millis(100));
        let height_before_shutdown = engine.write().unwrap().height();
        handle.shutdown(); // joins — genuinely waits for the loop to exit
        let height_at_shutdown = engine.write().unwrap().height();
        std::thread::sleep(std::time::Duration::from_millis(200));
        let height_after_waiting = engine.write().unwrap().height();
        assert!(height_before_shutdown > 0, "sanity: the loop must have actually run at least one round before shutdown");
        assert_eq!(
            height_at_shutdown, height_after_waiting,
            "height must not advance any further after shutdown() returns — the loop must have genuinely stopped, not merely been asked to"
        );
    }
}
