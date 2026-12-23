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

/// How many of its own recent lanes a validator keeps for peers that are behind.
/// Every validator must contribute to every round, so peers are never more than
/// one round apart; the rest is slack.
const LANE_HISTORY: usize = 8;

/// Ticks between rebroadcasts of a pending lane.
const REBROADCAST_TICKS: u32 = 10;

/// What travels in a `NetworkMessage::Block` during continuous operation.
#[derive(serde::Serialize, serde::Deserialize)]
struct LaneEnvelope {
    /// The producer's height when it built the lane.
    round: u64,
    /// Set when answering a peer that is behind. Replies are never answered.
    reply: bool,
    /// The producer's ledger digest before it built the lane.
    ledger: [u8; 32],
    lane: LaneBlock,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct Produced {
    round: u64,
    base: [u8; 32],
    ledger: [u8; 32],
    lane: LaneBlock,
}

/// Survives a restart: a lane already applied to this node's state must still
/// reach its peers.
#[derive(Default, serde::Serialize, serde::Deserialize)]
struct RoundJournal {
    /// Recent own lanes, oldest first.
    history: std::collections::VecDeque<Produced>,
    /// Whether the newest entry is still waiting for its peers.
    pending: bool,
}

/// What one [`RoundDriver::tick`] did.
#[derive(Debug)]
pub enum RoundProgress {
    /// Every validator's lane for the round is applied.
    Completed(LaneRoundOutcome),
    /// Still waiting for this many peer lanes.
    Waiting(usize),
}

/// Runs rounds without ever leaving one behind: the node produces one lane,
/// keeps offering it until every validator's lane for that round has arrived,
/// and only then produces the next. It therefore never drifts ahead of its
/// peers; if a validator is offline the chain waits for it.
pub struct RoundDriver<T: MessageTransport> {
    transport: T,
    cfg: RoundConfig,
    /// Producer keys allowed to contribute lanes; this node's own is excluded.
    peers: std::collections::HashSet<[u8; 32]>,
    journal: RoundJournal,
    journal_path: Option<std::path::PathBuf>,
    /// Peer lanes and ledger digests by round, then producer.
    #[allow(clippy::type_complexity)]
    inbox: std::collections::BTreeMap<u64, std::collections::HashMap<[u8; 32], (LaneBlock, [u8; 32])>>,
    ticks: u32,
}

impl<T: MessageTransport> RoundDriver<T> {
    /// `validators` are the Ed25519 producer keys of the network. Lanes signed
    /// by any other key are ignored.
    pub fn new(
        transport: T,
        cfg: RoundConfig,
        validators: impl IntoIterator<Item = [u8; 32]>,
        journal_path: Option<std::path::PathBuf>,
    ) -> Self {
        let own = cfg.producer.public_key_bytes();
        let peers = validators.into_iter().filter(|k| *k != own).collect();
        let journal = journal_path
            .as_ref()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|b| bincode::deserialize(&b).ok())
            .unwrap_or_default();
        Self { transport, cfg, peers, journal, journal_path, inbox: std::collections::BTreeMap::new(), ticks: 0 }
    }

    fn save(&self) {
        let Some(path) = &self.journal_path else { return };
        let tmp = path.with_extension("tmp");
        let written = bincode::serialize(&self.journal)
            .map_err(|e| e.to_string())
            .and_then(|b| std::fs::write(&tmp, b).map_err(|e| e.to_string()))
            .and_then(|()| std::fs::rename(&tmp, path).map_err(|e| e.to_string()));
        if let Err(error) = written {
            tracing::error!(%error, "could not save the round journal; a restart now would lose this lane");
        }
    }

    fn send(&self, produced: &Produced, reply: bool) {
        let envelope = LaneEnvelope { round: produced.round, reply, ledger: produced.ledger, lane: produced.lane.clone() };
        match bincode::serialize(&envelope) {
            Ok(bytes) => self.transport.broadcast(NetworkMessage::Block(bytes)),
            Err(error) => tracing::error!(%error, "could not encode own lane"),
        }
    }

    /// The oldest round this node still needs lanes for.
    fn wanted_round(&self, height: u64) -> u64 {
        match self.journal.history.back() {
            Some(p) if self.journal.pending => p.round,
            _ => height,
        }
    }

    fn receive(&mut self, height: u64, roots: &aevor_tee::evidence::TeeTrustRoots) {
        let wanted = self.wanted_round(height);
        let mut behind = std::collections::BTreeSet::new();
        for msg in self.transport.drain_inbound() {
            let NetworkMessage::Block(bytes) = msg else { continue };
            let Ok(envelope) = bincode::deserialize::<LaneEnvelope>(&bytes) else { continue };
            let producer = envelope.lane.attestation.producer.0;
            if !self.peers.contains(&producer) {
                tracing::warn!(producer = %hex::encode(producer), "ignored a lane from a key that is not a validator");
                continue;
            }
            if envelope.round < wanted {
                if !envelope.reply {
                    behind.insert(envelope.round);
                }
            } else if envelope.round <= wanted + 1 {
                // The signature is checked before the lane takes the slot, so a
                // forgery cannot crowd out the validator's real lane.
                if envelope.lane.attestation.verify(roots) {
                    self.inbox.entry(envelope.round).or_default().insert(producer, (envelope.lane, envelope.ledger));
                }
            }
        }
        for round in behind {
            if let Some(p) = self.journal.history.iter().find(|p| p.round == round) {
                self.send(p, true);
            }
        }
    }

    /// Advance as far as the lanes received so far allow. The engine is locked
    /// only while producing or applying, never while waiting.
    ///
    /// # Errors
    /// Production failures, and a peer lane that fails admission (the lane is
    /// discarded and nothing is applied).
    pub fn tick(&mut self, engine: &std::sync::RwLock<NodeEngine>) -> NodeResult<RoundProgress> {
        let lock = || engine.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        let (height, roots) = {
            let e = engine.read().unwrap_or_else(std::sync::PoisonError::into_inner);
            (e.height(), e.trust_roots().clone())
        };
        self.receive(height, &roots);
        self.ticks = self.ticks.wrapping_add(1);

        if !self.journal.pending {
            let mut e = lock();
            let round = e.height();
            let base = e.state_root().0 .0;
            let ledger = e.ledger_digest();
            e.set_attestation_key(self.cfg.producer.clone());
            let txs = e.drain_mempool();
            let (_, attestation, delta) = e.produce_attested_batch(txs)?;
            let lane = LaneBlock { lane_id: self.cfg.lane_id, producer: attestation.producer, attestation, delta };
            self.journal.history.push_back(Produced { round, base, ledger, lane });
            while self.journal.history.len() > LANE_HISTORY {
                self.journal.history.pop_front();
            }
            self.journal.pending = true;
            self.save();
            drop(e);
            if let Some(p) = self.journal.history.back() {
                self.send(p, false);
            }
            self.receive(round + 1, &roots);
        }

        let Some(own) = self.journal.history.back().cloned() else { return Ok(RoundProgress::Waiting(self.peers.len())) };
        let have = self.inbox.get(&own.round).map_or(0, std::collections::HashMap::len);
        if have < self.peers.len() {
            if self.ticks.is_multiple_of(REBROADCAST_TICKS) {
                self.send(&own, false);
            }
            return Ok(RoundProgress::Waiting(self.peers.len() - have));
        }

        let received = self.inbox.remove(&own.round).unwrap_or_default();
        if let Some((lane, _)) = received.values().find(|(_, ledger)| *ledger != own.ledger) {
            // Applying anything on top of different ledgers would spread the
            // divergence, so the round stops here.
            return Err(crate::NodeError::SubsystemCrash {
                subsystem: "network".to_string(),
                reason: format!(
                    "the ledger of validator {} differs from this node's: check that every node has the same genesis_validators and genesis_allocations",
                    hex::encode(lane.attestation.producer.0)
                ),
            });
        }
        let foreign: Vec<LaneBlock> = received.into_values().map(|(lane, _)| lane).collect();
        let mut e = lock();
        // Check the whole round before applying any of it.
        e.check_foreign_lanes_against_own(&own.lane, &foreign, own.base)?;
        let outcome = e.apply_foreign_lanes(own.base, &own.lane, &foreign)?;
        self.journal.pending = false;
        self.save();
        self.inbox.retain(|round, _| *round > own.round);
        Ok(RoundProgress::Completed(outcome))
    }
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

    /// Run rounds continuously in a background thread with a
    /// [`RoundDriver`]: a new round starts `round_interval` after the last one
    /// completed, and no round is ever abandoned.
    #[must_use]
    pub fn run_continuous(
        self,
        engine: std::sync::Arc<std::sync::RwLock<NodeEngine>>,
        cfg: RoundConfig,
        round_interval: std::time::Duration,
        validators: Vec<[u8; 32]>,
        journal_path: Option<std::path::PathBuf>,
    ) -> SyncHandle {
        let should_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let should_stop_thread = should_stop.clone();
        let step = (round_interval / 10).max(std::time::Duration::from_millis(5));
        let thread = std::thread::spawn(move || {
            let mut driver = RoundDriver::new(self.transport, cfg, validators, journal_path);
            let stopped = || should_stop_thread.load(std::sync::atomic::Ordering::SeqCst);
            // Ticks left before the next round may start.
            let mut pause = 10u32;
            let mut waiting_ticks = 0u32;
            while !stopped() {
                std::thread::sleep(step);
                if pause > 0 {
                    pause -= 1;
                    continue;
                }
                match driver.tick(&engine) {
                    Ok(RoundProgress::Completed(outcome)) => {
                        waiting_ticks = 0;
                        pause = 10;
                        if outcome.objects_applied > 0 {
                            tracing::info!(lanes = outcome.lanes_applied, objects = outcome.objects_applied,
                                state_root = %hex::encode(outcome.state_root.0 .0), "round converged");
                        } else {
                            tracing::debug!(lanes = outcome.lanes_applied,
                                state_root = %hex::encode(outcome.state_root.0 .0), "empty round converged");
                        }
                    }
                    Ok(RoundProgress::Waiting(missing)) => {
                        waiting_ticks += 1;
                        if waiting_ticks.is_multiple_of(100) {
                            tracing::warn!(missing, "round is waiting for validators that have not sent their lane");
                        }
                    }
                    Err(error) => {
                        pause = 10;
                        tracing::warn!(%error, "round failed");
                    }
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

        let keys = vec![cfg_a.producer.public_key_bytes(), cfg_b.producer.public_key_bytes()];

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

        let handle_a = net_a.run_continuous(engine_a.clone(), cfg_a, round_interval, keys.clone(), None);
        let handle_b = net_b.run_continuous(engine_b.clone(), cfg_b, round_interval, keys, None);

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

    fn driver_config(seed: u8) -> RoundConfig {
        RoundConfig {
            lane_id: u32::from(seed),
            producer: aevor_crypto::signatures::Ed25519KeyPair::from_seed([seed; 32]),
            expected_lanes: 2,
            poll: std::time::Duration::from_millis(1),
            max_polls: 1,
        }
    }

    fn key(seed: u8) -> [u8; 32] {
        aevor_crypto::signatures::Ed25519KeyPair::from_seed([seed; 32]).public_key_bytes()
    }

    #[test]
    fn a_validator_never_moves_past_a_round_its_peer_has_not_joined() {
        let net = aevor_network::gossip::LocalNetwork::new();
        let (ea, eb) = (net.connect(), net.connect());
        let a = std::sync::RwLock::new(temp_engine("drv-a"));
        let b = std::sync::RwLock::new(temp_engine("drv-b"));
        let mut da = RoundDriver::new(ea, driver_config(1), [key(1), key(2)], None);
        for _ in 0..25 {
            assert!(matches!(da.tick(&a).unwrap(), RoundProgress::Waiting(1)));
        }
        assert_eq!(a.read().unwrap().height(), 1, "one lane produced, however long the wait");

        // The late validator joins and both finish round 0.
        let mut db = RoundDriver::new(eb, driver_config(2), [key(1), key(2)], None);
        for _ in 0..25 {
            if matches!(db.tick(&b).unwrap(), RoundProgress::Completed(_)) {
                break;
            }
        }
        assert!(matches!(da.tick(&a).unwrap(), RoundProgress::Completed(_)));
        assert_eq!(a.read().unwrap().height(), b.read().unwrap().height());
    }

    #[test]
    fn validators_with_different_ledgers_refuse_to_apply_each_other() {
        let net = aevor_network::gossip::LocalNetwork::new();
        let (ea, eb) = (net.connect(), net.connect());
        let a = std::sync::RwLock::new(temp_engine("led-a"));
        let b = std::sync::RwLock::new(temp_engine("led-b"));
        a.write().unwrap().fund(
            aevor_core::primitives::Address::from_bytes([3; 32]),
            aevor_core::primitives::Amount::from_nano(5),
        );
        let mut da = RoundDriver::new(ea, driver_config(1), [key(1), key(2)], None);
        let mut db = RoundDriver::new(eb, driver_config(2), [key(1), key(2)], None);
        da.tick(&a).unwrap();
        let error = db.tick(&b).unwrap_err();
        assert!(error.to_string().contains("differs"), "{error}");
    }

    #[test]
    fn a_lane_from_a_key_outside_the_validator_set_is_ignored() {
        let net = aevor_network::gossip::LocalNetwork::new();
        let (ea, outsider) = (net.connect(), net.connect());
        let a = std::sync::RwLock::new(temp_engine("out-a"));
        let x = std::sync::RwLock::new(temp_engine("out-x"));
        let mut da = RoundDriver::new(ea, driver_config(1), [key(1), key(2)], None);
        let mut dx = RoundDriver::new(outsider, driver_config(9), [key(1), key(9)], None);
        dx.tick(&x).unwrap();
        for _ in 0..5 {
            assert!(matches!(da.tick(&a).unwrap(), RoundProgress::Waiting(1)));
        }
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
                        producer: aevor_crypto::signatures::Ed25519KeyPair::from_seed([40 + u8::try_from(i).unwrap(); 32]),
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
        let handle = net.run_continuous(engine.clone(), cfg, std::time::Duration::from_millis(20), Vec::new(), None);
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
