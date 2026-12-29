//! A validator's part in the network, over real connections.
//!
//! [`ValidatorNetwork::bind_secure`] opens the connections and
//! [`ValidatorNetwork::run_continuous`] runs a [`LaneDriver`] over them: independent lanes,
//! and checkpoints that wait for nobody (`docs/review/29_CANONICAL_DESIGN_RECORD.md` §1.5
//! to §1.8). In tests the same driver runs over
//! [`aevor_network::gossip::LocalNetwork`], within one program.

use crate::engine::NodeEngine;
use crate::{NodeError, NodeResult};

pub mod lanes;
pub use lanes::{keep_signatures, LaneDriver, Progress, SyncHandle, Timing, RESYNC_MARKER};

/// This validator's connections to the others: a [`aevor_network::gossip::TcpTransport`] or,
/// for a node, a [`aevor_network::gossip::SecureTransport`].
pub struct ValidatorNetwork {
    transport: Box<dyn aevor_network::gossip::MessageTransport + Send>,
    local_addr: std::net::SocketAddr,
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
        let local_addr = transport.local_addr();
        Ok(Self { transport: Box::new(transport), local_addr })
    }

    /// As [`Self::bind`], with every connection encrypted and limited to the
    /// holders of `trusted` keys on the same `network` and to those the state names. This is
    /// what a node uses.
    ///
    /// # Errors
    /// Returns an error if the listener cannot bind.
    pub fn bind_secure(
        bind_addr: std::net::SocketAddr,
        peers: Vec<std::net::SocketAddr>,
        keys: aevor_crypto::signatures::Ed25519KeyPair,
        trusted: &[[u8; 32]],
        network: [u8; 32],
    ) -> NodeResult<Self> {
        let transport =
            aevor_network::gossip::SecureTransport::bind(bind_addr, peers, keys, trusted.iter().copied(), network)
                .map_err(|e| NodeError::SubsystemCrash {
                    subsystem: "network".to_string(),
                    reason: format!("failed to bind transport: {e}"),
                })?;
        let local_addr = transport.local_addr();
        Ok(Self { transport: Box::new(transport), local_addr })
    }

    /// The bound local address (useful when binding to port 0).
    #[must_use]
    pub fn local_addr(&self) -> std::net::SocketAddr {
        self.local_addr
    }

    /// Take part in the network in a background thread with a [`LaneDriver`], among the
    /// validators the state names. `keys` are the validator's own, `lane_id` a number to show
    /// for its lanes, and `dir` holds what must survive a restart.
    ///
    /// # Errors
    /// The enclave cannot start, or the journal is damaged.
    pub fn run_continuous(
        self,
        engine: std::sync::Arc<std::sync::RwLock<NodeEngine>>,
        keys: aevor_crypto::signatures::Ed25519KeyPair,
        lane_id: u32,
        timing: Timing,
        dir: Option<std::path::PathBuf>,
    ) -> NodeResult<SyncHandle> {
        // Whatever arrives, from others or from users, wakes it.
        let bell = self.transport.bell();
        engine.write().unwrap_or_else(std::sync::PoisonError::into_inner).ring_with(bell.clone());
        let mut driver = LaneDriver::new(self.transport, keys, lane_id, dir, timing)?;
        let should_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let should_stop_thread = should_stop.clone();
        let wake = bell.clone();
        let thread = std::thread::spawn(move || {
            let mut quiet_since = std::time::Instant::now();
            let mut told: Option<(String, std::time::Instant)> = None;
            while !should_stop_thread.load(std::sync::atomic::Ordering::SeqCst) {
                bell.wait(driver.next_look());
                match driver.tick(&engine) {
                    Ok(Progress::Completed(outcome)) => {
                        quiet_since = std::time::Instant::now();
                        let state_root = hex::encode(outcome.state_root.0 .0);
                        if outcome.objects_applied > 0 {
                            tracing::info!(lanes = outcome.lanes_applied, objects = outcome.objects_applied,
                                %state_root, "checkpoint");
                        } else {
                            tracing::debug!(lanes = outcome.lanes_applied, %state_root, "empty checkpoint");
                        }
                    }
                    Ok(Progress::Waiting(missing)) => {
                        if quiet_since.elapsed() > timing.idle_interval + std::time::Duration::from_secs(10) {
                            quiet_since = std::time::Instant::now();
                            tracing::warn!(missing, "no checkpoint for a while; this node may not be heard by the others");
                        }
                    }
                    Err(error) => {
                        // The same trouble comes back with every tick.
                        let reason = error.to_string();
                        if told.as_ref().is_none_or(|(last, when)| *last != reason || when.elapsed().as_secs() >= 10) {
                            tracing::error!(%error, "this node cannot take part");
                            told = Some((reason, std::time::Instant::now()));
                        }
                    }
                }
            }
        });
        Ok(SyncHandle { should_stop, thread: Some(thread), bell: wake })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        // Below the range the system gives to outgoing connections (32768 and up on Linux).
        let base_port = 20_000 + (std::process::id() % 5_000) as u16 * 2;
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
        engine_a.write().unwrap().fund(addr, aevor_core::primitives::Amount::from_nano(crate::engine::FEES));
        engine_b.write().unwrap().fund(addr, aevor_core::primitives::Amount::from_nano(crate::engine::FEES));

        let timing = Timing { idle_interval: std::time::Duration::from_millis(50), ..Timing::fast() };
        let keys = [0xAA, 0xBB].map(|seed| aevor_crypto::signatures::Ed25519KeyPair::from_seed([seed; 32]));

        for engine in [&engine_a, &engine_b] {
            let mut engine = engine.write().unwrap();
            let seats = engine.seats_for(keys.iter().map(aevor_crypto::signatures::Ed25519KeyPair::public_key_bytes));
            engine.begin_with(seats).unwrap();
        }

        // Give A a real, signed transaction to propose in its first round.
        let tx = {
            aevor_crypto::agility::sign_transaction(
                aevor_core::transaction::Transaction::new_simple(
                    wallet.public_key_multi(),
                    aevor_core::primitives::Nonce(1),
                    &[],
                    &[],
                    vec![0], // one `Nop`
                ),
                &wallet,
            )
        };
        assert!(engine_a.write().unwrap().submit(tx), "the wallet's transaction must be genuinely admitted to A's mempool");

        let [keys_a, keys_b] = keys;
        let key_a = keys_a.public_key_bytes();
        let handle_a = net_a.run_continuous(engine_a.clone(), keys_a, 0, timing, None).unwrap();
        let handle_b = net_b.run_continuous(engine_b.clone(), keys_b, 1, timing, None).unwrap();

        // Each goes on by its own calculation, and nobody waits to be confirmed. There is one row of checkpoints (`29`
        // §1.8f): what both have, both have alike. And once both have taken in the same lanes, they have the same state
        // (§1.0e, L8).
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        loop {
            std::thread::sleep(std::time::Duration::from_millis(5));
            let state = |engine: &std::sync::RwLock<crate::engine::NodeEngine>| {
                let e = engine.read().unwrap();
                (e.height(), e.covered_tip(&key_a).0, e.accounts_and_objects())
            };
            let (a, b) = (state(&engine_a), state(&engine_b));
            if a.0 >= 9 && b.0 >= 9 && a.1 > 0 && a.1 == b.1 {
                let blocks = |engine: &std::sync::RwLock<crate::engine::NodeEngine>| {
                    let e = engine.read().unwrap();
                    (1..=8).map(|height| e.block_hash_at_height(height)).collect::<Vec<_>>()
                };
                assert_eq!((a.2, blocks(&engine_a)), (b.2, blocks(&engine_b)));
                break;
            }
            assert!(std::time::Instant::now() < deadline, "at {} and {}, {} and {} lanes", a.0, b.0, a.1, b.1);
        }
        handle_a.shutdown();
        handle_b.shutdown();
    }

    #[test]
    fn shutdown_of_a_continuous_sync_handle_genuinely_stops_the_loop() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let net = ValidatorNetwork::bind(SocketAddr::new(lo, 0), vec![]).unwrap();
        let engine = std::sync::Arc::new(std::sync::RwLock::new(temp_engine("shutdown-proof")));
        let keys = aevor_crypto::signatures::Ed25519KeyPair::from_seed([1u8; 32]);
        let handle = net.run_continuous(engine.clone(), keys, 0, Timing::fast(), None).unwrap();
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
