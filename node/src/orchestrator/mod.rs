//! Node orchestrator: top-level lifecycle coordination.

use serde::{Deserialize, Serialize};
use aevor_core::network::NodeId;
use aevor_core::tee::TeePlatform;
use crate::{NodeError, NodeResult};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum NodeMode { #[default] Full, Validator, Archive, Light }
impl std::fmt::Display for NodeMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self { Self::Full => write!(f, "full"), Self::Validator => write!(f, "validator"), Self::Archive => write!(f, "archive"), Self::Light => write!(f, "light") }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum OrchestratorState { #[default] Initializing, Starting, Running, Stopping, Stopped }

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OrchestratorConfig {
    pub mode: NodeMode,
    pub data_dir: std::path::PathBuf,
    pub network: String,
    /// Real, previously-missing (§17.152): the operator/validator identity
    /// keystore, and the address the real `NodeServer` RPC listener binds
    /// to. Neither was threaded from CLI/config into the orchestrator
    /// before this — `start()` fabricated a `NodeHandle` with a hardcoded
    /// zero `peer_id` and never touched a real `NodeEngine` or
    /// `NodeServer` at all.
    pub key_file: Option<std::path::PathBuf>,
    pub listen_addr: String,
    /// Real peer-to-peer sync configuration (§17.154) — see
    /// `NodeConfig`'s own field docs for exactly what each means.
    pub gossip_addr: Option<String>,
    pub peers: Vec<String>,
    /// Whether the RPC listener terminates real TLS (§17.163) instead of
    /// plaintext — see `NodeConfig::tls`'s own doc.
    pub tls: bool,
    /// Genesis validator override — see `NodeConfig::genesis_validators`'s
    /// own doc for exactly what this changes and what it doesn't.
    pub genesis_validators: Vec<String>,
    /// Genesis balances — see `NodeConfig::genesis_allocations`.
    pub genesis_allocations: Vec<aevor_config::network::GenesisAllocation>,
    /// See `NodeConfig::subnet`.
    pub subnet: Option<aevor_config::deployment::SubnetDeploymentConfig>,
    /// See `NodeConfig::followers`.
    pub followers: Vec<String>,
    /// See `NodeConfig::genesis_hash`.
    pub genesis_hash: Option<String>,
    /// See `NodeConfig::waiting_transactions`.
    pub waiting_transactions: usize,
    /// See `NodeConfig::history_days`.
    pub history_days: Option<u32>,
    /// See `NodeConfig::tee`.
    pub tee: crate::config::TeePolicy,
}
impl OrchestratorConfig {
    /// Build an `OrchestratorConfig` from a `NodeConfig`.
    ///
    /// # Errors
    /// Currently always succeeds; `Result` allows future validation of the config fields.
    pub fn from_node_config(cfg: crate::config::NodeConfig, mode: NodeMode) -> NodeResult<Self> {
        Self::from_node_config_with_key(cfg, mode, None)
    }

    /// Like [`Self::from_node_config`], additionally threading through an
    /// operator/validator key file path (e.g. from `NodeMode::Validator`'s
    /// own CLI argument, previously discarded by [`determine_mode`]-style
    /// mode extraction that kept only the enum variant).
    ///
    /// # Errors
    /// Currently always succeeds; `Result` allows future validation.
    pub fn from_node_config_with_key(
        cfg: crate::config::NodeConfig,
        mode: NodeMode,
        key_file: Option<std::path::PathBuf>,
    ) -> NodeResult<Self> {
        Ok(Self {
            mode,
            data_dir: cfg.data_dir,
            network: cfg.network,
            key_file,
            listen_addr: cfg.listen_addr,
            gossip_addr: cfg.gossip_addr,
            peers: cfg.peers,
            tls: cfg.tls,
            genesis_validators: cfg.genesis_validators,
            genesis_allocations: cfg.genesis_allocations,
            subnet: cfg.subnet,
            followers: cfg.followers,
            genesis_hash: cfg.genesis_hash,
            waiting_transactions: cfg.waiting_transactions,
            history_days: cfg.history_days,
            tee: cfg.tee,
        })
    }
}

#[derive(Debug)]
pub struct SubsystemHandle { pub name: String, pub is_running: bool }

pub struct NodeHandle {
    peer_id: NodeId,
    network_id: String,
    mode: NodeMode,
    tee_platforms: Vec<TeePlatform>,
    /// The real, running engine (§17.152) — `None` only in the impossible
    /// case a handle exists without a successful `start()`, kept `Option`
    /// rather than unwrapped so tests can construct a bare handle without
    /// spinning up a real engine.
    engine: Option<std::sync::Arc<std::sync::RwLock<crate::engine::NodeEngine>>>,
    /// The real, running RPC server (§17.153) — carries both the bound
    /// address and genuine, joinable shutdown. `None` for the same reason
    /// `engine` can be.
    server: Option<crate::server::RunningServer>,
    /// The real, running peer-to-peer sync loop (§17.154), if `gossip_addr`
    /// and `peers` were both configured. `None` means this node runs
    /// standalone — no different from every node in this build before this.
    sync: Option<crate::network::SyncHandle>,
    /// The real TLS identity's fingerprint (§17.163), if `OrchestratorConfig::
    /// tls` was enabled. `None` means the RPC listener is plaintext — the
    /// same as every deployment before this existed. An operator needs
    /// this to actually give clients something to pin
    /// (`aevor_client::tls::pinned_client_config`); it is otherwise inert
    /// information with no other way to retrieve it.
    tls_fingerprint: Option<[u8; 32]>,
}
impl std::fmt::Debug for NodeHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeHandle")
            .field("peer_id", &self.peer_id)
            .field("network_id", &self.network_id)
            .field("mode", &self.mode)
            .field("tee_platforms", &self.tee_platforms)
            .field("bound_addr", &self.bound_addr())
            .field("syncing", &self.sync.is_some())
            .field("tls_fingerprint", &self.tls_fingerprint.map(hex::encode))
            .finish_non_exhaustive()
    }
}
impl NodeHandle {
    pub fn peer_id(&self) -> &NodeId { &self.peer_id }
    pub fn network_id(&self) -> &str { &self.network_id }
    pub fn mode(&self) -> &NodeMode { &self.mode }
    pub fn active_tee_platforms(&self) -> &[TeePlatform] { &self.tee_platforms }
    /// The real address the RPC server is listening on, if this handle
    /// came from a genuine `start()`.
    #[must_use]
    pub fn bound_addr(&self) -> Option<std::net::SocketAddr> {
        self.server.as_ref().map(crate::server::RunningServer::addr)
    }
    /// This node's real TLS identity fingerprint (§17.163), if
    /// `OrchestratorConfig::tls` was enabled — what an operator gives
    /// clients to pin. `None` for a plaintext listener.
    #[must_use]
    pub fn tls_fingerprint(&self) -> Option<[u8; 32]> {
        self.tls_fingerprint
    }
    /// Whether real peer-to-peer sync is currently running for this node
    /// (§17.154) — `false` for a standalone node with no configured peers.
    #[must_use]
    pub fn is_syncing(&self) -> bool {
        self.sync.is_some()
    }
    /// The real, running engine behind this handle, if it came from a
    /// genuine `start()` — lets a caller (or a test) verify the actual
    /// running state directly, not just the handle's display fields.
    #[must_use]
    pub fn engine(&self) -> Option<&std::sync::Arc<std::sync::RwLock<crate::engine::NodeEngine>>> {
        self.engine.as_ref()
    }
    /// Shut down this node handle — genuinely (§17.153, closing the gap
    /// this method's own doc previously stated honestly: the accept loop
    /// had no cancellation mechanism at all). Stops the real RPC server's
    /// accept loop and, if peer-to-peer sync was running, the real round
    /// loop too (§17.154) — both **waited on** before returning, not just
    /// signaled.
    ///
    /// # Errors
    /// Currently always succeeds; `Result` allows future propagation of shutdown errors.
    pub fn shutdown(self) -> NodeResult<()> {
        if let Some(server) = self.server {
            server.shutdown();
        }
        if let Some(sync) = self.sync {
            sync.shutdown();
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct NodeOrchestrator { config: OrchestratorConfig, state: OrchestratorState }
impl NodeOrchestrator {
    /// Create a new orchestrator, validating the configuration.
    ///
    /// # Errors
    /// Returns `NodeError::InvalidConfiguration` if the network identifier is empty.
    pub fn new(config: OrchestratorConfig) -> NodeResult<Self> {
        // Validate config — fail fast on obviously invalid settings.
        if config.network.is_empty() {
            return Err(NodeError::InvalidConfiguration {
                node_type: format!("{}", config.mode),
                reason: "network identifier cannot be empty".into(),
            });
        }
        Ok(Self { config, state: OrchestratorState::Initializing })
    }
    /// Start the orchestrator: build a real, genesis-seeded `NodeEngine`
    /// (§17.147/148) and bind a real `NodeServer` RPC listener (§17.150),
    /// then return a `NodeHandle` describing the genuinely running node —
    /// not a fabricated one.
    ///
    /// # What this does — precisely
    /// 1. Resolves real genesis/consensus/economics defaults for
    ///    `self.config.network` (`mainnet`/`testnet`/`devnet`/
    ///    `enterprise`) via `aevor_config::defaults` — previously
    ///    unconsumed by anything in `node/`.
    /// 2. Loads (or, if absent, generates and persists) the operator's
    ///    identity from `self.config.key_file`, via the same real,
    ///    passphrase-encrypted `aevor_wallet::Keystore` `aevor-cli`
    ///    already uses — not a separate, weaker format.
    /// 3. Builds the engine via `NodeEngine::open_from_genesis`, and
    ///    genuinely detects this machine's real TEE platform
    ///    (`aevor_tee::evidence::detect_platform`) for the returned
    ///    handle, rather than an empty placeholder.
    /// 4. Binds a real `node::server::NodeServer` to `self.config.listen_addr`.
    ///
    /// # Errors
    /// Returns an error if the network name isn't recognized, the keystore
    /// cannot be loaded/generated, the engine fails to open, or the RPC
    /// listener cannot bind (e.g. the port is already in use).
    #[allow(clippy::too_many_lines)] // one linear start-up sequence
    pub fn start(mut self) -> NodeResult<NodeHandle> {
        let (mut genesis, consensus, production_tee) = network_defaults(&self.config.network)?;
        // Real, previously-missing configuration surface: every network
        // preset's own `genesis_validators` default is empty, so without
        // this override a solo run has no genuinely staked validator set
        // at all — a real, honest explanation for a round never reaching
        // quorum, separate from (and in addition to) the sync-gating fix
        // in this same function (§17.204/WU-25). Only overrides when the
        // operator actually configured at least one; an empty override
        // leaves whatever the network preset already specified.
        if !self.config.genesis_validators.is_empty() {
            genesis.genesis_validators.clone_from(&self.config.genesis_validators);
        }
        if !self.config.genesis_allocations.is_empty() {
            genesis.allocations.clone_from(&self.config.genesis_allocations);
        }
        // Without a shared validator list each node would mint its own supply.
        if self.config.genesis_hash.is_some() {
            genesis.genesis_hash.clone_from(&self.config.genesis_hash);
        }
        if !self.config.peers.is_empty() && genesis.genesis_validators.is_empty() {
            return Err(NodeError::InvalidConfiguration {
                node_type: format!("{}", self.config.mode),
                reason: "a node with peers needs the network's genesis_validators".to_string(),
            });
        }

        let wallet = load_or_generate_operator_wallet(self.config.key_file.as_ref())?;
        let owner = wallet.address();
        let signing_key = wallet.ed25519_keypair().ok_or_else(|| NodeError::InitializationFailed {
            subsystem: "operator-key".to_string(),
            reason: "the operator keystore must hold an ed25519 key".to_string(),
        })?;

        set_aside_excluded_state(&self.config.data_dir)?;
        let mut engine = crate::engine::NodeEngine::open_from_genesis(
            self.config.data_dir.clone(),
            owner,
            aevor_core::privacy::PrivacyLevel::Public,
            aevor_core::consensus::SecurityLevel::Minimal,
            &genesis,
            &consensus,
        )
        .map_err(|e| NodeError::InitializationFailed {
            subsystem: "engine".to_string(),
            reason: e.to_string(),
        })?;

        engine.keep_history_for(self.config.history_days)?;

        // The engine's constructor derives a placeholder key from `owner`,
        // which is public. Install the operator's real key before the node
        // can sign anything.
        engine.set_attestation_key(signing_key.clone());
        let mut tee = self.config.tee.clone();
        if production_tee {
            tee.require_hardware(&self.config.network).map_err(|reason| NodeError::InvalidConfiguration {
                node_type: "[tee]".to_string(),
                reason,
            })?;
        }
        let invalid = |what: &str, reason: String| NodeError::InvalidConfiguration { node_type: what.to_string(), reason };
        match (&self.config.subnet, self.config.network == "enterprise") {
            (None, false) => {}
            (Some(_), false) => {
                let reason = format!("a subnet needs network = \"enterprise\", not \"{}\"", self.config.network);
                return Err(invalid("[subnet]", reason));
            }
            (None, true) => {
                let reason = "network = \"enterprise\" needs a [subnet] section with its name, members and fees".to_string();
                return Err(invalid("[subnet]", reason));
            }
            (Some(subnet), true) => {
                let rules = aevor_client::rules::SubnetRules::from_config(subnet).map_err(|reason| invalid("[subnet]", reason))?;
                if !engine.begin_subnet((subnet.subnet_id.clone(), subnet.name.clone()), rules) {
                    tracing::warn!("[subnet] differs from what this subnet began with and is not used; its validators change it with `aevor network propose`");
                }
            }
        }
        engine.set_execute_again(tee.execute_again);
        if !engine.begin_accepting(tee.accepted().map_err(|reason| invalid("[tee]", reason))?) {
            tracing::warn!("[tee] differs from what this network began with and is not used; its validators change it with `aevor network propose`");
        }
        engine.check_permitted_platforms()?;
        let known = genesis.genesis_hash.as_deref().map(str::to_lowercase);
        if known.as_ref().is_some_and(|known| *known != hex::encode(engine.genesis_hash().0)) {
            return Err(NodeError::InvalidConfiguration {
                node_type: "genesis_hash".to_string(),
                reason: format!(
                    "this configuration begins another network: its genesis is {}, not the one expected",
                    hex::encode(engine.genesis_hash().0)
                ),
            });
        }
        engine.set_waiting_limit(self.config.waiting_transactions);
        let registered = engine.registered_platform();
        if engine.attests_with_hardware() && aevor_tee::evidence::detect_platform() != Some(registered) {
            return Err(NodeError::InvalidConfiguration {
                node_type: format!("{}", self.config.mode),
                reason: format!("this validator is registered on {}, and this machine does not have it", registered.name()),
            });
        }
        if engine.attests_with_hardware() && !engine.accepts_code_on(registered) {
            return Err(NodeError::InvalidConfiguration {
                node_type: format!("{}", self.config.mode),
                reason: format!("this validator is registered on {}, for which this network accepts no code yet ([tee] accepted_code)", registered.name()),
            });
        }
        tracing::info!(platform = registered.name(), "lanes are attested by the registered TEE");

        // The state names the validators. A node that is none of them follows.
        let mut trusted: Vec<[u8; 32]> = vec![signing_key.public_key_bytes()];
        if self.config.gossip_addr.is_some() {
            let invalid = |reason: String| NodeError::InvalidConfiguration {
                node_type: format!("{}", self.config.mode),
                reason,
            };
            let parse = |listed: &[String]| -> NodeResult<Vec<[u8; 32]>> {
                let mut keys = Vec::with_capacity(listed.len());
                for key in listed {
                    let parsed = crate::engine::NodeEngine::parse_genesis_validator_key(key)
                        .and_then(|k| <[u8; 32]>::try_from(k.bytes.as_slice()).ok())
                        .ok_or_else(|| invalid(format!("validator key '{key}' must be ed25519 to run rounds")))?;
                    if !keys.contains(&parsed) {
                        keys.push(parsed);
                    }
                }
                Ok(keys)
            };
            let first = parse(&genesis.genesis_validators)?;
            {
                let set = &first;
                let mut on_platform = std::collections::BTreeMap::<&str, usize>::new();
                for platform in set.iter().filter_map(|key| engine.declared_platform(key)) {
                    *on_platform.entry(platform.name()).or_default() += 1;
                }
                // Validators of a platform check each other (§17.245).
                let least = consensus.min_validators_per_platform.max(1);
                if let (true, Some((name, n))) = (set.len() > 1, on_platform.iter().find(|(_, n)| **n < least)) {
                    return Err(invalid(format!(
"{n} validators are declared on {name}, but a TEE platform needs {least} on this network, because its validators check each other's lanes"
                    )));
                }
                if set.len() > consensus.max_validators {
                    return Err(invalid(format!(
                        "{} validators, but this network allows {}",
                        set.len(),
                        consensus.max_validators
                    )));
                }
            }
            // The first validators have no address in the state yet.
            let me = signing_key.public_key_bytes();
            if engine.height() == 0 && first.contains(&me) && self.config.peers.len() + 1 < first.len() {
                return Err(invalid(format!(
                    "{} validators need {} peers, {} configured",
                    first.len(),
                    first.len() - 1,
                    self.config.peers.len()
                )));
            }
            if !first.is_empty() && !first.contains(&me) && self.config.peers.is_empty() {
                return Err(invalid("this node is not one of the first validators and needs peers to follow".to_string()));
            }
            trusted.extend(parse(&self.config.followers)?);
        }
        // Only transactions signed for this network are admitted.
        if self.config.subnet.is_some() {
            engine.set_chain_id(engine.subnet_chain_id());
            tracing::info!(chain_id = engine.subnet_chain_id().0, "clients reach this subnet with --network <chain id>");
        } else {
            engine.set_chain_id(aevor_core::primitives::ChainId::for_network(&self.config.network).ok_or_else(|| {
                NodeError::InvalidConfiguration {
                    node_type: "network".to_string(),
                    reason: format!("no chain ID for network '{}'", self.config.network),
                }
            })?);
        }
        let me = signing_key.public_key_bytes();
        let votes = engine.seats().now.is_empty() || engine.seats().now.iter().any(|seat| seat.key == me);
        if votes
            && self.config.gossip_addr.is_some()
            && !engine.attests_with_hardware()
            && !engine.platform_is_permitted(aevor_core::tee::TeePlatform::Simulation)
        {
            return Err(NodeError::InvalidConfiguration {
                node_type: format!("{}", self.config.mode),
                reason: format!(
                    "validators on '{}' must be registered on a hardware TEE listed in [tee] accepted_code; the software TEE is for testnet",
                    self.config.network
                ),
            });
        }
        if votes && self.config.gossip_addr.is_some() && !engine.attests_with_hardware() && !engine.accepts_this_release() {
            return Err(NodeError::InvalidConfiguration {
                node_type: format!("{}", self.config.mode),
                reason: format!(
                    "this network does not accept lanes of this release yet; its validators first have to approve a change of [tee] that lists 'simulation:{}'",
                    hex::encode(aevor_client::lane::software_measurement())
                ),
            });
        }
        if !self.config.peers.is_empty() {
            engine.set_networked();
        }
        if self.config.gossip_addr.is_some() {
            engine.know_the_list();
        }

        let listen_addr: std::net::SocketAddr =
            self.config.listen_addr.parse().map_err(|e| NodeError::InvalidConfiguration {
                node_type: format!("{}", self.config.mode),
                reason: format!("listen_addr '{}' is not a valid host:port address: {e}", self.config.listen_addr),
            })?;
        engine.save()?;
        let engine = std::sync::Arc::new(std::sync::RwLock::new(engine));
        // Real, opt-in TLS (§17.163) — the identity is loaded from, or
        // generated fresh and persisted to, `data_dir` so a restarted node
        // keeps presenting the SAME fingerprint. Without this, every
        // restart would silently break every client that had pinned the
        // previous one — the whole point of fingerprint pinning depends on
        // the fingerprint being stable across the node's real lifetime,
        // not just within one process run.
        let (server, tls_fingerprint) = if self.config.tls {
            let cert_path = self.config.data_dir.join("tls-cert.der");
            let key_path = self.config.data_dir.join("tls-key.der");
            let identity = crate::tls::SelfSignedIdentity::load_or_generate(&cert_path, &key_path)
                .map_err(|e| NodeError::InitializationFailed {
                    subsystem: "tls".to_string(),
                    reason: e,
                })?;
            let server = crate::server::NodeServer::bind_tls(engine.clone(), listen_addr, &identity)
                .map_err(|e| NodeError::InitializationFailed {
                    subsystem: "rpc-server".to_string(),
                    reason: e.to_string(),
                })?;
            (server, Some(identity.fingerprint))
        } else {
            let server = crate::server::NodeServer::bind(engine.clone(), listen_addr)
                .map_err(|e| NodeError::InitializationFailed {
                    subsystem: "rpc-server".to_string(),
                    reason: e.to_string(),
                })?;
            (server, None)
        };

        // Real peer-to-peer sync (§17.154) — only when both a gossip
        // address is configured — a peer LIST may legitimately be empty
        // (§17.204/WU-25): `RoundConfig::expected_lanes` is
        // `peer_addrs.len() + 1`, so a genuine solo validator with zero
        // configured peers gets `expected_lanes == 1`, which its own
        // single lane immediately satisfies — no waiting, no quorum
        // question, correct for N=1 by the same formula that already
        // handles N>1 correctly. The previous, stricter gate
        // (`!peers.is_empty()`) meant a node run with no peers configured
        // — the ordinary way to test or run a single-validator chain —
        // never called `run_continuous` at all: not a quorum bug, not a
        // staking issue, nothing ever attempted a round in the first
        // place. Confirmed this was the actual cause of a deployed
        // transaction's `included_at_height` staying `null` forever, by
        // direct trace: the default config leaves `gossip_addr` at `None`,
        // so a plain `aevor-node` invocation with no explicit peer/gossip
        // setup never enters this branch either way, gate or no gate —
        // an operator must still explicitly configure `gossip_addr` (even
        // for solo use) to opt this node into producing rounds at all,
        // which remains a deliberate, sensible bar: a pure query/light
        // node should not spontaneously start producing blocks.
        #[allow(clippy::single_match_else)] // both cases are long
        let sync = match &self.config.gossip_addr {
            Some(gossip_addr) => {
                let bind_addr: std::net::SocketAddr =
                    gossip_addr.parse().map_err(|e| NodeError::InvalidConfiguration {
                        node_type: format!("{}", self.config.mode),
                        reason: format!("gossip_addr '{gossip_addr}' is not a valid host:port address: {e}"),
                    })?;
                let peer_addrs: Vec<std::net::SocketAddr> = self
                    .config
                    .peers
                    .iter()
                    .map(|p| {
                        p.parse().map_err(|e| NodeError::InvalidConfiguration {
                            node_type: format!("{}", self.config.mode),
                            reason: format!("peer '{p}' is not a valid host:port address: {e}"),
                        })
                    })
                    .collect::<NodeResult<_>>()?;
                let identity = {
                    let engine = engine.read().unwrap_or_else(std::sync::PoisonError::into_inner);
                    let mut hasher = aevor_crypto::hash::Blake3Hasher::new();
                    hasher.update(self.config.network.as_bytes());
                    hasher.update(&engine.genesis_hash().0);
                    hasher.finalize().0 .0
                };
                let network = crate::network::ValidatorNetwork::bind_secure(
                    bind_addr,
                    peer_addrs.clone(),
                    signing_key.clone(),
                    &trusted,
                    identity,
                )
                    .map_err(|e| NodeError::InitializationFailed {
                        subsystem: "gossip".to_string(),
                        reason: e.to_string(),
                    })?;
                // Lane id derived from the operator's own address — real,
                // deterministic, but NOT collision-proof against another
                // validator whose address happens to hash to the same
                // value (§17.154's own doc: proper lane-id coordination
                // across a real validator set is a further increment, not
                // attempted here). Round timing (2s interval, 100ms poll,
                // 50 max polls) is likewise a first, reasonable default,
                // not yet operator-configurable.
                let lane_id = u32::from_le_bytes([owner.0[0], owner.0[1], owner.0[2], owner.0[3]]) % 1000;
                let round_cfg = crate::network::RoundConfig {
                    lane_id,
                    producer: signing_key.clone(),
                    expected_lanes: peer_addrs.len() + 1,
                    poll: std::time::Duration::from_millis(100),
                    max_polls: 50,
                };
                Some(network.run_continuous(
                    engine.clone(),
                    round_cfg,
                    crate::network::RoundTiming::live(std::time::Duration::from_secs(1)),
                    Some(self.config.data_dir.join(CONSENSUS_DIR)),
                ))
            }
            None => {
                tracing::warn!(
                    "no gossip_addr is set: this node makes no blocks and follows no network. \
                     Transactions sent to it wait and never run. A node on its own needs one too"
                );
                None
            }
        };

        self.state = OrchestratorState::Running;
        let tee_platforms = aevor_tee::evidence::detect_platform().into_iter().collect();
        Ok(NodeHandle {
            peer_id: NodeId::from_hash(aevor_core::primitives::Hash256(owner.0)),
            network_id: self.config.network.clone(),
            mode: self.config.mode,
            tee_platforms,
            engine: Some(engine),
            server: Some(server),
            sync,
            tls_fingerprint,
        })
    }
    pub fn state(&self) -> OrchestratorState { self.state }
    pub fn config(&self) -> &OrchestratorConfig { &self.config }
}

/// Directory of the round journal, inside the data directory.
const CONSENSUS_DIR: &str = "consensus";

/// If the network left this node's transactions out of a round, move its state
/// aside so it is rebuilt from the other validators' decided rounds. Nothing is
/// deleted.
fn set_aside_excluded_state(data_dir: &std::path::Path) -> NodeResult<()> {
    let marker = data_dir.join(CONSENSUS_DIR).join(crate::network::RESYNC_MARKER);
    if !marker.exists() {
        return Ok(());
    }
    // Never from under a node that is still running.
    let _claim = crate::engine::lock_folder(data_dir)?;
    let fail = |e: std::io::Error| NodeError::InitializationFailed {
        subsystem: "resync".to_string(),
        reason: format!("cannot move the old state aside: {e}"),
    };
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let aside = data_dir.join(format!("set-aside-{stamp}"));
    std::fs::create_dir_all(&aside).map_err(fail)?;
    for entry in std::fs::read_dir(data_dir).map_err(fail)? {
        let entry = entry.map_err(fail)?;
        let name = entry.file_name();
        // Only what belongs to the state moves. Keys, certificates and whatever
        // else the operator keeps here stay where they are.
        let keep = name != CONSENSUS_DIR && name != "history" && !name.to_string_lossy().starts_with("state.log");
        if !keep {
            std::fs::rename(entry.path(), aside.join(name)).map_err(fail)?;
        }
    }
    crate::network::keep_signatures(&aside.join(CONSENSUS_DIR), &data_dir.join(CONSENSUS_DIR)).map_err(fail)?;
    tracing::warn!(moved_to = %aside.display(), "rebuilding this node's state from the other validators");
    Ok(())
}

/// Resolve real genesis/consensus configuration for a named network —
/// bridging to `aevor_config::defaults`, previously unconsumed by anything
/// in `node/`. `enterprise` here means an enterprise-subnet default; any
/// other name is a real, honest configuration error, not a silent
/// fallback.
///
/// # Errors
/// Returns `NodeError::InvalidConfiguration` if `network` doesn't match one
/// of the recognized names.
fn network_defaults(
    network: &str,
) -> NodeResult<(aevor_config::network::GenesisConfig, aevor_config::consensus::ConsensusConfig, bool)> {
    let cfg = match network {
        "mainnet" => aevor_config::defaults::mainnet_defaults(),
        "testnet" => aevor_config::defaults::testnet_defaults(),
        "devnet" => aevor_config::defaults::devnet_defaults(),
        "enterprise" => aevor_config::defaults::enterprise_subnet_defaults(),
        other => {
            return Err(NodeError::InvalidConfiguration {
                node_type: "network".to_string(),
                reason: format!("unrecognized network '{other}' — expected mainnet, testnet, devnet, or enterprise"),
            })
        }
    };
    Ok((cfg.network.genesis, cfg.consensus, cfg.tee.attestation.require_production))
}

/// Load (or, if absent, generate and persist) the operator's identity
/// keystore — the same real, passphrase-encrypted format
/// `aevor-cli`'s `keys`/`validator` commands already use, via
/// `aevor_wallet::Keystore`, not a separate format invented for `node`
/// itself.
///
/// # Errors
/// Returns `NodeError::InitializationFailed` if the passphrase environment
/// variable is unset, or the keystore cannot be read, decrypted, or written.
fn load_or_generate_operator_wallet(
    key_file: Option<&std::path::PathBuf>,
) -> NodeResult<aevor_wallet::Wallet> {
    let Some(path) = key_file else {
        return aevor_wallet::Wallet::generate().map_err(|e| NodeError::InitializationFailed {
            subsystem: "operator-key".to_string(),
            reason: e.to_string(),
        });
    };
    let pass = std::env::var("AEVOR_KEYSTORE_PASSPHRASE").map_err(|_| NodeError::InitializationFailed {
        subsystem: "operator-key".to_string(),
        reason: "AEVOR_KEYSTORE_PASSPHRASE is not set (passing a passphrase as an argument would expose it in the process list)".to_string(),
    })?;
    if path.exists() {
        aevor_wallet::Keystore::load(&pass, path).map_err(|e| NodeError::InitializationFailed {
            subsystem: "operator-key".to_string(),
            reason: format!("failed to load keystore '{}': {e}", path.display()),
        })
    } else {
        let wallet = aevor_wallet::Wallet::generate().map_err(|e| NodeError::InitializationFailed {
            subsystem: "operator-key".to_string(),
            reason: e.to_string(),
        })?;
        aevor_wallet::Keystore::save(&wallet, &pass, path).map_err(|e| NodeError::InitializationFailed {
            subsystem: "operator-key".to_string(),
            reason: format!("failed to write new keystore to '{}': {e}", path.display()),
        })?;
        Ok(wallet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_running_node_does_not_sign_with_a_key_derived_from_its_public_address() {
        let handle = NodeOrchestrator::new(unique_config("testnet", "real-key")).unwrap().start().unwrap();
        let address = handle.peer_id().0 .0;
        let engine = handle.engine().unwrap().read().unwrap();
        let guessable = aevor_crypto::signatures::Ed25519KeyPair::from_seed(address).public_key_bytes();
        assert_ne!(engine.attestation_public_key(), guessable, "anyone could forge this node's signature");
        assert_eq!(engine.attestation_address().0, address, "the signing key must be the operator's own");
    }
    use crate::config::NodeConfig;
    use aevor_core::primitives::{Address, Amount};

    fn config(network: &str) -> OrchestratorConfig {
        OrchestratorConfig {
            mode: NodeMode::Full,
            data_dir: {
                // One per call: a folder belongs to one running node.
                static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
                let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let dir = std::env::temp_dir().join(format!("aevor-orch-config-{}-{n}", std::process::id()));
                let _ = std::fs::remove_dir_all(&dir);
                dir
            },
            network: network.into(),
            key_file: None,
            listen_addr: "127.0.0.1:0".to_string(),
            gossip_addr: None,
            peers: Vec::new(),
            tls: false,
            genesis_validators: Vec::new(), genesis_allocations: Vec::new(), subnet: None, followers: Vec::new(), genesis_hash: None, waiting_transactions: 20_000, history_days: None, tee: crate::config::TeePolicy::default(),
        }
    }

    #[test]
    fn node_mode_display() {
        assert_eq!(NodeMode::Full.to_string(), "full");
        assert_eq!(NodeMode::Validator.to_string(), "validator");
        assert_eq!(NodeMode::Archive.to_string(), "archive");
        assert_eq!(NodeMode::Light.to_string(), "light");
    }

    #[test]
    fn orchestrator_new_rejects_empty_network() {
        let err = NodeOrchestrator::new(config("")).unwrap_err();
        assert!(err.to_string().contains("network"));
    }

    #[test]
    fn orchestrator_new_accepts_valid_config() {
        let orch = NodeOrchestrator::new(config("testnet")).unwrap();
        assert_eq!(orch.state(), OrchestratorState::Initializing);
    }

    #[test]
    fn orchestrator_start_returns_handle() {
        let orch = NodeOrchestrator::new(config("testnet")).unwrap();
        let handle = orch.start().unwrap();
        assert_eq!(handle.network_id(), "testnet");
        assert_eq!(*handle.mode(), NodeMode::Full);
    }

    #[test]
    fn orchestrator_config_from_node_config() {
        let node_cfg = NodeConfig { data_dir: "/tmp".into(), network: "mainnet".into(), log_level: "info".into(), listen_addr: "127.0.0.1:0".into(), gossip_addr: None, peers: Vec::new(), tls: false, genesis_validators: Vec::new(), genesis_allocations: Vec::new(), subnet: None, followers: Vec::new(), genesis_hash: None, waiting_transactions: 20_000, history_days: None, tee: crate::config::TeePolicy::default() };
        let orch_cfg = OrchestratorConfig::from_node_config(node_cfg, NodeMode::Archive).unwrap();
        assert_eq!(orch_cfg.network, "mainnet");
        assert_eq!(orch_cfg.mode, NodeMode::Archive);
    }

    #[test]
    fn node_handle_shutdown_succeeds() {
        let orch = NodeOrchestrator::new(config("testnet")).unwrap();
        let handle = orch.start().unwrap();
        assert!(handle.shutdown().is_ok());
    }

    #[test]
    fn shutdown_genuinely_stops_the_server_not_just_returns_ok() {
        // §17.153: prove the accept loop actually exited, not merely that
        // shutdown()'s Result is Ok (which the old, fake shutdown also
        // trivially satisfied). The real signal: a connection attempt to
        // the same address must fail once the listener has genuinely been
        // released, not just "the flag was set somewhere."
        let handle = NodeOrchestrator::new(unique_config("testnet", "shutdown-proof")).unwrap().start().unwrap();
        let addr = handle.bound_addr().unwrap();

        // Confirm it's genuinely answerable before shutdown.
        assert!(std::net::TcpStream::connect(addr).is_ok(), "the server must be reachable before shutdown");

        handle.shutdown().unwrap();

        // shutdown() joins the thread before returning, so by this point
        // the listener has genuinely been dropped — no retry/sleep needed.
        let result = std::net::TcpStream::connect(addr);
        assert!(result.is_err(), "a connection attempt after shutdown must fail — the accept loop and its listener must genuinely be gone, not just flagged");
    }

    // ===== §17.152 — the real genesis/node-start binding =====

    fn unique_config(network: &str, tag: &str) -> OrchestratorConfig {
        OrchestratorConfig {
            mode: NodeMode::Full,
            data_dir: std::env::temp_dir().join(format!("aevor-orch-{tag}-{}", std::process::id())),
            network: network.into(),
            key_file: None,
            listen_addr: "127.0.0.1:0".to_string(),
            gossip_addr: None,
            peers: Vec::new(),
            tls: false,
            genesis_validators: Vec::new(), genesis_allocations: Vec::new(), subnet: None, followers: Vec::new(), genesis_hash: None, waiting_transactions: 20_000, history_days: None, tee: crate::config::TeePolicy::default(),
        }
    }

    #[test]
    fn start_binds_a_real_rpc_server_with_a_genuine_bound_address() {
        let handle = NodeOrchestrator::new(unique_config("testnet", "bind")).unwrap().start().unwrap();
        let addr = handle.bound_addr().expect("a genuine start() must report a real bound address");
        assert_eq!(addr.ip().to_string(), "127.0.0.1");
        assert_ne!(addr.port(), 0, "port 0 in the config means 'let the OS choose' — the REPORTED address must have the OS's real chosen port, not the literal 0");
    }

    #[test]
    fn only_testnet_takes_the_software_tee() {
        let subnet = aevor_config::deployment::SubnetDeploymentConfig {
            subnet_id: "own".into(),
            name: "Own".into(),
            permissioned: true,
            permitted_participants: Vec::new(),
            fees_enabled: false,
            fee_policy: None,
            commit_for_heights: 0,
            enforced_privacy_level: None,
        };
        let start = |network: &str, permitted: &[&str]| {
            let mut cfg = unique_config(network, &format!("tee-rule-{network}-{}", permitted.len()));
            cfg.gossip_addr = Some("127.0.0.1:0".to_string());
            cfg.subnet = (network == "enterprise").then(|| subnet.clone());
            cfg.tee.permitted_platforms = permitted.iter().map(ToString::to_string).collect();
            NodeOrchestrator::new(cfg).unwrap().start()
        };
        for network in ["mainnet", "devnet", "enterprise"] {
            let error = start(network, &[]).unwrap_err().to_string();
            assert!(error.contains("registered on a hardware TEE"), "{error}");
            assert!(start(network, &["simulation"]).unwrap_err().to_string().contains("for testnet"));
        }
        start("testnet", &[]).unwrap().shutdown().unwrap();
    }

    #[test]
    fn rebuilding_the_state_leaves_keys_and_other_files_in_place() {
        let dir = unique_config("testnet", "aside").data_dir;
        let consensus = dir.join(CONSENSUS_DIR);
        std::fs::create_dir_all(&consensus).unwrap();
        std::fs::write(consensus.join(crate::network::RESYNC_MARKER), "why").unwrap();
        std::fs::create_dir_all(dir.join("history")).unwrap();
        let stay = ["tls-key.der", "tls-cert.der", "operator.key", "node.toml"];
        for name in stay.iter().chain(&["state.log", "state.log.1"]) {
            std::fs::write(dir.join(name), name).unwrap();
        }
        set_aside_excluded_state(&dir).unwrap();
        for name in stay {
            assert_eq!(std::fs::read_to_string(dir.join(name)).unwrap(), name);
        }
        assert!(!dir.join("history").exists(), "it belongs to the state");
        assert!(!dir.join("state.log").exists() && !dir.join("state.log.1").exists());
        // Moved, not deleted; and done once.
        let aside = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path());
        let aside: Vec<_> = aside.filter(|p| p.join("state.log.1").exists()).collect();
        assert_eq!(aside.len(), 1);
        assert!(!consensus.join(crate::network::RESYNC_MARKER).exists());
    }

    #[test]
    fn a_node_whose_lists_differ_from_the_known_genesis_does_not_start() {
        let start = |tag: &str, amount: u64, known: Option<String>| {
            let mut cfg = unique_config("testnet", tag);
            cfg.genesis_allocations = vec![aevor_config::network::GenesisAllocation {
                address: hex::encode([5; 32]),
                amount_nano: amount,
            }];
            cfg.genesis_hash = known;
            NodeOrchestrator::new(cfg).unwrap().start()
        };
        let genesis = |handle: &NodeHandle| hex::encode(handle.engine().unwrap().read().unwrap().genesis_hash().0);
        let first = start("genesis-1", 1_000, None).unwrap();
        let known = genesis(&first);
        let same = start("genesis-2", 1_000, Some(known.to_uppercase())).unwrap();
        assert_eq!(genesis(&same), known);
        let error = start("genesis-3", 1_001, Some(known)).err().map(|e| e.to_string());
        assert!(error.is_some_and(|e| e.contains("another network")));
    }

    #[test]
    fn nodes_with_other_tee_settings_are_of_another_network() {
        let start = |tag: &str, code: &[&str]| {
            let mut cfg = unique_config("testnet", tag);
            cfg.tee.accepted_code = code.iter().map(ToString::to_string).collect();
            // Without these the operator, another one each time, holds all money.
            cfg.genesis_allocations =
                vec![aevor_config::network::GenesisAllocation { address: hex::encode([5; 32]), amount_nano: 1_000 }];
            NodeOrchestrator::new(cfg).unwrap().start().unwrap()
        };
        let genesis = |handle: &NodeHandle| handle.engine().unwrap().read().unwrap().genesis_hash();
        let one = genesis(&start("tee-1", &["amd-sev:0a"]));
        assert_eq!(one, genesis(&start("tee-2", &["amd-sev:0a"])));
        assert_ne!(one, genesis(&start("tee-3", &["amd-sev:0b"])));
        assert_ne!(one, genesis(&start("tee-4", &[])));
    }

    #[test]
    fn a_subnet_has_members_fees_and_a_chain_of_its_own() {
        use aevor_core::primitives::{ChainId, Nonce};
        use aevor_core::transaction::{Transaction, TransactionType};
        use aevor_crypto::agility::Signer;
        let key = |seed: u8| aevor_crypto::signatures::Ed25519KeyPair::from_seed([seed; 32]);
        let address = |seed: u8| aevor_crypto::agility::derive_address(&key(seed).public_key_multi());
        let subnet = |fees: bool, members: &[u8]| aevor_config::deployment::SubnetDeploymentConfig {
            subnet_id: "clinic".into(),
            name: "Clinic".into(),
            permissioned: true,
            permitted_participants: members.iter().map(|m| hex::encode(address(*m).0)).collect(),
            fees_enabled: fees,
            fee_policy: None,
            commit_for_heights: 0,
            enforced_privacy_level: None,
        };
        let config = |tag: &str, network: &str, subnet| {
            let mut cfg = unique_config(network, tag);
            cfg.genesis_allocations = [1, 2]
                .map(|n| aevor_config::network::GenesisAllocation { address: hex::encode(address(n).0), amount_nano: 1_000 })
                .to_vec();
            cfg.genesis_validators = vec![hex::encode(key(9).public_key_bytes()) + "@simulation"];
            cfg.subnet = Some(subnet);
            NodeOrchestrator::new(cfg).unwrap().start()
        };
        let node = config("subnet-1", "enterprise", subnet(false, &[1])).unwrap();
        let engine = node.engine().unwrap();
        let mut engine = engine.write().unwrap();
        let chain = engine.subnet_chain_id();
        let pay = |from: u8, chain: ChainId| {
            let mut tx = Transaction::new_simple(key(from).public_key_multi(), Nonce(1), &[], &[], vec![7; 32]);
            (tx.tx_type, tx.value, tx.chain_id) = (TransactionType::Transfer, Amount::from_nano(1_000), chain);
            aevor_crypto::agility::sign_transaction(tx, &key(from))
        };
        assert!(!engine.submit(pay(2, chain)), "it has money but is no member");
        assert!(!engine.submit(pay(1, ChainId(4))), "signed for another network");
        // Without fees, all of the money can be sent.
        assert!(engine.submit(pay(1, chain)));
        let waiting = engine.drain_mempool();
        engine.produce_attested_batch(waiting).unwrap();
        assert_eq!(engine.balance_of(address(1)).0, 0);
        // Nor does a lane take what the waiting list would refuse.
        engine.produce_attested_batch(vec![pay(2, chain)]).unwrap();
        assert_eq!(engine.balance_of(address(2)).0, 1_000);

        // Other members, other fees: another subnet, with another chain.
        let id = |tag: &str, subnet| {
            let node = config(tag, "enterprise", subnet).unwrap();
            let id = node.engine().unwrap().read().unwrap().subnet_chain_id();
            id
        };
        assert_eq!(id("subnet-2", subnet(false, &[1])), chain);
        assert_ne!(id("subnet-3", subnet(false, &[1, 2])), chain);
        assert_ne!(id("subnet-4", subnet(true, &[1])), chain);
        // Refused rather than ignored.
        assert!(config("subnet-5", "testnet", subnet(false, &[1])).is_err());
        let private = aevor_config::deployment::SubnetDeploymentConfig {
            enforced_privacy_level: Some("private".into()),
            ..subnet(false, &[1])
        };
        assert!(config("subnet-6", "enterprise", private).is_err());
        let without = NodeOrchestrator::new(unique_config("enterprise", "subnet-7")).unwrap().start();
        assert!(without.err().is_some_and(|e| e.to_string().contains("[subnet]")));
    }

    #[test]
    fn a_permitted_platform_needs_enough_validators_to_check_each_other() {
        let key = |seed: u8| {
            let key = aevor_crypto::signatures::Ed25519KeyPair::from_seed([seed; 32]);
            hex::encode(key.public_key_bytes())
        };
        let start = |tag: &str, platforms: [&str; 3]| {
            let mut cfg = unique_config("testnet", tag);
            cfg.genesis_validators = platforms.iter().zip(70..).map(|(p, seed)| format!("{}@{p}", key(seed))).collect();
            cfg.tee.permitted_platforms = vec!["simulation".into(), "amd-sev".into()];
            NodeOrchestrator::new(cfg).unwrap().start()
        };
        let error = start("alone", ["simulation", "simulation", "amd-sev"]).err().map(|e| e.to_string());
        assert!(error.is_some_and(|e| e.contains("check each other")));
        // One that nobody has yet is no obstacle.
        start("none", ["simulation"; 3]).unwrap();
    }

    #[test]
    fn start_produces_a_handle_with_a_real_usable_engine() {
        let handle = NodeOrchestrator::new(unique_config("testnet", "engine")).unwrap().start().unwrap();
        let engine_arc = handle.engine().expect("a genuine start() must report a real engine");
        let engine = engine_arc.write().unwrap();
        // A real, queryable NodeEngine, not a placeholder — height starts
        // at genesis (0), matching a freshly-opened engine.
        assert_eq!(engine.height(), 0);
    }

    #[test]
    fn a_configured_genesis_validator_is_genuinely_staked_when_the_node_starts() {
        // §17.204/Part 8.2's own missing piece: this is the configuration
        // surface that lets a solo devnet run have a real, staked
        // validator set at all -- rather than the empty default every
        // network preset otherwise supplies.
        let wallet = aevor_crypto::signatures::Ed25519KeyPair::from_seed([70u8; 32]);
        let pubkey_hex = hex::encode(aevor_crypto::agility::Signer::public_key_multi(&wallet).bytes);
        let validator_addr = aevor_crypto::agility::derive_address(&aevor_crypto::agility::Signer::public_key_multi(&wallet));
        let mut cfg = unique_config("testnet", "genesis-validator-cli");
        cfg.genesis_validators = vec![format!("ed25519:{pubkey_hex}")];
        let handle = NodeOrchestrator::new(cfg).unwrap().start().unwrap();
        let engine_arc = handle.engine().expect("a genuine start() must report a real engine");
        let engine = engine_arc.write().unwrap();
        assert!(
            engine.stake_of(validator_addr) > Amount::ZERO,
            "a configured genesis validator must genuinely end up staked, not merely parsed and discarded"
        );
    }

    #[test]
    fn start_derives_a_real_non_zero_peer_id_from_the_operator_identity() {
        let handle = NodeOrchestrator::new(unique_config("testnet", "peerid")).unwrap().start().unwrap();
        assert_ne!(
            *handle.peer_id(), aevor_core::network::NodeId::from_hash(aevor_core::primitives::Hash256::ZERO),
            "peer_id must come from the real operator identity, not the old hardcoded zero placeholder"
        );
    }

    #[test]
    fn different_networks_produce_genuinely_different_genesis_state() {
        // mainnet_defaults() and devnet_defaults() set genuinely different
        // min_validator_stake (100,000 AVR vs 1 AVR) — proven behaviorally:
        // a small stake that succeeds on devnet must fail on mainnet,
        // confirming the real per-network config was actually consumed,
        // not a fixed default regardless of the name.
        let dev = NodeOrchestrator::new(unique_config("devnet", "net-dev")).unwrap().start().unwrap();
        let main = NodeOrchestrator::new(unique_config("mainnet", "net-main")).unwrap().start().unwrap();
        let small_stake = Amount::from_nano(1_000_000_000); // 1 AVR
        let addr = Address::from_bytes([77u8; 32]);

        {
            let mut dev_engine = dev.engine().unwrap().write().unwrap();
            dev_engine.fund(addr, small_stake);
            assert!(dev_engine.stake(addr, small_stake).is_ok(), "1 AVR must clear devnet's low minimum stake");
        }
        {
            let mut main_engine = main.engine().unwrap().write().unwrap();
            main_engine.fund(addr, small_stake);
            assert!(main_engine.stake(addr, small_stake).is_err(), "1 AVR must NOT clear mainnet's much higher minimum stake");
        }
    }

    #[test]
    fn an_unrecognized_network_name_fails_closed_with_a_clear_error() {
        let result = NodeOrchestrator::new(unique_config("not-a-real-network", "bad-net")).unwrap().start();
        assert!(result.is_err(), "an unrecognized network name must be a real, honest error, not a silent fallback to some default");
    }

    #[test]
    fn no_key_file_generates_a_real_ephemeral_operator_identity() {
        let a = NodeOrchestrator::new(unique_config("testnet", "no-key-a")).unwrap().start().unwrap();
        let b = NodeOrchestrator::new(unique_config("testnet", "no-key-b")).unwrap().start().unwrap();
        assert_ne!(
            a.peer_id(), b.peer_id(),
            "each ephemeral operator identity must be genuinely freshly generated, not a fixed placeholder"
        );
    }

    #[test]
    fn a_nonexistent_key_file_generates_and_persists_a_real_keystore() {
        std::env::set_var("AEVOR_KEYSTORE_PASSPHRASE", "orchestrator-test-passphrase");
        let path = std::env::temp_dir().join(format!("aevor-orch-keystore-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut cfg = unique_config("testnet", "keystore-gen");
        cfg.key_file = Some(path.clone());
        let handle = NodeOrchestrator::new(cfg).unwrap().start().unwrap();
        assert!(path.exists(), "a real keystore file must have been written to disk");
        drop(handle);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn reloading_an_existing_key_file_recovers_the_same_peer_id() {
        std::env::set_var("AEVOR_KEYSTORE_PASSPHRASE", "orchestrator-test-passphrase");
        let path = std::env::temp_dir().join(format!("aevor-orch-keystore-reload-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut cfg1 = unique_config("testnet", "reload-1");
        cfg1.key_file = Some(path.clone());
        let first = NodeOrchestrator::new(cfg1).unwrap().start().unwrap();
        let first_peer_id = *first.peer_id();
        drop(first);

        let mut cfg2 = unique_config("testnet", "reload-2");
        cfg2.key_file = Some(path.clone());
        let second = NodeOrchestrator::new(cfg2).unwrap().start().unwrap();
        assert_eq!(*second.peer_id(), first_peer_id, "reloading the same key file must recover the exact same operator identity");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn an_invalid_listen_addr_fails_closed_with_a_clear_error() {
        let mut cfg = unique_config("testnet", "bad-addr");
        cfg.listen_addr = "not a real address".to_string();
        let result = NodeOrchestrator::new(cfg).unwrap().start();
        assert!(result.is_err());
    }

    #[test]
    fn key_file_from_cli_validator_mode_is_genuinely_threaded_through() {
        // §17.152's other real fix: main.rs's build_orchestrator_config
        // previously discarded --key-file for Validator mode entirely.
        let node_cfg = crate::config::NodeConfig {
            data_dir: std::env::temp_dir().join(format!("aevor-orch-cli-thread-{}", std::process::id())),
            network: "testnet".into(),
            log_level: "info".into(),
            listen_addr: "127.0.0.1:0".into(),
            gossip_addr: None,
            peers: Vec::new(),
            tls: false,
            genesis_validators: Vec::new(), genesis_allocations: Vec::new(), subnet: None, followers: Vec::new(), genesis_hash: None, waiting_transactions: 20_000, history_days: None, tee: crate::config::TeePolicy::default(),
        };
        let key_path = std::path::PathBuf::from("/some/real/path.json");
        let orch_cfg = OrchestratorConfig::from_node_config_with_key(
            node_cfg, NodeMode::Validator, Some(key_path.clone()),
        )
        .unwrap();
        assert_eq!(orch_cfg.key_file, Some(key_path));
    }

    #[test]
    fn two_full_orchestrators_with_gossip_configured_genuinely_converge() {
        // The full, real path: NOT calling network::run_continuous directly
        // (already proven in node::network::tests) but going through
        // NodeOrchestrator::start() exactly as `aevor node start` would —
        // proving the ACTUAL production entry point wires gossip
        // correctly, not just the lower-level function it calls into.
        let base_port = 45_000 + (std::process::id() % 10_000) as u16;
        let gossip_a = format!("127.0.0.1:{base_port}");
        let gossip_b = format!("127.0.0.1:{}", base_port + 1);

        let mut cfg_a = unique_config("testnet", "gossip-a");
        cfg_a.gossip_addr = Some(gossip_a.clone());
        cfg_a.peers = vec![gossip_b.clone()];

        let mut cfg_b = unique_config("testnet", "gossip-b");
        cfg_b.gossip_addr = Some(gossip_b);
        cfg_b.peers = vec![gossip_a];

        // Two operators, each with a keystore, listed as the validator set.
        std::env::set_var("AEVOR_KEYSTORE_PASSPHRASE", "orchestrator-test-passphrase");
        let mut keys = Vec::new();
        for cfg in [&mut cfg_a, &mut cfg_b] {
            std::fs::create_dir_all(&cfg.data_dir).unwrap();
            let path = cfg.data_dir.with_extension("key.json");
            let wallet = aevor_wallet::Wallet::generate().unwrap();
            aevor_wallet::Keystore::save(&wallet, "orchestrator-test-passphrase", &path).unwrap();
            keys.push(hex::encode(wallet.public_key_bytes()));
            cfg.key_file = Some(path);
        }
        cfg_a.genesis_validators = keys.clone();
        cfg_b.genesis_validators = keys;

        let handle_a = NodeOrchestrator::new(cfg_a).unwrap().start().unwrap();
        let handle_b = NodeOrchestrator::new(cfg_b).unwrap().start().unwrap();
        assert!(handle_a.is_syncing(), "a node with gossip_addr and peers configured must report itself as syncing");
        assert!(handle_b.is_syncing());

        // Wait for real rounds over real sockets; a loaded machine is slow.
        let height = |h: &NodeHandle| h.engine().unwrap().read().unwrap().height();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
        while height(&handle_a).min(height(&handle_b)) < 1 && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        std::thread::sleep(std::time::Duration::from_millis(1000));

        let root_a = handle_a.engine().unwrap().write().unwrap().state_root();
        let root_b = handle_b.engine().unwrap().write().unwrap().state_root();
        assert_eq!(root_a, root_b, "two full orchestrators, started exactly as aevor node start would, must converge");
        // Equal roots alone are true of two nodes that never agreed on
        // anything; more than one completed round is not.
        let height_a = handle_a.engine().unwrap().read().unwrap().height();
        let height_b = handle_b.engine().unwrap().read().unwrap().height();
        assert!(height_a.min(height_b) >= 1 && height_a.abs_diff(height_b) <= 1, "{height_a} {height_b}");

        handle_a.shutdown().unwrap();
        handle_b.shutdown().unwrap();
    }

    #[test]
    fn a_node_with_no_gossip_configured_is_not_syncing() {
        let handle = NodeOrchestrator::new(unique_config("testnet", "no-gossip")).unwrap().start().unwrap();
        assert!(!handle.is_syncing(), "a node with no gossip_addr/peers configured must run standalone, exactly as every node in this build has until now");
    }

    #[test]
    fn a_plaintext_orchestrator_reports_no_tls_fingerprint() {
        let handle = NodeOrchestrator::new(unique_config("testnet", "no-tls")).unwrap().start().unwrap();
        assert!(handle.tls_fingerprint().is_none(), "a node started without --tls must report no fingerprint at all, not a placeholder");
    }

    #[test]
    fn a_tls_enabled_orchestrator_actually_serves_tls_over_the_real_bound_address() {
        // The capstone: going through NodeOrchestrator::start() exactly as
        // `aevor-node --tls` would, then connecting with a real,
        // fingerprint-pinned client — not just checking that bind_tls
        // works in isolation (already proven in node::server::tests), but
        // that the config flag genuinely reaches it end to end.
        let mut cfg = unique_config("testnet", "tls-e2e");
        cfg.tls = true;
        let handle = NodeOrchestrator::new(cfg).unwrap().start().unwrap();

        let fingerprint = handle.tls_fingerprint().expect("a --tls node must report a real fingerprint");
        let addr = handle.bound_addr().unwrap();

        let tls_config = aevor_client::tls::pinned_client_config(fingerprint).unwrap();
        let conn = aevor_client::transport::TcpNodeConnection::connect_tls(addr, tls_config);
        let result = conn.validator_status(Address::from_bytes([9u8; 32]));
        assert!(result.is_ok(), "a client pinned to the orchestrator's own reported fingerprint must successfully connect over real TLS: {result:?}");

        handle.shutdown().unwrap();
    }

    #[test]
    fn a_restarted_tls_orchestrator_presents_the_identical_fingerprint() {
        // The actual property persistence exists for: restart the SAME
        // node (same data_dir) and confirm the fingerprint a client
        // already pinned still works — not a fresh, silently-different one.
        let mut cfg = unique_config("testnet", "tls-restart");
        cfg.tls = true;

        let handle_1 = NodeOrchestrator::new(cfg.clone()).unwrap().start().unwrap();
        let fingerprint_1 = handle_1.tls_fingerprint().unwrap();
        handle_1.shutdown().unwrap();

        let handle_2 = NodeOrchestrator::new(cfg).unwrap().start().unwrap();
        let fingerprint_2 = handle_2.tls_fingerprint().unwrap();
        handle_2.shutdown().unwrap();

        assert_eq!(fingerprint_1, fingerprint_2, "restarting a node with the same data_dir must present the identical fingerprint, or every client that pinned it would be silently locked out");
    }
}
