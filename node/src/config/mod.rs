//! Node configuration.
use serde::{Deserialize, Serialize};

pub use aevor_client::rules::TeePolicy;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    pub data_dir: std::path::PathBuf,
    pub network: String,
    pub log_level: String,
    /// Address the node's real TCP RPC server (`node::server::NodeServer`)
    /// binds to (§17.152 — the previously-missing genesis/node-start
    /// binding). A plain `host:port` string, not a scheme-prefixed URL —
    /// matches `SocketAddr`'s own `FromStr` directly.
    #[serde(default = "default_listen_addr")]
    pub listen_addr: String,
    /// Address the node's real peer-to-peer gossip transport
    /// (`aevor_network::gossip::TcpTransport`, via `node::network::
    /// ValidatorNetwork`) binds to (§17.154). `None` (the default) means no
    /// peer-to-peer sync — the node runs standalone, exactly as every node
    /// in this build has until now.
    #[serde(default)]
    pub gossip_addr: Option<String>,
    /// Peers to gossip with, as `host:port` strings — real, live
    /// peer-to-peer sync only activates when this is non-empty AND
    /// `gossip_addr` is configured.
    #[serde(default)]
    pub peers: Vec<String>,
    /// Whether the RPC listener terminates real TLS (§17.163) instead of
    /// plaintext. `false` (the default) preserves every existing
    /// deployment's behavior exactly. The identity (self-signed
    /// certificate + key) is generated once and persisted under
    /// `data_dir` — see `NodeOrchestrator::start`'s own doc — so a
    /// restarted node keeps presenting the same fingerprint clients have
    /// pinned, rather than a new one every time.
    #[serde(default)]
    pub tls: bool,
    /// Genesis validator public keys: 64 hex characters, with or without
    /// `ed25519:` in front. Other kinds of key cannot vote and are refused.
    /// Overrides (rather than merges with) whatever `{network}_defaults()`
    /// would otherwise supply for `GenesisConfig::genesis_validators` when
    /// non-empty — every network preset's own default is genuinely empty
    /// today, which is itself part of why a solo devnet/testnet run had no
    /// real, staked validator set to speak of. `--genesis-validator`
    /// (repeatable) on the CLI populates this before genesis runs; it has
    /// no effect on a restart against an existing data directory, since
    /// genesis logic only ever applies once (`was_genuinely_fresh_at_open`).
    #[serde(default)]
    pub genesis_validators: Vec<String>,
    /// Liquid balances at genesis, `[[genesis_allocations]]` in the config
    /// file. Must be identical on every node of a network.
    #[serde(default)]
    pub genesis_allocations: Vec<aevor_config::network::GenesisAllocation>,
    /// Runs a subnet of its own, with `network = "enterprise"`. Clients reach it with
    /// `--network <chain id>`, which `aevor status node` shows.
    #[serde(default)]
    pub subnet: Option<aevor_config::deployment::SubnetDeploymentConfig>,
    /// Keys of full nodes this node serves, `ed25519:<public key>`. They receive and
    /// replay every round but have no vote. Validators, and those who have registered
    /// to be one, need not be listed.
    #[serde(default)]
    pub followers: Vec<String>,
    /// The genesis the network is known by (hex, `genesis` in `aevor status node`).
    /// With it, a node whose lists or rules differ refuses to start.
    #[serde(default)]
    pub genesis_hash: Option<String>,
    /// How many transactions may wait for a lane at a time.
    #[serde(default = "default_waiting_transactions")]
    pub waiting_transactions: usize,
    /// For how many days this node keeps blocks, results, events and decided rounds, at least
    /// 30; without it, for ever. The state itself and the hashes of all blocks stay in any case.
    #[serde(default)]
    pub history_days: Option<u32>,
    /// See [`TeePolicy`].
    #[serde(default)]
    pub tee: TeePolicy,
}
fn default_waiting_transactions() -> usize {
    20_000
}
fn default_listen_addr() -> String {
    "127.0.0.1:26658".to_string()
}
impl Default for NodeConfig {
    fn default() -> Self {
        let mut data_dir = dirs::home_dir().unwrap_or_default();
        data_dir.push(".aevor");
        data_dir.push("data");
        Self {
            data_dir,
            network: "mainnet".into(),
            log_level: "info".into(),
            listen_addr: default_listen_addr(),
            gossip_addr: None,
            peers: Vec::new(),
            tls: false,
            genesis_validators: Vec::new(),
            genesis_allocations: Vec::new(),
            subnet: None,
            followers: Vec::new(),
            genesis_hash: None,
            waiting_transactions: default_waiting_transactions(),
            history_days: None,
            tee: TeePolicy::default(),
        }
    }
}
impl NodeConfig {
    /// Load a `NodeConfig` from a TOML file at `path`.
    ///
    /// # Errors
    /// Returns `NodeError::InvalidConfiguration` if the file cannot be read or the
    /// TOML is malformed.
    pub fn from_file(path: &std::path::Path) -> crate::NodeResult<Self> {
        let content = std::fs::read_to_string(path).map_err(|e| crate::NodeError::InvalidConfiguration {
            node_type: "node".into(), reason: e.to_string(),
        })?;
        toml::from_str(&content).map_err(|e| crate::NodeError::InvalidConfiguration {
            node_type: "node".into(), reason: e.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine(tag: &str) -> crate::engine::NodeEngine {
        let dir = std::env::temp_dir().join(format!("aevor-tee-policy-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        crate::engine::NodeEngine::open(
            dir,
            aevor_core::primitives::Address::from_bytes([1; 32]),
            aevor_core::privacy::PrivacyLevel::Public,
            aevor_core::consensus::SecurityLevel::Minimal,
        )
        .unwrap()
    }

    #[test]
    fn a_misspelt_name_is_refused_wherever_it_stands() {
        let good = "data_dir = \"/tmp/x\"\nnetwork = \"devnet\"\nlog_level = \"info\"\n";
        assert!(toml::from_str::<NodeConfig>(good).is_ok());
        for bad in [
            "genesis_accounts = []",
            "[[genesis_allocations]]\naddress = \"00\"\namount = 5",
            "[[validator_changes]]\nfrom_height = 5\nvalidators = []",
            "[tee]\naccepted_cod = []",
            "[[tee_changes]]\nfrom_height = 5",
        ] {
            assert!(toml::from_str::<NodeConfig>(&format!("{good}{bad}\n")).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_tee_policy_from_a_config_file_reaches_the_engine() {
        use aevor_core::tee::TeePlatform;
        let policy: TeePolicy = toml::from_str(
            r#"
            accepted_code = ["amd-sev:0a0b"]
            permitted_platforms = ["amd-sev"]
            minimum_versions = ["amd-sev:3"]
            sgx_root_fingerprint = "0707070707070707070707070707070707070707070707070707070707070707"
            "#,
        )
        .unwrap();
        let mut engine = engine("applies");
        assert!(engine.begin_accepting(policy.accepted().unwrap()));
        assert!(engine.accepts_this_release(), "the software TEE of this release stays listed");
        assert!(engine.platform_is_permitted(TeePlatform::AmdSev));
        assert!(!engine.platform_is_permitted(TeePlatform::Simulation));
        assert_eq!(engine.trust_roots().sgx_root_fingerprint, Some([7; 32]));
    }

    #[test]
    fn a_mistaken_tee_policy_is_refused() {
        for (accepted, permitted) in [("abacus:00", "amd-sev"), ("amd-sev", "amd-sev"), ("amd-sev:zz", "amd-sev"), ("amd-sev:", "amd-sev"), ("amd-sev:00", "abacus")] {
            let policy = TeePolicy {
                accepted_code: vec![accepted.to_string()],
                permitted_platforms: vec![permitted.to_string()],
                ..TeePolicy::default()
            };
            assert!(policy.accepted().is_err(), "{accepted} {permitted}");
        }
        for minimum in ["aws-nitro:1", "amd-sev", "amd-sev:x", "abacus:1"] {
            let policy = TeePolicy { minimum_versions: vec![minimum.to_string()], ..TeePolicy::default() };
            assert!(policy.accepted().is_err(), "{minimum}");
        }
        assert!(toml::from_str::<TeePolicy>("accepted_cod = []").is_err(), "a misspelt setting must not pass silently");
    }

    #[test]
    fn node_config_default_network_is_mainnet() {
        let cfg = NodeConfig::default();
        assert_eq!(cfg.network, "mainnet");
        assert_eq!(cfg.log_level, "info");
        assert!(cfg.data_dir.ends_with("data"));
    }
}
