//! Node configuration.
use serde::{Deserialize, Serialize};

/// The validator set that applies from a height on, for networks whose validators
/// need no stake (`enterprise`). Every node must be given the same changes before
/// that height is reached. Elsewhere validators join and leave on the chain.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ValidatorChange {
    /// The first height the set applies to.
    pub from_height: u64,
    /// The whole set from then on, `ed25519:<public key>`.
    pub validators: Vec<String>,
}

/// Which TEE evidence this network accepts, `[tee]` in the config file. Every
/// node of a network must be given the same values. The defaults accept the
/// software TEE of the same release and no hardware.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct TeePolicy {
    /// Accepted enclave builds, `"<platform>:<measurement hex>[,<hex>]"`.
    pub accepted_code: Vec<String>,
    /// Lowest accepted enclave security version, `"intel-sgx:<number>"` or
    /// `"amd-sev:<number>"`. Other platforms report none: remove an outdated
    /// build from `accepted_code` instead.
    pub minimum_versions: Vec<String>,
    /// Platforms allowed to produce lanes; empty allows every one.
    pub permitted_platforms: Vec<String>,
    /// SHA-256 of the Intel SGX root certificate, hex.
    pub sgx_root_fingerprint: Option<String>,
    /// AMD's signing certificates (ASK), DER in hex, one per processor line.
    pub amd_certificates: Vec<String>,
    /// RISC-V Keystone device public keys, hex, one per machine.
    pub keystone_device_keys: Vec<String>,
    /// ARM initial attestation keys (SEC1 P-256), hex, one per machine.
    pub trustzone_keys: Vec<String>,
    /// Execute every validator's lanes again as an extra check.
    pub execute_again: bool,
}

impl TeePolicy {
    /// Leave out the software TEE, on a network that requires production
    /// attestation. An operator may list it for their own network, but not
    /// for mainnet.
    ///
    /// # Errors
    /// `simulation` is listed for mainnet.
    pub fn require_hardware(&mut self, network: &str) -> crate::NodeResult<()> {
        if self.permitted_platforms.is_empty() {
            self.permitted_platforms =
                ["intel-sgx", "amd-sev", "arm-trustzone", "risc-v-keystone", "aws-nitro"].map(String::from).to_vec();
        } else if network == "mainnet" && self.permitted_platforms.iter().any(|p| p == "simulation") {
            return Err(crate::NodeError::InvalidConfiguration {
                node_type: "[tee]".to_string(),
                reason: "mainnet does not accept the software TEE".to_string(),
            });
        }
        Ok(())
    }

    /// Apply this policy to an engine.
    ///
    /// # Errors
    /// An unknown platform or a value that is not valid hex.
    pub fn apply(&self, engine: &mut crate::engine::NodeEngine) -> crate::NodeResult<()> {
        let invalid = |what: &str| crate::NodeError::InvalidConfiguration {
            node_type: "[tee]".to_string(),
            reason: what.to_string(),
        };
        let platform = |name: &str| {
            crate::engine::NodeEngine::platform_by_name(name).ok_or_else(|| invalid(&format!("unknown platform '{name}'")))
        };
        let bytes = |v: &str| hex::decode(v.trim()).map_err(|_| invalid(&format!("'{v}' is not hex")));
        let key = |v: &String| -> crate::NodeResult<[u8; 32]> {
            bytes(v)?.try_into().map_err(|_| invalid(&format!("'{v}' is not 32 bytes")))
        };
        let mut accepted = Vec::with_capacity(self.accepted_code.len());
        for entry in &self.accepted_code {
            let (name, listed) = entry
                .split_once(':')
                .ok_or_else(|| invalid(&format!("'{entry}' must be '<platform>:<measurement hex>'")))?;
            let measurements = listed.split(',').map(bytes).collect::<crate::NodeResult<Vec<_>>>()?;
            if measurements.iter().any(Vec::is_empty) {
                return Err(invalid(&format!("'{entry}' has an empty measurement")));
            }
            accepted.push(aevor_tee::registry::CodeIdentity::new(platform(name)?, measurements));
        }
        engine.set_accepted_code(accepted);
        for entry in &self.minimum_versions {
            let bad = || invalid(&format!("'{entry}' must be 'intel-sgx:<number>' or 'amd-sev:<number>'"));
            let (name, version) = entry.split_once(':').ok_or_else(bad)?;
            let version = version.trim().parse().map_err(|_| bad())?;
            match platform(name)? {
                p @ (aevor_core::tee::TeePlatform::IntelSgx | aevor_core::tee::TeePlatform::AmdSev) => {
                    engine.require_enclave_version(p, version);
                }
                _ => return Err(bad()),
            }
        }
        engine.set_permitted_platforms(
            self.permitted_platforms.iter().map(|p| platform(p)).collect::<crate::NodeResult<_>>()?,
        );
        engine.set_trust_roots(aevor_tee::evidence::TeeTrustRoots {
            sgx_root_fingerprint: self.sgx_root_fingerprint.as_ref().map(key).transpose()?,
            amd_issuers_der: self.amd_certificates.iter().map(|v| bytes(v)).collect::<crate::NodeResult<_>>()?,
            keystone_device_keys: self.keystone_device_keys.iter().map(key).collect::<crate::NodeResult<_>>()?,
            trustzone_iaks: self.trustzone_keys.iter().map(|v| bytes(v)).collect::<crate::NodeResult<_>>()?,
        });
        engine.set_execute_again(self.execute_again);
        Ok(())
    }
}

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
    /// Genesis validator public keys, in the same
    /// `"ed25519:<64 hex>"`/`"mldsa65:<3904 hex>"`/`"hybrid:<3968 hex>"`/bare-hex
    /// forms `NodeEngine::parse_genesis_validator_key` already accepts.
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
    /// See [`ValidatorChange`]; `[[validator_changes]]`.
    #[serde(default)]
    pub validator_changes: Vec<ValidatorChange>,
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
            validator_changes: Vec::new(),
            followers: Vec::new(),
            genesis_hash: None,
            waiting_transactions: default_waiting_transactions(),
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
            "[[validator_changes]]\nheight = 5\nvalidators = []",
            "[tee]\naccepted_cod = []",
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
        policy.apply(&mut engine).unwrap();
        assert!(engine.platform_is_permitted(TeePlatform::AmdSev));
        assert!(!engine.platform_is_permitted(TeePlatform::Simulation));
        assert_eq!(engine.trust_roots().sgx_root_fingerprint, Some([7; 32]));
    }

    #[test]
    fn a_mistaken_tee_policy_is_refused() {
        let mut engine = engine("mistakes");
        for (accepted, permitted) in [("abacus:00", "amd-sev"), ("amd-sev", "amd-sev"), ("amd-sev:zz", "amd-sev"), ("amd-sev:", "amd-sev"), ("amd-sev:00", "abacus")] {
            let policy = TeePolicy {
                accepted_code: vec![accepted.to_string()],
                permitted_platforms: vec![permitted.to_string()],
                ..TeePolicy::default()
            };
            assert!(policy.apply(&mut engine).is_err(), "{accepted} {permitted}");
        }
        for minimum in ["aws-nitro:1", "amd-sev", "amd-sev:x", "abacus:1"] {
            let policy = TeePolicy { minimum_versions: vec![minimum.to_string()], ..TeePolicy::default() };
            assert!(policy.apply(&mut engine).is_err(), "{minimum}");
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
