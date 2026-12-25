//! # AEVOR Node: Primary Node Process Entry Point
//!
//! This binary launches an AEVOR node in the requested mode (validator, full,
//! archive, or light) and orchestrates all subsystems through their complete
//! lifecycle from initialization to graceful shutdown.

use std::process;

use clap::{Parser, Subcommand};
use tracing::{error, info, warn};
use tracing_subscriber::{fmt, prelude::*, EnvFilter};

use node::{
    config::NodeConfig,
    orchestrator::{NodeOrchestrator, OrchestratorConfig},
    process::{install_signal_handlers, SignalReceiver},
    NodeError, NodeResult,
};

// ============================================================
// CLI ARGUMENT STRUCTURE
// ============================================================

/// AEVOR Node — Revolutionary Blockchain Infrastructure
///
/// Parallel execution with no architectural throughput ceiling: capacity scales
/// with the computational resources committed rather than being capped by
/// sequential execution or single-leader block production. Security rests on TEE
/// attestation (Proof of Uncorruption) rather than probabilistic confirmation,
/// with progressive finality selected per transaction by security level.
///
/// Deliberately no throughput figure is claimed here: representative numbers
/// require measurement on production multi-core hardware, and unmeasured claims
/// have no place in a running binary.
#[derive(Debug, Parser)]
#[command(
    name = "aevor-node",
    version,
    about = "AEVOR Node — Revolutionary Blockchain Infrastructure",
    long_about = None,
)]
struct Cli {
    /// Path to the node configuration file.
    ///
    /// Defaults to ~/.aevor/config.toml if not specified.
    #[arg(short, long, value_name = "FILE", global = true)]
    config: Option<std::path::PathBuf>,

    /// Override the data directory for blockchain state storage.
    #[arg(short, long, value_name = "DIR", global = true)]
    data_dir: Option<std::path::PathBuf>,

    /// The log level (trace, debug, info, warn, error) instead of the one in the
    /// configuration file.
    #[arg(short, long, value_name = "LEVEL", global = true)]
    log_level: Option<String>,

    /// Enable structured JSON logging (for production deployments).
    #[arg(long, global = true)]
    json_logs: bool,

    /// Terminate real TLS on the RPC listener instead of plaintext
    /// (§17.163). The self-signed identity is generated once and persisted
    /// under the data directory, so restarts keep presenting the same
    /// fingerprint — print it via the startup log line and give it to
    /// clients out of band for pinning.
    #[arg(long, global = true)]
    tls: bool,

    /// A genesis validator's public key (repeatable — pass once per
    /// validator): 64 hex characters, with or without `ed25519:`. Overrides the network preset's
    /// own (genuinely empty, for every preset today) `genesis_validators`
    /// default. Only takes effect on a genuinely fresh data directory —
    /// genesis logic never re-runs against an existing one.
    #[arg(long = "genesis-validator", value_name = "KEY", global = true)]
    genesis_validator: Vec<String>,

    /// Node operating mode.
    #[command(subcommand)]
    mode: Option<NodeMode>,
}

/// The TEE a validator insists on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum RequiredTee {
    Auto,
    Sgx,
    Sev,
    Trustzone,
    Keystone,
    Nitro,
}

impl RequiredTee {
    /// Refuse to start on a machine without the required TEE.
    fn check(self, detected: Option<aevor_core::tee::TeePlatform>) -> NodeResult<()> {
        use aevor_core::tee::TeePlatform as P;
        let wanted = match self {
            Self::Auto => return Ok(()),
            Self::Sgx => P::IntelSgx,
            Self::Sev => P::AmdSev,
            Self::Trustzone => P::ArmTrustZone,
            Self::Keystone => P::RiscvKeystone,
            Self::Nitro => P::AwsNitro,
        };
        if detected == Some(wanted) {
            return Ok(());
        }
        Err(NodeError::InvalidConfiguration {
            node_type: "validator".to_string(),
            reason: format!(
                "--tee-platform asks for {}, but this machine has {}",
                wanted.name(),
                detected.map_or("no TEE that was detected", |p| p.name())
            ),
        })
    }
}

/// Node operating modes.
#[derive(Debug, Subcommand)]
enum NodeMode {
    /// Run as a validator node — participates in consensus and provides TEE services.
    ///
    /// Requires a registered validator key and configured TEE platform.
    /// Earns consensus and TEE service rewards.
    Validator {
        /// Path to the validator signing key file.
        #[arg(short, long, value_name = "FILE")]
        key_file: Option<std::path::PathBuf>,

        /// Start only if the machine has this TEE. The platform is always the
        /// detected one; `auto` accepts any, including the software TEE.
        #[arg(long, value_enum, default_value = "auto")]
        tee_platform: RequiredTee,
    },

    /// Run as a full node: follows the chain and answers queries, no vote.
    Full,

    /// The same as `full`. No node discards history.
    Archive,
}

// ============================================================
// ENTRY POINT
// ============================================================

fn main() {
    // Parse command-line arguments first so we can use log-level before anything else.
    let cli = Cli::parse();

    // The file may say how much to log, so it is read first.
    let config = load_config(&cli);
    if let Err(e) = init_logging(log_level(&cli, config.as_ref().ok()), cli.json_logs) {
        eprintln!("Failed to initialize logging: {e}");
        process::exit(1);
    }

    // Print startup banner.
    print_banner();

    // Run the async runtime.
    let exit_code = match config.and_then(|config| run_node(cli, config)) {
        Ok(()) => {
            info!("AEVOR node exited cleanly");
            0
        }
        Err(e) => {
            error!("AEVOR node exited with error: {e}");
            1
        }
    };

    process::exit(exit_code);
}

// ============================================================
// NODE RUNNER
// ============================================================

fn run_node(cli: Cli, config: NodeConfig) -> NodeResult<()> {
    // Build the async runtime.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("aevor-worker")
        .build()
        .map_err(|e| NodeError::InitializationFailed {
            subsystem: "tokio-runtime".into(),
            reason: e.to_string(),
        })?;

    runtime.block_on(async_run_node(cli, config))
}

async fn async_run_node(cli: Cli, node_config: NodeConfig) -> NodeResult<()> {
    if cli.config.is_none() && !default_config_path().exists() {
        warn!(path = %default_config_path().display(), "no configuration file, using defaults");
    }

    // Build orchestrator configuration from CLI + config file.
    let orch_config = build_orchestrator_config(&cli, node_config)?;

    // Install OS signal handlers (SIGTERM, SIGINT).
    let signal_rx = install_signal_handlers().map_err(|e| NodeError::InitializationFailed {
        subsystem: "signal-handler".into(),
        reason: e.to_string(),
    })?;

    // Create and start the node orchestrator.
    info!(
        mode = ?determine_mode(&cli.mode),
        "Starting AEVOR node orchestration"
    );

    let orchestrator = NodeOrchestrator::new(orch_config)?;
    let node_handle = orchestrator.start()?;

    info!("AEVOR node started successfully — all subsystems operational");
    log_node_info(&node_handle);

    // Wait for shutdown signal.
    wait_for_shutdown(signal_rx).await;

    info!("Shutdown signal received — initiating graceful shutdown");
    node_handle.shutdown()?;

    info!("All subsystems stopped cleanly");
    Ok(())
}

// ============================================================
// CONFIGURATION LOADING
// ============================================================

fn load_config(cli: &Cli) -> NodeResult<NodeConfig> {
    use node::config::NodeConfig;

    let config_path = cli
        .config
        .clone()
        .unwrap_or_else(default_config_path);

    if config_path.exists() {
        NodeConfig::from_file(&config_path).map_err(|e| NodeError::InvalidConfiguration {
            node_type: "node".into(),
            reason: format!("Failed to load config from {}: {e}", config_path.display()),
        })
    } else if cli.config.is_some() {
        Err(NodeError::InvalidConfiguration {
            node_type: "node".into(),
            reason: format!("there is no configuration file at {}", config_path.display()),
        })
    } else {
        Ok(NodeConfig::default())
    }
}

fn build_orchestrator_config(
    cli: &Cli,
    mut node_config: NodeConfig,
) -> NodeResult<OrchestratorConfig> {
    // Apply CLI overrides to configuration.
    if let Some(ref data_dir) = cli.data_dir {
        node_config.data_dir = data_dir.clone();
    }
    if cli.tls {
        node_config.tls = true;
    }
    if !cli.genesis_validator.is_empty() {
        node_config.genesis_validators = cli.genesis_validator.clone();
    }

    // Determine node mode from CLI subcommand.
    let mode = determine_mode(&cli.mode);
    // Real, previously discarded (§17.152): a validator's --key-file was
    // parsed by clap but never reached the orchestrator — determine_mode
    // only extracted the enum variant, dropping the key_file field entirely.
    let key_file = match &cli.mode {
        Some(NodeMode::Validator { key_file, tee_platform }) => {
            tee_platform.check(aevor_tee::evidence::detect_platform())?;
            key_file.clone()
        }
        _ => None,
    };

    OrchestratorConfig::from_node_config_with_key(node_config, mode, key_file).map_err(|e| {
        NodeError::InvalidConfiguration {
            node_type: format!("{mode:?}"),
            reason: e.to_string(),
        }
    })
}

fn determine_mode(mode: &Option<NodeMode>) -> node::orchestrator::NodeMode {
    match mode {
        Some(NodeMode::Validator { .. }) => node::orchestrator::NodeMode::Validator,
        Some(NodeMode::Full) => node::orchestrator::NodeMode::Full,
        Some(NodeMode::Archive) => node::orchestrator::NodeMode::Archive,
        None => node::orchestrator::NodeMode::Full, // Default to full node
    }
}

// ============================================================
// SHUTDOWN COORDINATION
// ============================================================

async fn wait_for_shutdown(mut signal_rx: SignalReceiver) {
    let reason = signal_rx.recv().await.unwrap_or_else(|| "channel closed".into());
    info!(reason = %reason, "Shutdown triggered");
}

// ============================================================
// LOGGING INITIALIZATION
// ============================================================

/// The flag, else the configuration file, else `info`.
fn log_level<'a>(cli: &'a Cli, config: Option<&'a NodeConfig>) -> &'a str {
    cli.log_level.as_deref().or(config.map(|config| config.log_level.as_str())).unwrap_or("info")
}

fn init_logging(level: &str, json: bool) -> Result<(), Box<dyn std::error::Error>> {
    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(level));

    if json {
        tracing_subscriber::registry()
            .with(env_filter)
            .with(fmt::layer().json())
            .init();
    } else {
        tracing_subscriber::registry()
            .with(env_filter)
            .with(fmt::layer().with_target(true))
            .init();
    }

    Ok(())
}

// ============================================================
// HELPERS
// ============================================================

fn print_banner() {
    info!("╔══════════════════════════════════════════════════════╗");
    info!("║                        AEVOR                          ║");
    info!("║   Proof of Uncorruption | Dual-DAG | Mixed Privacy   ║");
    info!("╚══════════════════════════════════════════════════════╝");
    info!(version = env!("CARGO_PKG_VERSION"), "AEVOR Node starting");
}

fn log_node_info(handle: &node::orchestrator::NodeHandle) {
    info!(
        peer_id = %handle.peer_id(),
        network = %handle.network_id(),
        mode = %handle.mode(),
        tee_platforms = ?handle.active_tee_platforms(),
        "Node information"
    );
    match handle.tls_fingerprint() {
        Some(fingerprint) => info!(
            fingerprint = %hex::encode(fingerprint),
            "TLS enabled — give this fingerprint to clients out of band for pinning (aevor_client::tls::pinned_client_config)"
        ),
        None => info!("TLS disabled — RPC listener is plaintext"),
    }
}

fn default_config_path() -> std::path::PathBuf {
    let mut path = dirs::home_dir().unwrap_or_else(|| std::path::PathBuf::from("."));
    path.push(".aevor");
    path.push("config.toml");
    path
}

// ============================================================
// TESTS
// ============================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_validator_mode() {
        let args = vec!["aevor-node", "validator", "--tee-platform", "auto"];
        let cli = Cli::parse_from(args);
        assert!(matches!(cli.mode, Some(NodeMode::Validator { .. })));
    }

    #[test]
    fn cli_parses_full_mode() {
        let args = vec!["aevor-node", "full"];
        let cli = Cli::parse_from(args);
        assert!(matches!(cli.mode, Some(NodeMode::Full { .. })));
    }

    #[test]
    fn the_flag_decides_the_log_level_before_the_file() {
        let (plain, flag) = (Cli::parse_from(["aevor-node"]), Cli::parse_from(["aevor-node", "--log-level", "debug"]));
        let file = NodeConfig { log_level: "warn".into(), ..NodeConfig::default() };
        assert_eq!((log_level(&plain, Some(&file)), log_level(&flag, Some(&file)), log_level(&plain, None)), ("warn", "debug", "info"));
        // A file that was named must exist.
        assert!(load_config(&Cli::parse_from(["aevor-node", "--config", "/nowhere/node.toml"])).is_err());
    }

    #[test]
    fn default_mode_is_full_when_omitted() {
        let mode = determine_mode(&None);
        assert!(matches!(mode, node::orchestrator::NodeMode::Full));
    }

    #[test]
    fn default_config_path_ends_with_config_toml() {
        let path = default_config_path();
        assert!(path.to_string_lossy().ends_with("config.toml"));
    }

    #[test]
    fn default_config_path_contains_aevor() {
        let path = default_config_path();
        assert!(path.to_string_lossy().contains(".aevor"));
    }

    #[test]
    fn cli_parses_archive_mode() {
        let args = vec!["aevor-node", "archive"];
        let cli = Cli::parse_from(args);
        assert!(matches!(cli.mode, Some(NodeMode::Archive)));
    }

    #[test]
    fn a_required_tee_must_be_the_one_detected() {
        use aevor_core::tee::TeePlatform as P;
        let cli = Cli::parse_from(["aevor-node", "validator", "--tee-platform", "sev"]);
        let Some(NodeMode::Validator { tee_platform, .. }) = cli.mode else { panic!("validator mode") };
        assert!(tee_platform.check(Some(P::AmdSev)).is_ok());
        assert!(tee_platform.check(Some(P::IntelSgx)).is_err() && tee_platform.check(None).is_err());
        assert!(RequiredTee::Auto.check(None).is_ok());
    }

    #[test]
    fn genesis_validator_flag_is_repeatable_and_threads_into_node_config() {
        let args = vec![
            "aevor-node",
            "--genesis-validator",
            "ed25519:aaaa",
            "--genesis-validator",
            "ed25519:bbbb",
            "full",
        ];
        let cli = Cli::parse_from(args);
        assert_eq!(cli.genesis_validator, vec!["ed25519:aaaa".to_string(), "ed25519:bbbb".to_string()]);
        let node_config = build_orchestrator_config(&cli, NodeConfig::default())
            .expect("building orchestrator config must succeed");
        assert_eq!(
            node_config.genesis_validators,
            vec!["ed25519:aaaa".to_string(), "ed25519:bbbb".to_string()],
            "the CLI flag must genuinely override the empty default, not be silently dropped"
        );
    }

    #[test]
    fn omitting_genesis_validator_leaves_the_network_preset_default_untouched() {
        let args = vec!["aevor-node", "full"];
        let cli = Cli::parse_from(args);
        assert!(cli.genesis_validator.is_empty());
        let node_config = build_orchestrator_config(&cli, NodeConfig::default())
            .expect("building orchestrator config must succeed");
        assert!(
            node_config.genesis_validators.is_empty(),
            "omitting the flag must not fabricate a validator list from nothing"
        );
    }
}
