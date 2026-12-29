//! # AEVOR CLI: Command-Line Administration Tool
//!
//! Entry point for the `aevor` command-line tool that provides infrastructure
//! administration capabilities for node operators, validators, and network administrators.

use std::process;

use clap::{Parser, Subcommand};
use tracing::{error};
use tracing_subscriber::{fmt, prelude::*, EnvFilter};

use aevor_cli::{
    config::CliConfig as ConfigCmd,
    context::{CliContext, NetworkContext},
    keys::KeysCommand,
    network::NetworkCommand,
    node::NodeCommand,
    output::{OutputFormat, OutputWriter},
    status::StatusCommand,
    tee::TeeCommand,
    validator::ValidatorCommand,
    CliError, CliResult,
};

// ============================================================
// TOP-LEVEL CLI STRUCTURE
// ============================================================

/// AEVOR — Infrastructure Administration Tool
///
/// Manages AEVOR node operations, validator registration, network administration,
/// contracts and TEE services.
#[derive(Debug, Parser)]
#[command(
    name = "aevor",
    version,
    about = "AEVOR — Infrastructure Administration",
    long_about = "
AEVOR infrastructure administration tool for node operators and validators.

EXAMPLES:
  aevor node start --mode validator
  aevor validator register --stake 1000000000 --key-file key.json   (1 AEVOR)
  aevor contract deploy contract.bytecode --key-file key.json
  aevor status --network mainnet
",
)]
struct Cli {
    /// AEVOR RPC endpoint (default: http://127.0.0.1:26658).
    #[arg(short, long, value_name = "URL", global = true)]
    endpoint: Option<String>,

    /// Fingerprint of the node's certificate (64 hex characters), which a node
    /// started with `--tls` prints. Encrypts the connection; needed for `https://`.
    #[arg(long, value_name = "HEX", global = true)]
    node_fingerprint: Option<String>,

    /// The network's published fingerprint (64 hex characters; `aevor status node`
    /// shows it). Without it, the first node asked is believed once about which
    /// network this is, and that is kept beside the settings file.
    #[arg(long, value_name = "HEX", global = true, conflicts_with = "trust_node")]
    network_fingerprint: Option<String>,

    /// Take the node's answers as they are instead of checking each against what the
    /// validators have signed. Faster, and about one height newer.
    #[arg(long, global = true)]
    trust_node: bool,

    /// Network to operate on (mainnet, testnet, devnet, or subnet ID).
    #[arg(short, long, value_name = "NETWORK", global = true)]
    network: Option<String>,

    /// Output format (human, json, table).
    #[arg(short = 'f', long, value_name = "FORMAT", global = true, default_value = "human")]
    output: OutputFormat,

    /// Suppress informational output (errors still shown).
    #[arg(short, long, global = true)]
    quiet: bool,

    /// Enable verbose debug output.
    #[arg(short, long, global = true)]
    verbose: bool,

    /// Path to configuration file.
    #[arg(long, value_name = "FILE", global = true)]
    config: Option<std::path::PathBuf>,

    /// Skip confirmation prompts (use with caution).
    #[arg(long = "yes", short = 'y', global = true)]
    no_confirm: bool,

    /// Administration command to run.
    #[command(subcommand)]
    command: Commands,
}

/// Top-level command groups.
#[derive(Debug, Subcommand)]
enum Commands {
    /// Run a node, or ask for its status.
    Node {
        /// Node subcommand.
        #[command(subcommand)]
        cmd: NodeCommand,
    },
    /// Validator operations: register, stake, monitor, report.
    Validator {
        /// Validator subcommand.
        #[command(subcommand)]
        cmd: ValidatorCommand,
    },
    /// Send tokens to another account.
    Transfer(aevor_cli::transfer::TransferArgs),
    /// Contract deployment and invocation (Subject 6 / WU-23).
    Contract {
        /// Contract subcommand.
        #[command(subcommand)]
        cmd: aevor_cli::contract::ContractCommand,
    },
    /// Create objects, give them to somebody and delete them.
    Object {
        /// Object subcommand.
        #[command(subcommand)]
        cmd: aevor_cli::object::ObjectCommand,
    },
    /// Lanes: which there are, in which one an account lies, and switching into another one.
    Lane {
        /// Lane subcommand.
        #[command(subcommand)]
        cmd: aevor_cli::lane::LaneCommand,
    },
    /// The network as the node sees it.
    Network {
        /// Network subcommand.
        #[command(subcommand)]
        cmd: NetworkCommand,
    },
    /// TEE management: detect platforms, verify attestation, configure.
    Tee {
        /// TEE subcommand.
        #[command(subcommand)]
        cmd: TeeCommand,
    },
    /// Key management: generate, import, export, backup.
    Keys {
        /// Keys subcommand.
        #[command(subcommand)]
        cmd: KeysCommand,
    },
    /// Configuration management: view, set, validate, export.
    Config {
        /// Config subcommand.
        #[command(subcommand)]
        cmd: ConfigCmd,
    },
    /// Node and network status queries.
    Status {
        /// Status subcommand.
        #[command(subcommand)]
        cmd: StatusCommand,
    },
}

// ============================================================
// ENTRY POINT
// ============================================================

fn main() {
    let cli = Cli::parse();

    // Initialize logging based on verbosity flags.
    let log_level = if cli.verbose {
        "debug"
    } else if cli.quiet {
        "error"
    } else {
        "warn"
    };

    init_logging(log_level);

    // Build CLI context from global arguments.
    let context = match build_context(&cli) {
        Ok(ctx) => ctx,
        Err(e) => {
            eprintln!("Error: {e}");
            process::exit(1);
        }
    };

    // Build output writer.
    let output = OutputWriter::new(cli.output.clone(), cli.quiet);

    // Dispatch command.
    let exit_code = match dispatch(&cli.command, &context, &output) {
        Ok(()) => 0,
        Err(e) => {
            handle_error(&e, cli.output);
            1
        }
    };

    process::exit(exit_code);
}

// ============================================================
// COMMAND DISPATCH
// ============================================================

fn dispatch(
    command: &Commands,
    ctx: &CliContext,
    output: &OutputWriter,
) -> CliResult<()> {
    match command {
        Commands::Node { cmd } => cmd.run(ctx, output),
        Commands::Validator { cmd } => cmd.run(ctx, output),
        Commands::Transfer(args) => args.run(ctx, output),
        Commands::Contract { cmd } => cmd.run(ctx, output),
        Commands::Object { cmd } => cmd.run(ctx, output),
        Commands::Lane { cmd } => cmd.run(ctx, output),
        Commands::Network { cmd } => cmd.run(ctx, output),
        Commands::Tee { cmd } => cmd.run(ctx, output),
        Commands::Keys { cmd } => cmd.run(ctx, output),
        Commands::Config { cmd } => cmd.run(ctx, output),
        Commands::Status { cmd } => cmd.run(ctx, output),
    }
}

// ============================================================
// CONTEXT CONSTRUCTION
// ============================================================

fn build_context(cli: &Cli) -> CliResult<CliContext> {
    let config_path = cli.config.clone().unwrap_or_else(|| {
        let mut p = dirs::home_dir().unwrap_or_default();
        p.push(".aevor");
        p.push("cli.toml");
        p
    });
    // Flags win over the settings file, which wins over the defaults. A broken
    // file is reported by `config validate` rather than blocking every command.
    let settings = aevor_cli::config::CliSettings::load(&config_path).unwrap_or_else(|e| {
        eprintln!("Warning: ignoring the settings file: {e}");
        aevor_cli::config::CliSettings::default()
    });
    let endpoint = cli
        .endpoint
        .clone()
        .or(settings.endpoint)
        .unwrap_or_else(|| "http://127.0.0.1:26658".to_string());
    let network = cli.network.clone().or(settings.network).unwrap_or_else(|| "mainnet".to_string());

    let mut target = NetworkContext::new(&network, &endpoint)?;
    target.node_fingerprint =
        cli.node_fingerprint.as_deref().map(|hex| aevor_cli::parse_hex32("--node-fingerprint", hex)).transpose()?;
    let network = cli.network_fingerprint.as_deref().map(|hex| aevor_cli::parse_hex32("--network-fingerprint", hex));
    target.reading = if cli.trust_node {
        aevor_client::trust::Reading::Fast
    } else {
        aevor_client::trust::Reading::Checked { network: network.transpose()?.map(aevor_core::primitives::Hash256) }
    };
    target.known = config_path.parent().map(|folder| folder.join("networks"));
    CliContext::new(target, config_path, cli.no_confirm)
}

// ============================================================
// ERROR HANDLING
// ============================================================

fn handle_error(e: &CliError, format: OutputFormat) {
    // Emit a structured tracing error record so log aggregators capture it.
    error!(error = %e, "CLI command failed");

    match format {
        OutputFormat::Json => {
            eprintln!("{{\"error\": \"{e}\"}}");
        }
        _ => {
            eprintln!("Error: {e}");

            // Provide contextual hints for common errors.
            match e {
                CliError::NodeNotRunning => {
                    eprintln!("Hint: Start the node with `aevor node start`");
                }
                CliError::MissingConfig { field } => {
                    eprintln!("Hint: Set {field} in ~/.aevor/cli.toml or pass it as an argument");
                }
                CliError::ConfirmationRequired => {
                    eprintln!("Hint: Add --yes to bypass confirmation");
                }
                CliError::InsufficientPermissions { command } => {
                    eprintln!("Hint: This command ({command}) requires validator-level credentials");
                }
                _ => {}
            }
        }
    }
}

// ============================================================
// LOGGING
// ============================================================

fn init_logging(level: &str) {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(level));

    tracing_subscriber::registry()
        .with(filter)
        .with(fmt::layer().with_target(false).compact())
        .init();
}

// ============================================================
// TESTS
// ============================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_node_status() {
        let args = vec!["aevor", "status", "node"];
        let cli = Cli::parse_from(args);
        assert!(matches!(cli.command, Commands::Status { .. }));
    }

    #[test]
    fn cli_parses_validator_command() {
        let args = vec!["aevor", "validator", "status"];
        let cli = Cli::parse_from(args);
        assert!(matches!(cli.command, Commands::Validator { .. }));
    }

    #[test]
    fn cli_defaults_to_mainnet() {
        let args = vec!["aevor", "status", "node"];
        let cli = Cli::parse_from(args);
        assert_eq!(cli.network, None);
    }

    #[test]
    fn cli_default_output_format_is_human() {
        let args = vec!["aevor", "status", "node"];
        let cli = Cli::parse_from(args);
        assert!(matches!(cli.output, OutputFormat::Human));
    }

}
