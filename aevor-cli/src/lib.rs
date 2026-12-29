//! # AEVOR CLI: Infrastructure Administration
//!
//! `aevor-cli` provides command-line administration interfaces for managing AEVOR
//! infrastructure: nodes, validators, accounts, contracts and TEE services.
//!
//! ## Architectural Boundary
//!
//! This crate provides **infrastructure administration** tools:
//! - Starting a node and asking for its status
//! - Validator operations (register, stake, monitor, slash reporting)
//! - Transfers, contracts, blocks and live events
//! - TEE detection and service registration
//!
//! It does **not** provide:
//! - Comprehensive development tooling (contract deployment workflows, test runners)
//! - IDE or editor integration
//! - Application-layer management (smart contract ABI generation, SDK scaffolding)
//! - Organizational management features
//!
//! Those capabilities belong in external ecosystem tools that use `aevor-client`
//! to communicate with infrastructure.
//!
//! ## Command Structure
//!
//! ```text
//! aevor
//! ├── node          Node lifecycle management
//! ├── validator     Validator registration and operations
//! ├── transfer      Send tokens
//! ├── contract      Deploy, upgrade and call contracts
//! ├── object        Create, give and delete objects
//! ├── lane          Which lanes there are, and switching into another one
//! ├── network       The network as the node sees it
//! ├── tee           TEE platform management and attestation
//! ├── keys          Key generation and management
//! ├── config        Configuration management
//! └── status        Node and network status queries
//! ```

#![warn(clippy::all)]
#![warn(clippy::pedantic)]
#![allow(clippy::module_name_repetitions)]
#![allow(clippy::must_use_candidate)]

// ============================================================
// MODULE DECLARATIONS
// ============================================================

/// Node commands: start, status.
pub mod node;

/// Validator commands: register, deregister, stake, unstake, monitor.
pub mod validator;
pub mod contract;
/// Lanes: which there are, where an account lies, and switching.
pub mod lane;
pub mod object;
/// Sending tokens.
pub mod transfer;

/// Network status.
pub mod network;


/// TEE commands: platform detection, attestation verification, configuration.
pub mod tee;

/// Key commands: key generation, import, export, backup.
pub mod keys;

/// Config commands: view, set, validate, export configuration.
pub mod config;

/// Status commands: node status, network status, validator status.
pub mod status;

/// Output formatting: JSON, table, and human-readable output modes.
pub mod output;

/// CLI context: shared state across command invocations.
pub mod context;

/// Argument parsing: clap-based argument definitions for all commands.
pub mod args;

// ============================================================
// PRELUDE
// ============================================================

/// CLI prelude — all essential CLI types.
///
/// ```rust
/// use aevor_cli::prelude::*;
/// ```
pub mod prelude {
    pub use crate::node::{
        NodeCommand, StartArgs,
    };
    pub use crate::validator::{
        ValidatorCommand, RegisterArgs, StakeArgs, UnstakeArgs,
        ValidatorMonitor, SlashReportArgs,
    };
    pub use crate::network::{
        NetworkCommand,
    };
    pub use crate::tee::{
        TeeCommand, DetectArgs, AttestArgs,
        TeeStatusDisplay,
    };
    pub use crate::keys::{
        KeysCommand, GenerateArgs, ImportArgs, ExportArgs,
        KeyInfo,
    };
    pub use crate::output::{
        OutputFormat, TableFormatter, JsonFormatter, HumanFormatter,
        OutputWriter,
    };
    pub use crate::context::{
        CliContext, NetworkContext, AuthContext,
    };
    pub use crate::{CliError, CliResult};
}

// ============================================================
// ERROR TYPES
// ============================================================

/// Errors from CLI operations.
#[derive(Clone, Debug, thiserror::Error)]
pub enum CliError {
    /// Invalid argument provided to a command.
    #[error("invalid argument '{arg}': {reason}")]
    InvalidArgument {
        /// Argument name.
        arg: String,
        /// Reason it is invalid.
        reason: String,
    },

    /// Required configuration is missing.
    #[error("missing configuration: {field}")]
    MissingConfig {
        /// Configuration field name.
        field: String,
    },

    /// Infrastructure connection failed.
    #[error("connection failed: {reason}")]
    ConnectionFailed {
        /// Reason for failure.
        reason: String,
    },

    /// Command requires elevated permissions not currently held.
    #[error("insufficient permissions for command: {command}")]
    InsufficientPermissions {
        /// Command that requires elevated permissions.
        command: String,
    },

    /// File IO error during configuration or key operations.
    #[error("IO error: {0}")]
    IoError(String),

    /// Node is not running but command requires a running node.
    #[error("node is not running")]
    NodeNotRunning,

    /// Confirmation required but not provided.
    #[error("confirmation required (use --yes to bypass)")]
    ConfirmationRequired,
}

/// Convenience alias for CLI results.
pub type CliResult<T> = Result<T, CliError>;

// ============================================================
// CONSTANTS
// ============================================================

/// Default node socket path for local IPC.
pub const DEFAULT_NODE_SOCKET: &str = "/var/run/aevor/node.sock";

/// Default configuration directory.
pub const DEFAULT_CONFIG_DIR: &str = "~/.aevor";

/// Default key storage directory.
pub const DEFAULT_KEY_DIR: &str = "~/.aevor/keys";

/// Default log directory.
pub const DEFAULT_LOG_DIR: &str = "~/.aevor/logs";

/// CLI binary name.
pub const CLI_NAME: &str = "aevor";

/// CLI version string.
pub const CLI_VERSION: &str = env!("CARGO_PKG_VERSION");

// ============================================================
// SHARED HELPERS
// ============================================================

/// Parse a 64-character hex string into a 32-byte array — the one real
/// implementation every submodule that accepts a hex-encoded address or
/// object id shares (`contract::InvokeArgs`, `status::BalanceArgs`, and
/// any future one), so all of them fail the same clean, local way on
/// malformed input. Previously duplicated between `contract` and `status`
/// (a real redundancy, not a stylistic nit) — promoted here rather than
/// left in place.
///
/// # Errors
/// It is not 64 hex characters.
pub fn parse_hex32(field: &str, s: &str) -> CliResult<[u8; 32]> {
    let bytes = hex::decode(s).map_err(|e| CliError::InvalidArgument {
        arg: field.to_string(),
        reason: format!("'{s}' is not valid hex: {e}"),
    })?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| CliError::InvalidArgument {
        arg: field.to_string(),
        reason: format!("'{s}' must decode to exactly 32 bytes (64 hex characters), got {}", bytes.len()),
    })
}

// ============================================================
// TESTS
// ============================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_hex32_round_trips_a_real_address() {
        let addr = aevor_core::primitives::Address([0xAB; 32]);
        let hex_str = hex::encode(addr.0);
        let parsed = parse_hex32("address", &hex_str).unwrap();
        assert_eq!(parsed, addr.0);
    }

    #[test]
    fn parse_hex32_rejects_non_hex_and_wrong_length() {
        assert!(parse_hex32("address", "not hex at all!!").is_err());
        assert!(parse_hex32("address", "ab").is_err(), "too short (1 byte, not 32) must be rejected");
        assert!(parse_hex32("address", &"ab".repeat(33)).is_err(), "too long (33 bytes) must be rejected");
    }

    #[test]
    fn default_paths_are_nonempty() {
        assert!(!DEFAULT_NODE_SOCKET.is_empty());
        assert!(!DEFAULT_CONFIG_DIR.is_empty());
        assert!(!DEFAULT_KEY_DIR.is_empty());
    }

    #[test]
    fn cli_name_is_correct() {
        assert_eq!(CLI_NAME, "aevor");
    }
}

/// The chain ID transactions are signed for, from `--network`.
pub(crate) fn chain_id(ctx: &context::CliContext) -> CliResult<aevor_core::primitives::ChainId> {
    aevor_core::primitives::ChainId::for_network(&ctx.network.network).ok_or_else(|| CliError::InvalidArgument {
        arg: "network".to_string(),
        reason: format!("'{}' is not mainnet, testnet, devnet or a chain number", ctx.network.network),
    })
}
