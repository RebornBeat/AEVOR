//! # AEVOR Client: talking to a node
//!
//! - [`exec::Client`]: sign and send transactions, wait for their result, and
//!   read objects and balances.
//! - [`trust`]: how answers are checked against what the validators have signed.
//!   This is the default; a client may choose to skip it.
//! - [`transport::TcpNodeConnection`]: the connection to a node, with optional
//!   TLS pinned to the node's certificate ([`tls`]).
//! - [`subscription::Subscription`]: live events from an API server.
//!
//! Hiding who is asking is left to the user's own network tools.

#![warn(clippy::all)]
#![warn(clippy::pedantic)]
#![allow(clippy::module_name_repetitions)]
#![allow(clippy::must_use_candidate)]

// ============================================================
// MODULE DECLARATIONS
// ============================================================

/// Authentication: API key, JWT, and TEE-backed identity for connection auth.
pub mod auth;

/// Subscription: event subscription and live feed management.
pub mod subscription;

/// Multi-network: managing connections across multiple network types.
pub mod multi_network;

/// Request signing: cryptographic signing of API requests.
pub mod signing;

/// Lanes and the evidence of their TEE.
pub mod lane;

/// The rules of a network, in versions.
pub mod rules;

/// Checking the answers of TEE services.
pub mod service;

/// Checking a node's answers against what the validators have signed.
pub mod trust;

/// Agility-aware transaction submission and querying.
pub mod exec;

/// Real socket transport (`TcpNodeConnection`).
pub mod transport;

/// Real, opt-in TLS for connecting to a node — fingerprint-pinned server
/// certificate verification, the counterpart to `node::tls`'s identity
/// generation.
pub mod tls;

// ============================================================
// PRELUDE
// ============================================================

/// Client prelude — all essential client connection types.
///
/// ```rust
/// use aevor_client::prelude::*;
/// ```
pub mod prelude {
    pub use crate::auth::{
        ClientAuth, ApiKeyAuth, JwtAuth, TeeBackedClientAuth,
        AuthCredentials, AuthToken, AuthRefresh,
    };
    pub use crate::multi_network::{
        MultiNetworkClient, NetworkHandle, NetworkId as ClientNetworkId,
        NetworkSelector,
    };
    pub use crate::signing::{
        RequestSigner, SigningKey, SignedRequest, SignatureAlgorithm,
    };
    pub use crate::trust::{Reader, Reading, SharedReader, Trust};
    pub use crate::exec::{Client, NodeConnection, SubmitResponse};
    pub use crate::subscription::{Event, Subscription, SubscriptionFilter};
    pub use crate::transport::TcpNodeConnection;
    pub use crate::{ClientError, ClientResult};
}

// ============================================================
// ERROR TYPES
// ============================================================

/// Errors from client connection operations.
#[derive(Clone, Debug, thiserror::Error)]
pub enum ClientError {
    /// Connection to infrastructure endpoint failed.
    #[error("connection failed to {endpoint}: {reason}")]
    ConnectionFailed {
        /// Endpoint that could not be reached.
        endpoint: String,
        /// Reason for failure.
        reason: String,
    },

    /// Authentication with the infrastructure failed.
    #[error("authentication failed: {reason}")]
    AuthenticationFailed {
        /// Reason for authentication failure.
        reason: String,
    },

    /// Request timed out waiting for response.
    #[error("request timeout after {timeout_ms}ms")]
    RequestTimeout {
        /// Timeout in milliseconds.
        timeout_ms: u64,
    },

    /// Response verification failed (Merkle proof or attestation invalid).
    #[error("response verification failed: {reason}")]
    VerificationFailed {
        /// Reason verification failed.
        reason: String,
    },

    /// Network is not reachable or not configured.
    #[error("network not available: {network}")]
    NetworkUnavailable {
        /// Network identifier.
        network: String,
    },

    /// All connection pool entries are exhausted.
    #[error("connection pool exhausted")]
    PoolExhausted,

    /// Transaction submission was rejected by the node.
    #[error("transaction rejected: {reason}")]
    TransactionRejected {
        /// Reason for rejection.
        reason: String,
    },

    /// Something is under way for this account that no checkpoint proves yet.
    #[error("not proven yet: {reason}")]
    NotProvenYet {
        /// What it is.
        reason: String,
    },

    /// A response from the node was malformed or failed deserialization.
    #[error("invalid response: {reason}")]
    InvalidResponse {
        /// Description of what was wrong with the response.
        reason: String,
    },

    /// A subscription was closed unexpectedly.
    #[error("subscription closed: {reason}")]
    SubscriptionClosed {
        /// Reason the subscription was closed.
        reason: String,
    },
}

/// Convenience alias for client results.
pub type ClientResult<T> = Result<T, ClientError>;

// ============================================================
// CONSTANTS
// ============================================================

/// Default connection timeout in milliseconds.
pub const DEFAULT_CONNECTION_TIMEOUT_MS: u64 = 5_000;

/// Default request timeout in milliseconds.
pub const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 30_000;

/// Default connection pool size per endpoint.
pub const DEFAULT_POOL_SIZE: usize = 10;

/// Maximum reconnection attempts before failing permanently.
pub const MAX_RECONNECT_ATTEMPTS: u32 = 5;

/// Initial reconnection delay in milliseconds (exponential backoff base).
pub const INITIAL_RECONNECT_DELAY_MS: u64 = 100;

/// Maximum reconnection delay in milliseconds.
pub const MAX_RECONNECT_DELAY_MS: u64 = 30_000;

/// Default page size for paginated queries.
pub const DEFAULT_PAGE_SIZE: usize = 100;

/// Maximum page size for paginated queries.
pub const MAX_PAGE_SIZE: usize = 1_000;

// ============================================================
// TESTS
// ============================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_values_are_ordered() {
        assert!(DEFAULT_CONNECTION_TIMEOUT_MS < DEFAULT_REQUEST_TIMEOUT_MS);
    }

    #[test]
    fn reconnect_delays_are_ordered() {
        assert!(INITIAL_RECONNECT_DELAY_MS < MAX_RECONNECT_DELAY_MS);
    }

    #[test]
    fn page_sizes_are_ordered() {
        assert!(DEFAULT_PAGE_SIZE <= MAX_PAGE_SIZE);
    }
}
