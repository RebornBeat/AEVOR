//! # AEVOR ZK: hidden amounts and private totals
//!
//! - [`bulletproofs`]: prove that a hidden amount is not negative, and that
//!   hidden inputs and outputs balance. No trusted setup.
//! - [`mpc`]: add up private numbers without anyone seeing them.
//!
//! Private execution itself is the job of the TEE (`aevor-tee`), not of proofs.

#![warn(clippy::all)]
#![warn(clippy::pedantic)]
#![allow(clippy::module_name_repetitions)]
#![allow(clippy::must_use_candidate)]

// ============================================================
// MODULE DECLARATIONS
// ============================================================

/// Range proofs and balance checks on hidden amounts.
pub mod bulletproofs;

/// Adding up private numbers among several parties.
pub mod mpc;

// ============================================================
// PRELUDE
// ============================================================

/// ZK prelude — all essential zero-knowledge types.
///
/// ```rust
/// use aevor_zk::prelude::*;
/// ```
pub mod prelude {
    pub use crate::bulletproofs::{BulletproofProof, BulletproofVerifier, InnerProductProof, RangeProof};
    pub use crate::mpc::{add_shares, combine, split, Share};
    pub use crate::{ZkError, ZkResult};
}

// ============================================================
// ERROR TYPES
// ============================================================

/// Errors from zero-knowledge proof operations.
#[derive(Clone, Debug, thiserror::Error)]
pub enum ZkError {
    /// Proof generation failed.
    #[error("proof generation failed: {reason}")]
    ProofGenerationFailed {
        /// Reason for failure.
        reason: String,
    },

    /// Proof verification failed — the proof is invalid.
    #[error("proof verification failed")]
    ProofVerificationFailed,

    /// MPC protocol failed.
    #[error("MPC protocol failed: {reason}")]
    MpcFailed {
        /// Reason for MPC failure.
        reason: String,
    },
}

/// Convenience alias for ZK results.
pub type ZkResult<T> = Result<T, ZkError>;
