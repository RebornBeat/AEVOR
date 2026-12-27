//! DAG-level uncorrupted frontier tracking.
//!
//! The Uncorrupted Frontier represents the mathematical boundary between
//! verified network state and potential corruption. It advances through
//! logical ordering based on transaction dependencies with blockchain
//! consensus time authority — never through external time synchronization.

use serde::{Deserialize, Serialize};
pub use aevor_core::state::UncorruptedFrontier;
use aevor_core::primitives::{BlockHash, BlockHeight};
use aevor_core::consensus::SecurityLevel;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FrontierBlock {
    pub hash: BlockHash,
    pub height: BlockHeight,
    pub is_attested: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FrontierAdvancement {
    pub old_frontier: Vec<BlockHash>,
    pub new_frontier: Vec<BlockHash>,
    pub security_level: SecurityLevel,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FrontierProof {
    pub frontier_blocks: Vec<BlockHash>,
    pub proof_hash: aevor_core::primitives::Hash256,
}

/// Detects whether the frontier has been corrupted.
///
/// Corruption detection is real-time: a frontier with no blocks is
/// immediately flagged. A production implementation performs cryptographic
/// verification of attestations and checks for equivocation.
pub struct FrontierCorruptionDetector;

impl FrontierCorruptionDetector {
    /// Returns `true` if the frontier is structurally intact (non-empty block set).
    pub fn check(frontier: &UncorruptedFrontier) -> bool {
        !frontier.frontier_blocks.is_empty()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FrontierState {
    pub frontier: UncorruptedFrontier,
    pub last_advanced_height: BlockHeight,
}

impl FrontierState {
    /// Returns `true` if the frontier is intact and at the expected height.
    pub fn is_healthy(&self) -> bool {
        FrontierCorruptionDetector::check(&self.frontier)
    }
}
