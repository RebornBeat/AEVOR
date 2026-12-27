//! Security levels: how many validators have confirmed a transaction, as
//! information for dapps and wallets. They do not affect consensus.
//!
//! The confirmation time values in this module are **current-network estimates**
//! based on typical latency and validator set size. They are NOT performance
//! ceilings — the architecture imposes no artificial throughput constraint.
//! Actual confirmation often occurs faster, and will continue to improve as
//! network infrastructure, hardware, and validator counts grow.

use serde::{Deserialize, Serialize};
pub use aevor_core::consensus::SecurityLevel;

/// Full configuration for a security level.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SecurityLevelConfig {
    pub level: SecurityLevel,
    pub min_participation_pct: u8,
    /// Typical confirmation time estimate in milliseconds for current networks.
    /// This is **not a hard limit** — actual confirmation may be faster.
    pub typical_confirmation_ms_estimate: u64,
    pub requires_tee: bool,
}

impl SecurityLevelConfig {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    // min_participation() returns values in [0.0, 1.0] so * 100.0 ∈ [0, 100] — safe to u8
    pub fn for_level(level: SecurityLevel) -> Self {
        Self {
            level,
            min_participation_pct: (level.min_participation() * 100.0) as u8,
            typical_confirmation_ms_estimate: level.typical_confirmation_ms_estimate(),
            requires_tee: true,
        }
    }
}

/// The Security Level Accelerator — enables progressive finality.
pub struct SecurityLevelAccelerator {
    configs: [SecurityLevelConfig; 4],
}

impl SecurityLevelAccelerator {
    pub fn new() -> Self {
        Self {
            configs: [
                SecurityLevelConfig::for_level(SecurityLevel::Minimal),
                SecurityLevelConfig::for_level(SecurityLevel::Basic),
                SecurityLevelConfig::for_level(SecurityLevel::Strong),
                SecurityLevelConfig::for_level(SecurityLevel::Full),
            ],
        }
    }

    pub fn config_for(&self, level: SecurityLevel) -> &SecurityLevelConfig {
        &self.configs[level as usize]
    }
}

impl Default for SecurityLevelAccelerator {
    fn default() -> Self { Self::new() }
}

/// Minimal security (2–3% validators, 20–50ms).
pub struct MinimalSecurity;
/// Basic security (10–20%, 100–200ms).
pub struct BasicSecurity;
/// Strong security (>33%, 500–800ms, BFT).
pub struct StrongSecurity;
/// Full security (>67%, <1s).
pub struct FullSecurity;

/// Validator participation data for a round.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ValidatorParticipation {
    pub participating: Vec<aevor_core::primitives::ValidatorId>,
    pub total_weight: aevor_core::primitives::ValidatorWeight,
    pub participating_weight: aevor_core::primitives::ValidatorWeight,
}

impl ValidatorParticipation {
    #[allow(clippy::cast_precision_loss)] // weight ratios: precision loss is acceptable
    pub fn fraction(&self) -> f64 {
        if self.total_weight.as_u64() == 0 { return 0.0; }
        self.participating_weight.as_u64() as f64 / self.total_weight.as_u64() as f64
    }
}

/// Minimum participation threshold for a security level.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ParticipationThreshold {
    pub level: SecurityLevel,
    pub min_fraction: f64,
    pub min_validator_count: usize,
}

/// Topology score for a validator — used by the security level accelerator
/// to select validators that optimize both security coverage and coordination
/// efficiency.
///
/// This bridges the consensus layer (validator weights) and the network layer
/// (topology-aware routing) to enable intelligent validator selection that
/// minimizes confirmation latency while maintaining geographic diversity.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ValidatorTopologyScore {
    /// Validator identifier.
    pub validator_id: aevor_core::primitives::ValidatorId,
    /// Estimated round-trip latency to this validator in milliseconds.
    /// Lower is better for coordination efficiency. Hardware-dependent — will
    /// decrease as network infrastructure improves.
    pub estimated_rtt_ms: u32,
    /// Geographic region code (continent-level granularity).
    pub region: String,
    /// TEE platform this validator operates.
    pub tee_platform: aevor_core::tee::TeePlatform,
    /// Historical reliability score [0.0, 1.0] — 1.0 = perfect uptime.
    pub reliability_score: f64,
}

impl ValidatorTopologyScore {
    /// Composite score for validator selection. Higher is better.
    ///
    /// Balances low latency with high reliability. The formula is:
    /// `reliability * (1000.0 / (1.0 + rtt_ms))` — reliability-weighted
    /// inverse latency, giving a higher score to reliable low-latency validators.
    #[allow(clippy::cast_precision_loss)]
    pub fn composite_score(&self) -> f64 {
        self.reliability_score * (1000.0 / (1.0 + f64::from(self.estimated_rtt_ms)))
    }
}
