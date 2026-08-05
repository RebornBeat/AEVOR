//! Multi-TEE coordination: distributed secure execution across multiple instances.

use serde::{Deserialize, Serialize};
use aevor_core::primitives::Hash256;
use aevor_core::tee::TeePlatform;
use crate::TeeResult;

/// A single TEE instance participating in a multi-TEE coordination session.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TeeInstance {
    /// Unique identifier for this TEE instance.
    pub id: Hash256,
    /// Hardware platform this instance runs on.
    pub platform: TeePlatform,
    /// Validator that operates this TEE instance.
    pub validator_id: aevor_core::primitives::ValidatorId,
    /// Whether this instance is currently active and accepting requests.
    pub is_active: bool,
    /// Attestation report proving this instance's authenticity (if verified).
    pub attestation: Option<aevor_core::tee::AttestationReport>,
}

impl TeeInstance {
    /// Returns `true` if this instance has a verified attestation.
    pub fn is_attested(&self) -> bool { self.attestation.is_some() }

    /// Returns `true` if this instance is both active and attested.
    pub fn is_ready(&self) -> bool { self.is_active && self.is_attested() }
}

/// A distributed TEE execution session across multiple instances.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DistributedTeeExecution {
    /// Unique session identifier.
    pub session_id: Hash256,
    /// TEE instances participating in this session.
    pub participating_instances: Vec<TeeInstance>,
    /// Minimum number of instances that must agree on the result.
    pub consensus_threshold: usize,
    /// Hash of the agreed-upon computation result (set after consensus).
    pub result_hash: Option<Hash256>,
}

impl DistributedTeeExecution {
    /// Create a new distributed execution session.
    pub fn new(instances: Vec<TeeInstance>, threshold: usize) -> Self {
        Self {
            session_id: Hash256([0u8; 32]),
            participating_instances: instances,
            consensus_threshold: threshold,
            result_hash: None,
        }
    }

    /// Number of TEE instances in this session.
    pub fn instance_count(&self) -> usize { self.participating_instances.len() }

    /// Returns `true` if enough instances are present to meet the threshold.
    pub fn meets_threshold(&self) -> bool {
        self.instance_count() >= self.consensus_threshold
    }

    /// Returns `true` if a consensus result has been recorded.
    pub fn has_result(&self) -> bool { self.result_hash.is_some() }
}

/// Verifies that multiple TEE instances agree on a computation result.
pub struct TeeConsistencyVerifier;

impl TeeConsistencyVerifier {
    /// Verify that a majority of instances agree on `expected_hash`.
    ///
    /// Counts attested instances whose code measurement matches `expected_hash`.
    /// Returns `true` if more than half agree.
    ///
    /// # Errors
    /// This function currently always succeeds; the `Result` type allows future
    /// propagation of cryptographic verification errors.
    pub fn verify_consistency(
        instances: &[TeeInstance],
        expected_hash: &Hash256,
    ) -> TeeResult<bool> {
        let attested_count = instances.iter()
            .filter(|i| {
                i.attestation.as_ref()
                    .is_some_and(|a| &a.code_measurement == expected_hash)
            })
            .count();
        Ok(attested_count > instances.len() / 2)
    }
}

/// Whether a set of independently-produced **result hashes** are unanimous.
///
/// This is a different question from [`TeeConsistencyVerifier::verify_consistency`],
/// and both are needed:
///
/// - `verify_consistency` asks whether a **majority of instances are running the
///   expected code** (it compares each instance's attested *code measurement*).
/// - `all_agree` asks whether the instances **produced the same answer** (it
///   compares *result hashes*), and demands **unanimity**, not a majority —
///   because a divergent result from any enclave is evidence of corruption, not
///   a vote to be outnumbered.
///
/// An empty or single-element set is trivially unanimous.
#[must_use]
pub fn all_agree(results: &[Hash256]) -> bool {
    results.windows(2).all(|w| w[0] == w[1])
}

/// The outcome of a multi-TEE execution: the agreed result (if the instances
/// were unanimous) and how many platforms participated.
///
/// `agreed_hash` is `None` when the instances diverged — the caller must treat
/// that as a failure, never as "pick one".
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MultiTeeResult {
    /// The unanimous result hash, or `None` if the instances diverged.
    pub agreed_hash: Option<Hash256>,
    /// How many platforms contributed to this result.
    pub platform_count: usize,
}

impl MultiTeeResult {
    /// Build a result from independently-produced hashes across `platform_count`
    /// platforms. The hash is agreed only if every instance produced it.
    #[must_use]
    pub fn from_results(results: &[Hash256], platform_count: usize) -> Self {
        let agreed_hash = if !results.is_empty() && all_agree(results) {
            results.first().copied()
        } else {
            None
        };
        Self { agreed_hash, platform_count }
    }

    /// Whether the instances reached a usable, agreed result.
    #[must_use]
    pub fn is_agreed(&self) -> bool {
        self.agreed_hash.is_some()
    }
}

/// Selects which TEE platform to execute on, honouring an operator preference
/// while remaining available when the preferred platform is not present.
///
/// `select` returns the preferred platform when it is available, otherwise the
/// first available one. It returns `None` only when nothing is available — so a
/// caller can never be handed a platform that was not offered.
#[derive(Clone, Debug, Default)]
pub struct TeeInstanceSelector {
    preferred: Option<TeePlatform>,
}

impl TeeInstanceSelector {
    /// Create a selector with an optional preferred platform.
    #[must_use]
    pub fn new(preferred: Option<TeePlatform>) -> Self {
        Self { preferred }
    }

    /// Choose a platform from those available.
    #[must_use]
    pub fn select(&self, available: &[TeePlatform]) -> Option<TeePlatform> {
        self.preferred
            .and_then(|p| available.iter().find(|&&a| a == p).copied())
            .or_else(|| available.first().copied())
    }

    /// The configured preference, if any.
    #[must_use]
    pub fn preferred(&self) -> Option<TeePlatform> {
        self.preferred
    }
}

/// Fault-tolerant TEE execution with automatic failover.
///
/// Maintains a pool of TEE instances and returns healthy status as long as
/// at least `min_active` instances are active.
pub struct FaultTolerantTee {
    instances: Vec<TeeInstance>,
    min_active: usize,
}

impl FaultTolerantTee {
    /// Create a fault-tolerant pool requiring at least `min_active` live instances.
    pub fn new(instances: Vec<TeeInstance>, min_active: usize) -> Self {
        Self { instances, min_active }
    }

    /// Returns `true` if enough instances are active to meet the minimum.
    pub fn is_healthy(&self) -> bool {
        self.active_count() >= self.min_active
    }

    /// Number of currently active instances.
    pub fn active_count(&self) -> usize {
        self.instances.iter().filter(|i| i.is_active).count()
    }

    /// Number of instances that are both active and attested.
    pub fn ready_count(&self) -> usize {
        self.instances.iter().filter(|i| i.is_ready()).count()
    }
}

/// Top-level coordinator for multi-TEE operations.
pub struct MultiTeeCoordinator {
    instances: Vec<TeeInstance>,
}

impl MultiTeeCoordinator {
    /// Create a coordinator with no instances.
    pub fn new() -> Self { Self { instances: Vec::new() } }

    /// Register a TEE instance with this coordinator.
    pub fn add_instance(&mut self, instance: TeeInstance) {
        self.instances.push(instance);
    }

    /// Total number of registered instances.
    pub fn instance_count(&self) -> usize { self.instances.len() }

    /// Returns the list of platforms among currently active instances.
    pub fn active_platforms(&self) -> Vec<TeePlatform> {
        self.instances.iter()
            .filter(|i| i.is_active)
            .map(|i| i.platform)
            .collect()
    }

    /// Returns the number of distinct platforms with active instances.
    pub fn platform_diversity(&self) -> usize {
        let mut seen = std::collections::HashSet::new();
        self.instances.iter()
            .filter(|i| i.is_active)
            .for_each(|i| { seen.insert(i.platform); });
        seen.len()
    }
}

impl Default for MultiTeeCoordinator {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    // --- MERGED FROM aevor-execution::multi_tee (compare-superset consolidation) ---
    // These capabilities existed only on the execution side; they now live here
    // with the richer instance/health/threshold model. Nothing was dropped.

    #[test]
    fn all_agree_is_unanimity_not_majority() {
        use super::all_agree;
        let a = Hash256([1u8; 32]);
        let b = Hash256([2u8; 32]);
        assert!(all_agree(&[a, a, a]));
        // Two-of-three is a MAJORITY but not unanimous — a divergent enclave is
        // evidence of corruption, so this must be false.
        assert!(!all_agree(&[a, a, b]));
    }

    #[test]
    fn all_agree_empty_and_single_are_trivially_unanimous() {
        use super::all_agree;
        assert!(all_agree(&[]));
        assert!(all_agree(&[Hash256([1u8; 32])]));
    }

    #[test]
    fn a_divergent_multi_tee_result_has_no_agreed_hash() {
        use super::MultiTeeResult;
        let a = Hash256([1u8; 32]);
        let b = Hash256([2u8; 32]);
        let r = MultiTeeResult::from_results(&[a, b], 2);
        assert!(!r.is_agreed(), "divergence must never yield a usable result");
        assert_eq!(r.agreed_hash, None, "must not silently pick one");
        assert_eq!(r.platform_count, 2);
    }

    #[test]
    fn a_unanimous_multi_tee_result_carries_the_agreed_hash() {
        use super::MultiTeeResult;
        let a = Hash256([1u8; 32]);
        let r = MultiTeeResult::from_results(&[a, a, a], 3);
        assert!(r.is_agreed());
        assert_eq!(r.agreed_hash, Some(a));
        assert_eq!(r.platform_count, 3);
    }

    #[test]
    fn an_empty_multi_tee_result_is_not_agreed() {
        use super::MultiTeeResult;
        let r = MultiTeeResult::from_results(&[], 0);
        assert!(!r.is_agreed(), "no results is not agreement (fails closed)");
    }

    #[test]
    fn the_selector_prefers_the_configured_platform_when_available() {
        use super::TeeInstanceSelector;
        let s = TeeInstanceSelector::new(Some(TeePlatform::AwsNitro));
        let got = s.select(&[TeePlatform::IntelSgx, TeePlatform::AwsNitro]);
        assert_eq!(got, Some(TeePlatform::AwsNitro));
    }

    #[test]
    fn the_selector_falls_back_when_the_preference_is_absent() {
        use super::TeeInstanceSelector;
        let s = TeeInstanceSelector::new(Some(TeePlatform::AwsNitro));
        let got = s.select(&[TeePlatform::IntelSgx, TeePlatform::AmdSev]);
        assert_eq!(got, Some(TeePlatform::IntelSgx), "falls back to an available platform");
    }

    #[test]
    fn the_selector_never_invents_an_unavailable_platform() {
        use super::TeeInstanceSelector;
        let s = TeeInstanceSelector::new(Some(TeePlatform::AwsNitro));
        assert_eq!(s.select(&[]), None, "must never hand back a platform that was not offered");
    }

    use super::*;

    fn make_instance(platform: TeePlatform, active: bool) -> TeeInstance {
        TeeInstance {
            id: Hash256::ZERO,
            platform,
            validator_id: Hash256::ZERO,
            is_active: active,
            attestation: None,
        }
    }

    fn make_attested(platform: TeePlatform, measurement: Hash256) -> TeeInstance {
        use aevor_core::tee::AttestationReport;
        TeeInstance {
            id: Hash256::ZERO,
            platform,
            validator_id: Hash256::ZERO,
            is_active: true,
            attestation: Some(AttestationReport {
                platform,
                raw_report: vec![0xAB],
                code_measurement: measurement,
                signer_measurement: Hash256::ZERO,
                nonce: [0u8; 32],
                is_production: true,
                svn: 1,
                user_data: vec![],
            }),
        }
    }

    #[test]
    fn distributed_execution_threshold_check() {
        let instances = vec![
            make_instance(TeePlatform::IntelSgx, true),
            make_instance(TeePlatform::AmdSev, true),
            make_instance(TeePlatform::AwsNitro, true),
        ];
        let exec = DistributedTeeExecution::new(instances, 2);
        assert!(exec.meets_threshold());
        assert_eq!(exec.instance_count(), 3);
    }

    #[test]
    fn distributed_execution_not_meeting_threshold() {
        let instances = vec![make_instance(TeePlatform::IntelSgx, true)];
        let exec = DistributedTeeExecution::new(instances, 3);
        assert!(!exec.meets_threshold());
    }

    #[test]
    fn fault_tolerant_tee_health_check() {
        let instances = vec![
            make_instance(TeePlatform::IntelSgx, true),
            make_instance(TeePlatform::AmdSev, false),
            make_instance(TeePlatform::AwsNitro, true),
        ];
        let ft = FaultTolerantTee::new(instances, 2);
        assert!(ft.is_healthy());
        assert_eq!(ft.active_count(), 2);
    }

    #[test]
    fn fault_tolerant_tee_unhealthy_when_below_minimum() {
        let instances = vec![
            make_instance(TeePlatform::IntelSgx, false),
            make_instance(TeePlatform::AmdSev, false),
        ];
        let ft = FaultTolerantTee::new(instances, 1);
        assert!(!ft.is_healthy());
    }

    #[test]
    fn coordinator_platform_diversity() {
        let mut coord = MultiTeeCoordinator::new();
        coord.add_instance(make_instance(TeePlatform::IntelSgx, true));
        coord.add_instance(make_instance(TeePlatform::IntelSgx, true)); // duplicate platform
        coord.add_instance(make_instance(TeePlatform::AmdSev, true));
        assert_eq!(coord.platform_diversity(), 2);
    }

    // ── Section 11: all 5 platforms ──────────────────────────────────────────
    // Whitepaper §11.2: behavioral consistency across all five TEE platforms.

    #[test]
    fn coordinator_supports_all_five_platforms() {
        let mut coord = MultiTeeCoordinator::new();
        for platform in [
            TeePlatform::IntelSgx,
            TeePlatform::AmdSev,
            TeePlatform::ArmTrustZone,
            TeePlatform::RiscvKeystone,
            TeePlatform::AwsNitro,
        ] {
            coord.add_instance(make_instance(platform, true));
        }
        assert_eq!(coord.platform_diversity(), 5);
        assert_eq!(coord.instance_count(), 5);
    }

    #[test]
    fn tee_instance_is_ready_only_when_active_and_attested() {
        let unattested = make_instance(TeePlatform::AmdSev, true);
        assert!(!unattested.is_ready()); // active but not attested

        let attested = make_attested(TeePlatform::AmdSev, Hash256([1u8; 32]));
        assert!(attested.is_ready()); // active AND attested
    }

    // ── Section 11.5: consistency verification across platforms ──────────────

    #[test]
    fn consistency_verifier_majority_with_same_measurement() {
        let measurement = Hash256([0x42u8; 32]);
        let instances = vec![
            make_attested(TeePlatform::IntelSgx, measurement),
            make_attested(TeePlatform::AmdSev, measurement),
            make_attested(TeePlatform::ArmTrustZone, measurement),
        ];
        assert!(TeeConsistencyVerifier::verify_consistency(&instances, &measurement).unwrap());
    }

    #[test]
    fn consistency_verifier_fails_when_minority_agree() {
        let expected = Hash256([0x42u8; 32]);
        let different = Hash256([0xFFu8; 32]);
        let instances = vec![
            make_attested(TeePlatform::IntelSgx, expected),     // agrees
            make_attested(TeePlatform::AmdSev, different),      // disagrees
            make_attested(TeePlatform::AwsNitro, different),    // disagrees
        ];
        // Only 1/3 agree — below 50% → false
        assert!(!TeeConsistencyVerifier::verify_consistency(&instances, &expected).unwrap());
    }

    #[test]
    fn ready_count_only_includes_active_and_attested() {
        let measurement = Hash256([1u8; 32]);
        let instances = vec![
            make_attested(TeePlatform::IntelSgx, measurement),      // active + attested
            make_instance(TeePlatform::AmdSev, true),               // active but not attested
            make_instance(TeePlatform::AwsNitro, false),            // inactive
        ];
        let ft = FaultTolerantTee::new(instances, 1);
        assert_eq!(ft.ready_count(), 1); // only SGX qualifies
        assert_eq!(ft.active_count(), 2); // SGX + SEV are active
    }
}
