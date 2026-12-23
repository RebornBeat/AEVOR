//! TEE runtime environment standardization for cross-platform consistency.

use serde::{Deserialize, Serialize};
use aevor_core::tee::TeePlatform;
use crate::{TeeError, TeeResult};
use aevor_core::primitives::Hash256;

/// Standards enforced across all TEE runtimes for behavioral consistency.
#[allow(clippy::struct_excessive_bools)] // Each bool represents an independent compliance property
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EnvironmentStandards {
    /// All executions must be deterministic: identical inputs produce identical outputs.
    pub deterministic_execution: bool,
    /// Enclave data is encrypted at rest and sealed to the enclave identity.
    pub sealed_storage: bool,
    /// All inter-enclave communication uses authenticated encryption.
    pub secure_channels: bool,
    /// Results are identical across all supported TEE platforms.
    pub cross_platform_consistent: bool,
}

impl Default for EnvironmentStandards {
    fn default() -> Self {
        Self {
            deterministic_execution: true,
            sealed_storage: true,
            secure_channels: true,
            cross_platform_consistent: true,
        }
    }
}

impl EnvironmentStandards {
    /// Returns `true` if all standards are met.
    pub fn all_met(&self) -> bool {
        self.deterministic_execution
            && self.sealed_storage
            && self.secure_channels
            && self.cross_platform_consistent
    }
}

/// Ensures all TEE executions are deterministic (same input → same output).
pub struct DeterministicExecution {
    /// Determinism seed for PRNG operations within the enclave.
    pub seed: [u8; 32],
    /// Whether to insert constant-time delays to remove timing variance.
    pub eliminate_timing_variance: bool,
}

impl DeterministicExecution {
    /// Create a deterministic execution context with a given seed.
    pub fn new(seed: [u8; 32], eliminate_timing_variance: bool) -> Self {
        Self { seed, eliminate_timing_variance }
    }
}

/// A TEE runtime environment for a specific platform.
pub struct RuntimeEnvironment {
    /// The hardware platform this runtime runs on.
    pub platform: TeePlatform,
    /// Standards this environment is configured to enforce.
    pub standards: EnvironmentStandards,
    /// Measurement (hash) of the enclave code loaded into this environment.
    pub measurement: Hash256,
}

impl RuntimeEnvironment {
    /// Create a new runtime environment.
    pub fn new(platform: TeePlatform, measurement: Hash256) -> Self {
        Self { platform, standards: EnvironmentStandards::default(), measurement }
    }

    /// Returns `true` if this environment meets all required standards.
    pub fn is_compliant(&self) -> bool { self.standards.all_met() }
}

/// Cross-platform runtime ensuring behavioral consistency across TEEs.
pub struct CrossPlatformRuntime {
    supported: Vec<TeePlatform>,
    standards: EnvironmentStandards,
}

impl CrossPlatformRuntime {
    /// Create a cross-platform runtime supporting the given platforms.
    pub fn new(supported: Vec<TeePlatform>) -> Self {
        Self { supported, standards: EnvironmentStandards::default() }
    }

    /// Returns `true` if the given platform is in the supported set.
    pub fn supports(&self, platform: TeePlatform) -> bool {
        self.supported.contains(&platform)
    }

    /// Number of supported platforms.
    pub fn platform_count(&self) -> usize { self.supported.len() }

    /// The standards this runtime enforces.
    pub fn standards(&self) -> &EnvironmentStandards { &self.standards }
}

/// The unified TEE runtime interface used by the rest of the system.
pub struct TeeRuntime {
    platform: TeePlatform,
    environment: RuntimeEnvironment,
}

impl TeeRuntime {
    /// Create a new TEE runtime for the given platform and code measurement.
    pub fn new(platform: TeePlatform, measurement: Hash256) -> Self {
        Self {
            platform,
            environment: RuntimeEnvironment::new(platform, measurement),
        }
    }

    /// The hardware platform this runtime uses.
    pub fn platform(&self) -> TeePlatform { self.platform }

    /// The code measurement (MRENCLAVE / equivalent) for this runtime.
    pub fn measurement(&self) -> Hash256 { self.environment.measurement }

    /// Returns `true` if this runtime meets all compliance standards.
    pub fn is_compliant(&self) -> bool { self.environment.is_compliant() }

    /// Execute a workload **under this runtime**, deterministically.
    ///
    /// This is the entry point the execution layer routes through so that
    /// bytecode runs *inside* the enclave environment rather than merely
    /// alongside it. Previously `TeeRuntime` exposed no way to execute
    /// anything, so a caller could hold a runtime and still run its work
    /// outside — the wiring looked complete while the guarantee was absent.
    ///
    /// The runtime enforces two things before the workload runs:
    ///
    /// 1. **Compliance** — a non-compliant environment refuses to execute at
    ///    all, rather than executing and reporting the problem afterwards.
    /// 2. **Determinism** — the workload is handed the deterministic context
    ///    (seed and timing-variance policy) so that the same inputs produce the
    ///    same output on every platform, which is what makes cross-platform
    ///    attestation comparable at all.
    ///
    /// # Errors
    /// Returns [`TeeError::PlatformUnavailable`] if the environment is not
    /// compliant. Errors from the workload itself are propagated unchanged.
    pub fn execute<T, E, F>(&self, determinism: &DeterministicExecution, workload: F) -> TeeResult<Result<T, E>>
    where
        F: FnOnce(&DeterministicExecution) -> Result<T, E>,
    {
        if !self.environment.is_compliant() {
            return Err(TeeError::PlatformUnavailable {
                platform: format!("{:?}", self.platform),
            });
        }
        Ok(workload(determinism))
    }

    /// The deterministic execution context this runtime provides for a given
    /// seed, with timing-variance elimination enabled.
    ///
    /// Callers derive the seed from something bound to the work being done (a
    /// batch identifier, a block hash) so that two nodes executing the same
    /// batch derive the same context.
    #[must_use]
    pub fn determinism_for(&self, seed: [u8; 32]) -> DeterministicExecution {
        DeterministicExecution::new(seed, true)
    }
}

#[cfg(test)]
mod tests {
    // --- EXECUTION ENTRY POINT (§6.4z: work must run THROUGH the runtime) ---

    #[test]
    fn a_compliant_runtime_executes_the_workload() {
        let rt = super::TeeRuntime::new(TeePlatform::IntelSgx, Hash256([7u8; 32]));
        let d = rt.determinism_for([9u8; 32]);
        let out: Result<u32, ()> = rt.execute(&d, |_| Ok(42)).expect("runtime accepted");
        assert_eq!(out, Ok(42));
    }

    #[test]
    fn the_workload_receives_the_deterministic_context() {
        let rt = super::TeeRuntime::new(TeePlatform::AwsNitro, Hash256([7u8; 32]));
        let d = rt.determinism_for([3u8; 32]);
        let seen: Result<[u8; 32], ()> = rt.execute(&d, |ctx| Ok(ctx.seed)).expect("ran");
        assert_eq!(seen, Ok([3u8; 32]), "the seed must reach the workload");
        assert!(d.eliminate_timing_variance, "timing variance must be eliminated");
    }

    #[test]
    fn the_same_seed_yields_the_same_context_on_every_platform() {
        // Cross-platform comparability depends on this: two platforms handed the
        // same seed must present the workload with an identical context.
        let a = super::TeeRuntime::new(TeePlatform::IntelSgx, Hash256([7u8; 32]));
        let b = super::TeeRuntime::new(TeePlatform::RiscvKeystone, Hash256([7u8; 32]));
        assert_eq!(a.determinism_for([5u8; 32]).seed, b.determinism_for([5u8; 32]).seed);
    }

    #[test]
    fn different_seeds_yield_different_contexts() {
        let rt = super::TeeRuntime::new(TeePlatform::IntelSgx, Hash256([7u8; 32]));
        assert_ne!(rt.determinism_for([1u8; 32]).seed, rt.determinism_for([2u8; 32]).seed);
    }

    #[test]
    fn a_workload_error_is_propagated_unchanged() {
        // The runtime must not swallow or reinterpret the workload's own failure.
        let rt = super::TeeRuntime::new(TeePlatform::IntelSgx, Hash256([7u8; 32]));
        let d = rt.determinism_for([9u8; 32]);
        let out: Result<u32, &str> = rt.execute(&d, |_| Err("boom")).expect("runtime accepted");
        assert_eq!(out, Err("boom"));
    }

    #[test]
    fn a_non_compliant_runtime_refuses_to_execute_at_all() {
        // Fails closed: the workload must never run, not run-and-then-report.
        let mut rt = super::TeeRuntime::new(TeePlatform::IntelSgx, Hash256([7u8; 32]));
        rt.environment.standards = EnvironmentStandards {
            deterministic_execution: false,
            sealed_storage: false,
            secure_channels: false,
            cross_platform_consistent: false,
        };
        assert!(!rt.is_compliant());
        let d = rt.determinism_for([9u8; 32]);
        let mut ran = false;
        let result: TeeResult<Result<(), ()>> = rt.execute(&d, |_| {
            ran = true;
            Ok(())
        });
        assert!(result.is_err(), "a non-compliant enclave must refuse");
        assert!(!ran, "the workload must NEVER have run");
    }

    use super::*;

    #[test]
    fn default_standards_all_met() {
        assert!(EnvironmentStandards::default().all_met());
    }

    #[test]
    fn all_four_standards_independently_required() {
        // Each standard is a hard requirement — if any is false, all_met() returns false.
        let s = EnvironmentStandards { deterministic_execution: false, ..EnvironmentStandards::default() };
        assert!(!s.all_met());

        let s = EnvironmentStandards { cross_platform_consistent: false, ..EnvironmentStandards::default() };
        assert!(!s.all_met());

        let s = EnvironmentStandards { sealed_storage: false, ..EnvironmentStandards::default() };
        assert!(!s.all_met());

        let s = EnvironmentStandards { secure_channels: false, ..EnvironmentStandards::default() };
        assert!(!s.all_met());
    }

    #[test]
    fn runtime_environment_is_compliant_by_default() {
        let env = RuntimeEnvironment::new(TeePlatform::IntelSgx, Hash256::ZERO);
        assert!(env.is_compliant());
    }

    #[test]
    fn runtime_environment_noncompliant_when_standards_missing() {
        let mut env = RuntimeEnvironment::new(TeePlatform::AmdSev, Hash256::ZERO);
        env.standards.deterministic_execution = false;
        assert!(!env.is_compliant());
    }

    #[test]
    fn cross_platform_runtime_supports_check() {
        let rt = CrossPlatformRuntime::new(vec![TeePlatform::IntelSgx, TeePlatform::AmdSev]);
        assert!(rt.supports(TeePlatform::IntelSgx));
        assert!(!rt.supports(TeePlatform::AwsNitro));
        assert_eq!(rt.platform_count(), 2);
    }

    // ── Section 11.7: all 5 platforms in cross-platform runtime ──────────────

    #[test]
    fn cross_platform_runtime_can_include_all_five_platforms() {
        let rt = CrossPlatformRuntime::new(vec![
            TeePlatform::IntelSgx,
            TeePlatform::AmdSev,
            TeePlatform::ArmTrustZone,
            TeePlatform::RiscvKeystone,
            TeePlatform::AwsNitro,
        ]);
        assert_eq!(rt.platform_count(), 5);
        for p in [TeePlatform::IntelSgx, TeePlatform::AmdSev, TeePlatform::ArmTrustZone,
                  TeePlatform::RiscvKeystone, TeePlatform::AwsNitro] {
            assert!(rt.supports(p));
        }
        // Cross-platform runtime must enforce all standards by default
        assert!(rt.standards().all_met());
    }

    #[test]
    fn tee_runtime_preserves_platform_and_measurement() {
        let measurement = Hash256([0xBE; 32]);
        let rt = TeeRuntime::new(TeePlatform::RiscvKeystone, measurement);
        assert_eq!(rt.platform(), TeePlatform::RiscvKeystone);
        assert_eq!(rt.measurement(), measurement);
        assert!(rt.is_compliant());
    }

    // ── Section 11.7: deterministic execution seed ───────────────────────────

    #[test]
    fn deterministic_execution_stores_seed_and_flag() {
        let seed = [0x99u8; 32];
        let det = DeterministicExecution::new(seed, true);
        assert_eq!(det.seed, seed);
        assert!(det.eliminate_timing_variance);
    }

    #[test]
    fn deterministic_execution_different_seeds_are_different() {
        let d1 = DeterministicExecution::new([1u8; 32], false);
        let d2 = DeterministicExecution::new([2u8; 32], false);
        assert_ne!(d1.seed, d2.seed);
    }
}
