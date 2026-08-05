//! Cross-platform behavioral consistency verification.
//!
//! AEVOR's core guarantee: identical inputs produce identical outputs across
//! all five TEE platforms (Intel SGX, AMD SEV, ARM TrustZone, RISC-V Keystone,
//! AWS Nitro). The `CrossPlatformVerifier` detects any divergence, which would
//! indicate either a corrupted execution environment or hardware misbehavior.

use serde::{Deserialize, Serialize};
use aevor_core::tee::{AttestationReport, TeePlatform};
use aevor_core::primitives::Hash256;
use aevor_tee::attestation::AttestationVerifier;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BehavioralConsistencyCheck {
    pub computation_hash: Hash256,
    pub platforms_checked: Vec<TeePlatform>,
    pub consistent: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConsistencyViolation {
    pub platform_a: TeePlatform,
    pub platform_b: TeePlatform,
    pub hash_a: Hash256,
    pub hash_b: Hash256,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PlatformSecurityAudit {
    pub platform: TeePlatform,
    pub checks_passed: usize,
    pub checks_failed: usize,
    pub issues: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PlatformComplianceReport {
    pub audits: Vec<PlatformSecurityAudit>,
    pub overall_compliant: bool,
}

/// Why a set of attestations could not be compared for consistency.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsistencyInputError {
    /// One of the reports failed verification, so its measurement is not
    /// evidence of anything and the set cannot be judged.
    UnverifiedReport(TeePlatform),
}

pub struct CrossPlatformVerifier;
impl CrossPlatformVerifier {
    /// Verify behavioural consistency across platforms **from attestations**
    /// (§6.4z6), rather than from bare hashes a caller asserts.
    ///
    /// Every report must pass the canonical five-platform verifier first. If any
    /// report is unverifiable the whole comparison is refused with
    /// [`ConsistencyInputError`] — *not* silently reduced to the reports that did
    /// verify, because dropping the unverifiable one would let an attacker
    /// remove the evidence of its own divergence and make the remaining set look
    /// unanimous.
    ///
    /// # Errors
    /// Returns the offending platform if any report fails verification.
    pub fn verify_attested(
        reports: &[AttestationReport],
    ) -> Result<Option<ConsistencyViolation>, ConsistencyInputError> {
        let mut hashes: Vec<(TeePlatform, Hash256)> = Vec::with_capacity(reports.len());
        for report in reports {
            let ok = report.nonce != [0u8; 32]
                && !report.code_measurement.is_zero()
                && matches!(AttestationVerifier::verify(report), Ok(true));
            if !ok {
                return Err(ConsistencyInputError::UnverifiedReport(report.platform));
            }
            hashes.push((report.platform, report.code_measurement));
        }
        Ok(Self::verify(&hashes))
    }

    pub fn verify(hashes: &[(TeePlatform, Hash256)]) -> Option<ConsistencyViolation> {
        for i in 0..hashes.len() {
            for j in (i+1)..hashes.len() {
                if hashes[i].1 != hashes[j].1 {
                    return Some(ConsistencyViolation {
                        platform_a: hashes[i].0, platform_b: hashes[j].0,
                        hash_a: hashes[i].1, hash_b: hashes[j].1,
                    });
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    // --- §6.4z6 / WU-01 e2e i18: cross-platform 5-TEE consistency FROM ATTESTATION ---

    fn attested(platform: super::TeePlatform, m: aevor_core::primitives::Hash256)
        -> aevor_core::tee::AttestationReport
    {
        aevor_tee::attestation::seal(aevor_core::tee::AttestationReport {
            platform,
            raw_report: Vec::new(),
            code_measurement: m,
            signer_measurement: m,
            nonce: [9u8; 32],
            is_production: true,
            svn: 1,
            user_data: Vec::new(),
        })
    }

    fn all_five(m: aevor_core::primitives::Hash256) -> Vec<aevor_core::tee::AttestationReport> {
        [
            super::TeePlatform::IntelSgx,
            super::TeePlatform::AmdSev,
            super::TeePlatform::ArmTrustZone,
            super::TeePlatform::RiscvKeystone,
            super::TeePlatform::AwsNitro,
        ]
        .into_iter()
        .map(|p| attested(p, m))
        .collect()
    }

    #[test]
    fn all_five_attested_platforms_agreeing_is_consistent() {
        let m = aevor_core::primitives::Hash256([7u8; 32]);
        let out = super::CrossPlatformVerifier::verify_attested(&all_five(m)).expect("all verified");
        assert!(out.is_none(), "five agreeing platforms must show no violation");
    }

    #[test]
    fn a_divergent_attested_platform_is_reported() {
        let m = aevor_core::primitives::Hash256([7u8; 32]);
        let mut reports = all_five(m);
        reports[2] = attested(super::TeePlatform::ArmTrustZone, aevor_core::primitives::Hash256([9u8; 32]));
        let violation = super::CrossPlatformVerifier::verify_attested(&reports)
            .expect("all verified")
            .expect("divergence must be reported");
        assert!(
            violation.platform_a == super::TeePlatform::ArmTrustZone
                || violation.platform_b == super::TeePlatform::ArmTrustZone,
            "the violation must name the diverging platform"
        );
        assert_ne!(violation.hash_a, violation.hash_b, "and record both measurements");
    }

    // --- SECURITY / NEGATIVE ---

    #[test]
    fn an_unverifiable_report_refuses_the_whole_comparison() {
        // The critical property: an unverifiable report is NOT silently dropped.
        // Dropping it would let an attacker delete the evidence of its own
        // divergence and leave the remaining set looking unanimous.
        let m = aevor_core::primitives::Hash256([7u8; 32]);
        let mut reports = all_five(m);
        reports[1].raw_report = vec![0xFF; 64]; // forged
        let err = super::CrossPlatformVerifier::verify_attested(&reports)
            .expect_err("must refuse, not silently reduce the set");
        assert_eq!(
            err,
            super::ConsistencyInputError::UnverifiedReport(super::TeePlatform::AmdSev)
        );
    }

    #[test]
    fn a_forged_divergent_report_cannot_hide_by_being_unverifiable() {
        // An attacker whose enclave diverges cannot escape detection by also
        // corrupting its attestation: the comparison is refused outright rather
        // than proceeding without it.
        let m = aevor_core::primitives::Hash256([7u8; 32]);
        let mut reports = all_five(m);
        reports[4] = attested(super::TeePlatform::AwsNitro, aevor_core::primitives::Hash256([3u8; 32]));
        reports[4].raw_report.clear(); // unsealed
        assert!(super::CrossPlatformVerifier::verify_attested(&reports).is_err());
    }

    #[test]
    fn a_stale_report_refuses_the_comparison() {
        let m = aevor_core::primitives::Hash256([7u8; 32]);
        let mut reports = all_five(m);
        reports[0].nonce = [0u8; 32];
        assert!(super::CrossPlatformVerifier::verify_attested(&reports).is_err());
    }

    #[test]
    fn a_degenerate_measurement_refuses_the_comparison() {
        let mut reports = all_five(aevor_core::primitives::Hash256([7u8; 32]));
        reports[3] = attested(super::TeePlatform::RiscvKeystone, aevor_core::primitives::Hash256::ZERO);
        assert!(super::CrossPlatformVerifier::verify_attested(&reports).is_err());
    }

    #[test]
    fn an_empty_attested_set_is_trivially_consistent() {
        let out = super::CrossPlatformVerifier::verify_attested(&[]).expect("no reports to verify");
        assert!(out.is_none());
    }

    use super::*;
    use aevor_core::tee::TeePlatform;
    use aevor_core::primitives::Hash256;

    fn h(n: u8) -> Hash256 { Hash256([n; 32]) }

    const ALL_PLATFORMS: [TeePlatform; 5] = [
        TeePlatform::IntelSgx, TeePlatform::AmdSev, TeePlatform::ArmTrustZone,
        TeePlatform::RiscvKeystone, TeePlatform::AwsNitro,
    ];

    // ── CrossPlatformVerifier (core whitepaper guarantee) ───────────────

    #[test]
    fn all_five_platforms_consistent_same_hash() {
        // Core guarantee: identical inputs → identical outputs across all platforms
        let hashes: Vec<(TeePlatform, Hash256)> = ALL_PLATFORMS.iter()
            .map(|&p| (p, h(0xAB))).collect();
        assert!(CrossPlatformVerifier::verify(&hashes).is_none());
    }

    #[test]
    fn divergence_detected_between_two_platforms() {
        let hashes = vec![
            (TeePlatform::IntelSgx, h(1)),
            (TeePlatform::AmdSev, h(1)),
            (TeePlatform::ArmTrustZone, h(99)), // diverges
            (TeePlatform::RiscvKeystone, h(1)),
        ];
        let violation = CrossPlatformVerifier::verify(&hashes);
        assert!(violation.is_some());
        let v = violation.unwrap();
        assert_ne!(v.hash_a, v.hash_b);
    }

    #[test]
    fn empty_and_single_platform_always_consistent() {
        assert!(CrossPlatformVerifier::verify(&[]).is_none());
        assert!(CrossPlatformVerifier::verify(&[(TeePlatform::IntelSgx, h(5))]).is_none());
    }

    #[test]
    fn violation_reports_correct_platforms() {
        let hashes = vec![
            (TeePlatform::IntelSgx, h(1)),
            (TeePlatform::AmdSev, h(2)), // different
        ];
        let v = CrossPlatformVerifier::verify(&hashes).unwrap();
        assert!(v.platform_a == TeePlatform::IntelSgx || v.platform_b == TeePlatform::IntelSgx);
        assert!(v.platform_a == TeePlatform::AmdSev || v.platform_b == TeePlatform::AmdSev);
    }

    // ── PlatformSecurityAudit ────────────────────────────────────────────

    #[test]
    fn audit_passes_when_no_failures() {
        let audit = PlatformSecurityAudit {
            platform: TeePlatform::AwsNitro,
            checks_passed: 10,
            checks_failed: 0,
            issues: vec![],
        };
        assert_eq!(audit.checks_failed, 0);
        assert!(audit.issues.is_empty());
    }

    #[test]
    fn compliance_report_overall_not_compliant_when_any_audit_fails() {
        let report = PlatformComplianceReport {
            audits: vec![
                PlatformSecurityAudit { platform: TeePlatform::IntelSgx, checks_passed: 5, checks_failed: 1, issues: vec!["SVN too low".into()] },
            ],
            overall_compliant: false,
        };
        assert!(!report.overall_compliant);
        assert_eq!(report.audits[0].checks_failed, 1);
    }
}
