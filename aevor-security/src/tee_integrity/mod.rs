//! TEE integrity monitoring and compromise detection.

use serde::{Deserialize, Serialize};
use aevor_core::primitives::Hash256;
use aevor_core::tee::{AttestationReport, TeePlatform};
use aevor_tee::attestation::AttestationVerifier;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EnclaveIntegrityProof { pub platform: TeePlatform, pub measurement: Hash256, pub timestamp_round: u64 }

impl EnclaveIntegrityProof {
    /// Build an integrity proof **from a verified attestation** (§6.4z6).
    ///
    /// # Why this exists
    ///
    /// The monitor previously accepted a hand-built proof: a caller supplied a
    /// platform and a measurement and the monitor took them at face value. That
    /// meant integrity monitoring ran on **asserted** measurements rather than
    /// **attested** ones — a compromised or buggy validator could feed the
    /// monitor whatever measurement it liked and the monitor would report the
    /// set as consistent. Monitoring that can be told what to see is not
    /// monitoring.
    ///
    /// This constructor grounds the proof in `aevor-tee`: the report must pass
    /// the canonical five-platform verifier, be fresh, and carry a
    /// non-degenerate measurement. Anything else yields `None` — so an
    /// unverifiable attestation cannot enter the integrity record at all.
    #[must_use]
    pub fn from_verified_attestation(report: &AttestationReport, round: u64) -> Option<Self> {
        if report.nonce == [0u8; 32] {
            return None;
        }
        if report.code_measurement.is_zero() {
            return None;
        }
        match AttestationVerifier::verify(report) {
            Ok(true) => Some(Self {
                platform: report.platform,
                measurement: report.code_measurement,
                timestamp_round: round,
            }),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CompromiseIndicator { pub platform: TeePlatform, pub indicator: String, pub confidence: u8 }

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IntegrityViolationResponse { pub action: String, pub validator_isolated: bool }

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TeeHealthStatus { pub platform: TeePlatform, pub is_healthy: bool, pub last_checked_round: u64 }

pub struct TeeIntegrityMonitor { proofs: Vec<EnclaveIntegrityProof> }
impl TeeIntegrityMonitor {
    pub fn new() -> Self { Self { proofs: Vec::new() } }
    pub fn record(&mut self, proof: EnclaveIntegrityProof) { self.proofs.push(proof); }

    /// Record integrity **only from a verified attestation**.
    ///
    /// Returns `true` if the attestation verified and was recorded, `false` if
    /// it was refused. This is the entry point the node should use: it makes it
    /// impossible to enter an unattested measurement into the integrity record
    /// by accident.
    pub fn record_attested(&mut self, report: &AttestationReport, round: u64) -> bool {
        match EnclaveIntegrityProof::from_verified_attestation(report, round) {
            Some(proof) => {
                self.proofs.push(proof);
                true
            }
            None => false,
        }
    }

    /// How many proofs have been recorded.
    #[must_use]
    pub fn recorded(&self) -> usize {
        self.proofs.len()
    }
    pub fn is_consistent(&self, expected: &Hash256) -> bool {
        self.proofs.iter().all(|p| &p.measurement == expected)
    }
}
impl Default for TeeIntegrityMonitor { fn default() -> Self { Self::new() } }

#[cfg(test)]
mod tests {
    // --- §6.4z6 / WU-01: integrity monitoring grounded in VERIFIED attestation ---

    fn attested(platform: super::TeePlatform, measurement: aevor_core::primitives::Hash256)
        -> aevor_core::tee::AttestationReport
    {
        aevor_tee::attestation::seal(aevor_core::tee::AttestationReport {
            platform,
            raw_report: Vec::new(),
            code_measurement: measurement,
            signer_measurement: measurement,
            nonce: [9u8; 32],
            is_production: true,
            svn: 1,
            user_data: Vec::new(),
        })
    }

    #[test]
    fn a_verified_attestation_becomes_an_integrity_proof() {
        let m = aevor_core::primitives::Hash256([7u8; 32]);
        let proof = super::EnclaveIntegrityProof::from_verified_attestation(&attested(super::TeePlatform::IntelSgx, m), 42)
            .expect("verified");
        assert_eq!(proof.platform, super::TeePlatform::IntelSgx);
        assert_eq!(proof.measurement, m);
        assert_eq!(proof.timestamp_round, 42);
    }

    #[test]
    fn record_attested_admits_a_verified_report() {
        let mut mon = super::TeeIntegrityMonitor::new();
        let m = aevor_core::primitives::Hash256([7u8; 32]);
        assert!(mon.record_attested(&attested(super::TeePlatform::AwsNitro, m), 1));
        assert_eq!(mon.recorded(), 1);
        assert!(mon.is_consistent(&m));
    }

    #[test]
    fn all_five_platforms_can_be_recorded_from_attestation() {
        let mut mon = super::TeeIntegrityMonitor::new();
        let m = aevor_core::primitives::Hash256([7u8; 32]);
        for p in [
            super::TeePlatform::IntelSgx,
            super::TeePlatform::AmdSev,
            super::TeePlatform::ArmTrustZone,
            super::TeePlatform::RiscvKeystone,
            super::TeePlatform::AwsNitro,
        ] {
            assert!(mon.record_attested(&attested(p, m), 1));
        }
        assert_eq!(mon.recorded(), 5);
        assert!(mon.is_consistent(&m));
    }

    // --- SECURITY / NEGATIVE: monitoring must not be tellable-what-to-see ---

    #[test]
    fn a_forged_attestation_cannot_enter_the_integrity_record() {
        let mut mon = super::TeeIntegrityMonitor::new();
        let m = aevor_core::primitives::Hash256([7u8; 32]);
        let mut r = attested(super::TeePlatform::IntelSgx, m);
        r.raw_report = vec![0xFF; 64];
        assert!(!mon.record_attested(&r, 1), "a forged report must be refused");
        assert_eq!(mon.recorded(), 0, "nothing may enter the record");
    }

    #[test]
    fn an_unsealed_attestation_cannot_enter_the_integrity_record() {
        let mut mon = super::TeeIntegrityMonitor::new();
        let mut r = attested(super::TeePlatform::IntelSgx, aevor_core::primitives::Hash256([7u8; 32]));
        r.raw_report.clear();
        assert!(!mon.record_attested(&r, 1));
        assert_eq!(mon.recorded(), 0);
    }

    #[test]
    fn a_stale_attestation_cannot_enter_the_integrity_record() {
        let mut mon = super::TeeIntegrityMonitor::new();
        let mut r = attested(super::TeePlatform::IntelSgx, aevor_core::primitives::Hash256([7u8; 32]));
        r.nonce = [0u8; 32];
        assert!(!mon.record_attested(&r, 1));
    }

    #[test]
    fn a_degenerate_measurement_cannot_enter_the_integrity_record() {
        let mut mon = super::TeeIntegrityMonitor::new();
        let r = attested(super::TeePlatform::IntelSgx, aevor_core::primitives::Hash256::ZERO);
        assert!(!mon.record_attested(&r, 1), "zero measurement is never trusted");
        assert_eq!(mon.recorded(), 0);
    }

    #[test]
    fn tee_integrity_inconsistency_is_detected_across_attested_platforms() {
        // e2e i17: two enclaves attest DIFFERENT measurements for the same
        // computation — the monitor must not call the set consistent.
        let mut mon = super::TeeIntegrityMonitor::new();
        let expected = aevor_core::primitives::Hash256([7u8; 32]);
        assert!(mon.record_attested(&attested(super::TeePlatform::IntelSgx, expected), 1));
        assert!(mon.record_attested(
            &attested(super::TeePlatform::AmdSev, aevor_core::primitives::Hash256([8u8; 32])),
            1
        ));
        assert!(!mon.is_consistent(&expected), "divergence must be detected");
    }

    use super::*;
    use aevor_core::primitives::Hash256;
    use aevor_core::tee::TeePlatform;

    fn proof(platform: TeePlatform, m: u8) -> EnclaveIntegrityProof {
        EnclaveIntegrityProof { platform, measurement: Hash256([m; 32]), timestamp_round: 100 }
    }

    #[test]
    fn tee_integrity_monitor_consistent_measurements() {
        let expected = Hash256([0xAB; 32]);
        let mut mon = TeeIntegrityMonitor::new();
        mon.record(proof(TeePlatform::IntelSgx, 0xAB));
        mon.record(proof(TeePlatform::AmdSev, 0xAB));
        assert!(mon.is_consistent(&expected));
    }

    #[test]
    fn tee_integrity_monitor_detects_inconsistency() {
        let expected = Hash256([0xAB; 32]);
        let mut mon = TeeIntegrityMonitor::default();
        mon.record(proof(TeePlatform::IntelSgx, 0xAB));
        mon.record(proof(TeePlatform::ArmTrustZone, 0xFF)); // differs
        assert!(!mon.is_consistent(&expected));
    }

    #[test]
    fn tee_health_status_fields() {
        let s = TeeHealthStatus { platform: TeePlatform::AwsNitro, is_healthy: true, last_checked_round: 500 };
        assert!(s.is_healthy);
        assert_eq!(s.last_checked_round, 500);
    }
}
