//! TEE operation metrics.
use serde::{Deserialize, Serialize};
use aevor_core::tee::TeePlatform;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TeeMetrics { pub platform: TeePlatform, pub requests: u64, pub avg_latency_ms: f64 }
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AttestationLatency { pub platform: TeePlatform, pub avg_ms: f64, pub p99_ms: f64 }
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExecutionOverhead { pub platform: TeePlatform, pub overhead_pct: f64 }
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PlatformUtilization { pub platform: TeePlatform, pub utilization_pct: f64 }
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TeeSummary { pub platforms: Vec<TeeMetrics>, pub total_requests: u64 }

// ── Collection (§6.4z #12: the TEE layer EMITS, aevor-metrics COLLECTS) ──
//
// Until now this module held only data shapes with nothing to fill them: the
// attestation path produced no observations and nothing here could record any.
// `TeeMetricsCollector` closes that.
//
// # The non-leakage guarantee
//
// `record_attestation` deliberately takes the whole `AttestationReport` — which
// *does* carry `user_data` (the bound outcome digest) and measurements — and
// stores **only the platform and numeric aggregates**. Observability must never
// become a side channel: object plaintext, `user_data`, nonces and measurements
// are read for dispatch and dropped, never retained. This is enforced by a test
// that searches the serialized metrics for bytes of the report's payload.

use std::collections::HashMap;

use aevor_core::tee::AttestationReport;

/// Per-platform running aggregates for one TEE platform.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct PlatformCounters {
    /// Attestations observed.
    pub observed: u64,
    /// Attestations that passed verification.
    pub verified: u64,
    /// Sum of observed latencies, in milliseconds (kept for an exact mean).
    pub total_latency_ms: f64,
    /// Highest latency observed, in milliseconds.
    pub max_latency_ms: f64,
}

impl PlatformCounters {
    /// Mean attestation latency in milliseconds (`0.0` when nothing observed).
    #[must_use]
    #[allow(clippy::cast_precision_loss)] // counts are observation tallies; f64 is exact to 2^53
    pub fn avg_latency_ms(&self) -> f64 {
        if self.observed == 0 {
            0.0
        } else {
            self.total_latency_ms / self.observed as f64
        }
    }

    /// Fraction of observed attestations that verified (`0.0` when none observed).
    ///
    /// A falling value here is an operational signal: enclaves are producing
    /// attestations the network refuses.
    #[must_use]
    #[allow(clippy::cast_precision_loss)] // counts are observation tallies; f64 is exact to 2^53
    pub fn verification_rate(&self) -> f64 {
        if self.observed == 0 {
            0.0
        } else {
            self.verified as f64 / self.observed as f64
        }
    }

    /// Attestations that failed verification.
    #[must_use]
    pub fn rejected(&self) -> u64 {
        self.observed.saturating_sub(self.verified)
    }
}

/// Collects TEE attestation observations, aggregated per platform.
///
/// Records **only** platform identity and numeric measurements. Nothing derived
/// from an attestation's payload is retained.
#[derive(Clone, Debug, Default)]
pub struct TeeMetricsCollector {
    per_platform: HashMap<TeePlatform, PlatformCounters>,
}

impl TeeMetricsCollector {
    /// A collector with no observations.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one attestation observation.
    ///
    /// The report is inspected for its **platform only**; its `user_data`,
    /// `code_measurement`, `signer_measurement`, `nonce` and `raw_report` are
    /// never stored.
    pub fn record_attestation(
        &mut self,
        report: &AttestationReport,
        latency_ms: f64,
        verified: bool,
    ) {
        let c = self.per_platform.entry(report.platform).or_default();
        c.observed = c.observed.saturating_add(1);
        if verified {
            c.verified = c.verified.saturating_add(1);
        }
        if latency_ms.is_finite() && latency_ms > 0.0 {
            c.total_latency_ms += latency_ms;
            if latency_ms > c.max_latency_ms {
                c.max_latency_ms = latency_ms;
            }
        }
    }

    /// Counters for one platform, if anything has been observed for it.
    #[must_use]
    pub fn platform(&self, platform: TeePlatform) -> Option<&PlatformCounters> {
        self.per_platform.get(&platform)
    }

    /// How many distinct platforms have been observed.
    ///
    /// This is the operational view of hardware diversity: attestation
    /// concentrated in one family is weaker than the same volume spread across
    /// several, even though the totals look identical.
    #[must_use]
    pub fn platform_diversity(&self) -> usize {
        self.per_platform.len()
    }

    /// Total attestations observed across all platforms.
    #[must_use]
    pub fn total_observed(&self) -> u64 {
        self.per_platform.values().map(|c| c.observed).sum()
    }

    /// Total attestations that failed verification across all platforms.
    #[must_use]
    pub fn total_rejected(&self) -> u64 {
        self.per_platform.values().map(PlatformCounters::rejected).sum()
    }

    /// A serializable summary of what has been observed.
    #[must_use]
    pub fn summary(&self) -> TeeSummary {
        TeeSummary {
            platforms: self
                .per_platform
                .iter()
                .map(|(platform, c)| TeeMetrics {
                    platform: *platform,
                    requests: c.observed,
                    avg_latency_ms: c.avg_latency_ms(),
                })
                .collect(),
            total_requests: self.total_observed(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aevor_core::primitives::Hash256;

    fn report(platform: TeePlatform) -> AttestationReport {
        AttestationReport {
            platform,
            raw_report: vec![0xAB; 16],
            code_measurement: Hash256([0x11; 32]),
            signer_measurement: Hash256([0x22; 32]),
            nonce: [0x33; 32],
            is_production: true,
            svn: 1,
            user_data: vec![0xDE, 0xAD, 0xBE, 0xEF],
        }
    }

    // --- CAPABILITY: the TEE layer emits, metrics collects ---

    #[test]
    fn observations_are_aggregated_per_platform() {
        let mut c = TeeMetricsCollector::new();
        c.record_attestation(&report(TeePlatform::IntelSgx), 10.0, true);
        c.record_attestation(&report(TeePlatform::IntelSgx), 20.0, true);
        c.record_attestation(&report(TeePlatform::AwsNitro), 5.0, true);

        let sgx = c.platform(TeePlatform::IntelSgx).expect("sgx observed");
        assert_eq!(sgx.observed, 2);
        assert!((sgx.avg_latency_ms() - 15.0).abs() < f64::EPSILON);
        assert!((sgx.max_latency_ms - 20.0).abs() < f64::EPSILON);
        assert_eq!(c.total_observed(), 3);
    }

    #[test]
    fn verification_failures_are_visible() {
        let mut c = TeeMetricsCollector::new();
        c.record_attestation(&report(TeePlatform::AmdSev), 1.0, true);
        c.record_attestation(&report(TeePlatform::AmdSev), 1.0, false);
        let sev = c.platform(TeePlatform::AmdSev).expect("observed");
        assert_eq!(sev.rejected(), 1);
        assert!((sev.verification_rate() - 0.5).abs() < f64::EPSILON);
        assert_eq!(c.total_rejected(), 1);
    }

    #[test]
    fn platform_diversity_counts_distinct_families() {
        let mut c = TeeMetricsCollector::new();
        for _ in 0..10 {
            c.record_attestation(&report(TeePlatform::IntelSgx), 1.0, true);
        }
        assert_eq!(c.platform_diversity(), 1, "ten of one family is not diversity");
        c.record_attestation(&report(TeePlatform::RiscvKeystone), 1.0, true);
        assert_eq!(c.platform_diversity(), 2);
    }

    #[test]
    fn an_empty_collector_reports_zeroes_not_errors() {
        let c = TeeMetricsCollector::new();
        assert_eq!(c.total_observed(), 0);
        assert_eq!(c.platform_diversity(), 0);
        assert!(c.summary().platforms.is_empty());
        assert!(c.platform(TeePlatform::IntelSgx).is_none());
    }

    #[test]
    fn all_five_platforms_can_be_observed() {
        let mut c = TeeMetricsCollector::new();
        for p in [
            TeePlatform::IntelSgx,
            TeePlatform::AmdSev,
            TeePlatform::ArmTrustZone,
            TeePlatform::RiscvKeystone,
            TeePlatform::AwsNitro,
        ] {
            c.record_attestation(&report(p), 1.0, true);
        }
        assert_eq!(c.platform_diversity(), 5);
        assert_eq!(c.summary().platforms.len(), 5);
    }

    // --- SECURITY: observability must never become a side channel ---

    #[test]
    fn metrics_never_retain_attestation_payload() {
        // The collector is handed a full report containing user_data, real
        // measurements, a nonce and a raw quote. None of it may survive into the
        // metrics, or observability becomes a leakage path.
        let mut c = TeeMetricsCollector::new();
        let r = report(TeePlatform::IntelSgx);
        c.record_attestation(&r, 12.0, true);

        let serialized = serde_json::to_vec(&c.summary()).expect("serialize summary");

        let needles: [&[u8]; 4] = [
            &r.user_data,
            r.code_measurement.as_bytes(),
            r.signer_measurement.as_bytes(),
            &r.nonce,
        ];
        for needle in needles {
            assert!(
                !serialized
                    .windows(needle.len())
                    .any(|w| w == needle),
                "metrics must not retain any attestation payload bytes"
            );
        }
    }

    #[test]
    fn a_nonsensical_latency_cannot_corrupt_the_aggregate() {
        // A misbehaving emitter must not be able to poison the mean with NaN,
        // infinity or a negative duration.
        let mut c = TeeMetricsCollector::new();
        let r = report(TeePlatform::IntelSgx);
        c.record_attestation(&r, f64::NAN, true);
        c.record_attestation(&r, f64::INFINITY, true);
        c.record_attestation(&r, -5.0, true);
        c.record_attestation(&r, 10.0, true);

        let m = c.platform(TeePlatform::IntelSgx).expect("observed");
        assert_eq!(m.observed, 4, "every observation is still counted");
        assert!(m.avg_latency_ms().is_finite(), "the mean must stay finite");
        assert!((m.max_latency_ms - 10.0).abs() < f64::EPSILON);
    }

    #[test]
    fn counters_saturate_rather_than_overflow() {
        let mut c = TeeMetricsCollector::new();
        let r = report(TeePlatform::IntelSgx);
        c.record_attestation(&r, 1.0, true);
        if let Some(entry) = c.per_platform.get_mut(&TeePlatform::IntelSgx) {
            entry.observed = u64::MAX;
            entry.verified = u64::MAX;
        }
        c.record_attestation(&r, 1.0, true);
        let m = c.platform(TeePlatform::IntelSgx).expect("observed");
        assert_eq!(m.observed, u64::MAX, "must saturate, never wrap");
        assert_eq!(m.rejected(), 0);
    }
}
