//! Performance metrics: TPS, latency, parallelism.
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ThroughputMetric { pub period_ms: u64, pub transactions: u64, pub tps: f64 }
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LatencyMetric { pub p50_ms: f64, pub p95_ms: f64, pub p99_ms: f64 }
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ParallelismMetric { pub lanes: usize, pub utilization_pct: f64 }
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GasMetric { pub avg_per_tx: u64, pub total_block: u64, pub utilization_pct: f64 }
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PerformanceSummary { pub throughput: ThroughputMetric, pub latency: LatencyMetric, pub parallelism: ParallelismMetric }
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct TpsReading { pub tps: f64, pub timestamp_round: u64 }

// ── Execution outcome collection (§6.4v: execution EMITS, aevor-metrics COLLECTS) ──
//
// `aevor-execution` previously kept its own `ExecutionMetrics` and a separate
// `speculative::ConflictAnalysisMetrics` (rejection rate) — two private tallies
// that nothing collected and nothing could aggregate across the node. Their
// capability is preserved here, in the crate whose job is collection.
//
// The rejection rate is the operationally important figure: it is the fraction
// of submitted transactions the pre-execution conflict pass turned away. A
// rising value means contention, not failure — the conflicts are being caught
// *before* execution, which is the design working.

/// Collects execution outcomes across batches.
///
/// Records only counts and gas totals — never transaction payloads or object
/// contents, for the same reason the TEE collector does not: observability must
/// not become a side channel.
#[derive(Clone, Copy, Debug, Default)]
pub struct ExecutionOutcomeCollector {
    submitted: u64,
    executed: u64,
    rejected_pre_execution: u64,
    failed_during_execution: u64,
    total_gas: u64,
}

impl ExecutionOutcomeCollector {
    /// A collector with no observations.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a transaction that executed successfully.
    pub fn record_executed(&mut self, gas_used: u64) {
        self.submitted = self.submitted.saturating_add(1);
        self.executed = self.executed.saturating_add(1);
        self.total_gas = self.total_gas.saturating_add(gas_used);
    }

    /// Record a transaction rejected by the pre-execution conflict pass.
    ///
    /// This never executed, so it contributes no gas — recording it as executed
    /// would overstate throughput.
    pub fn record_rejected_pre_execution(&mut self) {
        self.submitted = self.submitted.saturating_add(1);
        self.rejected_pre_execution = self.rejected_pre_execution.saturating_add(1);
    }

    /// Record a transaction that began executing and failed (gas exhaustion,
    /// privacy violation, execution error). It committed no state, but it did
    /// consume the gas it burned before failing.
    pub fn record_failed(&mut self, gas_used: u64) {
        self.submitted = self.submitted.saturating_add(1);
        self.failed_during_execution = self.failed_during_execution.saturating_add(1);
        self.total_gas = self.total_gas.saturating_add(gas_used);
    }

    /// Transactions submitted (executed + rejected + failed).
    #[must_use]
    pub fn submitted(&self) -> u64 {
        self.submitted
    }

    /// Transactions that executed successfully.
    #[must_use]
    pub fn executed(&self) -> u64 {
        self.executed
    }

    /// Transactions rejected before execution began.
    #[must_use]
    pub fn rejected_pre_execution(&self) -> u64 {
        self.rejected_pre_execution
    }

    /// Transactions that failed during execution.
    #[must_use]
    pub fn failed_during_execution(&self) -> u64 {
        self.failed_during_execution
    }

    /// Total gas accounted across executed and failed transactions.
    #[must_use]
    pub fn total_gas(&self) -> u64 {
        self.total_gas
    }

    /// Fraction of submitted transactions turned away by the pre-execution
    /// conflict pass (`0.0` when nothing submitted).
    ///
    /// Preserves the capability formerly held by
    /// `aevor-execution::speculative::ConflictAnalysisMetrics::rejection_rate`.
    #[must_use]
    #[allow(clippy::cast_precision_loss)] // tallies; f64 is exact to 2^53
    pub fn rejection_rate(&self) -> f64 {
        if self.submitted == 0 {
            0.0
        } else {
            self.rejected_pre_execution as f64 / self.submitted as f64
        }
    }

    /// Fraction of submitted transactions that executed successfully.
    #[must_use]
    #[allow(clippy::cast_precision_loss)] // tallies; f64 is exact to 2^53
    pub fn success_rate(&self) -> f64 {
        if self.submitted == 0 {
            0.0
        } else {
            self.executed as f64 / self.submitted as f64
        }
    }

    /// Mean gas per transaction that actually consumed gas (`0` when none did).
    #[must_use]
    pub fn avg_gas(&self) -> u64 {
        let consuming = self.executed.saturating_add(self.failed_during_execution);
        self.total_gas.checked_div(consuming).unwrap_or(0)
    }
}

#[cfg(test)]
mod execution_outcome_tests {
    use super::ExecutionOutcomeCollector;

    #[test]
    fn outcomes_are_tallied_by_kind() {
        let mut c = ExecutionOutcomeCollector::new();
        c.record_executed(100);
        c.record_executed(200);
        c.record_rejected_pre_execution();
        c.record_failed(50);

        assert_eq!(c.submitted(), 4);
        assert_eq!(c.executed(), 2);
        assert_eq!(c.rejected_pre_execution(), 1);
        assert_eq!(c.failed_during_execution(), 1);
    }

    #[test]
    fn the_rejection_rate_capability_is_preserved() {
        // Formerly aevor-execution::speculative::ConflictAnalysisMetrics.
        let mut c = ExecutionOutcomeCollector::new();
        c.record_executed(10);
        c.record_rejected_pre_execution();
        assert!((c.rejection_rate() - 0.5).abs() < f64::EPSILON);
        assert!((c.success_rate() - 0.5).abs() < f64::EPSILON);
    }

    #[test]
    fn a_rejected_transaction_contributes_no_gas() {
        // It never executed, so counting its gas would overstate throughput.
        let mut c = ExecutionOutcomeCollector::new();
        c.record_executed(100);
        c.record_rejected_pre_execution();
        assert_eq!(c.total_gas(), 100);
        assert_eq!(c.avg_gas(), 100, "the mean is over gas-consuming txs only");
    }

    #[test]
    fn a_failed_transaction_still_accounts_its_burned_gas() {
        let mut c = ExecutionOutcomeCollector::new();
        c.record_failed(70);
        assert_eq!(c.total_gas(), 70);
        assert_eq!(c.executed(), 0, "failing is not success");
        assert!((c.success_rate() - 0.0).abs() < f64::EPSILON);
    }

    #[test]
    fn an_empty_collector_reports_zeroes_not_errors() {
        let c = ExecutionOutcomeCollector::new();
        assert_eq!(c.submitted(), 0);
        assert_eq!(c.avg_gas(), 0);
        assert!((c.rejection_rate() - 0.0).abs() < f64::EPSILON);
        assert!((c.success_rate() - 0.0).abs() < f64::EPSILON);
    }

    #[test]
    fn tallies_saturate_rather_than_overflow() {
        let mut c = ExecutionOutcomeCollector::new();
        c.submitted = u64::MAX;
        c.executed = u64::MAX;
        c.total_gas = u64::MAX;
        c.record_executed(1);
        assert_eq!(c.submitted(), u64::MAX, "must saturate, never wrap");
        assert_eq!(c.total_gas(), u64::MAX);
    }
}
