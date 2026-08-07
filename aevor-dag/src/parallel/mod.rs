//! Parallel execution lane assignment from DAG analysis.

use serde::{Deserialize, Serialize};
use aevor_core::primitives::TransactionHash;
use aevor_core::execution::ExecutionLane;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ParallelLane {
    pub lane: ExecutionLane,
    pub transactions: Vec<TransactionHash>,
    pub dependencies_on_lanes: Vec<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LaneAssignment {
    pub transaction: TransactionHash,
    pub lane: ExecutionLane,
}

/// Incrementally accumulates transactions into lanes.
///
/// # Why this exists (restored capability — §6.4b compare-superset)
///
/// [`WorkloadDistributor::distribute`] is **one-shot**: it takes a complete set
/// of transactions and returns their assignments. That is the right shape when
/// the whole batch is known up front, but not when assignments arrive
/// incrementally — a scheduler filling lanes as transactions are admitted, or an
/// executor recording which lane actually ran which transaction.
///
/// This accumulator was originally `aevor-vm::parallel::ExecutionLaneManager`.
/// It was **deleted rather than compared** when that module was consolidated,
/// which dropped a capability the canonical engine did not have — a mistake
/// caught on review and corrected here. `ParallelLane` holds per-lane
/// transactions but is a data record, not a mutable accumulator.
#[derive(Clone, Debug)]
pub struct ExecutionLaneManager {
    lanes: Vec<Vec<TransactionHash>>,
}

impl ExecutionLaneManager {
    /// Create a manager with `count` empty lanes.
    #[must_use]
    pub fn new(count: usize) -> Self {
        Self {
            lanes: vec![Vec::new(); count],
        }
    }

    /// Assign a transaction to a lane.
    ///
    /// An out-of-range lane is ignored rather than panicking or silently
    /// widening the lane set: a scheduler bug must not be able to invent a lane
    /// that the round was not configured for.
    pub fn assign(&mut self, tx: TransactionHash, lane: ExecutionLane) {
        let idx = lane.0 as usize;
        if let Some(l) = self.lanes.get_mut(idx) {
            l.push(tx);
        }
    }

    /// Number of configured lanes.
    #[must_use]
    pub fn lane_count(&self) -> usize {
        self.lanes.len()
    }

    /// Transactions assigned to a lane, if the lane exists.
    #[must_use]
    pub fn lane(&self, lane: ExecutionLane) -> Option<&[TransactionHash]> {
        self.lanes.get(lane.0 as usize).map(Vec::as_slice)
    }

    /// Total transactions assigned across all lanes.
    #[must_use]
    pub fn assigned_count(&self) -> usize {
        self.lanes.iter().map(Vec::len).sum()
    }

    /// Whether every lane holds at least one transaction — the condition under
    /// which all configured parallelism is actually being used.
    #[must_use]
    pub fn all_lanes_used(&self) -> bool {
        !self.lanes.is_empty() && self.lanes.iter().all(|l| !l.is_empty())
    }
}

pub struct WorkloadDistributor;

impl WorkloadDistributor {
    pub fn distribute(
        transactions: &[TransactionHash],
        lane_count: usize,
    ) -> Vec<ParallelLane> {
        let per_lane = transactions.len().div_ceil(lane_count);
        transactions
            .chunks(per_lane.max(1))
            .enumerate()
            .map(|(i, chunk)| ParallelLane {
                lane: ExecutionLane(u32::try_from(i).unwrap_or(u32::MAX)),
                transactions: chunk.to_vec(),
                dependencies_on_lanes: Vec::new(),
            })
            .collect()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ParallelismFactor {
    pub total_transactions: usize,
    pub parallel_transactions: usize,
    pub factor: f64,
}

impl ParallelismFactor {
    #[allow(clippy::cast_precision_loss)] // parallelism ratio: precision loss acceptable
    pub fn compute(total: usize, serial: usize) -> Self {
        let parallel = total.saturating_sub(serial);
        let factor = if total == 0 { 1.0 } else { 1.0 + parallel as f64 / total as f64 };
        Self { total_transactions: total, parallel_transactions: parallel, factor }
    }
}

/// Estimates the minimum available concurrency for a Micro-DAG batch.
///
/// Returns the number of root entries — transactions that can start executing
/// immediately with no predecessors. This is a lower bound on achievable
/// parallelism: deeper parallel groups within the DAG provide additional
/// concurrency that is not counted here. The true parallelism scales with
/// the size of independent transaction sets, unbounded by architecture.
pub struct ConcurrencyEstimator;

impl ConcurrencyEstimator {
    /// Minimum concurrency: root entries (no incoming dependencies).
    pub fn estimate(dag: &crate::micro_dag::MicroDag) -> usize {
        dag.root_entries().len().max(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aevor_core::primitives::{Hash256, TransactionHash};

    fn tx(n: u8) -> TransactionHash { Hash256([n; 32]) }

    // ===== §6.4b — ExecutionLaneManager, restored (was dropped without comparison) =====

    #[test]
    fn transactions_accumulate_into_their_assigned_lane() {
        let mut m = ExecutionLaneManager::new(3);
        m.assign(tx(1), ExecutionLane(0));
        m.assign(tx(2), ExecutionLane(0));
        m.assign(tx(3), ExecutionLane(1));
        assert_eq!(m.lane(ExecutionLane(0)), Some(&[tx(1), tx(2)][..]));
        assert_eq!(m.lane(ExecutionLane(1)), Some(&[tx(3)][..]));
        assert_eq!(m.assigned_count(), 3);
    }

    #[test]
    fn an_empty_lane_is_present_but_empty() {
        let m = ExecutionLaneManager::new(2);
        assert_eq!(m.lane(ExecutionLane(0)), Some(&[][..]));
        assert_eq!(m.lane_count(), 2);
    }

    #[test]
    fn all_lanes_used_reflects_actual_saturation() {
        let mut m = ExecutionLaneManager::new(2);
        assert!(!m.all_lanes_used(), "empty lanes are not in use");
        m.assign(tx(1), ExecutionLane(0));
        assert!(!m.all_lanes_used(), "one empty lane remains");
        m.assign(tx(2), ExecutionLane(1));
        assert!(m.all_lanes_used());
    }

    #[test]
    fn a_zero_lane_manager_uses_nothing_by_definition() {
        let m = ExecutionLaneManager::new(0);
        assert!(!m.all_lanes_used(), "no lanes configured means nothing is in use");
        assert_eq!(m.assigned_count(), 0);
    }

    // --- SECURITY / NEGATIVE ---

    #[test]
    fn an_out_of_range_lane_is_refused_not_invented() {
        // A scheduler bug must not be able to widen the lane set beyond what
        // the round was configured for.
        let mut m = ExecutionLaneManager::new(2);
        m.assign(tx(1), ExecutionLane(9));
        assert_eq!(m.assigned_count(), 0, "an invalid lane must not silently accept work");
        assert_eq!(m.lane(ExecutionLane(9)), None);
    }

    #[test]
    fn accumulation_is_incremental_not_a_replacement() {
        // Assigning must never overwrite what a lane already holds.
        let mut m = ExecutionLaneManager::new(1);
        m.assign(tx(1), ExecutionLane(0));
        m.assign(tx(2), ExecutionLane(0));
        assert_eq!(m.lane(ExecutionLane(0)).map(<[_]>::len), Some(2));
    }

    #[test]
    fn distribute_single_lane_gets_all_transactions() {
        let txs = vec![tx(1), tx(2), tx(3)];
        let lanes = WorkloadDistributor::distribute(&txs, 1);
        assert_eq!(lanes.len(), 1);
        assert_eq!(lanes[0].transactions.len(), 3);
        assert_eq!(lanes[0].lane.id(), 0);
    }

    #[test]
    fn distribute_even_split_across_lanes() {
        let txs: Vec<TransactionHash> = (1..=4).map(tx).collect();
        let lanes = WorkloadDistributor::distribute(&txs, 2);
        assert_eq!(lanes.len(), 2);
        assert_eq!(lanes[0].transactions.len(), 2);
        assert_eq!(lanes[1].transactions.len(), 2);
        assert_eq!(lanes[0].lane.id(), 0);
        assert_eq!(lanes[1].lane.id(), 1);
    }

    #[test]
    fn distribute_more_lanes_than_transactions() {
        let txs = vec![tx(1), tx(2)];
        let lanes = WorkloadDistributor::distribute(&txs, 5);
        // Each tx goes to its own lane; only 2 lanes produced
        assert_eq!(lanes.len(), 2);
        for lane in &lanes {
            assert_eq!(lane.transactions.len(), 1);
        }
    }

    #[test]
    fn distribute_preserves_all_transactions() {
        let txs: Vec<TransactionHash> = (0..=9).map(tx).collect();
        let lanes = WorkloadDistributor::distribute(&txs, 3);
        let total: usize = lanes.iter().map(|l| l.transactions.len()).sum();
        assert_eq!(total, 10);
    }

    #[test]
    fn distribute_no_dependencies_initially() {
        let txs = vec![tx(1), tx(2)];
        let lanes = WorkloadDistributor::distribute(&txs, 2);
        assert!(lanes.iter().all(|l| l.dependencies_on_lanes.is_empty()));
    }

    #[test]
    fn parallelism_factor_all_parallel() {
        // 0 serial transactions → factor = 1.0 + n/n = 2.0
        let pf = ParallelismFactor::compute(10, 0);
        assert_eq!(pf.parallel_transactions, 10);
        assert!((pf.factor - 2.0).abs() < 1e-9);
    }

    #[test]
    fn parallelism_factor_all_serial() {
        // All 10 serial → 0 parallel → factor = 1.0 + 0/10 = 1.0
        let pf = ParallelismFactor::compute(10, 10);
        assert_eq!(pf.parallel_transactions, 0);
        assert!((pf.factor - 1.0).abs() < 1e-9);
    }

    #[test]
    fn parallelism_factor_zero_total_returns_one() {
        let pf = ParallelismFactor::compute(0, 0);
        assert!((pf.factor - 1.0).abs() < 1e-9);
    }
}
