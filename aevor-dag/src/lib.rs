//! # AEVOR DAG: parallel execution, and the record of what ran
//!
//! AEVOR has three graphs (`docs/review/29_CANONICAL_DESIGN_RECORD.md` §1.3a). None of them
//! needs a vote or a leader.
//!
//! | Graph | What it connects | Where it runs |
//! |---|---|---|
//! | Micro-DAG | Transactions within a lane, by the objects they declare | [`dependency`], used by `aevor-execution::composed` |
//! | Execution DAG | Calls between contracts | [`execution_dag`], filled by `aevor-vm::cross_contract` and signed with the result |
//! | Macro-DAG | Lanes of all validators | `node/src/engine/lanes.rs`; [`macro_dag`] here is an earlier form that the node does not use |
//!
//! ## Conflicts are ordered, never refused
//!
//! ```text
//! A: reads [1], writes [2]   ─┐
//! B: reads [3], writes [4]   ─┼─ share nothing: at the same time
//! C: reads [5], writes [6]   ─┘
//! D: reads [2], writes [7]    ── after A
//! E: writes [2]               ── after A and D
//! ```
//!
//! The order is fixed before anything runs, so no state is ever unwound, and nobody has to
//! send a transaction again because somebody else used the same object.
//!
//! The other modules have no user in the running node (`CHECKLIST` R-78).

#![warn(clippy::all)]
#![warn(clippy::pedantic)]
#![allow(clippy::module_name_repetitions)]
#![allow(clippy::must_use_candidate)]

// ============================================================
// MODULE DECLARATIONS
// ============================================================

/// Micro-DAG: transaction-level dependency analysis and parallel execution planning.
pub mod micro_dag;

/// Macro-DAG: concurrent block production coordination and multi-parent block management.
pub mod macro_dag;

/// Uncorrupted frontier: mathematical state advancement verification.
pub mod frontier;

/// Object dependency graph: tracking read/write sets and conflict detection.
pub mod dependency;

/// Logical ordering: dependency-based sequencing without temporal synchronization.
pub mod ordering;

/// Parallel execution planner: lane assignment and workload distribution.
/// The Execution DAG: the attested causal chain of execution (the third DAG).
/// Moved here from `aevor-vm::parallel` so this crate owns micro + macro +
/// execution DAGs (§6.4a / §6.4u).
pub mod execution_dag;

pub mod parallel;

/// DAG storage: efficient persistent storage of DAG structure.
pub mod storage;

/// Conflict resolution: detecting and resolving write-write and read-write conflicts.
pub mod conflict;

/// DAG metrics: frontier advancement rate, parallelism factor, throughput measurement.
pub mod metrics;

// ============================================================
// PRELUDE
// ============================================================

/// DAG prelude — all essential DAG types.
///
/// ```rust
/// use aevor_dag::prelude::*;
/// ```
pub mod prelude {
    pub use crate::micro_dag::{
        MicroDag, MicroDagEntry, DependencyEdge, ConflictSet,
        MicroDagAnalyzer, ParallelExecutionSet, ObjectAccessPattern,
    };
    pub use crate::macro_dag::{
        MacroDag, MacroDagBlock, BlockParents, ConcurrentProducers,
        MacroDagBuilder, ForkResolution, BlockOrdering,
    };
    pub use crate::frontier::{
        UncorruptedFrontier, FrontierBlock, FrontierAdvancement,
        FrontierProof, FrontierCorruptionDetector, FrontierState,
    };
    pub use crate::dependency::{
        ObjectDependencyGraph, DependencyNode,
        ReadWriteSet, ConflictDetector, DependencyAnalyzer,
    };
    pub use crate::ordering::{
        LogicalOrdering, TopologicalSort, DependencyOrder,
        CausalOrder, ConsensusTimeOrder,
    };
    pub use crate::parallel::{
        ParallelLane, LaneAssignment, WorkloadDistributor,
        ParallelismFactor, ConcurrencyEstimator,
    };
    pub use crate::conflict::{
        ConflictType, ConflictResolution, WriteWriteConflict,
        ReadWriteConflict, ConflictResolver,
    };
    pub use crate::metrics::{
        DagMetrics, FrontierRate, ParallelismMetrics, ThroughputMeasurement,
    };
    pub use crate::{DagError, DagResult};
}

// ============================================================
// ERROR TYPES
// ============================================================

/// Errors from DAG operations.
#[derive(Clone, Debug, thiserror::Error)]
pub enum DagError {
    /// Dependency cycle detected in the transaction graph.
    #[error("dependency cycle detected involving {transaction_count} transactions")]
    DependencyCycle {
        /// Number of transactions in the cycle.
        transaction_count: usize,
    },

    /// Frontier advancement failed due to attestation error.
    #[error("frontier advancement failed: {reason}")]
    FrontierAdvancementFailed {
        /// Reason for failure.
        reason: String,
    },

    /// Write-write conflict detected between concurrent transactions.
    #[error("write-write conflict on object {object_id}")]
    WriteConflict {
        /// Identifier of the conflicted object.
        object_id: String,
    },

    /// Block references an unknown parent.
    #[error("unknown parent block: {block_hash}")]
    UnknownParent {
        /// Hash of the unknown parent block.
        block_hash: String,
    },

    /// Concurrent producer count exceeds the configured default for current network size.
    /// This default scales with network size and is not a hard architectural ceiling.
    #[error("too many concurrent producers: {actual} > {max}")]
    TooManyConcurrentProducers {
        /// Actual number of concurrent producers.
        actual: usize,
        /// Configured default maximum.
        max: usize,
    },

    /// Fork resolution failed.
    #[error("fork resolution failed: {reason}")]
    ForkResolutionFailed {
        /// Reason for failure.
        reason: String,
    },
}

/// Convenience alias for DAG results.
pub type DagResult<T> = Result<T, DagError>;

// ============================================================
// CONSTANTS
// ============================================================

/// Default concurrent block producers for a small network (~100 validators).
/// Scales with network size — not a hard ceiling. Configurable per deployment.
pub const DEFAULT_PRODUCERS_SMALL_NET: usize = 8;

/// Default concurrent block producers for a medium network (~1,000 validators).
/// Scales with network size — not a hard ceiling. Configurable per deployment.
pub const DEFAULT_PRODUCERS_MEDIUM_NET: usize = 24;

/// Default concurrent block producers for a large network (2,000+ validators).
/// Scales with network size — not a hard ceiling. Configurable per deployment.
pub const DEFAULT_PRODUCERS_LARGE_NET: usize = 32;

/// Default maximum parent block references in a Macro-DAG block.
/// Configurable per deployment. Not an architectural ceiling — multi-parent
/// references are unbounded by design (`dag_parents: Vec<BlockHash>`).
pub const DEFAULT_MAX_BLOCK_PARENTS: usize = 32;

/// Per-transaction object access default limit.
/// Configurable per deployment. Prevents runaway dependency graph growth.
pub const MAX_MICRO_DAG_OBJECTS_PER_TX: usize = 1_024;

/// Default parallel execution lanes per processing unit.
/// Scales with available hardware — not a hard ceiling. Configurable per deployment.
pub const DEFAULT_PARALLEL_LANES: usize = 256;

// ============================================================
// TESTS
// ============================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_producer_defaults_scale_with_network() {
        assert!(DEFAULT_PRODUCERS_SMALL_NET < DEFAULT_PRODUCERS_MEDIUM_NET);
        assert!(DEFAULT_PRODUCERS_MEDIUM_NET < DEFAULT_PRODUCERS_LARGE_NET);
    }

    #[test]
    fn parallel_lanes_default_exceeds_large_net_producers() {
        // Default lanes should comfortably exceed the largest producer default
        // to avoid scheduling bottlenecks on large networks.
        assert!(DEFAULT_PARALLEL_LANES > DEFAULT_PRODUCERS_LARGE_NET);
    }

    #[test]
    fn default_block_parents_is_nonzero() {
        // Multi-parent references are architecturally unbounded (Vec<BlockHash>);
        // DEFAULT_MAX_BLOCK_PARENTS is a per-node propagation budget, not a ceiling.
        assert!(DEFAULT_MAX_BLOCK_PARENTS > 0);
    }
}
