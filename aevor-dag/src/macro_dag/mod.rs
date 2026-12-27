//! Macro-DAG: concurrent block production without a single leader bottleneck.

use serde::{Deserialize, Serialize};
use aevor_core::primitives::{BlockHash, BlockHeight, ValidatorId};
use aevor_core::consensus::ConsensusTimestamp;
pub use aevor_core::block::MacroDagBlock;

/// The full Macro-DAG.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MacroDag {
    pub blocks: Vec<MacroDagBlock>,
    pub height: BlockHeight,
    pub tips: Vec<BlockHash>,
}

impl MacroDag {
    pub fn tip_count(&self) -> usize { self.tips.len() }
    pub fn block_count(&self) -> usize { self.blocks.len() }
    pub fn is_canonical(&self) -> bool { self.tips.len() == 1 }
}

/// Parent references for a block in the Macro-DAG.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlockParents {
    pub block: BlockHash,
    pub parents: Vec<BlockHash>,
    pub height: BlockHeight,
}

/// Set of validators producing blocks concurrently in the same round.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConcurrentProducers {
    pub round: u64,
    pub producers: Vec<ValidatorId>,
    pub blocks: Vec<BlockHash>,
}

/// Builds a Macro-DAG from incoming blocks.
pub struct MacroDagBuilder {
    blocks: Vec<MacroDagBlock>,
}

impl MacroDagBuilder {
    pub fn new() -> Self { Self { blocks: Vec::new() } }

    pub fn add_block(&mut self, block: MacroDagBlock) {
        self.blocks.push(block);
    }

    pub fn build(self) -> MacroDag {
        let tips = self.compute_tips();
        let height = self.blocks.iter()
            .map(|b| b.header.height)
            .max()
            .unwrap_or(aevor_core::primitives::BlockHeight::GENESIS);
        MacroDag { height, tips, blocks: self.blocks }
    }

    fn compute_tips(&self) -> Vec<BlockHash> {
        let referenced: std::collections::HashSet<BlockHash> = self.blocks.iter()
            .flat_map(|b| b.dag_parents.iter().copied())
            .collect();
        self.blocks.iter()
            .filter(|b| !referenced.contains(&b.header.hash))
            .map(|b| b.header.hash)
            .collect()
    }
}

impl Default for MacroDagBuilder {
    fn default() -> Self { Self::new() }
}

/// Resolves competing fork branches in the DAG.
pub struct ForkResolution;

impl ForkResolution {
    pub fn resolve(tips: &[BlockHash]) -> Option<BlockHash> {
        // Deterministic: pick the lexicographically smallest hash.
        tips.iter().min_by_key(|h| h.0).copied()
    }
}

/// Total ordering of blocks from the DAG.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlockOrdering {
    /// Blocks in causal order.
    pub ordered_blocks: Vec<BlockHash>,
    /// Whether this ordering is the canonical (single-tip) ordering.
    pub is_canonical: bool,
}

impl BlockOrdering {
    /// Deterministically order a set of concurrently-produced blocks (same
    /// height, no cross-reference) by block hash.
    ///
    /// This is the leaderless "mathematical ordering of concurrent blocks"
    /// (whitepaper): every honest validator, given the same set of concurrent
    /// blocks, computes the *identical* total order with no single producer
    /// acting as a sequencing bottleneck. Combined with cross-lane conflict
    /// rejection (lanes touch disjoint objects), applying blocks in this order
    /// yields the same state on every validator regardless of the order the
    /// blocks arrived over the network.
    #[must_use]
    pub fn deterministic(block_hashes: &[BlockHash]) -> Self {
        let mut ordered: Vec<BlockHash> = block_hashes.to_vec();
        ordered.sort_by_key(|h| h.0);
        let is_canonical = ordered.len() <= 1;
        Self { ordered_blocks: ordered, is_canonical }
    }
}

/// Deterministic assignment of a verifying quorum to each lane — the mechanism
/// behind **sharded verification**.
///
/// Under full verification every validator re-checks every lane's attestation,
/// which caps aggregate throughput at one verifier's rate once the lane count
/// grows. Sharded verification instead assigns each lane a *quorum* of
/// validators; a validator only verifies (and, under state sharding, applies)
/// the lanes it is assigned. Because the assignment is a deterministic function
/// of the lane hash and the validator set, every honest validator agrees on who
/// covers which lane with no coordination. Each validator's load is then a
/// bounded slice, so aggregate throughput scales linearly with the validator
/// count — the uncapped regime — while every lane is still covered by a quorum
/// (corruption on a lane is caught by any of its assigned verifiers → slashed)
/// and finality remains O(1)-aggregated across all validators.
pub struct LaneAssignment;

impl LaneAssignment {
    /// The validator indices assigned to verify `lane_hash`. Deterministic:
    /// a window of `quorum_size` consecutive validators starting at an index
    /// derived from the lane hash (mod the validator count).
    #[must_use]
    pub fn quorum_for_lane(
        lane_hash: &BlockHash,
        validator_count: usize,
        quorum_size: usize,
    ) -> Vec<usize> {
        if validator_count == 0 {
            return Vec::new();
        }
        let q = quorum_size.clamp(1, validator_count);
        let b = lane_hash.0;
        let seed = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        let start = usize::try_from(seed % validator_count as u64).unwrap_or(0);
        (0..q).map(|i| (start + i) % validator_count).collect()
    }

    /// Whether `validator_index` is in the verifying quorum for `lane_hash`.
    #[must_use]
    pub fn is_assigned(
        validator_index: usize,
        lane_hash: &BlockHash,
        validator_count: usize,
        quorum_size: usize,
    ) -> bool {
        Self::quorum_for_lane(lane_hash, validator_count, quorum_size).contains(&validator_index)
    }
}

/// A snapshot of the Macro-DAG at a specific consensus timestamp.
///
/// Used by finality gadgets to anchor the DAG state at a given point in time
/// and verify that no conflicting forks exist before the snapshot timestamp.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DagSnapshot {
    /// The consensus timestamp at which this snapshot was taken.
    pub timestamp: ConsensusTimestamp,
    /// DAG tips at snapshot time.
    pub tips: Vec<BlockHash>,
    /// Total number of blocks in the DAG at snapshot time.
    pub block_count: usize,
}

impl DagSnapshot {
    /// Create a snapshot from the current DAG state.
    pub fn from_dag(dag: &MacroDag, timestamp: ConsensusTimestamp) -> Self {
        Self { timestamp, tips: dag.tips.clone(), block_count: dag.block_count() }
    }

    /// Returns `true` if the DAG was canonical (single tip) at snapshot time.
    pub fn was_canonical(&self) -> bool { self.tips.len() == 1 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aevor_core::primitives::{BlockHash, BlockHeight, GasAmount, Hash256, ValidatorId};
    use aevor_core::consensus::{ConsensusTimestamp, SecurityLevel};
    use aevor_core::storage::MerkleRoot;
    use aevor_core::block::{BlockHeader, BlockStatus, MacroDagBlock};

    fn bh(n: u8) -> BlockHash { Hash256([n; 32]) }
    fn vid(n: u8) -> ValidatorId { Hash256([n; 32]) }

    fn header(hash_byte: u8, height: u64, parent: Option<u8>) -> BlockHeader {
        BlockHeader {
            hash: bh(hash_byte),
            parent_hash: parent.map(bh),
            height: BlockHeight(height),
            consensus_round: height,
            timestamp: ConsensusTimestamp::new(height, 0, height),
            proposer: vid(hash_byte),
            state_root: MerkleRoot::EMPTY,
            transaction_root: Hash256::ZERO,
            receipt_root: Hash256::ZERO,
            transaction_count: 0,
            gas_used: GasAmount::ZERO,
            gas_limit: GasAmount::from_u64(10_000_000),
            security_level: SecurityLevel::Basic,
        }
    }

    fn block(hash_byte: u8, height: u64, parent: Option<u8>, dag_parents: Vec<u8>) -> MacroDagBlock {
        MacroDagBlock {
            header: header(hash_byte, height, parent),
            dag_parents: dag_parents.into_iter().map(bh).collect(),
            transactions: vec![],
            micro_dag: vec![],
            attestations: vec![],
            proof: None,
            status: BlockStatus::Finalized,
        }
    }

    // ── MacroDag basic properties ─────────────────────────────────────────

    #[test]
    fn empty_builder_produces_empty_dag() {
        let dag = MacroDagBuilder::new().build();
        assert_eq!(dag.block_count(), 0);
        assert_eq!(dag.tip_count(), 0);
    }

    // ── MacroDagBuilder tip detection ─────────────────────────────────────
    // Whitepaper: "multi-parent block references" — unreferenced blocks are tips.

    #[test]
    fn builder_single_block_becomes_tip() {
        let mut builder = MacroDagBuilder::new();
        builder.add_block(block(1, 1, None, vec![]));
        let dag = builder.build();
        assert_eq!(dag.tip_count(), 1);
        assert!(dag.tips.contains(&bh(1)));
    }

    #[test]
    fn builder_referenced_block_is_not_a_tip() {
        // block 2 references block 1 — block 1 is no longer a tip
        let mut builder = MacroDagBuilder::new();
        builder.add_block(block(1, 1, None, vec![]));
        builder.add_block(block(2, 2, Some(1), vec![1])); // dag_parent = bh(1)
        let dag = builder.build();
        assert_eq!(dag.tip_count(), 1);
        assert!(dag.tips.contains(&bh(2)));
        assert!(!dag.tips.contains(&bh(1)));
    }

    #[test]
    fn builder_concurrent_blocks_no_mutual_reference_both_tips() {
        // Whitepaper: concurrent producers — blocks at same height, no cross-ref
        let mut builder = MacroDagBuilder::new();
        builder.add_block(block(1, 1, None, vec![]));
        builder.add_block(block(2, 1, None, vec![])); // concurrent: no dag_parent to each other
        let dag = builder.build();
        assert_eq!(dag.tip_count(), 2); // both are tips — concurrent production
    }

    #[test]
    fn builder_multi_parent_block_merges_tips() {
        // Whitepaper: "individual blocks can reference multiple previous blocks"
        let mut builder = MacroDagBuilder::new();
        builder.add_block(block(1, 1, None, vec![]));
        builder.add_block(block(2, 1, None, vec![]));
        // block 3 at height 2 references both concurrent parents
        builder.add_block(block(3, 2, Some(1), vec![1, 2]));
        let dag = builder.build();
        assert_eq!(dag.tip_count(), 1); // 3 is the only tip — merged the fork
        assert_eq!(dag.block_count(), 3);
    }

    // ── Fork resolution determinism ───────────────────────────────────────
    // Whitepaper: "Mathematical ordering of concurrent blocks through attestation"

    // ── ConcurrentProducers ───────────────────────────────────────────────
    // Whitepaper: "multiple validators producing blocks simultaneously"

    #[test]
    fn concurrent_producers_stores_round_and_validators() {
        let cp = ConcurrentProducers {
            round: 42,
            producers: vec![vid(1), vid(2), vid(3)],
            blocks: vec![bh(10), bh(11), bh(12)],
        };
        assert_eq!(cp.round, 42);
        assert_eq!(cp.producers.len(), 3);
        assert_eq!(cp.blocks.len(), 3);
    }

    // ── DagSnapshot ───────────────────────────────────────────────────────

    // ── BlockOrdering ─────────────────────────────────────────────────────

    // ── Multi-parent references are unbounded ─────────────────────────────
    // Whitepaper: "individual blocks can reference multiple previous blocks"
    // No artificial ceiling on dag_parents.

    #[test]
    fn macro_dag_block_can_have_many_parents() {
        // dag_parents is Vec<BlockHash> — no ceiling by architecture
        let many_parents: Vec<BlockHash> = (1..=64).map(|i| bh(i as u8)).collect();
        let b = MacroDagBlock {
            header: header(100, 10, None),
            dag_parents: many_parents.clone(),
            transactions: vec![],
            micro_dag: vec![],
            attestations: vec![],
            proof: None,
            status: BlockStatus::Finalized,
        };
        assert_eq!(b.dag_parents.len(), 64);
    }

    // ── Concurrent producers contribute all at once ───────────────────────
    // Whitepaper: "validators produce blocks simultaneously" — throughput scales

    #[test]
    fn concurrent_producers_in_same_round() {
        let cp = ConcurrentProducers {
            round: 10,
            producers: vec![vid(1), vid(2), vid(3), vid(4)],
            blocks: vec![bh(10), bh(11), bh(12), bh(13)],
        };
        // All 4 produce in the same round — no leader bottleneck
        assert_eq!(cp.producers.len(), cp.blocks.len());
        assert_eq!(cp.round, 10);
    }

    // ── Fork resolution produces no state reversal ────────────────────────
    // Whitepaper S3: "corrupted branches are isolated — finalized txs never reversed"

    // ── Frontier advancement tracking ──────────────────────────────────────
    // Whitepaper: "Frontier Progression Mechanics: Logical Ordering"

    // ── Mathematical consensus — determinism across validators ─────────────
    // Whitepaper: "deterministic algorithms that produce identical results across
    // all validators when provided with the same verified block data"

}
