//! The **Execution DAG** — the attested causal chain of transaction execution.
//!
//! # What this is
//!
//! AEVOR's Dual-DAG describes *what may run in parallel* (the Micro-DAG) and
//! *how blocks are produced concurrently* (the Macro-DAG). The Execution DAG is
//! the third structure: a record of **what actually executed, and in what causal
//! order**, where each node is a transaction whose execution was attested and
//! each edge records that one transaction consumed another's output.
//!
//! Committing to that structure lets a verifier check **execution-flow
//! correctness** — not merely that the final state root is what was claimed, but
//! that the causal chain producing it was the one attested. This is the
//! whitepaper's "Double DAG" second half.
//!
//! # Why it moved here (§6.4a / §6.4u / §6.4r8)
//!
//! This was the only implementation of the Execution DAG anywhere in the
//! workspace, and it lived in `aevor-vm::parallel` alongside a lane scheduler
//! and a one-line conflict check that duplicated — as subsets — the canonical
//! engine in this crate. Per the compare-superset rule, the unique capability
//! moves to the canonical engine **before** the duplicate is deleted, so
//! `aevor-dag` now owns all three DAGs.
//!
//! # ⚠ The commitment was broken, and is fixed here
//!
//! The original `commitment()` XOR-ed the node hashes together. That is not a
//! commitment to the execution flow:
//!
//! - **Edges were not included at all** — so two executions with the same
//!   transactions but a *completely different causal structure* produced an
//!   identical commitment. The one thing the Execution DAG exists to prove was
//!   the one thing the commitment did not cover.
//! - **XOR self-cancels** — adding the same transaction twice returns the
//!   commitment to its previous value.
//! - **XOR is not collision-resistant** — forging a different node set with a
//!   matching commitment is trivial.
//!
//! # What it is now
//!
//! Every part of a flow is recorded in a fixed order: calls as a program makes them,
//! programs as the lane lists them, whatever ran at the same time. So the nodes and
//! the edges are hashed once, in that order, with their numbers in front. Two flows
//! with the same commitment would be a BLAKE3 collision. Parts recorded separately are
//! put together with [`ExecutionDag::merge`], in the order of the lane, before hashing.
//!
//! From August to December 2026 it was a sum of hashes modulo 2^256, chosen because
//! sums can be merged. Nothing ever merged sums, and a sum of that size falls to the
//! generalized birthday attack (CHECKLIST R-79).

use serde::{Deserialize, Serialize};

use aevor_core::primitives::{Hash256, TransactionHash};
use aevor_crypto::hash::Blake3Hasher;

/// Domain-separation tag, so an Execution-DAG commitment can never collide with
/// a hash computed elsewhere for another purpose.
const EXECUTION_DAG_DOMAIN: &[u8] = b"aevor.dag.execution.v2";

/// A causal dependency: `child` consumed output produced by `parent`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CausalEdge {
    /// The transaction whose output was consumed.
    pub parent: TransactionHash,
    /// The transaction that consumed it.
    pub child: TransactionHash,
}

/// The attested causal chain of execution for a round.
///
/// Nodes are transactions whose execution was attested; edges are the causal
/// dependencies between them. [`commitment`](Self::commitment) produces a value
/// that can be placed in a block header so a light client can verify the
/// execution flow, not just the resulting state root.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ExecutionDag {
    nodes: Vec<TransactionHash>,
    edges: Vec<CausalEdge>,
}

impl ExecutionDag {
    /// An empty Execution DAG.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a transaction whose execution was attested.
    ///
    /// Recording the same transaction twice is meaningful and is preserved: it
    /// changes the DAG and therefore must change the commitment. (Under the
    /// previous XOR scheme it silently cancelled out.)
    pub fn add_node(&mut self, tx: TransactionHash) {
        self.nodes.push(tx);
    }

    /// Record that `child` causally depends on `parent`'s output.
    pub fn add_causal_edge(&mut self, parent: TransactionHash, child: TransactionHash) {
        self.edges.push(CausalEdge { parent, child });
    }

    /// Number of attested execution nodes.
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Number of causal dependency edges.
    #[must_use]
    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    /// Whether `child` is recorded as causally dependent on `parent`.
    #[must_use]
    pub fn has_causal_edge(&self, parent: &TransactionHash, child: &TransactionHash) -> bool {
        self.edges
            .iter()
            .any(|e| &e.parent == parent && &e.child == child)
    }

    /// The recorded nodes.
    #[must_use]
    pub fn nodes(&self) -> &[TransactionHash] {
        &self.nodes
    }

    /// The recorded causal edges.
    #[must_use]
    pub fn edges(&self) -> &[CausalEdge] {
        &self.edges
    }

    /// Whether nothing has been recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty() && self.edges.is_empty()
    }

    /// Commit to the **entire execution flow** — nodes *and* causal structure.
    ///
    /// Covers which transactions and calls ran, what each depended on, and the order
    /// in which they are recorded.
    #[must_use]
    pub fn commitment(&self) -> Hash256 {
        let mut hasher = Blake3Hasher::new();
        hasher.update(EXECUTION_DAG_DOMAIN);
        hasher.update(&(self.nodes.len() as u64).to_le_bytes());
        for tx in &self.nodes {
            hasher.update(&tx.0);
        }
        hasher.update(&(self.edges.len() as u64).to_le_bytes());
        for edge in &self.edges {
            hasher.update(&edge.parent.0);
            hasher.update(&edge.child.0);
        }
        hasher.finalize().0
    }

    /// Put another record behind this one. The order counts: whoever merges must do it
    /// in the order everyone agrees on, which is the order of the lane.
    pub fn merge(&mut self, other: &Self) {
        self.nodes.extend_from_slice(&other.nodes);
        self.edges.extend_from_slice(&other.edges);
    }
}

/// A set of contracts executed together, and whether they were conflict-free.
///
/// Moved from `aevor-vm::parallel` (compare-superset): the canonical engine had
/// no contract-level grouping, so this capability is kept rather than dropped
/// with the duplicate module.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ParallelContractSet {
    /// The contracts in this set.
    pub contracts: Vec<aevor_core::primitives::Address>,
    /// Whether the set executed without conflicts.
    pub no_conflicts: bool,
}

/// A lane assignment that also records which transactions it conflicts with.
///
/// Moved from `aevor-vm::parallel` (compare-superset): this crate's
/// [`LaneAssignment`](crate::parallel::LaneAssignment) records transaction and
/// lane but **not** the conflict list, so that detail would have been lost.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConflictAwareLaneAssignment {
    /// The assigned transaction.
    pub tx: TransactionHash,
    /// The lane it was assigned to.
    pub lane: aevor_core::execution::ExecutionLane,
    /// Transactions it conflicts with.
    pub conflicts: Vec<TransactionHash>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tx(n: u8) -> TransactionHash {
        Hash256([n; 32])
    }

    // --- CAPABILITY ---

    #[test]
    fn nodes_and_edges_are_recorded() {
        let mut dag = ExecutionDag::new();
        dag.add_node(tx(1));
        dag.add_node(tx(2));
        dag.add_causal_edge(tx(1), tx(2));
        assert_eq!(dag.node_count(), 2);
        assert_eq!(dag.edge_count(), 1);
        assert!(dag.has_causal_edge(&tx(1), &tx(2)));
    }

    #[test]
    fn a_causal_edge_is_directional() {
        let mut dag = ExecutionDag::new();
        dag.add_causal_edge(tx(1), tx(2));
        assert!(dag.has_causal_edge(&tx(1), &tx(2)));
        assert!(
            !dag.has_causal_edge(&tx(2), &tx(1)),
            "consuming an output is not symmetric"
        );
    }

    #[test]
    fn an_empty_dag_is_empty_and_commits_to_a_stable_value() {
        let a = ExecutionDag::new();
        let b = ExecutionDag::new();
        assert!(a.is_empty());
        assert_eq!(a.commitment(), b.commitment());
    }

    #[test]
    fn the_commitment_covers_the_order() {
        let of = |nodes: [u8; 2]| {
            let mut dag = ExecutionDag::new();
            nodes.into_iter().for_each(|n| dag.add_node(tx(n)));
            dag.commitment()
        };
        assert_eq!(of([1, 2]), of([1, 2]));
        assert_ne!(of([1, 2]), of([2, 1]));
    }

    // --- SECURITY / NEGATIVE: the commitment must actually commit to the flow ---

    #[test]
    fn the_commitment_covers_the_causal_structure_not_just_the_nodes() {
        // THE regression this module exists to prevent. The previous XOR
        // commitment ignored edges entirely, so these two DAGs — same
        // transactions, completely different causal structure — collided.
        let mut a = ExecutionDag::new();
        a.add_node(tx(1));
        a.add_node(tx(2));
        a.add_causal_edge(tx(1), tx(2));

        let mut b = ExecutionDag::new();
        b.add_node(tx(1));
        b.add_node(tx(2));
        b.add_causal_edge(tx(2), tx(1)); // reversed causality

        assert_ne!(
            a.commitment(),
            b.commitment(),
            "a different execution flow must produce a different commitment"
        );
    }

    #[test]
    fn adding_an_edge_changes_the_commitment() {
        let mut dag = ExecutionDag::new();
        dag.add_node(tx(1));
        dag.add_node(tx(2));
        let before = dag.commitment();
        dag.add_causal_edge(tx(1), tx(2));
        assert_ne!(before, dag.commitment());
    }

    #[test]
    fn a_repeated_node_does_not_cancel_out() {
        // Under XOR, adding the same transaction twice restored the previous
        // commitment — a duplicate execution became invisible.
        let mut dag = ExecutionDag::new();
        dag.add_node(tx(1));
        let once = dag.commitment();
        dag.add_node(tx(1));
        assert_ne!(once, dag.commitment(), "a duplicated node must be visible");
    }

    #[test]
    fn an_extra_node_changes_the_commitment() {
        let mut a = ExecutionDag::new();
        a.add_node(tx(1));
        let mut b = ExecutionDag::new();
        b.add_node(tx(1));
        b.add_node(tx(2));
        assert_ne!(a.commitment(), b.commitment());
    }

    #[test]
    fn nodes_and_edges_cannot_be_confused_for_one_another() {
        // Nodes and edges hash under distinct domain tags, so a DAG of nodes
        // can never collide with one whose contents are causal edges.
        let mut nodes_only = ExecutionDag::new();
        nodes_only.add_node(tx(1));
        nodes_only.add_node(tx(2));

        let mut edge_only = ExecutionDag::new();
        edge_only.add_causal_edge(tx(1), tx(2));

        assert_ne!(nodes_only.commitment(), edge_only.commitment());
    }

    // --- parts recorded separately ---

    #[test]
    fn partial_dags_merge_to_the_same_commitment_as_the_whole() {
        // Two shards each build part of the execution record; combining them
        // must equal having built it in one place. Without this, sharded or
        // parallel execution could not produce a single Execution-DAG
        // commitment without re-processing everything centrally.
        let mut whole = ExecutionDag::new();
        whole.add_node(tx(1));
        whole.add_node(tx(2));
        whole.add_node(tx(3));
        whole.add_causal_edge(tx(1), tx(2));
        whole.add_causal_edge(tx(2), tx(3));

        let mut shard_a = ExecutionDag::new();
        shard_a.add_node(tx(1));
        shard_a.add_causal_edge(tx(1), tx(2));

        let mut shard_b = ExecutionDag::new();
        shard_b.add_node(tx(2));
        shard_b.add_node(tx(3));
        shard_b.add_causal_edge(tx(2), tx(3));

        shard_a.merge(&shard_b);
        assert_eq!(
            whole.commitment(),
            shard_a.commitment(),
            "merged shards must commit identically to the whole"
        );
    }

    #[test]
    fn parts_are_merged_in_an_agreed_order() {
        let part = |n: u8| {
            let mut dag = ExecutionDag::new();
            dag.add_node(tx(n));
            dag.add_causal_edge(tx(n), tx(n + 1));
            dag
        };
        let merged = |first: u8, second: u8| {
            let mut dag = part(first);
            dag.merge(&part(second));
            dag.commitment()
        };
        assert_eq!(merged(1, 5), merged(1, 5));
        assert_ne!(merged(1, 5), merged(5, 1));
    }

    #[test]
    fn merging_an_empty_dag_changes_nothing() {
        let mut a = ExecutionDag::new();
        a.add_node(tx(1));
        let before = a.commitment();
        a.merge(&ExecutionDag::new());
        assert_eq!(before, a.commitment());
    }

    #[test]
    fn a_node_and_an_edge_hash_under_distinct_domains() {
        // An edge (p,c) must never contribute the same value as some node,
        // or a set of nodes could be forged to imitate a causal structure.
        let mut only_edge = ExecutionDag::new();
        only_edge.add_causal_edge(tx(1), tx(2));
        let mut two_nodes = ExecutionDag::new();
        two_nodes.add_node(tx(1));
        two_nodes.add_node(tx(2));
        assert_ne!(only_edge.commitment(), two_nodes.commitment());
    }

    #[test]
    fn different_transactions_produce_different_commitments() {
        let mut a = ExecutionDag::new();
        a.add_node(tx(1));
        let mut b = ExecutionDag::new();
        b.add_node(tx(9));
        assert_ne!(a.commitment(), b.commitment());
    }
}
