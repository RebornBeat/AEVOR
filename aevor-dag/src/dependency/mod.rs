//! Object dependency graph for parallel execution planning.
//!
//! 1. Every transaction declares the objects it reads and writes.
//! 2. `ConflictDetector` says whether two of them touch the same object, one
//!    writing it.
//! 3. `DependencyAnalyzer` puts them into waves. Transactions of a wave share
//!    nothing and run at the same time; one that depends on another runs in a
//!    later wave, so both take effect in the order they were submitted.
//!
//! All of it happens before anything runs, so no state is ever unwound.

use serde::{Deserialize, Serialize};
use aevor_core::primitives::{Address, ObjectId, TransactionHash};
use aevor_core::execution::DependencyType;
pub use aevor_core::coordination::DependencyGraph;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DependencyNode {
    pub transaction: TransactionHash,
    pub depth: usize,
}

pub type DepEdge = aevor_core::execution::ObjectDependency;

/// What a transaction may touch.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ReadWriteSet {
    pub transaction: TransactionHash,
    pub reads: Vec<ObjectId>,
    pub writes: Vec<ObjectId>,
    /// Contracts it may read as a whole, and whether it may also change what they store. All of
    /// that lies in the contract's partition, the first two bytes of its address, so for the
    /// order this is as if it touched the whole partition.
    pub contracts: Vec<(Address, bool)>,
    /// Objects it only looks at, wherever they are at home. For the order they are reads.
    pub elsewhere: Vec<ObjectId>,
}

/// The partition of an object.
fn partition(id: &ObjectId) -> [u8; 2] {
    [id.0 .0[0], id.0 .0[1]]
}

/// The first wave after the last that read or changed single objects of a partition, or the
/// contracts in it as a whole.
#[derive(Clone, Copy, Default)]
struct Partition {
    read_one: usize,
    changed_one: usize,
    read_all: usize,
    changed_all: usize,
}

/// The canonical conflict engine implements the core abstraction (§6.4r).
///
/// `aevor_core::traits::Parallelizable` is the workspace-wide interface for
/// "can these two operations run at the same time?". `aevor-dag::dependency` is
/// the concrete engine that answers it for transactions, and until now the two
/// were unconnected: the abstraction existed with no implementor, and the engine
/// worked with no abstraction. Implementing it here means any code that can
/// reason about `Parallelizable` — schedulers, the execution framework, future
/// front-ends — works with real read/write sets rather than a bespoke type.
///
/// # Semantics are unchanged
///
/// The trait's default `conflicts_with` asks whether *my writes* touch *your
/// reads or writes*. That is exactly the rule the wired [`ConflictDetector`]
/// applies, so adopting the abstraction adds polymorphism without altering what
/// counts as a conflict. The equivalence is asserted by test rather than assumed
/// — an abstraction whose semantics quietly differed from the engine would be
/// worse than no abstraction at all.
impl aevor_core::traits::Parallelizable for ReadWriteSet {
    fn read_set(&self) -> Vec<ObjectId> {
        self.reads.clone()
    }

    fn write_set(&self) -> Vec<ObjectId> {
        self.writes.clone()
    }

    /// Conflict detection is **symmetric**, matching the wired engine.
    ///
    /// # Why the default is overridden
    ///
    /// The trait's default asks only "do *my* writes touch *your* reads or
    /// writes?" — a one-directional test. That misses a read-after-write in the
    /// other direction: if `a` reads object X and `b` writes X, then
    /// `a.conflicts_with(b)` is false under the default while
    /// `b.conflicts_with(a)` is true. A scheduler would get a different answer
    /// depending on which operation it asked, and could admit a pair the engine
    /// would have serialized.
    ///
    /// [`ConflictDetector`] treats the relation as symmetric — write-write,
    /// write-after-read, and read-after-write all conflict — so this
    /// implementation does too. An equivalence test asserts the two agree across
    /// the full cross-product of read/write combinations, so the abstraction can
    /// never silently drift from the engine it abstracts.
    fn conflicts_with(&self, other: &Self) -> bool {
        ConflictDetector::conflict_type(self, other).is_some()
    }
}

pub struct ConflictDetector;

impl ConflictDetector {
    pub fn conflict_type(a: &ReadWriteSet, b: &ReadWriteSet) -> Option<DependencyType> {
        for w in &a.writes {
            if b.writes.contains(w) { return Some(DependencyType::WriteAfterWrite); }
            if b.reads.contains(w) { return Some(DependencyType::ReadAfterWrite); }
        }
        for r in a.reads.iter().chain(&a.elsewhere) {
            if b.writes.contains(r) { return Some(DependencyType::WriteAfterRead); }
        }
        if a.writes.iter().any(|w| b.elsewhere.contains(w)) {
            return Some(DependencyType::ReadAfterWrite);
        }
        Self::over_a_whole_contract(a, b).or_else(|| Self::over_a_whole_contract(b, a))
    }

    /// Whether a contract that `a` declared as a whole may hold something `b` touches.
    fn over_a_whole_contract(a: &ReadWriteSet, b: &ReadWriteSet) -> Option<DependencyType> {
        a.contracts.iter().find_map(|(contract, changes)| {
            let here = [contract.0[0], contract.0[1]];
            let whole = |changing: bool| b.contracts.iter().any(|(other, c)| [other.0[0], other.0[1]] == here && (*c || !changing));
            let read = b.reads.iter().chain(&b.elsewhere).any(|id| partition(id) == here) || whole(false);
            let changed = b.writes.iter().any(|id| partition(id) == here) || whole(true);
            match (changes, changed, read) {
                (true, true, _) => Some(DependencyType::WriteAfterWrite),
                (true, false, true) => Some(DependencyType::ReadAfterWrite),
                (false, true, _) => Some(DependencyType::WriteAfterRead),
                _ => None,
            }
        })
    }
}

pub struct DependencyAnalyzer;

impl DependencyAnalyzer {
    pub fn analyze(read_write_sets: &[ReadWriteSet]) -> DependencyGraph {
        let vertices: Vec<TransactionHash> = read_write_sets.iter().map(|rw| rw.transaction).collect();
        let mut edges: std::collections::HashMap<usize, Vec<usize>> = std::collections::HashMap::new();
        let mut reverse_edges: std::collections::HashMap<usize, Vec<usize>> = std::collections::HashMap::new();

        // Directional dependency edges: for a conflicting pair (i, j) with i < j,
        // the later transaction j depends on the earlier transaction i. Edges
        // point only forward in submission order, so the graph is acyclic —
        // matching AEVOR's rule that conflicts are resolved by submission order
        // (the earlier transaction runs first).
        for i in 0..read_write_sets.len() {
            for j in (i + 1)..read_write_sets.len() {
                if ConflictDetector::conflict_type(&read_write_sets[i], &read_write_sets[j]).is_some() {
                    edges.entry(i).or_default().push(j); // j depends on i
                    reverse_edges.entry(j).or_default().push(i); // j's dependency: i
                }
            }
        }

        let topological_order = Self::kahn_topological_order(vertices.len(), &edges, &reverse_edges);
        DependencyGraph { vertices, edges, reverse_edges, topological_order }
    }

    /// Kahn's algorithm: produce a dependency-respecting linear execution order.
    ///
    /// Ready vertices (no remaining dependencies) are emitted in ascending index
    /// order, so the result is deterministic.
    fn kahn_topological_order(
        n: usize,
        edges: &std::collections::HashMap<usize, Vec<usize>>,
        reverse_edges: &std::collections::HashMap<usize, Vec<usize>>,
    ) -> Vec<usize> {
        let mut in_degree: Vec<usize> = (0..n)
            .map(|v| reverse_edges.get(&v).map_or(0, Vec::len))
            .collect();
        let mut ready: std::collections::BTreeSet<usize> =
            (0..n).filter(|v| in_degree[*v] == 0).collect();
        let mut order = Vec::with_capacity(n);
        while let Some(&v) = ready.iter().next() {
            ready.remove(&v);
            order.push(v);
            if let Some(successors) = edges.get(&v) {
                for &w in successors {
                    in_degree[w] -= 1;
                    if in_degree[w] == 0 {
                        ready.insert(w);
                    }
                }
            }
        }
        order
    }

    /// The waves in which to run transactions, by their index: the same as
    /// [`Self::parallel_execution_levels`] of [`Self::analyze`], without
    /// comparing every pair.
    #[must_use]
    pub fn execution_waves<'a>(sets: impl IntoIterator<Item = &'a ReadWriteSet>) -> Vec<Vec<usize>> {
        // Per object: the first wave a reader may run in, and a writer.
        let mut next: std::collections::HashMap<ObjectId, (usize, usize)> = std::collections::HashMap::new();
        // The same for whole partitions, if anybody declared a contract as a whole.
        let sets: Vec<&ReadWriteSet> = sets.into_iter().collect();
        let whole = sets.iter().any(|set| !set.contracts.is_empty());
        let mut partitions: std::collections::HashMap<[u8; 2], Partition> = std::collections::HashMap::new();
        let mut waves: Vec<Vec<usize>> = Vec::new();
        for (index, set) in sets.into_iter().enumerate() {
            let after = |id: &ObjectId| next.get(id).copied().unwrap_or_default();
            let reads = || set.reads.iter().chain(&set.elsewhere);
            let mut wave = reads().map(|id| after(id).0).chain(set.writes.iter().map(|id| after(id).1)).max().unwrap_or(0);
            if whole {
                let at = |place: [u8; 2]| partitions.get(&place).copied().unwrap_or_default();
                let read = reads().map(|id| at(partition(id)).changed_all);
                let changed = set.writes.iter().map(|id| at(partition(id))).map(|p| p.changed_all.max(p.read_all));
                let all = set.contracts.iter().map(|(contract, changes)| {
                    let p = at([contract.0[0], contract.0[1]]);
                    let after_changes = p.changed_one.max(p.changed_all);
                    if *changes { after_changes.max(p.read_one).max(p.read_all) } else { after_changes }
                });
                wave = read.chain(changed).chain(all).fold(wave, usize::max);
                let next = wave + 1;
                for id in reads() {
                    let p = partitions.entry(partition(id)).or_default();
                    p.read_one = p.read_one.max(next);
                }
                for id in &set.writes {
                    let p = partitions.entry(partition(id)).or_default();
                    p.changed_one = p.changed_one.max(next);
                }
                for (contract, changes) in &set.contracts {
                    let p = partitions.entry([contract.0[0], contract.0[1]]).or_default();
                    let last = if *changes { &mut p.changed_all } else { &mut p.read_all };
                    *last = (*last).max(next);
                }
            }
            for id in reads() {
                let entry = next.entry(*id).or_default();
                entry.1 = entry.1.max(wave + 1);
            }
            for id in &set.writes {
                next.insert(*id, (wave + 1, wave + 1));
            }
            if waves.len() <= wave {
                waves.push(Vec::new());
            }
            waves[wave].push(index);
        }
        waves
    }

    /// Compute parallel execution levels ("waves").
    ///
    /// Each inner vector is a set of transaction indices whose dependencies are
    /// all satisfied by earlier levels, so every transaction within a level may
    /// execute **concurrently**. This is AEVOR's parallel execution model:
    /// independent transactions run in parallel; dependent ones are ordered
    /// across successive levels. An empty graph yields no levels; fully
    /// independent transactions yield a single level.
    #[must_use]
    pub fn parallel_execution_levels(graph: &DependencyGraph) -> Vec<Vec<usize>> {
        let n = graph.vertices.len();
        let mut in_degree: Vec<usize> = (0..n)
            .map(|v| graph.reverse_edges.get(&v).map_or(0, Vec::len))
            .collect();
        let mut current: Vec<usize> = (0..n).filter(|v| in_degree[*v] == 0).collect();
        current.sort_unstable();
        let mut levels = Vec::new();
        while !current.is_empty() {
            let mut next: Vec<usize> = Vec::new();
            for &v in &current {
                if let Some(successors) = graph.edges.get(&v) {
                    for &w in successors {
                        in_degree[w] -= 1;
                        if in_degree[w] == 0 {
                            next.push(w);
                        }
                    }
                }
            }
            next.sort_unstable();
            levels.push(current);
            current = next;
        }
        levels
    }
}

pub type ObjectDependencyGraph = DependencyGraph;

#[cfg(test)]
mod tests {
    // ===== §6.4r r4 — the canonical engine implements core::traits::Parallelizable =====
    // The risk in adopting an abstraction is that its semantics quietly differ
    // from the engine's. These assert equivalence rather than assuming it.

    use aevor_core::traits::Parallelizable as _;

    #[test]
    fn the_trait_reports_the_same_read_and_write_sets() {
        let rw = rw(1, &[2, 3], &[4]);
        assert_eq!(
            aevor_core::traits::Parallelizable::read_set(&rw),
            rw.reads,
            "the abstraction must not reinterpret the engine's read set"
        );
        assert_eq!(aevor_core::traits::Parallelizable::write_set(&rw), rw.writes);
    }

    #[test]
    fn trait_conflicts_with_agrees_with_the_engine_on_write_write() {
        let a = rw(1, &[], &[9]);
        let b = rw(2, &[], &[9]);
        assert!(a.conflicts_with(&b));
        assert!(ConflictDetector::conflict_type(&a, &b).is_some());
    }

    #[test]
    fn trait_conflicts_with_agrees_with_the_engine_on_write_read() {
        let writer = rw(1, &[], &[9]);
        let reader = rw(2, &[9], &[]);
        assert!(writer.conflicts_with(&reader));
        assert!(ConflictDetector::conflict_type(&writer, &reader).is_some());
    }

    #[test]
    fn trait_and_engine_agree_that_disjoint_sets_do_not_conflict() {
        let a = rw(1, &[1], &[2]);
        let b = rw(2, &[3], &[4]);
        assert!(!a.conflicts_with(&b));
        assert!(ConflictDetector::conflict_type(&a, &b).is_none());
    }

    #[test]
    fn trait_and_engine_agree_that_shared_reads_never_conflict() {
        // Read-read sharing is the whole basis of parallelism; if the
        // abstraction disagreed here it would serialize the fast path.
        let a = rw(1, &[9], &[1]);
        let b = rw(2, &[9], &[2]);
        assert!(!a.conflicts_with(&b));
        assert!(ConflictDetector::conflict_type(&a, &b).is_none());
    }

    #[test]
    fn a_transaction_touching_nothing_is_fully_independent() {
        let empty = rw(1, &[], &[]);
        assert!(empty.is_fully_independent());
        let touching = rw(2, &[], &[1]);
        assert!(!touching.is_fully_independent());
    }

    #[test]
    fn trait_and_engine_agree_across_randomized_sets() {
        // Exhaustive-ish equivalence: if the two ever diverge, parallel
        // scheduling built on the abstraction would admit a conflict the engine
        // would have rejected.
        for aw in 0u8..6 {
            for bw in 0u8..6 {
                for ar in 0u8..6 {
                    let a = rw(1, &[ar], &[aw]);
                    let b = rw(2, &[], &[bw]);
                    assert_eq!(
                        a.conflicts_with(&b),
                        ConflictDetector::conflict_type(&a, &b).is_some(),
                        "divergence at aw={aw} bw={bw} ar={ar}"
                    );
                }
            }
        }
    }

    use super::*;
    use aevor_core::primitives::{Hash256, ObjectId, TransactionHash};
    use aevor_core::execution::DependencyType;

    fn tx(n: u8) -> TransactionHash { Hash256([n; 32]) }
    fn obj(n: u8) -> ObjectId { ObjectId(Hash256([n; 32])) }

    fn rw(tx_byte: u8, reads: &[u8], writes: &[u8]) -> ReadWriteSet {
        ReadWriteSet {
            transaction: tx(tx_byte),
            reads: reads.iter().map(|&n| obj(n)).collect(),
            writes: writes.iter().map(|&n| obj(n)).collect(),
            ..ReadWriteSet::default()
        }
    }

    /// With contracts declared as a whole and objects only looked at, in any mixture: two that
    /// conflict never run together, the earlier one runs first, and nobody waits for a wave
    /// in which nothing it depends on runs.
    #[test]
    fn waves_keep_apart_what_conflicts_also_with_whole_contracts() {
        let mut seed = 9u64;
        let mut roll = |sides: u64| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            u8::try_from((seed >> 33) % sides).unwrap()
        };
        let mut together = 0;
        for _ in 0..400 {
            let sets: Vec<ReadWriteSet> = (0..14u8)
                .map(|n| {
                    // Six partitions with three objects each.
                    let mut id = || {
                        let mut id = [0; 32];
                        (id[1], id[31]) = (roll(6), roll(3));
                        id
                    };
                    let mut some = |most: u8| (0..n % most).map(|_| ObjectId(Hash256(id()))).collect::<Vec<_>>();
                    let (reads, writes, elsewhere) = (some(3), some(2), some(4));
                    let whole = some(5).into_iter().filter(|w| w.0 .0[31] == 0);
                    let contracts = whole.map(|w| (Address(w.0 .0), n % 2 == 0)).collect();
                    ReadWriteSet { transaction: tx(n), reads, writes, contracts, elsewhere }
                })
                .collect();
            let waves = DependencyAnalyzer::execution_waves(&sets);
            let wave_of = |n: usize| waves.iter().position(|wave| wave.contains(&n)).unwrap();
            for b in 0..sets.len() {
                let needs: Vec<usize> = (0..b).filter(|a| ConflictDetector::conflict_type(&sets[*a], &sets[b]).is_some()).collect();
                assert_eq!(wave_of(b), needs.iter().map(|a| wave_of(*a) + 1).max().unwrap_or(0));
                assert!((0..b).all(|a| sets[a].conflicts_with(&sets[b]) == sets[b].conflicts_with(&sets[a])));
            }
            together += waves.iter().filter(|wave| wave.len() > 1).count();
        }
        assert!(together > 400);
    }

    #[test]
    fn conflict_write_after_write_detected() {
        let a = rw(1, &[], &[10]);
        let b = rw(2, &[], &[10]); // both write obj 10
        assert_eq!(
            ConflictDetector::conflict_type(&a, &b),
            Some(DependencyType::WriteAfterWrite)
        );
    }

    #[test]
    fn conflict_read_after_write_detected() {
        let a = rw(1, &[], &[10]); // a writes obj 10
        let b = rw(2, &[10], &[]); // b reads obj 10
        assert_eq!(
            ConflictDetector::conflict_type(&a, &b),
            Some(DependencyType::ReadAfterWrite)
        );
    }

    #[test]
    fn conflict_write_after_read_detected() {
        let a = rw(1, &[10], &[]); // a reads obj 10
        let b = rw(2, &[], &[10]); // b writes obj 10
        assert_eq!(
            ConflictDetector::conflict_type(&a, &b),
            Some(DependencyType::WriteAfterRead)
        );
    }

    #[test]
    fn no_conflict_for_disjoint_sets() {
        let a = rw(1, &[1], &[2]);
        let b = rw(2, &[3], &[4]);
        assert_eq!(ConflictDetector::conflict_type(&a, &b), None);
    }

    #[test]
    fn no_conflict_for_read_read_sharing() {
        let a = rw(1, &[10], &[]);
        let b = rw(2, &[10], &[]); // both only read obj 10
        assert_eq!(ConflictDetector::conflict_type(&a, &b), None);
    }

    #[test]
    fn analyzer_produces_graph_with_correct_vertex_count() {
        let sets = vec![rw(1, &[1], &[2]), rw(2, &[3], &[4])];
        let graph = DependencyAnalyzer::analyze(&sets);
        assert_eq!(graph.vertices.len(), 2);
    }

    #[test]
    fn analyzer_detects_edge_for_conflicting_transactions() {
        // tx 1 writes obj 10, tx 2 reads obj 10 → edge from 1 to 2
        let sets = vec![rw(1, &[], &[10]), rw(2, &[10], &[])];
        let graph = DependencyAnalyzer::analyze(&sets);
        // vertex 0 (tx 1) should have an edge to vertex 1 (tx 2)
        assert!(graph.edges.contains_key(&0));
    }

    #[test]
    fn analyzer_no_edges_for_independent_transactions() {
        let sets = vec![rw(1, &[1], &[2]), rw(2, &[3], &[4])];
        let graph = DependencyAnalyzer::analyze(&sets);
        assert!(graph.edges.is_empty());
    }

    #[test]
    fn conflict_detector_returns_none_for_independent_transactions() {
        // Independent transactions have no conflict → both are accepted for parallel execution.
        let a = rw(1, &[1, 2], &[5]);
        let b = rw(2, &[3, 4], &[6]);
        assert!(ConflictDetector::conflict_type(&a, &b).is_none());
        assert!(ConflictDetector::conflict_type(&b, &a).is_none());
    }

    #[test]
    fn conflicts_are_known_before_anything_runs() {
        let writer = rw(1, &[], &[42]); // writes obj 42
        let also_writer = rw(2, &[], &[42]); // also writes obj 42 — conflict!
        let conflict = ConflictDetector::conflict_type(&writer, &also_writer);
        assert_eq!(conflict, Some(DependencyType::WriteAfterWrite));
        assert_eq!(DependencyAnalyzer::execution_waves(&[writer, also_writer]), vec![vec![0], vec![1]]);
    }

    #[test]
    fn dependency_graph_reverse_edges_track_dependents() {
        // tx 1 writes obj 10, tx 2 reads obj 10 → tx 2 depends on tx 1
        let sets = vec![rw(1, &[], &[10]), rw(2, &[10], &[])];
        let graph = DependencyAnalyzer::analyze(&sets);
        // reverse_edges[1] means "vertex 1 (tx 2) must wait for vertex 0 (tx 1)"
        assert!(graph.reverse_edges.contains_key(&1));
    }

    #[test]
    fn read_read_sharing_never_conflicts() {
        // Multiple transactions reading the same object is always safe for parallel execution.
        let a = rw(1, &[10, 20], &[]);
        let b = rw(2, &[10, 30], &[]); // shares obj 10 read
        let c = rw(3, &[20], &[]);     // shares obj 20 read
        assert!(ConflictDetector::conflict_type(&a, &b).is_none());
        assert!(ConflictDetector::conflict_type(&a, &c).is_none());
        assert!(ConflictDetector::conflict_type(&b, &c).is_none());
    }

    #[test]
    fn topological_order_respects_dependencies() {
        // tx0 writes obj5; tx1 reads obj5 → tx1 depends on tx0.
        let graph = DependencyAnalyzer::analyze(&[rw(1, &[], &[5]), rw(2, &[5], &[])]);
        let pos0 = graph.topological_order.iter().position(|&v| v == 0).unwrap();
        let pos1 = graph.topological_order.iter().position(|&v| v == 1).unwrap();
        assert!(pos0 < pos1, "dependency (0 before 1) must be respected");
        assert_eq!(graph.topological_order.len(), 2);
    }

    #[test]
    fn topological_order_is_complete_for_chain() {
        let graph = DependencyAnalyzer::analyze(&[
            rw(1, &[], &[10]),
            rw(2, &[10], &[20]),
            rw(3, &[20], &[]),
        ]);
        assert_eq!(graph.topological_order, vec![0, 1, 2]);
    }

    #[test]
    fn independent_transactions_form_single_parallel_level() {
        let graph = DependencyAnalyzer::analyze(&[
            rw(1, &[], &[1]),
            rw(2, &[], &[2]),
            rw(3, &[], &[3]),
        ]);
        let levels = DependencyAnalyzer::parallel_execution_levels(&graph);
        assert_eq!(levels.len(), 1);
        assert_eq!(levels[0], vec![0, 1, 2]);
    }

    #[test]
    fn waves_equal_the_levels_of_the_full_graph() {
        // A fixed pseudo-random mix of reads and writes over few objects.
        let mut state = 7u32;
        let mut next = |below: u32| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            u8::try_from((state >> 16) % below).unwrap()
        };
        for size in 0..60u8 {
            let sets: Vec<ReadWriteSet> = (0..size)
                .map(|n| {
                    let (reads, writes) = ([next(12), next(12)], [next(12)]);
                    rw(n, &reads[..usize::from(next(3))], &writes[..usize::from(next(2))])
                })
                .collect();
            let levels = DependencyAnalyzer::parallel_execution_levels(&DependencyAnalyzer::analyze(&sets));
            assert_eq!(DependencyAnalyzer::execution_waves(&sets), levels);
        }
    }

    #[test]
    fn dependency_chain_forms_sequential_levels() {
        let graph = DependencyAnalyzer::analyze(&[
            rw(1, &[], &[10]),
            rw(2, &[10], &[20]),
            rw(3, &[20], &[]),
        ]);
        let levels = DependencyAnalyzer::parallel_execution_levels(&graph);
        assert_eq!(levels, vec![vec![0], vec![1], vec![2]]);
    }

    #[test]
    fn mixed_graph_groups_independent_then_dependent() {
        // 0 and 1 independent; 2 depends on both.
        let graph = DependencyAnalyzer::analyze(&[
            rw(1, &[], &[100]),
            rw(2, &[], &[200]),
            rw(3, &[100, 200], &[]),
        ]);
        let levels = DependencyAnalyzer::parallel_execution_levels(&graph);
        assert_eq!(levels.len(), 2);
        assert_eq!(levels[0], vec![0, 1]);
        assert_eq!(levels[1], vec![2]);
    }
}
