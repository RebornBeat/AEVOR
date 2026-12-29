//! Cross-contract call coordination.
//!
//! AEVOR contracts can call other contracts across privacy boundaries.
//! Each cross-contract call carries its own gas budget and produces a
//! `CrossContractReceipt` that is included in the parent receipt.

use serde::{Deserialize, Serialize};
use aevor_core::primitives::{Address, GasAmount, Hash256};

/// A cross-contract call invocation.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CrossContractCall {
    /// Calling contract address.
    pub caller: Address,
    /// Called contract address.
    pub callee: Address,
    /// Function selector / name.
    pub function: String,
    /// Gas budget allocated to this sub-call.
    pub gas_budget: GasAmount,
}

/// Result receipt from a cross-contract call.
///
/// The `call_hash` commits to the call parameters and result, allowing
/// the parent contract to verify the sub-call outcome deterministically.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CrossContractReceipt {
    /// Identifying hash of the sub-call (hash of caller, callee, function, args).
    pub call_hash: Hash256,
    /// Whether the sub-call succeeded.
    pub success: bool,
    /// Gas actually consumed by the sub-call.
    pub gas_used: GasAmount,
    /// Return data from the called contract.
    pub return_data: Vec<u8>,
}

impl CrossContractReceipt {
    /// Build a receipt for a successful sub-call.
    pub fn success(call_hash: Hash256, gas_used: GasAmount, return_data: Vec<u8>) -> Self {
        Self { call_hash, success: true, gas_used, return_data }
    }

    /// Build a receipt for a failed sub-call.
    pub fn failure(call_hash: Hash256, gas_used: GasAmount) -> Self {
        Self { call_hash, success: false, gas_used, return_data: Vec::new() }
    }
}

/// Guards against call-stack overflow in recursive cross-contract calls.
pub struct CallDepthGuard {
    /// Current recursion depth.
    pub current_depth: u32,
    /// Maximum allowed depth.
    pub max_depth: u32,
}

impl CallDepthGuard {
    /// Create a depth guard with the given maximum.
    pub fn new(max_depth: u32) -> Self { Self { current_depth: 0, max_depth } }

    /// Enter one level of nesting. Returns `false` if the limit is reached.
    pub fn enter(&mut self) -> bool {
        if self.current_depth < self.max_depth {
            self.current_depth += 1;
            true
        } else {
            false
        }
    }

    /// Exit one level of nesting.
    pub fn exit(&mut self) { self.current_depth = self.current_depth.saturating_sub(1); }
}

/// An id in the partition of `account`, which its first two bytes name (`29` §4.1): a
/// contract, its code and its storage lie beside each other in the state. The other 30 bytes keep ids apart.
fn beside(account: &Address, mut id: [u8; 32]) -> aevor_core::primitives::ObjectId {
    id[..2].copy_from_slice(&account.0[..2]);
    aevor_core::primitives::ObjectId(Hash256(id))
}

/// Where a deployed contract's bytecode lives in the *same* gated object
/// store every other object lives in (Subject 6 / WU-23, `s6.1`) — not a
/// separate, ungated registry. Domain-separated so this can never collide
/// with a regular data object a contract legitimately stores at a
/// same-looking key.
#[must_use]
pub fn contract_code_object_id(address: &Address) -> aevor_core::primitives::ObjectId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"aevor-contract-code-v1");
    hasher.update(&address.0);
    beside(address, *hasher.finalize().as_bytes())
}

/// Whether `object` is what `contract` stores: its slots, what it made, and to read, its code.
/// All of it lies in the contract's partition.
#[must_use]
pub fn is_part_of(object: &aevor_storage::objects::ObjectRecord, contract: &Address, to_read: bool) -> bool {
    let (m, code) = (&object.metadata, contract_code_object_id(contract));
    m.id.0 .0[..2] == contract.0[..2]
        && (m.id == code && to_read || m.id != code && (m.maker == Some(*contract) || m.owner == *contract))
}

/// Stands for everything in the partition of `account`, where a contract is declared as a
/// whole. No object can have this id.
#[must_use]
pub fn whole_partition_id(account: &Address) -> aevor_core::primitives::ObjectId {
    let mut id = [0xFF; 32];
    id[..2].copy_from_slice(&account.0[..2]);
    aevor_core::primitives::ObjectId(Hash256(id))
}

/// Precedes stored contract code. Only a deployment or upgrade writes it, so
/// an object that a program wrote at a code id is never run as a contract.
const CODE_MARK: &[u8] = b"aevor-contract\0\x01";

/// `bytecode` as it is stored.
#[must_use]
pub fn stored_code(bytecode: &[u8]) -> Vec<u8> {
    [CODE_MARK, bytecode].concat()
}

/// The bytecode in a stored object, or `None` if it is not contract code.
#[must_use]
pub fn code_in(data: &[u8]) -> Option<&[u8]> {
    data.strip_prefix(CODE_MARK)
}

/// The object behind slot `key` of `owner`'s own storage. No other account or
/// contract can put a value there that `owner` would read.
#[must_use]
pub fn slot_object_id(owner: &Address, key: &[u8; 32]) -> aevor_core::primitives::ObjectId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"aevor-storage-slot-v1");
    hasher.update(&owner.0);
    hasher.update(key);
    beside(owner, *hasher.finalize().as_bytes())
}

/// Everything a nested cross-contract call needs to carry forward through
/// [`crate::interpreter::Interpreter::execute_with_objects_and_tracing`],
/// bundled so the method's signature doesn't grow a new parameter every
/// time a new piece of cross-call state is needed (Subject 6 / WU-23).
pub struct CrossCallState<'a> {
    /// This interpreter's own contract address — `None` for a top-level
    /// transaction script that is not itself a deployed contract; `Some`
    /// once execution has entered a callee via `Instruction::CallContract`.
    pub current_contract: Option<Address>,
    /// The contract that called this one; `None` when the transaction did.
    pub caller: Option<Address>,
    /// Shared across the *whole* call chain (top-level interpreter plus
    /// every nested one), so cross-contract recursion is limited
    /// independently of same-program `Call`/`Ret` recursion, which
    /// `Interpreter::max_call_depth` already governs on its own.
    pub depth_guard: &'a mut CallDepthGuard,
    /// The Execution DAG's causal parent for the *next* call this
    /// interpreter makes: the transaction hash for a top-level call, or the
    /// previous call's own `call_hash` for a nested one — so a chain
    /// A calls B calls C commits as two edges (A,B) and (B,C), not two
    /// independent children of A. See [`CrossContractTracer::record_call`].
    pub parent: Hash256,
    /// Monotonically increasing across the whole call chain, not reset per
    /// nested interpreter, so two genuinely separate calls to the *same*
    /// callee within one transaction still get distinct `call_hash` values
    /// (multiplicity preservation — see `CHECKLIST.md` §17.127 Finding 2;
    /// the flow commits to every call, and that
    /// only holds if callers like this one actually produce distinct hashes
    /// for distinct calls).
    pub next_call_index: &'a mut u64,
    /// `None` means tracing is off entirely — the thin wrapper
    /// [`crate::interpreter::Interpreter::execute_with_objects`] passes
    /// `None`, so every existing caller keeps today's untraced behavior
    /// unchanged.
    pub tracer: Option<&'a mut CrossContractTracer>,
}

impl CrossCallState<'_> {
    /// Deterministically identify one specific call: `BLAKE3(caller ‖
    /// callee ‖ call_index)`. Matches the intent `CrossContractReceipt::
    /// call_hash`'s own doc already states ("hash of caller, callee,
    /// function, args") adapted to raw bytecode, which has no named
    /// function/argument list of its own — the call index is what plays
    /// that distinguishing role here instead, and is exactly what makes two
    /// separate calls to the same callee produce two different hashes
    /// rather than one that silently stands for both.
    #[must_use]
    pub fn call_hash(caller_address: Option<Address>, callee: Address, call_index: u64) -> Hash256 {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"aevor-cross-contract-call-v1");
        hasher.update(&caller_address.map_or([0u8; 32], |a| a.0));
        hasher.update(&callee.0);
        hasher.update(&call_index.to_be_bytes());
        Hash256(*hasher.finalize().as_bytes())
    }
}


/// The Execution DAG (`aevor_dag::execution_dag`) proves *how* a result was
/// reached — the causal chain of invocations, not just the final state root.
/// Cross-contract calls are **where causal edges originate**: when contract A
/// calls contract B, B's execution causally depends on A's.
///
/// The VM is the only component that sees those invocations happen. Without
/// this recorder the Execution DAG would exist but never be populated, and the
/// flow commitment would describe an empty graph — which is precisely the state
/// the consolidation left behind until now.
///
/// # What it does not do
///
/// It does **not** decide what runs in parallel: `aevor-dag` has settled that, and the
/// order of those that depend on each other, before the VM runs anything. This records
/// what *did* happen.
///
/// # Why two flows never look alike
///
/// A call is recorded after the calls it made itself, so the records of a transaction end
/// with the call it made last, and those of the next begin behind it. The same call by two
/// transactions has the same hash; the order tells whose it was.
#[derive(Clone, Debug, Default)]
pub struct CrossContractTracer {
    dag: aevor_dag::execution_dag::ExecutionDag,
    depth_rejections: usize,
    /// A transaction hash recorded by `begin_transaction` but not yet written
    /// into the DAG, because it has not yet made a call.
    pending_root: Option<Hash256>,
}

impl CrossContractTracer {
    /// A tracer with an empty Execution DAG.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record the transaction whose execution is *being watched*, without yet
    /// committing to anything.
    ///
    /// # Why this does not touch the DAG (corrected — §17.114)
    ///
    /// An earlier version of this method added `tx` as a node unconditionally.
    /// That was wrong: a transaction that makes **no** cross-contract calls has
    /// nothing causal to attest, and its membership/outcome are *already*
    /// committed via `AttestedOutcome::digest`'s `outcome_digest` half (accepted
    /// count, gas, per-transaction gas). Adding a bare, edge-less node:
    ///
    /// - added hash-computation cost for zero distinguishing information (no
    ///   causal claim was being made), and
    /// - made the *presence* of a node ambiguous — a caller who forgot to call
    ///   this, versus a transaction that genuinely made no calls, would be
    ///   indistinguishable.
    ///
    /// So this method now only **remembers** `tx` as the pending root; it is
    /// lazily written into the DAG by [`record_call`](Self::record_call) the
    /// first time (and only if) this transaction actually makes a call. A
    /// transaction that never calls anything contributes **nothing whatsoever**
    /// to the flow commitment — not an empty placeholder.
    pub fn begin_transaction(&mut self, tx: Hash256) {
        self.pending_root = Some(tx);
    }

    /// Record a cross-contract invocation as causally dependent on `parent`.
    ///
    /// `parent` is the transaction hash for a top-level call, or the previous
    /// call's hash for a nested one — so a chain A → B → C is recorded as two
    /// edges rather than two independent children of A.
    ///
    /// If `parent` is the pending root recorded by `begin_transaction` and this
    /// is the transaction's first call, the root node is written into the DAG
    /// now — lazily, exactly once, only because a call is actually happening.
    pub fn record_call(&mut self, parent: Hash256, call_hash: Hash256) {
        if self.pending_root == Some(parent) {
            self.dag.add_node(parent);
            self.pending_root = None;
        }
        self.dag.add_node(call_hash);
        self.dag.add_causal_edge(parent, call_hash);
    }

    /// Record that a call was refused because it exceeded the depth limit.
    ///
    /// A refused call **must not** appear in the DAG: it never executed, so
    /// recording it would commit to a causal chain that did not happen. The
    /// count is kept for diagnostics only.
    pub fn record_depth_rejection(&mut self) {
        self.depth_rejections = self.depth_rejections.saturating_add(1);
    }

    /// How many calls were refused for exceeding the depth limit.
    #[must_use]
    pub fn depth_rejections(&self) -> usize {
        self.depth_rejections
    }

    /// The Execution DAG built so far.
    #[must_use]
    pub fn dag(&self) -> &aevor_dag::execution_dag::ExecutionDag {
        &self.dag
    }

    /// The flow commitment over everything recorded.
    ///
    /// Tracers of programs that ran at the same time are merged first, in the order
    /// of the lane.
    #[must_use]
    pub fn commitment(&self) -> Hash256 {
        self.dag.commitment()
    }

    /// Merge another tracer's chain into this one (parallel lanes → one DAG).
    pub fn merge(&mut self, other: &Self) {
        self.dag.merge(other.dag());
        self.depth_rejections = self.depth_rejections.saturating_add(other.depth_rejections);
    }
}

#[cfg(test)]
mod tests {
    // ===== §6.4v — the VM emits causal edges into the Execution DAG =====

    fn h(n: u8) -> Hash256 {
        Hash256([n; 32])
    }

    // --- CAPABILITY ---

    #[test]
    fn a_cross_contract_call_becomes_a_causal_edge() {
        let mut t = super::CrossContractTracer::new();
        t.begin_transaction(h(1));
        t.record_call(h(1), h(2));
        assert_eq!(t.dag().node_count(), 2);
        assert_eq!(t.dag().edge_count(), 1);
        assert!(t.dag().has_causal_edge(&h(1), &h(2)));
    }

    #[test]
    fn nested_calls_form_a_chain_not_siblings() {
        // A -> B -> C must record B->C, not A->C: the causal structure is the
        // whole point, and flattening it would lose the ordering.
        let mut t = super::CrossContractTracer::new();
        t.begin_transaction(h(1));
        t.record_call(h(1), h(2));
        t.record_call(h(2), h(3));
        assert!(t.dag().has_causal_edge(&h(1), &h(2)));
        assert!(t.dag().has_causal_edge(&h(2), &h(3)));
        assert!(
            !t.dag().has_causal_edge(&h(1), &h(3)),
            "a nested call is not a direct child of the transaction"
        );
    }

    #[test]
    fn tracers_from_parallel_lanes_merge() {
        // Lanes execute independently; their flow records must combine into one
        // commitment without re-processing.
        let mut lane_a = super::CrossContractTracer::new();
        lane_a.begin_transaction(h(1));
        lane_a.record_call(h(1), h(2));

        let mut lane_b = super::CrossContractTracer::new();
        lane_b.begin_transaction(h(3));
        lane_b.record_call(h(3), h(4));

        let mut whole = super::CrossContractTracer::new();
        whole.begin_transaction(h(1));
        whole.record_call(h(1), h(2));
        whole.begin_transaction(h(3));
        whole.record_call(h(3), h(4));

        lane_a.merge(&lane_b);
        assert_eq!(whole.commitment(), lane_a.commitment());
    }

    // --- SECURITY / NEGATIVE ---

    #[test]
    fn a_refused_call_is_never_recorded_in_the_dag() {
        // A call rejected for exceeding the depth limit NEVER EXECUTED.
        // Recording it would commit to a causal chain that did not happen.
        // Corrected (§17.114): if EVERY call in a transaction is refused, the
        // transaction itself has nothing causal to attest either — it must
        // contribute NOTHING to the DAG, not a bare placeholder node.
        let mut t = super::CrossContractTracer::new();
        t.begin_transaction(h(1));
        let mut guard = super::CallDepthGuard::new(0);
        assert!(!guard.enter(), "depth 0 admits nothing");
        t.record_depth_rejection();
        assert_eq!(t.dag().node_count(), 0, "nothing to attest — not even the transaction itself");
        assert_eq!(t.dag().edge_count(), 0, "no edge for a call that never ran");
        assert_eq!(t.depth_rejections(), 1);
    }

    /// Two transactions call the same contract, and only one of these calls leads to another.
    /// The calls have the same hashes; still it shows in the commitment which one it was.
    #[test]
    fn it_is_signed_which_transaction_a_nested_call_belongs_to() {
        let shop = super::CrossCallState::call_hash(None, super::Address([7; 32]), 0);
        let bank = super::CrossCallState::call_hash(Some(super::Address([7; 32])), super::Address([8; 32]), 1);
        let flow = |nested_in: u8| {
            let mut lane = super::CrossContractTracer::new();
            for tx in [1, 2] {
                let mut one = super::CrossContractTracer::new();
                one.begin_transaction(h(tx));
                if tx == nested_in {
                    one.record_call(shop, bank); // As the interpreter does: the inner one first.
                }
                one.record_call(h(tx), shop);
                lane.merge(&one);
            }
            lane.commitment()
        };
        assert_ne!(flow(1), flow(2));
    }

    #[test]
    fn a_different_call_chain_produces_a_different_commitment() {
        let mut a = super::CrossContractTracer::new();
        a.begin_transaction(h(1));
        a.record_call(h(1), h(2));
        a.record_call(h(2), h(3));

        let mut b = super::CrossContractTracer::new();
        b.begin_transaction(h(1));
        b.record_call(h(1), h(2));
        b.record_call(h(1), h(3)); // same nodes, different causality

        assert_ne!(
            a.commitment(),
            b.commitment(),
            "the commitment must distinguish a chain from a fan-out"
        );
    }

    // ===== §17.114 u9/u10: lazy registration — empty-call txs contribute nothing =====

    #[test]
    fn a_transaction_with_no_calls_contributes_nothing_to_the_flow_commitment() {
        // u10: the exact property this fix exists for.
        let mut t = super::CrossContractTracer::new();
        t.begin_transaction(h(1)); // begin, then never call anything
        assert_eq!(t.dag().node_count(), 0, "no bare placeholder node");
        assert_eq!(t.dag().edge_count(), 0);
        assert_eq!(
            t.commitment(),
            super::CrossContractTracer::new().commitment(),
            "a no-call transaction must commit identically to a tracer that was never touched"
        );
    }

    #[test]
    fn the_root_is_written_lazily_on_the_first_call_only() {
        let mut t = super::CrossContractTracer::new();
        t.begin_transaction(h(1));
        assert_eq!(t.dag().node_count(), 0, "not yet written — no call has happened");
        t.record_call(h(1), h(2));
        assert_eq!(t.dag().node_count(), 2, "root + first call, written together");
        t.record_call(h(2), h(3));
        assert_eq!(
            t.dag().node_count(),
            3,
            "the root must not be re-added on a second call"
        );
    }

    #[test]
    fn many_no_call_transactions_all_commit_identically_to_untouched() {
        // A batch of plain transfers must not accumulate any per-transaction
        // cost or distinguishing content in the flow commitment.
        let mut t = super::CrossContractTracer::new();
        for i in 1..=10u8 {
            t.begin_transaction(h(i));
        }
        assert_eq!(t.dag().node_count(), 0);
        assert_eq!(t.commitment(), super::CrossContractTracer::new().commitment());
    }

    #[test]
    fn a_mixed_batch_only_attests_the_calling_transactions() {
        // Some transactions call, some don't — only the callers should appear.
        let mut t = super::CrossContractTracer::new();
        t.begin_transaction(h(1)); // plain transfer, no call
        t.begin_transaction(h(2));
        t.record_call(h(2), h(20)); // this one calls
        t.begin_transaction(h(3)); // plain transfer, no call

        assert_eq!(t.dag().node_count(), 2, "only h(2) and its call, not h(1) or h(3)");
        assert!(!t.dag().has_causal_edge(&h(1), &h(20)));
        assert!(t.dag().has_causal_edge(&h(2), &h(20)));
    }

    #[test]
    fn an_empty_trace_commits_to_a_stable_value() {
        let a = super::CrossContractTracer::new();
        let b = super::CrossContractTracer::new();
        assert_eq!(a.commitment(), b.commitment());
        assert_eq!(a.depth_rejections(), 0);
    }

    use super::*;

    #[test]
    fn a_contract_and_all_it_stores_lie_beside_each_other() {
        let [shop, other] = [Address([7; 32]), Address([8; 32])];
        let ids = [contract_code_object_id(&shop), slot_object_id(&shop, &[1; 32]), slot_object_id(&shop, &[2; 32])];
        assert!(ids.iter().all(|id| id.0 .0[..2] == shop.0[..2]));
        assert!(ids[0] != ids[1] && ids[1] != ids[2] && ids[0] != ids[2]);
        assert_ne!(slot_object_id(&other, &[1; 32]).0 .0[2..], ids[1].0 .0[2..]);
    }


    #[test]
    fn depth_guard_allows_up_to_max() {
        let mut g = CallDepthGuard::new(3);
        assert!(g.enter()); // 1
        assert!(g.enter()); // 2
        assert!(g.enter()); // 3
        assert!(!g.enter()); // over limit
    }

    #[test]
    fn depth_guard_allows_reentry_after_exit() {
        let mut g = CallDepthGuard::new(1);
        assert!(g.enter());
        g.exit();
        assert!(g.enter());
    }

    #[test]
    fn receipt_success_has_correct_flag() {
        let h = Hash256([1u8; 32]);
        let r = CrossContractReceipt::success(h, GasAmount::from_u64(100), vec![1, 2, 3]);
        assert!(r.success);
        assert_eq!(r.call_hash, h);
        assert_eq!(r.return_data, vec![1, 2, 3]);
    }

    #[test]
    fn receipt_failure_has_empty_return() {
        let h = Hash256([2u8; 32]);
        let r = CrossContractReceipt::failure(h, GasAmount::from_u64(50));
        assert!(!r.success);
        assert!(r.return_data.is_empty());
    }

    // ── Rejection model for cross-contract operations ─────────────────────
    // AEVOR architecture rule: cross-contract operations either fully succeed
    // or are fully rejected before any state is committed. There is no
    // "execute partially then rollback" — a failed sub-call means the entire
    // multi-contract operation is rejected atomically.

    #[test]
    fn failed_sub_call_receipt_commits_no_state() {
        // A failure receipt represents a sub-call that was rejected.
        // The gas_used reflects validation cost; return_data is empty because
        // no computation completed and no state was written.
        let h = Hash256([3u8; 32]);
        let r = CrossContractReceipt::failure(h, GasAmount::from_u64(1_000));
        assert!(!r.success);
        assert!(r.return_data.is_empty()); // no output = no committed state
        assert!(r.gas_used.as_u64() > 0);  // gas consumed for validation
    }

    #[test]
    fn cross_contract_call_stores_gas_budget() {
        let addr = |n: u8| aevor_core::primitives::Address([n; 32]);
        let call = CrossContractCall {
            caller: addr(1),
            callee: addr(2),
            function: "transfer".into(),
            gas_budget: GasAmount::from_u64(50_000),
        };
        assert_eq!(call.gas_budget.as_u64(), 50_000);
        assert_eq!(call.function, "transfer");
    }

    #[test]
    fn depth_guard_overflow_does_not_enter() {
        // CallDepthGuard prevents runaway recursion — a security limit.
        let mut g = CallDepthGuard::new(0);
        assert!(!g.enter()); // max_depth = 0, nothing allowed
    }
}
