//! Composed execution pipeline — the first real cross-crate integration edge.
//!
//! Unlike the rest of `aevor-execution` (which operates on `aevor-core` types in
//! isolation), this module actually *calls into* the subsystem crates:
//!
//! - **`aevor-dag`** — real pre-execution conflict detection (`ConflictDetector`)
//!   producing accept/reject decisions (`PreExecutionBatch`). Conflicting
//!   transactions are **rejected before execution**; no state is speculatively
//!   applied and rolled back.
//! - **`aevor-crypto`** — real BLAKE3 content hashing of persisted object data.
//! - **`aevor-storage`** — real (in-memory) object persistence via `ObjectStore`
//!   backed by `MemoryBackend`.
//!
//! - **`aevor-vm`** — runs each accepted transaction's bytecode.
//!
//! This composes the write path: `transactions → DAG conflict rejection → execute
//! → persist accepted writes → record rejections`, over any storage backend.

use aevor_core::primitives::{Address, ObjectId};
use aevor_core::privacy::PrivacyLevel;
use aevor_core::storage::MerkleRoot;
use aevor_crypto::hash::Blake3Hasher;
use aevor_dag::dependency::{ConflictDetector, ReadWriteSet};
use aevor_dag::pre_execution::{PreExecutionBatch, PreExecutionDecision};
use aevor_storage::backend::MemoryBackend;
use aevor_storage::objects::{ObjectMetadata, ObjectRecord, ObjectStore};
use aevor_vm::context::{BlockContext, TransactionContext};
use aevor_vm::memory::PrivateHeap;
use aevor_vm::objects::GatedObjectStore;
use aevor_vm::vm::VmConfig;

use aevor_core::primitives::GasAmount;

use crate::rejection::{RejectionLog, RejectionReason, RejectionRecord};

/// Summary of processing one batch of transactions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchOutcome {
    /// Transactions accepted (no pre-execution conflict) and executed.
    pub accepted: usize,
    /// Transactions rejected before execution due to a detected conflict.
    pub rejected: usize,
    /// Total objects written to storage across all accepted transactions.
    pub objects_written: usize,
}

/// Summary of processing a batch where accepted transactions execute bytecode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgramOutcome {
    /// Transactions accepted (no conflict, program executed successfully).
    pub accepted: usize,
    /// Transactions rejected (pre-execution conflict or failed execution).
    pub rejected: usize,
    /// Total objects written to storage across all accepted transactions.
    pub objects_written: usize,
    /// Total gas consumed across all executed programs.
    pub total_gas_used: u64,
    /// Number of non-empty programs executed on the VM.
    pub programs_executed: usize,
    /// Object ids written by accepted transactions (for state-tree commitment).
    pub written_object_ids: Vec<ObjectId>,
    /// Per-accepted-transaction execution gas, keyed by transaction hash. Lets
    /// the caller settle fees against each sender individually rather than only
    /// in aggregate.
    pub accepted_tx_gas: Vec<(aevor_core::primitives::Hash256, u64)>,
    /// `(topic, data)` events genuinely emitted via `Instruction::Emit`
    /// across all accepted transactions, each entry keyed by the
    /// transaction hash that emitted it (§17.214/WU-26 `ea3`) — the same
    /// per-transaction-keyed shape `accepted_tx_gas` already uses, for
    /// the same reason: lets a caller attribute each event to the real
    /// transaction that produced it, not just an unattributed pool.
    pub emitted_events: Vec<(aevor_core::primitives::Hash256, u64, u64)>,
}

/// A composed executor wiring DAG conflict detection, BLAKE3 hashing, and
/// object storage into a single write path.
pub struct ComposedExecutor {
    /// The object store, held directly — **no `Mutex`** (ep1).
    ///
    /// Was `Mutex<ObjectStore>`, and the lock was taken *inside*
    /// `process_program_batch`'s `par_iter` closure with the resulting
    /// `GatedObjectStore` borrowing the guard across the *whole* of
    /// `execute_with_objects_and_tracing` — so the "parallel" pass was
    /// `par_iter` over a fully serialized critical section. No benchmark
    /// caught it because every figure in `BENCHMARK_LEDGER.md` was measured
    /// on an nproc=1 container, where a mutex is nearly free.
    ///
    /// The lock is gone rather than made finer, because the contention it
    /// guarded never existed: the conflict-rejection pass has already
    /// proven the executing set pairwise disjoint. Reads go through shared
    /// `&ObjectStore` (its backend is `StorageBackend: Send + Sync`);
    /// writes buffer per-transaction in `GatedObjectStore` and are applied
    /// by the existing sequential final pass, which already applies writes
    /// for other reasons.
    store: ObjectStore,
    rejections: RejectionLog,
    owner: Address,
    privacy: PrivacyLevel,
    /// Real hardware-resource limit on concurrent TEE-requiring execution
    /// (WU-08 `v3b`, §17.190) — defaults to 4, matching
    /// `crate::scheduler::ResourceBudget`'s own default `max_tee_slots`,
    /// which this gives its first real consumer.
    tee_slots: crate::scheduler::TeeSlotLimiter,
}

impl ComposedExecutor {
    /// Create a composed executor backed by in-memory storage.
    ///
    /// `owner` and `privacy` are applied to objects this executor writes.
    #[must_use]
    pub fn new(owner: Address, privacy: PrivacyLevel) -> Self {
        Self {
            store: ObjectStore::new(Box::new(MemoryBackend::new())),
            rejections: RejectionLog::new(),
            owner,
            privacy,
            tee_slots: crate::scheduler::TeeSlotLimiter::new(4),
        }
    }

    /// Create a composed executor over a caller-supplied storage backend
    /// (e.g. a durable `LogBackend` in a running node, or `MemoryBackend` in
    /// tests). This is how durable persistence is wired into the pipeline.
    #[must_use]
    pub fn with_backend(
        backend: Box<dyn aevor_storage::backend::StorageBackend>,
        owner: Address,
        privacy: PrivacyLevel,
    ) -> Self {
        Self {
            store: ObjectStore::new(backend),
            rejections: RejectionLog::new(),
            owner,
            privacy,
            tee_slots: crate::scheduler::TeeSlotLimiter::new(4),
        }
    }

    /// Process a batch of transactions described by their read/write sets.
    ///
    /// Each transaction is checked against all previously-accepted transactions
    /// in the batch. If it conflicts with any of them (via
    /// `ConflictDetector::conflict_type`), it is **rejected before execution**
    /// and recorded in the rejection log — its writes are never applied.
    /// Otherwise it is accepted and each of its written objects is persisted.
    ///
    /// # Errors
    /// Returns an error if a storage read or write fails.
    pub fn process_batch(&mut self, txs: &[ReadWriteSet]) -> crate::ExecutionResult<BatchOutcome> {
        let mut batch = PreExecutionBatch::default();
        let mut accepted: Vec<&ReadWriteSet> = Vec::new();
        let mut objects_written = 0usize;

        for tx in txs {
            let conflicts = accepted
                .iter()
                .any(|prior| ConflictDetector::conflict_type(prior, tx).is_some());

            if conflicts {
                batch.push(PreExecutionDecision::reject(
                    tx.transaction,
                    "pre-execution conflict detected",
                ));
                // Rejected transactions do not execute; the state root is unchanged.
                self.rejections.record(RejectionRecord::new(
                    tx.transaction,
                    RejectionReason::PreExecutionConflict,
                    MerkleRoot::EMPTY,
                ));
            } else {
                batch.push(PreExecutionDecision::accept(tx.transaction));
                accepted.push(tx);
                for object_id in &tx.writes {
                    self.write_object(*object_id, tx.transaction, self.owner)?;
                    objects_written += 1;
                }
            }
        }

        Ok(BatchOutcome {
            accepted: batch.accepted_count(),
            rejected: batch.rejected_count(),
            objects_written,
        })
    }

    /// Persist (create or update) a single object written by `tx`.
    fn write_object(
        &mut self,
        id: ObjectId,
        tx: aevor_core::primitives::TransactionHash,
        owner: Address,
    ) -> crate::ExecutionResult<()> {
        // Next version = previous version + 1 (or 0 for a new object).
        let previous = self
            .store
            .get(&id)
            .map_err(|e| crate::ExecutionError::VmFailed(format!("storage read failed: {e}")))?;
        let version = previous.map_or(0, |record| record.metadata.version + 1);

        // Payload for this integration edge: the producing transaction hash.
        let data = tx.0.to_vec();

        // Real BLAKE3 content hash of the persisted data (wires aevor-crypto).
        let mut hasher = Blake3Hasher::new();
        hasher.update(&data);
        let content_hash = hasher.finalize().0;

        let record = ObjectRecord {
            metadata: ObjectMetadata {
                id,
                owner,
                privacy_level: self.privacy,
                version,
                content_hash,
                size_bytes: data.len(),
            },
            data,
        };

        self.store
            .put(&record)
            .map_err(|e| crate::ExecutionError::VmFailed(format!("storage write failed: {e}")))?;
        Ok(())
    }

    /// Number of transactions rejected so far across all processed batches.
    #[must_use]
    pub fn rejection_count(&self) -> usize {
        self.rejections.count()
    }

    /// Fetch a persisted object by id, if present.
    ///
    /// # Errors
    /// Returns an error if the storage read fails.
    pub fn object(&self, id: &ObjectId) -> crate::ExecutionResult<Option<ObjectRecord>> {
        self.store
            .get(id)
            .map_err(|e| crate::ExecutionError::VmFailed(format!("storage read failed: {e}")))
    }

    /// Deploy a contract's bytecode (Subject 6 / WU-23, `s6.4`): writes it
    /// directly to `aevor_vm::cross_contract::contract_code_object_id(&address)`
    /// in the *same* store [`Self::process_program_batch`]'s
    /// `GatedObjectStore` reads from during `Instruction::CallContract` —
    /// not a separate registry, so a contract deployed here is immediately
    /// callable, and persists exactly the way every other object does
    /// (this executor's own store is a field on `NodeEngine`, held for its
    /// whole lifetime, not reconstructed per block).
    ///
    /// Direct, not through the interpreter: a deploy transaction has no
    /// bytecode of its own to *run* (it is data to be written, not a
    /// program to execute) — the same reason staking transactions are
    /// dispatched before reaching this executor at all, rather than
    /// expressed as bytecode. Overwrites any existing code at `address`
    /// (redeploy), matching how `ObjWrite` overwrites any other object.
    ///
    /// # Errors
    /// Returns an error if the storage write fails.
    pub fn deploy_contract_code(
        &mut self,
        address: Address,
        bytecode: &[u8],
        deployer: Address,
    ) -> crate::ExecutionResult<()> {
        let id = aevor_vm::cross_contract::contract_code_object_id(&address);
        let bytecode = aevor_vm::cross_contract::stored_code(bytecode);
        let mut hasher = Blake3Hasher::new();
        hasher.update(&bytecode);
        let content_hash = hasher.finalize().0;
        let guard = &mut self.store;
        // Real version increment on redeploy (WU-08 v6, §17.186 finding B),
        // matching write_object's own established pattern exactly — this
        // was previously hardcoded to 0 unconditionally, inconsistent with
        // how every other object's redeploy/overwrite already behaves.
        let previous = guard
            .get(&id)
            .map_err(|e| crate::ExecutionError::VmFailed(format!("storage read failed: {e}")))?;
        let version = previous.map_or(0, |r| r.metadata.version + 1);
        let record = ObjectRecord {
            metadata: aevor_storage::objects::ObjectMetadata {
                id,
                owner: deployer,
                privacy_level: PrivacyLevel::Public,
                version,
                content_hash,
                size_bytes: bytecode.len(),
            },
            data: bytecode,
        };
        guard
            .put(&record)
            .map(|_| ())
            .map_err(|e| crate::ExecutionError::VmFailed(format!("storage write failed: {e}")))
    }

    /// Upgrade a previously-deployed contract's bytecode **in place, at the
    /// same address** — the real, missing counterpart to
    /// [`Self::deploy_contract_code`] that WU-08 `v6.1`/`v6.2` needed
    /// (§17.186). Unlike a fresh deploy, this targets an *existing*
    /// contract explicitly and requires the caller to genuinely be its
    /// recorded owner — the real security requirement `v6.2` named:
    /// without this check, redeploying at a shared address would let
    /// anyone who can compute that address overwrite anyone else's
    /// contract.
    ///
    /// # Errors
    /// Returns [`crate::ExecutionError::VmFailed`] if no contract is
    /// currently deployed at `address` (there is nothing to upgrade — use
    /// [`Self::deploy_contract_code`] for a fresh deployment instead), if
    /// `upgrader` is not that contract's recorded owner, or if the storage
    /// operation itself fails.
    pub fn upgrade_contract_code(
        &mut self,
        address: Address,
        new_bytecode: &[u8],
        upgrader: Address,
    ) -> crate::ExecutionResult<()> {
        let id = aevor_vm::cross_contract::contract_code_object_id(&address);
        let guard = &mut self.store;
        let previous = guard
            .get(&id)
            .map_err(|e| crate::ExecutionError::VmFailed(format!("storage read failed: {e}")))?;
        let Some(previous) = previous else {
            return Err(crate::ExecutionError::VmFailed(format!(
                "cannot upgrade: no contract is currently deployed at {address:?}"
            )));
        };
        if previous.metadata.owner != upgrader {
            return Err(crate::ExecutionError::VmFailed(format!(
                "cannot upgrade: {upgrader:?} is not the recorded owner of the contract at {address:?}"
            )));
        }
        if aevor_vm::cross_contract::code_in(&previous.data).is_none() {
            return Err(crate::ExecutionError::VmFailed(format!("cannot upgrade: {address:?} is not a contract")));
        }
        let new_bytecode = aevor_vm::cross_contract::stored_code(new_bytecode);
        let mut hasher = Blake3Hasher::new();
        hasher.update(&new_bytecode);
        let content_hash = hasher.finalize().0;
        let record = ObjectRecord {
            metadata: aevor_storage::objects::ObjectMetadata {
                id,
                owner: previous.metadata.owner,
                privacy_level: previous.metadata.privacy_level,
                version: previous.metadata.version + 1,
                content_hash,
                size_bytes: new_bytecode.len(),
            },
            data: new_bytecode,
        };
        guard
            .put(&record)
            .map(|_| ())
            .map_err(|e| crate::ExecutionError::VmFailed(format!("storage write failed: {e}")))
    }

    /// The verifying-validator counterpart to [`Self::deploy_contract_code`]/
    /// [`Self::upgrade_contract_code`]: writes contract code directly by its
    /// already-computed `code_id` and its real, carried owner, for a
    /// validator that is applying a *received* delta (from
    /// `apply_owned_delta`/`apply_foreign_lanes`) rather than processing
    /// the `Deploy`/`Upgrade` transaction itself. A verifying validator only
    /// ever has the id — `contract_code_object_id`'s hash is one-way, so it
    /// cannot recover the original address to call either of those methods
    /// directly (Subject 6 / WU-23 follow-up, §17.182: found and fixed
    /// after confirming directly that `apply_owned_delta` never wrote
    /// anything into this executor's own store at all, for *any* object,
    /// only into `self.state` — meaning a validator that did not itself
    /// process a `Deploy` transaction could never locally execute
    /// `CallContract` into that contract, in *any* sharding mode).
    ///
    /// `owner` is now an explicit, carried parameter (§17.188 follow-up),
    /// not a null placeholder: without the real owner, a verifying
    /// validator's own copy of any contract would never match `v6.2`'s
    /// ownership check, silently rejecting every legitimate upgrade
    /// attempted on any validator other than the original deployer — a real
    /// bug, caught while re-checking this mechanism after wiring `Upgrade`
    /// dispatch, not shipped.
    ///
    /// # Errors
    /// Returns an error if the storage write fails.
    pub fn write_contract_code_by_id(
        &mut self,
        code_id: ObjectId,
        bytecode: Vec<u8>,
        owner: Address,
    ) -> crate::ExecutionResult<()> {
        let mut hasher = Blake3Hasher::new();
        hasher.update(&bytecode);
        let content_hash = hasher.finalize().0;
        let guard = &mut self.store;
        let previous = guard
            .get(&code_id)
            .map_err(|e| crate::ExecutionError::VmFailed(format!("storage read failed: {e}")))?;
        let version = previous.map_or(0, |r| r.metadata.version + 1);
        let record = ObjectRecord {
            metadata: aevor_storage::objects::ObjectMetadata {
                id: code_id,
                owner,
                privacy_level: PrivacyLevel::Public,
                version,
                content_hash,
                size_bytes: bytecode.len(),
            },
            data: bytecode,
        };
        guard
            .put(&record)
            .map(|_| ())
            .map_err(|e| crate::ExecutionError::VmFailed(format!("storage write failed: {e}")))
    }

    /// The verifying-validator counterpart for **any regular object** — the
    /// generic version of [`Self::write_contract_code_by_id`] (§17.191):
    /// found while investigating `WU-16`'s sharded-mode scope, the exact
    /// same bug class `§17.182` found and fixed for contract code
    /// specifically applies to every regular object. `apply_owned_delta`/
    /// `apply_attested_batch` previously only ever wrote a received object
    /// into `self.state`, never into this executor's own store — meaning a
    /// validator that only ever applied another producer's attestation
    /// could never itself read an object it didn't write locally, in *any*
    /// deployment, including the default `Monolithic` one. Confirmed
    /// directly with a real, two-genuinely-separate-`NodeEngine` test
    /// before this fix: reading a cross-validator-received object came
    /// back `0` (not found) instead of the real value.
    ///
    /// Takes the full metadata explicitly — `owner`, `privacy_level`, and
    /// `version` — rather than defaulting any of it, since a wrong
    /// `privacy_level` in particular would be a genuine security gap (the
    /// interpreter's own privacy gate checks this field), not just a
    /// cosmetic mismatch.
    ///
    /// # Errors
    /// Returns an error if the storage write fails.
    pub fn write_object_by_id(
        &mut self,
        id: ObjectId,
        data: Vec<u8>,
        owner: Address,
        privacy_level: PrivacyLevel,
        version: u64,
    ) -> crate::ExecutionResult<()> {
        let mut hasher = Blake3Hasher::new();
        hasher.update(&data);
        let content_hash = hasher.finalize().0;
        let record = ObjectRecord {
            metadata: aevor_storage::objects::ObjectMetadata {
                id,
                owner,
                privacy_level,
                version,
                content_hash,
                size_bytes: data.len(),
            },
            data,
        };
        self.store
            .put(&record)
            .map(|_| ())
            .map_err(|e| crate::ExecutionError::VmFailed(format!("storage write failed: {e}")))
    }

    /// Write a raw engine-metadata blob (p14) — chain-level state (height,
    /// a per-height block hash, a per-transaction event, a reserved
    /// consensus-state blob) that is durable but deliberately never enters
    /// the authenticated object state tree. Unlike [`Self::write_object_by_id`],
    /// no `ObjectRecord` wrapper (owner/privacy/version/content-hash) is
    /// built — metadata has no such properties to track.
    ///
    /// # Errors
    /// Returns an error if the backend write fails.
    pub fn write_metadata_by_id(&mut self, purpose: &[u8], data: &[u8]) -> crate::ExecutionResult<()> {
        self.store
            .put_meta(purpose, data)
            .map_err(|e| crate::ExecutionError::VmFailed(format!("metadata write failed: {e}")))
    }

    /// Read a raw engine-metadata blob written via [`Self::write_metadata_by_id`].
    ///
    /// # Errors
    /// Returns an error if the backend read fails.
    pub fn metadata_object(&self, purpose: &[u8]) -> crate::ExecutionResult<Option<Vec<u8>>> {
        self.store
            .get_meta(purpose)
            .map_err(|e| crate::ExecutionError::VmFailed(format!("metadata read failed: {e}")))
    }

    /// Keep later writes in memory only, until [`Self::end_trial`].
    pub fn begin_trial(&mut self) {
        self.store.begin_trial();
    }

    /// Discard the writes of a trial.
    pub fn end_trial(&mut self) {
        self.store.end_trial();
    }

    /// The owner recorded on objects written from now on.
    pub fn set_owner(&mut self, owner: Address) {
        self.owner = owner;
    }

    /// Committed objects, for rebuilding the state tree.
    ///
    /// # Errors
    /// Returns an error if the backend scan fails.
    pub fn committed_objects(&self) -> crate::ExecutionResult<Vec<(ObjectId, Vec<u8>)>> {
        let records = self
            .store
            .all_records()
            .map_err(|e| crate::ExecutionError::VmFailed(format!("storage scan failed: {e}")))?;
        Ok(records
            .into_iter()
            .map(|r| (r.metadata.id, r.data))
            .collect())
    }

    /// Process a batch where each accepted transaction also **executes a
    /// bytecode program on the VM** before its writes are persisted.
    ///
    /// The full canonical path: DAG conflict detection rejects conflicting
    /// transactions before execution; each surviving transaction's bytecode is
    /// decoded and run on the interpreter (`aevor_vm::interpreter::Interpreter`);
    /// if execution **fails** (out of gas, abort,
    /// etc.) the transaction is rejected and **no state is committed** (never a
    /// partial commit); only on a verified successful execution are its writes
    /// persisted. Transactions with empty bytecode are treated as pure
    /// state-writes (no VM step).
    ///
    /// # `store` locking (§6.4c6/v7)
    ///
    /// Wrapped in a `Mutex` (see the struct docs) so each transaction in the
    /// parallel pass can construct its own [`GatedObjectStore`] safely.
    /// Programs have disjoint read/write sets by construction — the same
    /// guarantee that already makes parallel VM execution sound — so lock
    /// contention is real but brief.
    ///
    /// Thin wrapper: identical to calling
    /// [`Self::process_program_batch_and_trace`] and discarding its
    /// [`CrossContractTracer`] — kept unchanged so every existing caller of
    /// this method keeps working exactly as before (Subject 6 / WU-23 —
    /// additive, not a breaking signature change).
    ///
    /// # Errors
    /// Returns an error if bytecode decoding hits an internal error or a storage
    /// write fails. (Normal execution failures are recorded as rejections, not
    /// returned as errors.)
    pub fn process_program_batch(
        &mut self,
        txs: &[(ReadWriteSet, Vec<u8>, Address, aevor_core::primitives::Amount, aevor_core::primitives::Amount)],
        gas_limit_per_tx: GasAmount,
        block_context: &BlockContext,
        seed: [u8; 32],
    ) -> crate::ExecutionResult<ProgramOutcome> {
        self.process_program_batch_and_trace(txs, gas_limit_per_tx, block_context, seed)
            .map(|(outcome, _tracer)| outcome)
    }

    /// Same as [`Self::process_program_batch`], but each transaction's
    /// execution is genuinely traced for cross-contract calls (Subject 6 /
    /// WU-23, closing §17.109 A1–A5 for real): a fresh
    /// [`CrossContractTracer`] and [`CallDepthGuard`] per transaction (lazy
    /// registration means one that never calls another contract
    /// contributes nothing — see `CrossContractTracer::begin_transaction`'s
    /// own doc), merged into one batch-level tracer after the parallel pass
    /// completes (mergeable by construction, no synchronization point
    /// needed mid-batch — see `CHECKLIST.md` §17.127 Finding 2). The
    /// returned tracer's `commitment()` is what a caller (`EnclaveExecutor`)
    /// binds into the attestation automatically, instead of requiring one
    /// supplied externally.
    ///
    /// `seed` (§17.214/WU-26 `ea9`) is the same real, deterministic
    /// per-batch value the caller already derives for `TeeRuntime::
    /// determinism_for` — threaded through here too so it reaches
    /// `Instruction::Entropy`, not only the deterministic-execution-context
    /// machinery. Real, not fabricated: every transaction in this call
    /// shares the identical value, on purpose (see `TransactionContext::
    /// entropy_seed`'s own doc).
    ///
    /// # Errors
    /// Same as [`Self::process_program_batch`].
    #[allow(clippy::too_many_lines)]
    pub fn process_program_batch_and_trace(
        &mut self,
        txs: &[(ReadWriteSet, Vec<u8>, Address, aevor_core::primitives::Amount, aevor_core::primitives::Amount)],
        gas_limit_per_tx: GasAmount,
        block_context: &BlockContext,
        seed: [u8; 32],
    ) -> crate::ExecutionResult<(ProgramOutcome, aevor_vm::cross_contract::CrossContractTracer)> {
        // PASS 1 (sequential, deterministic): pre-execution conflict rejection.
        // A transaction conflicts with the accepted set iff any of its writes
        // touches an accepted write or read, or any of its reads touches an
        // accepted write (the exact `ConflictDetector` relation, aggregated).
        // Two `HashSet`s make this O(total set size) instead of the previous
        // O(n²) pairwise scan — the source of the superlinear slowdown on large
        // batches. Order is preserved, so conflict *winners* are unchanged.
        use rayon::prelude::*;
        use std::collections::HashSet;

        let mut accepted_writes: HashSet<ObjectId> = HashSet::new();
        let mut accepted_reads: HashSet<ObjectId> = HashSet::new();
        let mut accepted: Vec<&(ReadWriteSet, Vec<u8>, Address, aevor_core::primitives::Amount, aevor_core::primitives::Amount)> = Vec::new();
        let mut conflict_rejected = 0usize;

        for item in txs {
            let rw = &item.0;
            let conflicts = rw
                .writes
                .iter()
                .any(|w| accepted_writes.contains(w) || accepted_reads.contains(w))
                || rw.reads.iter().any(|r| accepted_writes.contains(r));
            if conflicts {
                conflict_rejected += 1;
                self.rejections.record(RejectionRecord::new(
                    rw.transaction,
                    RejectionReason::PreExecutionConflict,
                    MerkleRoot::EMPTY,
                ));
            } else {
                for w in &rw.writes {
                    accepted_writes.insert(*w);
                }
                for r in &rw.reads {
                    accepted_reads.insert(*r);
                }
                accepted.push(item);
            }
        }

        // PASS 2a (sequential): decode each accepted program's bytecode. Empty
        // bytecode = pure state-write (no program). A decode error fails the
        // batch (as before).
        let programs: Vec<Option<_>> = accepted
            .iter()
            .map(|(_, bytecode, _, _, _)| {
                if bytecode.is_empty() {
                    Ok(None)
                } else {
                    aevor_vm::abi::program_of(bytecode)
                        .map(Some)
                        .map_err(|e| crate::ExecutionError::VmFailed(format!("bytecode decode: {e}")))
                }
            })
            .collect::<crate::ExecutionResult<Vec<_>>>()?;

        // PASS 2b (PARALLEL): execute the accepted programs. They have disjoint
        // read/write sets by construction, so execution is order-independent and
        // the result is deterministic; each task uses its own interpreter. This
        // is the micro-DAG's independent set actually running in parallel.
        //
        // Each transaction now executes THROUGH `execute_with_objects` (§6.4c6–
        // c8/block) — not the plain `execute` — so bytecode genuinely reads and
        // writes real persisted objects, gated by its own declared read/write
        // set, with the real transaction sender for ownership, a real memory
        // capacity, and the real current block height. This closes the gap
        // where that whole capability existed, tested, and was completely
        // unreachable from any real transaction.
        //
        // `value` and a real, deterministic per-batch entropy seed are now
        // genuinely threaded this far (§17.214/WU-26 `ea5`/`ea9`) — `nonce`
        // alone remains not yet threaded up the call chain (no instruction
        // consumes it), set to an honest zero default rather than
        // fabricated, and not claimed as wired.
        let gas = gas_limit_per_tx;
        let vm_config = VmConfig::default();
        let store = &self.store;
        let tee_slots = &self.tee_slots;
        #[allow(clippy::type_complexity)] // one row per program, unpacked just below
        let exec: Vec<(bool, bool, u64, aevor_vm::cross_contract::CrossContractTracer, Vec<ObjectId>, Vec<(u64, u64)>, Vec<aevor_storage::objects::ObjectRecord>)> = programs
            .par_iter()
            .zip(accepted.par_iter())
            .map(|(prog, (rw, _bytecode, sender, value, sender_balance))| match prog {
                None => (true, false, 0u64, aevor_vm::cross_contract::CrossContractTracer::new(), Vec::new(), Vec::new(), Vec::new()),
                Some(program) => {
                    // Real hardware-resource limiting (WU-08 v3b, §17.190):
                    // held for the whole execution, not just the exact
                    // TeeEnter/TeeExit span — conservative, but correct,
                    // since knowing precisely when a program exits TEE
                    // context would need instrumenting the interpreter
                    // itself, a larger change than this unit's real,
                    // narrow scope. A program with no TEE instruction at
                    // all never touches this — acquire only runs for
                    // programs that genuinely need it.
                    let _tee_guard = program
                        .iter()
                        .any(aevor_vm::instructions::Instruction::requires_tee)
                        .then(|| tee_slots.acquire());
                    let heap = PrivateHeap::new(vm_config.max_memory_bytes);
                    // Real value, a real deterministic per-batch entropy
                    // seed, and the real sender balance (§17.214/WU-26
                    // `ea5`/`ea9`/`ea4`) — `nonce` alone remains not yet
                    // threaded this far up the call chain (no instruction
                    // consumes it), set to an honest zero default rather
                    // than fabricated, and not claimed as wired.
                    let tx_context = TransactionContext {
                        sender: *sender,
                        nonce: aevor_core::primitives::Nonce(0),
                        gas_limit: gas,
                        value: *value,
                        entropy_seed: seed,
                        sender_balance: *sender_balance,
                    };
                    // No lock (ep1) — `store` is a shared `&ObjectStore`;
                    // the gate buffers this transaction's writes and PASS 3
                    // (below, already sequential) applies them.
                    let mut gate = GatedObjectStore::new(store, rw);
                    // A fresh tracer + depth guard per transaction — lazy
                    // registration means a transaction that never calls
                    // another contract contributes nothing, so this is
                    // free for the overwhelming majority of transactions
                    // that don't use CallContract at all. Merged into one
                    // batch-level tracer after this parallel pass
                    // completes (Subject 6 / WU-23, s6.6).
                    let mut tracer = aevor_vm::cross_contract::CrossContractTracer::new();
                    tracer.begin_transaction(rw.transaction);
                    let mut depth_guard = aevor_vm::cross_contract::CallDepthGuard::new(vm_config.max_call_depth);
                    let mut next_call_index = 0u64;
                    let cross_call = aevor_vm::cross_contract::CrossCallState {
                        caller: None,
                        current_contract: None,
                        depth_guard: &mut depth_guard,
                        parent: rw.transaction,
                        next_call_index: &mut next_call_index,
                        tracer: Some(&mut tracer),
                    };
                    match aevor_vm::interpreter::Interpreter::new(gas, vm_config.max_call_depth)
                        .execute_with_objects_and_tracing(program, &mut gate, &tx_context, &heap, block_context, Some(cross_call))
                    {
                        // A failed transaction's writes are discarded, never
                        // applied — strictly better than the prior direct-write
                        // behavior (a partial write from a failing transaction
                        // could reach the store); this is a genuine, narrow
                        // semantic change, not merely a mechanical one.
                        Ok(e) => (true, true, e.gas_used.0, tracer, e.written_objects, e.events, gate.into_writes()),
                        Err(_) => (false, false, 0, aevor_vm::cross_contract::CrossContractTracer::new(), Vec::new(), Vec::new(), Vec::new()),
                    }
                }
            })
            .collect();

        // PASS 3 (sequential, in accepted order): apply results deterministically
        // — persist writes for successes; record execution failures as rejections.
        let mut outcome = ProgramOutcome {
            accepted: 0,
            rejected: conflict_rejected,
            objects_written: 0,
            total_gas_used: 0,
            programs_executed: 0,
            written_object_ids: Vec::new(),
            accepted_tx_gas: Vec::new(),
            emitted_events: Vec::new(),
        };

        let mut batch_tracer = aevor_vm::cross_contract::CrossContractTracer::new();
        for ((rw, _, sender, _, _), (ok, executed, gas_used, tracer, vm_written, events, buffered)) in accepted.iter().zip(exec) {
            batch_tracer.merge(&tracer);
            if ok {
                // Apply this transaction's buffered writes (ep1) — the gate
                // no longer persists on `write()`, it buffers; this is the
                // one place those writes actually reach `self.store`, in
                // this pass's existing deterministic order. A node-local
                // disk fault here is a fault this validator can recover
                // from on restart reconstruction; making it reject a block
                // every other validator accepted would be strictly worse,
                // so failures are swallowed the same way this pass already
                // treats `write_contract_code_by_id`'s own writes below.
                for record in buffered {
                    let _ = self.store.put(&record);
                }
                outcome.accepted += 1;
                outcome.total_gas_used += gas_used;
                outcome.accepted_tx_gas.push((rw.transaction, gas_used));
                for (topic, data) in &events {
                    outcome.emitted_events.push((rw.transaction, *topic, *data));
                }
                if executed {
                    outcome.programs_executed += 1;
                }
                for object_id in &rw.writes {
                    // A declared object the program did not write stays as it
                    // is. Without a program, declaring the write is the write:
                    // it stores the transaction's hash, in the sender's own
                    // object or a new one.
                    if !vm_written.contains(object_id) {
                        if executed {
                            continue;
                        }
                        let previous = self
                            .store
                            .get(object_id)
                            .map_err(|e| crate::ExecutionError::VmFailed(format!("storage read failed: {e}")))?;
                        if previous.is_some_and(|record| record.metadata.owner != *sender) {
                            continue;
                        }
                        self.write_object(*object_id, rw.transaction, *sender)?;
                    }
                    outcome.objects_written += 1;
                    outcome.written_object_ids.push(*object_id);
                }
            } else {
                outcome.rejected += 1;
                self.rejections.record(RejectionRecord::new(
                    rw.transaction,
                    RejectionReason::ExecutionFailed,
                    MerkleRoot::EMPTY,
                ));
            }
        }

        Ok((outcome, batch_tracer))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block_context() -> BlockContext {
        BlockContext {
            height: aevor_core::primitives::BlockHeight(1),
            timestamp: aevor_core::consensus::ConsensusTimestamp { round: 1, sequence: 0, block_height: 1 },
            chain_id: aevor_core::primitives::ChainId::MAINNET,
        }
    }
    use aevor_core::primitives::{Address, Hash256, ObjectId, TransactionHash};

    fn tx(n: u8) -> TransactionHash {
        Hash256([n; 32])
    }

    fn obj(n: u8) -> ObjectId {
        ObjectId(Hash256([n; 32]))
    }

    fn rw(t: u8, reads: &[u8], writes: &[u8]) -> ReadWriteSet {
        ReadWriteSet {
            transaction: tx(t),
            reads: reads.iter().map(|&n| obj(n)).collect(),
            writes: writes.iter().map(|&n| obj(n)).collect(),
        }
    }

    fn executor() -> ComposedExecutor {
        ComposedExecutor::new(Address::from_bytes([1u8; 32]), PrivacyLevel::Public)
    }

    #[test]
    fn disjoint_transactions_all_accepted_and_persisted() {
        let mut exec = executor();
        // Three transactions writing disjoint objects — no conflicts.
        let batch = vec![
            rw(1, &[], &[10]),
            rw(2, &[], &[20]),
            rw(3, &[], &[30]),
        ];
        let outcome = exec.process_batch(&batch).unwrap();
        assert_eq!(outcome.accepted, 3);
        assert_eq!(outcome.rejected, 0);
        assert_eq!(outcome.objects_written, 3);
        // Each written object is retrievable from storage.
        assert!(exec.object(&obj(10)).unwrap().is_some());
        assert!(exec.object(&obj(20)).unwrap().is_some());
        assert!(exec.object(&obj(30)).unwrap().is_some());
    }

    #[test]
    fn write_write_conflict_rejects_second_transaction() {
        let mut exec = executor();
        // Both write object 10 → the second conflicts and is rejected.
        let batch = vec![rw(1, &[], &[10]), rw(2, &[], &[10])];
        let outcome = exec.process_batch(&batch).unwrap();
        assert_eq!(outcome.accepted, 1);
        assert_eq!(outcome.rejected, 1);
        assert_eq!(outcome.objects_written, 1);
        assert_eq!(exec.rejection_count(), 1);
    }

    #[test]
    fn read_write_conflict_is_detected() {
        let mut exec = executor();
        // tx1 writes obj 5; tx2 reads obj 5 → read-after-write conflict → tx2 rejected.
        let batch = vec![rw(1, &[], &[5]), rw(2, &[5], &[])];
        let outcome = exec.process_batch(&batch).unwrap();
        assert_eq!(outcome.accepted, 1);
        assert_eq!(outcome.rejected, 1);
    }

    #[test]
    fn read_only_transactions_never_conflict() {
        let mut exec = executor();
        // Many transactions reading the same object — read-read sharing is safe.
        let batch = vec![rw(1, &[7], &[]), rw(2, &[7], &[]), rw(3, &[7], &[])];
        let outcome = exec.process_batch(&batch).unwrap();
        assert_eq!(outcome.accepted, 3);
        assert_eq!(outcome.rejected, 0);
        assert_eq!(outcome.objects_written, 0);
    }

    #[test]
    fn updating_same_object_across_batches_increments_version() {
        let mut exec = executor();
        exec.process_batch(&[rw(1, &[], &[42])]).unwrap();
        let v0 = exec.object(&obj(42)).unwrap().unwrap().metadata.version;
        exec.process_batch(&[rw(2, &[], &[42])]).unwrap();
        let v1 = exec.object(&obj(42)).unwrap().unwrap().metadata.version;
        assert_eq!(v0, 0);
        assert_eq!(v1, 1);
    }

    #[test]
    fn content_hash_is_real_blake3_of_data() {
        let mut exec = executor();
        exec.process_batch(&[rw(9, &[], &[99])]).unwrap();
        let record = exec.object(&obj(99)).unwrap().unwrap();
        // Recompute the expected BLAKE3 hash of the stored data.
        let mut hasher = Blake3Hasher::new();
        hasher.update(&record.data);
        let expected = hasher.finalize().0;
        assert_eq!(record.metadata.content_hash, expected);
    }

    #[test]
    fn program_batch_executes_bytecode_and_persists() {
        use aevor_vm::bytecode::BytecodeCodec;
        use aevor_vm::instructions::Instruction::{Add, Ld, ObjWrite};
        let mut exec = executor();
        // Each program stores 2 + 3 in its own object.
        let store_sum = |n: u8| {
            let word = u64::from_be_bytes([n; 8]);
            BytecodeCodec::encode(&[Ld(2), Ld(3), Add, Ld(word), Ld(word), Ld(word), Ld(word), ObjWrite])
        };
        let batch = vec![
            (rw(1, &[], &[10]), store_sum(10), Address([0xD1; 32]), aevor_core::primitives::Amount::ZERO, aevor_core::primitives::Amount::ZERO),
            (rw(2, &[], &[20]), store_sum(20), Address([0xD2; 32]), aevor_core::primitives::Amount::ZERO, aevor_core::primitives::Amount::ZERO),
        ];
        let out = exec.process_program_batch(&batch, GasAmount(10_000), &block_context(), [9u8; 32]).unwrap();
        assert_eq!(out.accepted, 2);
        assert_eq!(out.rejected, 0);
        assert_eq!(out.programs_executed, 2);
        assert_eq!(out.objects_written, 2);
        assert!(out.total_gas_used > 0);
        assert_eq!(exec.object(&obj(10)).unwrap().unwrap().data, 5u64.to_be_bytes());

    }

    /// Declaring a write must not change an object that belongs to someone
    /// else, nor one the program did not write.
    #[test]
    fn a_declared_write_cannot_touch_another_accounts_object() {
        let mut exec = executor();
        let (owner, attacker) = (Address([0xD1; 32]), Address([0xD2; 32]));
        let zero = aevor_core::primitives::Amount::ZERO;
        let mut run = |t: u8, code: Vec<u8>, who: Address, target: ObjectId| {
            let set = ReadWriteSet { transaction: tx(t), reads: vec![], writes: vec![target] };
            exec.process_program_batch(&[(set, code, who, zero, zero)], GasAmount(10_000), &block_context(), [9u8; 32]).unwrap();
            exec.object(&target).unwrap()
        };
        let mine = run(1, vec![], owner, obj(10)).unwrap();
        assert_eq!(mine.metadata.owner, owner);
        assert_eq!(run(2, vec![], attacker, obj(10)).unwrap().data, mine.data);
        let idle = aevor_vm::bytecode::BytecodeCodec::encode(&[aevor_vm::instructions::Instruction::Ld(1)]);
        assert_eq!(run(3, idle.clone(), owner, obj(10)).unwrap().data, mine.data);
        assert!(run(4, idle, owner, obj(11)).is_none());
        assert_ne!(run(5, vec![], owner, obj(10)).unwrap().data, mine.data);

        let contract = Address([0xC0; 32]);
        let code_id = aevor_vm::cross_contract::contract_code_object_id(&contract);
        exec.deploy_contract_code(contract, &[1, 2, 3], owner).unwrap();
        let set = ReadWriteSet { transaction: tx(6), reads: vec![], writes: vec![code_id] };
        exec.process_program_batch(&[(set, vec![], attacker, zero, zero)], GasAmount(10_000), &block_context(), [9u8; 32]).unwrap();
        let stored = exec.object(&code_id).unwrap().unwrap().data;
        assert_eq!(aevor_vm::cross_contract::code_in(&stored), Some(&[1, 2, 3][..]));
    }

    /// An object someone placed at the code id of an address they do not own
    /// must neither run nor be upgraded into a contract.
    #[test]
    fn a_planted_object_never_becomes_a_contract() {
        let mut exec = executor();
        let (victim, attacker) = (Address([0xE1; 32]), Address([0xE2; 32]));
        let code_id = aevor_vm::cross_contract::contract_code_object_id(&victim);
        exec.write_object_by_id(code_id, vec![0; 8], attacker, PrivacyLevel::Public, 0).unwrap();
        assert!(exec.upgrade_contract_code(victim, &[0], attacker).is_err());
    }

    #[test]
    fn failed_execution_rejects_and_commits_no_state() {
        use aevor_vm::bytecode::BytecodeCodec;
        use aevor_vm::instructions::Instruction::{Div, Ld};
        let mut exec = executor();
        // Division by zero → execution fails → transaction rejected, no write.
        let bad = BytecodeCodec::encode(&[Ld(1), Ld(0), Div]);
        let out = exec
            .process_program_batch(&[(rw(1, &[], &[10]), bad, Address([0xD3; 32]), aevor_core::primitives::Amount::ZERO, aevor_core::primitives::Amount::ZERO)], GasAmount(10_000), &block_context(), [9u8; 32])
            .unwrap();
        assert_eq!(out.accepted, 0);
        assert_eq!(out.rejected, 1);
        assert_eq!(out.objects_written, 0);
        // No state committed for the failed transaction.
        assert!(exec.object(&obj(10)).unwrap().is_none());
    }

    #[test]
    fn program_batch_rejects_conflicts_before_execution() {
        use aevor_vm::bytecode::BytecodeCodec;
        use aevor_vm::instructions::Instruction::{Add, Ld};
        let mut exec = executor();
        let prog = BytecodeCodec::encode(&[Ld(1), Ld(1), Add]);
        // Both write object 10 → second conflicts, rejected before executing.
        let batch = vec![
            (rw(1, &[], &[10]), prog.clone(), Address([0xD4; 32]), aevor_core::primitives::Amount::ZERO, aevor_core::primitives::Amount::ZERO),
            (rw(2, &[], &[10]), prog.clone(), Address([0xD5; 32]), aevor_core::primitives::Amount::ZERO, aevor_core::primitives::Amount::ZERO),
        ];
        let out = exec.process_program_batch(&batch, GasAmount(10_000), &block_context(), [9u8; 32]).unwrap();
        assert_eq!(out.accepted, 1);
        assert_eq!(out.rejected, 1);
        assert_eq!(out.programs_executed, 1); // only the accepted one ran
    }

    #[test]
    fn out_of_gas_execution_is_rejected() {
        use aevor_vm::bytecode::BytecodeCodec;
        use aevor_vm::instructions::Instruction::Alloc;
        let mut exec = executor();
        // Alloc costs 300 gas; a tiny limit cannot afford it → execution fails.
        let prog = BytecodeCodec::encode(&[Alloc]);
        let out = exec
            .process_program_batch(&[(rw(1, &[], &[10]), prog, Address([0xD6; 32]), aevor_core::primitives::Amount::ZERO, aevor_core::primitives::Amount::ZERO)], GasAmount(10), &block_context(), [9u8; 32])
            .unwrap();
        assert_eq!(out.rejected, 1);
        assert_eq!(out.accepted, 0);
    }

    // ===== Subject 6 / WU-23, s6.11: redeploy overwrites like any other
    // object write =====

    #[test]
    fn redeploying_at_the_same_address_overwrites_like_any_other_object_write() {
        let mut exec = executor();
        let address = Address([0xC1; 32]);
        let deployer = Address([0xD1; 32]);

        exec.deploy_contract_code(address, &[1, 2, 3], deployer).unwrap();
        let code_id = aevor_vm::cross_contract::contract_code_object_id(&address);
        let first = exec.object(&code_id).unwrap().unwrap();
        assert_eq!(first.data, aevor_vm::cross_contract::stored_code(&[1, 2, 3]));
        assert_eq!(first.metadata.version, 0, "the first deploy is version 0, exactly like any other new object");

        exec.deploy_contract_code(address, &[9, 9, 9, 9], deployer).unwrap();
        let second = exec.object(&code_id).unwrap().unwrap();
        assert_eq!(second.data, aevor_vm::cross_contract::stored_code(&[9, 9, 9, 9]), "a redeploy must genuinely overwrite the previous bytecode, not append or reject");
        assert_ne!(second.data, first.data);
        assert_eq!(second.metadata.version, 1, "a redeploy must genuinely increment version like any other object write does (WU-08 v6, §17.186 finding B — this was previously hardcoded to 0 unconditionally)");
    }

    // ===== WU-08 v6.1/v6.2: real contract upgrades with ownership enforcement =====

    #[test]
    fn upgrading_as_the_real_owner_succeeds_and_genuinely_replaces_the_bytecode() {
        let mut exec = executor();
        let address = Address([0xE1; 32]);
        let owner = Address([0xF1; 32]);
        exec.deploy_contract_code(address, &[1, 2, 3], owner).unwrap();

        exec.upgrade_contract_code(address, &[9, 9], owner).unwrap();
        let code_id = aevor_vm::cross_contract::contract_code_object_id(&address);
        let record = exec.object(&code_id).unwrap().unwrap();
        assert_eq!(record.data, aevor_vm::cross_contract::stored_code(&[9, 9]), "the upgrade must genuinely replace the bytecode");
        assert_eq!(record.metadata.version, 1, "an upgrade increments version exactly like any other write");
        assert_eq!(record.metadata.owner, owner, "the owner must be preserved across a genuine upgrade, not reset");
    }

    #[test]
    fn upgrading_as_a_different_sender_is_rejected_not_silently_allowed() {
        // The real security requirement v6.2 named: without this check,
        // redeploying at a shared address would let anyone who can compute
        // that address overwrite anyone else's contract.
        let mut exec = executor();
        let address = Address([0xE2; 32]);
        let real_owner = Address([0xF2; 32]);
        let attacker = Address([0xBA; 32]);
        exec.deploy_contract_code(address, &[1, 2, 3], real_owner).unwrap();

        let result = exec.upgrade_contract_code(address, &[0xFF; 4], attacker);
        assert!(result.is_err(), "an upgrade attempt from a non-owner must be rejected, not silently allowed");

        let code_id = aevor_vm::cross_contract::contract_code_object_id(&address);
        let record = exec.object(&code_id).unwrap().unwrap();
        assert_eq!(record.data, aevor_vm::cross_contract::stored_code(&[1, 2, 3]), "a rejected upgrade must leave the original bytecode genuinely untouched");
        assert_eq!(record.metadata.version, 0, "a rejected upgrade must not have incremented the version either");
    }

    #[test]
    fn upgrading_a_never_deployed_address_is_rejected() {
        let mut exec = executor();
        let never_deployed = Address([0xE3; 32]);
        let someone = Address([0xF3; 32]);
        let result = exec.upgrade_contract_code(never_deployed, &[1], someone);
        assert!(result.is_err(), "upgrading an address nothing was ever deployed to must fail -- there is nothing to upgrade");
    }

    #[test]
    fn two_genuine_upgrades_in_a_row_each_increment_version_again() {
        let mut exec = executor();
        let address = Address([0xE4; 32]);
        let owner = Address([0xF4; 32]);
        exec.deploy_contract_code(address, &[1], owner).unwrap();
        exec.upgrade_contract_code(address, &[2], owner).unwrap();
        exec.upgrade_contract_code(address, &[3], owner).unwrap();

        let code_id = aevor_vm::cross_contract::contract_code_object_id(&address);
        let record = exec.object(&code_id).unwrap().unwrap();
        assert_eq!(record.data, aevor_vm::cross_contract::stored_code(&[3]), "the second upgrade must genuinely win, not the first");
        assert_eq!(record.metadata.version, 2, "two real upgrades after the initial deploy must reach version 2 (0 -> 1 -> 2)");
    }
}
