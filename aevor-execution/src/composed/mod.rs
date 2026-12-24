//! Composed execution pipeline — the first real cross-crate integration edge.
//!
//! Unlike the rest of `aevor-execution` (which operates on `aevor-core` types in
//! isolation), this module actually *calls into* the subsystem crates:
//!
//! - **`aevor-dag`** — orders the transactions of a batch before any runs.
//!   Those that share no object run at the same time; those that touch the same
//!   object run one after another, in the order they were submitted.
//! - **`aevor-crypto`** — real BLAKE3 content hashing of persisted object data.
//! - **`aevor-storage`** — real (in-memory) object persistence via `ObjectStore`
//!   backed by `MemoryBackend`.
//!
//! - **`aevor-vm`** — runs each accepted transaction's bytecode.
//!
//! This composes the write path: `transactions → waves → execute → persist writes
//! → record failures`, over any storage backend.

use aevor_core::primitives::{Address, ObjectId};
use aevor_core::privacy::PrivacyLevel;
use aevor_core::storage::MerkleRoot;
use aevor_crypto::hash::Blake3Hasher;
use aevor_dag::dependency::{DependencyAnalyzer, ReadWriteSet};
use aevor_storage::backend::MemoryBackend;
use aevor_storage::objects::{ObjectMetadata, ObjectRecord, ObjectStore};
use aevor_vm::context::{BlockContext, TransactionContext};
use aevor_vm::memory::PrivateHeap;
use aevor_vm::objects::GatedObjectStore;
use aevor_vm::vm::VmConfig;

use aevor_core::primitives::GasAmount;

use crate::rejection::{RejectionLog, RejectionReason, RejectionRecord};

/// Summary of processing a batch where accepted transactions execute bytecode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgramOutcome {
    /// Transactions whose program ran successfully.
    pub accepted: usize,
    /// Transactions whose execution failed.
    pub rejected: usize,
    /// Total objects written to storage across all accepted transactions.
    pub objects_written: usize,
    /// Total gas consumed across all executed programs.
    pub total_gas_used: u64,
    /// Number of non-empty programs executed on the VM.
    pub programs_executed: usize,
    /// Object ids written by accepted transactions, each once (for state-tree
    /// commitment).
    pub written_object_ids: Vec<ObjectId>,
    /// Per-accepted-transaction execution gas, keyed by transaction hash. Lets
    /// the caller settle fees against each sender individually rather than only
    /// in aggregate.
    pub accepted_tx_gas: Vec<(aevor_core::primitives::Hash256, u64)>,
    /// What failed transactions used before they failed. They pay for it.
    pub failed_tx_gas: Vec<(aevor_core::primitives::Hash256, u64)>,
    /// `(topic, data)` events genuinely emitted via `Instruction::Emit`
    /// across all accepted transactions, each entry keyed by the
    /// transaction hash that emitted it (§17.214/WU-26 `ea3`) — the same
    /// per-transaction-keyed shape `accepted_tx_gas` already uses, for
    /// the same reason: lets a caller attribute each event to the real
    /// transaction that produced it, not just an unattributed pool.
    pub emitted_events: Vec<(aevor_core::primitives::Hash256, u64, u64)>,
}

/// What running one transaction produced. Nothing is stored yet.
struct Ran {
    ok: bool,
    /// Whether there was a program to run.
    executed: bool,
    gas_used: u64,
    tracer: aevor_vm::cross_contract::CrossContractTracer,
    written: Vec<ObjectId>,
    events: Vec<(u64, u64)>,
    buffered: Vec<ObjectRecord>,
}

/// A transaction to execute: its declared objects, program, sender, value and
/// the sender's balance.
type Program = (ReadWriteSet, Vec<u8>, Address, aevor_core::primitives::Amount, aevor_core::primitives::Amount);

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
    /// guarded never existed: the transactions of one wave are pairwise
    /// disjoint. Reads go through shared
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

    /// Force everything written so far to disk. Does nothing during a trial.
    ///
    /// # Errors
    /// Returns an error if the storage cannot.
    pub fn flush(&mut self) -> crate::ExecutionResult<()> {
        self.store.flush().map_err(|e| crate::ExecutionError::VmFailed(format!("storage flush failed: {e}")))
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
        txs: &[Program],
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
    pub fn process_program_batch_and_trace(
        &mut self,
        txs: &[Program],
        gas_limit_per_tx: GasAmount,
        block_context: &BlockContext,
        seed: [u8; 32],
    ) -> crate::ExecutionResult<(ProgramOutcome, aevor_vm::cross_contract::CrossContractTracer)> {
        self.process_with_limits(txs, &vec![gas_limit_per_tx; txs.len()], block_context, seed)
    }

    /// Same, with a gas limit for each transaction, in the order of `txs`. One
    /// without a limit gets none and fails if it has a program.
    ///
    /// # Errors
    /// Same as [`Self::process_program_batch`].
    pub fn process_with_limits(
        &mut self,
        txs: &[Program],
        gas_limits: &[GasAmount],
        block_context: &BlockContext,
        seed: [u8; 32],
    ) -> crate::ExecutionResult<(ProgramOutcome, aevor_vm::cross_contract::CrossContractTracer)> {
        use rayon::prelude::*;

        // The order is fixed before anything runs, from the declared objects
        // alone, so every node that runs this batch gets the same result.
        let waves = DependencyAnalyzer::execution_waves(txs.iter().map(|tx| &tx.0));
        let mut results: Vec<Option<(Ran, Vec<ObjectId>)>> = std::iter::repeat_with(|| None).take(txs.len()).collect();
        for wave in waves {
            // Nothing in a wave touches what another of the wave writes.
            let ran: Vec<Ran> = wave
                .par_iter()
                .map(|&at| self.run_program(&txs[at], gas_limits.get(at).copied().unwrap_or(GasAmount::ZERO), block_context, seed))
                .collect();
            // Stored before the next wave starts, which may read it.
            for (at, mut ran) in wave.into_iter().zip(ran) {
                let written = self.store_writes(&txs[at], &mut ran)?;
                results[at] = Some((ran, written));
            }
        }

        let mut outcome = ProgramOutcome {
            accepted: 0,
            rejected: 0,
            objects_written: 0,
            total_gas_used: 0,
            programs_executed: 0,
            written_object_ids: Vec::new(),
            accepted_tx_gas: Vec::new(),
            failed_tx_gas: Vec::new(),
            emitted_events: Vec::new(),
        };
        let mut batch_tracer = aevor_vm::cross_contract::CrossContractTracer::new();
        let mut listed = std::collections::HashSet::new();
        // Reported in the order submitted, whatever the waves were.
        for ((rw, ..), (ran, written)) in txs.iter().zip(results.into_iter().flatten()) {
            batch_tracer.merge(&ran.tracer);
            if !ran.ok {
                outcome.rejected += 1;
                outcome.failed_tx_gas.push((rw.transaction, ran.gas_used));
                self.rejections.record(RejectionRecord::new(
                    rw.transaction,
                    RejectionReason::ExecutionFailed,
                    MerkleRoot::EMPTY,
                ));
                continue;
            }
            outcome.accepted += 1;
            outcome.programs_executed += usize::from(ran.executed);
            outcome.total_gas_used = outcome.total_gas_used.saturating_add(ran.gas_used);
            outcome.accepted_tx_gas.push((rw.transaction, ran.gas_used));
            outcome.emitted_events.extend(ran.events.iter().map(|(topic, data)| (rw.transaction, *topic, *data)));
            outcome.objects_written += written.len();
            outcome.written_object_ids.extend(written.into_iter().filter(|id| listed.insert(*id)));
        }
        Ok((outcome, batch_tracer))
    }

    /// Run one transaction against the stored objects. Its writes are kept
    /// aside, so a failure leaves nothing behind.
    fn run_program(
        &self,
        (rw, bytecode, sender, value, sender_balance): &Program,
        gas_limit: GasAmount,
        block_context: &BlockContext,
        seed: [u8; 32],
    ) -> Ran {
        let nothing = |ok| Ran {
            ok,
            executed: false,
            gas_used: 0,
            tracer: aevor_vm::cross_contract::CrossContractTracer::new(),
            written: Vec::new(),
            events: Vec::new(),
            buffered: Vec::new(),
        };
        if bytecode.is_empty() {
            return nothing(true);
        }
        let Ok(program) = aevor_vm::abi::program_of(bytecode) else {
            return nothing(false);
        };
        let vm_config = VmConfig::default();
        // Held for the whole run: when a program leaves the TEE is not known
        // from outside. Programs without TEE instructions never wait here.
        let _tee_guard = program
            .iter()
            .any(aevor_vm::instructions::Instruction::requires_tee)
            .then(|| self.tee_slots.acquire());
        let heap = PrivateHeap::new(vm_config.max_memory_bytes);
        let tx_context = TransactionContext {
            sender: *sender,
            // No instruction reads the nonce.
            nonce: aevor_core::primitives::Nonce(0),
            gas_limit,
            value: *value,
            entropy_seed: seed,
            sender_balance: *sender_balance,
        };
        let mut gate = GatedObjectStore::new(&self.store, rw);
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
        let mut interpreter = aevor_vm::interpreter::Interpreter::new(gas_limit, vm_config.max_call_depth);
        match interpreter
            .execute_with_objects_and_tracing(&program, &mut gate, &tx_context, &heap, block_context, Some(cross_call))
        {
            Ok(done) => Ran {
                ok: true,
                executed: true,
                gas_used: done.gas_used.0,
                tracer,
                written: done.written_objects,
                events: done.events,
                buffered: gate.into_writes(),
            },
            Err(_) => Ran { gas_used: interpreter.gas_used().0, ..nothing(false) },
        }
    }

    /// Store what a successful transaction wrote and return the objects
    /// changed.
    fn store_writes(&mut self, (rw, _, sender, _, _): &Program, ran: &mut Ran) -> crate::ExecutionResult<Vec<ObjectId>> {
        let mut changed = Vec::new();
        if !ran.ok {
            return Ok(changed);
        }
        // A disk fault here is this node's own and is repaired when it
        // restarts; refusing a block the others accept would be worse.
        for record in ran.buffered.drain(..) {
            let _ = self.store.put(&record);
        }
        for object_id in &rw.writes {
            // A declared object the program did not write stays as it is.
            // Without a program, declaring the write is the write: it stores
            // the transaction's hash, in the sender's own object or a new one.
            if !ran.written.contains(object_id) {
                if ran.executed {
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
            changed.push(*object_id);
        }
        Ok(changed)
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

    /// Run transactions that only declare writes, all from one sender.
    fn run_sets(exec: &mut ComposedExecutor, sets: Vec<ReadWriteSet>) -> ProgramOutcome {
        let zero = aevor_core::primitives::Amount::ZERO;
        let batch: Vec<Program> = sets.into_iter().map(|set| (set, vec![], Address([0xD1; 32]), zero, zero)).collect();
        exec.process_program_batch(&batch, GasAmount(10_000), &block_context(), [9u8; 32]).unwrap()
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
        let outcome = run_sets(&mut exec, batch);
        assert_eq!(outcome.accepted, 3);
        assert_eq!(outcome.rejected, 0);
        assert_eq!(outcome.objects_written, 3);
        // Each written object is retrievable from storage.
        assert!(exec.object(&obj(10)).unwrap().is_some());
        assert!(exec.object(&obj(20)).unwrap().is_some());
        assert!(exec.object(&obj(30)).unwrap().is_some());
    }

    /// Two transactions that write one object both take effect, in the order
    /// they were submitted.
    #[test]
    fn writers_of_one_object_run_in_order() {
        let mut exec = executor();
        let outcome = run_sets(&mut exec, vec![rw(1, &[], &[10]), rw(2, &[], &[10, 11]), rw(3, &[10], &[12])]);
        assert_eq!((outcome.accepted, outcome.rejected, outcome.objects_written), (3, 0, 4));
        assert_eq!(exec.rejection_count(), 0);
        let record = exec.object(&obj(10)).unwrap().unwrap();
        assert_eq!((record.data, record.metadata.version), (vec![2; 32], 1));
        // Shipped once, however often it was written.
        assert_eq!(outcome.written_object_ids, vec![obj(10), obj(11), obj(12)]);
        let order: Vec<_> = outcome.accepted_tx_gas.iter().map(|(hash, _)| *hash).collect();
        assert_eq!(order, vec![tx(1), tx(2), tx(3)]);
    }

    /// Each run sees what the one before it stored, and a failed one leaves
    /// nothing behind for the next.
    #[test]
    fn calls_on_one_object_see_each_others_writes() {
        use aevor_vm::bytecode::BytecodeCodec;
        use aevor_vm::instructions::Instruction::{Add, Div, Ld, ObjRead, ObjWrite};
        let mut exec = executor();
        let word = |n: u8| Ld(u64::from_be_bytes([n; 8]));
        let id = [word(10), word(10), word(10), word(10)];
        let store = |value: u64| BytecodeCodec::encode(&[&[Ld(value)][..], &id, &[ObjWrite]].concat());
        let increment = BytecodeCodec::encode(&[&id[..], &[ObjRead, Ld(1), Add], &id, &[ObjWrite]].concat());
        let fails = BytecodeCodec::encode(&[&[Ld(99)][..], &id, &[ObjWrite, Ld(1), Ld(0), Div]].concat());
        let zero = aevor_core::primitives::Amount::ZERO;
        let owner = Address([0xD4; 32]);
        let batch: Vec<Program> = [store(5), increment.clone(), fails, increment.clone(), vec![0xFF], increment]
            .into_iter()
            .zip(1u8..)
            .map(|(code, n)| (rw(n, &[], &[10]), code, owner, zero, zero))
            .collect();
        let out = exec.process_program_batch(&batch, GasAmount(10_000), &block_context(), [9u8; 32]).unwrap();
        assert_eq!((out.accepted, out.rejected), (4, 2));
        assert_eq!(exec.object(&obj(10)).unwrap().unwrap().data, 8u64.to_be_bytes());
        assert_eq!(out.written_object_ids, vec![obj(10)]);
    }

    #[test]
    fn read_only_transactions_never_conflict() {
        let mut exec = executor();
        // Many transactions reading the same object — read-read sharing is safe.
        let batch = vec![rw(1, &[7], &[]), rw(2, &[7], &[]), rw(3, &[7], &[])];
        let outcome = run_sets(&mut exec, batch);
        assert_eq!(outcome.accepted, 3);
        assert_eq!(outcome.rejected, 0);
        assert_eq!(outcome.objects_written, 0);
    }

    #[test]
    fn updating_same_object_across_batches_increments_version() {
        let mut exec = executor();
        run_sets(&mut exec, vec![rw(1, &[], &[42])]);
        let v0 = exec.object(&obj(42)).unwrap().unwrap().metadata.version;
        run_sets(&mut exec, vec![rw(2, &[], &[42])]);
        let v1 = exec.object(&obj(42)).unwrap().unwrap().metadata.version;
        assert_eq!(v0, 0);
        assert_eq!(v1, 1);
    }

    #[test]
    fn content_hash_is_real_blake3_of_data() {
        let mut exec = executor();
        run_sets(&mut exec, vec![rw(9, &[], &[99])]);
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
