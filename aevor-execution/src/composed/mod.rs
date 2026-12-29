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
use aevor_core::transaction::{FailureReason, InputAccessType, TransactionInput, TransactionOutput};
use aevor_dag::dependency::{DependencyAnalyzer, ReadWriteSet};
use aevor_storage::backend::MemoryBackend;
use aevor_storage::objects::{ObjectRecord, ObjectStore};
use aevor_vm::context::{BlockContext, TransactionContext};
use aevor_vm::memory::PrivateHeap;
use aevor_vm::objects::{GatedObjectStore, Place, SeenAs};
use aevor_vm::vm::VmConfig;

use aevor_core::primitives::GasAmount;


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
    /// Why each of them failed, in the same order.
    pub failures: Vec<(aevor_core::primitives::Hash256, FailureReason)>,
    /// `(topic, data)` events genuinely emitted via `Instruction::Emit`
    /// across all accepted transactions, each entry keyed by the
    /// transaction hash that emitted it (§17.214/WU-26 `ea3`) — the same
    /// per-transaction-keyed shape `accepted_tx_gas` already uses, for
    /// the same reason: lets a caller attribute each event to the real
    /// transaction that produced it, not just an unattributed pool.
    pub emitted_events: Vec<(aevor_core::primitives::Hash256, u64, u64)>,
    /// Every object that any of them took from the store, failed ones included, as it was before the batch.
    /// By id.
    pub seen: Vec<(ObjectId, SeenAs)>,
    /// The same for what they only looked at, which may have been older.
    pub looked_at: Vec<(ObjectId, SeenAs)>,
}

/// What running one transaction produced. Nothing is stored yet.
struct Ran {
    /// Why it failed, if it did.
    failure: Option<FailureReason>,
    /// Whether there was a program to run.
    executed: bool,
    gas_used: u64,
    tracer: aevor_vm::cross_contract::CrossContractTracer,
    written: Vec<ObjectId>,
    events: Vec<(u64, u64)>,
    buffered: Vec<ObjectRecord>,
    /// Objects it took from the store, and those it only looked at, as they were.
    seen: Vec<(ObjectId, SeenAs)>,
    looked_at: Vec<(ObjectId, SeenAs)>,
}

/// A transaction to execute.
#[derive(Clone, Debug)]
pub struct Program {
    /// The objects it declared, those it creates included.
    pub declared: ReadWriteSet,
    /// What it runs. Empty for one that acts on objects itself.
    pub code: Vec<u8>,
    /// Who signed it.
    pub sender: Address,
    /// Its nonce, from which the ids of new objects follow.
    pub nonce: aevor_core::primitives::Nonce,
    /// The money sent along.
    pub value: aevor_core::primitives::Amount,
    /// The sender's balance before the batch.
    pub sender_balance: aevor_core::primitives::Amount,
    /// Declared objects that must still be as the sender saw them, or that are
    /// to be deleted.
    pub inputs: Vec<TransactionInput>,
    /// Objects it creates or hands over without a program.
    pub outputs: Vec<TransactionOutput>,
}

impl Program {
    /// One that runs `code`, without conditions.
    #[must_use]
    pub fn new(
        declared: ReadWriteSet,
        code: Vec<u8>,
        sender: Address,
        value: aevor_core::primitives::Amount,
        sender_balance: aevor_core::primitives::Amount,
    ) -> Self {
        let nonce = aevor_core::primitives::Nonce(0);
        Self { declared, code, sender, nonce, value, sender_balance, inputs: Vec::new(), outputs: Vec::new() }
    }

    /// What `tx` asks for.
    #[must_use]
    pub fn of(tx: aevor_core::transaction::Transaction, sender_balance: aevor_core::primitives::Amount) -> Self {
        let declared =
            ReadWriteSet {
                transaction: tx.hash,
                reads: tx.declared_read_set(),
                writes: tx.declared_write_set(),
                contracts: tx.declared_contracts(),
                elsewhere: tx.declared_elsewhere(),
            };
        Self {
            declared,
            code: tx.payload,
            sender: tx.sender,
            nonce: tx.nonce,
            value: tx.value,
            sender_balance,
            inputs: tx.inputs,
            outputs: tx.outputs,
        }
    }

    fn says_nothing(&self) -> bool {
        self.code.is_empty()
            && self.outputs.is_empty()
            && !self.inputs.iter().any(|i| i.access_type == InputAccessType::Consume)
    }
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
    /// guarded never existed: the transactions of one wave are pairwise
    /// disjoint. Reads go through shared
    /// `&ObjectStore` (its backend is `StorageBackend: Send + Sync`);
    /// writes buffer per-transaction in `GatedObjectStore` and are applied
    /// by the existing sequential final pass, which already applies writes
    /// for other reasons.
    store: ObjectStore,
    /// The lane in which it runs, and what programs see when they only look.
    place: Place,
}

impl ComposedExecutor {
    /// Create a composed executor backed by in-memory storage.
    #[must_use]
    pub fn new() -> Self {
        Self {
            store: ObjectStore::new(Box::new(MemoryBackend::new())),
            place: Place::default(),
        }
    }

    /// Create a composed executor over a caller-supplied storage backend
    /// (e.g. a durable `LogBackend` in a running node, or `MemoryBackend` in
    /// tests). This is how durable persistence is wired into the pipeline.
    #[must_use]
    pub fn with_backend(backend: Box<dyn aevor_storage::backend::StorageBackend>) -> Self {
        Self {
            store: ObjectStore::new(backend),
            place: Place::default(),
        }
    }

    /// Run what follows in `place`: in this lane, with these approved, and with these objects as the last
    /// checkpoint has them for whoever only looks at them.
    pub fn run_in(&mut self, place: Place) {
        self.place = place;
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
        let code = aevor_vm::cross_contract::stored_code(bytecode);
        let record = match self.object(&id)? {
            Some(before) => before.changed(|r| (r.metadata.owner, r.data) = (deployer, code)),
            None => ObjectRecord::new(id, deployer, code),
        };
        self.put_object(&record)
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
        let Some(previous) = self.object(&id)? else {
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
        let code = aevor_vm::cross_contract::stored_code(new_bytecode);
        self.put_object(&previous.changed(|r| r.data = code))
    }

    /// Store an object exactly as another validator's lane left it.
    ///
    /// # Errors
    /// Returns an error if the storage write fails.
    pub fn put_object(&mut self, record: &ObjectRecord) -> crate::ExecutionResult<()> {
        self.store
            .put(record)
            .map(|_| ())
            .map_err(|e| crate::ExecutionError::VmFailed(format!("storage write failed: {e}")))
    }

    /// As [`Self::put_object`], in the form [`ObjectRecord::to_state`] gives.
    ///
    /// # Errors
    /// The backend refuses.
    pub fn put_stored_object(&mut self, id: &ObjectId, state: Vec<u8>) -> crate::ExecutionResult<()> {
        self.store.put_stored(id, state).map_err(|e| crate::ExecutionError::VmFailed(format!("storage write failed: {e}")))
    }

    /// Take an object out of the store as if it had never been.
    ///
    /// # Errors
    /// The backend refuses.
    pub fn forget_object(&mut self, id: &ObjectId) -> crate::ExecutionResult<()> {
        self.store.delete(id).map_err(|e| crate::ExecutionError::VmFailed(format!("storage write failed: {e}")))
    }

    /// The stored form of an object.
    ///
    /// # Errors
    /// The backend cannot be read.
    pub fn stored_object(&self, id: &ObjectId) -> crate::ExecutionResult<Option<Vec<u8>>> {
        self.store.stored(id).map_err(|e| crate::ExecutionError::VmFailed(format!("storage read failed: {e}")))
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

    /// Keep history in `folder`; see [`ObjectStore::keep_history_in`].
    ///
    /// # Errors
    /// It does not belong to the state, is damaged, or the disk refuses.
    pub fn keep_history_in(&mut self, folder: std::path::PathBuf) -> crate::ExecutionResult<()> {
        self.store.keep_history_in(folder, None).map_err(|e| crate::ExecutionError::VmFailed(e.to_string()))
    }

    /// See [`ObjectStore::keep_history_for`].
    ///
    /// # Errors
    /// Too short.
    pub fn keep_history_for(&mut self, days: Option<u32>) -> crate::ExecutionResult<()> {
        self.store.keep_history_for(days).map_err(|e| crate::ExecutionError::VmFailed(e.to_string()))
    }

    /// Remember something that is written once; see [`ObjectStore::put_history`].
    ///
    /// # Errors
    /// The disk refuses.
    pub fn remember(&mut self, purpose: &[u8], data: &[u8], permanent: bool) -> crate::ExecutionResult<()> {
        self.store
            .put_history(purpose, data, permanent)
            .map_err(|e| crate::ExecutionError::VmFailed(format!("history write failed: {e}")))
    }

    /// As [`Self::remember`] for many that are not permanent.
    ///
    /// # Errors
    /// The disk refuses.
    pub fn remember_many(&mut self, entries: Vec<(Vec<u8>, Vec<u8>)>) -> crate::ExecutionResult<()> {
        self.store.put_histories(entries).map_err(|e| crate::ExecutionError::VmFailed(format!("history write failed: {e}")))
    }

    /// As [`Self::put_account`] for many.
    ///
    /// # Errors
    /// The disk refuses.
    pub fn put_accounts(&mut self, records: Vec<(Address, Option<Vec<u8>>)>) -> crate::ExecutionResult<()> {
        self.store.put_accounts(records).map_err(|e| crate::ExecutionError::VmFailed(format!("storage write failed: {e}")))
    }

    /// What [`Self::remember`] stored.
    ///
    /// # Errors
    /// It cannot be read or is damaged.
    pub fn remembered(&self, purpose: &[u8], permanent: bool) -> crate::ExecutionResult<Option<Vec<u8>>> {
        self.store
            .get_history(purpose, permanent)
            .map_err(|e| crate::ExecutionError::VmFailed(format!("history read failed: {e}")))
    }

    /// Keep track of who owns what; see [`ObjectStore::index_owners`].
    pub fn index_owners<'a>(&mut self, records: impl IntoIterator<Item = &'a ObjectRecord>) {
        self.store.index_owners(records);
    }

    /// See [`ObjectStore::owned_by`].
    #[must_use]
    pub fn owned_by(&self, owner: &Address, after: Option<ObjectId>, most: usize) -> Vec<ObjectId> {
        self.store.owned_by(owner, after, most)
    }

    /// Start a unit of work; see [`ObjectStore::begin`].
    pub fn begin(&mut self) {
        self.store.begin();
    }

    /// Forget the innermost unit of work.
    pub fn take_back(&mut self) {
        self.store.take_back();
    }

    /// End the innermost unit of work; the outermost is then on disk.
    ///
    /// # Errors
    /// The disk refuses; nothing of the unit was stored.
    pub fn commit(&mut self) -> crate::ExecutionResult<()> {
        self.store.commit().map_err(|e| crate::ExecutionError::VmFailed(format!("storage write failed: {e}")))
    }

    /// Put the `n` outermost units of work on disk while those within them stay under way; `more`
    /// is history that belongs to them: purpose, data, and whether it is kept for good.
    ///
    /// # Errors
    /// As [`Self::commit`].
    pub fn commit_oldest(&mut self, n: usize, more: &[(Vec<u8>, Vec<u8>, bool)]) -> crate::ExecutionResult<()> {
        self.store.commit_oldest(n, more).map_err(|e| crate::ExecutionError::VmFailed(format!("storage write failed: {e}")))
    }

    /// Store an account, or remove it.
    ///
    /// # Errors
    /// The disk refuses.
    pub fn put_account(&mut self, address: &Address, record: Option<&[u8]>) -> crate::ExecutionResult<()> {
        self.store
            .put_account(address, record)
            .map_err(|e| crate::ExecutionError::VmFailed(format!("storage write failed: {e}")))
    }

    /// Every stored account with its record.
    ///
    /// # Errors
    /// Reading fails or an account is damaged.
    pub fn accounts(&self) -> crate::ExecutionResult<Vec<(Address, Vec<u8>)>> {
        self.store.all_accounts().map_err(|e| crate::ExecutionError::VmFailed(format!("storage read failed: {e}")))
    }

    /// Committed objects, for rebuilding the state tree.
    ///
    /// # Errors
    /// Returns an error if the backend scan fails.
    pub fn committed_objects(&self) -> crate::ExecutionResult<Vec<ObjectRecord>> {
        self.store.all_records().map_err(|e| crate::ExecutionError::VmFailed(format!("storage scan failed: {e}")))
    }

    /// Process a batch where each accepted transaction also **executes a
    /// bytecode program on the VM** before its writes are persisted.
    ///
    /// The Micro-DAG puts those that touch the same object in order; all others run
    /// at the same time on the interpreter (`aevor_vm::interpreter::Interpreter`).
    /// One that **fails** (out of gas, abort, etc.) stores nothing and pays its gas;
    /// only what succeeded is stored. A transaction without a program can create, hand over and
    /// delete objects itself; declaring an object changes nothing.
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
        let waves = DependencyAnalyzer::execution_waves(txs.iter().map(|tx| &tx.declared));
        let mut results: Vec<Option<(Ran, Vec<ObjectId>)>> = std::iter::repeat_with(|| None).take(txs.len()).collect();
        for wave in waves {
            // Nothing in a wave touches what another of the wave writes.
            let ran: Vec<Ran> = wave
                .par_iter()
                .map(|&at| self.run_program(&txs[at], gas_limits.get(at).copied().unwrap_or(GasAmount::ZERO), block_context, seed))
                .collect();
            // Stored before the next wave starts, which may read it.
            for (at, mut ran) in wave.into_iter().zip(ran) {
                let written = self.store_writes(&mut ran)?;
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
            failures: Vec::new(),
            emitted_events: Vec::new(),
            seen: Vec::new(),
            looked_at: Vec::new(),
        };
        // Versions only grow, so the lowest is the one from before the batch.
        let mut seen: std::collections::BTreeMap<[u8; 32], SeenAs> = std::collections::BTreeMap::new();
        let mut looked_at: std::collections::BTreeMap<[u8; 32], SeenAs> = std::collections::BTreeMap::new();
        let mut batch_tracer = aevor_vm::cross_contract::CrossContractTracer::new();
        let mut listed = std::collections::HashSet::new();
        // Reported in the order submitted, whatever the waves were.
        for (rw, (ran, written)) in txs.iter().map(|tx| &tx.declared).zip(results.into_iter().flatten()) {
            batch_tracer.merge(&ran.tracer);
            for (id, as_it_was) in &ran.seen {
                let first = seen.entry(id.0 .0).or_insert(*as_it_was);
                if as_it_was.version < first.version {
                    *first = *as_it_was;
                }
            }
            looked_at.extend(ran.looked_at.iter().map(|(id, as_it_was)| (id.0 .0, *as_it_was)));
            if let Some(reason) = ran.failure {
                outcome.rejected += 1;
                outcome.failures.push((rw.transaction, reason));
                outcome.failed_tx_gas.push((rw.transaction, ran.gas_used));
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
        let by_id = |all: std::collections::BTreeMap<[u8; 32], SeenAs>| all.into_iter().map(|(id, seen)| (ObjectId(aevor_core::primitives::Hash256(id)), seen)).collect();
        (outcome.seen, outcome.looked_at) = (by_id(seen), by_id(looked_at));
        Ok((outcome, batch_tracer))
    }

    /// Run one transaction against the stored objects. Its writes are kept
    /// aside, so a failure leaves nothing behind.
    fn run_program(
        &self,
        tx: &Program,
        gas_limit: GasAmount,
        block_context: &BlockContext,
        seed: [u8; 32],
    ) -> Ran {
        let (holds, mut seen) = self.still_as_expected(&tx.inputs);
        let mut ran = self.run_if(holds, tx, gas_limit, block_context, seed);
        ran.seen.append(&mut seen);
        ran
    }

    fn run_if(
        &self,
        still_as_expected: bool,
        tx: &Program,
        gas_limit: GasAmount,
        block_context: &BlockContext,
        seed: [u8; 32],
    ) -> Ran {
        let nothing = |failure| Ran {
            failure,
            executed: false,
            gas_used: 0,
            tracer: aevor_vm::cross_contract::CrossContractTracer::new(),
            written: Vec::new(),
            events: Vec::new(),
            buffered: Vec::new(),
            seen: Vec::new(),
            looked_at: Vec::new(),
        };
        if !still_as_expected {
            return nothing(Some(FailureReason::ConditionNotMet));
        }
        if tx.says_nothing() {
            return nothing(None);
        }
        let rw = &tx.declared;
        if tx.code.is_empty() {
            let mut gate = GatedObjectStore::new(&self.store, rw).within(&self.place);
            let mut meter = aevor_vm::gas::GasMeter::system(gas_limit);
            let done = act_on_objects(tx, &mut gate, &mut meter);
            let (gas_used, seen) = (meter.consumed().0, gate.seen());
            if let Err(error) = done {
                return Ran { gas_used, seen, ..nothing(Some(error.reason())) };
            }
            let buffered = gate.into_writes();
            return Ran { gas_used, seen, written: buffered.iter().map(|r| r.metadata.id).collect(), buffered, ..nothing(None) };
        }
        let Ok(program) = aevor_vm::abi::program_of(&tx.code) else {
            return nothing(Some(FailureReason::BadProgram));
        };
        let vm_config = VmConfig::default();
        let heap = PrivateHeap::new(vm_config.max_memory_bytes);
        let tx_context = TransactionContext {
            sender: tx.sender,
            nonce: tx.nonce,
            gas_limit,
            value: tx.value,
            entropy_seed: seed,
            sender_balance: tx.sender_balance,
        };
        let mut gate = GatedObjectStore::new(&self.store, rw).within(&self.place);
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
        let done = interpreter
            .execute_with_objects_and_tracing(&program, &mut gate, &tx_context, &heap, block_context, Some(cross_call));
        let (seen, looked_at) = (gate.seen(), gate.looked_at());
        // What belonged to whoever signed is unlocked by the signature alone, and that names the version it is about.
        let named = |id: &ObjectId| tx.inputs.iter().any(|i| i.object_id == *id && i.expected_version.is_some());
        let unnamed = !gate.changed_of(&tx.sender).iter().all(named);
        match done {
            Ok(done) if unnamed => Ran { gas_used: done.gas_used.0, seen, looked_at, ..nothing(Some(FailureReason::VersionNotNamed)) },
            Ok(done) => {
                let buffered = gate.into_writes();
                let mut written = done.written_objects;
                // What went along with it into its lane has changed too.
                written.extend(buffered.iter().map(|record| record.metadata.id));
                Ran { failure: None, executed: true, gas_used: done.gas_used.0, tracer, written, events: done.events, buffered, seen, looked_at }
            }
            Err(error) => Ran { gas_used: interpreter.gas_used().0, seen, looked_at, ..nothing(Some(error.reason())) },
        }
    }

    /// Whether every object the sender set a condition for still meets it, and what was seen of
    /// them to tell.
    fn still_as_expected(&self, inputs: &[TransactionInput]) -> (bool, Vec<(ObjectId, SeenAs)>) {
        let mut seen = Vec::new();
        let holds = inputs.iter().filter(|i| i.expected_version.is_some() || i.content_hash.is_some()).all(|input| {
            let Ok(object) = self.store.get(&input.object_id) else { return false };
            seen.push((input.object_id, SeenAs::of(object.as_ref())));
            let Some(object) = object else { return false };
            input.expected_version.is_none_or(|v| v == object.metadata.version)
                && input.content_hash.is_none_or(|h| h == object.metadata.content_hash)
        });
        (holds, seen)
    }

    /// Store what a successful transaction wrote and return the objects
    /// changed.
    fn store_writes(&mut self, ran: &mut Ran) -> crate::ExecutionResult<Vec<ObjectId>> {
        if ran.failure.is_some() {
            return Ok(Vec::new());
        }
        for record in ran.buffered.drain(..) {
            self.store
                .put(&record)
                .map_err(|e| crate::ExecutionError::VmFailed(format!("storage write failed: {e}")))?;
        }
        let mut seen = std::collections::HashSet::new();
        Ok(ran.written.iter().copied().filter(|id| seen.insert(*id)).collect())
    }
}

impl Default for ComposedExecutor {
    fn default() -> Self {
        Self::new()
    }
}

/// Create, hand over and delete what a transaction without a program names, in
/// that order: outputs as listed, then deletions. The same rules hold as for a
/// program the sender runs.
fn act_on_objects(
    tx: &Program,
    gate: &mut GatedObjectStore<'_>,
    meter: &mut aevor_vm::gas::GasMeter,
) -> aevor_vm::VmResult<()> {
    use aevor_vm::instructions::Instruction;
    use aevor_vm::interpreter::object_ops::{permit, Actor, MAX_OBJECT_BYTES};
    use aevor_vm::VmError;

    let me = Actor { contract: None, signer: tx.sender };
    let missing = |id: &ObjectId| VmError::ObjectNotFound { object_id: format!("{id:?}") };
    for output in &tx.outputs {
        match output {
            TransactionOutput::Create { kind, data, privacy_level, owner } => {
                meter.charge(GasAmount(Instruction::ObjCreate.base_gas()))?;
                if data.len() > MAX_OBJECT_BYTES {
                    return Err(VmError::ObjectTooLarge);
                }
                meter.charge(GasAmount(aevor_core::transaction::storing_gas(data.len())))?;
                let id = gate.next_created_id(&me, tx.nonce);
                if gate.load(&id, meter)?.is_some() {
                    return Err(VmError::UnauthorizedAccess { object_id: format!("{id:?}") });
                }
                let mut record = ObjectRecord::new(id, *owner, data.clone());
                record.metadata.kind = *kind;
                record.metadata.privacy_level = *privacy_level;
                gate.write(&record)?;
            }
            TransactionOutput::HandOver { object_id, owner } => {
                meter.charge(GasAmount(Instruction::ObjHandOver.base_gas()))?;
                let record = gate.load(object_id, meter)?.ok_or_else(|| missing(object_id))?;
                permit(record, me.may_hand_over(record))?;
                gate.change(object_id, |record| record.metadata.owner = *owner)?;
            }
        }
    }
    for input in tx.inputs.iter().filter(|i| i.access_type == InputAccessType::Consume) {
        let id = &input.object_id;
        meter.charge(GasAmount(Instruction::ObjDelete.base_gas()))?;
        let record = gate.load(id, meter)?.ok_or_else(|| missing(id))?;
        permit(record, me.may_delete(record))?;
        gate.change(id, |record| record.metadata.deleted = true)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block_context() -> BlockContext {
        BlockContext {
            height: aevor_core::primitives::BlockHeight(1),
            time: 0,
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
            ..ReadWriteSet::default()
        }
    }

    fn executor() -> ComposedExecutor {
        ComposedExecutor::new()
    }

    const OWNER: Address = Address([0xD1; 32]);

    /// A program of `OWNER`'s that writes its own number into each object named.
    fn writing(t: u8, reads: &[u8], writes: &[u8]) -> Program {
        use aevor_vm::instructions::Instruction::{Ld, ObjWrite};
        let zero = aevor_core::primitives::Amount::ZERO;
        let code: Vec<_> = writes
            .iter()
            .flat_map(|n| {
                let word = Ld(u64::from_be_bytes([*n; 8]));
                [Ld(u64::from(t)), word, word, word, word, ObjWrite]
            })
            .collect();
        Program::new(rw(t, reads, writes), aevor_vm::bytecode::BytecodeCodec::encode(&code), OWNER, zero, zero)
    }

    /// An executor in which `OWNER` has the objects named.
    fn with_objects(ids: &[u8]) -> ComposedExecutor {
        let mut exec = executor();
        for id in ids {
            exec.put_object(&ObjectRecord::new(obj(*id), OWNER, vec![0; 8])).unwrap();
        }
        exec
    }

    fn run(exec: &mut ComposedExecutor, batch: &[Program]) -> ProgramOutcome {
        exec.process_program_batch(batch, GasAmount(100_000), &block_context(), [9u8; 32]).unwrap()
    }

    #[test]
    fn disjoint_transactions_all_accepted_and_persisted() {
        let mut exec = with_objects(&[10, 20, 30]);
        let outcome = run(&mut exec, &[writing(1, &[], &[10]), writing(2, &[], &[20]), writing(3, &[], &[30])]);
        assert_eq!((outcome.accepted, outcome.rejected, outcome.objects_written), (3, 0, 3));
        for (id, by) in [(10, 1u64), (20, 2), (30, 3)] {
            assert_eq!(exec.object(&obj(id)).unwrap().unwrap().data, by.to_be_bytes());
        }
    }

    /// Two transactions that write one object both take effect, in the order
    /// they were submitted.
    #[test]
    fn writers_of_one_object_run_in_order() {
        let mut exec = with_objects(&[10, 11, 12]);
        let outcome = run(&mut exec, &[writing(1, &[], &[10]), writing(2, &[], &[10, 11]), writing(3, &[10], &[12])]);
        assert_eq!((outcome.accepted, outcome.rejected, outcome.objects_written), (3, 0, 4));
        assert!(outcome.failures.is_empty());
        let record = exec.object(&obj(10)).unwrap().unwrap();
        assert_eq!((record.data, record.metadata.version), (2u64.to_be_bytes().to_vec(), 2));
        // Shipped once, however often it was written.
        assert_eq!(outcome.written_object_ids, vec![obj(10), obj(11), obj(12)]);
        let order: Vec<_> = outcome.accepted_tx_gas.iter().map(|(hash, _)| *hash).collect();
        assert_eq!(order, vec![tx(1), tx(2), tx(3)]);
    }

    /// What a sender without a program can do, and what it cannot.
    #[test]
    fn a_person_creates_hands_over_and_deletes_objects() {
        use aevor_core::primitives::Nonce;
        use aevor_core::transaction::created_object_id;
        let (alice, bob) = (OWNER, Address([0xB0; 32]));
        let zero = aevor_core::primitives::Amount::ZERO;
        let mut exec = executor();
        let act = |exec: &mut ComposedExecutor, who: Address, nonce, inputs: Vec<TransactionInput>, outputs: Vec<TransactionOutput>| {
            let mut key = aevor_core::crypto::MultiPublicKey::new(aevor_core::crypto::SignatureSchemeId::Ed25519, vec![1; 32]);
            key.bytes[0] = u8::try_from(nonce).unwrap();
            let mut tx = aevor_core::transaction::Transaction::new_simple(key, Nonce(nonce), &[], &[], vec![]);
            (tx.sender, tx.inputs, tx.outputs) = (who, inputs, outputs);
            tx.hash = Hash256([u8::try_from(nonce).unwrap(); 32]);
            run(exec, &[Program::of(tx, zero)])
        };
        let new = |kind, data: &[u8], owner| TransactionOutput::Create {
            kind, data: data.to_vec(), privacy_level: aevor_core::privacy::PrivacyLevel::Public, owner,
        };
        let input = |object_id, access_type| TransactionInput { object_id, expected_version: None, content_hash: None, access_type };
        let first = created_object_id(&alice, &alice, Nonce(1), 0);
        let second = created_object_id(&alice, &alice, Nonce(1), 1);

        // Create one for herself and one for Bob.
        let out = act(&mut exec, alice, 1, vec![], vec![new(5, b"deed", alice), new(6, b"gift", bob)]);
        assert_eq!((out.accepted, out.objects_written, out.programs_executed), (1, 2, 0));
        // Two actions, and one word stored in each.
        assert_eq!(out.total_gas_used, 10_000 + 2 * aevor_core::transaction::storing_gas(4));
        let deed = exec.object(&first).unwrap().unwrap();
        assert_eq!((deed.metadata.owner, deed.metadata.kind, deed.metadata.maker, &deed.data[..]), (alice, 5, None, &b"deed"[..]));
        assert_eq!(exec.object(&second).unwrap().unwrap().metadata.owner, bob);

        // Only the owner hands over or deletes.
        let give = |object_id, owner| TransactionOutput::HandOver { object_id, owner };
        assert_eq!(act(&mut exec, bob, 2, vec![], vec![give(first, bob)]).rejected, 1);
        assert_eq!(act(&mut exec, alice, 3, vec![input(second, InputAccessType::Consume)], vec![]).rejected, 1);
        assert_eq!(act(&mut exec, alice, 4, vec![], vec![give(first, bob)]).accepted, 1);
        let deed = exec.object(&first).unwrap().unwrap();
        assert_eq!((deed.metadata.owner, deed.metadata.version, &deed.data[..]), (bob, 1, &b"deed"[..]));
        assert_eq!(act(&mut exec, alice, 5, vec![], vec![give(first, alice)]).rejected, 1);

        // One that fails leaves nothing of the rest behind.
        let half = act(&mut exec, alice, 6, vec![], vec![new(1, b"x", alice), give(first, alice)]);
        assert_eq!((half.rejected, half.objects_written), (1, 0));
        assert!(exec.object(&created_object_id(&alice, &alice, Nonce(6), 0)).unwrap().is_none());

        // Deleting keeps the object, marked; nothing can be done with it after.
        assert_eq!(act(&mut exec, bob, 7, vec![input(first, InputAccessType::Consume)], vec![]).accepted, 1);
        let gone = exec.object(&first).unwrap().unwrap();
        assert!(gone.metadata.deleted && gone.data == b"deed");
        assert_eq!(act(&mut exec, bob, 8, vec![], vec![give(first, alice)]).rejected, 1);
        assert_eq!(act(&mut exec, bob, 9, vec![input(first, InputAccessType::Consume)], vec![]).rejected, 1);
        assert_eq!(exec.object(&first).unwrap().unwrap(), gone);

        let large = vec![0; aevor_vm::interpreter::object_ops::MAX_OBJECT_BYTES + 1];
        assert_eq!(act(&mut exec, alice, 10, vec![], vec![new(1, &large, alice)]).rejected, 1);
    }

    /// A condition is judged when the transaction's turn comes, and a failed one
    /// changes nothing.
    #[test]
    fn a_transaction_can_insist_on_what_its_sender_saw() {
        let mut exec = with_objects(&[10, 11]);
        let seen = exec.object(&obj(10)).unwrap().unwrap().metadata;
        let insisting = |t, version, hash| {
            let mut tx = writing(t, &[10], &[11]);
            tx.inputs = vec![TransactionInput {
                object_id: obj(10), expected_version: version, content_hash: hash, access_type: InputAccessType::Read,
            }];
            tx
        };
        let (v, h) = (Some(seen.version), Some(seen.content_hash));
        for (version, hash, holds) in [
            (v, h, true), (v, None, true), (None, h, true), (Some(seen.version + 1), None, false), (None, Some(Hash256([0; 32])), false),
        ] {
            assert_eq!(run(&mut exec, &[insisting(1, version, hash)]).accepted, usize::from(holds));
        }
        // Changed by the one before it in the same batch.
        let out = run(&mut exec, &[writing(2, &[], &[10]), insisting(3, v, None), insisting(4, None, h)]);
        assert_eq!((out.accepted, out.rejected), (1, 2));
        assert_eq!(exec.object(&obj(11)).unwrap().unwrap().data, 1u64.to_be_bytes());
        // Something that does not exist meets no condition.
        let mut absent = insisting(5, Some(0), None);
        absent.inputs[0].object_id = obj(99);
        assert_eq!(run(&mut exec, &[absent]).rejected, 1);
    }

    /// Each run sees what the one before it stored, and a failed one leaves
    /// nothing behind for the next.
    #[test]
    fn calls_on_one_object_see_each_others_writes() {
        use aevor_vm::bytecode::BytecodeCodec;
        use aevor_vm::instructions::Instruction::{Add, Div, Ld, ObjRead, ObjWrite};
        let mut exec = with_objects(&[10]);
        let word = |n: u8| Ld(u64::from_be_bytes([n; 8]));
        let id = [word(10), word(10), word(10), word(10)];
        let store = |value: u64| BytecodeCodec::encode(&[&[Ld(value)][..], &id, &[ObjWrite]].concat());
        let increment = BytecodeCodec::encode(&[&id[..], &[ObjRead, Ld(1), Add], &id, &[ObjWrite]].concat());
        let fails = BytecodeCodec::encode(&[&[Ld(99)][..], &id, &[ObjWrite, Ld(1), Ld(0), Div]].concat());
        let zero = aevor_core::primitives::Amount::ZERO;
        let batch: Vec<Program> = [store(5), increment.clone(), fails, increment.clone(), vec![0xFF], increment]
            .into_iter()
            .zip(1u8..)
            .map(|(code, n)| Program::new(rw(n, &[], &[10]), code, OWNER, zero, zero))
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
        let outcome = run(&mut exec, &[writing(1, &[7], &[]), writing(2, &[7], &[]), writing(3, &[7], &[])]);
        assert_eq!(outcome.accepted, 3);
        assert_eq!(outcome.rejected, 0);
        assert_eq!(outcome.objects_written, 0);
    }

    #[test]
    fn program_batch_executes_bytecode_and_persists() {
        use aevor_vm::bytecode::BytecodeCodec;
        use aevor_vm::instructions::Instruction::{Add, Ld, ObjWrite};
        let mut exec = with_objects(&[10, 20]);
        // Each program stores 2 + 3 in its own object.
        let store_sum = |n: u8| {
            let word = u64::from_be_bytes([n; 8]);
            BytecodeCodec::encode(&[Ld(2), Ld(3), Add, Ld(word), Ld(word), Ld(word), Ld(word), ObjWrite])
        };
        let batch = vec![
            Program::new(rw(1, &[], &[10]), store_sum(10), OWNER, aevor_core::primitives::Amount::ZERO, aevor_core::primitives::Amount::ZERO),
            Program::new(rw(2, &[], &[20]), store_sum(20), OWNER, aevor_core::primitives::Amount::ZERO, aevor_core::primitives::Amount::ZERO),
        ];
        let out = exec.process_program_batch(&batch, GasAmount(10_000), &block_context(), [9u8; 32]).unwrap();
        assert_eq!(out.accepted, 2);
        assert_eq!(out.rejected, 0);
        assert_eq!(out.programs_executed, 2);
        assert_eq!(out.objects_written, 2);
        assert!(out.total_gas_used > 0);
        assert_eq!(exec.object(&obj(10)).unwrap().unwrap().data, 5u64.to_be_bytes());

    }

    #[test]
    fn a_declared_write_changes_nothing_by_itself() {
        let mut exec = with_objects(&[10]);
        let before = exec.object(&obj(10)).unwrap();
        let zero = aevor_core::primitives::Amount::ZERO;
        let idle = aevor_vm::bytecode::BytecodeCodec::encode(&[aevor_vm::instructions::Instruction::Ld(1)]);
        for (who, code) in [(OWNER, vec![]), (OWNER, idle.clone()), (Address([0xD2; 32]), vec![]), (Address([0xD2; 32]), idle)] {
            let out = run(&mut exec, &[Program::new(rw(1, &[], &[10, 11]), code, who, zero, zero)]);
            assert_eq!((out.accepted, out.objects_written), (1, 0));
            assert_eq!(exec.object(&obj(10)).unwrap(), before);
            assert!(exec.object(&obj(11)).unwrap().is_none());
        }
        // Somebody else's program that does write fails.
        let mut foreign = writing(2, &[], &[10]);
        foreign.sender = Address([0xD2; 32]);
        assert_eq!(run(&mut exec, &[foreign]).rejected, 1);
        assert_eq!(exec.object(&obj(10)).unwrap(), before);
    }

    /// An object someone placed at the code id of an address they do not own
    /// must neither run nor be upgraded into a contract.
    #[test]
    fn a_planted_object_never_becomes_a_contract() {
        let mut exec = executor();
        let (victim, attacker) = (Address([0xE1; 32]), Address([0xE2; 32]));
        let code_id = aevor_vm::cross_contract::contract_code_object_id(&victim);
        exec.put_object(&ObjectRecord::new(code_id, attacker, vec![0; 8])).unwrap();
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
            .process_program_batch(&[Program::new(rw(1, &[], &[10]), bad, Address([0xD3; 32]), aevor_core::primitives::Amount::ZERO, aevor_core::primitives::Amount::ZERO)], GasAmount(10_000), &block_context(), [9u8; 32])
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
            .process_program_batch(&[Program::new(rw(1, &[], &[10]), prog, Address([0xD6; 32]), aevor_core::primitives::Amount::ZERO, aevor_core::primitives::Amount::ZERO)], GasAmount(10), &block_context(), [9u8; 32])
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
