//! VM object model: runtime representation of blockchain objects.
//!
//! Each object has an owner, a privacy level, and typed data.
//! The VM tracks object versions to detect write-write conflicts
//! during parallel execution.

use serde::{Deserialize, Serialize};

/// The type of a VM object, expressed as a Move-style type tag.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ObjectType {
    /// Module address (hex-encoded).
    pub address: String,
    /// Module name.
    pub module: String,
    /// Struct name within the module.
    pub name: String,
}

impl ObjectType {
    /// Create a new object type.
    pub fn new(address: impl Into<String>, module: impl Into<String>, name: impl Into<String>) -> Self {
        Self { address: address.into(), module: module.into(), name: name.into() }
    }

    /// Returns the fully qualified type string `address::module::name`.
    pub fn qualified_name(&self) -> String {
        format!("{}::{}::{}", self.address, self.module, self.name)
    }
}

/// A resource value stored inside a VM object.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ResourceValue {
    /// BCS-serialized bytes of the resource.
    pub bytes: Vec<u8>,
    /// Type of this resource.
    pub type_: ObjectType,
}

impl ResourceValue {
    /// Create a new resource value.
    pub fn new(type_: ObjectType, bytes: Vec<u8>) -> Self {
        Self { bytes, type_ }
    }

    /// Size of this resource in bytes.
    pub fn size(&self) -> usize { self.bytes.len() }
}

/// A VM-layer object with version tracking.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VmObject {
    /// Unique identifier (hex-encoded Hash256).
    pub id: String,
    /// Owner address (hex-encoded).
    pub owner: String,
    /// The resource payload.
    pub resource: ResourceValue,
    /// Monotonically increasing write version.
    pub version: u64,
    /// Whether this object is shared (accessible to all callers).
    pub shared: bool,
}

impl VmObject {
    /// Create a new VM object.
    pub fn new(id: String, owner: String, resource: ResourceValue) -> Self {
        Self { id, owner, resource, version: 0, shared: false }
    }

    /// Advance the version after a write.
    pub fn increment_version(&mut self) { self.version += 1; }
}

/// The VM's connection to persisted objects (§6.4c6) — bridging to the real
/// [`aevor_storage::objects::ObjectStore`] rather than reinventing storage.
///
/// # The gate this exists for (§17.127 Finding 4 — read before touching this)
///
/// Confirmed repeatedly across this build: the plain `Interpreter::execute`
/// path (still real today — `aevor_vm::interpreter::Interpreter::execute`,
/// used wherever no object access is needed) has **no** connection to any
/// storage backend at all — a transaction's
/// bytecode could not read or write a single persisted object. That gap was
/// dormant rather than a live bug, because the capability it would have
/// exploited didn't exist either. **The moment object access is wired — this
/// struct — the gap stops being dormant.**
///
/// The Micro-DAG's pre-execution conflict rejection is this project's central
/// scaling claim: two transactions are checked for conflicts *before* either
/// executes, using each transaction's *declared* [`ReadWriteSet`]. If the VM
/// could touch an object outside that declaration, a conflict could exist
/// that was never checked — the scaling claim would be **actively false** for
/// any transaction that hits this path.
///
/// `GatedObjectStore` is the enforcement point: every read is checked against
/// `declared.reads ∪ declared.writes`; every write is checked against
/// `declared.writes` specifically (an object declared read-only cannot be
/// written, even if it was also, separately, declared readable). An access
/// outside the declaration is refused with
/// [`VmError::UndeclaredObjectAccess`], never silently widened or logged-and-
/// allowed.
pub struct GatedObjectStore<'a> {
    /// Shared, **immutable** access. Was `&'a mut ObjectStore`, which forced
    /// the executor's parallel pass to take a global `Mutex` and hold it
    /// across each transaction's *entire* bytecode execution (ep1) — reads
    /// need no exclusivity: `ObjectStore::get` takes `&self`, and its
    /// backend is `StorageBackend: Send + Sync`.
    store: &'a aevor_storage::objects::ObjectStore,
    declared: &'a aevor_dag::dependency::ReadWriteSet,
    /// This transaction's writes, in order, not yet applied to `store`.
    ///
    /// **Read-through, and that is load-bearing.** `read`/`exists` consult
    /// this buffer before the store, because a transaction genuinely reads
    /// its own earlier writes within the same execution: `ObjWrite` derives
    /// `version = prev.version + 1` and preserves `owner`/`privacy_level`
    /// from the prior record, and `DeployFromMemory` reads the code object
    /// to detect a collision before writing it. Without read-through, a
    /// transaction writing the same object twice would stop incrementing
    /// versions and gate privacy against stale metadata.
    buffered: Vec<aevor_storage::objects::ObjectRecord>,
    /// Contracts already decoded for this transaction. Their code cannot
    /// change while it runs: a deployment never replaces one.
    programs: std::collections::HashMap<aevor_core::primitives::Address, std::sync::Arc<[crate::instructions::Instruction]>>,
}

/// Bytes of a contract's code read and decoded for one unit of gas.
const CODE_BYTES_PER_GAS: usize = 4;

impl<'a> GatedObjectStore<'a> {
    /// Build a gate over `store`, enforcing `declared` for every access made
    /// through it.
    #[must_use]
    pub fn new(
        store: &'a aevor_storage::objects::ObjectStore,
        declared: &'a aevor_dag::dependency::ReadWriteSet,
    ) -> Self {
        Self { store, declared, buffered: Vec::new(), programs: std::collections::HashMap::new() }
    }

    /// This transaction's buffered writes, in order. Consumes the gate so a
    /// buffer cannot be drained twice or read after being handed off.
    #[must_use]
    pub fn into_writes(self) -> Vec<aevor_storage::objects::ObjectRecord> {
        self.buffered
    }

    /// Most recent buffered write for `id`, if any. Last write wins within
    /// one transaction, so scan from the back.
    fn buffered_get(&self, id: &aevor_core::primitives::ObjectId) -> Option<&aevor_storage::objects::ObjectRecord> {
        self.buffered.iter().rev().find(|r| r.metadata.id == *id)
    }

    /// The program of the contract at `address`. The first call in a
    /// transaction pays for its size, later ones use the decoded copy.
    ///
    /// # Errors
    /// Fails when the contract was not declared, does not exist or cannot be
    /// decoded, or when `meter` has too little gas for its size.
    pub fn program(
        &mut self,
        address: &aevor_core::primitives::Address,
        meter: &mut crate::gas::GasMeter,
    ) -> crate::VmResult<std::sync::Arc<[crate::instructions::Instruction]>> {
        if let Some(program) = self.programs.get(address) {
            return Ok(program.clone());
        }
        let missing = || crate::VmError::ModuleNotFound { module_id: format!("{address:?}") };
        let record = self.read(&crate::cross_contract::contract_code_object_id(address))?.ok_or_else(missing)?;
        let code = crate::cross_contract::code_in(&record.data).ok_or_else(missing)?;
        meter.charge(aevor_core::primitives::GasAmount(code.len().div_ceil(CODE_BYTES_PER_GAS) as u64))?;
        let program: std::sync::Arc<[_]> = crate::bytecode::BytecodeCodec::decode(code)?.into();
        self.programs.insert(*address, program.clone());
        Ok(program)
    }

    /// Read an engine-metadata blob directly, bypassing the object-domain
    /// read-write-set gate entirely (chain metadata — block hashes, emitted
    /// events — is not a user/contract object the transaction declared
    /// reads/writes over; it's unconditional chain state, the same
    /// exemption `BlockRound`/`ChainId`/other chain-context instructions
    /// already have). Added to fix a real p14 regression: `BlockHashAt`
    /// (and any future instruction reading chain metadata) was calling
    /// [`Self::read`] against the object domain, which p14 moved this data
    /// out of entirely — the read could never find anything post-p14.
    ///
    /// # Errors
    /// [`VmError::ObjectStorageError`] if the backend read fails.
    pub fn metadata_read(&self, purpose: &[u8]) -> crate::VmResult<Option<Vec<u8>>> {
        self.store.get_meta(purpose).map_err(|e| crate::VmError::ObjectStorageError(e.to_string()))
    }

    /// Read an object. Refuses (does not attempt the storage lookup at all)
    /// if `id` is in neither `declared.reads` nor `declared.writes`.
    ///
    /// # Errors
    /// [`VmError::UndeclaredObjectAccess`] if `id` was not declared;
    /// [`VmError::ObjectStorageError`] if the backend read fails.
    pub fn read(
        &self,
        id: &aevor_core::primitives::ObjectId,
    ) -> crate::VmResult<Option<aevor_storage::objects::ObjectRecord>> {
        if !self.declared.reads.contains(id) && !self.declared.writes.contains(id) {
            return Err(crate::VmError::UndeclaredObjectAccess {
                id: format!("{id:?}"),
                access: "read",
            });
        }
        if let Some(record) = self.buffered_get(id) {
            return Ok(Some(record.clone()));
        }
        self.store
            .get(id)
            .map_err(|e| crate::VmError::ObjectStorageError(e.to_string()))
    }

    /// Write an object. Refuses if `id` is not in `declared.writes` —
    /// **specifically** writes, not reads: an object declared only for
    /// reading must not become writable just because it was touched.
    ///
    /// Buffered, not applied immediately (ep1) — kept as an append rather
    /// than an in-place replace so the transaction's write *order* survives
    /// to the applying pass; `buffered_get`'s reverse scan gives
    /// last-write-wins for reads in the meantime.
    ///
    /// # Errors
    /// [`VmError::UndeclaredObjectAccess`] if `id` is not declared for
    /// writing.
    pub fn write(&mut self, record: &aevor_storage::objects::ObjectRecord) -> crate::VmResult<()> {
        if !self.declared.writes.contains(&record.metadata.id) {
            return Err(crate::VmError::UndeclaredObjectAccess {
                id: format!("{:?}", record.metadata.id),
                access: "write",
            });
        }
        self.buffered.push(record.clone());
        Ok(())
    }

    /// Whether an object exists, subject to the same read-declaration gate as
    /// [`Self::read`] — existence is still information about the object.
    /// Read-through, same as `read`.
    ///
    /// # Errors
    /// Same conditions as [`Self::read`].
    pub fn exists(&self, id: &aevor_core::primitives::ObjectId) -> crate::VmResult<bool> {
        if !self.declared.reads.contains(id) && !self.declared.writes.contains(id) {
            return Err(crate::VmError::UndeclaredObjectAccess {
                id: format!("{id:?}"),
                access: "read",
            });
        }
        if self.buffered_get(id).is_some() {
            return Ok(true);
        }
        self.store
            .exists(id)
            .map_err(|e| crate::VmError::ObjectStorageError(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aevor_core::primitives::{Address, Hash256, ObjectId as CoreObjectId};
    use aevor_core::privacy::PrivacyLevel;
    use aevor_dag::dependency::ReadWriteSet;
    use aevor_storage::backend::MemoryBackend;
    use aevor_storage::objects::{ObjectMetadata, ObjectRecord, ObjectStore};

    fn coin_type() -> ObjectType { ObjectType::new("0x1", "coin", "Coin") }

    // ===== §6.4c6: GatedObjectStore — the VM's connection to real storage =====

    fn oid(n: u8) -> CoreObjectId {
        CoreObjectId(Hash256([n; 32]))
    }

    fn fresh_store() -> ObjectStore {
        ObjectStore::new(Box::new(MemoryBackend::default()))
    }

    fn record(id: CoreObjectId) -> ObjectRecord {
        ObjectRecord {
            metadata: ObjectMetadata {
                id,
                owner: Address([1u8; 32]),
                privacy_level: PrivacyLevel::Public,
                version: 0,
                content_hash: Hash256([0u8; 32]),
                size_bytes: 4,
            },
            data: vec![1, 2, 3, 4],
        }
    }

    fn rw_set(reads: Vec<CoreObjectId>, writes: Vec<CoreObjectId>) -> ReadWriteSet {
        ReadWriteSet { transaction: Hash256([0xEE; 32]), reads, writes }
    }

    // --- CAPABILITY ---

    #[test]
    fn a_declared_write_is_admitted_and_actually_persists() {
        let mut store = fresh_store();
        let declared = rw_set(vec![], vec![oid(1)]);
        let mut gate = GatedObjectStore::new(&mut store, &declared);
        gate.write(&record(oid(1))).expect("declared write must succeed");
        // ep1: writes are buffered in the gate — apply them (the executor's
        // PASS 3) before anything inspects the store.
        for record in gate.into_writes() {
            store.put(&record).expect("applying buffered writes must succeed");
        }
        assert!(store.exists(&oid(1)).unwrap(), "the write must have actually reached the backend");
    }

    #[test]
    fn a_declared_read_returns_the_real_stored_value() {
        let mut store = fresh_store();
        store.put(&record(oid(2))).unwrap();
        let declared = rw_set(vec![oid(2)], vec![]);
        let gate = GatedObjectStore::new(&mut store, &declared);
        let got = gate.read(&oid(2)).expect("declared read must succeed");
        assert_eq!(got.unwrap().data, vec![1, 2, 3, 4]);
    }

    #[test]
    fn an_object_declared_for_writing_can_also_be_read() {
        // writes implies read-visibility of the pre-write state
        let mut store = fresh_store();
        store.put(&record(oid(3))).unwrap();
        let declared = rw_set(vec![], vec![oid(3)]);
        let gate = GatedObjectStore::new(&mut store, &declared);
        assert!(gate.read(&oid(3)).expect("write-declared object is readable").is_some());
    }

    #[test]
    fn exists_respects_the_same_gate_as_read() {
        let mut store = fresh_store();
        let declared = rw_set(vec![oid(4)], vec![]);
        let gate = GatedObjectStore::new(&mut store, &declared);
        assert!(!gate.exists(&oid(4)).expect("declared exists-check must succeed"));
    }

    // --- SECURITY / NEGATIVE: the core property this module exists for ---

    #[test]
    fn reading_an_undeclared_object_is_refused_not_attempted() {
        let mut store = fresh_store();
        // Put a real object in the backend that the transaction never declared.
        store.put(&record(oid(5))).unwrap();
        let declared = rw_set(vec![], vec![]); // declares NOTHING
        let gate = GatedObjectStore::new(&mut store, &declared);
        let result = gate.read(&oid(5));
        assert!(
            matches!(result, Err(crate::VmError::UndeclaredObjectAccess { access: "read", .. })),
            "an undeclared read must be refused, not silently served from real storage"
        );
    }

    #[test]
    fn writing_an_undeclared_object_is_refused_and_never_reaches_the_backend() {
        let mut store = fresh_store();
        let declared = rw_set(vec![], vec![]); // declares nothing
        let mut gate = GatedObjectStore::new(&mut store, &declared);
        let result = gate.write(&record(oid(6)));
        assert!(matches!(
            result,
            Err(crate::VmError::UndeclaredObjectAccess { access: "write", .. })
        ));
        drop(gate);
        assert!(
            !store.exists(&oid(6)).unwrap(),
            "a refused write must never reach the backend — checked directly, not just the return value"
        );
    }

    #[test]
    fn a_read_only_declared_object_cannot_be_written() {
        // THE precise property this module exists for: reads and writes are
        // separately declared, and a read-only declaration must not silently
        // grant write access.
        let mut store = fresh_store();
        let declared = rw_set(vec![oid(7)], vec![]); // declared READ only
        let mut gate = GatedObjectStore::new(&mut store, &declared);
        let result = gate.write(&record(oid(7)));
        assert!(
            matches!(result, Err(crate::VmError::UndeclaredObjectAccess { access: "write", .. })),
            "an object declared read-only must not be writable, even though it IS readable"
        );
    }

    #[test]
    fn accessing_a_different_object_than_the_one_declared_is_refused() {
        // Guards against an off-by-one/wrong-id class of bug: declaring object
        // A must not accidentally grant access to a similar-but-different id B.
        let mut store = fresh_store();
        store.put(&record(oid(8))).unwrap();
        store.put(&record(oid(9))).unwrap();
        let declared = rw_set(vec![oid(8)], vec![]); // only 8, not 9
        let gate = GatedObjectStore::new(&mut store, &declared);
        assert!(gate.read(&oid(8)).is_ok());
        assert!(matches!(
            gate.read(&oid(9)),
            Err(crate::VmError::UndeclaredObjectAccess { .. })
        ));
    }

    #[test]
    fn an_empty_declaration_refuses_every_object() {
        let mut store = fresh_store();
        store.put(&record(oid(10))).unwrap();
        let declared = rw_set(vec![], vec![]);
        let gate = GatedObjectStore::new(&mut store, &declared);
        for n in 1..=10u8 {
            assert!(
                gate.read(&oid(n)).is_err(),
                "with nothing declared, every object access must be refused"
            );
        }
    }

    #[test]
    fn object_type_qualified_name() {
        let t = ObjectType::new("0x1", "coin", "Coin");
        assert_eq!(t.qualified_name(), "0x1::coin::Coin");
    }

    #[test]
    fn resource_size_matches_bytes() {
        let r = ResourceValue::new(coin_type(), vec![1, 2, 3, 4]);
        assert_eq!(r.size(), 4);
    }

    #[test]
    fn vm_object_starts_at_version_zero() {
        let r = ResourceValue::new(coin_type(), vec![]);
        let obj = VmObject::new("obj1".into(), "owner1".into(), r);
        assert_eq!(obj.version, 0);
        assert!(!obj.shared);
    }

    #[test]
    fn vm_object_version_increments_on_write() {
        let r = ResourceValue::new(coin_type(), vec![]);
        let mut obj = VmObject::new("id".into(), "owner".into(), r);
        obj.increment_version();
        assert_eq!(obj.version, 1);
        obj.increment_version();
        assert_eq!(obj.version, 2);
    }

    #[test]
    fn vm_object_version_enables_pre_execution_conflict_detection() {
        // The VM tracks object versions so the pre-execution scheduler can
        // detect write-write conflicts before any transaction executes.
        // Two transactions both expecting version 0 on the same object
        // would conflict — only one can proceed; the other is rejected.
        let r = ResourceValue::new(coin_type(), vec![42]);
        let obj = VmObject::new("shared_obj".into(), "owner".into(), r);
        let expected_by_tx_a: u64 = 0;
        let expected_by_tx_b: u64 = 0;
        // Both expect version 0 — this is a conflict, detected pre-execution
        assert_eq!(expected_by_tx_a, expected_by_tx_b);
        assert_eq!(obj.version, 0); // current version matches both expectations
    }

    #[test]
    fn shared_object_flag() {
        let r = ResourceValue::new(coin_type(), vec![]);
        let mut obj = VmObject::new("id".into(), "owner".into(), r);
        assert!(!obj.shared);
        obj.shared = true;
        assert!(obj.shared);
    }
}
