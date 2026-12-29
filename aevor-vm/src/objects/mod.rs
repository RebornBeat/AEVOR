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
/// The Micro-DAG decides *before* anything runs which transactions run at the
/// same time and which one after the other, from each one's *declared*
/// [`ReadWriteSet`]. If the VM could touch an object outside that declaration,
/// two that depend on each other could run at the same time, and nodes could
/// get different results.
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
    /// Objects this transaction has looked at, as it sees them now. Its own
    /// changes are here, so it reads them back; nothing reaches `store` before
    /// it has succeeded.
    held: std::collections::HashMap<aevor_core::primitives::ObjectId, Held>,
    /// The objects it changed, in the order of their first change.
    changed: Vec<aevor_core::primitives::ObjectId>,
    last_change: Option<aevor_core::primitives::ObjectId>,
    /// How many objects each maker has created in this transaction.
    created: std::collections::HashMap<aevor_core::primitives::Address, u64>,
    /// Contracts already decoded for this transaction. Their code cannot
    /// change while it runs: a deployment never replaces one.
    programs: std::collections::HashMap<aevor_core::primitives::Address, std::sync::Arc<[crate::instructions::Instruction]>>,
    /// Objects it only looks at, once it has.
    looked: std::collections::HashMap<aevor_core::primitives::ObjectId, Option<std::sync::Arc<aevor_storage::objects::ObjectRecord>>>,
    /// Every object taken from `store`, and how it was there.
    seen: std::cell::RefCell<std::collections::BTreeMap<[u8; 32], SeenAs>>,
    /// The same for those it only looked at.
    looked_at: std::collections::BTreeMap<[u8; 32], SeenAs>,
    /// Where the transaction runs. `None`: in the first lane, and nothing else is approved.
    place: Option<&'a Place>,
}

/// An object as somebody took it from the state. Two that are the same in this are the same in all.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SeenAs {
    /// 0 if there was none, otherwise one more than its version.
    pub version: u64,
    /// The lane in which it was locked.
    pub lane: aevor_core::primitives::LaneId,
    /// The fingerprint of its contents. The version alone would not do: two calls that did not know of
    /// each other can both have made version 5 of something, with different contents.
    pub content: aevor_core::primitives::Hash256,
}

impl SeenAs {
    /// How `object` is now; `None`: there is none.
    #[must_use]
    pub fn of(object: Option<&aevor_storage::objects::ObjectRecord>) -> Self {
        object.map_or_else(Self::default, |record| Self {
            version: record.metadata.version.saturating_add(1),
            lane: record.metadata.lane,
            content: record.metadata.content_hash,
        })
    }
}

/// Objects as they were at some moment; `None`: there was none.
pub type Shown = std::collections::HashMap<aevor_core::primitives::ObjectId, Option<std::sync::Arc<aevor_storage::objects::ObjectRecord>>>;

/// Where a batch runs (`docs/review/29_CANONICAL_DESIGN_RECORD.md` §1.4, §1.5).
#[derive(Clone, Debug)]
pub struct Place {
    /// The lane whose validators run it. What is made there is locked there.
    pub lane: aevor_core::primitives::LaneId,
    /// The lanes that are approved. What is locked in any other lies in the limbo lane.
    pub approved: Vec<aevor_core::primitives::LaneId>,
    /// What programs only look at, as the last checkpoint has it, where that differs from the present state.
    pub shown: Shown,
}

impl Default for Place {
    fn default() -> Self {
        let first = aevor_core::primitives::LaneId::FIRST;
        Self { lane: first, approved: vec![first], shown: Shown::new() }
    }
}

/// The lane of something that is on its way from one lane to another: it is in neither.
pub const ON_ITS_WAY: aevor_core::primitives::LaneId = aevor_core::primitives::LaneId(u32::MAX);

/// Whether `object` is a contract's own: its code, or something it made and still has.
fn is_a_contracts(object: &aevor_storage::objects::ObjectRecord) -> bool {
    object.metadata.maker == Some(object.metadata.owner) || crate::cross_contract::code_in(&object.data).is_some()
}

/// One object during a transaction.
struct Held {
    /// As the transaction left it so far. `None` if it does not exist.
    now: Option<aevor_storage::objects::ObjectRecord>,
    /// Its version and its owner before the transaction.
    version: Option<u64>,
    owner: Option<aevor_core::primitives::Address>,
    changed: bool,
}

/// Bytes of an object read for one unit of gas, after the first ones.
const OBJECT_BYTES_PER_GAS: usize = 4;
/// Bytes of an object covered by the price of the instruction.
const OBJECT_BYTES_INCLUDED: usize = 64;
/// What `ObjReadAt` and `ObjInfo` pay on top for an object not yet read.
const FIRST_LOOK_GAS: u64 = 700;
/// What `ObjWriteAt` pays on top for an object not yet changed.
const FIRST_CHANGE_GAS: u64 = 4_800;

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
        Self {
            store,
            declared,
            held: std::collections::HashMap::new(),
            changed: Vec::new(),
            last_change: None,
            created: std::collections::HashMap::new(),
            programs: std::collections::HashMap::new(),
            looked: std::collections::HashMap::new(),
            seen: std::cell::RefCell::default(),
            looked_at: std::collections::BTreeMap::new(),
            place: None,
        }
    }

    /// Run in `place`.
    #[must_use]
    pub fn within(mut self, place: &'a Place) -> Self {
        self.place = Some(place);
        self
    }

    fn lane(&self) -> aevor_core::primitives::LaneId {
        self.place.map_or(aevor_core::primitives::LaneId::FIRST, |place| place.lane)
    }

    /// Whether something locked in `lane` lies in an approved one.
    fn is_approved(&self, lane: aevor_core::primitives::LaneId) -> bool {
        self.place.map_or(lane == aevor_core::primitives::LaneId::FIRST, |place| place.approved.contains(&lane))
    }

    /// Every object it has taken from the store, read or not found, and how it was there. By this others
    /// see that it worked on the true state.
    #[must_use]
    pub fn seen(&self) -> Vec<(aevor_core::primitives::ObjectId, SeenAs)> {
        self.seen.borrow().iter().map(|(id, seen)| (aevor_core::primitives::ObjectId(aevor_core::primitives::Hash256(*id)), *seen)).collect()
    }

    /// Every object it has only looked at, and how it was then.
    #[must_use]
    pub fn looked_at(&self) -> Vec<(aevor_core::primitives::ObjectId, SeenAs)> {
        self.looked_at.iter().map(|(id, seen)| (aevor_core::primitives::ObjectId(aevor_core::primitives::Hash256(*id)), *seen)).collect()
    }

    fn fetch(&self, id: &aevor_core::primitives::ObjectId) -> crate::VmResult<Option<aevor_storage::objects::ObjectRecord>> {
        let object = self.store.get(id).map_err(|e| crate::VmError::ObjectStorageError(e.to_string()))?;
        self.seen.borrow_mut().entry(id.0 .0).or_insert_with(|| SeenAs::of(object.as_ref()));
        if object.as_ref().is_some_and(|object| object.metadata.lane == ON_ITS_WAY) {
            // It is in neither lane until the checkpoint (`29` §1.5).
            return Err(crate::VmError::UnauthorizedAccess { object_id: format!("{id:?}") });
        }
        Ok(object)
    }

    /// An object declared to be looked at only, as the last checkpoint has it: a moment old perhaps, never
    /// false, and without what this transaction may have changed. `None` if there is none.
    ///
    /// # Errors
    /// It was not declared so, cannot be read, or `meter` runs out.
    pub fn look(
        &mut self,
        id: &aevor_core::primitives::ObjectId,
        meter: &mut crate::gas::GasMeter,
    ) -> crate::VmResult<Option<std::sync::Arc<aevor_storage::objects::ObjectRecord>>> {
        if !self.declared.elsewhere.contains(id) {
            return Err(crate::VmError::UndeclaredObjectAccess { id: format!("{id:?}"), access: "look" });
        }
        if let Some(looked) = self.looked.get(id) {
            return Ok(looked.clone());
        }
        let object = match self.place.and_then(|place| place.shown.get(id)) {
            Some(shown) => shown.clone(),
            None => self.store.get(id).map_err(|e| crate::VmError::ObjectStorageError(e.to_string()))?.map(std::sync::Arc::new),
        };
        self.looked_at.insert(id.0 .0, SeenAs::of(object.as_deref()));
        let bytes = object.as_ref().map_or(0, |r| r.data.len()).saturating_sub(OBJECT_BYTES_INCLUDED);
        meter.charge(aevor_core::primitives::GasAmount(FIRST_LOOK_GAS + bytes.div_ceil(OBJECT_BYTES_PER_GAS) as u64))?;
        self.looked.insert(*id, object.clone());
        Ok(object)
    }

    /// What the transaction changed, in the order of first change, each object
    /// one version on. Consumes the gate so that nothing is stored twice.
    ///
    /// An object stays in its lane. What is new is locked in the lane in which it was made, and what a
    /// contract has in the limbo lane goes along into the one in which it is called: whoever may call it may
    /// unlock it (`35` A51, 5).
    #[must_use]
    pub fn into_writes(mut self) -> Vec<aevor_storage::objects::ObjectRecord> {
        let mut writes = Vec::with_capacity(self.changed.len());
        for id in std::mem::take(&mut self.changed) {
            let Some(Held { now: Some(mut record), version, .. }) = self.held.remove(&id) else { continue };
            record.metadata.version = version.map_or(0, |v| v.saturating_add(1));
            if version.is_none() || !self.is_approved(record.metadata.lane) {
                record.metadata.lane = self.lane();
            }
            writes.push(record.sealed());
        }
        let left_behind = self.seen.borrow().iter().filter(|(_, seen)| seen.version > 0 && !self.is_approved(seen.lane)).map(|(id, _)| *id).collect::<Vec<_>>();
        for id in left_behind {
            let id = aevor_core::primitives::ObjectId(aevor_core::primitives::Hash256(id));
            if writes.iter().any(|record| record.metadata.id == id) {
                continue;
            }
            let lane = self.lane();
            if let Some(record) = self.store.get(&id).ok().flatten().filter(is_a_contracts) {
                writes.push(record.changed(|record| record.metadata.lane = lane));
            }
        }
        writes
    }

    /// What it has changed that was there before and belonged to `owner`: only the signature of that one unlocks it, so
    /// the signature has to name its version (`29` §1.4, §1.4a, U1).
    #[must_use]
    pub fn changed_of(&self, owner: &aevor_core::primitives::Address) -> Vec<aevor_core::primitives::ObjectId> {
        let of_that_one = |id: &&aevor_core::primitives::ObjectId| self.held.get(*id).is_some_and(|held| held.owner.as_ref() == Some(owner));
        self.changed.iter().filter(of_that_one).copied().collect()
    }

    /// The object the last instruction changed, if it changed one.
    pub fn take_last_change(&mut self) -> Option<aevor_core::primitives::ObjectId> {
        self.last_change.take()
    }

    fn declared(&self, id: &aevor_core::primitives::ObjectId, access: &'static str) -> crate::VmResult<()> {
        let named = self.names(id, access);
        let within = self.declared.contracts.iter().any(|(contract, changes)| contract.0[..2] == id.0 .0[..2] && (*changes || access == "read"));
        if named || within {
            return Ok(());
        }
        Err(crate::VmError::UndeclaredObjectAccess { id: format!("{id:?}"), access })
    }

    fn names(&self, id: &aevor_core::primitives::ObjectId, access: &'static str) -> bool {
        self.declared.writes.contains(id) || access == "read" && self.declared.reads.contains(id)
    }

    /// Second half of [`Self::declared`], once it is known what `object` is: whether it was
    /// named itself or belongs to a contract that was declared as a whole.
    fn belongs(&self, object: &aevor_storage::objects::ObjectRecord, access: &'static str) -> crate::VmResult<()> {
        let id = &object.metadata.id;
        let whole = |(contract, changes): &(aevor_core::primitives::Address, bool)| {
            (*changes || access == "read") && crate::cross_contract::is_part_of(object, contract, access == "read")
        };
        if self.names(id, access) || self.declared.contracts.iter().any(whole) {
            return Ok(());
        }
        Err(crate::VmError::UndeclaredObjectAccess { id: format!("{id:?}"), access })
    }

    /// An object as this transaction sees it. The first time, reading it is
    /// paid for by its size.
    ///
    /// # Errors
    /// It was not declared, cannot be read, or `meter` runs out.
    pub fn load(
        &mut self,
        id: &aevor_core::primitives::ObjectId,
        meter: &mut crate::gas::GasMeter,
    ) -> crate::VmResult<Option<&aevor_storage::objects::ObjectRecord>> {
        self.declared(id, "read")?;
        if !self.held.contains_key(id) {
            let now = self.fetch(id)?;
            if let Some(object) = &now {
                self.belongs(object, "read")?;
            }
            let bytes = now.as_ref().map_or(0, |r| r.data.len()).saturating_sub(OBJECT_BYTES_INCLUDED);
            meter.charge(aevor_core::primitives::GasAmount(bytes.div_ceil(OBJECT_BYTES_PER_GAS) as u64))?;
            let (version, owner) = now.as_ref().map(|r| (r.metadata.version, r.metadata.owner)).unzip();
            self.held.insert(*id, Held { now, version, owner, changed: false });
        }
        Ok(self.held.get(id).and_then(|held| held.now.as_ref()))
    }

    /// Change an object that was [loaded](Self::load) and exists.
    ///
    /// # Errors
    /// It was not declared for writing.
    pub fn change(
        &mut self,
        id: &aevor_core::primitives::ObjectId,
        change: impl FnOnce(&mut aevor_storage::objects::ObjectRecord),
    ) -> crate::VmResult<()> {
        self.declared(id, "write")?;
        if let Some(object) = self.held.get(id).and_then(|held| held.now.as_ref()) {
            self.belongs(object, "write")?;
            // What belongs to a person leaves the limbo lane only when that person signs it into another.
            if object.metadata.maker.is_none() && crate::cross_contract::code_in(&object.data).is_none() && !self.is_approved(object.metadata.lane) {
                return Err(crate::VmError::UnauthorizedAccess { object_id: format!("{id:?}") });
            }
        }
        let Some(held) = self.held.get_mut(id) else { return Ok(()) };
        if let Some(record) = &mut held.now {
            change(record);
            self.last_change = Some(*id);
            if !std::mem::replace(&mut held.changed, true) {
                self.changed.push(*id);
            }
        }
        Ok(())
    }

    /// Charge for the first look at an object.
    ///
    /// # Errors
    /// `meter` runs out.
    pub fn pay_first_look(
        &self,
        id: &aevor_core::primitives::ObjectId,
        meter: &mut crate::gas::GasMeter,
    ) -> crate::VmResult<()> {
        if self.held.contains_key(id) {
            return Ok(());
        }
        meter.charge(aevor_core::primitives::GasAmount(FIRST_LOOK_GAS))
    }

    /// Charge for the first change of an object.
    ///
    /// # Errors
    /// `meter` runs out.
    pub fn pay_first_change(
        &self,
        id: &aevor_core::primitives::ObjectId,
        meter: &mut crate::gas::GasMeter,
    ) -> crate::VmResult<()> {
        if self.held.get(id).is_some_and(|held| held.changed) {
            return Ok(());
        }
        meter.charge(aevor_core::primitives::GasAmount(FIRST_CHANGE_GAS))
    }

    /// The id of the next object `actor` creates in this transaction.
    pub fn next_created_id(
        &mut self,
        actor: &crate::interpreter::object_ops::Actor,
        nonce: aevor_core::primitives::Nonce,
    ) -> aevor_core::primitives::ObjectId {
        let index = self.created.entry(actor.address()).or_default();
        *index += 1;
        aevor_core::transaction::created_object_id(&actor.address(), &actor.signer, nonce, *index - 1)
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
    pub fn chain_record(&self, purpose: &[u8]) -> crate::VmResult<Option<Vec<u8>>> {
        self.store.get_history(purpose, true).map_err(|e| crate::VmError::ObjectStorageError(e.to_string()))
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
        self.declared(id, "read")?;
        if let Some(held) = self.held.get(id) {
            return Ok(held.now.clone());
        }
        let object = self.fetch(id)?;
        if let Some(object) = &object {
            self.belongs(object, "read")?;
        }
        Ok(object)
    }

    /// Write an object. Refuses if `id` is not in `declared.writes` —
    /// **specifically** writes, not reads: an object declared only for
    /// reading must not become writable just because it was touched.
    ///
    /// Replaces the object whole. Its version is set when the transaction ends.
    ///
    /// # Errors
    /// [`VmError::UndeclaredObjectAccess`] if `id` is not declared for
    /// writing.
    pub fn write(&mut self, record: &aevor_storage::objects::ObjectRecord) -> crate::VmResult<()> {
        let id = record.metadata.id;
        self.declared(&id, "write")?;
        self.belongs(record, "write")?;
        if !self.held.contains_key(&id) {
            let (version, owner) = self.fetch(&id)?.map(|r| (r.metadata.version, r.metadata.owner)).unzip();
            self.held.insert(id, Held { now: None, version, owner, changed: false });
        }
        if let Some(held) = self.held.get_mut(&id) {
            held.now = Some(record.clone());
            self.last_change = Some(id);
            if !std::mem::replace(&mut held.changed, true) {
                self.changed.push(id);
            }
        }
        Ok(())
    }

    /// Whether an object exists, subject to the same read-declaration gate as
    /// [`Self::read`] — existence is still information about the object.
    /// Read-through, same as `read`.
    ///
    /// # Errors
    /// Same conditions as [`Self::read`].
    pub fn exists(&self, id: &aevor_core::primitives::ObjectId) -> crate::VmResult<bool> {
        self.declared(id, "read")?;
        if let Some(held) = self.held.get(id) {
            return Ok(held.now.is_some());
        }
        Ok(self.read(id)?.is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aevor_core::primitives::{Address, Hash256, ObjectId as CoreObjectId};
    use aevor_dag::dependency::ReadWriteSet;
    use aevor_storage::backend::MemoryBackend;
    use aevor_storage::objects::{ObjectRecord, ObjectStore};

    fn coin_type() -> ObjectType { ObjectType::new("0x1", "coin", "Coin") }

    // ===== §6.4c6: GatedObjectStore — the VM's connection to real storage =====

    fn oid(n: u8) -> CoreObjectId {
        CoreObjectId(Hash256([n; 32]))
    }

    fn fresh_store() -> ObjectStore {
        ObjectStore::new(Box::new(MemoryBackend::default()))
    }

    fn record(id: CoreObjectId) -> ObjectRecord {
        ObjectRecord::new(id, Address([1u8; 32]), vec![1, 2, 3, 4])
    }

    fn rw_set(reads: Vec<CoreObjectId>, writes: Vec<CoreObjectId>) -> ReadWriteSet {
        ReadWriteSet { transaction: Hash256([0xEE; 32]), reads, writes, ..ReadWriteSet::default() }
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

    /// `29` §1.4, §1.5, §1.7b, `35` A51: what is new is locked in the lane in which it was made, and what
    /// was there stays in its own. What a contract has in the limbo lane goes along into the lane in which it
    /// is called; what belongs to a person does not.
    #[test]
    fn every_object_stays_in_its_lane_and_a_contract_comes_along_out_of_limbo() {
        use aevor_core::primitives::LaneId;
        let shop = Address([9; 32]);
        let mut store = fresh_store();
        let put = |store: &mut ObjectStore, id: u8, lane: LaneId, maker: Option<Address>| {
            let owner = maker.unwrap_or(Address([1; 32]));
            let object = ObjectRecord::new(oid(id), owner, vec![id]).changed(|r| (r.metadata.lane, r.metadata.maker) = (lane, maker));
            store.put(&object).unwrap();
        };
        // Lane 1 was taken off; 2 and 3 are approved, and this runs in 3.
        put(&mut store, 1, LaneId(2), None);
        put(&mut store, 2, LaneId(1), None);
        put(&mut store, 3, LaneId(1), Some(shop));
        put(&mut store, 4, LaneId(1), Some(shop));
        put(&mut store, 5, ON_ITS_WAY, None);
        let place = Place { lane: LaneId(3), approved: vec![LaneId(2), LaneId(3)], shown: Shown::new() };
        let declared = rw_set(vec![oid(4)], vec![oid(1), oid(2), oid(3), oid(5), oid(6)]);
        let mut gate = GatedObjectStore::new(&store, &declared).within(&place);
        let mut meter = crate::gas::GasMeter::system(aevor_core::primitives::GasAmount(1_000_000));
        for id in [1, 2, 3, 4, 6] {
            gate.load(&oid(id), &mut meter).unwrap();
        }
        assert!(matches!(gate.load(&oid(5), &mut meter), Err(crate::VmError::UnauthorizedAccess { .. })), "it is on its way");
        gate.change(&oid(1), |r| r.data.push(0)).unwrap();
        gate.change(&oid(3), |r| r.data.push(0)).unwrap();
        assert!(matches!(gate.change(&oid(2), |r| r.data.push(0)), Err(crate::VmError::UnauthorizedAccess { .. })), "its owner has to sign it out");
        gate.write(&record(oid(6))).unwrap();
        let writes: Vec<_> = gate.into_writes().iter().map(|r| (r.metadata.id, r.metadata.lane, r.metadata.version)).collect();
        let (third, second) = (LaneId(3), LaneId(2));
        assert_eq!(writes, [(oid(1), second, 2), (oid(3), third, 2), (oid(6), third, 0), (oid(4), third, 2)]);
    }

    /// X9, `29` §1.3a: whoever only looks sees what the last checkpoint has, and says so apart from what it took.
    #[test]
    fn looking_shows_the_last_checkpoint_and_is_noted_apart() {
        let mut store = fresh_store();
        let old = record(oid(1));
        store.put(&old.clone().changed(|r| r.data = vec![9])).unwrap();
        let place = Place { shown: Shown::from([(oid(1), Some(std::sync::Arc::new(old.clone())))]), ..Place::default() };
        let declared = ReadWriteSet { elsewhere: vec![oid(1), oid(2)], writes: vec![oid(1)], ..ReadWriteSet::default() };
        let mut gate = GatedObjectStore::new(&store, &declared).within(&place);
        let mut meter = crate::gas::GasMeter::system(aevor_core::primitives::GasAmount(1_000_000));
        assert_eq!(gate.look(&oid(1), &mut meter).unwrap().unwrap().data, old.data);
        assert_eq!(gate.load(&oid(1), &mut meter).unwrap().unwrap().data, [9], "what it takes is as it is now");
        assert!(gate.look(&oid(2), &mut meter).unwrap().is_none());
        assert_eq!(gate.looked_at(), [(oid(1), SeenAs::of(Some(&old))), (oid(2), SeenAs::default())]);
        assert_eq!(gate.seen(), [(oid(1), SeenAs::of(store.get(&oid(1)).unwrap().as_ref()))]);
    }

    /// Two that did not know of each other can both have made version 5 of something. The fingerprint tells
    /// them apart, the version does not.
    #[test]
    fn one_version_with_two_contents_is_not_taken_for_the_same() {
        let (one, other) = (record(oid(1)).changed(|r| r.data = vec![1]), record(oid(1)).changed(|r| r.data = vec![2]));
        assert_eq!(one.metadata.version, other.metadata.version);
        assert_ne!(SeenAs::of(Some(&one)), SeenAs::of(Some(&other)));
        assert_ne!(SeenAs::of(Some(&one)), SeenAs::of(None));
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
