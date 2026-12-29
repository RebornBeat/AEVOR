//! Object store: CRUD operations for blockchain objects.
//!
//! Keyed under domain `b"object"` in the storage backend.

use std::sync::{Arc, Mutex, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use aevor_core::primitives::{Address, Hash256, ObjectId};
use aevor_core::privacy::PrivacyLevel;
use aevor_core::storage::StorageKey;
use crate::{StorageError, StorageResult};

/// Domain prefix for object storage keys.
const OBJECT_DOMAIN: &[u8] = b"object";

/// Domain for **engine metadata** (p14) — chain-level records that are
/// durable but deliberately outside the authenticated object state:
/// per-height block hashes, per-transaction emitted events, and the
/// engine's reserved state blobs. Separating these lets [`ObjectStore::all_records`]
/// enumerate real objects without reading metadata at all, fixing both a
/// correctness bug (per-instance metadata ids can never appear in a fixed,
/// known-in-advance skip list, so they were reloaded into the authenticated
/// state tree having never been in it, and the root diverged across
/// restart) and a scaling one (startup previously deserialized every
/// record ever written, growing linearly with chain history).
const META_DOMAIN: &[u8] = b"engine-meta";

/// Domains of what is written once and kept in files of its own ([`crate::history`]). The
/// second is never thinned out: contracts and clients may ask for it, and every node has
/// to answer alike.
const HISTORY_DOMAIN: &[u8] = b"history";
const PERMANENT_DOMAIN: &[u8] = b"permanent-history";

/// The record that says how far the history goes.
const HISTORY_MARK: &[u8] = b"history-mark";

/// Domain for accounts, one record each.
const ACCOUNT_DOMAIN: &[u8] = b"account";

/// Build a storage key for an object ID.
fn object_key(id: &ObjectId) -> StorageKey {
    StorageKey::in_domain(OBJECT_DOMAIN, &id.as_hash().0)
}

/// Build a storage key for an engine-metadata record, keyed by an arbitrary
/// byte purpose (a reserved object id, a per-height block-hash purpose
/// string, a per-transaction event key — anything that is durable chain
/// state but not a user/contract object).
fn meta_key(purpose: &[u8]) -> StorageKey {
    StorageKey::in_domain(META_DOMAIN, purpose)
}

/// Metadata about a stored blockchain object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectMetadata {
    /// Unique object identifier.
    pub id: ObjectId,
    /// Current owner of this object.
    pub owner: Address,
    /// The contract that created it, whose code alone may change its contents.
    /// `None` when no contract was involved: then its owner may.
    pub maker: Option<Address>,
    /// What sort of object it is, as its maker numbers them.
    pub kind: u64,
    /// Whether only the maker's code may hand it over or delete it.
    pub locked: bool,
    /// Whether it was deleted. It stays, so that its id is never used again.
    pub deleted: bool,
    /// Privacy level controlling visibility.
    pub privacy_level: PrivacyLevel,
    /// Goes up by one with every change.
    pub version: u64,
    /// The lane it is locked in (`29` §1.4).
    pub lane: aevor_core::primitives::LaneId,
    /// Fingerprint of everything above except id, version and lane, and of the data.
    pub content_hash: Hash256,
    /// Size of the serialized object data in bytes.
    pub size_bytes: usize,
}

/// A full object record including its data.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectRecord {
    /// Metadata about the object.
    pub metadata: ObjectMetadata,
    /// Raw object data (may be encrypted for private objects).
    pub data: Vec<u8>,
}

impl ObjectRecord {
    /// A new public object of no particular kind, made without a contract.
    #[must_use]
    pub fn new(id: ObjectId, owner: Address, data: Vec<u8>) -> Self {
        let metadata = ObjectMetadata {
            id,
            owner,
            maker: None,
            kind: 0,
            locked: false,
            deleted: false,
            privacy_level: PrivacyLevel::Public,
            version: 0,
            lane: aevor_core::primitives::LaneId::FIRST,
            content_hash: Hash256::ZERO,
            size_bytes: 0,
        };
        Self { metadata, data }.sealed()
    }

    /// Whose it is; nobody's once it was deleted.
    fn owner_now(&self) -> Option<Address> {
        (!self.metadata.deleted).then_some(self.metadata.owner)
    }

    /// The same object after `change`, one version on.
    #[must_use]
    pub fn changed(mut self, change: impl FnOnce(&mut Self)) -> Self {
        change(&mut self);
        self.metadata.version = self.metadata.version.saturating_add(1);
        self.sealed()
    }

    /// With size and fingerprint worked out from the rest.
    ///
    /// # Panics
    /// Never in practice: the fields are plain data that always serialize.
    #[must_use]
    pub fn sealed(mut self) -> Self {
        let m = &self.metadata;
        let body = (b"aevor-object", m.owner, m.maker, m.kind, m.locked, m.deleted, m.privacy_level, &self.data);
        let mut hasher = aevor_crypto::hash::Blake3Hasher::new();
        hasher.update(&bincode::serialize(&body).expect("an object always serializes"));
        self.metadata.content_hash = hasher.finalize().0;
        self.metadata.size_bytes = self.data.len();
        self
    }

    /// Whether size and fingerprint belong to the rest.
    #[must_use]
    pub fn is_sealed(&self) -> bool {
        self.clone().sealed() == *self
    }

    /// The form covered by the state root: owner and all, not only the data.
    ///
    /// # Panics
    /// As [`Self::sealed`].
    #[must_use]
    pub fn to_state(&self) -> Vec<u8> {
        bincode::serialize(self).expect("an object always serializes")
    }

    /// Read what [`Self::to_state`] wrote. `None` if it is damaged.
    #[must_use]
    pub fn from_state(bytes: &[u8]) -> Option<Self> {
        bincode::deserialize::<Self>(bytes).ok().filter(Self::is_sealed)
    }
}

/// A lightweight version descriptor (no data).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ObjectVersion {
    /// Object identifier.
    pub id: ObjectId,
    /// Version number.
    pub version: u64,
    /// Content hash at this version.
    pub content_hash: Hash256,
}

/// Filter for querying objects.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ObjectQuery {
    /// Filter by owner address.
    pub owner: Option<Address>,
    /// Filter by privacy level.
    pub privacy_level: Option<PrivacyLevel>,
    /// Maximum number of results.
    pub limit: usize,
    /// Number of results to skip.
    pub offset: usize,
}

impl Default for ObjectQuery {
    fn default() -> Self {
        Self { owner: None, privacy_level: None, limit: 50, offset: 0 }
    }
}

/// A page of object results with an optional continuation token.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ObjectBatch {
    /// Objects in this page.
    pub objects: Vec<ObjectRecord>,
    /// Opaque token for fetching the next page (`None` = last page).
    pub continuation_token: Option<String>,
}

/// Result of a successful write operation.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ObjectUpdateResult {
    /// Identifier of the object that was written.
    pub id: ObjectId,
    /// New version number after the write.
    pub new_version: u64,
    /// New content hash after the write.
    pub new_hash: Hash256,
}

/// What is written under a key, or that it is deleted.
type Written = Option<aevor_core::storage::StorageValue>;

/// What a unit of work has written, in parts one after the other: where two have the same key,
/// the later one counts.
#[derive(Default)]
struct Changes {
    parts: Vec<Part>,
}

enum Part {
    Single(std::collections::HashMap<Vec<u8>, Written>),
    /// Many at once, sorted by key, none twice. Sorting uses all cores, and nothing has to be
    /// put into a table one by one.
    Many(Vec<(Vec<u8>, Written)>),
    /// Accounts. Nobody reads them back before the next start, so whoever writes them to disk
    /// works out their keys.
    Accounts(Vec<(Address, Option<Vec<u8>>)>),
}

impl Part {
    fn get(&self, key: &[u8]) -> Option<&Written> {
        match self {
            Self::Single(written) => written.get(key),
            Self::Accounts(_) => None,
            Self::Many(written) => written.binary_search_by(|(k, _)| k.as_slice().cmp(key)).ok().map(|at| &written[at].1),
        }
    }

    fn iter(&self) -> Box<dyn Iterator<Item = (&Vec<u8>, &Written)> + '_> {
        match self {
            Self::Single(written) => Box::new(written.iter()),
            Self::Many(written) => Box::new(written.iter().map(|(key, value)| (key, value))),
            Self::Accounts(_) => Box::new(std::iter::empty()),
        }
    }
}

impl Changes {
    fn get(&self, key: &[u8]) -> Option<&Written> {
        self.parts.iter().rev().find_map(|part| part.get(key))
    }

    fn insert(&mut self, key: Vec<u8>, value: Written) {
        if let Some(Part::Single(written)) = self.parts.last_mut() {
            written.insert(key, value);
        } else {
            self.parts.push(Part::Single([(key, value)].into()));
        }
    }

    fn insert_many(&mut self, mut entries: Vec<(Vec<u8>, Written)>) {
        if entries.len() < 256 {
            entries.into_iter().for_each(|(key, value)| self.insert(key, value));
            return;
        }
        // Backwards, so that of several for one key the last comes first and stays.
        entries.reverse();
        entries.par_sort_by(|(a, _), (b, _)| a.cmp(b));
        entries.dedup_by(|(a, _), (b, _)| a == b);
        self.parts.push(Part::Many(entries));
    }

    /// Put what was written later behind this.
    fn add(&mut self, later: Self) {
        for part in later.parts {
            match (self.parts.last_mut(), part) {
                (Some(Part::Single(here)), Part::Single(mut later)) => {
                    // The smaller one moves.
                    if later.len() > here.len() {
                        for (key, value) in here.drain() {
                            later.entry(key).or_insert(value);
                        }
                        *here = later;
                    } else {
                        here.extend(later);
                    }
                }
                (Some(Part::Accounts(here)), Part::Accounts(later)) => here.extend(later),
                (_, part) => self.parts.push(part),
            }
        }
    }

    /// The accounts, later changes of one behind earlier ones.
    fn accounts(&self) -> Vec<(StorageKey, Written)> {
        let place = |(address, record): &(Address, Option<Vec<u8>>)| {
            let value = record.as_ref().map(|record| aevor_core::storage::StorageValue([&address.0[..], record].concat()));
            (StorageKey::in_domain(ACCOUNT_DOMAIN, &address.0), value)
        };
        let parts = self.parts.iter().filter_map(|part| if let Part::Accounts(records) = part { Some(records) } else { None });
        parts.flat_map(|records| records.par_iter().with_min_len(64).map(place).collect::<Vec<_>>()).collect()
    }

    /// Every key once, with what counts for it. Without [`Self::accounts`].
    fn iter(&self) -> impl Iterator<Item = (&Vec<u8>, &Written)> {
        self.parts.iter().enumerate().flat_map(|(at, part)| {
            let later = &self.parts[at + 1..];
            part.iter().filter(move |(key, _)| later.iter().all(|part| part.get(key).is_none()))
        })
    }
}

/// Objects with their owners before and after.
type Moved = Vec<(ObjectId, Option<Address>, Option<Address>)>;

/// What is on disk. Only one writes it at a time.
struct Disk {
    backend: Box<dyn crate::backend::StorageBackend>,
    history: crate::history::History,
}

impl Disk {
    /// Write `changes` whole or not at all, and wait until they are on disk.
    fn write_down(&mut self, changes: &Changes, owners_too: bool) -> StorageResult<Moved> {
        let moved = if owners_too { self.moved_objects(changes)? } else { Moved::new() };
        let before = self.history.mark();
        if let Err(error) = self.write_together(changes) {
            if let (Some(before), true) = (before, self.history.mark() != before) {
                self.history.cut_back(before)?;
            }
            return Err(error);
        }
        self.backend.flush()?;
        Ok(moved)
    }

    /// History first, then the state with the mark of how far it goes. Whenever the machine
    /// stops, the next start finds both or neither.
    fn write_together(&mut self, changes: &Changes) -> StorageResult<()> {
        let domains = [HISTORY_DOMAIN, PERMANENT_DOMAIN].map(StorageKey::domain_tag);
        let is_history = |key: &[u8]| domains.iter().any(|tag| key.starts_with(tag));
        // One written twice counts as it was written last.
        let mut batch = changes.accounts();
        let mut history = Vec::new();
        for (key, value) in changes.iter() {
            match (is_history(key), value) {
                (false, _) => batch.push((StorageKey(key.clone()), value.clone())),
                (true, Some(value)) => {
                    let key = key[..].try_into().map_err(|_| StorageError::BackendError("a key of unusual length".into()))?;
                    history.push(crate::history::Entry { key, value: &value.0 });
                }
                // What happened is never deleted one by one.
                (true, None) => {}
            }
        }
        if !history.is_empty() {
            if let Some(mark) = self.history.append(&history)? {
                let bytes = bincode::serialize(&mark).map_err(|e| StorageError::SerializationError(e.to_string()))?;
                batch.push((meta_key(HISTORY_MARK), Some(aevor_core::storage::StorageValue(bytes))));
            }
        }
        self.backend.write_batch(batch)
    }

    /// The objects among `changes` with their owners before and after.
    fn moved_objects(&self, changes: &Changes) -> StorageResult<Moved> {
        let tag = StorageKey::domain_tag(OBJECT_DOMAIN);
        let read = |value: &aevor_core::storage::StorageValue| {
            ObjectRecord::from_state(&value.0).ok_or_else(|| StorageError::SerializationError("a stored object is damaged".into()))
        };
        let backend = &self.backend;
        let changed: Vec<_> = changes.iter().filter(|(key, _)| key.starts_with(&tag)).collect();
        let owners = |(key, value): &(&Vec<u8>, &Written)| {
            let before = backend.get(&StorageKey((*key).clone()))?.as_ref().map(read).transpose()?;
            let now = value.as_ref().map(read).transpose()?;
            let id = now.as_ref().or(before.as_ref()).map(|record| record.metadata.id);
            Ok(id.map(|id| (id, before.and_then(|r| r.owner_now()), now.and_then(|r| r.owner_now()))))
        };
        changed.par_iter().with_min_len(64).filter_map(|one| owners(one).transpose()).collect()
    }
}

/// Whoever writes in the background.
enum Writer {
    Nobody,
    Busy(std::thread::JoinHandle<StorageResult<Moved>>),
    Done(StorageResult<Moved>),
}

/// Key-value object store backed by the configured `StorageBackend`.
pub struct ObjectStore {
    disk: Arc<RwLock<Disk>>,
    /// What is on its way to the disk, or could not be written yet. It is read from here
    /// until it is there.
    underway: Option<Arc<Changes>>,
    writer: Mutex<Writer>,
    /// Units of work under way, the innermost last. What they write is held here
    /// and reaches the backend together, or not at all.
    units: Vec<Changes>,
    /// Who owns what, once [`Self::index_owners`] was called.
    owners: Option<crate::history::Owners>,
}

impl ObjectStore {
    /// Create a new object store using the given backend.
    pub fn new(backend: Box<dyn crate::backend::StorageBackend>) -> Self {
        let disk = Disk { backend, history: crate::history::History::memory() };
        Self { disk: Arc::new(RwLock::new(disk)), underway: None, writer: Mutex::new(Writer::Nobody), units: Vec::new(), owners: None }
    }

    fn disk(&self) -> RwLockReadGuard<'_, Disk> {
        self.disk.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn disk_to_write(&mut self) -> RwLockWriteGuard<'_, Disk> {
        self.disk.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Wait until nobody writes in the background.
    fn wait(&self) {
        let mut writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        *writer = match std::mem::replace(&mut *writer, Writer::Nobody) {
            Writer::Busy(thread) => {
                Writer::Done(thread.join().unwrap_or_else(|_| Err(StorageError::BackendError("writing to disk broke off".into()))))
            }
            other => other,
        };
    }

    /// See that all that was given to [`Self::commit_oldest`] is on disk. What could not be
    /// written is tried once more.
    ///
    /// # Errors
    /// The disk refuses again. Nothing is lost: it is still read from memory, and the next
    /// call tries once more.
    pub fn finish_writing(&mut self) -> StorageResult<()> {
        self.wait();
        let writer = self.writer.get_mut().unwrap_or_else(PoisonError::into_inner);
        let done = std::mem::replace(writer, Writer::Nobody);
        let Some(changes) = self.underway.clone() else { return Ok(()) };
        let owners_too = self.owners.is_some();
        let moved = match done {
            Writer::Done(Ok(moved)) => moved,
            _ => self.disk_to_write().write_down(&changes, owners_too)?,
        };
        self.underway = None;
        self.note_owners(moved);
        Ok(())
    }

    fn note_owners(&mut self, moved: Moved) {
        if let Some(owners) = &mut self.owners {
            for (id, before, now) in moved {
                owners.change(id, before, now);
            }
        }
    }

    /// What was written last under `key`, in a unit or on its way to the disk. The outer `None`:
    /// nothing, the disk has it.
    fn in_memory(&self, key: &[u8]) -> Option<&Written> {
        self.units.iter().rev().chain(self.underway.as_deref()).find_map(|unit| unit.get(key))
    }

    /// Keep history in `folder`, for `days` or for ever.
    ///
    /// # Errors
    /// The history does not belong to what the backend holds, is damaged, or the disk
    /// refuses.
    pub fn keep_history_in(&mut self, folder: std::path::PathBuf, days: Option<u32>) -> StorageResult<()> {
        let unreadable = |_| StorageError::SerializationError("the end of the history cannot be read".into());
        let mark = self.get_meta(HISTORY_MARK)?.map(|bytes| bincode::deserialize(&bytes).map_err(unreadable)).transpose()?;
        self.finish_writing()?;
        let history = crate::history::History::open(folder, mark, StorageKey::domain_tag(PERMANENT_DOMAIN), days)?;
        self.disk_to_write().history = history;
        Ok(())
    }

    /// How long history is kept that is not permanent; see [`crate::history::History::keep_for`].
    ///
    /// # Errors
    /// Too short.
    pub fn keep_history_for(&mut self, days: Option<u32>) -> StorageResult<()> {
        self.finish_writing()?;
        self.disk_to_write().history.keep_for(days)
    }

    /// From now on keep track of who owns what; `records` are all objects there are.
    pub fn index_owners<'a>(&mut self, records: impl IntoIterator<Item = &'a ObjectRecord>) {
        let mut owners = crate::history::Owners::default();
        for record in records {
            owners.change(record.metadata.id, None, record.owner_now());
        }
        self.owners = Some(owners);
    }

    /// Up to `most` stored objects of `owner`, by id, after `after`.
    pub fn owned_by(&self, owner: &Address, after: Option<ObjectId>, most: usize) -> Vec<ObjectId> {
        let Some(owners) = &self.owners else { return Vec::new() };
        // What is written in units under way is not in the index yet.
        let tag = StorageKey::domain_tag(OBJECT_DOMAIN);
        let mut newer: std::collections::BTreeMap<[u8; 32], bool> = std::collections::BTreeMap::new();
        for (key, value) in self.underway.as_deref().into_iter().chain(&self.units).flat_map(|unit| unit.iter()).filter(|(key, _)| key.starts_with(&tag)) {
            let read = |value: &aevor_core::storage::StorageValue| ObjectRecord::from_state(&value.0);
            let (record, theirs) = match value {
                Some(value) => (read(value), read(value).and_then(|record| record.owner_now()) == Some(*owner)),
                None => (self.disk().backend.get(&StorageKey(key.clone())).ok().flatten().as_ref().and_then(read), false),
            };
            if let Some(record) = record {
                newer.insert(record.metadata.id.as_hash().0, theirs);
            }
        }
        let after_it = |id: &[u8; 32]| after.is_none_or(|after| *id > after.as_hash().0);
        let stored = owners.of(owner, after, most.saturating_add(newer.len()));
        let mut all: std::collections::BTreeSet<[u8; 32]> =
            stored.iter().map(|id| id.as_hash().0).filter(|id| !newer.contains_key(id)).collect();
        all.extend(newer.iter().filter(|(id, theirs)| **theirs && after_it(id)).map(|(id, _)| *id));
        all.into_iter().take(most).map(|id| ObjectId(aevor_core::primitives::Hash256(id))).collect()
    }

    /// Remember something that is written once, such as the result of a transaction.
    /// `permanent` says that it stays however long this node keeps its history.
    ///
    /// # Errors
    /// The disk refuses.
    pub fn put_history(&mut self, purpose: &[u8], data: &[u8], permanent: bool) -> StorageResult<()> {
        let domain = if permanent { PERMANENT_DOMAIN } else { HISTORY_DOMAIN };
        self.write_whole(StorageKey::in_domain(domain, purpose), Some(aevor_core::storage::StorageValue::from_bytes(data.to_vec())))
    }

    /// Write in the unit under way, or else as a unit of its own.
    fn write_whole(&mut self, key: StorageKey, value: Option<aevor_core::storage::StorageValue>) -> StorageResult<()> {
        if !self.units.is_empty() {
            return self.write(key, value);
        }
        self.begin();
        self.write(key, value)?;
        self.commit().inspect_err(|_| self.take_back())
    }

    /// What [`Self::put_history`] stored. `None` also if this node no longer keeps it.
    ///
    /// # Errors
    /// It cannot be read or is damaged.
    pub fn get_history(&self, purpose: &[u8], permanent: bool) -> StorageResult<Option<Vec<u8>>> {
        let key = StorageKey::in_domain(if permanent { PERMANENT_DOMAIN } else { HISTORY_DOMAIN }, purpose);
        if let Some(written) = self.in_memory(&key.0) {
            return Ok(written.clone().map(|v| v.0));
        }
        let key = key.0.try_into().map_err(|_| StorageError::BackendError("a key of unusual length".into()))?;
        self.disk().history.get(&key)
    }

    /// Start a unit of work: later reads see later writes, but nothing reaches
    /// the backend before [`Self::commit`]. Units may lie within each other.
    /// Scans show only what is stored.
    pub fn begin(&mut self) {
        self.units.push(Changes::default());
    }

    /// Forget everything written since the last [`Self::begin`].
    pub fn take_back(&mut self) {
        self.units.pop();
    }

    /// End the innermost unit. The one around it takes over its writes; the
    /// outermost writes them to the backend together and forces them to disk.
    ///
    /// # Errors
    /// The backend refuses. Nothing was written and the unit is still under way.
    pub fn commit(&mut self) -> StorageResult<()> {
        let Some(changes) = self.units.pop() else { return Ok(()) };
        if let Some(outer) = self.units.last_mut() {
            outer.add(changes);
            return Ok(());
        }
        let owners_too = self.owners.is_some();
        let written = self.finish_writing().and_then(|()| self.disk_to_write().write_down(&changes, owners_too));
        match written {
            Ok(moved) => {
                self.note_owners(moved);
                Ok(())
            }
            Err(error) => {
                self.units.push(changes);
                Err(error)
            }
        }
    }

    /// Write the `n` outermost units to the backend, together, while those within them stay
    /// under way.
    /// `more` is history that belongs to it as well.
    ///
    /// The writing itself happens in the background; until it is done they are read from memory.
    /// One after the other: what was given before is on disk when this returns without an error.
    ///
    /// # Errors
    /// What was given before could not be written. Then nothing of this is taken over.
    pub fn commit_oldest(&mut self, n: usize, more: &[(Vec<u8>, Vec<u8>, bool)]) -> StorageResult<()> {
        if n == 0 || self.units.len() < n {
            return Ok(());
        }
        self.finish_writing()?;
        let mut changes = Changes::default();
        for unit in self.units.drain(..n) {
            changes.add(unit);
        }
        for (purpose, data, permanent) in more {
            let domain = if *permanent { PERMANENT_DOMAIN } else { HISTORY_DOMAIN };
            changes.insert(StorageKey::in_domain(domain, purpose).0, Some(aevor_core::storage::StorageValue::from_bytes(data.clone())));
        }
        let changes = Arc::new(changes);
        self.underway = Some(changes.clone());
        let (disk, owners_too) = (self.disk.clone(), self.owners.is_some());
        let work = move || disk.write().unwrap_or_else(PoisonError::into_inner).write_down(&changes, owners_too);
        let writer = self.writer.get_mut().unwrap_or_else(PoisonError::into_inner);
        // Without a thread it is written with the next call.
        *writer = std::thread::Builder::new().name("aevor-storage".into()).spawn(work).map_or(Writer::Nobody, Writer::Busy);
        Ok(())
    }

    fn read(&self, key: &StorageKey) -> StorageResult<Option<aevor_core::storage::StorageValue>> {
        match self.in_memory(&key.0) {
            Some(written) => Ok(written.clone()),
            None => self.disk().backend.get(key),
        }
    }

    fn write(&mut self, key: StorageKey, value: Option<aevor_core::storage::StorageValue>) -> StorageResult<()> {
        if let Some(unit) = self.units.last_mut() {
            unit.insert(key.0, value);
            return Ok(());
        }
        self.finish_writing()?;
        let mut disk = self.disk_to_write();
        match value {
            Some(value) => disk.backend.put(key, value),
            None => disk.backend.delete(&key),
        }
    }

    /// Store an account, or remove it.
    ///
    /// # Errors
    /// The backend refuses.
    pub fn put_account(&mut self, address: &Address, record: Option<&[u8]>) -> StorageResult<()> {
        self.put_accounts(vec![(*address, record.map(<[u8]>::to_vec))])
    }

    /// As [`Self::put_account`] for many; one named twice is as it was named last. Their places
    /// are worked out when they are written to disk, on all cores.
    ///
    /// # Errors
    /// The backend refuses.
    pub fn put_accounts(&mut self, records: Vec<(Address, Option<Vec<u8>>)>) -> StorageResult<()> {
        if let Some(unit) = self.units.last_mut() {
            unit.parts.push(Part::Accounts(records));
            return Ok(());
        }
        self.begin();
        self.put_accounts(records)?;
        self.commit().inspect_err(|_| self.take_back())
    }

    /// As [`Self::put_history`] for many that are not permanent.
    ///
    /// # Errors
    /// The backend refuses.
    pub fn put_histories(&mut self, entries: Vec<(Vec<u8>, Vec<u8>)>) -> StorageResult<()> {
        let place = |(purpose, data): (Vec<u8>, Vec<u8>)| {
            (StorageKey::in_domain(HISTORY_DOMAIN, &purpose), Some(aevor_core::storage::StorageValue(data)))
        };
        self.write_all(entries.into_par_iter().with_min_len(64).map(place).collect())
    }

    /// Write in the unit under way, or else as one unit of their own.
    fn write_all(&mut self, entries: Vec<(StorageKey, Option<aevor_core::storage::StorageValue>)>) -> StorageResult<()> {
        if let Some(unit) = self.units.last_mut() {
            unit.insert_many(entries.into_iter().map(|(key, value)| (key.0, value)).collect());
            return Ok(());
        }
        self.begin();
        self.write_all(entries)?;
        self.commit().inspect_err(|_| self.take_back())
    }

    /// Every stored account with its record.
    ///
    /// # Errors
    /// The backend cannot be read, or an account is damaged.
    pub fn all_accounts(&self) -> StorageResult<Vec<(Address, Vec<u8>)>> {
        self.wait();
        let stored = self.disk().backend.scan_prefix(&StorageKey::domain_tag(ACCOUNT_DOMAIN))?;
        let split = |(_, value): (StorageKey, aevor_core::storage::StorageValue)| {
            let (address, record) = value.0.split_first_chunk::<32>()?;
            Some((Address(*address), record.to_vec()))
        };
        let damaged = || StorageError::SerializationError("a stored account is damaged".into());
        stored.into_iter().map(|entry| split(entry).ok_or_else(damaged)).collect()
    }

    /// Retrieve an object by its identifier.
    ///
    /// Returns `Ok(None)` if the object does not exist.
    ///
    /// # Errors
    /// Returns an error if the backend read fails or the stored bytes cannot be deserialized.
    pub fn get(&self, id: &ObjectId) -> StorageResult<Option<ObjectRecord>> {
        let key = object_key(id);
        let value = self.read(&key)?;
        match value {
            None => Ok(None),
            Some(v) => {
                let record: ObjectRecord = bincode::deserialize(&v.0)
                    .map_err(|e| StorageError::SerializationError(
                        format!("deserialization failed for {id:?}: {e}")
                    ))?;
                Ok(Some(record))
            }
        }
    }

    /// Write an object record, creating or overwriting it.
    ///
    /// Returns the new version and content hash on success.
    ///
    /// # Errors
    /// Returns an error if serialization fails or the backend write fails.
    pub fn put(&mut self, record: &ObjectRecord) -> StorageResult<ObjectUpdateResult> {
        let id = record.metadata.id;
        let new_version = record.metadata.version;
        let new_hash = record.metadata.content_hash;
        let key = object_key(&id);
        let data = bincode::serialize(record)
            .map_err(|e| StorageError::SerializationError(
                format!("serialization failed for {id:?}: {e}")
            ))?;
        self.write_whole(key, Some(aevor_core::storage::StorageValue::from_bytes(data)))?;
        Ok(ObjectUpdateResult { id, new_version, new_hash })
    }

    /// As [`Self::put`], with what [`ObjectRecord::to_state`] gives for it.
    ///
    /// # Errors
    /// The backend refuses.
    pub fn put_stored(&mut self, id: &ObjectId, state: Vec<u8>) -> StorageResult<()> {
        self.write_whole(object_key(id), Some(aevor_core::storage::StorageValue(state)))
    }

    /// The stored form of an object, as [`ObjectRecord::to_state`] gives it.
    ///
    /// # Errors
    /// The backend cannot be read.
    pub fn stored(&self, id: &ObjectId) -> StorageResult<Option<Vec<u8>>> {
        Ok(self.read(&object_key(id))?.map(|value| value.0))
    }

    /// Delete an object from the store.
    ///
    /// Returns `Ok(())` whether or not the object existed.
    ///
    /// # Errors
    /// Returns an error if the backend delete operation fails.
    pub fn delete(&mut self, id: &ObjectId) -> StorageResult<()> {
        self.write_whole(object_key(id), None)
    }

    /// Enumerate every stored object record.
    ///
    /// Used to reconstruct the authenticated state tree on startup and for state
    /// sync. Entries that do not deserialize as an `ObjectRecord` are skipped.
    ///
    /// Scoped to `OBJECT_DOMAIN` only (p14) — this domain no longer contains
    /// engine metadata at all, so this scan reads real objects exclusively,
    /// not a fixed skip list's worth of everything-minus-known-purposes.
    ///
    /// # Errors
    /// Returns an error if the backend scan fails.
    pub fn all_records(&self) -> StorageResult<Vec<ObjectRecord>> {
        let mut records = Vec::new();
        self.wait();
        for (_key, value) in self.disk().backend.scan_prefix(&StorageKey::domain_tag(OBJECT_DOMAIN))? {
            // Leaving one out would give this node another state than the rest.
            records.push(ObjectRecord::from_state(&value.0).ok_or_else(|| {
                StorageError::SerializationError("a stored object is damaged".into())
            })?);
        }
        Ok(records)
    }

    /// Write an engine-metadata blob (p14) — durable, but never inserted
    /// into the authenticated object state tree on reload. `purpose` is any
    /// stable byte key: a reserved object id's bytes, a per-height
    /// block-hash purpose string, a per-transaction event key.
    ///
    /// # Errors
    /// Returns an error if the backend write fails.
    pub fn put_meta(&mut self, purpose: &[u8], data: &[u8]) -> StorageResult<()> {
        self.write(meta_key(purpose), Some(aevor_core::storage::StorageValue::from_bytes(data.to_vec())))
    }

    /// Force everything written so far to disk. Does nothing during a unit of work.
    ///
    /// # Errors
    /// Returns an error if the backend cannot.
    pub fn flush(&mut self) -> StorageResult<()> {
        if !self.units.is_empty() {
            return Ok(());
        }
        self.finish_writing()?;
        self.disk_to_write().backend.flush()
    }

    /// Read an engine-metadata blob written via [`Self::put_meta`].
    ///
    /// # Errors
    /// Returns an error if the backend read fails.
    pub fn get_meta(&self, purpose: &[u8]) -> StorageResult<Option<Vec<u8>>> {
        Ok(self.read(&meta_key(purpose))?.map(|v| v.0))
    }

    /// Enumerate every stored engine-metadata blob as `(key_bytes, data)`.
    ///
    /// Used by the reload path to recover height and the reserved state
    /// blobs without touching the object domain at all.
    ///
    /// # Errors
    /// Returns an error if the backend scan fails.
    pub fn all_meta_records(&self) -> StorageResult<Vec<(StorageKey, Vec<u8>)>> {
        self.wait();
        Ok(self
            .disk()
            .backend
            .scan_prefix(&StorageKey::domain_tag(META_DOMAIN))?
            .into_iter()
            .map(|(k, v)| (k, v.0))
            .collect())
    }

    /// Check whether an object exists.
    ///
    /// # Errors
    /// Returns an error if the backend read fails.
    pub fn exists(&self, id: &ObjectId) -> StorageResult<bool> {
        let key = object_key(id);
        Ok(self.read(&key)?.is_some())
    }
}

impl Drop for ObjectStore {
    /// Whoever closes the store finds all of it on disk.
    fn drop(&mut self) {
        if let Err(error) = self.finish_writing() {
            tracing::error!(%error, "the last changes are not on disk; the next start finds what was written before, whole");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aevor_core::primitives::{Address, Hash256, ObjectId};
    use aevor_core::privacy::PrivacyLevel;

    fn make_record(id_byte: u8) -> ObjectRecord {
        ObjectRecord::new(ObjectId(Hash256([id_byte; 32])), Address([id_byte; 32]), vec![id_byte; 64]).changed(|_| {})
    }

    /// A slow disk that refuses when it is told to.
    struct Moody {
        inner: crate::backend::MemoryBackend,
        refuses: Arc<std::sync::atomic::AtomicBool>,
        written: Arc<Mutex<Vec<usize>>>,
    }

    impl crate::backend::StorageBackend for Moody {
        fn get(&self, key: &StorageKey) -> StorageResult<Option<aevor_core::storage::StorageValue>> {
            self.inner.get(key)
        }
        fn put(&mut self, key: StorageKey, value: aevor_core::storage::StorageValue) -> StorageResult<()> {
            self.inner.put(key, value)
        }
        fn delete(&mut self, key: &StorageKey) -> StorageResult<()> {
            self.inner.delete(key)
        }
        fn write_batch(&mut self, changes: Vec<(StorageKey, Option<aevor_core::storage::StorageValue>)>) -> StorageResult<()> {
            std::thread::sleep(std::time::Duration::from_millis(30));
            if self.refuses.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(StorageError::BackendError("full".into()));
            }
            self.written.lock().unwrap().push(changes.len());
            self.inner.write_batch(changes)
        }
        fn flush(&mut self) -> StorageResult<()> {
            self.inner.flush()
        }
        fn scan(&self) -> StorageResult<Vec<(StorageKey, aevor_core::storage::StorageValue)>> {
            self.inner.scan()
        }
    }

    /// What goes to disk in the background is read all the while, goes there in order, and is
    /// not lost when the disk refuses.
    #[test]
    fn writing_in_the_background_loses_nothing_even_when_the_disk_refuses() {
        use std::sync::atomic::Ordering::SeqCst;
        let (refuses, written) = (Arc::new(std::sync::atomic::AtomicBool::new(false)), Arc::new(Mutex::new(Vec::new())));
        let moody = Moody { inner: crate::backend::MemoryBackend::new(), refuses: refuses.clone(), written: written.clone() };
        let mut store = ObjectStore::new(Box::new(moody));
        store.index_owners(&[]);
        let seen = |store: &ObjectStore, name: &[u8]| store.get_meta(name).unwrap().map(|bytes| bytes[0]);
        let mine = |store: &ObjectStore, n: u8| store.owned_by(&Address([n; 32]), None, 9).len();
        // Three checkpoints within each other, as when they are open.
        for n in 1..=3u8 {
            store.begin();
            store.put_meta(b"last", &[n]).unwrap();
            store.put_meta(&[n], &[n]).unwrap();
            store.put(&make_record(n)).unwrap();
        }
        store.commit_oldest(1, &[(b"story".to_vec(), vec![1], false)]).unwrap();
        assert!(written.lock().unwrap().is_empty(), "it is still being written");
        assert_eq!((seen(&store, &[1]), seen(&store, b"last"), mine(&store, 1), mine(&store, 3)), (Some(1), Some(3), 1, 1));
        assert_eq!(store.get_history(b"story", false).unwrap(), Some(vec![1]));
        // The second waits for the first, and the disk refuses it.
        refuses.store(false, SeqCst);
        store.commit_oldest(1, &[]).unwrap();
        assert_eq!(written.lock().unwrap().len(), 1, "the first is there before the second begins");
        refuses.store(true, SeqCst);
        store.wait();
        // Whether it was caught or not: with the next one it shows.
        let third = store.commit_oldest(1, &[]);
        if third.is_err() {
            assert_eq!(store.units.len(), 1, "the third is not taken over");
        } else {
            store.wait();
            assert!(store.finish_writing().is_err());
        }
        for n in 1..=3 {
            assert_eq!((seen(&store, &[n]), mine(&store, n)), (Some(n), 1), "all of it is still read");
        }
        assert_eq!(seen(&store, b"last"), Some(3));
        refuses.store(false, SeqCst);
        store.finish_writing().unwrap();
        if !store.units.is_empty() {
            store.commit_oldest(1, &[]).unwrap();
        }
        store.flush().unwrap();
        assert!(store.underway.is_none() && store.units.is_empty());
        for n in 1..=3 {
            assert_eq!(store.disk().backend.get(&meta_key(&[n])).unwrap().unwrap().0, [n]);
            assert_eq!(mine(&store, n), 1);
        }
        assert_eq!(store.disk().backend.get(&meta_key(b"last")).unwrap().unwrap().0, [3]);
        assert_eq!(store.all_records().unwrap().len(), 3);
        // Something by itself comes after all that.
        store.put_meta(b"last", &[4]).unwrap();
        assert_eq!(store.disk().backend.get(&meta_key(b"last")).unwrap().unwrap().0, [4]);
    }

    /// Units of work with single and many writes, put together in any way, hold what a plain
    /// table would.
    #[test]
    fn what_units_hold_is_what_was_written_last() {
        type Table = std::collections::BTreeMap<Vec<u8>, Written>;
        let mut seed = 5u64;
        let mut roll = |sides: u64| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) % sides
        };
        for _ in 0..200 {
            let mut units = vec![(Changes::default(), Table::new())];
            for _ in 0..12 {
                let mut entry = || {
                    let value = (roll(5) > 0).then(|| aevor_core::storage::StorageValue(roll(1_000).to_le_bytes().to_vec()));
                    (roll(700).to_le_bytes().to_vec(), value)
                };
                let some: Vec<_> = (0..300).map(|_| entry()).collect();
                let what = roll(5);
                let (unit, table) = units.last_mut().unwrap();
                match what {
                    0 => units.push((Changes::default(), Table::new())),
                    1 | 2 => {
                        table.extend(some.clone());
                        unit.insert_many(some);
                    }
                    3 => {
                        for (key, value) in some.into_iter().take(40) {
                            table.insert(key.clone(), value.clone());
                            unit.insert(key, value);
                        }
                    }
                    _ if units.len() > 1 => {
                        let (inner, theirs) = units.pop().unwrap();
                        let (outer, table) = units.last_mut().unwrap();
                        outer.add(inner);
                        table.extend(theirs);
                    }
                    _ => {}
                }
            }
            for (unit, table) in &units {
                let held: Vec<_> = unit.iter().collect();
                assert_eq!(held.len(), table.len(), "every key once");
                assert_eq!(held.into_iter().map(|(k, v)| (k.clone(), v.clone())).collect::<Table>(), *table);
                assert!((0..700u64).all(|key| unit.get(&key.to_le_bytes()) == table.get(&key.to_le_bytes().to_vec())));
            }
        }
    }

    #[test]
    fn units_of_work_are_kept_whole_or_not_at_all() {
        let mut store = ObjectStore::new(Box::new(crate::backend::MemoryBackend::new()));
        let get = |store: &ObjectStore, name: &[u8]| store.get_meta(name).unwrap();
        let (alice, bob) = (Address([1; 32]), Address([2; 32]));
        store.put_meta(b"kept", b"1").unwrap();
        store.put_account(&bob, Some(b"bob")).unwrap();
        store.begin();
        store.put_meta(b"kept", b"2").unwrap();
        store.put_account(&alice, Some(b"alice")).unwrap();
        store.put_account(&bob, None).unwrap();
        store.begin();
        store.put_meta(b"inner", b"3").unwrap();
        store.take_back();
        assert_eq!((get(&store, b"kept"), get(&store, b"inner")), (Some(b"2".to_vec()), None));
        store.begin();
        store.put_meta(b"inner", b"4").unwrap();
        store.commit().unwrap();
        // Nothing is stored before the outermost ends.
        assert_eq!(store.all_accounts().unwrap(), [(bob, b"bob".to_vec())]);
        assert_eq!(store.disk().backend.get(&meta_key(b"kept")).unwrap().unwrap().0, b"1");
        store.commit().unwrap();
        assert_eq!(store.all_accounts().unwrap(), [(alice, b"alice".to_vec())]);
        assert_eq!((get(&store, b"kept"), get(&store, b"inner")), (Some(b"2".to_vec()), Some(b"4".to_vec())));
        store.begin();
        store.put_account(&alice, None).unwrap();
        store.take_back();
        assert_eq!(store.all_accounts().unwrap().len(), 1);
    }

    #[test]
    fn put_then_get_returns_record() {
        let backend = Box::new(crate::backend::MemoryBackend::new());
        let mut store = ObjectStore::new(backend);
        let record = make_record(1);
        let id = record.metadata.id;
        store.put(&record.clone()).unwrap();
        let fetched = store.get(&id).unwrap().unwrap();
        assert_eq!(fetched.metadata.id, id);
    }

    #[test]
    fn get_nonexistent_returns_none() {
        let backend = Box::new(crate::backend::MemoryBackend::new());
        let store = ObjectStore::new(backend);
        let id = ObjectId(Hash256([9u8; 32]));
        assert!(store.get(&id).unwrap().is_none());
    }

    #[test]
    fn exists_false_before_put() {
        let backend = Box::new(crate::backend::MemoryBackend::new());
        let store = ObjectStore::new(backend);
        let id = ObjectId(Hash256([5u8; 32]));
        assert!(!store.exists(&id).unwrap());
    }

    #[test]
    fn exists_true_after_put() {
        let backend = Box::new(crate::backend::MemoryBackend::new());
        let mut store = ObjectStore::new(backend);
        let record = make_record(2);
        let id = record.metadata.id;
        store.put(&record).unwrap();
        assert!(store.exists(&id).unwrap());
    }

    #[test]
    fn delete_removes_object() {
        let backend = Box::new(crate::backend::MemoryBackend::new());
        let mut store = ObjectStore::new(backend);
        let record = make_record(3);
        let id = record.metadata.id;
        store.put(&record).unwrap();
        store.delete(&id).unwrap();
        assert!(store.get(&id).unwrap().is_none());
    }

    #[test]
    fn put_returns_correct_version_and_hash() {
        let backend = Box::new(crate::backend::MemoryBackend::new());
        let mut store = ObjectStore::new(backend);
        let record = make_record(3);
        let expected_version = record.metadata.version;
        let expected_hash = record.metadata.content_hash;
        let result = store.put(&record).unwrap();
        assert_eq!(result.new_version, expected_version);
        assert_eq!(result.new_hash, expected_hash);
    }

    #[test]
    fn the_fingerprint_covers_everything_but_id_and_version() {
        let base = make_record(1);
        assert!(base.is_sealed());
        let changes: [fn(&mut ObjectRecord); 7] = [
            |r| r.metadata.owner = Address([9; 32]),
            |r| r.metadata.maker = Some(Address([9; 32])),
            |r| r.metadata.kind = 9,
            |r| r.metadata.locked = true,
            |r| r.metadata.deleted = true,
            |r| r.metadata.privacy_level = PrivacyLevel::Private,
            |r| r.data.push(0),
        ];
        for change in changes {
            let other = base.clone().changed(change);
            assert_ne!(other.metadata.content_hash, base.metadata.content_hash);
            assert_eq!(other.metadata.version, base.metadata.version + 1);
        }
        assert_eq!(base.clone().changed(|_| {}).metadata.content_hash, base.metadata.content_hash);
        assert_eq!(ObjectRecord::from_state(&base.to_state()), Some(base.clone()));
        let mut forged = base;
        forged.metadata.owner = Address([9; 32]);
        assert_eq!(ObjectRecord::from_state(&forged.to_state()), None);
    }

    #[test]
    fn a_damaged_object_is_reported_and_not_left_out() {
        let mut store = ObjectStore::new(Box::new(crate::backend::MemoryBackend::new()));
        store.put(&make_record(1)).unwrap();
        assert_eq!(store.all_records().unwrap().len(), 1);
        store.write(object_key(&ObjectId(Hash256([2; 32]))), Some(aevor_core::storage::StorageValue(vec![1, 2]))).unwrap();
        assert!(store.all_records().is_err());
    }

    /// A store on disk with its history beside it.
    fn on_disk(folder: &std::path::Path) -> ObjectStore {
        let path = folder.join("state.log");
        let log = crate::backend::LogBackend::open(crate::backend::BackendConfig { path, ..Default::default() }).unwrap();
        let mut store = ObjectStore::new(Box::new(log));
        store.keep_history_in(folder.join("history"), None).unwrap();
        store
    }

    #[test]
    fn history_and_state_are_stored_together_or_not_at_all() {
        let folder = std::env::temp_dir().join(format!("aevor-together-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let height = |store: &mut ObjectStore, n: u8| {
            store.begin();
            store.put_meta(b"height", &[n]).unwrap();
            store.put_history(&[b'b', n], &[n; 9], false).unwrap();
            store.put_history(&[b'h', n], &[n; 32], true).unwrap();
            assert_eq!(store.get_history(&[b'b', n], false).unwrap(), Some(vec![n; 9]), "seen within the unit");
            store.commit().unwrap();
        };
        let mut store = on_disk(&folder);
        height(&mut store, 1);
        // Taken back, nothing remains.
        store.begin();
        store.put_history(b"never", b"1", false).unwrap();
        store.take_back();
        assert_eq!(store.get_history(b"never", false).unwrap(), None);
        drop(store);

        // The machine stops when the history of height 2 is on disk and its state is not.
        let before = std::fs::read(folder.join("state.log")).unwrap();
        height(&mut on_disk(&folder), 2);
        std::fs::write(folder.join("state.log"), before).unwrap();
        let mut store = on_disk(&folder);
        assert_eq!(store.get_meta(b"height").unwrap(), Some(vec![1]));
        assert_eq!(store.get_history(&[b'b', 1], false).unwrap(), Some(vec![1; 9]));
        assert_eq!(store.get_history(&[b'b', 2], false).unwrap(), None, "nobody has seen it");
        assert_eq!(store.get_history(&[b'h', 1], false).unwrap(), None, "two kinds");
        height(&mut store, 2);
        drop(store);
        let store = on_disk(&folder);
        assert_eq!(store.get_history(&[b'h', 2], true).unwrap(), Some(vec![2; 32]));
        drop(store);
        // State without its history does not start.
        std::fs::remove_dir_all(folder.join("history")).unwrap();
        let path = folder.join("state.log");
        let log = crate::backend::LogBackend::open(crate::backend::BackendConfig { path, ..Default::default() }).unwrap();
        assert!(ObjectStore::new(Box::new(log)).keep_history_in(folder.join("history"), None).is_err());
    }

    #[test]
    fn who_owns_what_follows_units_under_way_and_forgets_those_taken_back() {
        let mut store = ObjectStore::new(Box::new(crate::backend::MemoryBackend::new()));
        let (id, who) = (|n: u8| ObjectId(Hash256([n; 32])), |n: u8| Address([n; 32]));
        store.put(&ObjectRecord::new(id(1), who(1), vec![1])).unwrap();
        let records = store.all_records().unwrap();
        store.index_owners(&records);
        store.put(&ObjectRecord::new(id(2), who(1), vec![2])).unwrap();
        assert_eq!(store.owned_by(&who(1), None, 9), [id(1), id(2)]);
        let handed_over = store.get(&id(1)).unwrap().unwrap().changed(|r| r.metadata.owner = who(2));
        store.begin();
        store.put(&handed_over).unwrap();
        store.delete(&id(2)).unwrap();
        assert_eq!((store.owned_by(&who(1), None, 9), store.owned_by(&who(2), None, 9)), (vec![], vec![id(1)]));
        store.take_back();
        assert_eq!(store.owned_by(&who(1), None, 9), [id(1), id(2)]);
        store.put(&handed_over).unwrap();
        // Deleted objects stay, as nobody's.
        let deleted = store.get(&id(2)).unwrap().unwrap().changed(|r| r.metadata.deleted = true);
        store.put(&deleted).unwrap();
        assert_eq!((store.owned_by(&who(1), None, 9), store.owned_by(&who(2), None, 9)), (vec![], vec![id(1)]));
    }

    /// Checkpoints lie on top of each other. The oldest goes to disk while the others stay
    /// open and can still be taken back.
    #[test]
    fn the_oldest_unit_goes_to_disk_by_itself() {
        let folder = std::env::temp_dir().join(format!("aevor-oldest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let id = |n: u8| ObjectId(Hash256([n; 32]));
        let of = |n: u8, data: u8| ObjectRecord::new(id(n), Address([1; 32]), vec![data]);
        let data = |store: &ObjectStore, n: u8| store.get(&id(n)).unwrap().map(|record| record.data[0]);
        let mut store = on_disk(&folder);
        store.begin();
        store.put(&of(1, 1)).unwrap();
        store.begin();
        store.put(&of(1, 2)).unwrap();
        store.put(&of(2, 2)).unwrap();
        store.commit_oldest(1, &[(b"first".to_vec(), vec![9], true)]).unwrap();
        assert_eq!((data(&store, 1), data(&store, 2)), (Some(2), Some(2)), "the newer one still shows");
        store.take_back();
        assert_eq!((data(&store, 1), data(&store, 2)), (Some(1), None));
        drop(store);
        let store = on_disk(&folder);
        assert_eq!((data(&store, 1), data(&store, 2)), (Some(1), None));
        assert_eq!(store.get_history(b"first", true).unwrap(), Some(vec![9]));
        // Several together: the newest of them counts.
        let mut store = store;
        for n in 3..=5 {
            store.begin();
            store.put(&of(1, n)).unwrap();
        }
        store.commit_oldest(2, &[]).unwrap();
        assert_eq!(data(&store, 1), Some(5));
        store.take_back();
        assert_eq!(data(&store, 1), Some(4));
        let _ = std::fs::remove_dir_all(&folder);
    }
}
