//! Object store: CRUD operations for blockchain objects.
//!
//! Keyed under domain `b"object"` in the storage backend.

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
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ObjectMetadata {
    /// Unique object identifier.
    pub id: ObjectId,
    /// Current owner of this object.
    pub owner: Address,
    /// Privacy level controlling visibility.
    pub privacy_level: PrivacyLevel,
    /// Monotonically increasing version counter.
    pub version: u64,
    /// BLAKE3 hash of the object content.
    pub content_hash: Hash256,
    /// Size of the serialized object data in bytes.
    pub size_bytes: usize,
}

/// A full object record including its data.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ObjectRecord {
    /// Metadata about the object.
    pub metadata: ObjectMetadata,
    /// Raw object data (may be encrypted for private objects).
    pub data: Vec<u8>,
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

/// Key-value object store backed by the configured `StorageBackend`.
pub struct ObjectStore {
    backend: Box<dyn crate::backend::StorageBackend>,
    /// Writes made during a trial, held in memory and never stored.
    trial: Option<std::collections::HashMap<Vec<u8>, Option<aevor_core::storage::StorageValue>>>,
}

impl ObjectStore {
    /// Create a new object store using the given backend.
    pub fn new(backend: Box<dyn crate::backend::StorageBackend>) -> Self {
        Self { backend, trial: None }
    }

    /// Start a trial: later reads see later writes, but nothing reaches the
    /// backend until [`Self::end_trial`] discards them. Scans ignore trial
    /// writes.
    pub fn begin_trial(&mut self) {
        self.trial = Some(std::collections::HashMap::new());
    }

    /// Discard every write made since [`Self::begin_trial`].
    pub fn end_trial(&mut self) {
        self.trial = None;
    }

    fn read(&self, key: &StorageKey) -> StorageResult<Option<aevor_core::storage::StorageValue>> {
        match self.trial.as_ref().and_then(|t| t.get(&key.0)) {
            Some(written) => Ok(written.clone()),
            None => self.backend.get(key),
        }
    }

    fn write(&mut self, key: StorageKey, value: aevor_core::storage::StorageValue) -> StorageResult<()> {
        match &mut self.trial {
            Some(trial) => {
                trial.insert(key.0, Some(value));
                Ok(())
            }
            None => self.backend.put(key, value),
        }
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
        self.write(key, aevor_core::storage::StorageValue::from_bytes(data))?;
        Ok(ObjectUpdateResult { id, new_version, new_hash })
    }

    /// Delete an object from the store.
    ///
    /// Returns `Ok(())` whether or not the object existed.
    ///
    /// # Errors
    /// Returns an error if the backend delete operation fails.
    pub fn delete(&mut self, id: &ObjectId) -> StorageResult<()> {
        let key = object_key(id);
        match &mut self.trial {
            Some(trial) => {
                trial.insert(key.0, None);
                Ok(())
            }
            None => self.backend.delete(&key),
        }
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
        for (_key, value) in self.backend.scan_prefix(&StorageKey::domain_tag(OBJECT_DOMAIN))? {
            if let Ok(record) = bincode::deserialize::<ObjectRecord>(&value.0) {
                records.push(record);
            }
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
        self.write(meta_key(purpose), aevor_core::storage::StorageValue::from_bytes(data.to_vec()))
    }

    /// Force everything written so far to disk. Does nothing during a trial.
    ///
    /// # Errors
    /// Returns an error if the backend cannot.
    pub fn flush(&mut self) -> StorageResult<()> {
        if self.trial.is_some() {
            return Ok(());
        }
        self.backend.flush()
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
        Ok(self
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

#[cfg(test)]
mod tests {
    use super::*;
    use aevor_core::primitives::{Address, Hash256, ObjectId};
    use aevor_core::privacy::PrivacyLevel;

    fn make_record(id_byte: u8) -> ObjectRecord {
        ObjectRecord {
            metadata: ObjectMetadata {
                id: ObjectId(Hash256([id_byte; 32])),
                owner: Address([id_byte; 32]),
                privacy_level: PrivacyLevel::Public,
                version: 1,
                content_hash: Hash256([id_byte; 32]),
                size_bytes: 64,
            },
            data: vec![id_byte; 64],
        }
    }

    #[test]
    fn a_trial_is_read_back_and_then_discarded() {
        let mut store = ObjectStore::new(Box::new(crate::backend::MemoryBackend::new()));
        store.put_meta(b"kept", b"1").unwrap();
        store.begin_trial();
        store.put_meta(b"kept", b"2").unwrap();
        store.put_meta(b"new", b"3").unwrap();
        assert_eq!(store.get_meta(b"kept").unwrap(), Some(b"2".to_vec()));
        store.end_trial();
        assert_eq!(store.get_meta(b"kept").unwrap(), Some(b"1".to_vec()));
        assert_eq!(store.get_meta(b"new").unwrap(), None);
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
}