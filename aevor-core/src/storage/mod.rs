//! # Storage Types
//!
//! Core type definitions for AEVOR's blockchain state storage:
//! Merkle proofs, state roots, versioned state, encrypted state,
//! and storage key/value primitives.

use serde::{Deserialize, Serialize};
use crate::primitives::Hash256;

// ============================================================
// STORAGE KEY / VALUE
// ============================================================

/// A storage key — identifies a specific slot in the state trie.
///
/// Keys are hashed before storage to prevent information leakage about
/// the key structure and to ensure uniform distribution.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct StorageKey(pub Vec<u8>);

impl StorageKey {
    /// Create from raw bytes.
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Create by hashing a domain-separated value.
    pub fn from_hash(domain: &[u8], key: &[u8]) -> Self {
        let mut input = Vec::with_capacity(domain.len() + 1 + key.len());
        input.extend_from_slice(domain);
        input.push(b':');
        input.extend_from_slice(key);
        Self(blake3::hash(&input).as_bytes().to_vec())
    }

    /// Create a **domain-prefixed** key (p14): a 4-byte tag derived from
    /// `domain`, followed by the same domain-separated hash [`Self::from_hash`]
    /// produces.
    ///
    /// With every key an unstructured hash (as `from_hash` alone produces), a
    /// store has exactly one flat namespace, and enumerating *any* subset
    /// means deserializing *all* of it. That caused two real problems:
    /// correctness (per-instance ids — one block-hash object per height, one
    /// event object per transaction — can never appear in a fixed skip list
    /// known in advance, so they were reloaded into the authenticated state
    /// tree having never been in it, and the root diverged across restart)
    /// and scaling (startup deserialized every record ever written, growing
    /// linearly with total chain history).
    ///
    /// The tag is `blake3(domain)[..4]` rather than the raw domain bytes so
    /// every key stays fixed-width — a variable-length prefix would make
    /// `object` and `objectx` ambiguous under prefix matching.
    pub fn in_domain(domain: &[u8], key: &[u8]) -> Self {
        let mut out = Vec::with_capacity(4 + 32);
        out.extend_from_slice(&Self::domain_tag(domain));
        out.extend_from_slice(Self::from_hash(domain, key).as_bytes());
        Self(out)
    }

    /// The 4-byte prefix every [`Self::in_domain`] key in `domain` starts
    /// with — what [`crate::storage`]'s prefix-scan callers filter on.
    #[must_use]
    pub fn domain_tag(domain: &[u8]) -> [u8; 4] {
        let h = blake3::hash(domain);
        let b = h.as_bytes();
        [b[0], b[1], b[2], b[3]]
    }

    /// View raw bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the key is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<Hash256> for StorageKey {
    fn from(h: Hash256) -> Self {
        Self(h.0.to_vec())
    }
}

impl std::fmt::Display for StorageKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", hex::encode(&self.0))
    }
}

/// A storage value — arbitrary bytes stored at a `StorageKey`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct StorageValue(pub Vec<u8>);

impl StorageValue {
    /// Empty (deleted) value.
    pub const EMPTY: Self = Self(Vec::new());

    /// Create from raw bytes.
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// View raw bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Returns `true` if the value is empty (represents deletion).
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }
}

// ============================================================
// MERKLE TREE TYPES
// ============================================================

/// Root of a cryptographic Merkle state tree.
///
/// The state root summarizes the entire blockchain state at a point in time.
/// Any change to any stored value produces a different root, providing a
/// compact cryptographic commitment to the complete state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default)]
pub struct MerkleRoot(pub Hash256);

impl MerkleRoot {
    /// The empty Merkle tree root.
    pub const EMPTY: Self = Self(Hash256::ZERO);

    /// Create from a hash value.
    pub fn from_hash(h: Hash256) -> Self {
        Self(h)
    }

    /// Inner hash value.
    pub fn as_hash(&self) -> &Hash256 {
        &self.0
    }

    /// Returns `true` if this is the empty tree root.
    pub fn is_empty(&self) -> bool {
        self.0.is_zero()
    }
}

impl std::fmt::Display for MerkleRoot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Alias for `MerkleRoot` used specifically for state trees.
pub type StateRoot = MerkleRoot;

/// The two halves of the state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StateArea {
    /// Objects, contracts and what they store.
    Objects,
    /// Accounts and the settings of the network.
    Accounts,
}

/// Proof that a key holds a value, or that it holds nothing, under a state root.
///
/// Each half of the state is a tree in which a key's bits say whether to go left
/// or right. Branches with a single entry below them are left out, so a path is
/// about as long as the number of entries has bits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleProof {
    /// The key asked for, 32 bytes: see [`object_state_key`] and its siblings.
    pub key: StorageKey,
    /// What it holds; empty if it holds nothing.
    pub value: StorageValue,
    /// Whether it holds something.
    pub is_inclusion: bool,
    /// The hashes beside the path, from the bottom up.
    pub siblings: Vec<Hash256>,
    /// For a key that holds nothing: the entry (key and hash of its value) found
    /// in its place, if there is one.
    pub instead: Option<(Hash256, Hash256)>,
    /// The half of the state the key belongs to.
    pub area: StateArea,
    /// The root of the other half.
    pub other_area: Hash256,
    /// The root this proof leads to.
    pub root: MerkleRoot,
}

impl MerkleProof {
    /// Whether the proof leads to the root it names itself. That root has to be
    /// known from elsewhere: see [`Self::verify_against`].
    #[must_use]
    pub fn verify(&self) -> bool {
        let Some(half) = self.root_of_area() else { return false };
        let root = match self.area {
            StateArea::Objects => state_root_hash(&half, &self.other_area),
            StateArea::Accounts => state_root_hash(&self.other_area, &half),
        };
        root == self.root.0
    }

    /// The root of its half of the state this proof leads to; `None` if it does not
    /// hold together. A lane signs the root of the objects half.
    #[must_use]
    pub fn root_of_area(&self) -> Option<Hash256> {
        let key = <[u8; 32]>::try_from(self.key.0.as_slice()).ok()?;
        if self.siblings.len() > 256 {
            return None;
        }
        let bottom = match (self.is_inclusion, self.instead) {
            (true, None) => state_leaf_hash(&key, &state_value_hash(&self.value.0)),
            (false, None) if self.value.0.is_empty() => Hash256::ZERO,
            // Another entry at this place shows that ours is not there, if ours
            // would have to be at this very place.
            (false, Some((other, value))) if self.value.0.is_empty() => {
                let same_way = (0..self.siblings.len()).all(|d| key_bit(&key, d) == key_bit(&other.0, d));
                if other.0 == key || !same_way {
                    return None;
                }
                state_leaf_hash(&other.0, &value)
            }
            _ => return None,
        };
        Some(self.siblings.iter().rev().enumerate().rev().fold(bottom, |below, (depth, sibling)| {
            if key_bit(&key, depth) {
                state_branch_hash(sibling, &below)
            } else {
                state_branch_hash(&below, sibling)
            }
        }))
    }

    /// Whether this proves what `key` holds under `trusted_root`: `value`, or
    /// nothing.
    ///
    /// Everything it checks against must come from the caller. [`Self::verify`]
    /// alone only shows that the proof agrees with the root it brings along.
    #[must_use]
    pub fn verify_against(&self, trusted_root: &Hash256, area: StateArea, key: &StorageKey, value: Option<&[u8]>) -> bool {
        self.root.0 == *trusted_root
            && self.area == area
            && self.key == *key
            && self.is_inclusion == value.is_some()
            && value.is_none_or(|value| self.value.0 == value)
            && self.verify()
    }

    /// Returns `true` if this is a proof of presence (not absence).
    #[must_use]
    pub fn is_inclusion_proof(&self) -> bool {
        self.is_inclusion
    }
}

/// The bit of `key` that decides the way at `depth`.
#[must_use]
pub fn key_bit(key: &[u8; 32], depth: usize) -> bool {
    key[depth / 8] >> (7 - depth % 8) & 1 == 1
}

/// Hash of a value, as it stands in its entry.
#[must_use]
pub fn state_value_hash(value: &[u8]) -> Hash256 {
    Hash256(*blake3::hash(value).as_bytes())
}

/// Hash of an entry: `BLAKE3(0x00 ‖ key ‖ value hash)`.
#[must_use]
pub fn state_leaf_hash(key: &[u8; 32], value_hash: &Hash256) -> Hash256 {
    state_hash(0, key, &value_hash.0)
}

/// Hash of a branch: `BLAKE3(0x01 ‖ left ‖ right)`; an empty side is zeros.
#[must_use]
pub fn state_branch_hash(left: &Hash256, right: &Hash256) -> Hash256 {
    state_hash(1, &left.0, &right.0)
}

/// The root over both halves of the state.
#[must_use]
pub fn state_root_hash(objects: &Hash256, accounts: &Hash256) -> Hash256 {
    state_hash(2, &objects.0, &accounts.0)
}

fn state_hash(kind: u8, a: &[u8; 32], b: &[u8; 32]) -> Hash256 {
    let mut input = [kind; 65];
    input[1..33].copy_from_slice(a);
    input[33..].copy_from_slice(b);
    Hash256(*blake3::hash(&input).as_bytes())
}

/// Where an object stands. The first two bytes are its partition.
#[must_use]
pub fn object_state_key(id: &crate::primitives::ObjectId) -> StorageKey {
    partitioned_key(b"aevor-state-object", &id.0 .0)
}

/// Where an account stands. The first two bytes are its partition.
#[must_use]
pub fn account_state_key(address: &crate::primitives::Address) -> StorageKey {
    partitioned_key(b"aevor-state-account", &address.0)
}

/// Where a setting of the network stands.
#[must_use]
pub fn setting_state_key(name: &str) -> StorageKey {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"aevor-state-setting");
    hasher.update(name.as_bytes());
    StorageKey(hasher.finalize().as_bytes().to_vec())
}

fn partitioned_key(domain: &[u8], id: &[u8; 32]) -> StorageKey {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(id);
    let mut key = hasher.finalize().as_bytes().to_vec();
    key[..2].copy_from_slice(&id[..2]);
    StorageKey(key)
}

// ============================================================
// VERSIONED STATE
// ============================================================

/// A snapshot of state at a specific version.
///
/// Supports multi-version concurrency control (MVCC) for parallel
/// transaction execution in the Dual-DAG architecture.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionedState {
    /// Version number — monotonically increasing.
    pub version: u64,
    /// State root at this version.
    pub root: StateRoot,
    /// Block height this version corresponds to.
    pub block_height: crate::primitives::BlockHeight,
    /// Consensus round this version was committed in.
    pub consensus_round: u64,
    /// Number of objects in this state version.
    pub object_count: u64,
}

impl VersionedState {
    /// Create the genesis state.
    pub fn genesis() -> Self {
        Self {
            version: 0,
            root: StateRoot::EMPTY,
            block_height: crate::primitives::BlockHeight::GENESIS,
            consensus_round: 0,
            object_count: 0,
        }
    }

    /// Create a new state version by incrementing.
    #[must_use]
    pub fn advance(&self, new_root: StateRoot, block_height: crate::primitives::BlockHeight, round: u64) -> Self {
        Self {
            version: self.version + 1,
            root: new_root,
            block_height,
            consensus_round: round,
            object_count: self.object_count, // Updated separately
        }
    }
}

// ============================================================
// ENCRYPTED STATE
// ============================================================

/// State for a private object — stored encrypted with TEE-managed keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedState {
    /// The encrypted object data.
    pub ciphertext: Vec<u8>,
    /// Authentication tag for the encryption (ChaCha20-Poly1305).
    pub auth_tag: [u8; 16],
    /// Nonce used during encryption.
    pub nonce: [u8; 12],
    /// Reference to the TEE-managed encryption key.
    pub key_reference: EncryptionKeyReference,
    /// Hash of the plaintext for integrity verification inside TEE.
    pub plaintext_hash: Hash256,
}

/// A reference to an encryption key managed within a TEE.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EncryptionKeyReference {
    /// TEE platform that manages this key.
    pub platform: crate::tee::TeePlatform,
    /// Key identifier within the TEE key store.
    pub key_id: Hash256,
    /// Key version (for key rotation support).
    pub key_version: u32,
}

// ============================================================
// STORAGE COMMITMENT
// ============================================================

/// A cryptographic commitment to a storage operation batch.
///
/// Provides mathematical proof that a set of state changes was applied
/// atomically and correctly, supporting the uncorrupted frontier guarantee.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageCommitment {
    /// Previous state root (before this batch).
    pub prev_root: StateRoot,
    /// New state root (after this batch).
    pub new_root: StateRoot,
    /// Hash of the set of changes in this commitment.
    pub changes_hash: Hash256,
    /// Number of objects written.
    pub write_count: u64,
    /// Number of objects deleted.
    pub delete_count: u64,
}

impl StorageCommitment {
    /// Returns `true` if the state root actually changed.
    pub fn changed(&self) -> bool {
        self.prev_root != self.new_root
    }
}

// ============================================================
// TESTS
// ============================================================

/// An account as it is stored and as the state root covers it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountRecord {
    /// Spendable money.
    pub balance: crate::primitives::Amount,
    /// Bonded stake.
    pub stake: crate::primitives::Amount,
    /// The part of the stake that backs other validators, by validator. The rest
    /// is the account's own.
    pub delegated: Vec<(crate::primitives::Address, crate::primitives::Amount)>,
    /// The last version of it that a signature has used; none yet: nothing.
    pub nonce: Option<u64>,
    /// Stake on its way back: amount and the height at which it is free.
    pub unbonding: Vec<(crate::primitives::Amount, u64)>,
    /// The version of a subnet's rules it has committed to, and the last height that
    /// holds for.
    pub commitment: Option<(u64, u64)>,
    /// Calls that wait at this partition. Only in the record that stands for a partition,
    /// whose address is its two bytes and then zeros; so is the next.
    pub waiting: Vec<WaitingCall>,
    /// Objects of this partition that are away in a side lane.
    pub lent: Vec<Loan>,
    /// The lane it is locked in, with its money and its stake (`29` §1.4).
    pub lane: crate::primitives::LaneId,
}

/// An object lent to a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Loan {
    pub object: crate::primitives::ObjectId,
    /// The hash of the transaction.
    pub to: crate::primitives::Hash256,
    /// The chain's time at which it went away.
    pub since: u64,
}

/// A call that waits for something that is away in a side lane.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaitingCall {
    pub tx: crate::transaction::SignedTransaction,
    /// What it pays for each unit of gas, fixed when it was entered.
    pub price: u64,
    /// The money taken from its sender for the gas it may still use.
    pub set_aside: crate::primitives::Amount,
    /// What its sender had when it was entered. That is what the program sees.
    pub balance: crate::primitives::Amount,
    /// The chain's time at which it was entered.
    pub since: u64,
    /// The validator that entered it. It earns the gas.
    pub by: crate::primitives::Address,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_key_from_hash_is_deterministic() {
        let h = Hash256([1u8; 32]);
        let k1 = StorageKey::from(h);
        let k2 = StorageKey::from(h);
        assert_eq!(k1, k2);
    }

    #[test]
    fn storage_key_domain_separation_produces_different_keys() {
        let key = b"my_key";
        let k1 = StorageKey::from_hash(b"domain_a", key);
        let k2 = StorageKey::from_hash(b"domain_b", key);
        assert_ne!(k1, k2);
    }

    #[test]
    fn merkle_root_empty_is_zero() {
        assert!(MerkleRoot::EMPTY.is_empty());
    }

    #[test]
    fn merkle_proof_empty_siblings_fails_verification() {
        let proof = MerkleProof {
            key: StorageKey::from_bytes(vec![1]),
            value: StorageValue::from_bytes(vec![2]),
            siblings: vec![], // Empty — invalid
            root: MerkleRoot::EMPTY,
            is_inclusion: true,
            instead: None,
            area: StateArea::Objects,
            other_area: Hash256::ZERO,
        };
        assert!(!proof.verify());
    }

    #[test]
    fn versioned_state_genesis_version_is_zero() {
        let state = VersionedState::genesis();
        assert_eq!(state.version, 0);
        assert!(state.root.is_empty());
    }

    #[test]
    fn versioned_state_advance_increments_version() {
        let state = VersionedState::genesis();
        let new_root = MerkleRoot::from_hash(Hash256([1u8; 32]));
        let advanced = state.advance(
            new_root,
            crate::primitives::BlockHeight::from_u64(1),
            1,
        );
        assert_eq!(advanced.version, 1);
        assert_eq!(advanced.root, new_root);
    }

    #[test]
    fn storage_commitment_unchanged_when_roots_equal() {
        let root = MerkleRoot::EMPTY;
        let commitment = StorageCommitment {
            prev_root: root,
            new_root: root,
            changes_hash: Hash256::ZERO,
            write_count: 0,
            delete_count: 0,
        };
        assert!(!commitment.changed());
    }
}
