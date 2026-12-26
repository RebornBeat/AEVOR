//! The authenticated state (`29` §4.1): one root over every object, account and
//! setting, with proofs that something is there or is not.
//!
//! A change touches only the branches above it, and changes made together share
//! that work. Unchanged branches are shared between copies, so a copy costs
//! nothing and a lane can be tried and thrown away.

use std::sync::Arc;

use aevor_core::primitives::Hash256;
use aevor_core::storage::{key_bit, state_branch_hash, state_leaf_hash, state_root_hash, state_value_hash, StateArea};
pub use aevor_core::storage::{MerkleProof, MerkleRoot, StorageKey, StorageValue};
pub use aevor_crypto::merkle::{IncrementalMerkleTree, MerkleTree};

use crate::{StorageError, StorageResult};
use rayon::prelude::*;

type Key = [u8; 32];
/// Changes below a branch are worked out in parallel from this many on.
const PARALLEL_FROM: usize = 256;

enum Node {
    Leaf { key: Key, value: Hash256, hash: Hash256 },
    Branch { left: Link, right: Link, hash: Hash256 },
}

type Link = Option<Arc<Node>>;

fn hash_of(link: &Link) -> Hash256 {
    link.as_ref().map_or(Hash256::ZERO, |node| match &**node {
        Node::Leaf { hash, .. } | Node::Branch { hash, .. } => *hash,
    })
}

/// Two sides joined; a single entry takes the place of the branch.
fn join(left: Link, right: Link) -> Link {
    let alone = match (&left, &right) {
        (None, None) => return None,
        (Some(node), None) | (None, Some(node)) => matches!(**node, Node::Leaf { .. }),
        _ => false,
    };
    if alone {
        return left.or(right);
    }
    let hash = state_branch_hash(&hash_of(&left), &hash_of(&right));
    Some(Arc::new(Node::Branch { left, right, hash }))
}

#[allow(clippy::unnecessary_wraps)] // a `Link` is what every caller needs
fn leaf(key: Key, value: Hash256) -> Link {
    Some(Arc::new(Node::Leaf { key, value, hash: state_leaf_hash(&key, &value) }))
}

/// `link` after `changes`, which are sorted by key and have no key twice.
fn changed(link: &Link, changes: &[(Key, Option<Hash256>)], depth: usize) -> Link {
    let Some((first, rest)) = changes.split_first() else { return link.clone() };
    let (left, right) = match link.as_deref() {
        None if rest.is_empty() => return first.1.and_then(|value| leaf(first.0, value)),
        None => (None, None),
        Some(Node::Leaf { key, .. }) if rest.is_empty() && first.0 == *key => {
            return first.1.and_then(|value| leaf(*key, value));
        }
        // Its new value, or none, is among the changes.
        Some(Node::Leaf { key, .. }) if changes.binary_search_by(|(k, _)| k.cmp(key)).is_ok() => (None, None),
        Some(Node::Leaf { key, .. }) if key_bit(key, depth) => (None, link.clone()),
        Some(Node::Leaf { .. }) => (link.clone(), None),
        Some(Node::Branch { left, right, .. }) => (left.clone(), right.clone()),
    };
    let (go_left, go_right) = changes.split_at(changes.partition_point(|(key, _)| !key_bit(key, depth)));
    let below_left = || changed(&left, go_left, depth + 1);
    let below_right = || changed(&right, go_right, depth + 1);
    let (left, right) =
        if changes.len() >= PARALLEL_FROM { rayon::join(below_left, below_right) } else { (below_left(), below_right()) };
    join(left, right)
}

/// One half of the state.
#[derive(Clone, Default)]
struct Half {
    top: Link,
    /// Changes not yet worked in, in the order they came: the last one for a key counts.
    waiting: Vec<(Key, Option<Hash256>)>,
}

impl Half {
    fn settled(&self) -> Link {
        if self.waiting.is_empty() {
            return self.top.clone();
        }
        // Backwards, so that of several for one key the last comes first and stays.
        let mut changes: Vec<_> = self.waiting.iter().rev().copied().collect();
        changes.par_sort_by_key(|(key, _)| *key);
        changes.dedup_by_key(|(key, _)| *key);
        changed(&self.top, &changes, 0)
    }

    fn settle(&mut self) {
        if !self.waiting.is_empty() {
            self.top = self.settled();
            self.waiting.clear();
        }
    }
}

/// The authenticated state. It holds hashes only; the values are in the store.
#[derive(Clone, Default)]
pub struct StateTree {
    objects: Half,
    accounts: Half,
}

impl StateTree {
    /// An empty state.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn half(&self, area: StateArea) -> &Half {
        match area {
            StateArea::Objects => &self.objects,
            StateArea::Accounts => &self.accounts,
        }
    }

    /// Let `key` hold `value`, or nothing.
    ///
    /// # Errors
    /// `key` is not one of the 32-byte state keys.
    pub fn set(&mut self, area: StateArea, key: &StorageKey, value: Option<&[u8]>) -> StorageResult<()> {
        let key = state_key(key)?;
        let half = match area {
            StateArea::Objects => &mut self.objects,
            StateArea::Accounts => &mut self.accounts,
        };
        half.waiting.push((key, value.map(state_value_hash)));
        Ok(())
    }

    /// As [`Self::set`] for many, with the hash of each value
    /// ([`aevor_core::storage::state_value_hash`]) worked out already.
    ///
    /// # Errors
    /// One is not a state key. Nothing is set then.
    pub fn set_hashed(&mut self, area: StateArea, changes: &[(StorageKey, Option<Hash256>)]) -> StorageResult<()> {
        let changes = changes.iter().map(|(key, hash)| Ok((state_key(key)?, *hash))).collect::<StorageResult<Vec<_>>>()?;
        let half = match area {
            StateArea::Objects => &mut self.objects,
            StateArea::Accounts => &mut self.accounts,
        };
        half.waiting.extend(changes);
        Ok(())
    }

    /// Work the changes made so far into the tree. Every root and proof does so
    /// for itself; doing it once saves that.
    pub fn settle(&mut self) {
        self.objects.settle();
        self.accounts.settle();
    }

    /// The root of one half; zeros when it is empty.
    #[must_use]
    pub fn root_of(&self, area: StateArea) -> Hash256 {
        hash_of(&self.half(area).settled())
    }

    /// The root over everything.
    #[must_use]
    pub fn root(&self) -> MerkleRoot {
        MerkleRoot(state_root_hash(&self.root_of(StateArea::Objects), &self.root_of(StateArea::Accounts)))
    }

    /// Prove that `key` holds `value`, or nothing.
    ///
    /// # Errors
    /// It does not: the store and the tree disagree. Or `key` is no state key.
    pub fn prove(&self, area: StateArea, key: &StorageKey, value: Option<&[u8]>) -> StorageResult<MerkleProof> {
        let wanted = state_key(key)?;
        let (other, half) = match area {
            StateArea::Objects => (StateArea::Accounts, self.objects.settled()),
            StateArea::Accounts => (StateArea::Objects, self.accounts.settled()),
        };
        let other_area = self.root_of(other);
        let half_root = hash_of(&half);
        let mut siblings = Vec::new();
        let mut here = &half;
        while let Some(Node::Branch { left, right, .. }) = here.as_deref() {
            let (next, beside) = if key_bit(&wanted, siblings.len()) { (right, left) } else { (left, right) };
            siblings.push(hash_of(beside));
            here = next;
        }
        siblings.reverse();
        let found = match here.as_deref() {
            Some(Node::Leaf { key, value, .. }) => Some((*key, *value)),
            _ => None,
        };
        let held = found.filter(|(key, _)| *key == wanted).map(|(_, value)| value);
        if held != value.map(state_value_hash) {
            return Err(StorageError::BackendError("the store and the state tree disagree".into()));
        }
        let (objects, accounts) =
            if area == StateArea::Objects { (half_root, other_area) } else { (other_area, half_root) };
        Ok(MerkleProof {
            key: key.clone(),
            value: StorageValue(value.unwrap_or_default().to_vec()),
            is_inclusion: held.is_some(),
            siblings,
            instead: found.filter(|_| held.is_none()).map(|(key, value)| (Hash256(key), value)),
            area,
            other_area,
            root: MerkleRoot(state_root_hash(&objects, &accounts)),
        })
    }
}

fn state_key(key: &StorageKey) -> StorageResult<Key> {
    key.0.as_slice().try_into().map_err(|_| StorageError::BackendError("a state key has 32 bytes".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use StateArea::{Accounts, Objects};

    /// A small repeatable source of numbers.
    struct Dice(u64);
    impl Dice {
        fn roll(&mut self, sides: u64) -> u64 {
            self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (self.0 >> 33) % sides
        }
    }

    /// Some keys far apart, some that share all but their last bits.
    fn key(n: u64) -> StorageKey {
        let mut key = if n % 3 == 0 { [0xAB; 32] } else { *blake3_of(n) };
        key[24..].copy_from_slice(&n.to_be_bytes());
        StorageKey(key.to_vec())
    }

    fn blake3_of(n: u64) -> Box<[u8; 32]> {
        Box::new(state_value_hash(&n.to_le_bytes()).0)
    }

    #[test]
    fn the_root_depends_on_the_contents_and_not_on_how_they_came_about() {
        let mut dice = Dice(1);
        let mut model = BTreeMap::new();
        let mut tree = StateTree::new();
        for step in 0..3_000u64 {
            let (n, value) = (dice.roll(700), vec![u8::try_from(dice.roll(250)).unwrap(); 3]);
            if dice.roll(3) == 0 {
                model.remove(&n);
                tree.set(Objects, &key(n), None).unwrap();
            } else {
                tree.set(Objects, &key(n), Some(&value)).unwrap();
                model.insert(n, value);
            }
            // Sometimes one change at a time, sometimes hundreds at once.
            if dice.roll(40) == 0 || step % 1_000 < 20 {
                tree.settle();
            }
            if step % 500 == 499 {
                let mut fresh = StateTree::new();
                for (n, value) in model.iter().rev() {
                    fresh.set(Objects, &key(*n), Some(value)).unwrap();
                }
                assert_eq!(tree.root(), fresh.root(), "after {step}");
            }
        }
        for n in model.keys() {
            tree.set(Objects, &key(*n), None).unwrap();
        }
        assert_eq!(tree.root(), StateTree::new().root());
    }

    #[test]
    fn proofs_hold_for_what_is_there_and_for_what_is_not() {
        for size in [0u64, 1, 2, 3, 50, 600] {
            let mut tree = StateTree::new();
            for n in 0..size {
                tree.set(Objects, &key(n), Some(&n.to_le_bytes())).unwrap();
                tree.set(Accounts, &key(n * 7), Some(b"account")).unwrap();
            }
            let root = tree.root().0;
            for n in 0..size + 30 {
                let bytes = n.to_le_bytes();
                let value = (n < size).then_some(&bytes[..]);
                let proof = tree.prove(Objects, &key(n), value).unwrap();
                assert!(proof.verify_against(&root, Objects, &key(n), value), "{n} of {size}");
                // It proves this and nothing else.
                assert!(!proof.verify_against(&root, Accounts, &key(n), value));
                assert!(!proof.verify_against(&root, Objects, &key(n + 1), value));
                assert!(!proof.verify_against(&root, Objects, &key(n), Some(b"other")));
                assert!(!proof.verify_against(&root, Objects, &key(n), if value.is_some() { None } else { Some(b"") }));
                assert!(!proof.verify_against(&Hash256([1; 32]), Objects, &key(n), value));
                assert!(tree.prove(Objects, &key(n), Some(b"other")).is_err());
            }
        }
    }

    /// Whatever a dishonest server alters, the proof fails, and an entry that
    /// exists cannot be shown as missing.
    #[test]
    fn an_altered_proof_does_not_hold() {
        let mut tree = StateTree::new();
        for n in 0..40u64 {
            tree.set(Objects, &key(n), Some(&n.to_le_bytes())).unwrap();
        }
        tree.set(Accounts, &key(1), Some(b"a")).unwrap();
        let root = tree.root();
        for n in 0..60u64 {
            let bytes = n.to_le_bytes();
            let truth = (n < 40).then_some(&bytes[..]);
            let lie = if truth.is_some() { None } else { Some(&bytes[..]) };
            let honest = tree.prove(Objects, &key(n), truth).unwrap();
            let alterations: Vec<fn(&mut MerkleProof)> = vec![
                |p| p.value.0.push(1),
                |p| p.is_inclusion = !p.is_inclusion,
                |p| p.area = Accounts,
                |p| p.other_area.0[0] ^= 1,
                |p| p.key.0[31] ^= 0x80,
                |p| p.siblings.push(Hash256::ZERO),
                |p| p.siblings.truncate(p.siblings.len().saturating_sub(1)),
                |p| p.siblings.iter_mut().for_each(|s| s.0[5] ^= 1),
                |p| p.siblings.reverse(),
                |p| p.instead = p.instead.is_none().then(|| (Hash256([9; 32]), Hash256([9; 32]))),
                |p| (p.is_inclusion, p.value) = (false, StorageValue(vec![])),
                |p| (p.is_inclusion, p.value, p.instead) = (false, StorageValue(vec![]), Some((Hash256(state_key(&p.key).unwrap()), state_value_hash(&p.value.0)))),
            ];
            for (which, alter) in alterations.into_iter().enumerate() {
                let mut forged = honest.clone();
                alter(&mut forged);
                let shows = |value| forged.verify_against(&root.0, Objects, &key(n), value);
                assert!(!shows(lie) && (forged == honest || !shows(truth)), "{n}, alteration {which}");
            }
        }
    }

    #[test]
    fn a_copy_is_independent_and_shares_what_is_the_same() {
        let mut tree = StateTree::new();
        for n in 0..1_000 {
            tree.set(Objects, &key(n), Some(b"x")).unwrap();
        }
        tree.settle();
        let (before, kept) = (tree.root(), tree.clone());
        assert!(Arc::ptr_eq(tree.objects.top.as_ref().unwrap(), kept.objects.top.as_ref().unwrap()));
        tree.set(Objects, &key(5), None).unwrap();
        assert_ne!(tree.root(), before);
        assert_eq!(kept.root(), before);
    }

    #[test]
    fn keys_of_different_things_never_meet() {
        use aevor_core::primitives::{Address, ObjectId};
        use aevor_core::storage::{account_state_key, object_state_key, setting_state_key};
        let raw = [7u8; 32];
        let keys = [object_state_key(&ObjectId(Hash256(raw))), account_state_key(&Address(raw)), setting_state_key("x")];
        assert!(keys[0] != keys[1] && keys[1] != keys[2] && keys.iter().all(|k| k.0.len() == 32));
        assert_eq!((&keys[0].0[..2], &keys[1].0[..2]), (&raw[..2], &raw[..2]), "in their partition");
        assert!(StateTree::new().set(Objects, &StorageKey(vec![1]), None).is_err());
    }
}
