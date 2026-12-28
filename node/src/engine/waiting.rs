//! Transactions waiting for a lane (`29` §5.1).
//!
//! Each sender's go in the order of their nonces, whatever order they arrive in.
//! Between senders the highest signed price goes first, then the earliest. No
//! sender can fill the list, and when it is full, whoever pays more takes the
//! place of whoever pays least.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, VecDeque};

use aevor_core::primitives::{Address, Hash256};
use aevor_core::transaction::SignedTransaction;

/// Most transactions of one sender that wait at a time.
pub const MAX_WAITING_PER_SENDER: usize = 100;

/// Dropped transactions remembered at a time.
const MAX_DROPPED: usize = 10_000;

/// Why transactions this node had accepted will not run after all. Only this node
/// knows; nothing on the chain says so.
#[derive(Default)]
pub(crate) struct Dropped {
    reasons: HashMap<Hash256, &'static str>,
    oldest: VecDeque<Hash256>,
}

impl Dropped {
    pub fn note(&mut self, hash: Hash256, reason: &'static str) {
        if self.reasons.insert(hash, reason).is_none() {
            self.oldest.push_back(hash);
        }
        if self.oldest.len() > MAX_DROPPED {
            self.oldest.pop_front().and_then(|hash| self.reasons.remove(&hash));
        }
    }

    #[cfg(test)]
    pub fn all(&self) -> Vec<&'static str> {
        self.reasons.values().copied().collect()
    }

    pub fn reason(&self, hash: &Hash256) -> Option<&'static str> {
        self.reasons.get(hash).copied()
    }
}

/// What became of an offered transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Offered {
    Refused,
    Taken,
    /// It took the place of this one with the same nonce.
    Replaced(Hash256),
    /// It took the place of this one, which paid less.
    PushedOut(Hash256),
}

struct Waiting {
    tx: SignedTransaction,
    price: u64,
    arrived: u64,
    /// The most it can cost.
    cost: u128,
}

/// See the module's description.
pub(crate) struct WaitingList {
    senders: HashMap<Address, BTreeMap<u64, Waiting>>,
    /// Price, latest first among equals, sender and nonce: whom to drop first.
    cheapest: BTreeSet<(u64, Reverse<u64>, Address, u64)>,
    arrivals: u64,
    pub limit: usize,
}

impl WaitingList {
    pub fn new(limit: usize) -> Self {
        Self { senders: HashMap::new(), cheapest: BTreeSet::new(), arrivals: 0, limit }
    }

    pub fn len(&self) -> usize {
        self.cheapest.len()
    }

    pub fn contains(&self, sender: &Address, nonce: u64, hash: &Hash256) -> bool {
        self.senders.get(sender).and_then(|own| own.get(&nonce)).is_some_and(|w| w.tx.transaction.hash == *hash)
    }

    /// Whether one with this number waits for `sender`.
    #[cfg(test)]
    pub fn has_number(&self, sender: &Address, nonce: u64) -> bool {
        self.senders.get(sender).is_some_and(|own| own.contains_key(&nonce))
    }

    /// Whether this transaction waits here, whoever sent it.
    pub fn holds(&self, hash: &Hash256) -> bool {
        self.senders.values().flat_map(BTreeMap::values).any(|w| w.tx.transaction.hash == *hash)
    }

    /// The highest nonce of `sender` that waits.
    pub fn last_nonce(&self, sender: &Address) -> Option<u64> {
        self.senders.get(sender)?.keys().next_back().copied()
    }

    /// What all of `sender`'s can cost together, without the one at `nonce`.
    pub fn cost_without(&self, sender: &Address, nonce: u64) -> u128 {
        let own = self.senders.get(sender).into_iter().flatten();
        own.filter(|(at, _)| **at != nonce).fold(0, |sum, (_, w)| sum.saturating_add(w.cost))
    }

    /// Put `tx` in if there is a place for it. One with the same nonce is replaced
    /// if this one pays more.
    pub fn offer(&mut self, tx: SignedTransaction, price: u64, cost: u128) -> Offered {
        let (sender, nonce) = (tx.sender(), tx.transaction.nonce.0);
        let own = self.senders.get(&sender);
        let before = own.and_then(|own| own.get(&nonce)).map(|w| (w.price, w.tx.transaction.hash));
        if before.is_some_and(|(before, _)| price <= before) {
            return Offered::Refused;
        }
        let mut result = before.map_or(Offered::Taken, |(_, hash)| Offered::Replaced(hash));
        if before.is_none() {
            if own.is_some_and(|own| own.len() >= MAX_WAITING_PER_SENDER) {
                return Offered::Refused;
            }
            if self.len() >= self.limit {
                let Some((least, _, whose, at)) = self.cheapest.first().copied() else { return Offered::Refused };
                if price <= least || whose == sender {
                    return Offered::Refused;
                }
                // What comes after it from the same sender stays; it only needs a
                // higher nonce than the last that ran.
                if let Some(out) = self.remove(&whose, at) {
                    result = Offered::PushedOut(out.transaction.hash);
                }
            }
        }
        self.put(tx, price, cost);
        result
    }

    /// Put `tx` in whatever the limits say: it has had its place before.
    pub fn put(&mut self, tx: SignedTransaction, price: u64, cost: u128) {
        let (sender, nonce) = (tx.sender(), tx.transaction.nonce.0);
        self.remove(&sender, nonce);
        self.arrivals += 1;
        self.cheapest.insert((price, Reverse(self.arrivals), sender, nonce));
        self.senders.entry(sender).or_default().insert(nonce, Waiting { tx, price, arrived: self.arrivals, cost });
    }

    /// Take out every transaction `why` gives a reason against.
    pub fn drop_where(&mut self, why: impl Fn(&SignedTransaction) -> Option<&'static str>) -> Vec<(Hash256, &'static str)> {
        let all = self.senders.iter().flat_map(|(sender, own)| own.iter().map(move |(nonce, w)| (*sender, *nonce, w)));
        let gone: Vec<_> = all.filter_map(|(sender, nonce, w)| Some((sender, nonce, w.tx.transaction.hash, why(&w.tx)?))).collect();
        for (sender, nonce, ..) in &gone {
            self.remove(sender, *nonce);
        }
        gone.into_iter().map(|(_, _, hash, reason)| (hash, reason)).collect()
    }

    fn remove(&mut self, sender: &Address, nonce: u64) -> Option<SignedTransaction> {
        let own = self.senders.get_mut(sender)?;
        let taken = own.remove(&nonce)?;
        if own.is_empty() {
            self.senders.remove(sender);
        }
        self.cheapest.remove(&(taken.price, Reverse(taken.arrived), *sender, nonce));
        Some(taken.tx)
    }

    /// Take out what goes next: at most `most` bytes. A sender whose next one is
    /// `held` waits with all of its own, because a later nonce would cut it off.
    pub fn take(&mut self, most: u64, held: impl Fn(&SignedTransaction) -> bool) -> Vec<SignedTransaction> {
        let next_of = |own: &BTreeMap<u64, Waiting>, sender: Address, after: Option<u64>| {
            let next = own.range(after.map_or(0, |n| n.saturating_add(1))..).next();
            next.filter(|(nonce, w)| after != Some(**nonce) && !held(&w.tx))
                .map(|(nonce, w)| (w.price, Reverse(w.arrived), sender, *nonce))
        };
        let mut heads: BinaryHeap<_> = self.senders.iter().filter_map(|(sender, own)| next_of(own, *sender, None)).collect();
        let (mut chosen, mut bytes) = (Vec::new(), 0u64);
        while let Some((_, _, sender, nonce)) = heads.pop() {
            let Some(own) = self.senders.get(&sender) else { continue };
            let Some(next) = own.get(&nonce) else { continue };
            bytes = bytes.saturating_add(bincode::serialized_size(&next.tx).unwrap_or(u64::MAX));
            if bytes > most {
                break;
            }
            chosen.push((sender, nonce));
            heads.extend(next_of(own, sender, Some(nonce)));
        }
        chosen.into_iter().filter_map(|(sender, nonce)| self.remove(&sender, nonce)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aevor_core::primitives::Nonce;
    use aevor_crypto::agility::Signer;

    fn tx(who: u8, nonce: u64) -> SignedTransaction {
        let key = aevor_crypto::signatures::Ed25519KeyPair::from_seed([who; 32]);
        let tx = aevor_core::transaction::Transaction::new_simple(key.public_key_multi(), Nonce(nonce), &[], &[], vec![0]);
        aevor_crypto::agility::sign_transaction(tx, &key)
    }

    fn order(list: &mut WaitingList, most: u64, held: impl Fn(&SignedTransaction) -> bool) -> Vec<(Address, u64)> {
        list.take(most, held).iter().map(|tx| (tx.sender(), tx.transaction.nonce.0)).collect()
    }

    #[test]
    fn nonces_decide_within_a_sender_and_the_price_between_them() {
        let (a, b) = (tx(1, 1).sender(), tx(2, 1).sender());
        let mut list = WaitingList::new(100);
        for (who, nonce, price) in [(1, 3, 9), (2, 7, 5), (1, 1, 1), (1, 2, 9), (2, 6, 5)] {
            assert_eq!(list.offer(tx(who, nonce), price, 1), Offered::Taken);
        }
        // `a`'s first is cheap and holds back its dear ones.
        assert_eq!(order(&mut list, u64::MAX, |_| false), [(b, 6), (b, 7), (a, 1), (a, 2), (a, 3)]);
        assert_eq!(list.len(), 0);
    }

    #[test]
    fn one_that_has_to_wait_holds_back_its_senders_later_ones_only() {
        let (a, b) = (tx(1, 1).sender(), tx(2, 1).sender());
        let mut list = WaitingList::new(100);
        for (who, nonce) in [(1, 1), (1, 2), (2, 1), (1, 3)] {
            list.offer(tx(who, nonce), 5, 1);
        }
        let held = |tx: &SignedTransaction| tx.sender() == a && tx.transaction.nonce.0 == 2;
        assert_eq!(order(&mut list, u64::MAX, held), [(a, 1), (b, 1)]);
        assert_eq!((list.len(), list.last_nonce(&a), list.cost_without(&a, 3)), (2, Some(3), 1));
        // By size: as many as fit, and the rest stays.
        let one = bincode::serialized_size(&tx(1, 2)).unwrap();
        assert_eq!(order(&mut list, one, |_| false), [(a, 2)]);
        assert_eq!(order(&mut list, one - 1, |_| false), []);
    }

    #[test]
    fn nobody_can_fill_it_and_more_money_makes_room() {
        let mut list = WaitingList::new(150);
        let taken = (1..=200).filter(|n| list.offer(tx(1, *n), 1, 1) != Offered::Refused).count();
        assert_eq!(taken, MAX_WAITING_PER_SENDER);
        let taken = (1..=200).filter(|n| list.offer(tx(2, *n), 2, 1) != Offered::Refused).count();
        assert_eq!((taken, list.len()), (100, 150), "50 free places, then 50 of the cheaper ones");
        assert_eq!(list.offer(tx(3, 1), 1, 1), Offered::Refused, "paying no more than the cheapest");
        assert!(matches!(list.offer(tx(3, 1), 2, 1), Offered::PushedOut(_)));
        // The same nonce again only for more.
        assert_eq!(list.offer(tx(3, 1), 2, 1), Offered::Refused);
        assert_eq!(list.offer(tx(3, 1), 3, 1), Offered::Replaced(tx(3, 1).hash()));
        // What had its place gets it back.
        list.put(tx(4, 1), 1, 1);
        assert_eq!(list.len(), 151);
        assert!(list.contains(&tx(4, 1).sender(), 1, &tx(4, 1).hash()));
    }

    #[test]
    fn what_new_rules_forbid_is_taken_out_with_its_reason() {
        let mut list = WaitingList::new(10);
        for (who, nonce) in [(1, 1), (1, 2), (2, 1)] {
            list.put(tx(who, nonce), 1, 1);
        }
        let out = tx(1, 1).sender();
        let gone = list.drop_where(|t| (t.sender() == out).then_some("no member"));
        assert_eq!((gone.len(), gone[0].1, list.len()), (2, "no member", 1));
        assert!(list.contains(&tx(2, 1).sender(), 1, &tx(2, 1).hash()));
    }

    #[test]
    fn the_newest_drops_are_remembered() {
        let mut dropped = Dropped::default();
        let hash = |n: usize| {
            let mut bytes = [0; 32];
            bytes[..8].copy_from_slice(&n.to_le_bytes());
            Hash256(bytes)
        };
        for n in 0..=MAX_DROPPED {
            dropped.note(hash(n), "full");
        }
        dropped.note(hash(1), "again");
        assert_eq!((dropped.reason(&hash(0)), dropped.reason(&hash(1))), (None, Some("again")));
        assert_eq!(dropped.reasons.len(), MAX_DROPPED);
    }
}
