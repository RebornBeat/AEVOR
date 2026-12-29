//! What users have signed and nobody has entered yet (`29` §1.4a, §5.1; `35` A1, 7).
//!
//! Every home of a lane has the same list, but for what is still on its way to it. Each signature uses one
//! version of its sender's account, and they go in that order, whatever order they arrive in. For one
//! version only the first signature is taken up. Between senders the highest signed price goes first, then
//! the earliest. No sender can fill the list, and when it is full, whoever pays more takes the place of
//! whoever pays least.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, VecDeque};
use std::time::Instant;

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
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Offered {
    Refused,
    Taken,
    /// Its sender has signed something else for the same version, and that was here first (U4).
    Rival(Box<SignedTransaction>),
    /// It took the place of this one, which paid less.
    PushedOut(Hash256),
}

struct Waiting {
    tx: SignedTransaction,
    price: u64,
    arrived: u64,
    /// The most it can cost, with what it sends.
    cost: u128,
    /// Since when it is here, if another home has it from its user; that one goes first. `None`: its user has
    /// given it to this one.
    heard: Option<Instant>,
}

/// See the module's description.
pub(crate) struct WaitingList {
    senders: HashMap<Address, BTreeMap<u64, Waiting>>,
    /// Price, latest first among equals, sender and nonce: whom to drop first.
    cheapest: BTreeSet<(u64, Reverse<u64>, Address, u64)>,
    /// Those that other homes have from their users, the oldest first.
    heard: BTreeSet<(Instant, Address, u64)>,
    arrivals: u64,
    pub limit: usize,
}

impl WaitingList {
    pub fn new(limit: usize) -> Self {
        Self { senders: HashMap::new(), cheapest: BTreeSet::new(), heard: BTreeSet::new(), arrivals: 0, limit }
    }

    pub fn len(&self) -> usize {
        self.cheapest.len()
    }

    /// How many of them their users have given to this home.
    pub fn own(&self) -> usize {
        self.len() - self.heard.len()
    }

    /// Those that their users have given to this home, each after those before it of the same user.
    pub fn from_their_users(&self) -> impl Iterator<Item = &SignedTransaction> {
        self.senders.values().flat_map(BTreeMap::values).filter(|w| w.heard.is_none()).map(|w| &w.tx)
    }

    /// Since when the oldest one is here that another home has from its user.
    pub fn oldest_heard(&self) -> Option<Instant> {
        self.heard.first().map(|(at, ..)| *at)
    }

    /// What waits for this version of an account.
    pub fn at(&self, sender: &Address, version: u64) -> Option<&SignedTransaction> {
        self.senders.get(sender)?.get(&version).map(|w| &w.tx)
    }

    /// Whether this very transaction waits here, signature and all.
    pub fn has_this(&self, tx: &SignedTransaction) -> bool {
        self.at(&tx.sender(), tx.transaction.nonce.0).is_some_and(|here| here == tx)
    }

    /// Whether this transaction waits here, whoever sent it.
    pub fn holds(&self, hash: &Hash256) -> bool {
        self.senders.values().flat_map(BTreeMap::values).any(|w| w.tx.transaction.hash == *hash)
    }

    /// The version of `sender`'s account for which nothing waits, after `last` and all that follow it here
    /// without a gap.
    pub fn next_after(&self, sender: &Address, last: u64) -> u64 {
        let own = self.senders.get(sender);
        (last.saturating_add(1)..).find(|version| own.is_none_or(|own| !own.contains_key(version))).unwrap_or(u64::MAX)
    }

    /// What all of `sender`'s can cost together.
    pub fn cost_of(&self, sender: &Address) -> u128 {
        self.senders.get(sender).into_iter().flatten().fold(0, |sum, (_, w)| sum.saturating_add(w.cost))
    }

    /// Put `tx` in if there is a place for it. Of two for one version the first one stays, whatever the other pays
    /// (`29` §1.4a, U4).
    pub fn offer(&mut self, tx: SignedTransaction, price: u64, cost: u128, heard: Option<Instant>) -> Offered {
        let (sender, version) = (tx.sender(), tx.transaction.nonce.0);
        let own = self.senders.get(&sender);
        if let Some(first) = own.and_then(|own| own.get(&version)) {
            let same = first.tx.transaction.hash == tx.transaction.hash;
            return if same { Offered::Refused } else { Offered::Rival(Box::new(first.tx.clone())) };
        }
        let mut result = Offered::Taken;
        if own.is_some_and(|own| own.len() >= MAX_WAITING_PER_SENDER) {
            return Offered::Refused;
        }
        if self.len() >= self.limit {
            let Some((least, _, whose, _)) = self.cheapest.first().copied() else { return Offered::Refused };
            if price <= least || whose == sender {
                return Offered::Refused;
            }
            // The last of whoever pays least: those before it do not need it.
            let last = self.senders.get(&whose).and_then(|own| own.keys().next_back().copied()).unwrap_or_default();
            if let Some(out) = self.remove(&whose, last) {
                result = Offered::PushedOut(out.transaction.hash);
            }
        }
        self.put(tx, price, cost, heard);
        result
    }

    /// Put `tx` in whatever the limits say: it has had its place before.
    pub fn put(&mut self, tx: SignedTransaction, price: u64, cost: u128, heard: Option<Instant>) {
        let (sender, nonce) = (tx.sender(), tx.transaction.nonce.0);
        self.remove(&sender, nonce);
        self.arrivals += 1;
        self.cheapest.insert((price, Reverse(self.arrivals), sender, nonce));
        self.heard.extend(heard.map(|at| (at, sender, nonce)));
        self.senders.entry(sender).or_default().insert(nonce, Waiting { tx, price, arrived: self.arrivals, cost, heard });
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

    /// Take out what waits for this version of an account.
    pub fn remove(&mut self, sender: &Address, nonce: u64) -> Option<SignedTransaction> {
        let own = self.senders.get_mut(sender)?;
        let taken = own.remove(&nonce)?;
        if own.is_empty() {
            self.senders.remove(sender);
        }
        self.cheapest.remove(&(taken.price, Reverse(taken.arrived), *sender, nonce));
        if let Some(at) = taken.heard {
            self.heard.remove(&(at, *sender, nonce));
        }
        Some(taken.tx)
    }

    /// Take out what goes next: at most `most` bytes. `last`: the version of an account that was used last; each
    /// goes only when it is the next one. A sender whose next one is `held` waits with all that come after it.
    /// `held` is told since when it is here, if another home has it from its user, and what those of the same
    /// sender cost that go before it.
    pub fn take(
        &mut self,
        most: u64,
        last: impl Fn(&Address) -> u64,
        held: impl Fn(&SignedTransaction, Option<Instant>, u128) -> bool,
    ) -> Vec<SignedTransaction> {
        let next_of = |own: &BTreeMap<u64, Waiting>, sender: Address, after: u64, spent: u128| {
            let version = after.checked_add(1)?;
            let next = own.get(&version).filter(|w| !held(&w.tx, w.heard, spent))?;
            Some((next.price, Reverse(next.arrived), sender, version, spent.saturating_add(next.cost)))
        };
        let mut heads: BinaryHeap<_> = self.senders.iter().filter_map(|(sender, own)| next_of(own, *sender, last(sender), 0)).collect();
        let (mut chosen, mut bytes) = (Vec::new(), 0u64);
        while let Some((_, _, sender, version, spent)) = heads.pop() {
            let Some(own) = self.senders.get(&sender) else { continue };
            let Some(next) = own.get(&version) else { continue };
            bytes = bytes.saturating_add(bincode::serialized_size(&next.tx).unwrap_or(u64::MAX));
            if bytes > most {
                break;
            }
            chosen.push((sender, version));
            heads.extend(next_of(own, sender, version, spent));
        }
        chosen.into_iter().filter_map(|(sender, version)| self.remove(&sender, version)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aevor_core::primitives::Nonce;
    use aevor_crypto::agility::Signer;

    fn tx(who: u8, version: u64) -> SignedTransaction {
        signed(who, version, 0)
    }

    fn signed(who: u8, version: u64, what: u8) -> SignedTransaction {
        let key = aevor_crypto::signatures::Ed25519KeyPair::from_seed([who; 32]);
        let tx = aevor_core::transaction::Transaction::new_simple(key.public_key_multi(), Nonce(version), &[], &[], vec![what]);
        aevor_crypto::agility::sign_transaction(tx, &key)
    }

    fn order(list: &mut WaitingList, most: u64, held: impl Fn(&SignedTransaction) -> bool) -> Vec<(Address, u64)> {
        list.take(most, |_| 0, |tx, _, _| held(tx)).iter().map(|tx| (tx.sender(), tx.transaction.nonce.0)).collect()
    }

    /// U4: each goes when it is the next version of its account, and not before. Between senders the price
    /// decides.
    #[test]
    fn versions_decide_within_a_sender_and_the_price_between_them() {
        let (a, b, c) = (tx(1, 1).sender(), tx(2, 1).sender(), tx(3, 1).sender());
        let mut list = WaitingList::new(100);
        for (who, version, price) in [(1, 3, 9), (2, 1, 5), (1, 1, 1), (1, 2, 9), (2, 2, 5), (3, 2, 99)] {
            assert_eq!(list.offer(tx(who, version), price, 1, None), Offered::Taken);
        }
        // `a`'s first is cheap and holds back its dear ones; the one that `c`'s second needs is not here.
        assert_eq!(order(&mut list, u64::MAX, |_| false), [(b, 1), (b, 2), (a, 1), (a, 2), (a, 3)]);
        assert_eq!(list.len(), 1);
        assert_eq!((list.next_after(&c, 0), list.next_after(&c, 1), list.next_after(&a, 3)), (1, 3, 4));
        assert_eq!(list.take(u64::MAX, |_| 1, |_, _, _| false).len(), 1, "now it is the next one");
    }

    #[test]
    fn one_that_has_to_wait_holds_back_its_senders_later_ones_only() {
        let (a, b) = (tx(1, 1).sender(), tx(2, 1).sender());
        let mut list = WaitingList::new(100);
        for (who, version) in [(1, 1), (1, 2), (2, 1), (1, 3)] {
            list.offer(tx(who, version), 5, 1, None);
        }
        let held = |tx: &SignedTransaction| tx.sender() == a && tx.transaction.nonce.0 == 2;
        assert_eq!(order(&mut list, u64::MAX, held), [(a, 1), (b, 1)]);
        assert_eq!((list.len(), list.next_after(&a, 1), list.cost_of(&a)), (2, 4, 2));
        // By size: as many as fit, and the rest stays.
        let one = bincode::serialized_size(&tx(1, 2)).unwrap();
        let next = |list: &mut WaitingList, most| list.take(most, |_| 1, |_, _, _| false).len();
        assert_eq!((next(&mut list, one - 1), next(&mut list, one)), (0, 1));
    }

    /// U4: whoever has one signature for a version takes up no other for it, whatever it pays.
    #[test]
    fn a_second_signature_for_a_version_is_not_taken_up_and_the_first_one_stays() {
        let mut list = WaitingList::new(10);
        let (first, second) = (signed(1, 1, 7), signed(1, 1, 8));
        assert_eq!(list.offer(first.clone(), 1, 1, None), Offered::Taken);
        assert_eq!(list.offer(first.clone(), 1, 1, None), Offered::Refused, "it has one name, however often it comes");
        assert_eq!(list.offer(second.clone(), 1_000, 1, None), Offered::Rival(Box::new(first.clone())));
        assert!(list.has_this(&first) && !list.has_this(&second));
    }

    /// U5: what another home has from its user is that one's to enter first. `take` is told since when it is here.
    #[test]
    fn what_another_home_has_from_its_user_is_told_apart() {
        let mut list = WaitingList::new(10);
        let since = Instant::now();
        list.offer(tx(1, 1), 1, 1, None);
        list.offer(tx(2, 1), 1, 1, Some(since));
        assert_eq!((list.own(), list.oldest_heard()), (1, Some(since)));
        let own = list.take(u64::MAX, |_| 0, |_, heard, _| heard.is_some());
        assert_eq!((own.len(), own[0].sender()), (1, tx(1, 1).sender()));
        assert_eq!(list.take(u64::MAX, |_| 0, |_, heard, _| heard != Some(since)).len(), 1);
        assert_eq!((list.len(), list.oldest_heard()), (0, None));
    }

    #[test]
    fn nobody_can_fill_it_and_more_money_makes_room() {
        let mut list = WaitingList::new(150);
        let taken = (1..=200).filter(|n| list.offer(tx(1, *n), 1, 1, None) != Offered::Refused).count();
        assert_eq!(taken, MAX_WAITING_PER_SENDER);
        let taken = (1..=200).filter(|n| list.offer(tx(2, *n), 2, 1, None) != Offered::Refused).count();
        assert_eq!((taken, list.len()), (100, 150), "50 free places, then 50 of the cheaper ones");
        assert_eq!(list.next_after(&tx(1, 1).sender(), 0), 51, "those that nothing else needs go first");
        assert_eq!(list.offer(tx(3, 1), 1, 1, None), Offered::Refused, "paying no more than the cheapest");
        assert!(matches!(list.offer(tx(3, 1), 2, 1, None), Offered::PushedOut(_)));
        // What had its place gets it back.
        list.put(tx(4, 1), 1, 1, None);
        assert_eq!(list.len(), 151);
        assert!(list.has_this(&tx(4, 1)));
    }

    #[test]
    fn what_new_rules_forbid_is_taken_out_with_its_reason() {
        let mut list = WaitingList::new(10);
        for (who, version) in [(1, 1), (1, 2), (2, 1)] {
            list.put(tx(who, version), 1, 1, None);
        }
        let out = tx(1, 1).sender();
        let gone = list.drop_where(|t| (t.sender() == out).then_some("no member"));
        assert_eq!((gone.len(), gone[0].1, list.len()), (2, "no member", 1));
        assert!(list.has_this(&tx(2, 1)));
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
