//! Who is there (`29` §1.8, rule 4, §1.8f; `35` A24): validators that vanish leave the list, are punished if they
//! do it again and again, and come back by saying so. Nobody waits for them. Whoever is there again before its
//! removal counts stays, and nothing is held against it.

use aevor_client::trust::{RoundLanes, Seat};
use aevor_consensus::slashing::{SlashingRecord, ViolationSeverity};
use aevor_core::primitives::{Amount, EpochNumber, Hash256, PublicKey};
use serde::{Deserialize, Serialize};

use super::NodeEngine;

/// Seconds without a sign of a validator, after which it leaves the list,
pub const MISSED_UNTIL_OUT: u64 = 10;
/// if so many checkpoints in a row have gone by without it: in a quiet network ten seconds are
/// only two of them.
const MISSED_CHECKPOINTS: u64 = 3;
/// Vanishing this often within [`REMEMBERED_EPOCHS`] costs stake.
const TOO_OFTEN: usize = 3;
/// As long as stake stays bound.
const REMEMBERED_EPOCHS: u64 = 14;
/// 1% of its own stake.
const VANISHED_COSTS_ONE_IN: u128 = 100;

/// A validator that has vanished, now or not long ago.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Vanished {
    /// The seconds at which it was taken off the list.
    pub at: Vec<u64>,
    /// Its seat, while it is away.
    pub seat: Option<Seat>,
    /// It has said that it is back.
    pub back: bool,
    /// Its present absence has been punished.
    pub settled: bool,
}

/// What a checkpoint names beside a validator that says that it is back from its absence since this second of the
/// chain's time. It ends this absence and no other, so nobody can use it once more.
#[must_use]
pub fn back_mark(since: u64) -> [u8; 32] {
    let mut hasher = aevor_crypto::hash::Blake3Hasher::new();
    hasher.update(b"aevor-is-back");
    hasher.update(&since.to_le_bytes());
    hasher.finalize().0 .0
}

impl NodeEngine {
    /// The chain id transactions here must name.
    #[must_use]
    pub fn chain_id(&self) -> aevor_core::primitives::ChainId {
        self.chain_id
    }

    /// Whether the validator with `key` has been taken off the list for being absent.
    #[must_use]
    pub fn is_away(&self, key: &[u8; 32]) -> bool {
        self.chain.vanished.get(key).is_some_and(|v| v.seat.is_some())
    }

    /// Whether nothing was heard of the validator with `key` in the last height.
    #[must_use]
    pub fn was_missing(&self, key: &[u8; 32]) -> bool {
        self.chain.missed.contains_key(key)
    }

    /// The seats of those who are away.
    pub(super) fn away(&self) -> impl Iterator<Item = &Seat> {
        self.chain.vanished.values().filter_map(|v| v.seat.as_ref())
    }

    /// The second of the chain's time at which the validator with `key` was taken off the list, if it is not there now.
    #[must_use]
    pub fn away_since(&self, key: &[u8; 32]) -> Option<u64> {
        let vanished = self.chain.vanished.get(key).filter(|v| v.seat.is_some() && !self.is_listed(key))?;
        vanished.at.last().copied()
    }

    /// Whether the validator with `key` is on the present list.
    fn is_listed(&self, key: &[u8; 32]) -> bool {
        self.chain.seats.now.iter().any(|seat| seat.key == *key)
    }

    /// Whoever says in this checkpoint that it is back gets its seat with the next height.
    pub(super) fn note_who_is_back(&mut self, round: &RoundLanes) {
        let back: Vec<[u8; 32]> = self.chain.vanished.keys().filter(|key| self.away_since(key).is_some_and(|since| round.contains(&(**key, back_mark(since))))).copied().collect();
        for key in back {
            if let Some(vanished) = self.chain.vanished.get_mut(&key) {
                vanished.back = true;
            }
        }
    }

    /// Note who took part in the height that ends, `there`, and take off the list whoever
    /// has not been heard of for long.
    pub(super) fn note_who_is_there(&mut self, there: &[[u8; 32]]) {
        let (height, now, before) = (self.chain.height, self.now(), self.chain.time_before);
        let mut out = Vec::new();
        self.let_notes_fall(there);
        // One that is noted already stays on the list until its removal counts.
        let gone: std::collections::BTreeSet<[u8; 32]> = self.away().map(|seat| seat.key).filter(|key| self.is_listed(key)).collect();
        for seat in &self.chain.seats.now {
            if gone.contains(&seat.key) {
                continue;
            }
            if there.contains(&seat.key) {
                self.chain.missed.remove(&seat.key);
                continue;
            }
            let (missed, since) = self.chain.missed.entry(seat.key).or_insert((0, before / 1_000));
            *missed += 1;
            if *missed >= MISSED_CHECKPOINTS && now.saturating_sub(*since) >= MISSED_UNTIL_OUT {
                out.push(seat.clone());
            }
        }
        // Somebody has to go on.
        if out.len() + gone.len() < self.chain.seats.now.len() {
            for seat in out {
                tracing::warn!(validator = %hex::encode(seat.key), height, "a validator has vanished; the others go on without it");
                self.chain.missed.remove(&seat.key);
                let vanished = self.chain.vanished.entry(seat.key).or_default();
                vanished.at.push(now);
                *vanished = Vanished { at: std::mem::take(&mut vanished.at), seat: Some(seat), back: false, settled: false };
            }
        }
        self.punish_the_vanished();
        let remembered = self.chain.epoch_seconds.saturating_mul(REMEMBERED_EPOCHS);
        self.chain.vanished.retain(|_, v| {
            v.at.retain(|at| at.saturating_add(remembered) > now || v.seat.is_some());
            v.seat.is_some() || !v.at.is_empty()
        });
    }

    /// Whoever was noted and is there again before its removal counts stays on the list, and nothing is held against it. Of the
    /// list as it is now it has to be certain anew that more than half have followed (`29` §1.8, rules 2 and 4, §1.8f).
    fn let_notes_fall(&mut self, there: &[[u8; 32]]) {
        let again: Vec<[u8; 32]> = self.away().map(|seat| seat.key).filter(|key| there.contains(key) && self.is_listed(key)).collect();
        let mut changed = false;
        for key in again {
            let Some(vanished) = self.chain.vanished.get_mut(&key) else { continue };
            vanished.at.pop();
            let Some(seat) = vanished.seat.take() else { continue };
            if let Some(next) = self.chain.seats.next.as_mut().filter(|next| next.iter().all(|other| other.key != key)) {
                next.push(seat);
                next.sort_by_key(|seat| seat.key);
                changed = true;
            }
        }
        if changed {
            self.chain.seats.next = self.chain.seats.next.take().filter(|next| *next != self.chain.seats.now);
            self.chain.next_since = self.chain.height;
        }
    }

    /// Whoever vanishes for the third time or stays away for more than an epoch loses 1% of
    /// its own stake, once for each absence, as soon as its removal counts. How many others are gone makes no difference.
    fn punish_the_vanished(&mut self) {
        let (now, epoch) = (self.now(), self.chain.epoch_seconds);
        let last = |v: &Vanished| v.at.last().copied().unwrap_or_default();
        let due: Vec<[u8; 32]> = self
            .chain
            .vanished
            .iter()
            .filter(|(key, v)| v.seat.is_some() && !v.settled && !self.is_listed(key))
            .filter(|(_, v)| v.at.len() >= TOO_OFTEN || now > last(v).saturating_add(epoch))
            .map(|(key, _)| *key)
            .collect();
        for key in due {
            let account = PublicKey(key).to_address();
            let cut = Amount(self.ledger.own_stake(&account).0 / VANISHED_COSTS_ONE_IN);
            if cut > Amount::ZERO {
                let left = self.stake_of(account).saturating_sub(cut);
                self.ledger.set_stake(account, left);
                self.record_slashing(&SlashingRecord {
                    validator: Hash256(key),
                    epoch: EpochNumber::from_u64(now / epoch),
                    amount_slashed: cut,
                    severity: ViolationSeverity::Moderate,
                });
                tracing::warn!(validator = %hex::encode(key), amount = cut.0, "a validator loses stake for vanishing");
            }
            if let Some(vanished) = self.chain.vanished.get_mut(&key) {
                vanished.settled = true;
            }
        }
    }

    /// `seats` without those who are away, and with those who have come back.
    pub(super) fn those_present(&mut self, mut seats: Vec<Seat>) -> Vec<Seat> {
        let returning: Vec<Seat> = self
            .chain
            .vanished
            .values_mut()
            .filter(|v| v.back)
            .filter_map(|v| {
                v.back = false;
                v.seat.take()
            })
            .collect();
        for seat in returning {
            let account = PublicKey(seat.key).to_address();
            // On an open network it still needs its stake. If there is no room, it is a
            // candidate for the next epoch like everybody else.
            let may = !self.is_barred(&account)
                && (!self.is_open() || self.candidates().any(|(candidate, _)| *candidate == account));
            if may && seats.iter().all(|other| other.key != seat.key) {
                seats.extend(self.seats_for([seat.key]).into_iter().map(|new| Seat { endpoint: seat.endpoint.clone(), ..new }));
            }
        }
        let present: Vec<Seat> = seats.iter().filter(|seat| !self.is_away(&seat.key)).cloned().collect();
        let mut seats = if present.is_empty() { seats } else { present };
        seats.sort_by_key(|seat| seat.key);
        seats
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aevor_core::primitives::Address;

    fn key(n: u8) -> [u8; 32] {
        aevor_crypto::signatures::Ed25519KeyPair::from_seed([n; 32]).public_key_bytes()
    }

    fn account(n: u8) -> Address {
        PublicKey(key(n)).to_address()
    }

    /// Validators 1 to `n`, each with a stake of 1,000 and 500 more delegated to it.
    fn node(name: &str, n: u8) -> NodeEngine {
        let dir = std::env::temp_dir().join(format!("aevor-presence-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (privacy, level) = (aevor_core::privacy::PrivacyLevel::Public, aevor_core::consensus::SecurityLevel::Minimal);
        let mut node = NodeEngine::open(dir, Address([1; 32]), privacy, level).unwrap();
        node.set_min_validator_stake(Amount(10));
        node.set_epoch(100);
        for v in 1..=n {
            node.fund(account(v), Amount(1_000));
            node.stake(account(v), Amount(1_000)).unwrap();
            node.offer_for_test(account(v), key(v));
            node.fund(account(v + 100), Amount(500));
            node.delegate_stake(account(v + 100), Amount(500), account(v)).unwrap();
        }
        node.begin_with(node.seats_for((1..=n).map(key))).unwrap();
        node
    }

    /// `heights` with only validators `there`.
    fn pass(node: &mut NodeEngine, heights: u64, there: &[u8]) {
        for _ in 0..heights {
            node.go_on_to_the_next_height();
            node.attendance = Some(there.iter().map(|n| key(*n)).collect());
            node.close_height(false, true);
        }
    }

    /// So many heights after it is noted, a new list has come to count, and whoever vanished again and again has paid.
    const COUNTS: u64 = 3;

    /// It says that it is back from this absence: signed, in a checkpoint.
    fn says(node: &mut NodeEngine, n: u8, since: u64) {
        node.note_who_is_back(&vec![(key(n), back_mark(since))]);
    }

    /// It is back from the absence it is in now.
    fn is_back(node: &mut NodeEngine, n: u8) {
        let since = node.away_since(&key(n)).expect("it is not away");
        says(node, n, since);
    }

    fn list(node: &NodeEngine) -> Vec<u8> {
        let seats = node.chain.seats.next.as_ref().unwrap_or(&node.chain.seats.now);
        (1..9).filter(|n| seats.iter().any(|seat| seat.key == key(*n))).collect()
    }

    #[test]
    fn whoever_vanishes_leaves_the_list_and_comes_back_by_saying_so() {
        let mut node = node("back", 4);
        pass(&mut node, MISSED_UNTIL_OUT - 1, &[1, 2, 3]);
        assert_eq!(list(&node), [1, 2, 3, 4]);
        pass(&mut node, 1, &[1, 2, 3, 4]);
        pass(&mut node, MISSED_UNTIL_OUT - 1, &[1, 2, 3]);
        assert_eq!(list(&node), [1, 2, 3, 4], "heights in a row count");
        pass(&mut node, 1, &[1, 2, 3]);
        assert_eq!(list(&node), [1, 2, 3]);
        assert!(node.is_away(&key(4)) && node.away_since(&key(3)).is_none());
        assert_eq!(node.stake_of(account(4)), Amount(1_000), "the first time costs no stake");
        // The next epoch does not bring it back by itself.
        pass(&mut node, 85, &[1, 2, 3]);
        assert_eq!(list(&node), [1, 2, 3]);
        let since = node.away_since(&key(4)).unwrap();
        is_back(&mut node, 4);
        pass(&mut node, 1, &[1, 2, 3]);
        assert_eq!(list(&node), [1, 2, 3, 4]);
        // What it has said ends that one absence. Said once more by somebody who has kept it, it ends no other.
        pass(&mut node, COUNTS + MISSED_UNTIL_OUT + COUNTS, &[1, 2, 3]);
        assert_eq!(list(&node), [1, 2, 3]);
        assert!(node.away_since(&key(4)).unwrap() > since);
        says(&mut node, 4, since);
        pass(&mut node, COUNTS, &[1, 2, 3]);
        assert_eq!(list(&node), [1, 2, 3]);
        is_back(&mut node, 4);
        pass(&mut node, COUNTS, &[1, 2, 3, 4]);
        assert_eq!(list(&node), [1, 2, 3, 4]);
        // One after another, down to the last, which goes on.
        for there in [&[1u8, 2, 3][..], &[1, 2], &[1], &[]] {
            pass(&mut node, MISSED_UNTIL_OUT + 1, there);
        }
        assert_eq!(list(&node), [1]);
    }

    /// C19, D43, `29` §1.8, rule 4, §1.8f (owner, 2026-12-28): "They can show themselves again as long as they stay within the
    /// margin or rules." Somebody was silent for too long and is noted as vanished. It is there again before its removal
    /// counts: the note falls, it stays on the list, and nothing is held against it. Whoever has not shown itself goes.
    #[test]
    fn whoever_is_there_again_before_its_removal_counts_stays_on_the_list() {
        let mut node = node("again", 5);
        pass(&mut node, MISSED_UNTIL_OUT, &[1, 2, 3]);
        assert!(node.is_away(&key(4)) && node.is_away(&key(5)) && node.chain.seats.now.len() == 5, "they are not noted, or it counts already; this shows nothing");
        pass(&mut node, 1, &[1, 2, 3, 4]);
        assert!(!node.is_away(&key(4)) && node.is_away(&key(5)));
        // Of the list as it is now it has to be certain anew that more than half have followed (rule 2).
        assert_eq!(node.chain.next_since, node.chain.height);
        pass(&mut node, COUNTS, &[1, 2, 3, 4]);
        assert_eq!((list(&node), node.chain.seats.now.len()), (vec![1, 2, 3, 4], 4));
        assert!(!node.chain.vanished.contains_key(&key(4)) && !node.was_missing(&key(4)), "it is held against it");
        // Once a removal counts, whoever was removed has to say that it is back.
        pass(&mut node, MISSED_UNTIL_OUT + COUNTS, &[1, 2, 3]);
        pass(&mut node, COUNTS, &[1, 2, 3, 4]);
        assert_eq!(list(&node), [1, 2, 3]);
    }

    /// `29` §1.8, rule 5, §1.8f: where fewer than half hear each other nobody is taken off the list, and nobody pays: those
    /// who are not heard there may be the ones who were there.
    #[test]
    fn fewer_than_half_take_nobody_off_and_nobody_pays() {
        let mut node = node("few", 4);
        for _ in 0..300 {
            node.go_on_to_the_next_height();
            node.attendance = Some(vec![key(4)]);
            node.close_height(false, false);
        }
        assert_eq!(node.chain.seats.now.len(), 4);
        assert!((1..=4).all(|n| node.stake_of(account(n)) == Amount(1_000)));
    }

    #[test]
    fn vanishing_again_and_again_or_for_long_costs_the_validator_and_nobody_else() {
        let mut node = node("punished", 4);
        for time in 1..=3u128 {
            pass(&mut node, MISSED_UNTIL_OUT + COUNTS, &[1, 2, 3]);
            assert_eq!(node.stake_of(account(4)), Amount(if time < 3 { 1_000 } else { 990 }), "time {time}");
            is_back(&mut node, 4);
            // Leaving and coming back each count once they are final.
            pass(&mut node, 6, &[1, 2, 3, 4]);
            assert!(node.chain.seats.next.is_none() && list(&node) == [1, 2, 3, 4]);
        }
        assert_eq!(node.stake_of(account(104)), Amount(500), "whoever delegated to it loses nothing");
        assert_eq!(list(&node), [1, 2, 3, 4]);

        pass(&mut node, MISSED_UNTIL_OUT + COUNTS, &[1, 2, 4]);
        assert_eq!(node.stake_of(account(3)), Amount(1_000));
        pass(&mut node, 101, &[1, 2, 4]);
        assert_eq!(node.stake_of(account(3)), Amount(990), "away for more than an epoch");
        pass(&mut node, 300, &[1, 2, 4]);
        assert_eq!(node.stake_of(account(3)), Amount(990), "once for each absence");
        // After two weeks without vanishing it is forgotten.
        is_back(&mut node, 3);
        pass(&mut node, 1_500, &[1, 2, 3, 4]);
        assert!(node.chain.vanished.is_empty() && node.chain.missed.is_empty());
    }

    #[test]
    fn whoever_was_punished_while_away_does_not_come_back() {
        let mut node = node("barred", 4);
        node.set_min_validator_stake(Amount::ZERO);
        pass(&mut node, MISSED_UNTIL_OUT, &[1, 2, 3]);
        let severity = ViolationSeverity::Serious;
        pass(&mut node, COUNTS, &[1, 2, 3]);
        node.bar(&SlashingRecord { validator: Hash256(key(4)), epoch: EpochNumber::from_u64(0), amount_slashed: Amount::ZERO, severity });
        is_back(&mut node, 4);
        pass(&mut node, 2, &[1, 2, 3]);
        assert_eq!(list(&node), [1, 2, 3]);
    }

    #[test]
    fn everyone_who_stays_away_pays_however_many_they_are() {
        let mut node = node("many", 6);
        pass(&mut node, 300, &[1, 2]);
        assert_eq!(list(&node), [1, 2]);
        let stakes: Vec<u128> = (1..=6).map(|n| node.stake_of(account(n)).0).collect();
        assert_eq!(stakes, [1_000, 1_000, 990, 990, 990, 990]);
    }
}
