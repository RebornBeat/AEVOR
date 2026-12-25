//! Who is there (`29` §1.8): validators that vanish leave the list, are punished if they
//! do it again and again, and come back by saying so. Nobody waits for them.

use aevor_client::trust::Seat;
use aevor_consensus::slashing::{SlashingRecord, ViolationSeverity};
use aevor_core::primitives::{Address, Amount, EpochNumber, Hash256, PublicKey};
use serde::{Deserialize, Serialize};

use super::NodeEngine;

/// Heights in a row without a sign of a validator, after which it leaves the list.
pub const MISSED_UNTIL_OUT: u64 = 10;
/// Vanishing this often within [`REMEMBERED_EPOCHS`] costs stake.
const TOO_OFTEN: usize = 3;
/// As long as stake stays bound.
const REMEMBERED_EPOCHS: u64 = 14;
/// 1% of its own stake.
const VANISHED_COSTS_ONE_IN: u128 = 100;

/// A validator that has vanished, now or not long ago.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Vanished {
    /// The heights at which it was taken off the list.
    pub at: Vec<u64>,
    /// Its seat, while it is away.
    pub seat: Option<Seat>,
    /// It has said that it is back.
    pub back: bool,
    /// Its present absence has been punished, or excused.
    pub settled: bool,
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

    /// [`Self::is_away`] by account.
    pub(super) fn account_is_away(&self, account: &Address) -> bool {
        self.away().any(|seat| PublicKey(seat.key).to_address() == *account)
    }

    /// The seats of those who are away.
    pub(super) fn away(&self) -> impl Iterator<Item = &Seat> {
        self.chain.vanished.values().filter_map(|v| v.seat.as_ref())
    }

    /// `account` says that it is back. It gets its seat with the next height.
    pub(super) fn is_back(&mut self, account: &Address) -> Result<(), &'static str> {
        let away = |v: &&mut Vanished| v.seat.as_ref().is_some_and(|seat| PublicKey(seat.key).to_address() == *account);
        self.chain.vanished.values_mut().find(away).ok_or("it is on the list already")?.back = true;
        Ok(())
    }

    /// Note who took part in the height that ends, `there`, and take off the list whoever
    /// has not been heard of for long.
    pub(super) fn note_who_is_there(&mut self, there: &[[u8; 32]]) {
        let height = self.chain.height;
        let mut out = Vec::new();
        for seat in &self.chain.seats.now {
            if there.contains(&seat.key) {
                self.chain.missed.remove(&seat.key);
                continue;
            }
            let missed = self.chain.missed.entry(seat.key).or_default();
            *missed += 1;
            if *missed >= MISSED_UNTIL_OUT {
                out.push(seat.clone());
            }
        }
        // Somebody has to go on.
        if out.len() < self.chain.seats.now.len() {
            for seat in out {
                tracing::warn!(validator = %hex::encode(seat.key), height, "a validator has vanished; the others go on without it");
                self.chain.missed.remove(&seat.key);
                let vanished = self.chain.vanished.entry(seat.key).or_default();
                vanished.at.push(height);
                *vanished = Vanished { at: std::mem::take(&mut vanished.at), seat: Some(seat), back: false, settled: false };
            }
        }
        self.punish_the_vanished();
        let remembered = self.chain.blocks_per_epoch.saturating_mul(REMEMBERED_EPOCHS);
        self.chain.vanished.retain(|_, v| {
            v.at.retain(|at| at.saturating_add(remembered) > height || v.seat.is_some());
            v.seat.is_some() || !v.at.is_empty()
        });
    }

    /// Whoever vanishes for the third time or stays away for more than an epoch loses 1% of
    /// its own stake, once for each absence. Not if a third or more went missing within an
    /// epoch: that is an outage or a split, and no validator's fault.
    fn punish_the_vanished(&mut self) {
        let (height, epoch) = (self.chain.height, self.chain.blocks_per_epoch);
        let last = |v: &Vanished| v.at.last().copied().unwrap_or_default();
        let weight = |seats: &mut dyn Iterator<Item = &Seat>| seats.fold(0u128, |sum, s| sum.saturating_add(s.weight));
        let due: Vec<([u8; 32], u64)> = self
            .chain
            .vanished
            .iter()
            .filter(|(_, v)| v.seat.is_some() && !v.settled)
            .filter(|(_, v)| v.at.len() >= TOO_OFTEN || height > last(v).saturating_add(epoch))
            .map(|(key, v)| (*key, last(v)))
            .collect();
        for (key, since) in due {
            let near = self.chain.vanished.values().filter(|v| last(v).abs_diff(since) <= epoch);
            let gone = weight(&mut near.filter_map(|v| v.seat.as_ref()));
            let there = weight(&mut self.chain.seats.now.iter().filter(|seat| !self.is_away(&seat.key)));
            let outage = gone >= gone.saturating_add(there).div_ceil(3);
            let account = PublicKey(key).to_address();
            let cut = Amount(self.ledger.own_stake(&account).0 / VANISHED_COSTS_ONE_IN);
            if !outage && cut > Amount::ZERO {
                let left = self.stake_of(account).saturating_sub(cut);
                self.ledger.set_stake(account, left);
                self.chain.slashing_history.record(SlashingRecord {
                    validator: Hash256(key),
                    epoch: EpochNumber::from_u64(height),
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
            if may && seats.len() < self.chain.max_validators && seats.iter().all(|other| other.key != seat.key) {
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
    use aevor_core::tee::TeePlatform;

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
            node.chain.height += 1;
            node.attendance = Some(there.iter().map(|n| key(*n)).collect());
            node.close_height(false);
        }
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
        assert!(node.is_away(&key(4)) && node.is_back(&account(3)).is_err());
        assert_eq!(node.stake_of(account(4)), Amount(1_000), "the first time costs no stake");
        // The next epoch does not bring it back by itself.
        pass(&mut node, 85, &[1, 2, 3]);
        assert_eq!(list(&node), [1, 2, 3]);
        node.is_back(&account(4)).unwrap();
        pass(&mut node, 1, &[1, 2, 3]);
        assert_eq!(list(&node), [1, 2, 3, 4]);
        // One after another, down to the last, which goes on.
        for there in [&[1u8, 2, 3][..], &[1, 2], &[1], &[]] {
            pass(&mut node, MISSED_UNTIL_OUT + 1, there);
        }
        assert_eq!(list(&node), [1]);
    }

    #[test]
    fn vanishing_again_and_again_or_for_long_costs_the_validator_and_nobody_else() {
        let mut node = node("punished", 4);
        for time in 1..=3u128 {
            pass(&mut node, MISSED_UNTIL_OUT, &[1, 2, 3]);
            assert_eq!(node.stake_of(account(4)), Amount(if time < 3 { 1_000 } else { 990 }), "time {time}");
            node.is_back(&account(4)).unwrap();
            pass(&mut node, 2, &[1, 2, 3, 4]);
        }
        assert_eq!(node.stake_of(account(104)), Amount(500), "whoever delegated to it loses nothing");
        assert_eq!(list(&node), [1, 2, 3, 4]);

        pass(&mut node, MISSED_UNTIL_OUT, &[1, 2, 4]);
        assert_eq!(node.stake_of(account(3)), Amount(1_000));
        pass(&mut node, 101, &[1, 2, 4]);
        assert_eq!(node.stake_of(account(3)), Amount(990), "away for more than an epoch");
        pass(&mut node, 300, &[1, 2, 4]);
        assert_eq!(node.stake_of(account(3)), Amount(990), "once for each absence");
        // After two weeks without vanishing it is forgotten.
        node.is_back(&account(3)).unwrap();
        pass(&mut node, 1_500, &[1, 2, 3, 4]);
        assert!(node.chain.vanished.is_empty() && node.chain.missed.is_empty());
    }

    #[test]
    fn whoever_was_punished_while_away_does_not_come_back() {
        let mut node = node("barred", 4);
        node.set_min_validator_stake(Amount::ZERO);
        pass(&mut node, MISSED_UNTIL_OUT, &[1, 2, 3]);
        let severity = ViolationSeverity::Serious;
        node.bar(&SlashingRecord { validator: Hash256(key(4)), epoch: EpochNumber::from_u64(0), amount_slashed: Amount::ZERO, severity });
        node.is_back(&account(4)).unwrap();
        pass(&mut node, 2, &[1, 2, 3]);
        assert_eq!(list(&node), [1, 2, 3]);
    }

    #[test]
    fn an_outage_of_many_costs_nobody_stake() {
        let mut node = node("outage", 6);
        pass(&mut node, 300, &[1, 2, 3, 4]);
        assert_eq!(list(&node), [1, 2, 3, 4]);
        assert!((1..=6).all(|n| node.stake_of(account(n)) == Amount(1_000)));
        assert_eq!(node.declared_platform(&key(5)).unwrap_or(TeePlatform::Simulation), TeePlatform::Simulation);
    }
}
