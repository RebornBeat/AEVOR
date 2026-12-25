//! One home for every account (`29` §1.4): which validator alone may change it.
//!
//! Every account belongs to one of 65,536 partitions, by the first two bytes of its address.
//! The home of a partition follows from the list of validators: each gets a number from the
//! partition and its own account, and the highest wins. So all nodes know the same homes without
//! anybody deciding, and when a validator leaves the list only its own partitions move.

use aevor_core::primitives::Address;

use super::{LaneBlock, NodeEngine};
use crate::{NodeError, NodeResult};

const PARTITIONS: usize = 1 << 16;

fn partition(account: &Address) -> usize {
    usize::from(u16::from_be_bytes([account.0[0], account.0[1]]))
}

/// The number a validator gets for a partition (the finalizer of `SplitMix64`).
fn mixed(seed: u64, partition: u64) -> u64 {
    let mut x = seed ^ partition.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// The homes of all partitions for one list of validators.
#[derive(Clone, Debug, Default)]
pub(crate) struct Homes {
    /// Sorted.
    validators: Vec<Address>,
    /// For each partition the place of its home in the list; empty without a list.
    table: Vec<u32>,
}

impl Homes {
    pub fn new(mut validators: Vec<Address>) -> Self {
        use rayon::prelude::*;
        validators.sort_unstable_by_key(|v| v.0);
        validators.dedup();
        if validators.is_empty() {
            return Self::default();
        }
        // One hash for each validator, and from there a cheap mix for each partition: a hash
        // for each pair took seconds with a thousand validators.
        let seeds: Vec<u64> = validators
            .iter()
            .map(|validator| {
                let mut h = aevor_crypto::hash::Blake3Hasher::new();
                h.update(b"aevor-home");
                h.update(&validator.0);
                let hash = h.finalize().0 .0;
                u64::from_le_bytes(std::array::from_fn(|i| hash[i]))
            })
            .collect();
        let best = |partition: usize| {
            let highest = (0..seeds.len()).max_by_key(|n| mixed(seeds[*n], partition as u64)).unwrap_or(0);
            u32::try_from(highest).unwrap_or(0)
        };
        let table = (0..PARTITIONS).into_par_iter().map(best).collect();
        Self { validators, table }
    }

    /// Whether they are the homes for these validators.
    pub fn are_for(&self, validators: &[Address]) -> bool {
        self.validators.len() == validators.len() && validators.iter().all(|v| self.validators.binary_search_by_key(&v.0, |a| a.0).is_ok())
    }

    /// The validator that is home to `account`; `None` without a list.
    pub fn of(&self, account: &Address) -> Option<&Address> {
        self.validators.get(*self.table.get(partition(account))? as usize)
    }
}

impl NodeEngine {
    /// Whether this validator is home to `sender`, so that its transactions run here.
    #[must_use]
    pub fn sender_is_assigned_to_self(&self, sender: &Address) -> bool {
        // Alone, or outside of rounds: everything is at home here.
        self.homes.of(sender).is_none_or(|home| *home == self.attestation_address())
    }

    /// The validator that is home to `account`; `None` where there is no list.
    #[must_use]
    pub fn home_of(&self, account: &Address) -> Option<Address> {
        self.homes.of(account).copied()
    }

    /// Refuse a lane that changes an account whose home is another validator. Every node checks
    /// this for every lane, so that even a broken TEE reaches only the accounts at home with it.
    /// Payments to others are additions and allowed everywhere. A validator's own account may
    /// speak in its own lane: it reports misbehaviour and says what it thinks about the rules.
    /// Stake taken as a punishment is elsewhere too; such lanes every node runs itself.
    pub(crate) fn check_homes(&self, lane: &LaneBlock) -> NodeResult<()> {
        self.check_homes_at(lane, self.chain.height, false)
    }

    /// As [`Self::check_homes`], for a lane that builds on the checkpoint at height `base`.
    /// `stakes_too`: it may not touch the stake of others either.
    pub(crate) fn check_homes_at(&self, lane: &LaneBlock, base: u64, stakes_too: bool) -> NodeResult<()> {
        let producer = aevor_core::primitives::PublicKey(lane.attestation.producer.0).to_address();
        let delta = &lane.delta;
        let changed = delta.balances.iter().map(|(account, _)| account);
        let changed = changed
            .chain(delta.nonces.iter().map(|(account, _)| account))
            .chain(delta.delegations.iter().map(|(account, _)| account))
            .chain(delta.stakes.iter().filter(|_| stakes_too).map(|(account, _)| account));
        for account in changed {
            if *account != producer && self.homes.of(account).is_some_and(|home| *home != producer) {
                return Err(NodeError::SubsystemCrash {
                    subsystem: "macro_dag".to_string(),
                    reason: format!("lane {} changes account {account:?}, which has another home", lane.lane_id),
                });
            }
        }
        self.check_calls(lane, producer, base)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn validators(n: u8) -> Vec<Address> {
        (0..n).map(|v| Address([v; 32])).collect()
    }

    /// `cargo test -p node --lib what_a_new_list_costs -- --ignored --nocapture`
    #[test]
    #[ignore = "a measurement"]
    fn what_a_new_list_costs() {
        for n in [4usize, 100, 1_000] {
            let list = (0..n).map(|v| Address(std::array::from_fn(|i| v.to_le_bytes().get(i).copied().unwrap_or(9)))).collect();
            let start = std::time::Instant::now();
            assert_eq!(Homes::new(list).table.len(), PARTITIONS);
            println!("{n} validators: {:?}", start.elapsed());
        }
    }

    #[test]
    fn work_is_shared_evenly_and_only_the_homes_of_those_who_leave_move() {
        let ten = Homes::new(validators(10));
        let mut each = [0usize; 10];
        ten.table.iter().for_each(|home| each[*home as usize] += 1);
        assert!(each.iter().all(|n| n.abs_diff(PARTITIONS / 10) < PARTITIONS / 100), "{each:?}");

        // The order in which they are named does not matter.
        let mut other = validators(10);
        other.reverse();
        assert_eq!(Homes::new(other.clone()).table, ten.table);
        assert!(ten.are_for(&other) && !ten.are_for(&other[1..]));

        let gone = Address([3; 32]);
        let nine = Homes::new(validators(10).into_iter().filter(|v| *v != gone).collect());
        let account = |p: usize| Address(std::array::from_fn(|i| if i < 2 { p.to_be_bytes()[6 + i] } else { 0 }));
        for p in 0..PARTITIONS {
            let (before, after) = (ten.of(&account(p)).unwrap(), nine.of(&account(p)).unwrap());
            assert!(before == after || *before == gone, "partition {p} moved from one that stays");
            assert_ne!(*after, gone);
        }
        assert_eq!(Homes::new(Vec::new()).of(&gone), None);
    }
}
