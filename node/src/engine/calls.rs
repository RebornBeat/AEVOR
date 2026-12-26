//! Calls run at the home of what they change (`29` §1.5).
//!
//! The sender's home checks the signature, uses up the nonce, takes the fee for the size and
//! sets the rest of the gas limit aside. If all the objects a call declares are at home there,
//! it runs at once. Otherwise it goes from partition to partition, from the highest that it
//! touches to the lowest. Each on the way lends its objects, and the last one runs the call,
//! gives the objects back and pays back what is left. Everybody takes partitions in this one
//! order, so no two calls can wait for each other (`docs/review/models/lending_order.py`).
//!
//! The calls that wait, and what is lent to whom, are part of the partition's state, in the
//! record of an account that belongs to nobody. So a new home finds the queue as the old one
//! left it.

use std::collections::{BTreeMap, HashMap, HashSet};

use aevor_core::primitives::{Address, Amount, Hash256, ObjectId};
use aevor_core::storage::{Loan, WaitingCall};
use aevor_core::transaction::{created_object_id, SignedTransaction, Transaction, TransactionType};
use aevor_storage::objects::ObjectRecord;
use aevor_vm::cross_contract::whole_partition_id;

use super::{LaneBlock, NodeEngine};
use crate::{NodeError, NodeResult};

/// Heights an object may be lent to one call. After that those who wait for it fail and are
/// paid back. A long queue that moves on fails nobody. In `29` it is two checkpoints; they
/// come with step 6.
const LONGEST_LOAN: u64 = 20;

/// What a lane does with calls that are on their way.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CallChanges {
    /// Calls sent to another partition, with the money set aside for them.
    pub passed: Vec<(Address, WaitingCall)>,
    /// Calls taken out of the queue of a partition at home here, and the money that came with them.
    pub taken: Vec<(Address, Hash256, u128)>,
    /// Objects at home here, lent to a call that went on.
    pub lent: Vec<(ObjectId, Hash256)>,
    /// Objects given back, wherever they are at home.
    pub returned: Vec<(ObjectId, Hash256)>,
}

impl CallChanges {
    /// Money added to what is set aside, and taken from it.
    pub fn set_aside(&self) -> (u128, u128) {
        let added = self.passed.iter().fold(0u128, |sum, (_, call)| sum.saturating_add(call.set_aside.0));
        let taken = self.taken.iter().fold(0u128, |sum, (_, _, amount)| sum.saturating_add(*amount));
        (added, taken)
    }
}

/// What a lane runs and what it sends on.
#[derive(Default)]
pub(super) struct Routed {
    /// To be run here, those that waited first.
    pub here: Vec<SignedTransaction>,
    /// Those among them that came from a queue: their gas was set aside elsewhere.
    pub came: BTreeMap<Hash256, WaitingCall>,
    /// Those that waited too long. All that was set aside goes back.
    pub given_up: Vec<WaitingCall>,
    /// Newly set aside, by sender.
    pub set_aside: Vec<(Address, u128)>,
    pub changes: CallChanges,
}

/// The account whose record holds the queue of the partition of `id`.
pub(super) fn place(id: &[u8; 32]) -> Address {
    let mut place = [0; 32];
    place[..2].copy_from_slice(&id[..2]);
    Address(place)
}

/// The address of the contract that this transaction deploys.
pub(crate) fn deployed_address(tx: &Transaction) -> Address {
    let mut hasher = aevor_crypto::hash::Blake3Hasher::new();
    hasher.update(b"aevor-deploy-v1");
    hasher.update(&tx.sender.0);
    hasher.update(&tx.nonce.0.to_be_bytes());
    Address(hasher.finalize().0 .0)
}

/// Every object it may touch. A contract declared as a whole stands for its whole partition.
/// What it only looks at elsewhere is not among them.
fn touched(tx: &Transaction) -> Vec<ObjectId> {
    let code = |address| vec![aevor_vm::cross_contract::contract_code_object_id(&address)];
    match tx.tx_type {
        TransactionType::Deploy => code(deployed_address(tx)),
        TransactionType::Upgrade => {
            let target = tx.payload.get(..32).and_then(|bytes| bytes.try_into().ok());
            target.map(|bytes| code(Address(bytes))).unwrap_or_default()
        }
        TransactionType::Call => {
            let mut all = tx.declared_read_set();
            all.extend(tx.declared_write_set());
            all.extend(tx.declared_contracts().iter().map(|(contract, _)| whole_partition_id(contract)));
            all.sort_unstable_by_key(|id| id.0 .0);
            all.dedup();
            all
        }
        _ => Vec::new(),
    }
}

fn refused(lane: &LaneBlock, reason: &str) -> NodeError {
    NodeError::SubsystemCrash {
        subsystem: "macro_dag".to_string(),
        reason: format!("lane {}: {reason}", lane.lane_id),
    }
}

/// While a lane decides what runs where.
struct Work<'a> {
    engine: &'a NodeEngine,
    routed: Routed,
    /// Objects lent to a call, before this lane and by it, and since when.
    lent: HashMap<ObjectId, (Hash256, u64)>,
    /// Objects somebody further ahead waits for.
    waited_for: HashSet<ObjectId>,
}

impl Work<'_> {
    /// Take a call as far as this validator can, from the partition where it stands.
    fn advance(&mut self, call: WaitingCall, stands: Option<Address>) {
        let hash = call.tx.hash();
        let objects = touched(&call.tx.transaction);
        let mut places: Vec<Address> = objects.iter().map(|id| place(&id.0 .0)).collect();
        places.sort_unstable_by_key(|at| std::cmp::Reverse(at.0));
        places.dedup();
        let start = stands.and_then(|at| places.iter().position(|p| *p == at)).unwrap_or(0);
        let mut lending = Vec::new();
        for (n, at) in places.iter().enumerate().skip(start) {
            let there: Vec<ObjectId> = objects.iter().filter(|id| place(&id.0 .0) == *at).copied().collect();
            let mut goes = !self.engine.is_home_of(at);
            if !goes {
                let lent_since = self.lent_to_others(&there, at, hash);
                if lent_since.is_some() || self.somebody_is_first(&there, at) {
                    self.waited_for.extend(there.iter().copied());
                    if stands == Some(*at) {
                        if lent_since.is_some_and(|since| self.engine.chain.height > since.saturating_add(LONGEST_LOAN)) {
                            self.leave(&call, *at);
                            self.give_back(&objects, hash);
                            self.routed.given_up.push(call);
                        }
                        return;
                    }
                    goes = true;
                }
            }
            if goes {
                match stands {
                    Some(from) => self.leave(&call, from),
                    None => self.routed.set_aside.push((call.tx.sender(), call.set_aside.0)),
                }
                let since = self.engine.chain.height;
                self.lent.extend(lending.iter().map(|id| (*id, (hash, since))));
                self.routed.changes.lent.extend(lending.into_iter().map(|id| (id, hash)));
                self.routed.changes.passed.push((*at, WaitingCall { since, ..call }));
                return;
            }
            if n + 1 < places.len() {
                lending.extend(there);
            }
        }
        if let Some(from) = stands {
            self.leave(&call, from);
            self.give_back(&objects, hash);
            self.routed.here.push(call.tx.clone());
            self.routed.came.insert(hash, call);
        } else {
            self.routed.here.push(call.tx);
        }
    }

    /// Since when somebody else has what a call needs of the partition `at`.
    fn lent_to_others(&self, there: &[ObjectId], at: &Address, hash: Hash256) -> Option<u64> {
        let whole = whole_partition_id(at);
        let others = |(to, since): &(Hash256, u64)| (*to != hash).then_some(*since);
        if there.contains(&whole) {
            let here = self.lent.iter().filter(|(id, _)| place(&id.0 .0) == *at);
            return here.filter_map(|(_, loan)| others(loan)).min();
        }
        let one = there.iter().filter_map(|id| self.lent.get(id)).filter_map(others).min();
        one.into_iter().chain(self.lent.get(&whole).and_then(others)).min()
    }

    /// Whether somebody further ahead waits for any of it.
    fn somebody_is_first(&self, there: &[ObjectId], at: &Address) -> bool {
        let whole = whole_partition_id(at);
        if there.contains(&whole) {
            return self.waited_for.iter().any(|id| place(&id.0 .0) == *at);
        }
        self.waited_for.contains(&whole) || there.iter().any(|id| self.waited_for.contains(id))
    }

    fn leave(&mut self, call: &WaitingCall, from: Address) {
        self.routed.changes.taken.push((from, call.tx.hash(), call.set_aside.0));
    }

    fn give_back(&mut self, objects: &[ObjectId], hash: Hash256) {
        for id in objects {
            if self.lent.get(id).is_some_and(|(to, _)| *to == hash) {
                self.lent.remove(id);
                self.routed.changes.returned.push((*id, hash));
            }
        }
    }
}

impl NodeEngine {
    /// The account whose lane is being worked out: this validator's, or that of another
    /// whose lane is run again.
    pub(super) fn lane_owner(&self) -> Address {
        self.running_lane_of.unwrap_or_else(|| self.attestation_address())
    }

    pub(super) fn is_home_of(&self, account: &Address) -> bool {
        self.homes.of(account).is_none_or(|home| *home == self.lane_owner()) && !self.moves_away(account)
    }

    /// Whether the next list of validators gives `account` another home. Until then nobody
    /// touches it in a new lane, so that none is left out of the checkpoint that moves it.
    pub(super) fn moves_away(&self, account: &Address) -> bool {
        self.homes_next.as_ref().is_some_and(|next| next.of(account) != self.homes.of(account))
    }

    /// Who runs what: first the calls that wait at home here, then `new`, which were let in
    /// just now.
    pub(super) fn route(&self, new: Vec<SignedTransaction>) -> Routed {
        let mut work = Work { engine: self, routed: Routed::default(), lent: self.all_lent(), waited_for: HashSet::new() };
        let mut queues: Vec<_> = self.ledger.waiting.iter().filter(|(at, _)| self.is_home_of(at)).collect();
        queues.sort_unstable_by_key(|(at, _)| at.0);
        for (at, calls) in queues {
            for call in calls {
                work.advance(call.clone(), Some(*at));
            }
        }
        for tx in new {
            let price = self.price_for(&tx);
            let gas = tx.transaction.gas_limit.0.saturating_sub(tx.basic_gas());
            let set_aside = Amount::from_nano(u128::from(gas).saturating_mul(u128::from(price)));
            let balance = self.balance_of(tx.sender());
            work.advance(WaitingCall { tx, price, set_aside, balance, since: self.chain.height }, None);
        }
        work.routed
    }

    /// Whether a call waits at a partition at home here.
    #[must_use]
    pub fn calls_wait_here(&self) -> bool {
        self.ledger.waiting.keys().any(|at| self.is_home_of(at))
    }

    #[cfg(test)]
    pub(crate) fn dropped_reasons(&self) -> Vec<&'static str> {
        self.dropped.all()
    }

    #[cfg(test)]
    pub(crate) fn waiting_calls(&self) -> Vec<(Address, WaitingCall)> {
        self.ledger.waiting.iter().flat_map(|(at, calls)| calls.iter().map(|call| (*at, call.clone()))).collect()
    }

    #[cfg(test)]
    pub(crate) fn no_calls_under_way(&self) -> bool {
        self.ledger.waiting.is_empty() && self.ledger.lent.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn lend_for_test(&mut self, changes: &CallChanges) {
        self.apply_calls(changes);
        self.keep();
    }

    #[cfg(test)]
    pub(crate) fn object(&self, id: &ObjectId) -> Option<ObjectRecord> {
        self.executor.object(id).unwrap()
    }

    /// All money there is, wherever it is.
    #[cfg(test)]
    pub(crate) fn all_money(&self) -> u128 {
        let ledger = &self.ledger;
        let held: u128 = ledger.balances.values().chain(ledger.stakes.values()).map(|amount| amount.0).sum();
        let returning: u128 = ledger.unbonding.values().flatten().map(|(amount, _)| amount.0).sum();
        let with_calls: u128 = ledger.waiting.values().flatten().map(|call| call.set_aside.0).sum();
        held + returning + with_calls
    }

    /// Bring queues and loans up to date with what a lane did.
    pub(super) fn apply_calls(&mut self, changes: &CallChanges) {
        self.apply_calls_at(changes, self.chain.height);
    }

    /// As [`Self::apply_calls`], for a lane that builds on the checkpoint at height `since`.
    pub(super) fn apply_calls_at(&mut self, changes: &CallChanges, since: u64) {
        // Each queue is written once, however many calls come and go.
        let mut queues: BTreeMap<[u8; 32], (HashSet<Hash256>, Vec<WaitingCall>)> = BTreeMap::new();
        for (at, hash, _) in &changes.taken {
            queues.entry(at.0).or_default().0.insert(*hash);
        }
        for (at, call) in &changes.passed {
            queues.entry(at.0).or_default().1.push(call.clone());
        }
        for (at, (gone, come)) in queues {
            self.ledger.change_waiting(&Address(at), |calls| {
                calls.retain(|call| !gone.contains(&call.tx.hash()));
                calls.extend(come);
                // Whoever came first, then whoever pays more. The same whichever lane is
                // applied first.
                calls.sort_unstable_by_key(|call| (call.since, std::cmp::Reverse(call.price), call.tx.hash().0));
            });
        }
        let mut loans: BTreeMap<[u8; 32], (HashSet<(ObjectId, Hash256)>, Vec<Loan>)> = BTreeMap::new();
        for back in &changes.returned {
            loans.entry(place(&back.0 .0 .0).0).or_default().0.insert(*back);
        }
        for (object, to) in &changes.lent {
            loans.entry(place(&object.0 .0).0).or_default().1.push(Loan { object: *object, to: *to, since });
        }
        for (at, (back, new)) in loans {
            self.ledger.change_lent(&Address(at), |lent| {
                // It may have been lent again already, to another call.
                lent.retain(|loan| !back.contains(&(loan.object, loan.to)));
                lent.extend(new);
                lent.sort_unstable_by_key(|loan| loan.object.0 .0);
            });
        }
    }

    /// The calls in these queues, by their hash.
    fn waiting_at<'a>(&self, places: impl Iterator<Item = &'a Address>) -> HashMap<Hash256, (Address, &WaitingCall)> {
        let places: HashSet<Address> = places.copied().collect();
        let queues = places.into_iter().filter_map(|at| Some((at, self.ledger.waiting.get(&at)?)));
        queues.flat_map(|(at, calls)| calls.iter().map(move |call| (call.tx.hash(), (at, call)))).collect()
    }

    /// The calls a lane took out of the queues.
    pub(super) fn calls_taken_by(&self, lane: &LaneBlock) -> Vec<SignedTransaction> {
        let taken = &lane.delta.calls.taken;
        let waiting = self.waiting_at(taken.iter().map(|(at, _, _)| at));
        taken.iter().filter_map(|(_, hash, _)| waiting.get(hash)).map(|(_, call)| call.tx.clone()).collect()
    }

    /// Every object that is lent, the call that has it, and since when.
    fn all_lent(&self) -> HashMap<ObjectId, (Hash256, u64)> {
        self.ledger.lent.values().flatten().map(|loan| (loan.object, (loan.to, loan.since))).collect()
    }

    /// Refuse a lane that takes calls which are not its own, sends on what nobody gave it, or
    /// changes objects that are neither at home with it nor lent to a call it runs. Every node
    /// checks this without running anything.
    pub(super) fn check_calls(&self, lane: &LaneBlock, producer: Address, base: u64) -> NodeResult<()> {
        let calls = &lane.delta.calls;
        let at_home = |account: &Address| self.homes.of(account).is_none_or(|home| *home == producer);
        let lent = self.all_lent();
        let waiting = self.waiting_at(calls.taken.iter().map(|(at, _, _)| at));
        let mut taken: HashMap<Hash256, &WaitingCall> = HashMap::new();
        for (at, hash, amount) in &calls.taken {
            let call = waiting.get(hash).filter(|(stands, call)| stands == at && call.set_aside.0 == *amount && at_home(at));
            let call = call.map(|(_, call)| *call).ok_or_else(|| refused(lane, "takes a call that does not wait there"))?;
            if taken.insert(*hash, call).is_some() {
                return Err(refused(lane, "takes a call twice"));
            }
        }
        let mut passed = HashSet::new();
        for (_, call) in &calls.passed {
            let hash = call.tx.hash();
            let sound = match taken.get(&hash) {
                Some(before) => WaitingCall { since: before.since, ..call.clone() } == **before,
                None => at_home(&call.tx.sender()),
            };
            if !sound || call.since != base || !passed.insert(hash) {
                return Err(refused(lane, "sends on a call that is not its to send"));
            }
        }
        // An object may come back and be lent again in one lane.
        let back: HashSet<ObjectId> = calls.returned.iter().map(|(id, _)| *id).collect();
        let mut seen = HashSet::new();
        for (id, to) in &calls.lent {
            if !at_home(&place(&id.0 .0)) || lent.contains_key(id) && !back.contains(id) || !passed.contains(to) || !seen.insert(*id) {
                return Err(refused(lane, "lends an object that is not its to lend"));
            }
        }
        // A whole partition is lent only while nothing in it is, but to the same call.
        let loans = || {
            let before = lent.iter().filter(|(id, _)| !back.contains(id)).map(|(id, (has, _))| (*id, *has));
            before.chain(calls.lent.iter().copied())
        };
        let mut wholes: HashMap<Address, HashSet<Hash256>> = HashMap::new();
        for (id, to) in loans().filter(|(id, _)| *id == whole_partition_id(&place(&id.0 .0))) {
            wholes.entry(place(&id.0 .0)).or_default().insert(to);
        }
        if loans().any(|(id, has)| wholes.get(&place(&id.0 .0)).is_some_and(|to| to.len() > 1 || !to.contains(&has))) {
            return Err(refused(lane, "lends a partition of which something is lent already"));
        }
        let ended = |hash: &Hash256| taken.contains_key(hash) && !passed.contains(hash);
        seen.clear();
        for (id, to) in &calls.returned {
            if lent.get(id).is_none_or(|(has, _)| has != to) || !ended(to) || !seen.insert(*id) {
                return Err(refused(lane, "gives back an object that was not lent to its call"));
            }
        }
        let changed = || lane.delta.objects.iter().chain(&lane.delta.contract_code);
        let most_new = changed().count() as u64;
        for record in changed() {
            let id = &record.metadata.id;
            let whole = || lent.get(&whole_partition_id(&place(&id.0 .0)));
            let allowed = match (lent.get(id), whole()) {
                (Some((to, _)), _) => ended(to),
                (None, Some((to, _))) => {
                    let may = |call: &&WaitingCall| {
                        let whole = call.tx.transaction.declared_contracts();
                        whole.iter().any(|(contract, changes)| *changes && aevor_vm::cross_contract::is_part_of(record, contract, false))
                    };
                    ended(to) && taken.get(to).is_some_and(may)
                }
                (None, None) => {
                    at_home(&place(&id.0 .0))
                        || taken.values().any(|call| ended(&call.tx.hash()) && self.is_created_by(record, call, most_new))
                }
            };
            if !allowed {
                return Err(refused(lane, "changes an object that has another home"));
            }
        }
        // It must have worked on the state as it is: exactly at home and with what was lent to
        // it, for there is only one order. What it only looked at may have changed since.
        let is_true = |(id, version): &(ObjectId, u64)| {
            if !self.sharding.owns_object(id) {
                return Ok(());
            }
            let now = self.version_of(id)?;
            let at = place(&id.0 .0);
            let exactly = match lent.get(id).or_else(|| lent.get(&whole_partition_id(&at))) {
                Some((to, _)) => ended(to),
                None => at_home(&at),
            };
            if *version > now || exactly && *version != now {
                return Err(refused(lane, "worked on an object as it was not"));
            }
            Ok(())
        };
        use rayon::prelude::*;
        lane.delta.seen.par_iter().with_min_len(64).try_for_each(is_true)
    }

    /// The version of an object here, as a lane states it.
    fn version_of(&self, id: &ObjectId) -> NodeResult<u64> {
        let object = self.executor.object(id).map_err(|e| NodeError::SubsystemCrash { subsystem: "storage".to_string(), reason: e.to_string() })?;
        Ok(aevor_vm::objects::version_seen(object.as_ref()))
    }

    /// Whether something that a lane of another saw has changed here since, so that running it
    /// again would show something else.
    pub(super) fn has_changed_since(&self, seen: &[(ObjectId, u64)]) -> bool {
        seen.iter().any(|(id, version)| self.version_of(id).is_ok_and(|now| now > *version))
    }

    /// Whether `record` is a new object that `call` made. The network gives out these ids,
    /// so everybody can work out whether it is one, and nobody else can ever use it.
    fn is_created_by(&self, record: &ObjectRecord, call: &WaitingCall, most: u64) -> bool {
        let (id, sender) = (record.metadata.id, call.tx.sender());
        let maker = record.metadata.maker.unwrap_or(sender);
        matches!(self.executor.object(&id), Ok(None))
            && place(&id.0 .0) == place(&maker.0)
            && (0..most).any(|n| created_object_id(&maker, &sender, call.tx.transaction.nonce, n) == id)
    }
}
