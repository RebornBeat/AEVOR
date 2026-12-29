//! Calls, and what they need (`29` §1.5; `35` A27, A50).
//!
//! A call takes everything it needs, from whatever lane, into its execution lane at once, at its place
//! in the one order, and gives it back in its next version. So no call holds one thing and waits for
//! another, and two calls can never wait for each other. That it runs once follows from the version of
//! its sender's account that it uses.
//!
//! Only something that is away in a side lane, as with private work, can keep a call waiting. The gas it
//! may still use is set aside, and it runs with the checkpoint with which that thing is back, for
//! everybody alike. After [`LONGEST_WAIT`] it fails instead and is paid back.
//!
//! The calls that wait, and what is away, stand in the state: in the record of an account that belongs to
//! nobody, that of the partition in which the object lies.

use std::collections::{BTreeMap, HashMap, HashSet};

use aevor_core::primitives::{Address, Amount, Hash256, ObjectId};
use aevor_core::storage::WaitingCall;
use aevor_core::transaction::{SignedTransaction, Transaction, TransactionType};
use aevor_vm::cross_contract::whole_partition_id;

use super::NodeEngine;

/// How long a call waits for something that is away, in milliseconds of the chain's time (`35` W18). A long
/// queue that moves on fails nobody.
const LONGEST_WAIT: u64 = 20_000;

/// What becomes of calls that cannot run at once.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CallChanges {
    /// Calls that wait from now on, each at the partition of what it waits for, with the money set aside
    /// for it.
    pub waits: Vec<(Address, WaitingCall)>,
    /// Calls that no longer wait, and the money that was set aside for them. Only with a checkpoint.
    pub ended: Vec<(Address, Hash256, u128)>,
}

impl CallChanges {
    /// Money added to what is set aside, and taken from it.
    pub fn set_aside(&self) -> (u128, u128) {
        let added = self.waits.iter().fold(0u128, |sum, (_, call)| sum.saturating_add(call.set_aside.0));
        let taken = self.ended.iter().fold(0u128, |sum, (_, _, amount)| sum.saturating_add(*amount));
        (added, taken)
    }
}

/// Which calls run now, and which wait.
#[derive(Default)]
pub(super) struct Calls {
    /// To be run now, those that waited first.
    pub here: Vec<SignedTransaction>,
    /// Those among them that have waited: their gas was set aside when they were entered.
    pub waited: BTreeMap<Hash256, WaitingCall>,
    /// Those that have waited too long. All that was set aside goes back.
    pub given_up: Vec<WaitingCall>,
    /// Newly set aside, by sender.
    pub set_aside: Vec<(Address, u128)>,
    pub changes: CallChanges,
}

/// The account whose record tells what is away in the partition of `id`, and who waits for it.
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

/// The code that an upgrade replaces: its payload begins with the address of the contract.
pub(super) fn upgraded_code(tx: &Transaction) -> Option<ObjectId> {
    let address = tx.payload.first_chunk::<32>()?;
    Some(aevor_vm::cross_contract::contract_code_object_id(&Address(*address)))
}

/// Every object it may touch. A contract declared as a whole stands for its whole partition.
/// What it only looks at is not among them.
fn touched(tx: &Transaction) -> Vec<ObjectId> {
    match tx.tx_type {
        TransactionType::Deploy => vec![aevor_vm::cross_contract::contract_code_object_id(&deployed_address(tx))],
        TransactionType::Upgrade => upgraded_code(tx).into_iter().collect(),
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

impl NodeEngine {
    /// The first thing that `tx` needs and that is away in a side lane.
    fn needs_what_is_away(&self, tx: &Transaction) -> Option<ObjectId> {
        if self.ledger.lent.is_empty() {
            return None;
        }
        touched(tx).into_iter().find(|id| self.is_away_now(id))
    }

    /// Whether this object is away in a side lane.
    pub(super) fn is_away_now(&self, id: &ObjectId) -> bool {
        let at = place(&id.0 .0);
        let whole = whole_partition_id(&at);
        self.ledger.lent.get(&at).is_some_and(|away| *id == whole && !away.is_empty() || away.iter().any(|loan| loan.object == *id || loan.object == whole))
    }

    /// Which of `txs`, that were let in just now, run here and now, and which have to wait.
    pub(super) fn set_out(&self, txs: Vec<SignedTransaction>) -> Calls {
        let mut calls = Calls::default();
        for tx in txs {
            let Some(away) = self.needs_what_is_away(&tx.transaction) else {
                calls.here.push(tx);
                continue;
            };
            let price = self.price_for(&tx);
            let gas = tx.transaction.gas_limit.0.saturating_sub(tx.basic_gas());
            let set_aside = Amount::from_nano(u128::from(gas).saturating_mul(u128::from(price)));
            let balance = self.balance_of(tx.sender());
            calls.set_aside.push((tx.sender(), set_aside.0));
            let call = WaitingCall { tx, price, set_aside, balance, since: self.chain.time, by: self.lane_owner() };
            calls.changes.waits.push((place(&away.0 .0), call));
        }
        calls
    }

    /// The calls that can run with this checkpoint, because nothing they need is away any more, in the order in
    /// which they came; and those that have waited for too long.
    pub(super) fn those_that_waited(&self) -> Calls {
        let mut waiting: Vec<(Address, &WaitingCall)> = self.ledger.waiting.iter().flat_map(|(at, calls)| calls.iter().map(move |call| (*at, call))).collect();
        waiting.sort_unstable_by_key(|(_, call)| (call.since, std::cmp::Reverse(call.price), call.tx.hash().0));
        let mut calls = Calls::default();
        for (at, call) in waiting {
            // If its lane was taken off meanwhile, it is as if its time were over (`35` A50, 6).
            let gone = !self.chain.lanes.is_approved(call.tx.transaction.lane);
            let free = !gone && self.needs_what_is_away(&call.tx.transaction).is_none();
            if !free && !gone && self.chain.time <= call.since.saturating_add(LONGEST_WAIT) {
                continue;
            }
            calls.changes.ended.push((at, call.tx.hash(), call.set_aside.0));
            if free {
                calls.here.push(call.tx.clone());
                calls.waited.insert(call.tx.hash(), call.clone());
            } else {
                calls.given_up.push(call.clone());
            }
        }
        calls
    }

    /// The account of the validator whose piece is being worked out: this one's, or that of another
    /// whose piece is run again.
    pub(super) fn lane_owner(&self) -> Address {
        self.running_lane_of.unwrap_or_else(|| self.attestation_address())
    }

    /// Whether a call that was entered waits for something.
    #[cfg(test)]
    pub(crate) fn waiting_calls(&self) -> Vec<(Address, WaitingCall)> {
        self.ledger.waiting.iter().flat_map(|(at, calls)| calls.iter().map(|call| (*at, call.clone()))).collect()
    }

    #[cfg(test)]
    pub(crate) fn dropped_reasons(&self) -> Vec<&'static str> {
        self.dropped.all()
    }

    #[cfg(test)]
    pub(crate) fn no_calls_under_way(&self) -> bool {
        self.ledger.waiting.is_empty() && self.ledger.lent.is_empty()
    }

    /// For tests: these objects go away into a side lane for somebody's work, and those come back. (With private
    /// lanes, P-19, a signed object does that.)
    #[cfg(test)]
    pub(crate) fn lend_for_test(&mut self, away: &[(ObjectId, Hash256)], back: &[(ObjectId, Hash256)]) {
        let since = self.chain.time;
        for (object, to) in back {
            self.ledger.change_lent(&place(&object.0 .0), |lent| lent.retain(|loan| (loan.object, loan.to) != (*object, *to)));
        }
        for (object, to) in away {
            self.ledger.change_lent(&place(&object.0 .0), |lent| {
                lent.push(aevor_core::storage::Loan { object: *object, to: *to, since });
                lent.sort_unstable_by_key(|loan| loan.object.0 .0);
            });
        }
        self.keep();
    }

    #[cfg(test)]
    pub(crate) fn object(&self, id: &ObjectId) -> Option<aevor_storage::objects::ObjectRecord> {
        self.executor.object(id).unwrap()
    }

    /// All money there is, wherever it is.
    #[cfg(test)]
    pub(crate) fn all_money(&self) -> u128 {
        let ledger = &self.ledger;
        let held: u128 = ledger.balances.values().chain(ledger.stakes.values()).map(|amount| amount.0).sum();
        let returning: u128 = ledger.unbonding.values().flatten().map(|(amount, _)| amount.0).sum();
        let with_calls: u128 = ledger.waiting.values().flatten().map(|call| call.set_aside.0).sum();
        held + returning + with_calls + self.money_on_its_way()
    }

    /// Bring the queues up to date with what a piece or a checkpoint did.
    pub(super) fn apply_calls(&mut self, changes: &CallChanges) {
        // Each queue is written once, however many calls come and go.
        let mut queues: BTreeMap<[u8; 32], (HashSet<Hash256>, Vec<WaitingCall>)> = BTreeMap::new();
        for (at, hash, _) in &changes.ended {
            queues.entry(at.0).or_default().0.insert(*hash);
        }
        for (at, call) in &changes.waits {
            queues.entry(at.0).or_default().1.push(call.clone());
        }
        for (at, (gone, come)) in queues {
            self.ledger.change_waiting(&Address(at), |calls| {
                calls.retain(|call| !gone.contains(&call.tx.hash()));
                calls.extend(come);
                // Whoever came first, then whoever pays more. The same whichever piece is laid first.
                calls.sort_unstable_by_key(|call| (call.since, std::cmp::Reverse(call.price), call.tx.hash().0));
            });
        }
    }

    /// Whether what a piece says of calls that have to wait still holds: what they wait for is away.
    pub(super) fn still_have_to_wait(&self, changes: &CallChanges) -> bool {
        changes.waits.iter().all(|(_, call)| self.needs_what_is_away(&call.tx.transaction).is_some())
    }

    /// The calls that a checkpoint has let run or given up, as they waited.
    pub(super) fn ended_calls(&self, changes: &CallChanges) -> Vec<SignedTransaction> {
        let waiting: HashMap<Hash256, &WaitingCall> = changes.ended.iter().filter_map(|(at, ..)| self.ledger.waiting.get(at)).flatten().map(|call| (call.tx.hash(), call)).collect();
        changes.ended.iter().filter_map(|(_, hash, _)| waiting.get(hash)).map(|call| call.tx.clone()).collect()
    }
}
