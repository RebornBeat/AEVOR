//! Accounts and settings of the chain, and work that happens whole or not at
//! all (`29` §4.2).
//!
//! Every change of an account notes what was there before. That gives three
//! things at a cost that follows the number of changes, never the number of
//! accounts: taking changes back, storing just what changed, and working out the
//! new state root.

use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use aevor_core::primitives::{Address, Amount, LaneId};
use aevor_core::storage::{account_state_key, setting_state_key, AccountRecord, StateArea};

use super::NodeEngine;
use crate::{NodeError, NodeResult};

/// Parts of a table. Accounts of different parts can be changed at the same time.
const PARTS: usize = 16;

fn part_of(account: &Address) -> usize {
    usize::from(account.0[0]) * PARTS / 256
}

/// How many notes each part of a table had at some moment.
pub(crate) type Notes = [usize; PARTS];

/// One property of every account that has it.
#[derive(Clone, Debug)]
pub(crate) struct Table<V> {
    parts: [Part<V>; PARTS],
}

#[derive(Clone, Debug)]
struct Part<V> {
    rows: HashMap<Address, V>,
    /// What each change replaced, oldest first.
    undo: Vec<(Address, Option<V>)>,
}

impl<V> Part<V> {
    fn insert(&mut self, account: Address, value: V) {
        let before = self.rows.insert(account, value);
        self.undo.push((account, before));
    }

    fn since(&self, mark: usize) -> &[(Address, Option<V>)] {
        self.undo.get(mark..).unwrap_or_default()
    }
}

impl<V> Default for Table<V> {
    fn default() -> Self {
        Self { parts: std::array::from_fn(|_| Part { rows: HashMap::new(), undo: Vec::new() }) }
    }
}

impl<V> std::ops::Index<&Address> for Table<V> {
    type Output = V;

    fn index(&self, account: &Address) -> &V {
        &self.parts[part_of(account)].rows[account]
    }
}

impl<V> Table<V> {
    pub fn get(&self, account: &Address) -> Option<&V> {
        self.parts[part_of(account)].rows.get(account)
    }

    pub fn contains_key(&self, account: &Address) -> bool {
        self.get(account).is_some()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&Address, &V)> {
        self.parts.iter().flat_map(|part| &part.rows)
    }

    pub fn keys(&self) -> impl Iterator<Item = &Address> {
        self.iter().map(|(account, _)| account)
    }

    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.iter().map(|(_, value)| value)
    }

    pub fn is_empty(&self) -> bool {
        self.parts.iter().all(|part| part.rows.is_empty())
    }

    pub fn insert(&mut self, account: Address, value: V) {
        self.parts[part_of(&account)].insert(account, value);
    }

    pub fn remove(&mut self, account: &Address) {
        let part = &mut self.parts[part_of(account)];
        if let Some(before) = part.rows.remove(account) {
            part.undo.push((*account, Some(before)));
        }
    }

    /// As read from disk: nothing to take back.
    fn load(&mut self, account: Address, value: V) {
        self.parts[part_of(&account)].rows.insert(account, value);
    }

    fn mark(&self) -> Notes {
        std::array::from_fn(|n| self.parts[n].undo.len())
    }

    /// The accounts changed since `mark`, once for each change.
    fn changed_since(&self, mark: &Notes) -> impl Iterator<Item = Address> + '_ {
        let mark = *mark;
        self.parts.iter().zip(mark).flat_map(|(part, mark)| part.since(mark).iter().map(|(account, _)| *account))
    }

    fn forget_until(&mut self, mark: &Notes) {
        for (part, mark) in self.parts.iter_mut().zip(mark) {
            part.undo.drain(..*mark);
        }
    }

    fn take_back(&mut self, mark: &Notes) {
        for (part, mark) in self.parts.iter_mut().zip(mark) {
            for (account, value) in part.undo.drain((*mark).min(part.undo.len())..).rev() {
                match value {
                    Some(value) => drop(part.rows.insert(account, value)),
                    None => drop(part.rows.remove(&account)),
                }
            }
        }
    }
}

impl<V: Clone> Table<V> {
    /// The accounts changed since `mark`, with what they had then.
    pub fn before(&self, mark: &Notes) -> HashMap<Address, Option<V>> {
        let mut found = HashMap::new();
        for (account, value) in self.parts.iter().zip(mark).flat_map(|(part, mark)| part.since(*mark)) {
            found.entry(*account).or_insert_with(|| value.clone());
        }
        found
    }
}

impl<V: Send + Sync> Table<V> {
    /// Change many accounts, in the order given, but those of different parts side by side:
    /// `change` makes the new value from the one before. The result does not depend on how many
    /// cores there are.
    ///
    /// # Errors
    /// The first of `change`. Some others may have been made then; the unit of work takes them
    /// back.
    pub fn change_many<C: Sync, E: Send>(
        &mut self,
        changes: &[(Address, C)],
        change: impl Fn(&Address, Option<&V>, &C) -> Result<V, E> + Sync,
    ) -> Result<(), E> {
        let one = |part: &mut Part<V>, (account, by): &(Address, C)| {
            let value = change(account, part.rows.get(account), by)?;
            part.insert(*account, value);
            Ok(())
        };
        if changes.len() < 512 {
            return changes.iter().try_for_each(|by| one(&mut self.parts[part_of(&by.0)], by));
        }
        self.parts.par_iter_mut().enumerate().try_for_each(|(n, part)| {
            changes.iter().filter(|(account, _)| part_of(account) == n).try_for_each(|by| one(part, by))
        })
    }
}

/// The notes of one table since some moment: what each change replaced, oldest first.
#[derive(Debug)]
struct Was<V> {
    notes: Vec<(Address, Option<V>)>,
    /// The first note of every account, by account; made when first asked for.
    first: std::sync::OnceLock<Vec<usize>>,
}

impl<V: Clone> Was<V> {
    fn since(table: &Table<V>, mark: &Notes) -> Self {
        // All of one account are in one part, so they stay in order.
        Self { notes: table.parts.iter().zip(mark).flat_map(|(part, mark)| part.since(*mark)).cloned().collect(), first: std::sync::OnceLock::new() }
    }

    /// Several that follow each other as one: of each account the first note counts.
    fn first_of<'a>(all: impl Iterator<Item = &'a Self>) -> Self
    where
        V: 'a,
    {
        let mut known = HashSet::new();
        let notes = all.flat_map(|was| &was.notes).filter(|(account, _)| known.insert(*account)).cloned().collect();
        Self { notes, first: std::sync::OnceLock::new() }
    }

    fn get(&self, account: &Address) -> Option<Option<V>> {
        let first = self.first.get_or_init(|| {
            let mut places: Vec<usize> = (0..self.notes.len()).collect();
            places.sort_unstable_by_key(|at| (self.notes[*at].0 .0, *at));
            places.dedup_by_key(|at| self.notes[*at].0);
            places
        });
        first.binary_search_by_key(&account.0, |at| self.notes[*at].0 .0).ok().map(|at| self.notes[first[at]].1.clone())
    }
}

/// What accounts had at some moment, where it has changed since. Kept as the notes were made,
/// because hardly any is ever asked for. See [`Ledger::record_then`].
#[derive(Debug)]
pub(crate) struct Then {
    balances: Was<Amount>,
    stakes: Was<Amount>,
    delegations: Was<Vec<(Address, Amount)>>,
    tx_nonces: Was<u64>,
    unbonding: Was<Vec<Withdrawal>>,
    commitments: Was<(u64, u64)>,
    waiting: Was<Vec<aevor_core::storage::WaitingCall>>,
    lent: Was<Vec<aevor_core::storage::Loan>>,
    lanes: Was<LaneId>,
}

impl Then {
    /// Several that follow each other without a gap as one.
    pub fn first_of(all: &[std::sync::Arc<Self>]) -> Self {
        let all = || all.iter().map(std::sync::Arc::as_ref);
        Self {
            balances: Was::first_of(all().map(|then| &then.balances)),
            stakes: Was::first_of(all().map(|then| &then.stakes)),
            delegations: Was::first_of(all().map(|then| &then.delegations)),
            tx_nonces: Was::first_of(all().map(|then| &then.tx_nonces)),
            unbonding: Was::first_of(all().map(|then| &then.unbonding)),
            commitments: Was::first_of(all().map(|then| &then.commitments)),
            waiting: Was::first_of(all().map(|then| &then.waiting)),
            lent: Was::first_of(all().map(|then| &then.lent)),
            lanes: Was::first_of(all().map(|then| &then.lanes)),
        }
    }
}

/// Stake on its way back: the amount, and the height at which it is free.
pub(crate) type Withdrawal = (Amount, u64);

/// The accounts.
#[derive(Clone, Debug, Default)]
pub(crate) struct Ledger {
    pub balances: Table<Amount>,
    /// All bonded stake, what is delegated included. Changed only by
    /// [`Self::set_stake`].
    pub stakes: Table<Amount>,
    /// What part of an account's stake backs whom, sorted. Never more than its
    /// stake. Changed only by [`Self::set_delegated`] and [`Self::set_stake`].
    pub delegations: Table<Vec<(Address, Amount)>>,
    /// The version of each account that was used last (`29` §1.4a, U4).
    pub tx_nonces: Table<u64>,
    /// In the order they were asked for.
    pub unbonding: Table<Vec<Withdrawal>>,
    /// The version of a subnet's rules an account has committed to, and until when.
    pub commitments: Table<(u64, u64)>,
    /// The calls that wait for something of a partition, and its objects that are away in a side
    /// lane. See [`super::calls`].
    pub waiting: Table<Vec<aevor_core::storage::WaitingCall>>,
    pub lent: Table<Vec<aevor_core::storage::Loan>>,
    /// The lane of every account that is not locked in the first one. See [`super::approved`].
    pub lanes: Table<LaneId>,
    /// Accounts with a withdrawal that may be free at a height. Only a hint:
    /// `unbonding` decides.
    due: BTreeMap<u64, BTreeSet<Address>>,
    /// The stake that backs each account, worked out from the two above.
    backing: HashMap<Address, u128>,
}

/// How far each table's notes went at some moment.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Mark([Notes; 9]);

impl Mark {
    pub fn balances(&self) -> &Notes {
        &self.0[0]
    }
    pub fn stakes(&self) -> &Notes {
        &self.0[1]
    }
    pub fn delegations(&self) -> &Notes {
        &self.0[2]
    }
    pub fn unbonding(&self) -> &Notes {
        &self.0[4]
    }
}

impl Mark {
    fn less(self, by: Self) -> Self {
        Self(std::array::from_fn(|table| std::array::from_fn(|part| self.0[table][part] - by.0[table][part])))
    }
}

impl Ledger {
    /// Forget how to take back what was done before `mark`.
    fn forget_until(&mut self, mark: Mark) {
        self.balances.forget_until(&mark.0[0]);
        self.stakes.forget_until(&mark.0[1]);
        self.delegations.forget_until(&mark.0[2]);
        self.tx_nonces.forget_until(&mark.0[3]);
        self.unbonding.forget_until(&mark.0[4]);
        self.commitments.forget_until(&mark.0[5]);
        self.waiting.forget_until(&mark.0[6]);
        self.lent.forget_until(&mark.0[7]);
        self.lanes.forget_until(&mark.0[8]);
    }

    pub fn mark(&self) -> Mark {
        Mark([
            self.balances.mark(),
            self.stakes.mark(),
            self.delegations.mark(),
            self.tx_nonces.mark(),
            self.unbonding.mark(),
            self.commitments.mark(),
            self.waiting.mark(),
            self.lent.mark(),
            self.lanes.mark(),
        ])
    }

    fn take_back(&mut self, mark: Mark) {
        let withdrawals = self.unbonding.before(mark.unbonding());
        let mut backers: HashSet<Address> = self.stakes.before(mark.stakes()).into_keys().collect();
        backers.extend(self.delegations.before(&mark.0[2]).into_keys());
        for account in &backers {
            self.count_backing(account, false);
        }
        self.balances.take_back(&mark.0[0]);
        self.stakes.take_back(&mark.0[1]);
        self.delegations.take_back(&mark.0[2]);
        self.tx_nonces.take_back(&mark.0[3]);
        self.unbonding.take_back(&mark.0[4]);
        self.commitments.take_back(&mark.0[5]);
        self.waiting.take_back(&mark.0[6]);
        self.lent.take_back(&mark.0[7]);
        self.lanes.take_back(&mark.0[8]);
        for account in &backers {
            self.count_backing(account, true);
        }
        for (account, list) in withdrawals {
            for (_, height) in list.into_iter().flatten() {
                self.due.entry(height).or_default().insert(account);
            }
        }
    }

    /// Accounts changed and not yet stored, each once, in order.
    fn changed_since(&self, mark: Mark) -> Vec<Address> {
        let mut changed: Vec<Address> = self.balances.changed_since(&mark.0[0])
            .chain(self.stakes.changed_since(&mark.0[1]))
            .chain(self.delegations.changed_since(&mark.0[2]))
            .chain(self.tx_nonces.changed_since(&mark.0[3]))
            .chain(self.unbonding.changed_since(&mark.0[4]))
            .chain(self.commitments.changed_since(&mark.0[5]))
            .chain(self.waiting.changed_since(&mark.0[6]))
            .chain(self.lent.changed_since(&mark.0[7]))
            .chain(self.lanes.changed_since(&mark.0[8]))
            .collect();
        changed.par_sort_unstable_by_key(|account| account.0);
        changed.dedup();
        changed
    }

    /// What accounts had at `mark`, to be kept.
    pub fn then(&self, mark: Mark) -> Then {
        Then {
            balances: Was::since(&self.balances, &mark.0[0]),
            stakes: Was::since(&self.stakes, &mark.0[1]),
            delegations: Was::since(&self.delegations, &mark.0[2]),
            tx_nonces: Was::since(&self.tx_nonces, &mark.0[3]),
            unbonding: Was::since(&self.unbonding, &mark.0[4]),
            commitments: Was::since(&self.commitments, &mark.0[5]),
            waiting: Was::since(&self.waiting, &mark.0[6]),
            lent: Was::since(&self.lent, &mark.0[7]),
            lanes: Was::since(&self.lanes, &mark.0[8]),
        }
    }

    /// An account at the moment of the first of `kept`, which follow each other without a gap up
    /// to `mark`, if there is one, or else up to now.
    pub fn record_then(&self, account: &Address, kept: &[&Then], mark: Option<Mark>) -> AccountRecord {
        fn of<V: Clone>(account: &Address, table: &Table<V>, kept: &[&Then], which: impl Fn(&Then) -> &Was<V>, mark: Option<&Notes>) -> Option<V> {
            let noted = || {
                let part = part_of(account);
                let notes = table.parts[part].since(mark?[part]);
                notes.iter().find(|(changed, _)| changed == account).map(|(_, before)| before.clone())
            };
            let changed = kept.iter().find_map(|then| which(then).get(account)).or_else(noted);
            changed.unwrap_or_else(|| table.get(account).cloned())
        }
        let at = |table: usize| mark.as_ref().map(|mark| &mark.0[table]);
        AccountRecord {
            balance: of(account, &self.balances, kept, |then| &then.balances, at(0)).unwrap_or(Amount::ZERO),
            stake: of(account, &self.stakes, kept, |then| &then.stakes, at(1)).unwrap_or(Amount::ZERO),
            delegated: of(account, &self.delegations, kept, |then| &then.delegations, at(2)).unwrap_or_default(),
            nonce: of(account, &self.tx_nonces, kept, |then| &then.tx_nonces, at(3)),
            unbonding: of(account, &self.unbonding, kept, |then| &then.unbonding, at(4)).unwrap_or_default(),
            commitment: of(account, &self.commitments, kept, |then| &then.commitments, at(5)),
            waiting: of(account, &self.waiting, kept, |then| &then.waiting, at(6)).unwrap_or_default(),
            lent: of(account, &self.lent, kept, |then| &then.lent, at(7)).unwrap_or_default(),
            lane: of(account, &self.lanes, kept, |then| &then.lanes, at(8)).unwrap_or_default(),
        }
    }

    /// Give all accounts back what they had at the moment of the first of `kept`, which follow
    /// each other without a gap up to now.
    pub fn restore(&mut self, kept: &[&Then]) {
        fn of<V: Clone>(table: &mut Table<V>, kept: &[&Then], which: impl Fn(&Then) -> &Was<V>) {
            let mut first: HashMap<Address, Option<V>> = HashMap::new();
            for (account, value) in kept.iter().flat_map(|then| &which(then).notes) {
                first.entry(*account).or_insert_with(|| value.clone());
            }
            for (account, value) in first {
                match value {
                    Some(value) => table.insert(account, value),
                    None => table.remove(&account),
                }
            }
        }
        let backers: HashSet<Address> =
            kept.iter().flat_map(|then| then.stakes.notes.iter().map(|(a, _)| *a).chain(then.delegations.notes.iter().map(|(a, _)| *a))).collect();
        backers.iter().for_each(|account| self.count_backing(account, false));
        of(&mut self.balances, kept, |then| &then.balances);
        of(&mut self.stakes, kept, |then| &then.stakes);
        of(&mut self.delegations, kept, |then| &then.delegations);
        of(&mut self.tx_nonces, kept, |then| &then.tx_nonces);
        of(&mut self.unbonding, kept, |then| &then.unbonding);
        of(&mut self.commitments, kept, |then| &then.commitments);
        of(&mut self.waiting, kept, |then| &then.waiting);
        of(&mut self.lent, kept, |then| &then.lent);
        of(&mut self.lanes, kept, |then| &then.lanes);
        backers.iter().for_each(|account| self.count_backing(account, true));
    }

    fn forget_changes(&mut self) {
        self.forget_until(self.mark());
    }

    /// Everything about one account.
    pub fn record(&self, account: &Address) -> AccountRecord {
        AccountRecord {
            balance: self.balances.get(account).copied().unwrap_or(Amount::ZERO),
            stake: self.stakes.get(account).copied().unwrap_or(Amount::ZERO),
            delegated: self.delegations.get(account).cloned().unwrap_or_default(),
            nonce: self.tx_nonces.get(account).copied(),
            unbonding: self.unbonding.get(account).cloned().unwrap_or_default(),
            commitment: self.commitments.get(account).copied(),
            waiting: self.waiting.get(account).cloned().unwrap_or_default(),
            lent: self.lent.get(account).cloned().unwrap_or_default(),
            lane: self.lanes.get(account).copied().unwrap_or_default(),
        }
    }

    fn load(&mut self, account: Address, record: AccountRecord) {
        if record.balance > Amount::ZERO {
            self.balances.load(account, record.balance);
        }
        if record.stake > Amount::ZERO {
            self.stakes.load(account, record.stake);
        }
        if !record.delegated.is_empty() {
            self.delegations.load(account, record.delegated);
        }
        if let Some(nonce) = record.nonce {
            self.tx_nonces.load(account, nonce);
        }
        if let Some(commitment) = record.commitment {
            self.commitments.load(account, commitment);
        }
        if !record.waiting.is_empty() {
            self.waiting.load(account, record.waiting);
        }
        if !record.lent.is_empty() {
            self.lent.load(account, record.lent);
        }
        if record.lane != LaneId::FIRST {
            self.lanes.load(account, record.lane);
        }
        self.count_backing(&account, true);
        for (_, height) in &record.unbonding {
            self.due.entry(*height).or_default().insert(account);
        }
        if !record.unbonding.is_empty() {
            self.unbonding.load(account, record.unbonding);
        }
    }

    pub fn balance(&self, account: &Address) -> Amount {
        self.balances.get(account).copied().unwrap_or(Amount::ZERO)
    }

    /// The version that was used last; 0 for an account that has used none.
    pub fn version(&self, account: &Address) -> u64 {
        self.tx_nonces.get(account).copied().unwrap_or(0)
    }

    /// Whether nobody has ever had this account: no money, no signature, nothing.
    pub fn is_new(&self, account: &Address) -> bool {
        !self.balances.contains_key(account)
            && !self.tx_nonces.contains_key(account)
            && !self.lanes.contains_key(account)
            && !self.stakes.contains_key(account)
            && !self.unbonding.contains_key(account)
    }

    /// Lock an account in a lane.
    pub fn put_in_lane(&mut self, account: Address, lane: LaneId) {
        if lane == LaneId::FIRST {
            self.lanes.remove(&account);
        } else {
            self.lanes.insert(account, lane);
        }
    }

    /// Change the queue of a partition.
    pub fn change_waiting(&mut self, at: &Address, change: impl FnOnce(&mut Vec<aevor_core::storage::WaitingCall>)) {
        let mut calls = self.waiting.get(at).cloned().unwrap_or_default();
        change(&mut calls);
        if calls.is_empty() {
            self.waiting.remove(at);
        } else {
            self.waiting.insert(*at, calls);
        }
    }

    /// Change what is away in a side lane of a partition's objects. (Only tests do so until something can go into one that
    /// lasts: private work, P-19.)
    #[cfg(test)]
    pub fn change_lent(&mut self, at: &Address, change: impl FnOnce(&mut Vec<aevor_core::storage::Loan>)) {
        let mut loans = self.lent.get(at).cloned().unwrap_or_default();
        change(&mut loans);
        if loans.is_empty() {
            self.lent.remove(at);
        } else {
            self.lent.insert(*at, loans);
        }
    }

    /// Add to many balances.
    pub fn credit_many(&mut self, credits: &[(Address, u128)]) {
        let add = |_: &Address, now: Option<&Amount>, by: &u128| {
            Ok::<_, std::convert::Infallible>(now.copied().unwrap_or(Amount::ZERO).saturating_add(Amount::from_nano(*by)))
        };
        let Ok(()) = self.balances.change_many(credits, add);
    }

    /// Add to a balance.
    pub fn credit(&mut self, account: Address, amount: Amount) {
        let now = self.balance(&account).saturating_add(amount);
        self.balances.insert(account, now);
    }

    /// The part of an account's stake that backs itself.
    pub fn own_stake(&self, account: &Address) -> Amount {
        let whole = self.stakes.get(account).copied().unwrap_or(Amount::ZERO);
        self.delegations.get(account).into_iter().flatten().fold(whole, |left, (_, part)| left.saturating_sub(*part))
    }

    /// Add an account's stake to those it backs, or take it away there.
    fn count_backing(&mut self, account: &Address, add: bool) {
        let mut parts = self.delegations.get(account).cloned().unwrap_or_default();
        parts.push((*account, self.own_stake(account)));
        for (backed, part) in parts.into_iter().filter(|(_, part)| *part > Amount::ZERO) {
            let total = self.backing.entry(backed).or_default();
            *total = if add { total.saturating_add(part.0) } else { total.saturating_sub(part.0) };
            if *total == 0 {
                self.backing.remove(&backed);
            }
        }
    }

    /// The stake that backs `account`: its own, less what it delegates,
    /// and what others delegate to it. Every stake counts once.
    pub fn backing(&self, account: &Address) -> Amount {
        Amount(self.backing.get(account).copied().unwrap_or(0))
    }

    /// Set the whole stake; none is no entry. What is taken away comes out of the
    /// account's own part first, then out of what it delegates.
    pub fn set_stake(&mut self, account: Address, stake: Amount) {
        self.count_backing(&account, false);
        let mut left = stake;
        if let Some(before) = self.delegations.get(&account).cloned() {
            let mut kept = before.clone();
            for (_, part) in &mut kept {
                *part = (*part).min(left);
                left = left.saturating_sub(*part);
            }
            kept.retain(|(_, part)| *part > Amount::ZERO);
            if kept != before {
                self.put_delegations(account, kept);
            }
        }
        if stake == Amount::ZERO {
            self.stakes.remove(&account);
        } else {
            self.stakes.insert(account, stake);
        }
        self.count_backing(&account, true);
    }

    fn put_delegations(&mut self, account: Address, parts: Vec<(Address, Amount)>) {
        if parts.is_empty() {
            self.delegations.remove(&account);
        } else {
            self.delegations.insert(account, parts);
        }
    }

    /// Say what part of `account`'s stake backs whom. Together no more than its
    /// stake.
    pub fn set_delegated(&mut self, account: Address, mut parts: Vec<(Address, Amount)>) {
        self.count_backing(&account, false);
        parts.retain(|(validator, part)| *part > Amount::ZERO && *validator != account);
        parts.sort_unstable_by_key(|(validator, _)| *validator);
        self.put_delegations(account, parts);
        self.count_backing(&account, true);
    }

    /// Hold `amount` back until `height`.
    pub fn withdraw_at(&mut self, account: Address, amount: Amount, height: u64) {
        let mut list = self.unbonding.get(&account).cloned().unwrap_or_default();
        list.push((amount, height));
        self.unbonding.insert(account, list);
        self.due.entry(height).or_default().insert(account);
    }

    /// Change every withdrawal of `account`; those left empty stay in the list
    /// until they are due.
    pub fn change_withdrawals(&mut self, account: &Address, change: impl FnMut(&mut Withdrawal)) {
        if let Some(mut list) = self.unbonding.get(account).cloned() {
            list.iter_mut().for_each(change);
            self.unbonding.insert(*account, list);
        }
    }

    /// Pay out every withdrawal that is free at `height`.
    pub fn release_until(&mut self, height: u64) {
        while let Some((at, accounts)) = self.due.pop_first() {
            if at > height {
                self.due.insert(at, accounts);
                return;
            }
            for account in accounts {
                let Some(list) = self.unbonding.get(&account) else { continue };
                let (free, kept): (Vec<_>, Vec<_>) = list.iter().copied().partition(|(_, at)| *at <= height);
                if free.is_empty() {
                    continue;
                }
                if kept.is_empty() {
                    self.unbonding.remove(&account);
                } else {
                    self.unbonding.insert(account, kept);
                }
                for (amount, _) in free {
                    self.credit(account, amount);
                }
            }
        }
    }
}

/// The fields of the chain that are not accounts. Declared here once, each is
/// stored, loaded and taken back like the rest; none can be forgotten.
macro_rules! chain_state {
    ($($(#[$doc:meta])* $field:ident: $kind:ty = $start:expr,)*) => {
        #[derive(Clone, Debug)]
        pub(crate) struct ChainState {
            $($(#[$doc])* pub $field: $kind,)*
        }

        impl ChainState {
            /// # Errors
            /// A stored field cannot be read. It is never taken for empty.
            pub fn load(read: impl Fn(&[u8]) -> NodeResult<Option<Vec<u8>>>) -> NodeResult<Self> {
                Ok(Self {
                    $($field: match read(stringify!($field).as_bytes())? {
                        None => $start,
                        Some(bytes) => bincode::deserialize(&bytes).map_err(|_| damaged(stringify!($field)))?,
                    },)*
                })
            }

            /// Every field, as it is stored.
            fn parts(&self) -> Vec<(&'static str, Vec<u8>)> {
                vec![$((stringify!($field), bincode::serialize(&self.$field).unwrap_or_default()),)*]
            }
        }
    };
}

chain_state! {
    /// Whether genesis has been applied.
    started: bool = false,
    height: u64 = 0,
    /// The chain's own time in milliseconds since it began (`29` §1.8); covered by the state root.
    time: u64 = 0,
    /// The same in the checkpoint before.
    time_before: u64 = 0,
    /// The base fee in nano per gas, once it has moved from the configured one.
    base_fee: Option<u64> = None,
    /// Gas used since the base fee moved last, and when that was; covered by the state root.
    fee_gas: u64 = 0,
    fee_since: u64 = 0,
    /// What this node has earned.
    validator_reward: Amount = Amount::ZERO,
    min_validator_stake: Amount = Amount::ZERO,
    unbonding_seconds: u64 = 0,
    permitted_platforms: HashSet<aevor_core::tee::TeePlatform> = HashSet::new(),
    validator_registry: HashSet<Address> = HashSet::new(),
    /// The validators; covered by the state root.
    seats: aevor_client::trust::Seats = aevor_client::trust::Seats::default(),
    /// How many checkpoints in a row, up to the newest, name enough confirmations of the one before.
    certified_run: u64 = 0,
    /// The height from which `seats.next` stands in the state.
    next_since: u64 = 0,
    /// The list before the present one, as long as both have to agree, and the height of the
    /// checkpoint that replaced it.
    seats_before: Vec<aevor_client::trust::Seat> = Vec::new(),
    replaced_at: u64 = 0,
    /// Somebody was punished, or an epoch began, while another change was still under way.
    choose_again: (bool, bool) = (false, false),
    /// When the last list that the rules named and that was taken began.
    listed_from: u64 = 0,
    /// Stands for the state and the rules the network began with.
    genesis: aevor_core::primitives::Hash256 = aevor_core::primitives::Hash256::ZERO,
    /// The rules it began with; see `NodeEngine::seal_genesis`.
    genesis_rules: aevor_core::primitives::Hash256 = aevor_core::primitives::Hash256::ZERO,
    /// All versions of the network's rules; covered by the state root.
    rules: aevor_client::rules::RuleBook = aevor_client::rules::RuleBook::default(),
    /// What it is called: the id and the name its operators gave it.
    subnet_name: Option<(String, String)> = None,
    /// The `[tee]` settings it began with, as this node's file gave them.
    genesis_tee: aevor_core::primitives::Hash256 = aevor_core::primitives::Hash256::ZERO,
    /// Those the network began with.
    first_seats: Vec<aevor_client::trust::Seat> = Vec::new(),
    /// Who wants to be a validator.
    offers: BTreeMap<Address, super::signed::Offer> = BTreeMap::new(),
    /// Seconds in an epoch. Validators change with the epoch.
    epoch_seconds: u64 = 86_400,
    /// The least that can be delegated to one validator, and to how many.
    min_delegation: Amount = Amount::ZERO,
    max_delegations: usize = 16,
    /// Punished validators and the second until which they have no vote.
    barred: BTreeMap<Address, u64> = BTreeMap::new(),
    /// For how many checkpoints in a row nothing was heard of a validator, and the time of the
    /// last before them.
    missed: BTreeMap<[u8; 32], (u64, u64)> = BTreeMap::new(),
    /// Validators that vanished, by key.
    vanished: BTreeMap<[u8; 32], super::presence::Vanished> = BTreeMap::new(),
    /// All blocks before the newest; covered by the state root.
    blocks: aevor_client::trust::BlockList = aevor_client::trust::BlockList::default(),
    /// How often the state named other validators; each time is a record of its own.
    handovers: u64 = 0,
    validator_platforms: HashMap<Address, aevor_core::tee::TeePlatform> = HashMap::new(),
    /// How far each validator's strand is woven in: its newest piece there. In the state root.
    lane_tips: BTreeMap<[u8; 32], super::lanes::Tip> = BTreeMap::new(),
    /// The enclave key each validator's lanes must come from, and the one that replaces it
    /// with the next checkpoint. In the state root.
    lane_keys: BTreeMap<[u8; 32], ([u8; 32], Option<[u8; 32]>)> = BTreeMap::new(),
    /// The environment behind each of these keys, as its evidence showed it, and what each of them is: which TEE, which
    /// code, which version (`29` §1.7b, E7). In the state root.
    environments: BTreeMap<[u8; 32], [u8; 32]> = BTreeMap::new(),
    runs: BTreeMap<[u8; 32], aevor_tee::registry::Environment> = BTreeMap::new(),
    /// How many punishments this node has recorded; each is a record of its own.
    slashings: u64 = 0,
    /// The lanes governance has approved, and those it has taken off; covered by the state root.
    lanes: aevor_client::trust::Lanes = aevor_client::trust::Lanes::default(),
    code_registry: aevor_tee::registry::CodeRegistry = aevor_tee::registry::CodeRegistry::default(),
    trust_roots: aevor_tee::evidence::TeeTrustRoots = aevor_tee::evidence::TeeTrustRoots::default(),
    tee_allocator: aevor_tee::service::TeeServiceAllocator = aevor_tee::service::TeeServiceAllocator::new(),
}

impl ChainState {
    /// The platforms on which the network accepts lanes now, in the order in which they are listed: permitted,
    /// and with code that is accepted.
    pub(super) fn approved_platforms(&self) -> Vec<aevor_core::tee::TeePlatform> {
        use aevor_core::tee::TeePlatform as On;
        let permitted = |platform: &On| self.permitted_platforms.is_empty() || self.permitted_platforms.contains(platform);
        let all = [On::IntelSgx, On::AmdSev, On::ArmTrustZone, On::RiscvKeystone, On::AwsNitro, On::Simulation];
        all.into_iter().filter(|platform| permitted(platform) && self.code_registry.lists(*platform)).collect()
    }

    /// Whether this environment is approved now: its platform, its code and its security version (`29` §1.7b, E2, E4).
    pub(super) fn approves(&self, environment: &aevor_tee::registry::Environment) -> bool {
        let permitted = self.permitted_platforms.is_empty() || self.permitted_platforms.contains(&environment.platform);
        permitted && self.code_registry.approves(environment)
    }

    /// Whether the same code counts by both.
    pub(super) fn accepts_the_same_code_as(&self, other: &Self) -> bool {
        self.code_registry == other.code_registry && self.trust_roots == other.trust_roots && self.permitted_platforms == other.permitted_platforms
    }

    /// Whether evidence from this platform is taken from this validator.
    pub(super) fn takes_evidence_from(&self, attestation: &super::ExecutionAttestation) -> bool {
        let account = aevor_core::primitives::PublicKey(attestation.producer.0).to_address();
        let permitted = self.permitted_platforms.is_empty() || self.permitted_platforms.contains(&attestation.platform());
        permitted && self.validator_platforms.get(&account).is_none_or(|declared| *declared == attestation.platform())
    }

    /// The accepted code as the state holds it, the same on every node.
    pub(super) fn accepted(&self) -> aevor_client::trust::AcceptedCode {
        let mut platforms: Vec<_> = self.permitted_platforms.iter().copied().collect();
        platforms.sort_unstable_by_key(aevor_core::tee::TeePlatform::name);
        aevor_client::trust::AcceptedCode { code: self.code_registry.clone(), roots: self.trust_roots.clone(), platforms }
    }
}

fn damaged(what: &str) -> NodeError {
    NodeError::InitializationFailed {
        subsystem: "state".to_string(),
        reason: format!("the stored {what} cannot be read; restore the data folder or rebuild it from the network"),
    }
}

/// How the data folder is laid out. A folder of another layout is refused.
const LAYOUT: &[u8] = b"accounts-16";

/// What a unit of work starts from.
pub(crate) struct Start {
    pub(super) mark: Mark,
    pub(super) tree_at: Mark,
    pub(super) chain: ChainState,
    pub(super) state: aevor_storage::merkle::StateTree,
    validator_info: aevor_core::validator::ValidatorInfo,
    topology: (usize, usize),
    events: usize,
    lane_state: super::lanes::LaneState,
}

impl Start {
    /// The root of the state at that moment.
    pub fn root(&self) -> aevor_core::primitives::Hash256 {
        self.state.root().0
    }
}

impl NodeEngine {
    /// Load accounts and settings, and work the accounts into `state`.
    ///
    /// # Errors
    /// Something stored cannot be read, or the folder has another layout.
    pub(super) fn load_ledger(
        executor: &aevor_execution::composed::ComposedExecutor,
        state: &mut aevor_storage::merkle::StateTree,
    ) -> NodeResult<(Ledger, ChainState)> {
        let failed = |e: aevor_execution::ExecutionError| NodeError::InitializationFailed {
            subsystem: "storage".to_string(),
            reason: e.to_string(),
        };
        let read = |name: &[u8]| executor.metadata_object(name).map_err(failed);
        let layout = read(b"layout")?;
        let old = read(&super::CHAIN_HEIGHT_OBJECT_ID.as_hash().0)?.is_some() || read(b"balances")?.is_some();
        if layout.as_deref().is_some_and(|l| l != LAYOUT) || layout.is_none() && old {
            return Err(NodeError::InitializationFailed {
                subsystem: "storage".to_string(),
                reason: "this data folder was made by another version of the node; use a new one".to_string(),
            });
        }
        let mut ledger = Ledger::default();
        for (address, bytes) in executor.accounts().map_err(failed)? {
            let record: AccountRecord = bincode::deserialize(&bytes).map_err(|_| damaged("account"))?;
            state
                .set(StateArea::Accounts, &account_state_key(&address), Some(&bytes))
                .map_err(|_| damaged("account"))?;
            ledger.load(address, record);
        }
        let chain = ChainState::load(read)?;
        Self::settings_into(&chain, state);
        Ok((ledger, chain))
    }

    /// The settings the state root covers. Those only this node knows are not
    /// among them.
    fn settings_into(chain: &ChainState, state: &mut aevor_storage::merkle::StateTree) {
        let fee = chain.base_fee.map(u64::to_le_bytes);
        let _ = state.set(StateArea::Accounts, &setting_state_key("base-fee"), fee.as_ref().map(|b| &b[..]));
        let time = (chain.time > 0).then(|| [chain.time, chain.time_before, chain.fee_gas, chain.fee_since].map(u64::to_le_bytes).concat());
        let _ = state.set(StateArea::Accounts, &setting_state_key("time"), time.as_ref().map(|b| &b[..]));
        let seats = (!chain.seats.now.is_empty()).then(|| chain.seats.to_state());
        let _ = state.set(StateArea::Accounts, &setting_state_key(aevor_client::trust::SEATS), seats.as_deref());
        let blocks = (chain.blocks.count > 0).then(|| chain.blocks.to_state());
        let _ = state.set(StateArea::Accounts, &setting_state_key(aevor_client::trust::BLOCKS), blocks.as_deref());
        let rules = (chain.rules != aevor_client::rules::RuleBook::default()).then(|| chain.rules.to_state());
        let _ = state.set(StateArea::Accounts, &setting_state_key(aevor_client::rules::RULES), rules.as_deref());
        let lanes = (!(chain.lane_tips.is_empty() && chain.lane_keys.is_empty() && chain.environments.is_empty())).then(|| bincode::serialize(&(&chain.lane_tips, &chain.lane_keys, &chain.environments, &chain.runs)).unwrap_or_default());
        let _ = state.set(StateArea::Accounts, &setting_state_key("lanes"), lanes.as_deref());
        // What a checkpoint says besides its lanes, and what later ones go by. If two nodes
        // differed in it, they would decide differently one day; so it is in the root.
        let follows = (
            (&chain.missed, &chain.vanished, &chain.barred),
            (chain.certified_run, chain.next_since, &chain.seats_before, chain.replaced_at, chain.choose_again, chain.listed_from),
        );
        let begun = chain.certified_run > 0 || !chain.lane_tips.is_empty() || !chain.missed.is_empty() || !chain.vanished.is_empty();
        let follows = begun.then(|| aevor_crypto::hash::Blake3Hash::hash(&bincode::serialize(&follows).unwrap_or_default()).0 .0);
        let _ = state.set(StateArea::Accounts, &setting_state_key("follows"), follows.as_ref().map(|hash| &hash[..]));
        let approved = (chain.lanes != aevor_client::trust::Lanes::default()).then(|| chain.lanes.to_state());
        let _ = state.set(StateArea::Accounts, &setting_state_key(aevor_client::trust::LANES), approved.as_deref());
        let accepted = chain.accepted().to_state();
        let _ = state.set(StateArea::Accounts, &setting_state_key(aevor_client::trust::ACCEPTED), Some(&accepted));
    }

    /// The number of the last transaction of this account that has been carried out here.
    #[cfg(test)]
    pub(crate) fn last_nonce_of(&self, account: &Address) -> Option<u64> {
        self.ledger.tx_nonces.get(account).copied()
    }

    /// Whether something that uses this version of this account waits here.
    #[cfg(test)]
    pub(crate) fn is_waiting(&self, account: &Address, version: u64) -> bool {
        self.mempool.at(account, version).is_some()
    }

    /// What whoever has taken in the same lanes has alike, whichever checkpoints it went by.
    #[cfg(test)]
    pub(crate) fn accounts_and_objects(&self) -> Vec<(String, String)> {
        let other = ["block", "height, time, fee, epoch", "seats", "tips, keys", "presence", "offers, blocks", "root"];
        self.all_that_follows_from_a_checkpoint().into_iter().filter(|(name, _)| !other.contains(&name.as_str())).collect()
    }

    /// All that every node gets alike from one checkpoint, by name, for the tests.
    #[cfg(test)]
    pub(crate) fn all_that_follows_from_a_checkpoint(&self) -> Vec<(String, String)> {
        let c = &self.chain;
        let mut accounts: Vec<Address> = self.ledger.balances.keys().chain(self.ledger.stakes.keys()).chain(self.ledger.waiting.keys()).chain(self.ledger.lent.keys()).copied().collect();
        accounts.sort_unstable_by_key(|a| a.0);
        accounts.dedup();
        let mut all = vec![
            ("block".to_string(), format!("{:?}", self.block(c.height))),
            ("height, time, fee, epoch".into(), format!("{:?}", (c.height, c.time, c.base_fee, c.epoch_seconds, c.certified_run, c.next_since, c.replaced_at, c.choose_again))),
            ("seats".into(), format!("{:?} before {:?}", c.seats, c.seats_before)),
            ("tips, keys".into(), format!("{:?} {:?} {:?} {:?}", c.lane_tips, c.lane_keys, c.environments, c.runs)),
            ("presence".into(), format!("{:?} {:?} {:?}", c.missed, c.vanished, c.barred)),
            ("offers, blocks".into(), format!("{:?} {:?}", c.offers, c.blocks)),
        ];
        all.extend(accounts.iter().map(|a| (format!("{a:?}"), format!("{:?}", self.ledger.record(a)))));
        all.push(("objects".into(), format!("{:?}", self.object_root())));
        all.push(("root".into(), format!("{:?}", self.state_root())));
        all
    }

    /// Bring the state tree and the unit under way in the store up to date with the accounts,
    /// and the tree with the settings. Only accounts that changed since the last time.
    fn update_tree(&mut self) -> NodeResult<()> {
        self.tell_tree()?;
        self.state.settle();
        Ok(())
    }

    /// As [`Self::update_tree`], but the tree has yet to work it in: what is left is
    /// [`aevor_storage::merkle::StateTree::settle`].
    pub(super) fn tell_tree(&mut self) -> NodeResult<()> {
        let ledger = &self.ledger;
        let changed = ledger.changed_since(self.tree_at);
        let work = |account: &Address| {
            let record = ledger.record(account);
            let bytes = (record != AccountRecord::default()).then(|| bincode::serialize(&record).unwrap_or_default());
            let hash = bytes.as_deref().map(aevor_core::storage::state_value_hash);
            Ok(((aevor_storage::merkle::state_key(&account_state_key(account))?, hash), (*account, bytes)))
        };
        let ready = changed.par_iter().with_min_len(64).map(work).collect::<Result<Vec<_>, aevor_storage::StorageError>>();
        let ready = ready.map_err(|e| NodeError::SubsystemCrash { subsystem: "storage".to_string(), reason: e.to_string() })?;
        let (hashes, records): (Vec<_>, Vec<_>) = ready.into_iter().unzip();
        self.state.set_hashed(StateArea::Accounts, hashes);
        // Outside a unit nothing may reach the disk by halves. The next unit takes it along.
        if self.units > 0 {
            self.executor.put_accounts(records).map_err(storage_failed)?;
            self.tree_at = self.ledger.mark();
        }
        Self::settings_into(&self.chain, &mut self.state);
        Ok(())
    }

    /// The root over the whole state as it is now, in the middle of a unit too.
    pub(super) fn root_now(&mut self) -> aevor_core::storage::MerkleRoot {
        if let Err(error) = self.update_tree() {
            tracing::error!(%error, "could not follow a change; restart this node");
        }
        self.state.root()
    }

    /// Store what has changed: at once, or with the unit under way.
    pub(super) fn keep(&mut self) {
        if self.units == 0 {
            if let Err(error) = self.as_one(|_| Ok(())) {
                tracing::error!(%error, "could not store a change; restart this node");
            }
        }
    }

    /// Start a unit of work. Units may lie within each other.
    pub(super) fn begin(&mut self) -> Start {
        self.units += 1;
        self.executor.begin();
        self.state.settle();
        Start {
            mark: self.ledger.mark(),
            tree_at: self.tree_at,
            chain: self.chain.clone(),
            state: self.state.clone(),
            validator_info: self.validator_info.clone(),
            topology: (self.own_validator_index, self.validator_count),
            events: self.waiting_events.len(),
            lane_state: self.lane_state.clone(),
        }
    }

    /// End a unit as if it had never been.
    pub(super) fn take_back(&mut self, start: Start) {
        self.units -= 1;
        self.executor.take_back();
        self.ledger.take_back(start.mark);
        self.chain = start.chain;
        self.state = start.state;
        self.tree_at = start.tree_at;
        self.validator_info = start.validator_info;
        (self.own_validator_index, self.validator_count) = start.topology;
        self.waiting_events.truncate(start.events);
        self.lane_state = start.lane_state;
    }

    /// Do `work` whole or not at all: if it fails, nothing of it remains, in
    /// memory or on disk; if it succeeds, all of it is on disk.
    ///
    /// # Errors
    /// Those of `work`, or the disk refuses.
    pub(super) fn as_one<R>(&mut self, work: impl FnOnce(&mut Self) -> NodeResult<R>) -> NodeResult<R> {
        let start = self.begin();
        let before = (self.units == 1).then(|| self.stored_parts.clone());
        let outcome = work(self).and_then(|done| {
            if self.units == 1 {
                self.write_changes()?;
            }
            self.executor.commit().map_err(storage_failed)?;
            Ok(done)
        });
        if let Err(error) = outcome {
            if let Some(parts) = before {
                self.stored_parts = parts;
            }
            self.take_back(start);
            return Err(error);
        }
        self.units -= 1;
        if self.units == 0 {
            self.ledger.forget_changes();
            self.tree_at = Mark::default();
            self.send_waiting_events();
        }
        outcome
    }

    /// Put accounts and settings of a checkpoint that can still be undone into its layer of the
    /// store, so that it can be made final by itself later.
    pub(super) fn write_layer(&mut self) -> NodeResult<()> {
        self.update_tree()?;
        self.write_parts()
    }

    /// Put the `n` oldest open checkpoints on disk; those on top of it, and lanes, stay as they are.
    pub(super) fn write_oldest(&mut self, n: usize, more: &[(Vec<u8>, Vec<u8>, bool)]) -> NodeResult<()> {
        self.executor.commit_oldest(n, more).map_err(storage_failed)?;
        self.open.drain(..n);
        self.units -= u32::try_from(n).unwrap_or(self.units);
        let (done, events) = match (self.open.first(), &self.ahead) {
            (Some(open), _) => (open.start.mark, open.start.events),
            (None, Some(ahead)) => (ahead.start.mark, ahead.start.events),
            (None, None) => (self.ledger.mark(), self.waiting_events.len()),
        };
        self.ledger.forget_until(done);
        self.tree_at = self.tree_at.less(done);
        let later = self.waiting_events.split_off(events);
        self.send_waiting_events();
        self.waiting_events = later;
        for start in self.open.iter_mut().map(|open| &mut open.start).chain(self.ahead.as_mut().map(|ahead| &mut ahead.start)) {
            start.mark = start.mark.less(done);
            start.tree_at = start.tree_at.less(done);
            start.events -= events;
        }
        Ok(())
    }

    /// Hand changed accounts and settings to the store. The notes for taking them
    /// back stay until they are on disk.
    fn write_changes(&mut self) -> NodeResult<()> {
        self.update_tree()?;
        self.write_parts()
    }

    fn write_parts(&mut self) -> NodeResult<()> {
        let new_folder = self.stored_parts.is_empty();
        for (name, bytes) in self.chain.parts() {
            if self.stored_parts.get(name) != Some(&bytes) {
                self.executor.write_metadata_by_id(name.as_bytes(), &bytes).map_err(storage_failed)?;
                self.stored_parts.insert(name, bytes);
            }
        }
        if new_folder {
            self.executor.write_metadata_by_id(b"layout", LAYOUT).map_err(storage_failed)?;
        }
        Ok(())
    }
}

#[allow(clippy::needless_pass_by_value)] // for `map_err`
fn storage_failed(error: aevor_execution::ExecutionError) -> NodeError {
    NodeError::SubsystemCrash { subsystem: "storage".to_string(), reason: error.to_string() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aevor_core::consensus::SecurityLevel;
    use aevor_core::privacy::PrivacyLevel;
    use aevor_core::storage::MerkleRoot;
    use aevor_crypto::signatures::Ed25519KeyPair;

    fn account(n: u8) -> Address {
        Address([n; 32])
    }

    fn nano(n: u128) -> Amount {
        Amount::from_nano(n)
    }

    fn folder(name: &str) -> std::path::PathBuf {
        let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        std::env::temp_dir().join(format!("aevor-ledger-{name}-{}-{at}", std::process::id()))
    }

    fn open(folder: &std::path::Path) -> NodeResult<NodeEngine> {
        NodeEngine::open(folder.to_path_buf(), account(1), PrivacyLevel::Public, SecurityLevel::Minimal)
    }

    /// The backing worked out from nothing, to compare with the running one.
    fn counted(ledger: &Ledger) -> HashMap<Address, u128> {
        let mut total = HashMap::new();
        for (account, stake) in ledger.stakes.iter() {
            let parts = ledger.delegations.get(account).cloned().unwrap_or_default();
            let given: u128 = parts.iter().map(|(_, part)| part.0).sum();
            assert!(given <= stake.0, "no more is given than there is");
            for (backed, part) in parts.into_iter().chain([(*account, nano(stake.0 - given))]).filter(|(_, p)| p.0 > 0) {
                *total.entry(backed).or_default() += part.0;
            }
        }
        total
    }

    fn everything(ledger: &Ledger) -> (Vec<AccountRecord>, HashMap<Address, u128>) {
        ((0..12).map(|n| ledger.record(&account(n))).collect(), ledger.backing.clone())
    }

    /// Thousands of random changes in units within units, half of them taken
    /// back, with the withdrawals coming due in between.
    #[test]
    fn what_is_taken_back_leaves_no_trace() {
        let mut seed = 7u64;
        let mut roll = move |sides: u64| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) % sides
        };
        let mut ledger = Ledger::default();
        let mut units: Vec<(Mark, (Vec<AccountRecord>, HashMap<Address, u128>))> = Vec::new();
        let mut money = 0;
        for step in 0..20_000u64 {
            let who = account(u8::try_from(roll(12)).unwrap());
            let amount = nano(u128::from(roll(50)));
            match roll(11) {
                0 => {
                    ledger.credit(who, amount);
                    money += amount.0;
                }
                1 => ledger.set_stake(who, amount),
                2 => {
                    let mut parts: std::collections::BTreeMap<Address, Amount> = std::collections::BTreeMap::new();
                    let mut left = ledger.stakes.get(&who).map_or(0, |s| s.0);
                    for _ in 0..roll(4) {
                        let part = u128::from(roll(20)).min(left);
                        left -= parts.insert(account(u8::try_from(roll(12)).unwrap()), nano(part)).map_or(part, |_| part);
                    }
                    ledger.set_delegated(who, parts.into_iter().collect());
                }
                3 => ledger.withdraw_at(who, amount, step + roll(300)),
                4 => ledger.release_until(step),
                9 => ledger.commitments.insert(who, (roll(5), step)),
                10 => ledger.put_in_lane(who, LaneId(u32::try_from(roll(3)).unwrap())),
                5 => ledger.tx_nonces.insert(who, step),
                6 => ledger.change_withdrawals(&who, |(held, _)| held.0 /= 2),
                7 if units.len() < 4 => units.push((ledger.mark(), everything(&ledger))),
                _ => {
                    if let Some((mark, before)) = units.pop() {
                        if roll(2) == 0 {
                            ledger.take_back(mark);
                            assert_eq!(everything(&ledger), before, "step {step}");
                        } else if units.is_empty() {
                            ledger.forget_changes();
                        }
                    }
                }
            }
            assert_eq!(ledger.backing, counted(&ledger), "step {step}");
        }
        assert!(money > 0);
        // Everything still held back is found when its time comes.
        ledger.release_until(u64::MAX);
        assert!(ledger.unbonding.is_empty());
    }

    /// Many changes at once do what they do one after the other, are taken back like them, and
    /// one that cannot be makes all of them fail.
    #[test]
    fn many_changes_at_once_are_the_same_as_one_by_one() {
        let accounts: Vec<Address> = (0..900u32).map(|n| {
            let mut hasher = aevor_crypto::hash::Blake3Hasher::new();
            hasher.update(&(n % 700).to_le_bytes());
            Address(hasher.finalize().0 .0)
        }).collect();
        let changes: Vec<(Address, i128)> = accounts.iter().zip(0i128..).map(|(a, n)| (*a, if n % 3 == 0 { -n / 4 } else { n })).collect();
        let (mut many, mut one) = (Ledger::default(), Ledger::default());
        let start = accounts.iter().map(|a| (*a, 1_000)).collect::<Vec<(Address, u128)>>();
        many.credit_many(&start);
        start.iter().for_each(|(account, amount)| one.credit(*account, nano(*amount)));
        let all = |ledger: &Ledger| accounts.iter().map(|a| ledger.record(a)).collect::<Vec<_>>();
        assert_eq!(all(&many), all(&one));
        let (mark, before) = (many.mark(), all(&many));
        let change = |_: &Address, now: Option<&Amount>, by: &i128| now.and_then(|now| now.0.checked_add_signed(*by)).map(nano).ok_or(());
        many.balances.change_many(&changes, change).unwrap();
        for (account, by) in &changes {
            one.balances.insert(*account, nano(one.balance(account).0.checked_add_signed(*by).unwrap()));
        }
        assert_eq!(all(&many), all(&one));
        many.take_back(mark);
        assert_eq!(all(&many), before);
        let too_much: Vec<_> = changes.iter().copied().chain([(accounts[5], -1_000_000)]).collect();
        assert!(many.balances.change_many(&too_much, change).is_err());
        many.take_back(mark);
        assert_eq!(all(&many), before);
    }

    /// What is kept of earlier moments gives every account as it was at each of them, also when
    /// changes came since that belong to none, and when the oldest notes are gone.
    #[test]
    fn every_account_is_found_as_it_was_at_every_moment() {
        let mut seed = 3u64;
        let mut roll = move |sides: u64| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) % sides
        };
        for _ in 0..60 {
            let mut ledger = Ledger::default();
            let mut change = |ledger: &mut Ledger| {
                for step in 0..roll(40) {
                    let who = account(u8::try_from(roll(12)).unwrap());
                    let amount = nano(u128::from(roll(50)));
                    match roll(9) {
                        0 | 1 => ledger.credit(who, amount),
                        2 => ledger.set_stake(who, amount),
                        3 => ledger.withdraw_at(who, amount, step),
                        4 => ledger.commitments.insert(who, (roll(5), step)),
                        5 => ledger.balances.remove(&who),
                        6 => ledger.change_withdrawals(&who, |(held, _)| held.0 /= 2),
                        7 => ledger.put_in_lane(who, LaneId(u32::try_from(roll(3)).unwrap())),
                        _ => ledger.tx_nonces.insert(who, step),
                    }
                }
            };
            let all = |ledger: &Ledger| (0..12).map(|n| ledger.record(&account(n))).collect::<Vec<_>>();
            change(&mut ledger);
            let (mut were, mut kept) = (Vec::new(), Vec::new());
            for _ in 0..4 {
                let mark = ledger.mark();
                were.push(all(&ledger));
                change(&mut ledger);
                kept.push(ledger.then(mark));
            }
            // As when the oldest is on disk: its notes are forgotten, and marks move.
            ledger.forget_until(ledger.mark());
            let ahead = ledger.mark();
            were.push(all(&ledger));
            change(&mut ledger);
            for (at, was) in were.iter().enumerate() {
                let since: Vec<&Then> = kept[at..].iter().collect();
                let found: Vec<_> = (0..12).map(|n| ledger.record_then(&account(n), &since, Some(ahead))).collect();
                assert_eq!(found, *was, "moment {at}");
            }
            assert_eq!((0..12).map(|n| ledger.record_then(&account(n), &[], None)).collect::<Vec<_>>(), all(&ledger));
        }
    }

    /// The tree and the store follow the accounts step by step, through units within units that
    /// are kept or taken back. In the end they are what a start from the disk gives.
    #[test]
    fn the_root_and_the_store_follow_every_change_and_every_undoing() {
        let mut seed = 11u64;
        let mut roll = move |sides: u64| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) % sides
        };
        let folder = folder("follows");
        let mut node = open(&folder).unwrap();
        for round in 0..40 {
            let mut starts: Vec<(Start, MerkleRoot)> = Vec::new();
            for _ in 0..30 {
                let who = account(u8::try_from(roll(20)).unwrap());
                match roll(8) {
                    0..=3 if !starts.is_empty() => node.ledger.balances.insert(who, nano(u128::from(roll(9)))),
                    4 if !starts.is_empty() => node.ledger.set_stake(who, nano(u128::from(roll(9)))),
                    5 => drop(node.root_now()),
                    6 if starts.len() < 4 => {
                        let root = node.root_now();
                        starts.push((node.begin(), root));
                    }
                    _ => {
                        if let Some((start, before)) = starts.pop() {
                            if starts.is_empty() || roll(2) == 0 {
                                node.take_back(start);
                                assert_eq!(node.root_now(), before, "round {round}");
                            } else {
                                node.executor.commit().unwrap();
                                node.units -= 1;
                            }
                        }
                    }
                }
            }
            while let Some((start, before)) = starts.pop() {
                node.take_back(start);
                assert_eq!(node.root_now(), before, "round {round}");
            }
            node.as_one(|node| {
                node.ledger.balances.insert(account(u8::try_from(roll(20)).unwrap()), nano(u128::from(roll(9))));
                let root = node.root_now();
                node.ledger.balances.insert(account(u8::try_from(roll(20)).unwrap()), nano(u128::from(roll(9))));
                assert_eq!(node.on_trial(|node| Ok::<_, NodeError>(node.root_now())).unwrap(), node.root_now());
                let _ = root;
                Ok(())
            })
            .unwrap();
            if round % 8 == 7 {
                let root = node.root_now();
                drop(node);
                node = open(&folder).unwrap();
                assert_eq!(node.state_root(), root, "round {round}");
            }
        }
    }

    #[test]
    fn a_unit_of_work_happens_whole_or_not_at_all() {
        let place = folder("whole");
        let mut node = open(&place).unwrap();
        node.fund(account(2), nano(1_000));
        node.persist_height();
        let before = (node.state_root(), node.ledger_digest(), node.height(), node.ledger.record(&account(2)));
        let events = std::sync::Arc::new(aevor_api::websocket::EventBus::new());
        let mut heard = events.subscribe();
        node.set_event_bus(events);
        let work = |engine: &mut NodeEngine| {
            engine.stake(account(2), nano(400))?;
            engine.go_on_to_the_next_height();
            engine.publish_checkpoint_established();
            // A unit within it that succeeds goes with the rest.
            engine.as_one(|engine| engine.stake(account(2), nano(100)))
        };
        let failed: NodeResult<()> = node.as_one(|engine| {
            work(engine)?;
            engine.stake(account(2), nano(9_999))
        });
        assert!(failed.is_err());
        assert_eq!((node.state_root(), node.ledger_digest(), node.height(), node.ledger.record(&account(2))), before);
        assert!(heard.try_recv().is_err(), "nothing is announced that did not happen");
        drop(node);
        // Nor is any of it on disk.
        let mut node = open(&place).unwrap();
        assert_eq!((node.state_root(), node.ledger_digest(), node.height(), node.ledger.record(&account(2))), before);

        node.as_one(work).unwrap();
        let after = (node.state_root(), node.height(), node.ledger.record(&account(2)));
        assert_eq!((after.1, after.2.stake, after.2.balance), (before.2 + 1, nano(500), nano(500)));
        assert_ne!(after.0, before.0);
        drop(node);
        let node = open(&place).unwrap();
        assert_eq!((node.state_root(), node.height(), node.ledger.record(&account(2))), after);
    }

    #[test]
    fn an_account_can_be_proven_and_so_can_its_absence() {
        let mut node = open(&folder("proof")).unwrap();
        for n in 2..40 {
            node.fund(account(n), nano(u128::from(n)));
        }
        let root = node.state_root().0;
        for n in 1..60 {
            let proof = node.prove_account(&account(n)).unwrap();
            let there = (2..40).contains(&n);
            let key = account_state_key(&account(n));
            assert!(proof.verify_against(&root, StateArea::Accounts, &key, there.then_some(&proof.value.0)), "{n}");
            if there {
                let record: AccountRecord = bincode::deserialize(&proof.value.0).unwrap();
                assert_eq!(record.balance, nano(u128::from(n)));
            }
        }
    }

    /// What a transfer costs does not depend on how many others have money.
    #[test]
    fn a_change_costs_the_same_with_few_accounts_and_with_many() {
        let written = |others: u32| {
            let place = folder(&format!("cost-{others}"));
            let mut node = open(&place).unwrap();
            node.as_one(|engine| {
                for n in 0..others {
                    let mut address = [0xCC; 32];
                    address[..4].copy_from_slice(&n.to_le_bytes());
                    engine.fund(Address(address), nano(5));
                }
                Ok(())
            })
            .unwrap();
            node.fund(account(2), nano(10));
            let size = || std::fs::metadata(place.join("state.log")).unwrap().len();
            let before = size();
            node.fund(account(2), nano(10));
            size() - before
        };
        assert_eq!(written(10), written(20_000));
    }

    /// Nothing damaged is ever read as nothing.
    #[test]
    fn a_node_does_not_start_on_what_it_cannot_read() {
        type Damage = fn(&mut aevor_storage::objects::ObjectStore);
        let damages: [(&str, Damage); 5] = [
            ("account", |s| s.put_account(&account(2), Some(b"??")).unwrap()),
            ("height", |s| s.put_meta(b"height", b"?").unwrap()),
            ("rules", |s| s.put_meta(b"rules", b"\xff\xff\xff\xff\xff\xff\xff\xff").unwrap()),
            ("layout", |s| s.put_meta(b"layout", b"something newer").unwrap()),
            ("old folder", |s| {
                s.put_meta(b"layout", b"").unwrap();
                s.put_meta(b"balances", b"").unwrap();
            }),
        ];
        for (name, damage) in damages {
            let place = folder("damaged");
            let mut node = open(&place).unwrap();
            node.fund(account(2), nano(1));
            node.persist_height();
            drop(node);
            let config = aevor_storage::backend::BackendConfig { path: place.join("state.log"), ..Default::default() };
            let log = aevor_storage::backend::LogBackend::open(config).unwrap();
            let mut store = aevor_storage::objects::ObjectStore::new(Box::new(log));
            damage(&mut store);
            store.flush().unwrap();
            drop(store);
            assert!(open(&place).is_err(), "{name}");
        }
    }

    #[test]
    fn delegated_stake_counts_once_and_ends_with_the_stake() {
        let mut node = open(&folder("once")).unwrap();
        let (a, b) = (account(2), account(3));
        node.fund(a, nano(1_000));
        node.fund(b, nano(1_000));
        node.register_validator(a, nano(300)).unwrap();
        node.register_validator(b, nano(500)).unwrap();
        node.fund(account(4), nano(1_000));
        // Of what `b` has, 100 back `a` and 50 back another. The rest stays its own.
        node.delegate_stake(b, nano(100), a).unwrap();
        node.delegate_stake(b, nano(50), account(4)).unwrap();
        let backing = |node: &NodeEngine| [a, b, account(4)].map(|v| node.total_backing(v).0);
        assert_eq!((backing(&node), node.total_staked()), ([400, 500, 50], nano(950)));
        // Each part is taken back where it was given, and no more than that.
        assert!(node.undelegate(b, nano(101), a, 5).is_err() && node.unstake(b, nano(501), 5).is_err());
        node.undelegate(b, nano(40), a, 5).unwrap();
        node.unstake(b, nano(500), 5).unwrap();
        assert_eq!((backing(&node), node.delegations_of(b)), ([360, 0, 50], vec![(a, nano(60)), (account(4), nano(50))]));
        // A punishment takes one's own first, then what is given away.
        node.ledger.set_stake(b, nano(70));
        assert_eq!(node.total_staked().0, backing(&node).iter().sum::<u128>());
        assert_eq!(node.ledger.own_stake(&b), nano(0));
        node.register_validator(b, nano(50)).unwrap();
        assert_eq!(node.total_backing(b), nano(50));
    }

    #[test]
    fn a_delegation_has_a_least_amount_and_few_enough_parts() {
        let mut node = open(&folder("least")).unwrap();
        let who = account(2);
        node.fund(who, nano(10_000));
        node.set_min_validator_stake(nano(5_000));
        (node.chain.min_delegation, node.chain.max_delegations) = (nano(10), 3);
        assert!(node.delegate_stake(who, nano(9), account(3)).is_err());
        for n in 3..6 {
            node.delegate_stake(who, nano(10), account(n)).unwrap();
        }
        assert!(node.delegate_stake(who, nano(10), account(6)).is_err(), "a fourth");
        node.delegate_stake(who, nano(1), account(3)).unwrap();
        assert!(node.undelegate(who, nano(5), account(3), 1).is_err(), "too little would be left");
        node.undelegate(who, nano(11), account(3), 1).unwrap();
        node.delegate_stake(who, nano(10), account(6)).unwrap();
        assert_eq!(node.total_staked(), nano(30));
    }

    #[test]
    fn what_only_a_node_knows_about_itself_is_not_in_the_root() {
        let mut roots = Vec::new();
        for seed in 1..3 {
            let mut node = open(&folder("same")).unwrap();
            node.set_attestation_key(Ed25519KeyPair::from_seed([seed; 32]));
            node.fund(account(9), nano(9));
            node.chain.validator_reward = nano(u128::from(seed));
            node.keep();
            roots.push(node.state_root());
        }
        assert_eq!(roots[0], roots[1]);
    }
}
