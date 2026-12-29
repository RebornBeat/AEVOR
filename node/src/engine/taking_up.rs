//! How everything enters: the gossip rule (`29` §1.4a; `35` A1, A26, A31).
//!
//! A user signs what is to happen to something of its own, in the version it has now, and gives that to
//! any home of the lane in which it lies. That home checks it, passes it on in the lane before it works on
//! it, and enters it. Every other one has it too and enters it if it shows nowhere within the margin. So no
//! validator is the right one, and none can hold anything back.
//!
//! For one version only one signature is taken up. Whoever sees a second one passes on both, so that
//! everybody sees that there are two. What has come in can be passed on once it is settled: with the
//! checkpoint, or after three margins in which nothing has spoken against it.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aevor_core::primitives::{Address, Amount, LaneId};
use aevor_core::transaction::{SignedTransaction, TransactionType};
use aevor_crypto::agility::verify_transaction;

use super::approved::ON_ITS_WAY;
use super::lanes::ChainLane;
use super::{waiting, NodeEngine, MAX_LANE_TRANSACTION_BYTES, MAX_TRANSACTION_BYTES};

/// After how many margins without a second signature in sight something is settled (`29` §1.4a, U9): one in
/// which such a signature can still be entered by somebody who has not seen the first, one in which that can
/// still be shared, and one until everybody has it.
pub(super) const SETTLED_AFTER: u32 = 3;

/// Of how many versions with two signatures a node remembers both.
const MOST_RIVALS: usize = 4_096;

/// Versions for which two signatures are known, and both of them.
#[derive(Default)]
pub(super) struct Rivals {
    known: HashMap<(Address, u64), [SignedTransaction; 2]>,
    oldest: VecDeque<(Address, u64)>,
}

impl Rivals {
    /// `false`: it was known already.
    fn note(&mut self, one: SignedTransaction, other: SignedTransaction) -> bool {
        let at = (one.sender(), one.transaction.nonce.0);
        if self.known.contains_key(&at) {
            return false;
        }
        self.known.insert(at, [one, other]);
        self.oldest.push_back(at);
        if self.oldest.len() > MOST_RIVALS {
            self.oldest.pop_front().and_then(|at| self.known.remove(&at));
        }
        true
    }

    pub fn are_there(&self, account: &Address, version: u64) -> bool {
        self.known.contains_key(&(*account, version))
    }
}

/// Money that has come in since the last checkpoint.
#[derive(Clone, Copy, Debug)]
pub(super) struct Fresh {
    pub amount: u128,
    /// Who paid it, with which version of its account. `None`: it comes from something else, such as fees.
    pub from: Option<(Address, u64)>,
    /// The piece it came in with, if that is this home's own. As long as nobody else has it, it was never transmitted
    /// (`29` §1.4).
    pub own: Option<[u8; 32]>,
    /// When this node got it.
    pub came: Instant,
}

/// A number from two others that nobody can aim at cheaply (the finalizer of `SplitMix64`).
fn mixed(a: &[u8; 32], b: &[u8; 32]) -> u64 {
    let word = |bytes: &[u8; 32]| u64::from_le_bytes(std::array::from_fn(|i| bytes[i]));
    let mut x = word(a) ^ word(b).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

impl NodeEngine {
    /// Take up what a user has signed and given to this home. `false`: it is not taken up;
    /// [`Self::why_dropped`] says why, where there is more to say than that it does not hold.
    #[must_use]
    pub fn submit(&mut self, tx: SignedTransaction) -> bool {
        verify_transaction(&tx) && self.submit_checked(tx)
    }

    /// As [`Self::submit`], for something whose signature the caller has just
    /// checked. That needs no engine, so it is done before the engine is locked.
    #[must_use]
    pub fn submit_checked(&mut self, tx: SignedTransaction) -> bool {
        self.take_up(tx, None)
    }

    /// The same for what another home of the lane passes on. That one has it from its user and enters it first.
    /// The caller has checked the signature.
    pub fn hear(&mut self, tx: SignedTransaction) -> bool {
        self.take_up(tx, Some(Instant::now()))
    }

    /// The most `tx` takes from its sender: its gas, and what it sends.
    fn takes(&self, tx: &SignedTransaction) -> Amount {
        let sends = matches!(tx.transaction.tx_type, TransactionType::Transfer | TransactionType::Stake);
        self.most_it_can_cost(tx).saturating_add(if sends { tx.transaction.value } else { Amount::ZERO })
    }

    /// `heard`: when another home has passed it on.
    fn take_up(&mut self, tx: SignedTransaction, heard: Option<Instant>) -> bool {
        let (body, sender) = (&tx.transaction, tx.sender());
        let version = body.nonce.0;
        if self.follower
            || body.chain_id != self.chain_id
            || body.until < self.chain.time
            || bincode::serialized_size(&tx).map_or(true, |n| n > MAX_TRANSACTION_BYTES)
            || self.refusal(&tx).is_some()
        {
            return false;
        }
        if version <= self.ledger.version(&sender) {
            // That version is used up. If somebody has used it with something else, everybody has to see both.
            if let Some(used) = self.what_used(&sender, version).filter(|used| used.hash() != tx.hash()).cloned() {
                self.there_are_two(used, tx);
            }
            return false;
        }
        let lies = self.lane_of(&sender);
        if lies != body.lane && lies != ON_ITS_WAY {
            return false;
        }
        if Self::taken_up_in(&tx) != self.own_lane() {
            // It goes to the lane in which it is locked. Only those who have that environment enter it (U2).
            let from_its_user = heard.is_none();
            if from_its_user {
                self.pass_on(tx);
            }
            return from_its_user;
        }
        let takes = self.takes(&tx).0;
        // All that wait can cost what they may at once.
        let in_all = self.mempool.cost_of(&sender).saturating_add(takes);
        if self.mempool.at(&sender, version).is_none() && self.balance_of(sender).0 < in_all {
            return false;
        }
        let price = self.offered_price(&tx);
        match self.mempool.offer(tx.clone(), price, takes, heard) {
            waiting::Offered::Refused => return false,
            waiting::Offered::Rival(first) => {
                self.dropped.note(tx.hash(), "its sender has signed something else for the same version of its account");
                self.there_are_two(*first, tx);
                return false;
            }
            waiting::Offered::Taken => {}
            waiting::Offered::PushedOut(other) => self.dropped.note(other, "the waiting list was full and others paid more"),
        }
        // Passed on before anything else is done with it (U3).
        if heard.is_none() {
            self.pass_on(tx);
        }
        self.bell.ring();
        true
    }

    /// Two signatures for one version: both are passed on, once (U4).
    pub(super) fn there_are_two(&mut self, one: SignedTransaction, other: SignedTransaction) {
        if self.rivals.note(one.clone(), other.clone()) {
            tracing::warn!(account = ?one.sender(), version = one.transaction.nonce.0, "somebody has signed one version of its account twice");
            self.pass_on(one);
            self.pass_on(other);
        }
    }

    /// Whether somebody has signed the version that this uses for something else as well, as far as this node knows.
    #[must_use]
    pub fn speaks_against(&self, tx: &SignedTransaction) -> bool {
        self.rivals.are_there(&tx.sender(), tx.transaction.nonce.0)
    }

    fn pass_on(&mut self, tx: SignedTransaction) {
        if self.independent && self.to_pass_on.len() < self.mempool.limit {
            self.to_pass_on.push(tx);
            self.bell.ring();
        }
    }

    /// What is to be passed on in its lane.
    pub fn take_what_is_to_be_passed_on(&mut self) -> Vec<SignedTransaction> {
        std::mem::take(&mut self.to_pass_on)
    }

    /// How long it takes at most until something has reached everybody, as the network has measured it. Zero:
    /// nobody else is there.
    pub fn set_margin(&mut self, margin: Duration) {
        self.margin = margin;
    }

    /// Whether this home is to enter what it has heard `ago` from another one. First that one has a margin. Then
    /// it is the turn of the others, one after the other in an order that is another for each transaction, so that
    /// not all of them do it at once.
    fn is_its_turn(&self, tx: &SignedTransaction, ago: Duration) -> bool {
        if self.margin.is_zero() {
            return true;
        }
        let margins = ago.as_nanos() / self.margin.as_nanos();
        if margins == 0 {
            return false;
        }
        let (me, lane) = (self.attestation_key.public_key_bytes(), self.own_lane());
        let place = |key: &[u8; 32]| mixed(&tx.hash().0, key);
        let before = self.chain.seats.now.iter().filter(|seat| place(&seat.key) < place(&me) && self.lane_of_validator(&seat.key) == lane);
        before.count() as u128 <= margins - 1
    }

    /// Whether there is something that this home may enter now.
    #[must_use]
    pub fn has_work(&self) -> bool {
        self.mempool.own() > 0 || self.mempool.oldest_heard().is_some_and(|at| at.elapsed() >= self.margin)
    }

    /// When the oldest one that another home has from its user may be entered here.
    #[must_use]
    pub fn next_turn(&self) -> Option<Duration> {
        self.mempool.oldest_heard().map(|at| self.margin.saturating_sub(at.elapsed()))
    }

    /// Money that has come in and is not settled yet (U9): what belongs to one person is settled once the lane has it and
    /// nothing has spoken against it for three margins, everything else with the checkpoint.
    fn unsettled(&self, account: &Address, now: Instant) -> u128 {
        let Some(fresh) = self.ahead.as_ref().and_then(|ahead| ahead.fresh.get(account)) else { return 0 };
        let settled = |fresh: &&Fresh| {
            fresh.from.is_some_and(|(payer, version)| !self.rivals.are_there(&payer, version))
                && fresh.own.is_none_or(|piece| self.somebody_has(&piece))
                && now.saturating_duration_since(fresh.came) >= self.margin * SETTLED_AFTER
        };
        fresh.iter().filter(|fresh| !settled(fresh)).fold(0, |sum, fresh| sum.saturating_add(fresh.amount))
    }

    /// The transactions that go next, up to `most` bytes. Those the fee has risen above stay, and those that would
    /// pass on what is not settled yet.
    pub(super) fn take_waiting(&mut self, most: u64) -> Vec<SignedTransaction> {
        let mut waiting = std::mem::replace(&mut self.mempool, waiting::WaitingList::new(0));
        let now = Instant::now();
        let held = |tx: &SignedTransaction, heard: Option<Instant>, spent: u128| {
            let sender = tx.sender();
            let settled = || self.balance_of(sender).0.saturating_sub(self.unsettled(&sender, now));
            self.costs_too_much(tx)
                || tx.transaction.until < self.chain.time
                || heard.is_some_and(|at| !self.is_its_turn(tx, now.saturating_duration_since(at)))
                || self.lane_of(&sender) != tx.transaction.lane
                || !self.margin.is_zero() && spent.saturating_add(self.takes(tx).0) > settled()
        };
        let ready = waiting.take(most, |account| self.ledger.version(account), held);
        self.mempool = waiting;
        ready
    }

    /// Remove and return what goes next: see [`Self::take_waiting`].
    pub fn drain_mempool(&mut self) -> Vec<SignedTransaction> {
        self.take_waiting(MAX_LANE_TRANSACTION_BYTES)
    }

    /// As [`Self::take_up_again`], for something from one of its own pieces. That may have been read from a file, so its
    /// signature is checked again.
    pub(crate) fn requeue(&mut self, tx: &SignedTransaction) {
        if verify_transaction(tx) {
            self.take_up_again(tx);
        } else {
            self.dropped.note(tx.hash(), "it is not what its sender signed");
        }
    }

    /// Something from a piece that does not count here. If it has not been carried out, it is taken up again.
    /// Its signature was checked with the piece.
    pub(super) fn take_up_again(&mut self, tx: &SignedTransaction) {
        let (sender, version) = (tx.sender(), tx.transaction.nonce.0);
        if version > self.ledger.version(&sender) && self.mempool.at(&sender, version).is_none() && tx.transaction.until >= self.chain.time {
            self.put_back(tx.clone());
        }
    }

    /// As [`Self::take_up_again`], for one that has just been taken from the waiting list.
    pub(super) fn put_back(&mut self, tx: SignedTransaction) {
        if tx.transaction.nonce.0 > self.ledger.version(&tx.sender()) && tx.transaction.chain_id == self.chain_id {
            let (price, takes) = (self.offered_price(&tx), self.takes(&tx).0);
            self.mempool.put(tx, price, takes, None);
        } else {
            self.dropped.note(tx.hash(), "another signature has used this version of its account");
        }
    }

    /// These versions of accounts are used now. What waits for them goes, and where that is something else than
    /// what used them, there are two signatures for one version. The same if another piece has something else for one of
    /// them: then this one does not stand here, or the other one does not, or the other one comes in later.
    pub(super) fn are_used_now(&mut self, lane: &ChainLane) {
        let digest = lane.digest();
        let stands = self.ahead.as_ref().is_none_or(|ahead| !ahead.anew.contains_key(&digest));
        let here: &[Arc<ChainLane>] = if stands { &[] } else { self.lanes_ahead() };
        let others: Vec<Arc<ChainLane>> = here.iter().chain(self.those_that_come_later()).filter(|other| other.digest() != digest).cloned().collect();
        for tx in &lane.txs.all {
            let (sender, version) = (tx.sender(), tx.transaction.nonce.0);
            self.speaks_another_piece_against(tx, &others);
            if version > self.ledger.version(&sender) {
                continue;
            }
            let Some(waited) = self.mempool.remove(&sender, version) else { continue };
            if waited.hash() != tx.hash() {
                self.dropped.note(waited.hash(), "another signature has used this version of its account");
                self.there_are_two(tx.clone(), waited);
            }
        }
    }

    /// Both are shown if one of these pieces has something else that its user has signed for the same version.
    fn speaks_another_piece_against(&mut self, tx: &SignedTransaction, others: &[Arc<ChainLane>]) {
        let (sender, version) = (tx.sender(), tx.transaction.nonce.0);
        let other = others.iter().filter_map(|other| other.signed_for(&sender, version)).find(|other| other.hash() != tx.hash());
        if let Some(other) = other {
            self.there_are_two(other.clone(), tx.clone());
        }
    }

    /// A piece that this node has calculated and that comes in with the next checkpoint only (U7). What its users have
    /// signed speaks against another signature for the same version all the same (U4, U9).
    pub fn comes_in_later(&mut self, lane: &Arc<ChainLane>) {
        let here = self.lanes_ahead().to_vec();
        for tx in &lane.txs.all {
            let waits = self.mempool.at(&tx.sender(), tx.transaction.nonce.0).filter(|waits| waits.hash() != tx.hash()).cloned();
            if let Some(waits) = waits {
                self.there_are_two(waits, tx.clone());
            }
            self.speaks_another_piece_against(tx, &here);
        }
        if self.later.0 != self.chain.height {
            self.later = (self.chain.height, Vec::new());
        }
        self.later.1.push(lane.clone());
    }

    fn those_that_come_later(&self) -> &[Arc<ChainLane>] {
        if self.later.0 == self.chain.height { &self.later.1 } else { &[] }
    }

    /// Let go of what nobody may take up any more. The first of two signatures for a version goes on standing in the way
    /// for three margins after its time: it may have been entered in time, and be on its way (`35` A1, 4). The state is
    /// that of a checkpoint, with nothing on top.
    pub(super) fn forget_what_is_over(&mut self) {
        let margins = u64::try_from((self.margin * SETTLED_AFTER).as_millis()).unwrap_or(u64::MAX);
        let time = self.chain.time;
        let mut waiting = std::mem::replace(&mut self.mempool, waiting::WaitingList::new(0));
        let over = |tx: &SignedTransaction| {
            let (body, sender) = (&tx.transaction, tx.sender());
            let version = self.ledger.version(&sender);
            if body.until.saturating_add(margins) < time {
                return Some("its time was over before anybody could take it up");
            }
            if body.nonce.0 <= version {
                return Some("another signature has used this version of its account");
            }
            if body.lane != LaneId::LIMBO && !self.chain.lanes.is_approved(body.lane) {
                return Some("the lane it was signed for has been taken off");
            }
            // It is its turn, and its account lies elsewhere.
            (body.nonce.0 == version + 1 && self.lane_of(&sender) != body.lane).then_some("its account does not lie in the lane it names")
        };
        for (hash, reason) in waiting.drop_where(over) {
            self.dropped.note(hash, reason);
        }
        self.mempool = waiting;
    }

    /// Queue a report of cheating, signed and paid by this validator.
    pub(super) fn send_report(&mut self, payload: Vec<u8>) {
        use aevor_crypto::agility::Signer;
        let me = self.attestation_address();
        let mut tx = aevor_core::transaction::Transaction::new_simple(
            self.attestation_key.public_key_multi(),
            aevor_core::primitives::Nonce(self.next_version(&me)),
            &[],
            &[],
            payload,
        );
        tx.tx_type = TransactionType::Slash;
        tx.chain_id = self.chain_id;
        tx.lane = self.lane_of(&me);
        let report = aevor_crypto::agility::sign_without_program(tx, &self.attestation_key.clone());
        if Self::taken_up_in(&report) == self.own_lane() {
            self.put_back(report.clone());
        }
        self.pass_on(report);
    }

    /// The version of an account that its user signs next: the one after the last that is used or waits here.
    #[must_use]
    pub fn next_version(&self, account: &Address) -> u64 {
        self.mempool.next_after(account, self.ledger.version(account))
    }

    /// What it takes to sign something for this account, as this node has it now.
    #[must_use]
    pub fn account_now(&self, account: &Address) -> aevor_client::transport::AccountNow {
        aevor_client::transport::AccountNow { version: self.next_version(account), lane: self.lane_of(account), time: self.chain.time }
    }

    /// Whether this very signature waits here already.
    #[must_use]
    pub fn has_this(&self, tx: &SignedTransaction) -> bool {
        self.mempool.has_this(tx)
    }

    /// Whether this validator is one of the lane in which `tx` is taken up.
    #[must_use]
    pub fn is_for_this_lane(&self, tx: &SignedTransaction) -> bool {
        Self::taken_up_in(tx) == self.own_lane() && self.own_lane() != LaneId::LIMBO
    }

    /// Validators with the environment of this one, itself included.
    #[must_use]
    pub fn homes_of_this_lane(&self) -> Vec<[u8; 32]> {
        let lane = self.own_lane();
        self.chain.seats.now.iter().map(|seat| seat.key).filter(|key| self.lane_of_validator(key) == lane).collect()
    }

    /// The signature that has used this version of an account since the last checkpoint.
    fn what_used(&self, account: &Address, version: u64) -> Option<&SignedTransaction> {
        self.lanes_ahead().iter().rev().find_map(|lane| lane.signed_for(account, version))
    }

    /// Whether what this hash stands for waits here.
    #[cfg(test)]
    pub(crate) fn waits_here(&self, hash: &aevor_core::primitives::Hash256) -> bool {
        self.mempool.holds(hash)
    }
}
