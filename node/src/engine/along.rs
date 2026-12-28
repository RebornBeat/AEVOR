//! Whoever follows a lane calculates it itself (`29` §1.0, §1.17, D30).
//!
//! A genuine report says that a TEE has signed a result. That the result is right, a node knows
//! only from its own calculation: a stolen key or a broken chip can sign anything. So every lane
//! of another is run here with the same inputs, and compared.
//!
//! What a home had just before a lane follows from two things alone: the state of the checkpoint
//! that the lane names, and the home's own lanes since. What others did meanwhile does not touch
//! it, since everything between homes crosses at a checkpoint (`29` §1.5). So a lane on an older
//! checkpoint is calculated as exactly as one on the newest: for the time of the calculation the
//! state goes back to that checkpoint.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use aevor_core::primitives::{Address, Hash256, ObjectId};
use aevor_core::transaction::Word;

use super::lanes::{account_of, wrong, ChainLane, Hash, LaneState, Making};
use super::ledger::{ChainState, Then};
use super::NodeEngine;
use crate::{NodeError, NodeResult};

/// For how many checkpoints back a node can go back to calculate a lane. Whoever names an older
/// one is judged by the present state, and if that gives something else, by those who still can.
const REACH: usize = 64;

/// Objects as they were: in the form the store keeps, `None` for one that was not there.
pub(super) type Objects = HashMap<ObjectId, Option<Vec<u8>>>;

/// A checkpoint's state as it was, told by what has changed since.
pub(super) struct Past {
    /// The height of that state and its newest block: what a lane built on it names.
    pub height: u64,
    pub block: Hash,
    pub chain: ChainState,
    /// What accounts and objects had, where the next checkpoint changed it.
    pub accounts: Arc<Then>,
    pub objects: Arc<Objects>,
    /// The lanes that the next checkpoint wove in.
    pub lanes: Vec<Arc<ChainLane>>,
}

/// What a node's own calculation of a lane gives.
#[derive(Debug)]
pub enum Calculated {
    /// The same.
    Same,
    /// Something else, on the very state the lane names: it is false, whoever says otherwise.
    Different(NodeError),
    /// It names a checkpoint that is not on this path (after a split), and on the state it is to be
    /// woven into something else comes out. It is not false, but it does not hold here, and
    /// everybody comes to the same. Its home makes it anew (`29` §1.17, step 1).
    NotHere(NodeError),
    /// Something else, but the checkpoint it names is too long ago to go back to, or it could not be
    /// calculated here. That proves nothing.
    CannotTell(NodeError),
}

/// Checkpoints a node can go back to, and the lanes it has found good.
#[derive(Default)]
pub(crate) struct Along {
    pub(super) past: VecDeque<Past>,
    /// The lanes that gave the same here, and the state on which: its height and block.
    good: HashMap<Hash, (u64, Hash)>,
    /// Lanes whose calculation this node leaves to others who say they have done it.
    pub(super) vouched: std::collections::HashSet<Hash>,
    /// Lanes of the last checkpoint tried here of which this node could not tell, and which
    /// nobody vouched for; and those it knows to be false.
    undecided: Vec<Hash>,
    known_false: std::collections::HashSet<Hash>,
    /// For tests: a version of the code that pays somebody else.
    #[cfg(test)]
    pub(crate) broken: bool,
    /// For tests: a node that believes every report, as a cheat's does.
    #[cfg(test)]
    pub(crate) believes: bool,
}

impl std::fmt::Debug for Along {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Along({} checkpoints back, {} lanes)", self.past.len(), self.good.len())
    }
}

impl Along {
    /// `open`: how many of the newest checkpoints can still be taken back. What lies below them has to be
    /// known then too, however many there are.
    pub(super) fn note(&mut self, past: Past, open: usize) {
        self.past.push_back(past);
        while self.past.len() > REACH + open {
            self.past.pop_front();
        }
    }

    /// Forget lanes that no checkpoint to which this node could go back needs any more.
    pub(super) fn forget(&mut self) {
        let oldest = self.past.front().map_or(0, |past| past.height);
        self.good.retain(|_, (height, _)| *height >= oldest);
        if self.known_false.len() > 4096 {
            self.known_false.clear();
        }
    }
}

impl NodeEngine {
    /// Whether the checkpoint of this height and block is on this node's path, as far as it
    /// remembers.
    #[must_use]
    pub fn is_on_path(&self, height: u64, block: &Hash) -> bool {
        height < self.chain.height && self.along.past.iter().any(|past| past.height == height && past.block == *block)
            || height <= self.chain.height && self.block_hash_at_height(height).unwrap_or(Hash256::ZERO).0 == *block
    }

    /// Whether this node knows that another checkpoint than this one is on its path at that height.
    fn is_elsewhere(&self, height: u64, block: &Hash) -> bool {
        let here = if height == self.chain.height { Some(self.newest_block()) } else { self.block_hash_at_height(height) };
        height <= self.chain.height && here.is_some_and(|here| here.0 != *block) && !self.is_on_path(height, block)
    }

    /// Whether this node has calculated the lane, on a state that is on its path still.
    #[must_use]
    pub fn has_calculated(&self, lane: &ChainLane) -> bool {
        self.along.good.get(&lane.digest()).is_some_and(|(height, block)| {
            let present = (self.chain.height, self.newest_block().0) == (*height, *block);
            // On the state it names once is for good. On another it holds for that one only.
            present || (*height, *block) == (lane.head.base, lane.head.on) && self.is_on_path(*height, block)
        })
    }

    /// Calculate a lane and compare. `before`: lanes of the same home that come before it and are
    /// not applied here yet.
    pub(super) fn calculate(&mut self, lane: &ChainLane, before: &[Arc<ChainLane>]) -> Calculated {
        #[cfg(test)]
        if self.along.believes {
            return Calculated::Same;
        }
        // Whoever holds only a part of the state cannot calculate what lies elsewhere. No running node
        // does so yet; with the partition table (P-10) it goes by others who can.
        if !matches!(self.sharding, crate::sharding::ShardingMode::Monolithic) {
            return Calculated::Same;
        }
        if self.has_calculated(lane) {
            return Calculated::Same;
        }
        if self.along.known_false.contains(&lane.digest()) && self.is_on_path(lane.head.base, &lane.head.on) {
            return Calculated::Different(wrong(lane, "is known to be false"));
        }
        let head = &lane.head;
        let newest = (self.chain.height, self.newest_block().0);
        let back = self.along.past.iter().position(|past| (past.height, past.block) == (head.base, head.on));
        let exact = back.is_some() || newest == (head.base, head.on);
        match self.run_along(lane, before, back) {
            Ok(true) => {
                self.along.good.insert(lane.digest(), if exact { (head.base, head.on) } else { newest });
                Calculated::Same
            }
            Ok(false) if exact => {
                self.along.known_false.insert(lane.digest());
                Calculated::Different(self.what_is_wrong(lane))
            }
            Ok(false) if self.is_elsewhere(head.base, &head.on) => {
                Calculated::NotHere(wrong(lane, "builds on a checkpoint that is not on this path, and here its result is another"))
            }
            Ok(false) => Calculated::CannotTell(wrong(lane, "its result does not come out on the present state")),
            // This node could not calculate it. That says nothing about the lane.
            Err(error) => Calculated::CannotTell(error),
        }
    }

    /// Say of a false lane what is wrong, if more than its result is.
    fn what_is_wrong(&mut self, lane: &ChainLane) -> NodeError {
        let noted = self.replaced_objects.take();
        let applied = self.on_trial(|engine| engine.apply_chain_lane(lane));
        self.replaced_objects = noted;
        applied.err().unwrap_or_else(|| wrong(lane, "calculating it gives another result than it claims"))
    }

    /// Whether the same comes out.
    ///
    /// # Errors
    /// It could not be calculated here.
    fn run_along(&mut self, lane: &ChainLane, before: &[Arc<ChainLane>], back: Option<usize>) -> NodeResult<bool> {
        let home = account_of(&lane.producer());
        let own = |other: &&Arc<ChainLane>| other.producer() == lane.producer() && other.head.number < lane.head.number;
        // What of its home came after the checkpoint it names has to be done again there.
        let mut again: Vec<Arc<ChainLane>> = Vec::new();
        if let Some(back) = back {
            again.extend(self.along.past.range(back..).flat_map(|past| &past.lanes).filter(own).cloned());
            again.extend(self.lanes_ahead().iter().filter(own).cloned());
        }
        again.extend(before.iter().filter(own).cloned());
        again.sort_by_key(|other| other.head.number);
        again.dedup_by_key(|other| other.head.number);
        let noted = self.replaced_objects.take();
        let ahead = self.ahead.take();
        let ours = self.on_trial(|engine| {
            // What has changed since the checkpoint that the lane names.
            let mut replaced = Objects::new();
            if let Some(back) = back {
                engine.go_back_to(back, ahead.as_ref())?;
            } else if let Some(ahead) = &ahead {
                replaced.clone_from(&ahead.replaced);
            }
            engine.replaced_objects = Some(Objects::new());
            for other in &again {
                if other.head.number > engine.lane_tip(&other.producer()).0 {
                    engine.apply_chain_lane(other)?;
                }
            }
            for (id, state) in engine.replaced_objects.take().unwrap_or_default() {
                replaced.entry(id).or_insert(state);
            }
            engine.running_lane_of = Some(home);
            engine.look_from(&replaced, &lane.txs.all)?;
            // A lane goes by the time of the checkpoint it names.
            engine.chain.time = lane.head.time;
            engine.building_at = lane.head.hash(&engine.chain.genesis);
            engine.governed.clear();
            engine.making = Some(Making { previous: lane.head.previous, checked: false, reports: Vec::new() });
            let produced = engine.produce_attested_batch(lane.txs.all.clone());
            (engine.making, engine.running_lane_of, engine.building_at) = (None, None, [0; 32]);
            let (_, attested, delta) = produced?;
            let told = (std::mem::take(&mut engine.last_included), std::mem::take(&mut engine.last_failed), std::mem::take(&mut engine.last_events));
            Ok::<_, NodeError>((delta, attested, told))
        });
        self.ahead = ahead;
        self.replaced_objects = noted;
        if back.is_some() {
            self.know_the_list();
        }
        let (delta, ours, told) = ours?;
        let theirs = &lane.lane.attestation;
        Ok(delta == lane.lane.delta
            && (&told.0, &told.1, &told.2) == (&lane.txs.included, &lane.txs.failed, &lane.txs.events)
            && (ours.new_root, ours.flow_commitment, ours.settled_fees, ours.issuance)
                == (theirs.new_root, theirs.flow_commitment, theirs.settled_fees, theirs.issuance))
    }

    /// Put the state back to where it was `back` steps from the oldest remembered checkpoint.
    /// Only on trial.
    fn go_back_to(&mut self, back: usize, ahead: Option<&super::lanes::Ahead>) -> NodeResult<()> {
        let (mut accounts, mut objects) = (Vec::new(), Objects::new());
        for past in self.along.past.range(back..) {
            accounts.push(past.accounts.clone());
            for (id, state) in past.objects.iter() {
                objects.entry(*id).or_insert_with(|| state.clone());
            }
        }
        for (id, state) in ahead.into_iter().flat_map(|ahead| &ahead.replaced) {
            objects.entry(*id).or_insert_with(|| state.clone());
        }
        if let Some(ahead) = ahead {
            accounts.push(Arc::new(self.ledger.then(ahead.start.mark)));
        }
        let kept: Vec<&Then> = accounts.iter().map(Arc::as_ref).collect();
        self.ledger.restore(&kept);
        self.put_as_they_were(&objects)?;
        self.chain = self.along.past[back].chain.clone();
        self.lane_state = LaneState::default();
        self.know_the_list();
        Ok(())
    }

    fn put_as_they_were(&mut self, objects: &Objects) -> NodeResult<()> {
        let failed = |e: aevor_execution::ExecutionError| NodeError::SubsystemCrash { subsystem: "storage".to_string(), reason: e.to_string() };
        for (id, state) in objects {
            match state {
                Some(state) => self.executor.put_stored_object(id, state.clone()).map_err(failed)?,
                None => self.executor.forget_object(id).map_err(failed)?,
            }
        }
        Ok(())
    }

    /// Before a lane runs: what its programs only look at, they see as the checkpoint has it that
    /// the lane names (`29` §1.3a), a moment old perhaps, but the same for everybody. That is what is
    /// at home elsewhere, and what is lent: whoever has it changes it meanwhile. What else is at home
    /// they see as it is. `replaced`: objects as the checkpoint has them, where they have changed
    /// since. Only on trial.
    fn look_from(&mut self, replaced: &Objects, txs: &[aevor_core::transaction::SignedTransaction]) -> NodeResult<()> {
        if replaced.is_empty() {
            return Ok(());
        }
        let lent: std::collections::HashSet<ObjectId> = self.ledger.lent.values().flatten().map(|loan| loan.object).collect();
        let waiting = self.ledger.waiting.values().flatten().map(|call| &call.tx);
        let looked_at = txs.iter().chain(waiting).flat_map(|tx| tx.transaction.declared_elsewhere());
        let as_it_was = |id: &ObjectId| {
            let at = super::calls::place(&id.0 .0);
            self.homes.of(&at).is_some_and(|home| *home != self.lane_owner())
                || lent.contains(id)
                || lent.contains(&aevor_vm::cross_contract::whole_partition_id(&at))
        };
        let then: Objects = looked_at.filter(as_it_was).filter_map(|id| Some((id, replaced.get(&id)?.clone()))).collect();
        self.put_as_they_were(&then)
    }

    /// The same for a lane that this validator makes out of `txs`. Only on trial.
    pub(super) fn look_from_the_checkpoint(&mut self, txs: &[aevor_core::transaction::SignedTransaction]) -> NodeResult<()> {
        let Some(ahead) = self.ahead.take() else { return Ok(()) };
        let done = self.look_from(&ahead.replaced, txs);
        self.ahead = Some(ahead);
        done
    }

    /// Calculate every lane that a checkpoint covers and that this node has not calculated yet,
    /// on the state of the checkpoint before. `ordered`: as they will be applied.
    ///
    /// # Errors
    /// One is false; or it cannot be told here, and nobody vouches for it.
    pub(super) fn calculate_all(&mut self, ordered: &[Arc<ChainLane>]) -> NodeResult<()> {
        let me = self.attestation_key.public_key_bytes();
        self.along.undecided.clear();
        for (n, lane) in ordered.iter().enumerate() {
            if lane.producer() == me && self.is_on_path(lane.head.base, &lane.head.on) {
                continue;
            }
            match self.calculate(lane, &ordered[..n]) {
                Calculated::Same => {}
                Calculated::CannotTell(_) if self.along.vouched.contains(&lane.digest()) => {}
                Calculated::Different(error) | Calculated::NotHere(error) => return Err(error),
                Calculated::CannotTell(error) => {
                    self.along.undecided.push(lane.digest());
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    /// Others who have calculated these lanes say that they are right. That counts only where this
    /// node cannot tell itself.
    pub fn others_have_calculated(&mut self, lanes: impl IntoIterator<Item = Hash>) {
        self.along.vouched.extend(lanes);
    }

    /// Whether the last checkpoint did not apply only because this node cannot tell of a lane in it.
    #[must_use]
    pub fn could_not_tell(&self) -> bool {
        !self.along.undecided.is_empty()
    }

    /// Where something that crosses from one home to another is (`29` §1.17, D34), as this node has
    /// it; `None` if it knows nothing of it.
    #[must_use]
    pub fn word_of(&self, tx: Hash256) -> Option<Word> {
        if let Some(outcome) = self.transaction_outcome(tx) {
            return Some(if outcome.succeeded { Word::Arrived } else { Word::CameBack });
        }
        if self.ledger.waiting.values().flatten().any(|call| call.tx.hash() == tx) {
            return Some(Word::Arrived);
        }
        for lane in self.lanes_ahead() {
            if lane.txs.failed.iter().any(|(failed, _)| *failed == tx) {
                return Some(Word::CameBack);
            }
            let Some(signed) = lane.txs.all.iter().find(|signed| signed.hash() == tx) else { continue };
            let home = account_of(&lane.producer());
            let crosses = |account: &Address| self.homes.of(account).is_some_and(|at| *at != home);
            let paid = signed.transaction.tx_type == aevor_core::transaction::TransactionType::Transfer;
            let to = <[u8; 32]>::try_from(signed.transaction.payload.as_slice()).ok().filter(|_| paid).map(Address);
            let to = to.filter(|to| crosses(to));
            let sent_on = lane.lane.delta.calls.passed.iter().any(|(at, call)| call.tx.hash() == tx && crosses(at));
            return Some(if to.is_some() || sent_on { Word::OnItsWay } else { Word::Arrived });
        }
        self.mempool.holds(&tx).then_some(Word::Declared)
    }

    #[cfg(test)]
    pub(crate) fn break_the_code(&mut self) {
        self.along.broken = true;
    }

    #[cfg(test)]
    pub(crate) fn believe_every_report(&mut self, on: bool) {
        self.along.believes = on;
    }
}
