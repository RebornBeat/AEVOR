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

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;

use aevor_core::primitives::{Address, Hash256, ObjectId};
use aevor_core::transaction::Word;

use super::lanes::{account_of, wrong, ChainLane, Hash, LaneState, Making};
use super::ledger::{ChainState, Then};
use super::NodeEngine;
use crate::{NodeError, NodeResult};

/// For how many checkpoints more a node can calculate from a checkpoint, once everybody has followed it.
/// Whoever names an older one is judged by the present state, and if that gives something else, by those who
/// still can.
const REACH: u64 = 64;

/// Of how many lanes a node notes who has them, before it lets go of those it no longer has itself.
const MOST_NOTED: usize = 8_192;

/// Objects as they were: in the form the store keeps, `None` for one that was not there.
pub(super) type Objects = HashMap<ObjectId, Option<Vec<u8>>>;

/// A checkpoint's state as it was, told by what has changed since.
pub(super) struct Past {
    /// The height of that state and its newest block: what a lane built on it names.
    pub height: u64,
    pub block: Hash,
    pub chain: ChainState,
    /// The state tree as it was, for a section that begins here.
    pub tree: aevor_storage::merkle::StateTree,
    /// What accounts and objects had, where the next checkpoint changed it.
    pub accounts: Arc<Then>,
    pub objects: Arc<Objects>,
    /// The lanes that the next checkpoint wove in.
    pub lanes: Vec<Arc<ChainLane>>,
    /// The height at which everybody had followed it. `None`: it is open still.
    pub settled_at: Option<u64>,
}

/// A checkpoint of a section: what it takes to calculate it along.
pub struct Step {
    /// The lanes it wove in, in any order.
    pub lanes: Vec<Arc<ChainLane>>,
    pub keys: Vec<super::lanes::NewKey>,
    pub round: aevor_client::trust::RoundLanes,
    pub root: aevor_client::trust::SignedRoot,
}

/// What a node's own calculation of a lane gives.
#[derive(Debug)]
pub enum Calculated {
    /// The same.
    Same,
    /// Something else, on the very state the lane names: it is false, whoever says otherwise.
    Different(NodeError),
    /// It names a checkpoint that this node does not have (after a cut). That says nothing about the lane:
    /// it is calculated from the bookmark, once the way there is known ([`NodeEngine::look_along`], `29`
    /// §1.0c, §1.8f). Until then nobody else's word stands for it.
    NotYet(NodeError),
    /// Something else, but the checkpoint it names is too long ago to go back to, or it could not be
    /// calculated here. That proves nothing.
    CannotTell(NodeError),
}

/// Checkpoints a node can go back to, and the lanes it has found good.
#[derive(Default)]
pub(crate) struct Along {
    pub(super) past: VecDeque<Past>,
    /// The lanes that gave the same here, and the state on which: its height and block. On the very state a
    /// lane names once is for good: what is valid stands (`29` §1.8f, D40), whatever other checkpoints there
    /// are.
    good: HashMap<Hash, (u64, Hash)>,
    /// Lanes whose calculation this node leaves to others who say they have done it.
    pub(super) vouched: std::collections::HashSet<Hash>,
    /// Lanes of the last checkpoint tried here of which this node could not tell, and which
    /// nobody vouched for; and those it knows to be false, each on the state it names.
    undecided: Vec<Hash>,
    known_false: std::collections::HashSet<Hash>,
    /// For tests: a version of the code that pays somebody else.
    #[cfg(test)]
    pub(crate) broken: bool,
    /// For tests: a node that believes every report, as a cheat's does.
    #[cfg(test)]
    pub(crate) believes: bool,
    /// Places (height and block) that this node cannot reach any more: it has lost the bookmark from which the way
    /// goes there. It goes by others who have calculated what names them, and never says that it has.
    lost: HashSet<(u64, Hash)>,
    /// Who has which lane.
    who_has: HashMap<Hash, BTreeSet<Hash>>,
    /// How often a lane was really calculated.
    #[cfg(test)]
    pub(super) runs: u64,
}

impl std::fmt::Debug for Along {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Along({} checkpoints back, {} lanes)", self.past.len(), self.good.len())
    }
}

impl Along {
    /// `open`: how many of the newest checkpoints not everybody has followed yet. All of these stay, and each for
    /// [`REACH`] more checkpoints after that: when the parts of a cut network hear each other again, the
    /// bookmark from which they went on is where the strands of the others are calculated from (`29` §1.8f).
    pub(super) fn note(&mut self, past: Past, open: usize) {
        let height = past.height;
        self.past.push_back(past);
        let settled = self.past.len().saturating_sub(open + 1);
        for past in self.past.iter_mut().take(settled).rev() {
            if past.settled_at.is_some() {
                break;
            }
            past.settled_at = Some(height);
        }
        while self.past.front().and_then(|past| past.settled_at).is_some_and(|at| at + REACH < height) {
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

    /// Whether this node has calculated the lane, on the state it names or on the present one.
    #[must_use]
    pub fn has_calculated(&self, lane: &ChainLane) -> bool {
        self.along.good.get(&lane.digest()).is_some_and(|(height, block)| {
            let present = (self.chain.height, self.newest_block().0) == (*height, *block);
            // On the state it names once is for good. On another it holds for that one only.
            present || (*height, *block) == (lane.head.base, lane.head.on)
        })
    }

    /// Whether it has done so on the very state the lane names.
    pub(super) fn has_calculated_there(&self, lane: &ChainLane) -> bool {
        self.along.good.get(&lane.digest()) == Some(&(lane.head.base, lane.head.on))
    }

    /// Whether the way to this place cannot be calculated here any more.
    #[must_use]
    pub fn is_out_of_reach(&self, place: (u64, Hash)) -> bool {
        self.along.lost.contains(&place)
    }

    /// This validator has made the lane itself, on the state it names.
    pub(super) fn made(&mut self, lane: &ChainLane) {
        self.along.good.insert(lane.digest(), (lane.head.base, lane.head.on));
    }

    /// Calculate a section (`29` §1.0c, D31): from the bookmark `from`, the height and block of a checkpoint that this
    /// node has, over the checkpoints in `steps`, and then the lanes in `wanted` that name one of these
    /// places. Nothing of its own state changes, no checkpoint of its own is
    /// laid aside, and it does not go over to anything. What stays is that it knows of these lanes
    /// whether they are right. `right`: whether a step says the truth about the time and the confirmations it names,
    /// on the state before it. Returns the height and block at the end.
    ///
    /// # Errors
    /// This node does not have that bookmark any more, or a step does not hold.
    pub fn look_along(
        &mut self,
        from: (u64, Hash),
        steps: &[Step],
        wanted: &[Arc<ChainLane>],
        mut right: impl FnMut(&Self, usize) -> bool,
    ) -> NodeResult<(u64, Hash)> {
        let failed = |reason: &str| NodeError::SubsystemCrash { subsystem: "section".to_string(), reason: reason.to_string() };
        let back = self.along.past.iter().position(|past| (past.height, past.block) == from);
        if back.is_none() && from != (self.chain.height, self.newest_block().0) {
            return Err(failed("this node does not have that bookmark any more"));
        }
        let noted = self.replaced_objects.take();
        let ahead = self.ahead.take();
        let waiting = std::mem::replace(&mut self.mempool, super::waiting::WaitingList::new(0));
        let signed = self.signed.take();
        let mut later = VecDeque::new();
        let before = self.along.past.len();
        let done = self.on_trial(|engine| {
            if let Some(back) = back {
                engine.go_back_to(back, ahead.as_ref())?;
                engine.state = engine.along.past[back].tree.clone();
                later = engine.along.past.split_off(back);
            } else if let Some(ahead) = &ahead {
                engine.go_below(ahead)?;
            }
            for (n, step) in steps.iter().enumerate() {
                if !right(engine, n) {
                    return Err(failed("a checkpoint is not right about the one before it"));
                }
                engine.commit_checkpoint(&step.lanes, &step.keys, &step.round, b"", step.root.clone())?;
            }
            let mut wanted: Vec<&Arc<ChainLane>> = wanted.iter().collect();
            wanted.sort_by_key(|lane| lane.head.number);
            for (n, lane) in wanted.iter().enumerate() {
                let own: Vec<Arc<ChainLane>> = wanted[..n].iter().filter(|other| other.producer() == lane.producer()).map(|other| Arc::clone(other)).collect();
                let _ = engine.calculate(lane, &own);
            }
            Ok((engine.chain.height, engine.newest_block().0))
        });
        self.along.past.truncate(back.unwrap_or(before));
        self.along.past.append(&mut later);
        (self.signed, self.mempool, self.ahead, self.replaced_objects) = (signed, waiting, ahead, noted);
        self.know_the_list();
        done
    }

    /// Whether a section can begin at this place.
    #[must_use]
    pub fn has_bookmark(&self, place: (u64, Hash)) -> bool {
        place == (self.chain.height, self.newest_block().0) || self.along.past.iter().any(|past| (past.height, past.block) == place)
    }

    /// The way to this place cannot be calculated here any more.
    pub fn cannot_reach(&mut self, place: (u64, Hash)) {
        if self.along.lost.len() > MOST_NOTED {
            self.along.lost.clear();
        }
        self.along.lost.insert(place);
    }

    /// Put the state back to that of the newest checkpoint, below these lanes. Only on trial.
    fn go_below(&mut self, ahead: &super::lanes::Ahead) -> NodeResult<()> {
        let then = self.ledger.then(ahead.start.mark);
        self.ledger.restore(&[&then]);
        self.put_as_they_were(&ahead.replaced)?;
        self.chain = ahead.start.chain.clone();
        self.state = ahead.start.state.clone();
        self.lane_state = LaneState::default();
        self.know_the_list();
        Ok(())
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
        if self.along.known_false.contains(&lane.digest()) {
            return Calculated::Different(wrong(lane, "is known to be false"));
        }
        let head = &lane.head;
        let newest = (self.chain.height, self.newest_block().0);
        let back = self.along.past.iter().position(|past| (past.height, past.block) == (head.base, head.on));
        let exact = back.is_some() || newest == (head.base, head.on);
        match self.run_along(lane, before, back, exact) {
            Ok(true) => {
                self.along.good.insert(lane.digest(), if exact { (head.base, head.on) } else { newest });
                Calculated::Same
            }
            Ok(false) if exact => {
                self.along.known_false.insert(lane.digest());
                Calculated::Different(self.what_is_wrong(lane))
            }
            Ok(false) if self.is_elsewhere(head.base, &head.on) && !self.along.lost.contains(&(head.base, head.on)) => {
                Calculated::NotYet(wrong(lane, "names a checkpoint that this node does not have yet"))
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
    fn run_along(&mut self, lane: &ChainLane, before: &[Arc<ChainLane>], back: Option<usize>, exact: bool) -> NodeResult<bool> {
        #[cfg(test)]
        {
            self.along.runs += 1;
        }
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
        let mut is_false = false;
        let ours = self.on_trial(|engine| {
            // What has changed since the checkpoint that the lane names.
            let mut replaced = Objects::new();
            if let Some(back) = back {
                engine.go_back_to(back, ahead.as_ref())?;
            } else if let Some(ahead) = &ahead {
                replaced.clone_from(&ahead.replaced);
            }
            if exact && engine.accepted_lane_key(&lane.producer()).is_some_and(|key| key != lane.head.lane_key) {
                return Err(wrong(lane, "comes from an enclave that was not accepted there"));
            }
            if exact {
                // On the very checkpoint it names there is no doubt about these: what does not fit there is false.
                let right = engine.chain.time == lane.head.time && engine.check_homes_at(&lane.lane, lane.head.time, true).is_ok();
                if !right {
                    is_false = true;
                    return Err(wrong(lane, "goes against the time or the homes of the checkpoint it names"));
                }
            }
            let shown = lane.lane.attestation.tee_evidence.as_ref().and_then(|evidence| engine.environment_in(evidence));
            if exact && engine.accepted_environment(&lane.producer()).is_some_and(|there| shown.is_some_and(|shown| shown != there)) {
                return Err(wrong(lane, "ran in another environment than its enclave was accepted with"));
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
        if is_false {
            return Ok(false);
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
                Calculated::Different(error) => return Err(error),
                Calculated::NotYet(error) | Calculated::CannotTell(error) => {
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

    /// These validators have these lanes, and have calculated them.
    pub fn others_have(&mut self, lanes: impl IntoIterator<Item = (Hash, BTreeSet<Hash>)>) {
        for (lane, by) in lanes {
            self.along.who_has.entry(lane).or_default().extend(by);
        }
        if self.along.who_has.len() > MOST_NOTED {
            let here: HashSet<Hash> = self.known_lanes().map(|lane| lane.digest()).collect();
            self.along.who_has.retain(|lane, _| here.contains(lane));
        }
    }

    /// The lanes this node has in memory, the newest first.
    fn known_lanes(&self) -> impl Iterator<Item = &Arc<ChainLane>> {
        self.lanes_ahead().iter().rev().chain(self.along.past.iter().rev().flat_map(|past| &past.lanes))
    }

    /// With whom the lane of a transaction is shared, its own home not counted (`29` §1.4, §1.10, D41): the
    /// validators that have said, signed, that they have it and got the same. Nobody: it has not been
    /// transmitted. `None`: it is in no lane that this node still has in memory; what a checkpoint of long
    /// ago covers, many have. This is what the node has heard, and no proof.
    #[must_use]
    pub fn shared_with(&self, tx: Hash256) -> Option<Vec<Hash>> {
        let lane = self.known_lanes().find(|lane| lane.txs.all.iter().any(|signed| signed.hash() == tx))?;
        Some(self.along.who_has.get(&lane.digest()).into_iter().flatten().copied().collect())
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
