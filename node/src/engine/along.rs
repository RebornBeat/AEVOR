//! Whoever follows a lane calculates it itself (`29` §1.0, §1.17, D30).
//!
//! A genuine report says that a TEE has signed a result. That the result is right, a node knows
//! only from its own calculation: a stolen key or a broken chip can sign anything. So every lane
//! of another is run here with the same inputs, and compared.
//!
//! What a home had just before a lane follows from the lane alone: the state of the checkpoint that it
//! names, with its home's own lanes since and those it names of others on top, in the one order (`35` A8).
//! What happened elsewhere meanwhile does not matter. So a lane on an older checkpoint is calculated as
//! exactly as one on the newest: for the time of the calculation the state goes back to that checkpoint.
//!
//! Mostly that is not needed. Where nothing that is here and that the lane does not name has touched
//! anything it uses, the state here tells the same.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;

use aevor_core::primitives::{Address, Hash256, ObjectId};
use aevor_core::transaction::{TransactionType, Word};

use super::lanes::{wrong, ChainLane, Hash, LaneState, IN_THE_PREVIEW};
use super::ledger::{ChainState, Then};
use super::NodeEngine;
use crate::{NodeError, NodeResult};

/// For how many checkpoints more a node can calculate from a checkpoint, once everybody has followed it.
/// Whoever names an older one is judged by the present state, and if that gives something else, by those who
/// still can.
pub(crate) const REACH: u64 = 64;

/// Of how many lanes a node notes who has them, before it lets go of those it no longer has itself.
const MOST_NOTED: usize = 8_192;

/// Objects as they were: in the form the store keeps, `None` for one that was not there.
pub(super) type Objects = HashMap<ObjectId, Option<Vec<u8>>>;

/// So many notes of a bookmark are put together to one, before there are too many of them.
const TOGETHER: usize = 64;

/// A bookmark: a checkpoint's state as it was, told by what has changed since, up to the next bookmark here.
pub(super) struct Past {
    /// The height of that state and its newest block: what a lane built on it names.
    pub height: u64,
    pub block: Hash,
    pub chain: ChainState,
    /// The state tree as it was, for a section that begins here.
    pub tree: aevor_storage::merkle::StateTree,
    /// What accounts and objects had, where the next checkpoint changed it, and then the one after it, if there is no
    /// bookmark there any more. The first note counts.
    pub accounts: Vec<Arc<Then>>,
    pub objects: Vec<Arc<Objects>>,
    /// The lanes that the next checkpoint wove in.
    pub lanes: Vec<Arc<ChainLane>>,
    /// The height at which everybody had followed it. `None`: it is open still.
    pub settled_at: Option<u64>,
    /// The height at which it was last the place where somebody stood who has not been heard since.
    pub needed_at: u64,
}

impl Past {
    /// Whether a node goes back to it at `height` whoever was away: everybody has not been past it for long enough.
    fn is_recent(&self, height: u64) -> bool {
        self.settled_at.is_none_or(|at| at + REACH >= height)
    }

    /// The bookmark after this one goes. What it tells is told from here on.
    fn take_over(&mut self, gone: Self) {
        self.accounts.extend(gone.accounts);
        self.objects.extend(gone.objects);
        // Whoever stood here last can have taken in what builds on this checkpoint or an earlier one.
        let height = self.height;
        self.lanes.extend(gone.lanes.into_iter().filter(|lane| lane.head.base <= height));
        if self.accounts.len() > TOGETHER {
            self.accounts = vec![Arc::new(Then::first_of(&self.accounts))];
            let mut first = Objects::new();
            for (id, state) in self.objects.iter().flat_map(|objects| objects.iter()) {
                first.entry(*id).or_insert_with(|| state.clone());
            }
            self.objects = vec![Arc::new(first)];
        }
    }
}

/// A checkpoint of a section: what it takes to calculate it along.
pub struct Step {
    /// The lanes it wove in, in any order.
    pub lanes: Vec<Arc<ChainLane>>,
    pub keys: Vec<super::lanes::NewKey>,
    pub round: aevor_client::trust::RoundLanes,
    pub root: aevor_client::trust::SignedRoot,
}

/// A section that could not be calculated to its end.
#[derive(Debug)]
pub struct Halted {
    /// The checkpoint at which it halted, by its place in the section. `None`: it could not even begin.
    pub at: Option<usize>,
    pub error: NodeError,
}

/// What a node's own calculation of a lane gives.
#[derive(Debug)]
pub enum Calculated {
    /// The same.
    Same,
    /// Something else, on the very state the lane names: it is false, whoever says otherwise.
    Different(NodeError),
    /// It names a checkpoint that this node does not have: its home did not hear the others for a while. That says nothing about the lane:
    /// it is calculated from the bookmark, once the way there is known ([`NodeEngine::look_along`], `29`
    /// §1.0c, §1.8f). Until then nobody else's word stands for it.
    NotYet(NodeError),
    /// Something else, but the checkpoint it names is too long ago to go back to, or it could not be
    /// calculated here. That proves nothing.
    CannotTell(NodeError),
}

/// What came out of a calculation.
enum Judged {
    Same,
    /// It says something else than what follows from what it names.
    False(NodeError),
    /// Something it names is not here.
    NotHere(NodeError),
}

/// Checkpoints a node can go back to, and the lanes it has found good.
#[derive(Default)]
pub(crate) struct Along {
    pub(super) past: VecDeque<Past>,
    /// The lanes that gave the same here: whose they are, and their numbers. That is for good: what is valid stands
    /// (`29` §1.8f, D40), whatever other checkpoints there are, and however long it takes until one weaves it in.
    good: HashMap<Hash, (Hash, u64)>,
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
    /// The heights at which the others stood by their last signs. The last beacon of whoever drops out stays (`29`
    /// §1.0p): from there what it brings is calculated.
    stood_at: BTreeSet<u64>,
    /// While a section is calculated no bookmark goes.
    in_a_section: bool,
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
    /// [`REACH`] more checkpoints after that: when somebody comes in who was not heard for a while, the
    /// bookmark from which it went on by itself is where its strands are calculated from (`29` §1.8f). For the same
    /// reason that one stays as long as somebody is away who stood there last, however long that is, and for so many
    /// checkpoints more.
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
        if self.in_a_section {
            return;
        }
        let mut n = 0;
        while let Some(past) = self.past.get(n).filter(|past| !past.is_recent(height)) {
            let (from, to) = (past.height, self.past.get(n + 1).map_or(u64::MAX, |next| next.height));
            if self.stood_at.range(from..to).next().is_some() {
                self.past[n].needed_at = height;
            }
            if self.past[n].needed_at > 0 && self.past[n].needed_at + REACH >= height {
                n += 1;
            } else if let (Some(gone), Some(before)) = (self.past.remove(n), n.checked_sub(1)) {
                self.past[before].take_over(gone);
            }
        }
    }

    /// Forget lanes that were woven in already where the oldest bookmark is to which this node itself could go back: it
    /// never lays them again.
    pub(super) fn forget(&mut self) {
        if self.in_a_section {
            return;
        }
        let newest = self.past.back().map_or(0, |past| past.height);
        if let Some(oldest) = self.past.iter().find(|past| past.is_recent(newest)) {
            let woven_in = |who: &Hash| oldest.chain.lane_tips.get(who).map_or(0, |tip| tip.number);
            self.good.retain(|_, (who, number)| *number > woven_in(who));
        }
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

    /// The settings of the network in the checkpoint of this height and block, if this node has them still.
    pub(super) fn settings_then(&self, height: u64, block: &Hash) -> Option<&ChainState> {
        self.along.past.iter().find(|past| past.height == height && past.block == *block).map(|past| &past.chain)
    }

    /// Whether this node has calculated the lane, on the state it names.
    #[must_use]
    pub fn has_calculated(&self, lane: &ChainLane) -> bool {
        self.along.good.contains_key(&lane.digest())
    }

    /// Whether the way to this place cannot be calculated here any more.
    #[must_use]
    pub fn is_out_of_reach(&self, place: (u64, Hash)) -> bool {
        self.along.lost.contains(&place)
    }

    /// This validator has made the lane itself, on the state it names.
    pub(super) fn made(&mut self, lane: &ChainLane) {
        self.along.good.insert(lane.digest(), (lane.producer(), lane.head.number));
    }

    /// Calculate a section (`29` §1.0c, D31): from the bookmark `from`, the height and block of a checkpoint that this
    /// node has, over the checkpoints in `steps`, and then the lanes in `wanted` that name one of these
    /// places. `more`: other lanes that are here, which those can name. Nothing of its own state changes, no checkpoint of its own is
    /// laid aside, and it does not go over to anything. What stays is that it knows of these lanes
    /// whether they are right. `right`: whether a step says the truth about who established it, the time and the confirmations it
    /// names, on the state before it. Returns the height and block at the end.
    ///
    /// # Errors
    /// This node does not have that bookmark any more, or a step does not hold; [`Self::could_not_tell`] says whether that
    /// is only because something is missing here.
    pub fn look_along(
        &mut self,
        from: (u64, Hash),
        steps: &[Step],
        wanted: &[Arc<ChainLane>],
        more: &[Arc<ChainLane>],
        mut right: impl FnMut(&Self, usize) -> bool,
    ) -> Result<(u64, Hash), Halted> {
        let failed = |reason: &str| NodeError::SubsystemCrash { subsystem: "section".to_string(), reason: reason.to_string() };
        let back = self.along.past.iter().position(|past| (past.height, past.block) == from);
        if back.is_none() && from != (self.chain.height, self.newest_block().0) {
            return Err(Halted { at: None, error: failed("this node does not have that bookmark any more") });
        }
        self.along.undecided.clear();
        let mut at = None;
        let noted = self.replaced_objects.take();
        let ahead = self.ahead.take();
        let waiting = std::mem::replace(&mut self.mempool, super::waiting::WaitingList::new(0));
        let signed = self.signed.take();
        let mut later = VecDeque::new();
        let before = self.along.past.len();
        self.along.in_a_section = true;
        let done = self.on_trial(|engine| {
            if let Some(back) = back {
                engine.go_back_to(back, ahead.as_ref())?;
                engine.state = engine.along.past[back].tree.clone();
                later = engine.along.past.split_off(back);
            } else if let Some(ahead) = &ahead {
                engine.go_below(ahead)?;
            }
            for (n, step) in steps.iter().enumerate() {
                at = Some(n);
                if !right(engine, n) {
                    return Err(failed("a checkpoint is not right about who established it, the one before it or the time"));
                }
                engine.commit_checkpoint(&step.lanes, &step.keys, &step.round, b"", step.root.clone())?;
            }
            for lane in wanted {
                let _ = engine.calculate(lane, more);
            }
            Ok((engine.chain.height, engine.newest_block().0))
        });
        self.along.in_a_section = false;
        self.along.past.truncate(back.unwrap_or(before));
        self.along.past.append(&mut later);
        (self.signed, self.mempool, self.ahead, self.replaced_objects) = (signed, waiting, ahead, noted);
        self.know_the_list();
        done.map_err(|error| Halted { at, error })
    }

    /// Whether a section can begin at this place.
    #[must_use]
    pub fn has_bookmark(&self, place: (u64, Hash)) -> bool {
        place == (self.chain.height, self.newest_block().0) || self.along.past.iter().any(|past| (past.height, past.block) == place)
    }

    /// The heights at which the others stood by their last signs: see [`Along::note`].
    pub fn others_stood_at(&mut self, heights: BTreeSet<u64>) {
        self.along.stood_at = heights;
    }

    /// Whether there is a bookmark below this height from which a section could begin.
    #[must_use]
    pub fn has_bookmark_below(&self, height: u64) -> bool {
        self.along.past.front().is_some_and(|past| past.height < height)
    }

    /// These lanes lie in checkpoints that this node has gone past itself. It knows that they are right.
    pub fn has_been_past(&mut self, lanes: &[Arc<ChainLane>]) {
        self.along.good.extend(lanes.iter().map(|lane| (lane.digest(), (lane.producer(), lane.head.number))));
    }

    /// For tests: whether it never had to go by others who have calculated.
    #[cfg(test)]
    pub(crate) fn calculates_all_itself(&self) -> bool {
        self.along.lost.is_empty()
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

    /// Calculate a lane and compare. `more`: lanes that are here and lie nowhere yet; what it names can be among them.
    pub(super) fn calculate(&mut self, lane: &ChainLane, more: &[Arc<ChainLane>]) -> Calculated {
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
        #[cfg(test)]
        {
            self.along.runs += 1;
        }
        // Where the state here tells the same as the one it names, that is enough if the same comes out. Something else
        // is no proof before it has been calculated exactly.
        let quick = self.tells_the_same(lane) && matches!(self.run_here(lane), Ok(Judged::Same));
        let judged = if quick { Ok(Judged::Same) } else { self.run_there(lane, more) };
        match judged {
            Ok(Judged::Same) => {
                self.along.good.insert(lane.digest(), (lane.producer(), lane.head.number));
                Calculated::Same
            }
            Ok(Judged::False(why)) => {
                self.along.known_false.insert(lane.digest());
                Calculated::Different(why)
            }
            Ok(Judged::NotHere(why)) if self.along.lost.contains(&(lane.head.base, lane.head.on)) => Calculated::CannotTell(why),
            Ok(Judged::NotHere(why)) => Calculated::NotYet(why),
            // This node could not calculate it. That says nothing about the lane.
            Err(error) => Calculated::CannotTell(error),
        }
    }

    /// Calculate a lane without taking it in, and say what came out. `None`: that cannot be told here, or not yet. `more`:
    /// lanes that are here and that it may name.
    pub fn calculate_only(&mut self, lane: &ChainLane, more: &[Arc<ChainLane>]) -> Option<bool> {
        match self.calculate(lane, more) {
            Calculated::Same => Some(true),
            Calculated::Different(_) => Some(false),
            Calculated::NotYet(_) | Calculated::CannotTell(_) => None,
        }
    }

    /// Whether the state as it is here tells the same about a lane as the one it names: it builds on this very
    /// checkpoint, all that it names lies here as it was calculated, and nothing else here has touched anything that
    /// it uses.
    fn tells_the_same(&self, lane: &ChainLane) -> bool {
        if (lane.head.base, lane.head.on) != (self.chain.height, self.newest_block().0) {
            return false;
        }
        let Some(ahead) = &self.ahead else { return lane.head.names.is_empty() && lane.head.number == self.covered_tip(&lane.producer()).0 + 1 };
        if !ahead.lies_as_calculated() || !self.ledger.lent.is_empty() || (lane.head.number, lane.head.previous) != self.next_place(&lane.producer()) {
            return false;
        }
        let here = |(who, number, digest): &(Hash, u64, Hash)| {
            *number <= self.covered_tip(who).0 || ahead.lanes.iter().any(|other| other.head.number == *number && other.producer() == *who && other.digest() == *digest)
        };
        let named = |other: &ChainLane| other.producer() == lane.producer() || other.head.number <= lane.head.has_seen(&other.producer());
        let knows_what_those_name = |other: &ChainLane| other.head.names.iter().all(|(who, number, _)| {
            *number <= self.covered_tip(who).0 || *number <= lane.head.has_seen(who) || *who == lane.producer() && *number < lane.head.number
        });
        lane.head.names.iter().all(here)
            && ahead.lanes.iter().all(|other| if named(other) { knows_what_those_name(other) } else { !other.meets(lane) })
    }

    /// What comes out of a lane on the state as it is.
    fn run_here(&mut self, lane: &ChainLane) -> NodeResult<Judged> {
        self.on_trial(|engine| engine.run(lane))
    }

    /// What comes out of a lane on the state that it names: that of its checkpoint, and on top, in the one order, all
    /// that its home had taken in.
    fn run_there(&mut self, lane: &ChainLane, more: &[Arc<ChainLane>]) -> NodeResult<Judged> {
        let place = (lane.head.base, lane.head.on);
        let back = self.along.past.iter().position(|past| (past.height, past.block) == place);
        if back.is_none() && place != (self.chain.height, self.newest_block().0) {
            return Ok(Judged::NotHere(wrong(lane, "names a checkpoint that this node does not have")));
        }
        let mut here: HashMap<Hash, Arc<ChainLane>> = more.iter().map(|other| (other.digest(), other.clone())).collect();
        here.extend(self.lanes_ahead().iter().map(|other| (other.digest(), other.clone())));
        if let Some(back) = back {
            here.extend(self.along.past.range(back..).flat_map(|past| &past.lanes).map(|other| (other.digest(), other.clone())));
        }
        let (noted, ahead) = (self.replaced_objects.take(), self.ahead.take());
        let judged = self.on_trial(|engine| {
            if let Some(back) = back {
                engine.go_back_to(back, ahead.as_ref())?;
            } else if let Some(ahead) = &ahead {
                engine.go_below(ahead)?;
            }
            let named = match engine.what_it_names(lane, &here) {
                Ok(named) => named,
                Err(judged) => return Ok(judged),
            };
            let Some(ordered) = engine.in_order(&named, &IN_THE_PREVIEW) else {
                return Ok(Judged::False(wrong(lane, "names what cannot have been there together")));
            };
            engine.replaced_objects = Some(Objects::new());
            for other in &ordered {
                engine.lay(other)?;
            }
            engine.run(lane)
        });
        (self.replaced_objects, self.ahead) = (noted, ahead);
        if back.is_some() {
            self.know_the_list();
        }
        judged
    }

    /// All that the home of a lane had taken in when it made it, its own lanes and those of others, as far as the
    /// checkpoint it names does not cover them. The state is at that checkpoint. `here`: the lanes this node has.
    fn what_it_names(&self, lane: &ChainLane, here: &HashMap<Hash, Arc<ChainLane>>) -> Result<Vec<Arc<ChainLane>>, Judged> {
        let me = lane.producer();
        let mut named: Vec<Arc<ChainLane>> = Vec::new();
        let own = (me, lane.head.number - 1, lane.head.previous);
        for (who, up_to, newest) in lane.head.names.iter().chain([&own]) {
            let covered = self.covered_tip(who);
            let (mut number, mut digest) = (*up_to, *newest);
            while number > covered.0 {
                let Some(other) = here.get(&digest).filter(|other| other.producer() == *who && other.head.number == number) else {
                    return Err(Judged::NotHere(wrong(lane, "names something that is not here")));
                };
                named.push(other.clone());
                (number, digest) = (number - 1, other.head.previous);
            }
            if number == covered.0 && *up_to >= covered.0 && digest != covered.1 {
                return Err(Judged::False(wrong(lane, "names another strand than the checkpoint it builds on")));
            }
        }
        // Whoever has taken something in knows what that names. On which checkpoint it builds does not matter: it can come
        // from somebody who went on by itself for a while, and got further there (`29` §1.8f).
        let knows = |(who, number, _): &(Hash, u64, Hash)| {
            *number <= self.covered_tip(who).0 || *number <= lane.head.has_seen(who) || *who == me && *number < lane.head.number
        };
        if !named.iter().all(|other| other.head.names.iter().all(knows)) {
            return Err(Judged::False(wrong(lane, "names something, and not what that names")));
        }
        Ok(named)
    }

    /// Carry out a lane on the state as it is, and compare. Only on trial.
    fn run(&mut self, lane: &ChainLane) -> NodeResult<Judged> {
        let head = &lane.head;
        let maker = lane.producer();
        if self.accepted_lane_key(&maker).is_some_and(|key| key != head.lane_key) {
            return Err(wrong(lane, "comes from an enclave that was not accepted there"));
        }
        let shown = lane.lane.attestation.tee_evidence.as_ref().and_then(|evidence| self.environment_in(evidence));
        if self.accepted_environment(&maker).is_some_and(|there| shown.is_some_and(|shown| shown != there)) {
            return Err(wrong(lane, "ran in another environment than its enclave was accepted with"));
        }
        // On the very checkpoint it names there is no doubt about these: what does not fit there is false.
        let approved = head.lane != aevor_core::primitives::LaneId::LIMBO && self.lane_of_validator(&maker) == head.lane;
        if (self.time_for(&maker), self.current_base_fee()) != (head.time, head.price) || !approved {
            return Ok(Judged::False(wrong(lane, "goes against the time, the price or the lanes of the checkpoint it names")));
        }
        let (ours, delta) = self.carry_out(head, maker, lane.txs.all.clone(), false, true)?;
        let told = (&self.last_included, &self.last_failed, &self.last_events);
        let theirs = &lane.lane.attestation;
        let same = delta == lane.lane.delta
            && told == (&lane.txs.included, &lane.txs.failed, &lane.txs.events)
            && (ours.new_root, ours.flow_commitment, ours.settled_fees, ours.issuance)
                == (theirs.new_root, theirs.flow_commitment, theirs.settled_fees, theirs.issuance);
        Ok(if same { Judged::Same } else { Judged::False(wrong(lane, "calculating it gives another result than it claims")) })
    }

    /// Put the state back to where it was `back` steps from the oldest remembered checkpoint.
    /// Only on trial.
    fn go_back_to(&mut self, back: usize, ahead: Option<&super::lanes::Ahead>) -> NodeResult<()> {
        let (mut accounts, mut objects) = (Vec::new(), Objects::new());
        for past in self.along.past.range(back..) {
            accounts.extend(past.accounts.iter().cloned());
            for (id, state) in past.objects.iter().flat_map(|objects| objects.iter()) {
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

    /// Calculate every lane that a checkpoint covers and that this node has not calculated yet: one after the other on
    /// top of the checkpoint before, as they would have come. `ordered`: each after those that it names.
    ///
    /// # Errors
    /// One is false; or it cannot be told here, and nobody vouches for it.
    pub(super) fn calculate_all(&mut self, ordered: &[Arc<ChainLane>]) -> NodeResult<()> {
        self.along.undecided.clear();
        let me = self.attestation_key.public_key_bytes();
        let known = |engine: &Self, lane: &ChainLane| engine.has_calculated(lane) || lane.producer() == me && engine.is_on_path(lane.head.base, &lane.head.on);
        if ordered.iter().all(|lane| known(self, lane)) {
            return Ok(());
        }
        for lane in ordered {
            let vouched = self.along.vouched.contains(&lane.digest());
            let trouble = match self.take_in(lane, vouched) {
                Ok(()) => continue,
                Err(trouble) => trouble,
            };
            self.back_to_checkpoint();
            return Err(match trouble {
                super::lanes::LaneTrouble::Elsewhere(error) => {
                    self.along.undecided.push(lane.digest());
                    error
                }
                super::lanes::LaneTrouble::Wrong(error) | super::lanes::LaneTrouble::False(error) | super::lanes::LaneTrouble::Key(error) => error,
                other => wrong(lane, &format!("{other:?}")),
            });
        }
        self.back_to_checkpoint();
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

    /// Whether somebody besides its maker has this lane and has calculated it, as far as this node has heard.
    pub(super) fn somebody_has(&self, lane: &Hash) -> bool {
        self.along.who_has.get(lane).is_some_and(|by| !by.is_empty())
    }

    /// Whether a lane is one of this home's own that no other home of its lane has yet. Then it was never transmitted
    /// (`29` §1.4).
    fn is_shared_with_nobody(&self, lane: &ChainLane) -> bool {
        let me = self.attestation_key.public_key_bytes();
        lane.producer() == me && !self.somebody_has(&lane.digest()) && self.homes_of_this_lane().iter().any(|home| *home != me)
    }

    /// Where something is that a user has signed (`29` §1.5, §1.17, D34), as this node has it; `None` if it knows
    /// nothing of it.
    #[must_use]
    pub fn word_of(&self, tx: Hash256) -> Option<Word> {
        if let Some(outcome) = self.transaction_outcome(tx) {
            return Some(if outcome.succeeded { Word::Arrived } else { Word::CameBack });
        }
        if self.ledger.waiting.values().flatten().any(|call| call.tx.hash() == tx) {
            return Some(Word::OnItsWay);
        }
        let mut declared = self.mempool.holds(&tx);
        for lane in self.lanes_ahead().iter().rev() {
            let Some(signed) = lane.txs.all.iter().find(|signed| signed.hash() == tx) else { continue };
            if self.is_shared_with_nobody(lane) {
                declared = true;
                continue;
            }
            let out = self.came_out_of(lane);
            if out.failed.iter().any(|(failed, _)| *failed == tx) {
                return Some(Word::CameBack);
            }
            if !out.included.contains(&tx) {
                // It is not carried out where it lies here. Perhaps in another one.
                continue;
            }
            let body = &signed.transaction;
            let to = <[u8; 32]>::try_from(body.payload.as_slice()).ok().filter(|_| body.tx_type == TransactionType::Transfer).map(Address);
            let crosses = body.tx_type == TransactionType::SwitchLane || to.is_some_and(|to| self.lane_of(&to) != lane.head.lane);
            return Some(if crosses { Word::OnItsWay } else { Word::Arrived });
        }
        declared.then_some(Word::Declared)
    }

    /// What came out of a lane where it lies on top of the newest checkpoint.
    fn came_out_of<'a>(&'a self, lane: &'a ChainLane) -> super::lanes::CameOut<'a> {
        let anew = self.ahead.as_ref().and_then(|ahead| ahead.anew.get(&lane.digest()));
        super::lanes::CameOut::of(lane, anew.map(Arc::as_ref))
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
