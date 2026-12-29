//! The one row of checkpoints, and how somebody comes in (`29` §1.8, §1.8e, §1.8f; `35` A23).
//!
//! Connections break; the network does not split. Whoever does not hear the others goes on by itself. When it
//! hears them again there is one row all the same. Nobody chooses it and nobody is asked: what everybody has
//! signed anyway tells who was there, by the list. **Whoever was not there comes in. Never those who were.**
//!
//! Coming in takes nothing from anybody. The strands go ahead, and the next checkpoint of the row weaves them in,
//! each as it is. With that one whoever was elsewhere comes in, so nothing that it has is away in between.
//! Meanwhile its own strand goes on, but it establishes no checkpoint: it would be none. What it had
//! established for itself stays a bookmark, from which its strands can be calculated.
//!
//! Something else is whoever is off the true path. It is dropped for the checkpoint under way, whatever it sends,
//! and can be in again with the next.

use aevor_client::trust::{chain_time, enough};
use aevor_core::primitives::LaneId;

use super::{
    read_lock, sha, write_lock, Arc, BTreeMap, BTreeSet, Base, Checkpoint, Duration, Hash, HashMap, Instant, LaneDriver, LaneRoundOutcome, MessageTransport, NodeEngine, NodeResult, RwLock, Weights,
    FIXED_BEFORE, SHARE_OF_LANES, WINDOW,
};

/// As good as level: so many checkpoints behind whoever is furthest, and no more (`35` W2; first value).
const LEVEL: u64 = 3;

/// What tells that a checkpoint is on the row, where several have been established on the same one because some did not hear
/// the others. What comes first weighs most.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Weighs {
    /// Everybody on the list has come in at it, or further on along it. Nobody goes below that any more.
    everybody: bool,
    /// Up to which height more than half have followed something along it that may happen only once: a new list. Whoever
    /// left that would help a second one to count.
    only_once: u64,
    /// Up to which height more than half of the list have come in along it, or exactly half with the first on it.
    there: u64,
}

/// What stands on the newest settled checkpoint, as far as this node knows it.
#[derive(Debug, Default)]
pub(super) struct Standing {
    /// Which checkpoints stand on which: only those of which everything is here, and of which this node knows
    /// nothing false.
    on: HashMap<Hash, Vec<Hash>>,
    pub(super) weighs: HashMap<Hash, Weighs>,
    /// How far it goes on from each: the height after the last one that stands on it.
    reaches: HashMap<Hash, u64>,
    /// Those of which something is not here yet.
    not_whole: Vec<(u64, Hash)>,
}

/// Where a validator stands that has shown itself.
#[derive(Clone, Copy, Debug)]
pub(super) enum Stands {
    /// At this checkpoint, by height and id.
    At(u64, Hash),
    /// At the one that leads to this height and block: a piece names it so.
    On(u64, Hash),
}

/// Something of which a validator makes one only, so an old one that somebody passes on once more shows nothing.
#[derive(Clone, Copy, Debug)]
pub(super) enum Shows {
    /// Its piece of this number.
    Piece(u64),
    /// That it is at the line of this height,
    Crossing(u64),
    /// or has established or confirmed a checkpoint of this height.
    Signed(u64),
}

/// The last sign of a validator.
#[derive(Clone, Copy, Debug)]
pub(super) struct Sign {
    stands: Stands,
    /// The height at which it worked then.
    height: u64,
    when: Instant,
    /// Its newest piece here, and the newest of what it signs once for each height: at the line first, then at a checkpoint.
    piece: u64,
    signed: Option<(u64, bool)>,
}

impl Sign {
    /// The height of the state on which it stood.
    pub(super) fn stood_at(&self) -> u64 {
        match self.stands {
            Stands::At(height, _) => height.saturating_add(1),
            Stands::On(height, _) => height,
        }
    }
}

/// Whether whoever established this one on the state `e` could: it is on the list there, and its environment is approved
/// (`29` §1.7b, E5).
pub(super) fn could_establish(e: &NodeEngine, c: &Checkpoint, list: &Weights) -> bool {
    list.contains_key(&c.proposer) && e.lane_of_validator(&c.proposer) != LaneId::LIMBO && e.enclave_counts(&c.enclave)
}

/// Whether all who say in it that they are back were away on the state `e` before it, since the second they name.
pub(super) fn are_away(e: &NodeEngine, c: &Checkpoint) -> bool {
    c.back.iter().all(|back| e.away_since(&back.who) == Some(back.since))
}

impl<T: MessageTransport> LaneDriver<T> {
    /// Something has changed by which the row is told.
    pub(super) fn something_is_new(&self) {
        self.changes.set(self.changes.get().wrapping_add(1));
    }

    pub(super) fn standing(&self) -> Arc<Standing> {
        let now = self.changes.get();
        if let Some((then, standing)) = &*self.standing.borrow() {
            if *then == now {
                return standing.clone();
            }
        }
        let standing = Arc::new(self.look_what_stands());
        *self.standing.borrow_mut() = Some((now, standing.clone()));
        standing
    }

    /// The height of the oldest checkpoint that is open here.
    pub(super) fn lowest_open(&self) -> u64 {
        self.present_height().saturating_sub(self.open.len() as u64)
    }

    /// The lists that count for a checkpoint of this height, as far as this node can tell. A list changes only where more
    /// than half have followed that, and there the row is.
    fn lists_at(&self, height: u64) -> &[Weights] {
        let n = usize::try_from(height.saturating_sub(self.lowest_open())).unwrap_or(usize::MAX);
        self.open.get(n).map_or(&self.lists, |taken| &taken.lists)
    }

    fn look_what_stands(&self) -> Standing {
        let lowest = self.lowest_open();
        let own: BTreeSet<Hash> = self.open.iter().map(|taken| taken.id).collect();
        // Who has come in at each: its signature says so. Whoever has come in at one was at all before it.
        let mut there: HashMap<Hash, BTreeSet<Hash>> = HashMap::new();
        for (place, by) in self.confirmations.range((lowest, [0; 32])..) {
            there.entry(place.1).or_default().extend(by.keys());
            if !self.checkpoints.contains_key(place) {
                // That one is not here. Its signature says too what it builds on.
                for (who, c) in by {
                    for (_, below) in &c.above {
                        there.entry(*below).or_default().insert(*who);
                    }
                }
            }
        }
        let mut standing = Standing::default();
        for ((height, id), c) in self.checkpoints.range((lowest, [0; 32])..).rev() {
            let by = there.remove(id).unwrap_or_default();
            there.entry(c.base.before).or_default().extend(&by);
            if !own.contains(id) {
                if self.bad.contains_key(id) || self.enclave_to_ask.contains(id) || self.has_a_false_lane(c) {
                    continue;
                }
                if !c.lanes().all(|lane| self.lanes.get(lane).is_some_and(|held| held.accepted == Some(true))) {
                    standing.not_whole.push((*height, *id));
                    continue;
                }
            }
            let lists = self.lists_at(*height);
            let were_there = |list: &Weights| enough(list.iter().map(|(key, weight)| (*key, *weight)), |key| by.contains(key));
            let followed = |yes: bool| if yes { height + 1 } else { 0 };
            let mut weighs = Weighs {
                everybody: lists.iter().flat_map(BTreeMap::keys).all(|who| by.contains(who)),
                only_once: followed(c.moves_only_once() && self.has_enough(*height, id, lists)),
                there: followed(lists.iter().all(were_there)),
            };
            let mut reaches = height + 1;
            for next in standing.on.get(id).into_iter().flatten() {
                let further = standing.weighs[next];
                weighs.only_once = weighs.only_once.max(further.only_once);
                weighs.there = weighs.there.max(further.there);
                reaches = reaches.max(standing.reaches[next]);
            }
            standing.on.entry(c.base.before).or_default().push(*id);
            standing.weighs.insert(*id, weighs);
            standing.reaches.insert(*id, reaches);
        }
        standing
    }

    /// Where a validator stands head to head at `height`, by a value fixed long before: the lowest goes first.
    pub(super) fn place_by(value: &Hash, height: u64, who: &Hash) -> Hash {
        sha(&[b"aevor-head-to-head", value, &height.to_le_bytes(), who])
    }

    /// The checkpoints of `height` that stand on `before`, in the order in which this node goes by them. The first
    /// is the one along which the one row goes on: *where all have been; where something has moved that may do so only
    /// once; where more than half of the list were there,* or exactly half with the first on it, and if at several,
    /// where that is highest. Only where nowhere so many were there it goes as at the candidate line: whoever is ahead,
    /// and head to head if they are as good as level. `base`: the state there, if this node has it itself.
    fn next_ones(&self, engine: &NodeEngine, before: &Hash, height: u64, base: Option<Base>, value: &Hash) -> Vec<Hash> {
        let standing = self.standing();
        let now = base.is_some() && height == self.present_height();
        let fits = |id: &&Hash| {
            let c = self.checkpoints.get(&(height, **id));
            c.is_some_and(|c| base.is_none_or(|base| c.base == base) && (!now || self.may_establish(engine, c)))
        };
        let here: Vec<Hash> = standing.on.get(before).into_iter().flatten().filter(fits).copied().collect();
        let mut furthest: BTreeMap<Weighs, u64> = BTreeMap::new();
        for id in &here {
            let far = furthest.entry(standing.weighs[id]).or_default();
            *far = (*far).max(standing.reaches[id]);
        }
        let key = |id: Hash| {
            let (weighs, c) = (standing.weighs[&id], &self.checkpoints[&(height, id)]);
            let is_behind = standing.reaches[&id] + LEVEL < furthest[&weighs];
            (std::cmp::Reverse(weighs), is_behind, Self::place_by(value, height, &c.proposer), id)
        };
        let mut order: Vec<_> = here.into_iter().map(key).collect();
        order.sort_unstable();
        order.into_iter().map(|(.., id)| id).collect()
    }

    /// The checkpoints established on the present state that are whole here and true, in the order in which this node goes
    /// by them. Mostly there is one, of whoever was the fastest.
    pub(super) fn in_line(&self, engine: &NodeEngine) -> Vec<Hash> {
        let height = self.present_height();
        self.next_ones(engine, &self.base.before, height, Some(self.base), &self.pick_by(engine, height).unwrap_or_default())
    }

    /// Whether somebody has established a checkpoint on the present state, as far as this node knows, whole or not.
    pub(super) fn is_established(&self, engine: &NodeEngine) -> bool {
        let height = self.present_height();
        let mut here = self.checkpoints.range((height, [0; 32])..=(height, [255; 32]));
        here.any(|((_, id), c)| c.base == self.base && self.may_establish(engine, c) && !self.bad.contains_key(id) && !self.has_a_false_lane(c))
    }

    /// Whether whoever established this one on the present state could, and nothing has shown it to be off the true path at
    /// this checkpoint (`29` §1.8f).
    pub(super) fn may_establish(&self, engine: &NodeEngine, c: &Checkpoint) -> bool {
        !self.out.contains(&c.proposer) && could_establish(engine, c, &self.weights)
    }

    /// Whether this validator is in for the checkpoint under way: on the list, not dropped, and its environment approved.
    pub(super) fn is_in(&self, engine: &NodeEngine, who: &Hash) -> bool {
        self.weights.contains_key(who) && !self.out.contains(who) && engine.lane_of_validator(who) != LaneId::LIMBO
    }

    /// Somebody is off the true path: something of it is false by this node's own calculation, or it has signed two for
    /// one number. It is out until the checkpoint under way is over, whatever it sends, and may be in again with the
    /// next. That takes no proof; to take its stake does (`29` §1.8f, D43).
    pub(super) fn drop_out(&mut self, who: Hash) {
        if who != self.me() && self.out.insert(who) {
            tracing::warn!(validator = %hex::encode(who), height = self.present_height(), "a validator is off the true path; it is out for this checkpoint");
        }
    }

    /// The one row as this node sees it, from the newest settled checkpoint on.
    fn row(&self, engine: &NodeEngine) -> Vec<Hash> {
        let lowest = self.lowest_open();
        let mut before = self.newest_settled.as_ref().map(|taken| taken.id).unwrap_or_default();
        let (mut row, mut blocks, mut is_own) = (Vec::new(), Vec::new(), true);
        loop {
            let (n, height) = (row.len(), lowest + row.len() as u64);
            // What it says about the state after one of its own checkpoints this node can compare.
            let base = is_own.then(|| self.open.get(n).map_or(self.base, |taken| taken.checkpoint.base));
            let fixed = height.checked_sub(FIXED_BEFORE).and_then(|fixed| blocks.get(usize::try_from(fixed.checked_sub(lowest)?).ok()?)).copied();
            let value = fixed.or_else(|| self.pick_by(engine, height)).unwrap_or_default();
            let Some(next) = self.next_ones(engine, &before, height, base, &value).first().copied() else { return row };
            blocks.push(self.checkpoints[&(height, next)].base.block);
            is_own = is_own && self.open.get(n).is_some_and(|taken| taken.id == next);
            row.push(next);
            before = next;
        }
    }

    /// Find the one row. Returns how many of this node's own open checkpoints are on it, and how it goes on from there.
    /// Whoever is not on it was not there, and establishes nothing as long as it hears somebody who is.
    pub(super) fn find_the_row(&mut self, engine: &RwLock<NodeEngine>) -> (usize, Vec<Hash>) {
        let mut row = self.row(&read_lock(engine));
        let own = row.iter().zip(&self.open).take_while(|(id, taken)| **id == taken.id).count();
        let was_there = own == self.open.len();
        self.row_reaches = if was_there { 0 } else { self.lowest_open() + row.len() as u64 };
        let way = row.split_off(own);
        self.holds_back = !was_there && self.hears_somebody_on(&way);
        (own, way)
    }

    /// Whether this node has heard lately from anybody who stands on this way.
    fn hears_somebody_on(&self, way: &[Hash]) -> bool {
        let lately = self.timing.idle_interval.max(self.step()) * 2;
        let (way, me): (BTreeSet<&Hash>, _) = (way.iter().collect(), self.me());
        let own: BTreeSet<&Hash> = self.open.iter().chain(&self.newest_settled).map(|taken| &taken.id).collect();
        let stands_there = |sign: &Sign| {
            let mut at = match sign.stands {
                Stands::At(height, id) => (height, id),
                // One from before its own open ones says nothing about where it goes on.
                Stands::On(height, _) if height <= self.lowest_open() => return false,
                Stands::On(height, block) => match self.bookmarks.get(&(height, block)) {
                    Some(id) => (height - 1, *id),
                    None => return true,
                },
            };
            loop {
                if way.contains(&at.1) {
                    return true;
                }
                if own.contains(&at.1) {
                    return false;
                }
                // What is not known here may stand on it.
                let Some(c) = self.checkpoints.get(&at) else { return true };
                let Some(height) = at.0.checked_sub(1) else { return false };
                at = (height, c.base.before);
            }
        };
        self.signs.iter().any(|(who, sign)| *who != me && sign.when.elapsed() <= lately && stands_there(sign))
    }

    /// `who` has shown itself, working at `height`, and where it stands. Only what is new of it counts: what somebody else
    /// passes on once more does not say that it is there.
    pub(super) fn saw(&mut self, who: Hash, shows: Shows, height: u64, stands: Stands) {
        let known = self.signs.get(&who).map_or((0, None), |sign| (sign.piece, sign.signed));
        let (piece, signed) = match shows {
            Shows::Piece(number) => (number.max(known.0), known.1),
            Shows::Crossing(height) => (known.0, known.1.max(Some((height, false)))),
            Shows::Signed(height) => (known.0, known.1.max(Some((height, true)))),
        };
        if (piece, signed) == known {
            return;
        }
        self.signs.insert(who, Sign { stands, height, when: Instant::now(), piece, signed });
        let before = self.seen_height;
        self.look_how_far_they_are();
        if self.seen_height > before {
            self.seen_going_on = Some(Instant::now());
        }
        if height.saturating_add(1) >= self.present_height() {
            self.at_the_front = Some(Instant::now());
        }
    }

    /// The height at which validators with more than a third of the stake work now: one alone could claim any.
    pub(super) fn look_how_far_they_are(&mut self) {
        let heights = self.signs.iter().map(|(who, sign)| (*who, sign.height)).collect();
        self.seen_height = chain_time(self.kept_up_to, &self.lists, &heights);
    }

    /// This node was not there: from `depth` on it has only bookmarks of its own, and the row goes on along `way`. Its strands go
    /// ahead; it calculates the way beside its own state; and it comes in with the checkpoint in which all is woven in
    /// that it has. If nothing of it is missing there, that is at once. `None`: not yet.
    pub(super) fn come_in(&mut self, engine: &RwLock<NodeEngine>, depth: usize, way: &[Hash]) -> NodeResult<Option<LaneRoundOutcome>> {
        let height = self.lowest_open() + depth as u64;
        let way: Vec<Checkpoint> = way.iter().enumerate().map_while(|(n, id)| self.checkpoints.get(&(height + n as u64, *id)).cloned()).collect();
        // Which checkpoint leads to the next one says that one itself.
        for pair in way.windows(2) {
            self.bookmarks.insert((pair[1].height, pair[1].base.block), pair[0].id());
        }
        let far = match self.all_is_woven_in(depth, &way) {
            Ok(far) => far,
            Err(missing) => {
                self.send_ahead(missing);
                return Ok(None);
            }
        };
        // Up to the last of them. That one needs nothing but what every next checkpoint needs.
        let Some(last) = way.get(far - 1) else { return Ok(None) };
        let place = (last.height, last.base.block);
        let is_calculated = |node: &Self| far == 1 || node.seen.contains(&place);
        if !is_calculated(self) && !read_lock(engine).is_on_path(place.0, &place.1) {
            self.places.entry(place).or_default();
            self.look_at_places(engine);
            if !is_calculated(self) {
                return Ok(None);
            }
        }
        self.go_over(engine, depth, &way[..far])
    }

    /// With how many of `way` all is woven in that this node's own checkpoints from `depth` on have woven in. `Err`: what is not
    /// woven in there yet.
    fn all_is_woven_in(&self, depth: usize, way: &[Checkpoint]) -> Result<usize, Vec<Hash>> {
        let mut missing: Vec<Hash> = self.open[depth..].iter().flat_map(|taken| taken.checkpoint.lanes()).copied().collect();
        let mut reached: BTreeMap<Hash, u64> = BTreeMap::new();
        for (n, c) in way.iter().enumerate() {
            for held in c.lanes().filter_map(|digest| self.lanes.get(digest)) {
                let number = reached.entry(held.lane.producer()).or_default();
                *number = (*number).max(held.lane.head.number);
            }
            // Another lane of that number that is woven in there counts there (`29` §1.4a, U8).
            missing.retain(|digest| self.lanes.get(digest).is_some_and(|held| reached.get(&held.lane.producer()).is_none_or(|number| *number < held.lane.head.number)));
            if missing.is_empty() {
                return Ok(n + 1);
            }
        }
        Err(missing)
    }

    /// Send what is not woven in there yet, of each strand the first ones first: more than its share nobody keeps. The
    /// bookmarks on which it stands are asked for by whoever calculates it.
    fn send_ahead(&mut self, missing: Vec<Hash>) {
        let number = |digest: &Hash| self.lanes.get(digest).map(|held| (held.lane.producer(), held.lane.head.number));
        let mut missing: Vec<((Hash, u64), Hash)> = missing.into_iter().filter_map(|digest| Some((number(&digest)?, digest))).collect();
        missing.sort_unstable();
        for strand in missing.chunk_by(|((a, _), _), ((b, _), _)| a == b) {
            let share = usize::try_from(SHARE_OF_LANES).unwrap_or(usize::MAX);
            strand.iter().take(share).for_each(|(_, digest)| self.give(*digest));
        }
    }

    /// Come in: go on along `way` from the bookmark at `depth`. All that this node has is woven in there. Nobody who reads its
    /// state sees anything in between.
    fn go_over(&mut self, engine: &RwLock<NodeEngine>, depth: usize, way: &[Checkpoint]) -> NodeResult<Option<LaneRoundOutcome>> {
        let Some(first) = way.first() else { return Ok(None) };
        // One that could not be told lately is not tried again at once.
        if self.tried.get(&first.id()).is_some_and(|when| when.elapsed() < self.step() * 4) {
            return Ok(None);
        }
        let own: Vec<Checkpoint> = self.open[depth..].iter().map(|taken| taken.checkpoint.clone()).collect();
        let mut e = write_lock(engine);
        let mut ahead = self.unwind(&mut e, depth)?;
        let mut done = None;
        for checkpoint in way {
            if !self.right_about_the_one_before(checkpoint) || !self.take(&mut e, checkpoint)? {
                done = None;
                break;
            }
            done = Some(self.outcome(&e, checkpoint));
        }
        if done.is_some() {
            tracing::info!(height = first.height, length = way.len(), "it was not there; now it has come in");
        } else {
            // Something of it is false, which is noted by now, or cannot be told yet. This node stays where it is.
            self.tried.insert(first.id(), Instant::now());
            self.unwind(&mut e, depth)?;
            for checkpoint in &own {
                if !self.take(&mut e, checkpoint)? {
                    break;
                }
            }
        }
        if done.is_some() {
            // How far it had got by itself says nothing any more.
            self.kept_up_to = 0;
            self.look_how_far_they_are();
        }
        // Its own strand lies on it before anything else happens.
        self.on_top(&mut e, std::mem::take(&mut ahead));
        drop(e);
        self.apply_lanes(engine);
        Ok(done)
    }

    /// Ask for what is missing of checkpoints that are known here.
    pub(super) fn ask_for_the_rest(&mut self) {
        let standing = self.standing();
        let some = usize::try_from(WINDOW).unwrap_or(8) * 2;
        let not_whole: Vec<Checkpoint> = standing.not_whole.iter().rev().take(some).filter_map(|place| self.checkpoints.get(place)).cloned().collect();
        not_whole.iter().for_each(|checkpoint| self.want_lanes_of(checkpoint));
    }

    /// Up to which height messages about checkpoints are kept: a little further than this node has got, or the row on which
    /// it is to come in.
    pub(super) fn furthest_kept(&self, present: u64) -> u64 {
        present.max(self.row_reaches) + WINDOW
    }

    /// How long until it looks again whether it still hears those on the row.
    pub(super) fn looks_whether_it_hears(&self) -> Option<Duration> {
        self.holds_back.then(|| self.timing.idle_interval.max(self.step()))
    }
}
