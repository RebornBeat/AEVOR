//! Validators side by side: lanes that wait for nobody, and checkpoints without a leader or a
//! vote on results (`29` §1.4–1.8).
//!
//! **What users sign** goes to the lane in which it is locked, to any home there. It is passed on before
//! anybody works on it. The home that has it from its user enters it in its next piece; if it shows nowhere
//! within the margin, another one does (`29` §1.4a).
//!
//! **Lanes.** Whenever there is work, a validator makes its next lane and sends it out. Whoever
//! gets it checks its report and calculates it along, on the state that it names. What comes out
//! decides, and nothing else: no word of others makes a lane true, and none is waited for.
//! Whoever has calculated one says so, signed.
//!
//! **Checkpoints.** Any validator can publish the next one: the lanes it has applied since the
//! last, who is there, and new enclave keys. Its enclave signs it, so it says nothing false.
//! Shortly before lies the candidate line (`29` §1.8c): whoever is ready first crosses it and tells
//! the others, who trail behind and hold what it publishes against their own calculation. If several
//! cross together, a value fixed long before picks one. Whoever falls silent or is false is passed
//! by the next. Nobody votes, and nobody waits for confirmations. A checkpoint with a lane that a node knows to be false is none for it,
//! however many have confirmed it: the node goes on on its own path and does not stop.
//! Confirmations come in meanwhile, and the next checkpoint names them if they are more than half
//! of the list.
//!
//! **One row.** Whoever did not hear the others for a while went on by itself all the same. There is one row of
//! checkpoints, and it comes in there: [`row`].
//!
//! **On disk** is a checkpoint once the next one names more than half for it and has more than
//! half itself. One such step alone would not do: some could know of it while others, who do not,
//! go on with another (`docs/review/models/finality.py`). The same holds for a new list of
//! validators: it may come into force only once (`29` §1.8).

use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use aevor_client::service::{answer_data, ServiceAnswer};
use aevor_client::trust::{chain_time, enough, round_id, round_lanes_hash, time_in, time_mark, vote_bytes, SignedRoot};
use aevor_core::primitives::Hash256;
use aevor_core::transaction::SignedTransaction;
use aevor_crypto::hash::Blake3Hasher;
use aevor_crypto::signatures::Ed25519KeyPair;
use aevor_network::gossip::{MessageTransport, NetworkMessage};
use aevor_tee::enclave::Enclave;
use serde::{Deserialize, Serialize};

use crate::engine::lanes::{ChainLane, LaneTrouble, NewKey, IN_THE_PREVIEW};
use crate::engine::presence::back_mark;
use crate::engine::{LaneRoundOutcome, NodeEngine};
use crate::{NodeError, NodeResult};

mod row;

use row::{Shows, Stands};

type Hash = [u8; 32];

/// What a checkpoint names, sorted: every lane it covers with its validator; those who were
/// there without a lane, with [`WITHOUT_LANE`]; new enclave keys, with [`key_mark`]; and whoever is back, with
/// [`back_mark`].
pub type Round = Vec<(Hash, Hash)>;

const WITHOUT_LANE: Hash = [0; 32];
/// In a [`Round`], beside a key of zeros: it names enough confirmations of the one before.
const NAMES_ENOUGH: Hash = [1; 32];
/// In what a checkpoint covers, under zeros: something that may happen only once is under way.
const ONLY_ONCE: Hash = [2; 32];
const JOURNAL: &str = "confirmations.bin";
/// Checkpoints that are still open, one file each: a hash of the rest, then a [`Decision`].
const KEPT: &str = "open-";

/// The files of `dir` with checkpoints that were still open.
fn kept_files(dir: &std::path::Path) -> std::io::Result<Vec<PathBuf>> {
    let ours = |path: &PathBuf| {
        let named = path.file_name().and_then(|name| name.to_str()).is_some_and(|name| name.starts_with(KEPT));
        named && path.extension().is_some_and(|end| end == "bin")
    };
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)?.map(|entry| entry.map(|e| e.path())).collect::<std::io::Result<_>>()?;
    files.retain(ours);
    files.sort_unstable();
    Ok(files)
}

/// Carry what this validator last confirmed from one folder to a new one, so that rebuilding
/// the state cannot make it confirm something else for the same height.
///
/// # Errors
/// File errors.
pub fn keep_signatures(old: &std::path::Path, new: &std::path::Path) -> std::io::Result<()> {
    match std::fs::read(old.join(JOURNAL)) {
        Ok(bytes) => {
            std::fs::create_dir_all(new)?;
            for file in kept_files(old)? {
                let name = file.file_name().unwrap_or_default();
                aevor_storage::history::replace(&new.join(name), &std::fs::read(&file)?).map_err(std::io::Error::other)?;
            }
            aevor_storage::history::replace(&new.join(JOURNAL), &bytes).map_err(std::io::Error::other)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Checkpoints ahead of the present one whose messages are kept.
const WINDOW: u64 = 8;
/// How many lanes of another validator that no checkpoint covers yet a node keeps: its share. The producer
/// itself goes on without a limit and keeps its own; whoever has less fetches the rest from it when it
/// gets there (`29` §1.17, step 3).
const SHARE_OF_LANES: u64 = 256;
/// How many checkpoints that lead to a bookmark go along with it.
const BOOKMARKS_IN_ONE: usize = 32;
/// The longest section that is calculated at once.
const LONGEST_SECTION: usize = 1_024;
/// How much of what users have signed goes into one message.
const SIGNED_IN_ONE: usize = 256;
/// Different checkpoints, lanes or confirmations of one validator for one step that are kept. An
/// honest one makes a single one; two are enough to prove a cheat.
const MOST_VERSIONS: usize = 2;
/// How many more open checkpoints than here a confirmation may build on.
const MOST_OPEN_MORE: usize = 32;
/// How many checkpoints before is fixed what picks one of those who cross the line together.
const FIXED_BEFORE: u64 = 16;
/// Most validators drawn to check a producer's lanes.
const CHECKERS: usize = 64;

/// File in the data directory with which an operator tells the next start to rebuild the state. The
/// node never writes it by itself: what others have is no reason to give up one's own (`29` §1.0a).
pub const RESYNC_MARKER: &str = "resync-required";

/// Waiting times of the protocol. None of them holds up what is ready: a checkpoint begins as
/// soon as more than half have confirmed the one before (`29` §1.8).
#[derive(Clone, Copy, Debug)]
pub struct Timing {
    /// How long nothing may happen before a checkpoint only notes who is there.
    pub idle_interval: Duration,
    /// How long the network takes to answer, as a first guess. With the first answer it is
    /// measured, and no limit holds; see [`Answers`].
    pub guess: Duration,
    /// A pause between checkpoints, to measure what one would cost.
    #[cfg(test)]
    pub pause: Duration,
    /// Let every checkpoint take a second of the chain's time, instead of measuring it. So a test
    /// of days does not take days.
    #[cfg(test)]
    pub counts: bool,
}

impl Timing {
    /// Timing for a live network.
    #[must_use]
    pub fn live() -> Self {
        Self {
            idle_interval: Duration::from_secs(5),
            guess: Duration::from_secs(1),
            #[cfg(test)]
            pause: Duration::ZERO,
            #[cfg(test)]
            counts: false,
        }
    }

    /// Short waits, for tests.
    #[cfg(test)]
    #[must_use]
    pub fn fast() -> Self {
        Self {
            idle_interval: Duration::ZERO,
            guess: Duration::from_millis(100),
            pause: Duration::ZERO,
            counts: true,
        }
    }
}

/// How long the network takes to answer: from a validator's own confirmation of a checkpoint until
/// enough others have confirmed something at that height or above, whatever it was: also where they
/// did not come together, that says how far apart they are. Smoothed as TCP does it (RFC 6298). There is no least
/// and no most: it is what it is here and now.
#[derive(Clone, Copy, Debug)]
struct Answers {
    usual: Duration,
    varies: Duration,
    /// Whether anything has been measured yet.
    known: bool,
    /// How long this node itself has needed lately for one look around.
    own_work: Duration,
}

impl Answers {
    fn guess(usual: Duration) -> Self {
        Self { usual, varies: Duration::ZERO, known: false, own_work: Duration::ZERO }
    }

    fn note(&mut self, took: Duration) {
        (self.usual, self.varies) = if self.known {
            ((self.usual * 7 + took) / 8, (self.varies * 3 + self.usual.abs_diff(took)) / 4)
        } else {
            (took, took / 2)
        };
        self.known = true;
    }

    fn worked(&mut self, took: Duration) {
        self.own_work = (self.own_work * 7 / 8).max(took);
    }

    /// How long it takes at most until something has reached everybody: three times as long as one needs that takes long.
    /// An answer goes there and back (`35` W23; first value of the model).
    fn margin(&self) -> Duration {
        if self.known { (self.usual + self.varies * 4) * 3 / 2 } else { self.usual * 3 / 2 }
    }

    /// When to go on without an answer.
    fn patience(&self) -> Duration {
        let most = if self.known { self.usual * 2 + self.varies * 4 } else { self.usual };
        most.max(self.own_work * 2)
    }
}

/// What one [`LaneDriver::tick`] did.
#[derive(Debug)]
pub enum Progress {
    /// It went on with a checkpoint.
    Completed(LaneRoundOutcome),
    /// Nothing new; so many validators have not been heard of since the last one.
    Waiting(usize),
}

/// The thread in which a node takes part in the network.
pub struct SyncHandle {
    pub(super) should_stop: Arc<std::sync::atomic::AtomicBool>,
    pub(super) thread: Option<std::thread::JoinHandle<()>>,
    pub(super) bell: aevor_network::gossip::Bell,
}

impl SyncHandle {
    /// Stop it and wait until it has ended.
    pub fn shutdown(mut self) {
        self.should_stop.store(true, std::sync::atomic::Ordering::SeqCst);
        self.bell.ring();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// What a checkpoint builds on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Base {
    state_root: Hash,
    block: Hash,
    /// The checkpoint it stands on. The state and the block do not say it: two that weave in the same, established by two
    /// validators together, leave the same ones behind.
    before: Hash,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Checkpoint {
    height: u64,
    base: Base,
    round: Round,
    /// New enclave keys, each with the evidence of its enclave.
    keys: Vec<ServiceAnswer>,
    /// Whoever had been taken off the list and says that it is back.
    back: Vec<Return>,
    /// Confirmations of the checkpoint before; none if its proposer knew too few.
    before: Vec<Confirmation>,
    proposer: Hash,
    /// The key of the enclave that worked it out, and its signature.
    enclave: Hash,
    proof: Vec<u8>,
}

impl Checkpoint {
    fn id(&self) -> Hash {
        round_id(self.height, &self.base.state_root, &self.base.block, &round_lanes_hash(&self.round))
    }

    /// Whether it says that enough have confirmed the one before.
    fn names_enough(&self) -> bool {
        self.round.contains(&([0; 32], NAMES_ENOUGH))
    }

    /// Whether something that may happen only once is under way in it.
    fn moves_only_once(&self) -> bool {
        self.round.contains(&([0; 32], ONLY_ONCE))
    }

    /// The lanes it covers.
    fn lanes(&self) -> impl Iterator<Item = &Hash> {
        let keys = self.keys.iter().filter_map(new_key).map(|(_, key)| key_mark(&key));
        let marks: BTreeSet<Hash> = keys.chain(self.back.iter().map(|back| back_mark(back.since))).collect();
        let named = self.round.iter().filter(|(validator, _)| *validator != [0; 32]);
        named.map(|(_, digest)| digest).filter(move |digest| **digest != WITHOUT_LANE && !marks.contains(*digest))
    }
}

/// A validator that was taken off the list says that it is back (`29` §1.8, rule 4). The next checkpoint takes that in, and
/// it is on the list again. No home has to take it up, so it comes back also where nobody else runs its environment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Return {
    who: Hash,
    /// The second of the chain's time at which it was taken off: it ends this absence and no other.
    since: u64,
    signature: Vec<u8>,
}

impl Return {
    fn bytes(&self, network: &Hash) -> Hash {
        sha(&[b"aevor-is-back", network, &self.who, &self.since.to_le_bytes()])
    }

    fn is_genuine(&self, network: &Hash) -> bool {
        signed_by(&self.who, &self.bytes(network), &self.signature)
    }
}

/// A validator stands by a checkpoint. It signs one for each height.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Confirmation {
    height: u64,
    id: Hash,
    /// Whether that checkpoint names enough confirmations of the one before.
    names_enough: bool,
    voter: Hash,
    /// What clients check, see [`SignedRoot`].
    signature: Vec<u8>,
    /// The open checkpoints it builds on, and a signature over all of this.
    above: Vec<(u64, Hash)>,
    above_signature: Vec<u8>,
    clock: Reading,
}

/// What the clock in a validator's enclave showed when it confirmed a checkpoint (`29` §1.8).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Reading {
    time: u64,
    enclave: Hash,
    signature: Vec<u8>,
}

impl Confirmation {
    fn above_bytes(&self) -> Hash {
        sha(&[b"aevor-builds-on", &self.height.to_le_bytes(), &self.id, &bincode::serialize(&self.above).unwrap_or_default()])
    }

    fn is_genuine(&self) -> bool {
        signed_by(&self.voter, &vote_bytes(self.height, u32::from(self.names_enough), 1, Some(self.id)), &self.signature)
            && signed_by(&self.voter, &self.above_bytes(), &self.above_signature)
            && Enclave::time_is_signed(&self.clock.enclave, self.height, &self.id, self.clock.time, &self.clock.signature)
    }
}

/// What an enclave says about the evidence of a lane.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Verdict {
    producer: Hash,
    number: u64,
    lane: Hash,
    accepted: bool,
    checker: Hash,
    enclave: Hash,
    signature: Vec<u8>,
}

/// Who has calculated a lane along, and whether the same came out (`29` §1.17). Signed by the
/// validator, so whoever signs off something false can be shown it.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Calculated {
    producer: Hash,
    number: u64,
    lane: Hash,
    same: bool,
    by: Hash,
    signature: Vec<u8>,
}

impl Calculated {
    fn bytes(&self) -> Hash {
        sha(&[b"aevor-calculated", &self.producer, &self.number.to_le_bytes(), &self.lane, &[u8::from(self.same)], &self.by])
    }
}

/// What a node knows of a lane (`29` §1.17). It never mixes them up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Known {
    CalculatedByMe,
    /// Others who follow it have the same, and say so.
    CalculatedByOthers,
    /// Its report holds. Nobody has calculated it yet, as far as is known here.
    ReportOnly,
    /// Its report does not hold, or this node's calculation gives something else.
    False,
}

/// A validator has come to the line before a checkpoint, on this very state, and says whom it has found
/// there already: it falls in behind them (`29` §1.8c, point 3). Whoever has found nobody is the fastest,
/// as far as it knows. It says nothing about being right, and nobody follows it.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Crossing {
    height: u64,
    base: Base,
    who: Hash,
    /// In the order in which they stand.
    behind: Vec<Hash>,
    signature: Vec<u8>,
}

impl Crossing {
    fn bytes(&self) -> Hash {
        let behind = self.behind.concat();
        sha(&[b"aevor-came-to-the-line", &self.height.to_le_bytes(), &self.base.state_root, &self.base.block, &self.base.before, &self.who, &behind])
    }
}

/// A checkpoint with all it takes to apply it.
#[derive(Clone, Serialize, Deserialize)]
struct Decision {
    checkpoint: Checkpoint,
    lanes: Vec<ChainLane>,
    confirmations: Vec<Confirmation>,
    /// The lists that had to agree. For this node itself, after a restart.
    lists: Vec<Weights>,
    /// What its lanes name and what is not on the way to it: the checkpoints of the others that lead there, each with
    /// its lanes. They come with it (`29` §1.17, step 1), so whoever calculates it needs nobody else for that.
    ways: Vec<Way>,
}

/// A checkpoint that leads to a place: the height and block after it.
#[derive(Clone, Serialize, Deserialize)]
struct Way {
    to: (u64, Hash),
    checkpoint: Checkpoint,
    lanes: Vec<ChainLane>,
}

#[derive(Serialize, Deserialize)]
enum Message {
    Lane(Box<ChainLane>),
    Verdict(Verdict),
    Checkpoint(Box<Checkpoint>),
    Confirmation(Confirmation),
    Key(Box<ServiceAnswer>),
    /// Somebody has calculated a lane, and says what came out.
    Calculated(Calculated),
    Crossing(Crossing),
    WantLane(Hash, u64),
    WantLaneCalled(Hash),
    WantDecision(u64),
    Decision(Box<Decision>),
    /// A lane names this checkpoint, by the height and block after it, and it is not known here.
    WantBookmark(u64, Hash),
    /// The checkpoint that leads there. Whoever gets it holds it against its own calculation.
    Bookmark(u64, Hash, Box<Decision>),
    /// What users have signed, passed on in the lane before anybody works on it (`29` §1.4a, U3, U4).
    Signed(Vec<SignedTransaction>),
    /// A validator that had vanished says that it is back.
    Back(Return),
}

/// What must survive a restart.
#[derive(Clone, Default, Serialize, Deserialize)]
struct Journal {
    /// The newest confirmation this validator signed.
    confirmed: Option<(u64, Hash)>,
    /// The newest checkpoint of which it has seen, in one it confirmed, that enough confirmed it.
    locked: Option<(u64, Hash)>,
}

/// A checkpoint applied here, and the lists that had to agree on it.
#[derive(Clone)]
struct Taken {
    checkpoint: Checkpoint,
    id: Hash,
    lists: Vec<Weights>,
}

type Weights = BTreeMap<Hash, u128>;

struct Held {
    lane: Arc<ChainLane>,
    /// Whether its report holds, as far as this node has looked.
    accepted: Option<bool>,
    /// What came out when this node calculated it.
    same: Option<bool>,
    /// The state on which it did not fit: the newest block and how many lanes were on top. It
    /// may fit another.
    misfit: Option<(Hash, usize)>,
    /// When it came here.
    came: Instant,
    /// Whether it was in step when it came (`29` §1.4a, U7): `Some(height)`: it was not, and comes in with the checkpoint
    /// after that height, unless the established one has woven it in.
    late: Option<Option<u64>>,
}

impl Held {
    fn new(lane: Arc<ChainLane>, accepted: Option<bool>) -> Self {
        Self { lane, accepted, same: None, misfit: None, came: Instant::now(), late: None }
    }
}

/// Runs one validator's side of the network, or that of a node that follows.
pub struct LaneDriver<T: MessageTransport> {
    transport: T,
    keys: Ed25519KeyPair,
    enclave: Enclave,
    lane_id: u32,
    timing: Timing,
    dir: Option<PathBuf>,
    journal: Journal,

    /// The height for which the next fields were read from the state.
    prepared_for: Option<(u64, Hash)>,
    /// The chain's time in the present state, and the enclaves whose clocks count there.
    chain_time: u64,
    clocks: BTreeMap<Hash, Hash>,
    answers: Answers,
    /// Whether the last look around did something. Then there may be more to do at once.
    moved: std::cell::Cell<bool>,
    /// The heights this validator has confirmed, and when, until enough others have.
    unanswered: Vec<(u64, Instant)>,
    /// When it last said again what others may have missed, and how often since the present
    /// height began: each time it waits twice as long.
    repeated: Option<Instant>,
    repeats: u32,
    /// Whether this look around is one of those.
    again: bool,
    /// Lanes it has asked for, and when.
    wanted: HashMap<Hash, Instant>,
    base: Base,
    validators: Vec<Hash>,
    weights: Weights,
    /// All lists that have to agree at this height: the present one, and right after a change the
    /// one before.
    lists: Vec<Weights>,
    /// Those last heard of, as the state says.
    expected: BTreeSet<Hash>,
    peers: BTreeMap<Hash, String>,

    lanes: HashMap<Hash, Held>,
    verdicts: HashMap<Hash, BTreeMap<Hash, Verdict>>,
    /// Who has calculated which lane, by lane and validator.
    calculated: HashMap<Hash, BTreeMap<Hash, Calculated>>,
    /// Whether something of that is new since the engine was told.
    somebody_has: bool,
    checkpoints: BTreeMap<(u64, Hash), Checkpoint>,
    /// Which enclaves of which validator have shown proof that holds, and up to which height they were
    /// accepted or heard of here. What one of them has signed stays proven when another takes its place (`29` §1.7b).
    accepted_before: BTreeMap<(Hash, Hash), u64>,
    /// Who has crossed the line before which checkpoint, by height and validator, and when this node
    /// heard of it.
    crossings: BTreeMap<(u64, Hash), (Crossing, Instant)>,
    /// Who established the checkpoints of the last heights, as this node saw it.
    #[cfg(test)]
    was_established_by: BTreeMap<u64, Hash>,
    /// Whether something that may happen only once is under way in the present state.
    only_once: bool,
    /// Where it was to come in and could not tell to the end, by the first checkpoint there, and when that was.
    tried: BTreeMap<Hash, Instant>,
    /// Counts what changes by which the row is told, and what stood on what when that was looked at last.
    changes: std::cell::Cell<u64>,
    standing: std::cell::RefCell<Option<(u64, Arc<row::Standing>)>>,
    /// It was not there for the one row and hears somebody who was: until it has come in it establishes nothing.
    holds_back: bool,
    /// The height up to which the row on which it is to come in is here; 0 if it was there itself.
    row_reaches: u64,
    /// Who is out until the checkpoint under way is over: something of it was off the true path (`29` §1.8f).
    out: BTreeSet<Hash>,
    /// The last sign of each validator, and where it stood then.
    signs: BTreeMap<Hash, row::Sign>,
    /// Which checkpoint leads to which place: the height and block after it. Those this node was at itself, and
    /// what others have said, which only its own calculation shows to be true.
    bookmarks: BTreeMap<(u64, Hash), Hash>,
    /// Checkpoints among them whose enclave is not known here. The state before each has to know it.
    enclave_to_ask: BTreeSet<Hash>,
    /// Places that lanes name and that this node does not have, and when it last asked for one or looked.
    places: BTreeMap<(u64, Hash), Option<Instant>>,
    /// Places of others to which it has calculated the whole way itself.
    seen: BTreeSet<(u64, Hash)>,
    /// The open checkpoints for which clients have been given the confirmations.
    told_clients: BTreeSet<u64>,
    /// Checkpoints that do not hold here, and their heights.
    bad: BTreeMap<Hash, u64>,
    confirmations: BTreeMap<(u64, Hash), BTreeMap<Hash, Confirmation>>,
    /// Checkpoints applied here that are still open, and the newest that is settled: on disk for good, since everybody
    /// on the list has come in there.
    open: Vec<Taken>,
    newest_settled: Option<Taken>,
    /// Those of them that are on disk, with what it takes to apply them again.
    kept: BTreeSet<(u64, Hash)>,
    /// Enclave keys that validators have announced, with evidence that holds.
    announced: BTreeMap<Hash, (Hash, ServiceAnswer)>,
    /// Who has said that it is back.
    back: BTreeMap<Hash, Return>,
    /// The environment of each of these enclaves, by its key.
    environments: BTreeMap<Hash, Hash>,
    /// Who was heard of since the last checkpoint.
    heard: BTreeSet<Hash>,
    /// For tests: homes whose lanes it does not calculate.
    #[cfg(test)]
    looks_away: BTreeSet<Hash>,

    /// When there may be something to enter that it cannot enter yet.
    look_again: Option<Instant>,
    /// When the present height began, and when a lane was made last.
    started: Instant,
    #[cfg(test)]
    made: Option<Instant>,
    /// The height at which validators with more than a third of the stake work, by their last signs, and up to which this
    /// node itself had got when it was stopped.
    seen_height: u64,
    kept_up_to: u64,
    /// A height that somebody has named, true or not. Worth asking about, nothing else.
    hinted: u64,
    /// Lanes it has sent on request, and when.
    given: HashMap<Hash, Instant>,
    /// What this node last asked for, and when.
    asked: Option<(u64, Instant)>,
    /// Lanes of this validator that no longer count. Its enclave does not sign their numbers
    /// again, so it starts anew with another.
    start_anew: bool,
    served: BTreeMap<u64, Instant>,
    at_the_front: Option<Instant>,
    /// When the others were last seen further on than before.
    seen_going_on: Option<Instant>,
    /// Where this node was when it last asked for what it lacks, and up to where it had the row on which it is to come in.
    asked_from: (u64, u64),
    /// How often it has asked from there. Each time it waits twice as long.
    asked_in_vain: u32,
    /// Own lanes that nobody else has and that do not follow here any more. What is in them has been taken up again.
    laid_aside: BTreeSet<Hash>,
    /// How often it has asked for what it lacks.
    ticks: u32,
    /// Why a checkpoint did not apply here last.
    reason: String,
}

fn sha(parts: &[&[u8]]) -> Hash {
    let mut h = Blake3Hasher::new();
    for part in parts {
        h.update(&(part.len() as u64).to_le_bytes());
        h.update(part);
    }
    h.finalize().0 .0
}

fn signed_by(key: &Hash, message: &Hash, signature: &[u8]) -> bool {
    <[u8; 64]>::try_from(signature).is_ok_and(|s| Ed25519KeyPair::verify_raw(key, message, &s))
}

/// Stands for a new enclave key in a [`Round`].
fn key_mark(key: &Hash) -> Hash {
    sha(&[b"aevor-new-enclave-key", key])
}

/// Who established a checkpoint, among what it names under zeros. So two that say the same but come
/// from two validators are two, and everybody picks the same one of them.
fn established_by(proposer: &Hash) -> (Hash, Hash) {
    ([0; 32], sha(&[b"aevor-established-by", proposer]))
}

/// Which checkpoint this one stands on, among what it names under zeros. So everybody can see how far a
/// path has got.
fn stands_on(before: &Hash) -> (Hash, Hash) {
    ([0; 32], sha(&[b"aevor-stands-on", before]))
}

/// Whose enclave key an announcement is about, and the key.
fn new_key(answer: &ServiceAnswer) -> Option<(Hash, Hash)> {
    Some((answer.provider, answer.answer.as_slice().try_into().ok()?))
}

fn read_lock(engine: &RwLock<NodeEngine>) -> std::sync::RwLockReadGuard<'_, NodeEngine> {
    engine.read().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn write_lock(engine: &RwLock<NodeEngine>) -> std::sync::RwLockWriteGuard<'_, NodeEngine> {
    engine.write().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Whether a checkpoint is right in who established it, and in what it says about the one before and about the time, on the
/// state `e` before it. `lists`: those that counted for the one before.
fn is_right_there(e: &NodeEngine, c: &Checkpoint, lists: &[Weights]) -> bool {
    let on_it: Weights = e.seats().now.iter().map(|seat| (seat.key, seat.weight)).collect();
    if c.moves_only_once() != e.moves_only_once() || !row::could_establish(e, c, &on_it) || !row::are_away(e, c) {
        return false;
    }
    if !c.names_enough() {
        return time_in(&c.round).is_none();
    }
    let of_it = |by: &&Confirmation| (by.height.checked_add(1), by.id) == (Some(c.height), c.base.before) && by.is_genuine();
    let by: BTreeMap<Hash, &Confirmation> = c.before.iter().filter(of_it).map(|by| (by.voter, by)).collect();
    // The first checkpoint names none: what it builds on is given.
    let whole = c.height == 0 || lists.iter().all(|list| enough(list.iter().map(|(key, weight)| (*key, *weight)), |key| by.contains_key(key)));
    let readings = by.iter().filter(|(who, by)| e.accepted_lane_key(who) == Some(by.clock.enclave)).map(|(who, by)| (*who, by.clock.time)).collect();
    whole && time_in(&c.round) == Some(chain_time(e.time(), lists, &readings))
}

fn trouble(reason: impl Into<String>) -> NodeError {
    NodeError::SubsystemCrash { subsystem: "network".to_string(), reason: reason.into() }
}

/// The question an enclave answers when it announces its key.
fn key_question(engine: &NodeEngine) -> Vec<u8> {
    [b"aevor-enclave-key".as_slice(), &engine.genesis_hash().0].concat()
}

impl<T: MessageTransport> LaneDriver<T> {
    /// Start with a new enclave. The validators come from the state; a node on its own begins
    /// a network of one. `dir` holds what must survive a restart.
    ///
    /// # Errors
    /// The enclave cannot start, or the journal cannot be read.
    pub fn new(transport: T, keys: Ed25519KeyPair, lane_id: u32, dir: Option<PathBuf>, timing: Timing) -> NodeResult<Self> {
        let mut journal = Journal::default();
        if let Some(dir) = &dir {
            std::fs::create_dir_all(dir).map_err(|e| trouble(format!("cannot create the folder of the journal: {e}")))?;
            match std::fs::read(dir.join(JOURNAL)) {
                Ok(bytes) => {
                    journal = bincode::deserialize(&bytes)
                        .map_err(|_| trouble("the journal of confirmations is damaged; restore it, or this validator could sign twice"))?;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(trouble(format!("cannot read the journal of confirmations: {error}"))),
            }
        }
        let enclave = Enclave::start().map_err(|e| trouble(e.to_string()))?;
        Ok(Self {
            transport,
            keys,
            enclave,
            lane_id,
            timing,
            dir,
            journal,
            prepared_for: None,
            chain_time: 0,
            answers: Answers::guess(timing.guess),
            moved: std::cell::Cell::new(true),
            repeated: None,
            repeats: 0,
            again: true,
            wanted: HashMap::new(),
            unanswered: Vec::new(),
            clocks: BTreeMap::new(),
            base: Base::default(),
            validators: Vec::new(),
            weights: BTreeMap::new(),
            lists: Vec::new(),
            expected: BTreeSet::new(),
            peers: BTreeMap::new(),
            lanes: HashMap::new(),
            verdicts: HashMap::new(),
            calculated: HashMap::new(),
            somebody_has: false,
            checkpoints: BTreeMap::new(),
            accepted_before: BTreeMap::new(),
            crossings: BTreeMap::new(),
            #[cfg(test)]
            was_established_by: BTreeMap::new(),
            only_once: false,
            tried: BTreeMap::new(),
            changes: std::cell::Cell::new(0),
            standing: std::cell::RefCell::new(None),
            holds_back: false,
            row_reaches: 0,
            out: BTreeSet::new(),
            signs: BTreeMap::new(),
            bookmarks: BTreeMap::new(),
            enclave_to_ask: BTreeSet::new(),
            places: BTreeMap::new(),
            seen: BTreeSet::new(),
            told_clients: BTreeSet::new(),
            bad: BTreeMap::new(),
            confirmations: BTreeMap::new(),
            open: Vec::new(),
            newest_settled: None,
            kept: BTreeSet::new(),
            announced: BTreeMap::new(),
            back: BTreeMap::new(),
            environments: BTreeMap::new(),
            heard: BTreeSet::new(),
            #[cfg(test)]
            looks_away: BTreeSet::new(),
            look_again: None,
            started: Instant::now(),
            #[cfg(test)]
            made: None,
            seen_height: 0,
            kept_up_to: 0,
            hinted: 0,
            given: HashMap::new(),
            asked: None,
            start_anew: false,
            served: BTreeMap::new(),
            at_the_front: None,
            seen_going_on: None,
            asked_from: (0, 0),
            asked_in_vain: 0,
            laid_aside: BTreeSet::new(),
            ticks: 0,
            reason: String::new(),
        })
    }

    fn me(&self) -> Hash {
        self.keys.public_key_bytes()
    }

    fn is_member(&self) -> bool {
        self.weights.contains_key(&self.me())
    }

    /// Whether its confirmation counts: on the present list, or, right after a change, on the one before. Both have to
    /// agree then (`29` §1.8, rule 4), so whoever the change has taken off is asked once more.
    fn is_asked(&self) -> bool {
        self.lists.iter().any(|list| list.contains_key(&self.me()))
    }

    fn send(&self, message: &Message) {
        self.moved.set(true);
        match bincode::serialize(message) {
            Ok(bytes) => self.transport.broadcast(NetworkMessage::Block(bytes)),
            Err(error) => tracing::error!(%error, "could not encode a message"),
        }
    }

    /// Whether enough of each of these lists have confirmed exactly this.
    fn has_enough(&self, height: u64, id: &Hash, lists: &[Weights]) -> bool {
        let Some(by) = self.confirmations.get(&(height, *id)) else { return false };
        lists.iter().all(|list| enough(list.iter().map(|(key, weight)| (*key, *weight)), |key| by.contains_key(key)))
    }

    /// The checkpoint on which the next one builds.
    fn parent(&self) -> Option<&Taken> {
        self.open.last().or(self.newest_settled.as_ref())
    }

    /// Enough confirmations of the checkpoint before, if this node has them. The first
    /// checkpoint needs none: what it builds on is given.
    fn confirmations_before(&self) -> Option<Vec<Confirmation>> {
        let Some(parent) = self.parent() else {
            return (self.present_height() == 0).then(Vec::new);
        };
        self.has_enough(parent.checkpoint.height, &parent.id, &parent.lists).then(|| {
            self.confirmations[&(parent.checkpoint.height, parent.id)].values().cloned().collect()
        })
    }

    fn present_height(&self) -> u64 {
        self.prepared_for.map_or(0, |(height, _)| height)
    }

    /// The chain's time in a checkpoint that carries these confirmations of the one before. Only
    /// clocks in enclaves that the network knows count.
    fn time_after(&self, before: &[Confirmation]) -> u64 {
        let Some(parent) = self.parent() else { return self.chain_time };
        let of_it = |c: &&Confirmation| (c.height, c.id) == (parent.checkpoint.height, parent.id);
        let known = |c: &&Confirmation| self.clocks.get(&c.voter) == Some(&c.clock.enclave) && c.is_genuine();
        let readings = before.iter().filter(of_it).filter(known).map(|c| (c.voter, c.clock.time)).collect();
        chain_time(self.chain_time, &parent.lists, &readings)
    }

    /// Whether a checkpoint that builds on the present state is right in what it says about
    /// the one before, and about the time.
    fn right_about_the_one_before(&mut self, checkpoint: &Checkpoint) -> bool {
        let time = checkpoint.names_enough().then(|| self.time_after(&checkpoint.before));
        if time_in(&checkpoint.round) != time || checkpoint.moves_only_once() != self.only_once {
            return false;
        }
        if !checkpoint.names_enough() {
            return true;
        }
        for confirmation in &checkpoint.before {
            self.take_confirmation(confirmation.clone());
        }
        self.confirmations_before().is_some()
    }

    fn prepare(&mut self, engine: &RwLock<NodeEngine>) -> NodeResult<()> {
        self.prepare_on(&mut write_lock(engine))
    }

    /// Read from the state who is on the list and what the next checkpoint builds on.
    fn prepare_on(&mut self, e: &mut NodeEngine) -> NodeResult<()> {
        let now = (e.height(), e.newest_block().0);
        if self.prepared_for == Some(now) {
            self.base.before = self.parent().map(|parent| parent.id).unwrap_or_default();
            return Ok(());
        }
        self.something_is_new();
        e.set_attestation_key(self.keys.clone());
        e.set_independent();
        if e.seats().now.is_empty() {
            let alone = e.seats_for([self.me()]);
            e.begin_with(alone.into_iter().map(|seat| aevor_client::trust::Seat { weight: 1, ..seat }).collect())?;
        }
        e.know_the_list();
        let weights = |seats: &Vec<aevor_client::trust::Seat>| seats.iter().map(|seat| (seat.key, seat.weight)).collect::<Weights>();
        self.lists = e.lists().iter().map(weights).collect();
        self.weights = self.lists[0].clone();
        self.validators = self.weights.keys().copied().collect();
        self.chain_time = e.time();
        self.only_once = e.moves_only_once();
        self.enclave.learn_time(self.chain_time);
        #[cfg(test)]
        if self.timing.counts {
            // What is confirmed now is named by the checkpoint after it.
            self.enclave.stand_still_at((now.0 + 2) * 1_000);
        }
        let everybody = self.lists.iter().flat_map(BTreeMap::keys);
        self.clocks = everybody.filter_map(|v| Some((*v, e.accepted_lane_key(v)?))).collect();
        for (validator, key) in &self.clocks {
            self.accepted_before.insert((*validator, *key), now.0);
            if let Some(environment) = e.accepted_environment(validator) {
                self.environments.insert(*key, environment);
            }
        }
        self.expected = self.validators.iter().filter(|key| !e.was_missing(key)).copied().collect();
        self.base = Base { state_root: e.checkpoint_root().0, block: now.1, before: self.parent().map(|parent| parent.id).unwrap_or_default() };
        e.set_follower(!self.weights.contains_key(&self.keys.public_key_bytes()));
        let peers = e.peers_in_state();
        if peers != self.peers {
            let me = self.me();
            let others = || peers.iter().filter(|(key, _)| **key != me);
            let keys: Vec<Hash> = others().map(|(key, _)| *key).collect();
            let addresses: Vec<_> = others().filter_map(|(_, endpoint)| endpoint.parse().ok()).collect();
            self.transport.set_peers(&keys, &addresses);
            self.peers = peers;
        }
        self.prepared_for = Some(now);
        Ok(())
    }

    /// What a validator's enclave with this key runs in and what it runs, as far as is known.
    fn environment(&self, engine: &NodeEngine, validator: &Hash, key: Option<Hash>) -> Option<Hash> {
        #[cfg(test)]
        if tests::RUNS_ANOTHER.with_borrow(|others| others.contains(validator)) {
            return Some([0xBB; 32]);
        }
        let accepted = engine.accepted_lane_key(validator);
        let key = key.or(accepted).or_else(|| self.announced.get(validator).map(|(key, _)| *key))?;
        let known = engine.accepted_environment(validator).filter(|_| accepted == Some(key));
        known.or_else(|| self.environments.get(&key).copied())
    }

    /// The validators that check this producer's lanes until the next checkpoint: drawn by
    /// stake among those with the same TEE, the same code and the same version, in short the
    /// same environment, all of them approved by the network. `None` as long as nothing is
    /// known about the producer's enclave.
    fn checkers(&self, engine: &NodeEngine, lane: &ChainLane) -> Option<(Hash, Checkers)> {
        let (producer, platform) = (lane.producer(), lane.lane.attestation.platform());
        let environment = self.environment(engine, &producer, Some(lane.head.lane_key))?;
        let same = |v: &Hash| match self.environment(engine, v, None) {
            Some(other) => other == environment,
            // It has not said yet what it runs. Until then what it registered counts.
            None => engine.declared_platform(v).is_none_or(|p| p == platform),
        };
        let group: BTreeMap<Hash, u128> = self
            .weights
            .iter()
            .filter(|(v, _)| **v != producer && same(v))
            .map(|(v, weight)| (*v, *weight))
            .collect();
        let mut drawn = BTreeMap::new();
        if group.len() <= CHECKERS {
            drawn.clone_from(&group);
        } else {
            let mut left = group.clone();
            for place in 0..CHECKERS as u64 {
                let whole = left.values().fold(0u128, |sum, w| sum.saturating_add(*w));
                let hash = sha(&[b"aevor-checkers", &self.base.block, &producer, &place.to_le_bytes()]);
                let mut at = u128::from_le_bytes(std::array::from_fn(|i| hash[i])) % whole.max(1);
                let found = left.iter().find(|(_, weight)| match at.checked_sub(**weight) {
                    Some(rest) => {
                        at = rest;
                        false
                    }
                    None => true,
                });
                let Some((key, weight)) = found.map(|(k, w)| (*k, *w)) else { break };
                left.remove(&key);
                drawn.insert(key, weight);
            }
        }
        Some((environment, Checkers { drawn, group }))
    }

    fn receive(&mut self, engine: &RwLock<NodeEngine>) {
        let inbound = self.transport.drain_inbound();
        // Lanes have nothing to do with each other here: they are read and checked side by side,
        // and then taken in the order in which they came.
        let read = {
            let known: BTreeSet<Hash> = self.known_validators();
            let (e, lanes) = (read_lock(engine), &self.lanes);
            let e = &*e;
            let work = |message: NetworkMessage| {
                let NetworkMessage::Block(bytes) = message else { return None };
                let mut message = bincode::deserialize::<Message>(&bytes).ok()?;
                if let Message::Signed(txs) = &mut message {
                    // Checked once, here and not where the engine is locked. What is here already is not checked again.
                    txs.retain(|tx| e.is_for_this_lane(tx));
                    *txs = std::mem::take(txs).into_par_iter().filter(|tx| !e.has_this(tx) && aevor_crypto::agility::verify_transaction(tx)).collect();
                }
                let checked = match &message {
                    Message::Lane(lane) if known.contains(&lane.producer()) && !lanes.contains_key(&lane.digest()) => {
                        Self::is_wanted(e, lane).then(|| e.check_lane_alone(lane))
                    }
                    _ => None,
                };
                Some((message, checked))
            };
            inbound.into_par_iter().filter_map(work).collect::<Vec<_>>()
        };
        for (message, checked) in read {
            match message {
                Message::Lane(lane) => {
                    if self.is_known(&lane.producer()) {
                        self.hold(Arc::new(*lane), checked, engine);
                    }
                }
                other => self.handle(other, engine),
            }
        }
    }

    /// Whether a lane is neither long covered nor far ahead of what this node knows.
    fn is_wanted(engine: &NodeEngine, lane: &ChainLane) -> bool {
        let covered = engine.covered_tip(&lane.producer()).0;
        lane.head.number > covered.saturating_sub(SHARE_OF_LANES) && lane.head.number <= covered + 2 * SHARE_OF_LANES
    }

    #[allow(clippy::too_many_lines)] // one arm for each kind of message
    fn handle(&mut self, message: Message, engine: &RwLock<NodeEngine>) {
        match message {
            Message::Lane(lane) => {
                if self.is_known(&lane.producer()) {
                    self.hold(Arc::new(*lane), None, engine);
                }
            }
            Message::Verdict(v) => {
                // A new enclave does not know what the one before approved. Its word counts once the
                // network has accepted it.
                let accepted = read_lock(engine).accepted_lane_key(&v.checker);
                let announced = || self.announced.get(&v.checker).is_some_and(|(key, _)| *key == v.enclave);
                let known = self.weights.contains_key(&v.checker) && accepted.map_or_else(announced, |key| key == v.enclave);
                let genuine = || Enclave::verdict_is_signed(&v.enclave, &v.producer, v.number, &v.lane, v.accepted, &v.signature);
                if known && genuine() && self.verdicts.len() < 4 * self.validators.len() * usize::try_from(SHARE_OF_LANES).unwrap_or(256) {
                    self.verdicts.entry(v.lane).or_default().entry(v.checker).or_insert(v);
                }
            }
            Message::Calculated(c) => {
                if self.weights.contains_key(&c.by) && c.by != c.producer && self.lanes.contains_key(&c.lane) && signed_by(&c.by, &c.bytes(), &c.signature) {
                    self.heard.insert(c.by);
                    self.somebody_has = true;
                    self.calculated.entry(c.lane).or_default().entry(c.by).or_insert(c);
                }
            }
            Message::Crossing(c) => {
                let present = self.present(engine);
                let new = self.crossings.get(&(c.height, c.who)).is_none_or(|(known, _)| known.base != c.base);
                let near = c.height + (self.open.len() as u64) >= present && c.height <= present + WINDOW;
                if new && near && c.behind.len() < self.weights.len().max(1) && self.weights.contains_key(&c.who) && signed_by(&c.who, &c.bytes(), &c.signature) {
                    self.heard.insert(c.who);
                    self.saw(c.who, Shows::Crossing(c.height), c.height, Stands::At(c.height.saturating_sub(1), c.base.before));
                    self.crossings.insert((c.height, c.who), (c, Instant::now()));
                }
            }
            Message::Checkpoint(c) => self.take_checkpoint(*c, false, engine),
            Message::Confirmation(c) if self.has_its_size(&c) => self.take_confirmation(c),
            Message::Confirmation(_) => {}
            Message::Key(answer) => self.take_key(*answer, true, engine),
            Message::WantLane(producer, number) => {
                let found = self.lanes.values().find(|h| h.lane.producer() == producer && h.lane.head.number == number);
                if let Some(digest) = found.map(|held| held.lane.digest()) {
                    self.give(digest);
                }
            }
            Message::WantLaneCalled(digest) => {
                self.give(digest);
            }
            Message::WantDecision(height) => {
                let lately = self.served.get(&height).is_some_and(|when| when.elapsed() < self.step() / 4);
                if !lately && height <= self.present(engine) {
                    self.served.insert(height, Instant::now());
                    self.serve(height, engine);
                }
            }
            Message::Decision(d) => {
                let height = d.checkpoint.height;
                let present = self.present(engine);
                if height + (self.open.len() as u64) < present || height > self.furthest_kept(present) {
                    return;
                }
                for lane in d.lanes {
                    self.hold(Arc::new(lane), None, engine);
                }
                self.take_ways(d.ways, engine);
                let id = d.checkpoint.id();
                let by: BTreeSet<Hash> =
                    d.confirmations.iter().filter(|c| (c.height, c.id) == (height, id) && self.is_genuine(c)).map(|c| c.voter).collect();
                let sure = self.lists.iter().all(|list| enough(list.iter().map(|(key, weight)| (*key, *weight)), |key| by.contains(key)));
                self.take_checkpoint(d.checkpoint, sure, engine);
                for confirmation in d.confirmations {
                    self.take_confirmation(confirmation);
                }
            }
            Message::WantBookmark(height, block) => {
                let place = (height, block);
                let known = self.bookmarks.get(&place).and_then(|id| self.checkpoints.get(&(height.checked_sub(1)?, *id)));
                if let Some(mut decision) = known.and_then(|c| self.decision(c)).filter(|_| self.may_give(block)) {
                    // Whoever asks for the last of a long way asks for those before it next.
                    let before = self.those_before(&decision.checkpoint);
                    decision.ways.extend(before);
                    self.send(&Message::Bookmark(height, block, Box::new(decision)));
                }
            }
            Message::Bookmark(height, block, d) => {
                // Only what a lane here asks for.
                if !self.places.contains_key(&(height, block)) || d.checkpoint.height.checked_add(1) != Some(height) {
                    return;
                }
                let mut ways = d.ways;
                ways.push(Way { to: (height, block), checkpoint: d.checkpoint, lanes: d.lanes });
                self.take_ways(ways, engine);
            }
            // Their signatures were checked where they came in.
            Message::Signed(txs) => {
                let mut e = write_lock(engine);
                for tx in txs {
                    e.hear(tx);
                }
            }
            Message::Back(back) => {
                let e = read_lock(engine);
                if self.back.get(&back.who) != Some(&back) && e.away_since(&back.who) == Some(back.since) && back.is_genuine(&e.genesis_hash().0) {
                    self.back.insert(back.who, back);
                }
            }
        }
    }

    fn present(&self, engine: &RwLock<NodeEngine>) -> u64 {
        self.prepared_for.map_or_else(|| read_lock(engine).height(), |(height, _)| height)
    }

    /// Send a lane that somebody asks for, if this node has it.
    fn give(&mut self, digest: Hash) {
        if self.lanes.contains_key(&digest) && self.may_give(digest) {
            self.send_with_verdicts(&self.lanes[&digest]);
        }
    }

    fn send_with_verdicts(&self, held: &Held) {
        self.send(&Message::Lane(Box::new(held.lane.as_ref().clone())));
        for verdict in self.verdicts.get(&held.lane.digest()).into_iter().flat_map(BTreeMap::values) {
            self.send(&Message::Verdict(verdict.clone()));
        }
        if let Some(own) = self.calculated.get(&held.lane.digest()).and_then(|by| by.get(&self.me())) {
            self.send(&Message::Calculated(own.clone()));
        }
    }

    /// What this node knows of a lane; `None` if it does not have it, or has not
    /// looked at its report yet.
    #[must_use]
    pub fn known(&self, lane: &Hash) -> Option<Known> {
        let held = self.lanes.get(lane)?;
        Some(match (held.accepted, held.same) {
            (Some(false), _) | (_, Some(false)) => Known::False,
            (_, Some(true)) => Known::CalculatedByMe,
            _ if self.others_have_calculated(lane) => Known::CalculatedByOthers,
            (Some(true), None) => Known::ReportOnly,
            (None, None) => return None,
        })
    }

    /// Whether somebody besides its producer and this node says that a lane is right. One is
    /// enough and no number is asked for: it only says that somebody has looked.
    fn others_have_calculated(&self, lane: &Hash) -> bool {
        self.calculated.get(lane).is_some_and(|by| by.values().any(|c| c.same && c.by != self.me()))
    }

    /// Whether a lane that is false here shows a fault in the code and no cheat (`29` §1.18): the
    /// results divide by version or platform. All who run the same got the same, and somebody besides the
    /// producer has what it has. Such a lane is held back like any false one, but nobody is punished:
    /// governance has to look at it. One against all others is no such thing, and neither are several
    /// who run what others run and say something else.
    /// (☐ Asked by the tests only, until a false result costs stake: R-147, 5.)
    #[cfg_attr(not(test), expect(dead_code, reason = "used once a false result costs stake, R-147 (5)"))]
    fn is_a_fault_in_the_code(&self, lane: &ChainLane, engine: &NodeEngine) -> bool {
        let producer = lane.producer();
        let runs = |v: &Hash| self.environment(engine, v, (*v == producer).then_some(lane.head.lane_key));
        let mut said: BTreeMap<Hash, bool> = self.calculated.get(&lane.digest()).into_iter().flatten().map(|(by, c)| (*by, c.same)).collect();
        if let Some(same) = self.lanes.get(&lane.digest()).and_then(|held| held.same) {
            said.insert(self.me(), same);
        }
        said.insert(producer, true);
        let mut by_environment: BTreeMap<Hash, BTreeSet<bool>> = BTreeMap::new();
        for (by, same) in &said {
            let Some(environment) = runs(by) else { continue };
            by_environment.entry(environment).or_default().insert(*same);
        }
        let agrees = said.iter().any(|(by, same)| *same && *by != producer);
        let results: BTreeSet<&BTreeSet<bool>> = by_environment.values().collect();
        agrees && by_environment.values().all(|results| results.len() == 1) && results.len() == 2
    }

    /// Say what came out when this node calculated a lane.
    fn say_calculated(&mut self, lane: &ChainLane, same: bool) {
        let (me, digest) = (self.me(), lane.digest());
        if !self.is_member() || lane.producer() == me {
            return;
        }
        let mut said = Calculated { producer: lane.producer(), number: lane.head.number, lane: digest, same, by: me, signature: Vec::new() };
        said.signature = self.keys.sign(&said.bytes()).0 .0.to_vec();
        self.send(&Message::Calculated(said.clone()));
        self.somebody_has = true;
        self.calculated.entry(digest).or_default().insert(me, said);
    }

    /// Send the checkpoint of `height`, if this node has it.
    fn serve(&self, height: u64, engine: &RwLock<NodeEngine>) {
        let open = self.open.iter().find(|taken| taken.checkpoint.height == height);
        let decision = match open {
            Some(taken) => self.decision(&taken.checkpoint),
            None => read_lock(engine).decided_round(height).and_then(|bytes| bincode::deserialize::<Decision>(&bytes).ok()),
        };
        if let Some(decision) = decision {
            self.send(&Message::Decision(Box::new(decision)));
        }
    }

    fn decision(&self, checkpoint: &Checkpoint) -> Option<Decision> {
        let lanes = checkpoint.lanes().map(|digest| self.lanes.get(digest).map(|held| held.lane.as_ref().clone())).collect::<Option<Vec<_>>>()?;
        let of = self.confirmations.get(&(checkpoint.height, checkpoint.id()));
        let confirmations = of.into_iter().flat_map(BTreeMap::values).cloned().collect();
        let ways = self.ways_of(checkpoint);
        Some(Decision { checkpoint: checkpoint.clone(), lanes, confirmations, lists: Vec::new(), ways })
    }

    /// What has to come with a checkpoint: see [`Decision::ways`].
    fn ways_of(&self, checkpoint: &Checkpoint) -> Vec<Way> {
        let own = |id: &Hash| self.open.iter().chain(&self.newest_settled).any(|taken| taken.id == *id);
        let named = |c: &Checkpoint| c.lanes().filter_map(|lane| self.lanes.get(lane)).map(|held| (held.lane.head.base, held.lane.head.on)).collect::<Vec<_>>();
        let (mut ways, mut seen, mut next) = (Vec::new(), BTreeSet::new(), named(checkpoint));
        while let Some(to) = next.pop() {
            if to == (checkpoint.height, checkpoint.base.block) || !seen.insert(to) {
                continue;
            }
            let Some(id) = self.bookmarks.get(&to).filter(|id| !own(id)) else { continue };
            let Some(c) = to.0.checked_sub(1).and_then(|height| self.checkpoints.get(&(height, *id))) else { continue };
            let lanes = c.lanes().map(|digest| self.lanes.get(digest).map(|held| held.lane.as_ref().clone())).collect::<Option<Vec<_>>>();
            let Some(lanes) = lanes else { continue };
            next.push((c.height, c.base.block));
            next.extend(named(c));
            ways.push(Way { to, checkpoint: c.clone(), lanes });
        }
        ways
    }

    /// The checkpoints that lead to this one, the nearest first, as far as they are here, and not very many at once.
    fn those_before(&self, checkpoint: &Checkpoint) -> Vec<Way> {
        let (mut ways, mut to) = (Vec::new(), (checkpoint.height, checkpoint.base.block));
        while ways.len() < BOOKMARKS_IN_ONE {
            let before = self.bookmarks.get(&to).and_then(|id| self.checkpoints.get(&(to.0.checked_sub(1)?, *id)));
            let Some(c) = before else { break };
            let lanes = c.lanes().map(|digest| self.lanes.get(digest).map(|held| held.lane.as_ref().clone())).collect::<Option<Vec<_>>>();
            let Some(lanes) = lanes else { break };
            ways.push(Way { to, checkpoint: c.clone(), lanes });
            to = (c.height, c.base.block);
        }
        ways
    }

    /// Checkpoints of others that lead to places which lanes name. Taken is what a lane here names or what this node
    /// has asked for, and then what leads there, one after the other; nothing else. What each says is held against
    /// this node's own calculation before anything goes by it. What is known already is not replaced: if it is wrong,
    /// that calculation shows it, and it is asked for again.
    fn take_ways(&mut self, ways: Vec<Way>, engine: &RwLock<NodeEngine>) {
        if ways.is_empty() {
            return;
        }
        let mut ways: BTreeMap<(u64, Hash), Way> = ways.into_iter().filter(|way| way.checkpoint.height.checked_add(1) == Some(way.to.0)).map(|way| (way.to, way)).collect();
        // Those that came with it are held by now.
        let mut next: BTreeSet<(u64, Hash)> = self.lanes.values().map(|held| (held.lane.head.base, held.lane.head.on)).chain(self.places.keys().copied()).collect();
        while let Some(to) = next.pop_last() {
            let Some(way) = ways.remove(&to) else { continue };
            if read_lock(engine).is_on_path(to.0, &to.1) {
                continue;
            }
            next.insert((way.checkpoint.height, way.checkpoint.base.block));
            next.extend(way.lanes.iter().map(|lane| (lane.head.base, lane.head.on)));
            let known = self.bookmarks.get(&to).is_some_and(|id| self.checkpoints.contains_key(&(way.checkpoint.height, *id)));
            if !known {
                self.bookmarks.insert(to, way.checkpoint.id());
            }
            for lane in way.lanes {
                self.hold(Arc::new(lane), None, engine);
            }
            self.take_checkpoint(way.checkpoint, false, engine);
        }
    }

    /// Keep a lane whose signatures hold, until a settled checkpoint covers it.
    /// `checked`: what [`NodeEngine::check_lane_alone`] says about it, if it was asked already.
    fn hold(&mut self, lane: Arc<ChainLane>, checked: Option<NodeResult<()>>, engine: &RwLock<NodeEngine>) {
        let digest = lane.digest();
        if self.lanes.contains_key(&digest) {
            // Its maker sends it again: perhaps it has not heard that this node has it.
            let own = self.calculated.get(&digest).and_then(|by| by.get(&self.me())).cloned();
            if let Some(own) = own.filter(|_| self.may_give(digest)) {
                self.send(&Message::Calculated(own));
            }
            return;
        }
        let producer = lane.producer();
        let checked = {
            let e = read_lock(engine);
            if !Self::is_wanted(&e, &lane) {
                return;
            }
            checked.unwrap_or_else(|| e.check_lane_alone(&lane))
        };
        if let Err(error) = checked {
            tracing::warn!(validator = %hex::encode(producer), %error, "refused a lane");
            return;
        }
        let rival = self.lanes.values().find(|h| {
            h.lane.producer() == producer && h.lane.head.number == lane.head.number && h.lane.head.lane_key == lane.head.lane_key
        });
        if let Some(rival) = rival.map(|rival| rival.lane.clone()).filter(|_| producer != self.me()) {
            self.drop_out(producer);
            if self.is_member() {
                tracing::error!(validator = %hex::encode(producer), "a validator signed two lanes for one number; reporting it");
                write_lock(engine).report_two_lanes(&rival, &lane);
            }
        }
        // An enclave signs one for each number. A validator may start a new enclave, and the new one's
        // lanes are not held up by those of the old.
        let versions = self.lanes.values().filter(|h| h.lane.producer() == producer && h.lane.head.number == lane.head.number && h.lane.head.lane_key == lane.head.lane_key).count();
        if versions >= MOST_VERSIONS && !self.wanted.contains_key(&digest) {
            return;
        }
        self.heard.insert(producer);
        // It stands where its newest piece says.
        self.saw(producer, Shows::Piece(lane.head.number), lane.head.base, Stands::On(lane.head.base, lane.head.on));
        self.lanes.insert(digest, Held::new(lane, None));
        self.something_is_new();
    }

    /// Everybody of whom something is taken: see [`Self::is_known`].
    fn known_validators(&self) -> BTreeSet<Hash> {
        let before = self.open.iter().chain(&self.newest_settled).flat_map(|taken| &taken.lists);
        self.peers.keys().chain(self.lists.iter().chain(before).flat_map(BTreeMap::keys)).copied().collect()
    }

    fn enclave_is_known(&self, engine: &NodeEngine, validator: &Hash, key: &Hash) -> bool {
        engine.accepted_lane_key(validator) == Some(*key) || self.announced.get(validator).is_some_and(|(announced, _)| announced == key)
    }

    /// Whether somebody stands in the state as a validator: with a seat, one to come, or one it
    /// can take back. Nobody else is heard.
    fn is_known(&self, validator: &Hash) -> bool {
        // Also whoever was on the list for a checkpoint that is still open: right after a change the one before has to
        // agree as well (`29` §1.8, rule 4), and the next checkpoint names who has.
        let before = self.open.iter().chain(&self.newest_settled).flat_map(|taken| &taken.lists);
        self.peers.contains_key(validator) || self.lists.iter().chain(before).any(|list| list.contains_key(validator))
    }

    /// Whether a confirmation that comes by itself is of a size that can be: it builds on not many
    /// more open checkpoints than there are here. One that a checkpoint or a decision carries is
    /// taken as it is: what is open differs a little from node to node, and all have to judge a
    /// checkpoint alike.
    fn has_its_size(&self, c: &Confirmation) -> bool {
        c.above.len() <= self.open.len() + MOST_OPEN_MORE
    }

    /// Whether a checkpoint names only known validators, and no more of each than there can be.
    fn names_what_it_may(&self, c: &Checkpoint) -> bool {
        let mut each: BTreeMap<&Hash, u64> = BTreeMap::new();
        c.round.iter().for_each(|(validator, _)| *each.entry(validator).or_default() += 1);
        // A new key, a sign of life or that it is back besides its lanes; under zeros stand who established it, what it stands on, the time, that enough are named,
        // and that something moves that may do so only once.
        let fits = |(validator, count): (&&Hash, &u64)| if **validator == [0; 32] { *count <= 5 } else { *count <= 2 * SHARE_OF_LANES + 3 && self.is_known(validator) };
        let voters: BTreeSet<&Hash> = c.before.iter().map(|c| &c.voter).collect();
        each.iter().all(fits)
            && c.keys.len() <= each.len()
            && c.back.len() <= each.len()
            && voters.len() == c.before.len()
            && c.before.iter().all(|c| self.is_known(&c.voter))
    }

    /// An enclave says what its key is, with evidence that it runs accepted code.
    /// `newest`: its validator says itself that it works with it now. One that a checkpoint carries can be an older one;
    /// its proof holds all the same, and what comes from it is known.
    fn take_key(&mut self, answer: ServiceAnswer, newest: bool, engine: &RwLock<NodeEngine>) {
        let Some((validator, key)) = new_key(&answer) else { return };
        if !self.is_known(&validator) || self.announced.get(&validator).is_some_and(|(known, _)| *known == key) {
            return;
        }
        let present = self.present(engine);
        if self.accepted_before.contains_key(&(validator, key)) && !newest {
            self.accepted_before.insert((validator, key), present);
            return;
        }
        let e = read_lock(engine);
        let registered = e.declared_platform(&validator).is_none_or(|p| p == answer.evidence.platform());
        let network = e.accepted_code();
        let checked = answer.check(&key_question(&e), &validator, &network.code, &network);
        let environment = e.environment_in(&answer.evidence);
        if let (true, Ok(()), Some(environment)) = (registered, &checked, environment) {
            self.heard.insert(validator);
            self.environments.insert(key, environment);
            self.accepted_before.insert((validator, key), present);
            if newest || !self.announced.contains_key(&validator) {
                self.announced.insert(validator, (key, answer));
            }
        } else if let Err(error) = checked {
            tracing::warn!(validator = %hex::encode(validator), %error, "refused the key of an enclave");
        }
    }

    /// `sure`: enough have confirmed it, so it counts whatever else its proposer has sent.
    fn take_checkpoint(&mut self, c: Checkpoint, sure: bool, engine: &RwLock<NodeEngine>) {
        // One that leads to a place which a lane names, however long ago that is.
        let leads = self.bookmarks.values().any(|id| *id == c.id());
        let (height, id) = (c.height, c.id());
        let present = self.present(engine);
        self.hinted = self.hinted.max(height.min(present + WINDOW));
        let lowest = present.saturating_sub(self.open.len() as u64);
        if height < lowest && !leads || height > self.furthest_kept(present) || self.checkpoints.contains_key(&(height, id)) || self.bad.contains_key(&id) || !self.names_what_it_may(&c) {
            return;
        }
        let here = self.checkpoints.range((height, [0; 32])..=(height, [255; 32]));
        // An enclave signs one for each height. A validator that was not heard for a while can have started a new one,
        // and what the old ones have established does not push out what this one has.
        let versions = here.filter(|(_, other)| other.proposer == c.proposer && other.enclave == c.enclave).count();
        if !sure && !leads && versions >= MOST_VERSIONS {
            return;
        }
        for key in &c.keys {
            self.take_key(key.clone(), false, engine);
        }
        let sorted = c.round.windows(2).all(|pair| pair[0] < pair[1]);
        let keys = c.keys.iter().filter_map(new_key).all(|(validator, key)| {
            // Its own too: the checkpoint that takes it in is as true to this node as to the others.
            let announced = self.announced.get(&validator).is_some_and(|(known, _)| *known == key);
            c.round.contains(&(validator, key_mark(&key))) && (announced || self.accepted_before.contains_key(&(validator, key)))
        });
        let network = read_lock(engine).genesis_hash().0;
        let back = c.back.iter().all(|back| c.round.contains(&(back.who, back_mark(back.since))) && back.is_genuine(&network));
        let known = self.enclave_is_known(&read_lock(engine), &c.proposer, &c.enclave) || self.accepted_before.contains_key(&(c.proposer, c.enclave));
        if leads && !known {
            self.enclave_to_ask.insert(id);
        }
        if sorted && keys && back && (known || leads) && c.round.contains(&established_by(&c.proposer)) && c.round.contains(&stands_on(&c.base.before)) && Enclave::checkpoint_is_signed(&c.enclave, height, &id, &c.proof) {
            self.saw(c.proposer, Shows::Signed(height), height, Stands::At(height, id));
            self.heard.insert(c.proposer);
            if versions > 0 {
                // Two for one height: it has broken the rules.
                self.drop_out(c.proposer);
            }
            self.checkpoints.insert((height, id), c);
            self.something_is_new();
        }
    }

    /// Whether its signatures hold. One that is here already, word for word, has been looked at.
    fn is_genuine(&self, c: &Confirmation) -> bool {
        self.confirmations.get(&(c.height, c.id)).and_then(|by| by.get(&c.voter)).is_some_and(|known| known == c) || c.is_genuine()
    }

    fn take_confirmation(&mut self, c: Confirmation) {
        let Some((present, _)) = self.prepared_for else { return };
        self.hinted = self.hinted.max(c.height.min(present + WINDOW));
        let listed = self.lists.iter().chain(self.open.iter().chain(&self.newest_settled).flat_map(|taken| &taken.lists));
        if !listed.into_iter().any(|list| list.contains_key(&c.voter)) || !self.is_genuine(&c) {
            return;
        }
        self.saw(c.voter, Shows::Signed(c.height), c.height, Stands::At(c.height, c.id));
        self.heard.insert(c.voter);
        // Those of the newest settled one are named by the next.
        let lowest = present.saturating_sub(self.open.len() as u64 + 1);
        if c.height < lowest || c.height > self.furthest_kept(present) {
            return;
        }
        // Of checkpoints it does not know it keeps only a few for each validator. An honest one
        // has confirmed a single one, and says so again.
        let known = self.checkpoints.contains_key(&(c.height, c.id)) || self.open.iter().chain(&self.newest_settled).any(|taken| taken.id == c.id);
        let here = self.confirmations.range((c.height, [0; 32])..=(c.height, [255; 32]));
        if known || here.filter(|(_, by)| by.contains_key(&c.voter)).count() < MOST_VERSIONS {
            self.somebody_has = true;
            self.confirmations.entry((c.height, c.id)).or_default().entry(c.voter).or_insert(c);
            self.something_is_new();
        }
    }

    /// Whether to answer a question for this lane: not again before the first answer can have
    /// arrived.
    fn may_give(&mut self, digest: Hash) -> bool {
        let pause = self.step() / 4;
        let lately = self.given.get(&digest).is_some_and(|when| when.elapsed() < pause);
        if !lately {
            self.given.insert(digest, Instant::now());
        }
        !lately
    }

    /// Whether something that the present enclave has signed, and that others have, is still to be woven in. Once
    /// another enclave is accepted nothing of this one is taken in any more, and what is shared has to stand
    /// (`29` §1.8f). Only this validator holds back, with its own new enclave. The network does not wait for it: the
    /// others go on and weave in what they have (§1.0p).
    fn old_enclave_is_needed(&self, engine: &RwLock<NodeEngine>) -> bool {
        let (me, key) = (self.me(), self.enclave.lane_key());
        let covered = read_lock(engine).covered_tip(&me).0;
        let open = |held: &Held| held.lane.producer() == me && held.lane.head.lane_key == key && held.lane.head.number > covered;
        self.lanes.iter().any(|(digest, held)| open(held) && !self.laid_aside.contains(digest) && self.others_have_calculated(digest))
    }

    /// Tell the others this enclave's key until the network has accepted it.
    fn announce(&mut self, engine: &RwLock<NodeEngine>) -> NodeResult<()> {
        if self.start_anew && !self.old_enclave_is_needed(engine) {
            self.start_anew = false;
            self.enclave = Enclave::start().map_err(|e| trouble(e.to_string()))?;
        }
        let (me, key) = (self.me(), self.enclave.lane_key());
        let e = read_lock(engine);
        if e.accepted_lane_key(&me) == Some(key) {
            return Ok(());
        }
        if self.announced.get(&me).is_none_or(|(known, _)| *known != key) {
            let question = key_question(&e);
            let data = answer_data(&me, &question, &key);
            let evidence = e.attest(&data)?;
            let message = aevor_client::lane::signed_message(data.to_vec(), Some(&evidence));
            let signature = self.keys.sign(&message).0 .0.to_vec();
            if let Some(environment) = e.environment_in(&evidence) {
                self.environments.insert(key, environment);
            }
            self.announced.insert(me, (key, ServiceAnswer { answer: key.to_vec(), provider: me, evidence, signature }));
        } else if !self.again {
            return Ok(());
        }
        self.send(&Message::Key(Box::new(self.announced[&me].1.clone())));
        Ok(())
    }

    /// Make a lane if there is work.
    fn make(&mut self, engine: &RwLock<NodeEngine>) -> NodeResult<()> {
        #[cfg(test)]
        if self.made.is_some_and(|when| when.elapsed() < self.pause() / 10) {
            return Ok(());
        }
        let me = self.me();
        let lane = {
            let mut e = write_lock(engine);
            let others = e.homes_of_this_lane().iter().any(|home| *home != me);
            e.set_margin(if others { self.answers.margin() } else { Duration::ZERO });
            if e.accepted_lane_key(&me).is_some_and(|key| key != self.enclave.lane_key()) {
                return Ok(());
            }
            // Its enclave has signed that number for a lane that does not count here. It never signs one
            // twice, so another enclave goes on.
            let tip = e.lane_tip(&me).0;
            if !self.own_to_come(&e).is_empty() {
                // One of its own is still to be laid here.
                return Ok(());
            }
            if self.enclave.newest_lane().is_some_and(|newest| newest > tip) {
                self.start_anew = true;
                return Ok(());
            }
            let made = if e.has_work() { e.make_lane_of_waiting(&mut self.enclave, self.lane_id)? } else { None };
            // What waits may be entered later: when it is this one's turn, or when the money it passes on is settled.
            let soon = e.next_turn().into_iter().chain((e.pending_count() > 0).then(|| self.answers.margin())).min();
            self.look_again = soon.map(|soon| Instant::now() + soon);
            let Some(lane) = made else { return Ok(()) };
            Arc::new(lane)
        };
        #[cfg(test)]
        {
            self.made = Some(Instant::now());
        }
        self.send(&Message::Lane(Box::new(lane.as_ref().clone())));
        // It is proven by its own evidence; its home goes on.
        self.lanes.insert(lane.digest(), Held::new(lane, Some(true)));
        Ok(())
    }

    /// Check the reports of lanes. Everybody does it for itself: what the network accepts of each
    /// platform stands in the state. Those who are drawn for the producer's platform also say so.
    fn judge(&mut self, engine: &RwLock<NodeEngine>) {
        let me = self.me();
        // Lanes whose report is to be checked, all of them side by side.
        let mut evidence: Vec<(Arc<ChainLane>, Option<Hash>, bool)> = Vec::new();
        for lane in self.lanes.values().filter(|h| h.accepted.is_none()).map(|h| h.lane.clone()) {
            // Its own of before a restart may come back from others.
            if lane.producer() == me {
                evidence.push((lane, None, false));
                continue;
            }
            let Some((environment, checkers)) = self.checkers(&read_lock(engine), &lane) else {
                // An enclave that is not known here. If the lane names a checkpoint of the others, the state there tells
                // whether it was accepted, and that is asked when it is calculated from there (`29` §1.8f).
                if !read_lock(engine).is_on_path(lane.head.base, &lane.head.on) {
                    evidence.push((lane, None, false));
                }
                continue;
            };
            evidence.push((lane, Some(environment), checkers.drawn.contains_key(&me)));
        }
        let results: Vec<NodeResult<()>> = {
            let e = read_lock(engine);
            let e = &*e;
            let check = |(lane, environment, _): &(Arc<ChainLane>, Option<Hash>, bool)| {
                e.check_evidence_there(lane)?;
                let Some(environment) = environment else { return Ok(()) };
                let shown = lane.lane.attestation.tee_evidence.as_ref().and_then(|evidence| e.environment_in(evidence));
                (shown == Some(*environment)).then_some(()).ok_or_else(|| trouble("it ran in another environment than its enclave's key"))
            };
            evidence.par_iter().map(check).collect()
        };
        for ((lane, _, mine), holds) in evidence.into_iter().zip(results) {
            let digest = lane.digest();
            if let Err(error) = &holds {
                tracing::warn!(validator = %hex::encode(lane.producer()), %error, "refused a lane's TEE evidence");
            }
            // A second lane for one number is not approved, but its evidence may hold. If the
            // established checkpoint takes that one, it counts.
            let holds = holds.is_ok();
            if mine {
                let (producer, number) = (lane.producer(), lane.head.number);
                let (accepted, signature) = self.enclave.judge_lane(&producer, number, &digest, holds);
                let enclave = self.enclave.lane_key();
                let verdict = Verdict { producer, number, lane: digest, accepted, checker: me, enclave, signature };
                self.verdicts.entry(digest).or_default().insert(me, verdict.clone());
                self.send(&Message::Verdict(verdict));
            }
            self.set_accepted(&digest, holds);
        }
    }

    fn set_accepted(&mut self, digest: &Hash, accepted: bool) {
        if let Some(held) = self.lanes.get_mut(digest) {
            held.accepted = Some(accepted);
        }
        self.something_is_new();
    }

    /// Apply every accepted lane whose turn it is.
    fn apply_lanes(&mut self, engine: &RwLock<NodeEngine>) {
        let mut waiting: Vec<Arc<ChainLane>> = self.lanes.values().filter(|h| h.accepted == Some(true) && h.same != Some(false)).map(|h| h.lane.clone()).collect();
        #[cfg(test)]
        waiting.retain(|lane| !self.looks_away.contains(&lane.producer()));
        waiting.sort_by_key(|lane| (lane.head.number, lane.producer()));
        let mut e = write_lock(engine);
        self.take_up_again(&mut e);
        let (me, own) = (self.me(), self.own_to_come(&e));
        waiting.retain(|lane| lane.producer() != me || own.contains(&lane.digest()));
        let state = |e: &NodeEngine| (e.newest_block().0, e.lanes_ahead().len());
        let now = state(&e);
        waiting.retain(|lane| self.lanes.get(&lane.digest()).is_none_or(|held| held.misfit != Some(now)));
        let (mut misfits, mut told, mut places, mut later) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let height = e.height();
        for lane in &waiting {
            let late = self.lanes.get(&lane.digest()).filter(|held| held.late.is_none()).map(|held| self.is_out_of_step(&e, held).then_some(height));
            if let Some(held) = self.lanes.get_mut(&lane.digest()).filter(|_| late.is_some()) {
                held.late = late;
            }
        }
        // What is not in step comes in with the next checkpoint. It is calculated all the same, and its home is told.
        let known: Vec<Arc<ChainLane>> = self.lanes.values().filter(|held| held.accepted == Some(true)).map(|held| held.lane.clone()).collect();
        waiting.retain(|lane| {
            let held = self.lanes.get(&lane.digest());
            let is_late = held.is_some_and(|held| held.late == Some(Some(height))) && !self.somebody_in_step_has(lane);
            if is_late && held.is_some_and(|held| held.same.is_none()) {
                let same = e.calculate_only(lane, &known);
                if same == Some(true) {
                    e.comes_in_later(lane);
                }
                if same.is_none() && !e.has_bookmark((lane.head.base, lane.head.on)) {
                    // It names a bookmark that is not here. The sooner it is asked for, the sooner it comes in.
                    places.push((lane.head.base, lane.head.on));
                }
                told.extend(same.map(|same| (lane.clone(), same)));
            }
            !is_late
        });
        let mut wanted = BTreeSet::new();
        let working = self.enclave.lane_key();
        loop {
            let before = waiting.len();
            wanted.clear();
            waiting.retain(|lane| match e.take_in(lane, false) {
                Ok(()) => {
                    told.push((lane.clone(), true));
                    false
                }
                Err(LaneTrouble::Old) => false,
                Err(LaneTrouble::Needs(producer, number)) => {
                    wanted.insert((producer, number));
                    true
                }
                Err(LaneTrouble::False(error)) => {
                    tracing::error!(validator = %hex::encode(lane.producer()), %error, "a lane is false: its own calculation gives something else");
                    told.push((lane.clone(), false));
                    false
                }
                // From the enclave this node works with now: true, and laid here once a checkpoint has taken in its key
                // (`29` §1.0, point 8).
                Err(LaneTrouble::Key(_)) if lane.head.lane_key == working => false,
                // It names a checkpoint that is not here. The lane is as good as any, and waits for that alone.
                Err(LaneTrouble::Elsewhere(error)) => {
                    tracing::debug!(validator = %hex::encode(lane.producer()), %error, "a lane cannot be calculated yet");
                    places.push((lane.head.base, lane.head.on));
                    later.push(lane.digest());
                    false
                }
                Err(LaneTrouble::Wrong(error) | LaneTrouble::Key(error)) => {
                    tracing::warn!(validator = %hex::encode(lane.producer()), %error, "a lane does not fit the present state");
                    self.reason = format!("lane {} of {}: {error}", lane.head.number, hex::encode(&lane.producer()[..4]));
                    misfits.push(lane.digest());
                    false
                }
            });
            if waiting.len() == before {
                break;
            }
        }
        if let Err(error) = e.lay_in_order() {
            tracing::error!(%error, "could not lay down what has come in");
        }
        let now = state(&e);
        places.retain(|place| !e.has_bookmark(*place));
        drop(e);
        for place in places {
            // One that is only a little ahead mostly comes by itself.
            self.places.entry(place).or_insert_with(|| (place.0 > height).then(Instant::now));
        }
        for digest in later {
            self.lanes.entry(digest).and_modify(|held| held.misfit = Some(now));
        }
        for digest in misfits {
            // One of its own that does not hold here and that nobody else has: it was never transmitted (`29` §1.8f). What its
            // users had signed is entered again.
            if self.lanes.get(&digest).is_some_and(|held| held.lane.producer() == self.me()) && !self.others_have_calculated(&digest) {
                self.make_anew(digest, &mut write_lock(engine));
                continue;
            }
            self.lanes.entry(digest).and_modify(|held| held.misfit = Some(now));
        }
        for (lane, same) in told {
            let digest = lane.digest();
            if self.lanes.get(&digest).is_none_or(|held| held.same == Some(same)) {
                continue;
            }
            self.lanes.entry(digest).and_modify(|held| held.same = Some(same));
            self.something_is_new();
            self.say_calculated(&lane, same);
            if !same {
                self.drop_out(lane.producer());
                // What its users signed is true all the same, and its versions are not used yet: any other home of the
                // lane takes it up (`29` §1.4a, §1.5, X7).
                let genuine = lane.txs.all.par_iter().filter(|tx| aevor_crypto::agility::verify_transaction(tx)).cloned().collect();
                self.handle(Message::Signed(genuine), engine);
            }
        }
        if self.again {
            let here = |producer: &Hash, number: u64| self.lanes.values().any(|h| h.lane.producer() == *producer && h.lane.head.number == number);
            for (producer, number) in wanted {
                if !here(&producer, number) {
                    self.send(&Message::WantLane(producer, number));
                }
            }
        }
    }

    /// Whether another lane names this one that is in step itself. Then its home had this one in time, and only the way here
    /// was long: whoever takes in the one takes in the other (`29` §1.4a, U6, U7).
    fn somebody_in_step_has(&self, lane: &ChainLane) -> bool {
        let producer = lane.producer();
        let names_it = |held: &Held| held.late == Some(None) && held.accepted == Some(true) && held.same != Some(false) && held.lane.head.has_seen(&producer) >= lane.head.number;
        self.lanes.values().any(names_it)
    }

    /// Whether a lane that has come here is out of step (`29` §1.4a, U7; `35` A49, 3): it does not name what has been
    /// here for longer than its home can have needed to get it, and this to get here. Its home had it and hides that, or
    /// what it says comes too late. Either way nothing is taken from anybody: it comes in with the next checkpoint.
    fn is_out_of_step(&self, e: &NodeEngine, held: &Held) -> bool {
        let (lane, producer) = (&held.lane, held.lane.producer());
        let margin = self.answers.margin() * 2;
        if producer == self.me() {
            return false;
        }
        let long_here = |came: Instant| held.came.saturating_duration_since(came) > margin;
        // It builds on a checkpoint after which another one came long ago.
        if lane.head.base < e.height() && long_here(self.started) {
            return true;
        }
        let unknown_to_it = |other: &Arc<ChainLane>| {
            let who = other.producer();
            who != producer && other.head.number > lane.head.has_seen(&who) && self.lanes.get(&other.digest()).is_some_and(|held| long_here(held.came))
        };
        e.lanes_ahead().iter().any(unknown_to_it)
    }

    /// When to look around next if nothing arrives until then: at the next moment at which
    /// something is due.
    #[must_use]
    pub fn next_look(&self) -> Duration {
        if self.moved.get() {
            return Duration::ZERO;
        }
        let (step, since) = (self.step(), self.started.elapsed());
        // The end of the way from the line, and when those who have crossed count as silent.
        let height = self.present_height();
        let crossed = self.crossings.range((height, [0; 32])..=(height, [255; 32])).map(|(_, (_, at))| at.elapsed());
        let turns = crossed.flat_map(|ago| [self.way(), self.way() + step].map(|wait| since + wait.saturating_sub(ago))).chain([self.pause(), self.pause() + step]).collect::<Vec<_>>();
        let repeat = self.repeated.map_or(Duration::ZERO, |when| {
            let pause = step * 2 * (1 << self.repeats.min(16));
            since + pause.saturating_sub(when.elapsed())
        });
        let idle = self.timing.idle_interval;
        let look_again = self.look_again.map(|at| since + at.saturating_duration_since(Instant::now()));
        let hears = self.looks_whether_it_hears().map(|pause| since + pause);
        let due = turns.into_iter().chain([repeat, idle, idle.max(step) * 2]).chain(look_again).chain(hears).filter(|at| *at > since).min();
        // Never busier than its own work, however fast the others answer.
        due.map_or(idle, |at| at - since).max(self.answers.own_work)
    }

    /// How long to wait for whoever is due.
    fn step(&self) -> Duration {
        self.answers.patience()
    }

    /// Note how long it took until enough had answered what this validator did.
    fn note_answers(&mut self) {
        let Some((lowest, _)) = self.unanswered.first().copied() else { return };
        let mut there: BTreeSet<&Hash> = BTreeSet::new();
        // From the newest height down, until enough have confirmed one from there on.
        let answered = self.confirmations.range((lowest, [0; 32])..).rev().find(|(_, by)| {
            let before = there.len();
            there.extend(by.keys());
            there.len() > before && self.lists.iter().all(|list| enough(list.iter().map(|(key, weight)| (*key, *weight)), |key| there.contains(key)))
        });
        let Some(up_to) = answered.map(|((height, _), _)| *height) else { return };
        // One answer is one measurement, as in TCP: of the newest it is for. Those before it waited longer
        // because nobody was there, not because the way is longer.
        let newest = self.unanswered.extract_if(.., |(height, _)| *height <= up_to).last();
        // Whoever is far behind does not hear the others as they speak, but only what it asks them for, and
        // who comes after it from far back answers what is long past. Neither is a measure for the way.
        let present = self.present_height();
        if let Some((_, at)) = newest.filter(|(height, _)| self.seen_height <= present + WINDOW && height + WINDOW >= present) {
            let silent = at.elapsed() >= self.answers.patience();
            self.answers.note(at.elapsed());
            if silent {
                // One silence counts once, however many were on their way in it.
                self.unanswered.clear();
            }
        }
    }

    fn pause(&self) -> Duration {
        #[cfg(test)]
        return self.timing.pause;
        #[cfg(not(test))]
        Duration::ZERO
    }

    /// How long the way is from the candidate line to the checkpoint: twice as long as a preview
    /// needs to all others (`29` §1.8c). An answer goes there and back, so it is as long as one.
    fn way(&self) -> Duration {
        if self.answers.known { self.answers.usual } else { self.answers.usual / 4 }
    }

    /// The value that picks one of those who crossed the line of `height` together: fixed some
    /// checkpoints before, the same for everybody. `None`: it is not fixed yet, or no longer known.
    /// (☐ With R-142 it comes from all enclaves together. Until then whoever made that block could have
    /// tried; there is nothing to be won by being picked.)
    fn pick_by(&self, engine: &NodeEngine, height: u64) -> Option<Hash> {
        match height.checked_sub(FIXED_BEFORE) {
            Some(fixed) if fixed > 0 => engine.block_hash_at_height(fixed).map(|hash| hash.0),
            _ => Some(engine.genesis_hash().0),
        }
    }

    /// Who is picked if these cross together.
    #[cfg(test)]
    fn picked(&self, engine: &NodeEngine, height: u64, crossed: impl IntoIterator<Item = Hash>) -> Option<Hash> {
        self.pick_by(engine, height)?;
        crossed.into_iter().min_by_key(|who| self.place(engine, height, who))
    }

    /// Where this validator stands head to head at `height`: the lowest is picked.
    fn place(&self, engine: &NodeEngine, height: u64, who: &Hash) -> Hash {
        Self::place_by(&self.pick_by(engine, height).unwrap_or_default(), height, who)
    }

    /// Those who have come to the line of the present height on this very state, in the order in which they
    /// stand there: *the trail*. Each has said behind whom it fell in, so everybody who has heard of the same
    /// ones has the same order, whatever its clock says. Whoever came together, before they could hear of
    /// each other, stands in the order of a value fixed long before. Whoever has another state is not in it, and
    /// neither is whoever has been dropped at this checkpoint, whatever it sends.
    fn trail(&self, engine: &NodeEngine) -> Vec<Hash> {
        let height = self.present_height();
        let here = self.crossings.range((height, [0; 32])..=(height, [255; 32])).map(|(_, (c, _))| c);
        let mut trail: Vec<_> = here
            .filter(|c| c.base == self.base && self.is_in(engine, &c.who))
            .map(|c| (c.behind.len(), self.place(engine, height, &c.who), c.who))
            .collect();
        trail.sort_unstable();
        trail.into_iter().map(|(_, _, who)| who).collect()
    }

    /// The candidate for the checkpoint of the present height, as far as this node knows: the fastest,
    /// which is the first in the trail (`29` §1.8c). Nobody is chosen, and nobody is followed: what it
    /// establishes counts here only if this node's own calculation gives the same. It is dropped at any
    /// time, as soon as something of it proves false, and passed when it has fallen silent: then the next in the
    /// trail is there already.
    fn candidate(&self, engine: &NodeEngine) -> Option<Hash> {
        let height = self.present_height();
        if let Some(id) = self.in_line(engine).first() {
            return Some(self.checkpoints[&(height, *id)].proposer);
        }
        let false_one = |who: &Hash| self.checkpoints.range((height, [0; 32])..=(height, [255; 32])).any(|(_, c)| c.proposer == *who && c.base == self.base);
        let first = self.crossings.range((height, [0; 32])..=(height, [255; 32])).filter(|(_, (c, _))| c.base == self.base).map(|(_, (_, at))| *at).min()?;
        // Each has the time for the way, and for an answer besides, once those before it are passed.
        let true_ones = self.trail(engine).into_iter().filter(|who| !false_one(who));
        true_ones.zip(1u32..).find(|(_, n)| first.elapsed() <= self.way() + self.step() * *n).map(|(who, _)| who)
    }

    /// Come to the line: tell the others, and fall in behind those who are there.
    fn come_to_the_line(&mut self, engine: &RwLock<NodeEngine>) {
        let (height, who) = (self.present_height(), self.me());
        let behind = self.trail(&read_lock(engine));
        let mut crossing = Crossing { height, base: self.base, who, behind, signature: Vec::new() };
        crossing.signature = self.keys.sign(&crossing.bytes()).0 .0.to_vec();
        self.send(&Message::Crossing(crossing.clone()));
        self.crossings.insert((height, who), (crossing, Instant::now()));
    }

    /// Cross the candidate line if this validator is ready and nobody has before it, and establish the
    /// checkpoint if it is the candidate.
    fn propose(&mut self, engine: &RwLock<NodeEngine>) {
        let height = self.present(engine);
        let me = self.me();
        // Whoever was not there establishes nothing before it has come in: it would be none (`29` §1.8f). And one whose
        // environment is not approved any more only follows (§1.7b, E5).
        if self.holds_back || !self.is_in(&read_lock(engine), &me) || !read_lock(engine).enclave_counts(&self.enclave.lane_key()) {
            return;
        }
        // It signs one for each height. If it had got further by itself it does not come to the line before that height
        // either, unless nobody else goes on.
        let has_signed = self.journal.confirmed.is_some_and(|(newest, _)| newest >= height);
        if has_signed && self.started.elapsed() <= self.pause() + self.way() + self.step() * 4 {
            return;
        }
        // Somebody has established one: nobody overtakes it (`29` §1.8c, point 3).
        // One that does not come to hold here, because something of it cannot be had, is passed like a
        // silent candidate.
        // If the others are further on, there is one for this height that has only not come here yet.
        let going_on = self.seen_going_on.is_some_and(|when| when.elapsed() <= self.way() + self.step());
        let there = self.is_established(&read_lock(engine)) || self.seen_height > height && going_on;
        if self.started.elapsed() < self.pause() || there && self.started.elapsed() <= self.pause() + self.way() + self.step() {
            return;
        }
        let candidate = if there { None } else { self.candidate(&read_lock(engine)) };
        let crossed = self.crossings.get(&(height, me)).filter(|(c, _)| c.base == self.base).map(|(_, at)| *at);
        // Somebody else was faster: it falls in behind, watches it against its own calculation, and goes on
        // with its own lanes meanwhile.
        if candidate.is_some_and(|who| who != me) {
            if crossed.is_none() {
                self.come_to_the_line(engine);
            }
            return;
        }
        if crossed.is_some_and(|at| at.elapsed() < self.way()) {
            return;
        }
        let before = self.confirmations_before();
        let back: Vec<Return> = {
            let e = read_lock(engine);
            self.back.values().filter(|back| e.away_since(&back.who) == Some(back.since)).cloned().collect()
        };
        // On a list of one there is nobody else to share with.
        let has_others = self.weights.keys().any(|v| *v != me);
        let (lanes, keys, changes) = {
            let e = read_lock(engine);
            // Its own go in once somebody else has them and has calculated them, each after those before it.
            // What it has shared with nobody was never transmitted, and no checkpoint names it (`29` §1.4,
            // D41; owner, 2026-12-28). Nothing waits for that: all else goes on.
            let mut waits = false;
            let looked_at = |lane: &Arc<ChainLane>| {
                waits |= lane.producer() == me && has_others && !self.others_have_calculated(&lane.digest());
                lane.producer() != me || !waits
            };
            let mut ahead = e.lanes_ahead().to_vec();
            ahead.retain(looked_at);
            // As many of each as others keep of it. What is left goes into the next one.
            let mut each: BTreeMap<Hash, u64> = BTreeMap::new();
            ahead.retain(|lane| {
                let count = each.entry(lane.producer()).or_default();
                *count += 1;
                *count <= SHARE_OF_LANES
            });
            // And nothing without what it names. They lie here each after what it names.
            let mut up_to: BTreeMap<Hash, u64> = BTreeMap::new();
            ahead.retain(|lane| {
                let there = |who: &Hash| up_to.get(who).copied().unwrap_or_else(|| e.covered_tip(who).0);
                let whole = there(&lane.producer()) + 1 == lane.head.number && lane.head.names.iter().all(|(who, number, _)| *number <= there(who));
                if whole {
                    up_to.insert(lane.producer(), lane.head.number);
                }
                whole
            });
            let lanes: Vec<(Hash, Hash)> = ahead.iter().map(|lane| (lane.producer(), lane.digest())).collect();
            let new = self.announced.iter().filter(|(v, (key, _))| self.weights.contains_key(*v) && e.accepted_lane_key(v) != Some(*key) && !e.lane_key_is_closing(v));
            let closing = self.validators.iter().any(|v| e.lane_key_is_closing(v));
            (lanes, new.map(|(_, (_, answer))| answer.clone()).collect::<Vec<_>>(), closing || e.seats().next.is_some() || self.lists.len() > 1)
        };
        // What an open checkpoint covers is settled with those that follow. It does not wait
        // for the pause of a quiet network.
        // Nor does what is out of step and comes in with the next one.
        let comes_in_next = self.lanes.values().any(|held| held.late == Some(Some(height)));
        let unfinished = comes_in_next || self.open.iter().any(|taken| taken.checkpoint.lanes().next().is_some());
        if lanes.is_empty() && keys.is_empty() && back.is_empty() && !changes && !unfinished && self.started.elapsed() < self.timing.idle_interval {
            return;
        }
        // Ready. If nobody else can be there, there is nobody to run into.
        if crossed.is_none() {
            self.come_to_the_line(engine);
            if self.weights.len() > 1 {
                return;
            }
        }
        let mut round: Round = lanes;
        round.extend(keys.iter().filter_map(new_key).map(|(validator, key)| (validator, key_mark(&key))));
        round.extend(back.iter().map(|back| (back.who, back_mark(back.since))));
        let with: BTreeSet<Hash> = round.iter().map(|(v, _)| *v).collect();
        // Whoever is off the true path is out for this one (`29` §1.8, rule 4).
        let there = self.heard.iter().chain([&me]).filter(|v| self.weights.contains_key(*v) && !self.out.contains(*v) && !with.contains(*v));
        round.extend(there.collect::<BTreeSet<_>>().into_iter().map(|v| (*v, WITHOUT_LANE)));
        if let Some(before) = &before {
            round.push(([0; 32], NAMES_ENOUGH));
            round.push(time_mark(self.time_after(before)));
        }
        round.push(established_by(&me));
        round.push(stands_on(&self.base.before));
        if self.only_once {
            round.push(([0; 32], ONLY_ONCE));
        }
        round.sort_unstable();
        round.dedup();
        let before = before.unwrap_or_default();
        let mut checkpoint = Checkpoint { height, base: self.base, round, keys, back, before, proposer: me, enclave: self.enclave.lane_key(), proof: Vec::new() };
        let id = checkpoint.id();
        let Ok(proof) = self.enclave.sign_checkpoint(height, &id) else {
            // It has published another one for this height, on a state that is no longer this node's. If
            // nobody else goes on either, another enclave has to.
            if self.started.elapsed() > self.step() * 4 {
                self.start_anew = true;
            }
            return;
        };
        checkpoint.proof = proof;
        self.send(&Message::Checkpoint(Box::new(checkpoint.clone())));
        self.checkpoints.insert((height, id), checkpoint);
        self.something_is_new();
    }

    /// Whether all it covers is applied here. Asks for what is missing. If a validator signed
    /// two lanes for one number and the checkpoint took the other one, so does this node.
    fn have_all(&mut self, checkpoint: &Checkpoint, engine: &RwLock<NodeEngine>) -> bool {
        let ahead: BTreeSet<Hash> = read_lock(engine).lanes_ahead().iter().map(|lane| lane.digest()).collect();
        let missing: Vec<Hash> = checkpoint.lanes().filter(|digest| !ahead.contains(*digest)).copied().collect();
        if !missing.is_empty() && missing.iter().all(|digest| self.lanes.get(digest).is_some_and(|held| held.accepted == Some(true))) {
            let wanted: Vec<Arc<ChainLane>> = checkpoint.lanes().filter_map(|digest| self.lanes.get(digest)).map(|h| h.lane.clone()).collect();
            let mut e = write_lock(engine);
            let before = e.back_to_checkpoint();
            let ordered = e.in_order(&wanted, &IN_THE_PREVIEW);
            let fits = ordered.is_some_and(|ordered| ordered.iter().all(|lane| e.take_in(lane, false).is_ok())) && e.lay_in_order().is_ok();
            if !fits {
                e.back_to_checkpoint();
            }
            self.on_top(&mut e, before);
            return fits;
        }
        let mut all = true;
        for digest in checkpoint.lanes() {
            if !ahead.contains(digest) {
                all = false;
                if !self.lanes.contains_key(digest) {
                    self.want(*digest);
                }
            }
        }
        all
    }

    /// Confirm an established checkpoint, once it holds against this node's own calculation.
    /// One for each height.
    fn confirm(&mut self, engine: &RwLock<NodeEngine>) -> NodeResult<()> {
        let height = self.present(engine);
        if self.holds_back || !self.is_asked() || self.journal.confirmed.is_some_and(|(newest, _)| newest >= height) {
            return Ok(());
        }
        let mut choice = None;
        // Read first and let go: whoever wants to write meanwhile would otherwise hold up both.
        let line = self.in_line(&read_lock(engine));
        for id in line {
            let checkpoint = self.checkpoints[&(height, id)].clone();
            if self.right_about_the_one_before(&checkpoint)
                && self.may_confirm(&checkpoint)
                && self.have_all(&checkpoint, engine)
            {
                choice = Some((id, checkpoint.names_enough()));
                break;
            }
        }
        let Some((id, names_enough)) = choice else { return Ok(()) };
        let (time, signature) = self.enclave.sign_time(height, &id);
        let clock = Reading { time, enclave: self.enclave.lane_key(), signature };
        let mut confirmation = Confirmation {
            clock,
            height,
            id,
            names_enough,
            voter: self.me(),
            signature: self.keys.sign(&vote_bytes(height, u32::from(names_enough), 1, Some(id))).0 .0.to_vec(),
            above: self.open.iter().map(|taken| (taken.checkpoint.height, taken.id)).collect(),
            above_signature: Vec::new(),
        };
        confirmation.above_signature = self.keys.sign(&confirmation.above_bytes()).0 .0.to_vec();
        // On disk before it leaves: that it confirmed this one, so that a restart cannot sign
        // another; and before that the checkpoint itself. If all validators restart at once,
        // nobody else has it, and without it none of them could ever go on.
        self.keep_open(&self.checkpoints[&(height, id)].clone(), &confirmation)?;
        self.journal.confirmed = Some((height, id));
        if let Some(parent) = self.parent().filter(|parent| names_enough && parent.checkpoint.moves_only_once()) {
            self.journal.locked = Some((parent.checkpoint.height, parent.id));
        }
        self.save()?;
        self.send(&Message::Confirmation(confirmation.clone()));
        self.unanswered.push((height, Instant::now()));
        self.confirmations.entry((height, id)).or_default().insert(confirmation.voter, confirmation);
        self.something_is_new();
        Ok(())
    }

    /// Put on disk what is not there yet of the checkpoints this node stands on, and `newest`
    /// with its own confirmation.
    fn keep_open(&mut self, newest: &Checkpoint, own: &Confirmation) -> NodeResult<()> {
        let Some(dir) = &self.dir else { return Ok(()) };
        for checkpoint in self.open.iter().map(|taken| &taken.checkpoint).chain([newest]) {
            let place = (checkpoint.height, checkpoint.id());
            if self.kept.contains(&place) {
                continue;
            }
            let mut decision = self.decision(checkpoint).ok_or_else(|| trouble("a lane of an open checkpoint is gone"))?;
            if place.1 == own.id {
                decision.confirmations.push(own.clone());
            }
            let bytes = bincode::serialize(&decision).map_err(|e| trouble(e.to_string()))?;
            let name = format!("{KEPT}{:020}-{}.bin", place.0, hex::encode(&place.1[..8]));
            aevor_storage::history::replace(&dir.join(name), &[&sha(&[&bytes])[..], &bytes].concat())
                .map_err(|e| trouble(format!("cannot keep an open checkpoint: {e}")))?;
            self.kept.insert(place);
        }
        Ok(())
    }

    /// After a restart: the checkpoints this validator stood on that were still open. They are
    /// its own, so nothing in them is asked again but whether the files are whole.
    fn remember_open(&mut self, engine: &RwLock<NodeEngine>) -> NodeResult<()> {
        let Some(dir) = self.dir.clone() else { return Ok(()) };
        let present = self.present(engine);
        let unreadable = |e: std::io::Error| trouble(format!("cannot read an open checkpoint: {e}"));
        for file in kept_files(&dir).map_err(unreadable)? {
            let bytes = std::fs::read(&file).map_err(unreadable)?;
            let whole = bytes.split_first_chunk::<32>().filter(|(hash, rest)| **hash == sha(&[rest]));
            let decision = whole.and_then(|(_, rest)| bincode::deserialize::<Decision>(rest).ok());
            let decision = decision.ok_or_else(|| trouble(format!("{} is damaged; restore it", file.display())))?;
            let (height, id) = (decision.checkpoint.height, decision.checkpoint.id());
            if height < present {
                let _ = std::fs::remove_file(&file);
                continue;
            }
            // Its own word, from its own disk.
            self.kept_up_to = self.kept_up_to.max(height);
            self.look_how_far_they_are();
            for key in &decision.checkpoint.keys {
                self.take_key(key.clone(), false, engine);
            }
            let ways = decision.ways;
            for lane in decision.lanes {
                let held = Held::new(Arc::new(lane), Some(true));
                self.lanes.insert(held.lane.digest(), held);
            }
            self.take_ways(ways, engine);
            for confirmation in decision.confirmations {
                self.confirmations.entry((height, id)).or_default().insert(confirmation.voter, confirmation);
            }
            self.checkpoints.insert((height, id), decision.checkpoint);
            self.kept.insert((height, id));
        }
        self.something_is_new();
        Ok(())
    }

    /// Those up to `last` are in the state on disk.
    fn forget_kept(&mut self, last: Option<u64>) {
        let (Some(dir), Some(last)) = (&self.dir, last) else { return };
        self.kept.retain(|(height, id)| {
            let needed = *height > last;
            if !needed {
                let _ = std::fs::remove_file(dir.join(format!("{KEPT}{height:020}-{}.bin", hex::encode(&id[..8]))));
            }
            needed
        });
    }

    fn save(&self) -> NodeResult<()> {
        let Some(dir) = &self.dir else { return Ok(()) };
        let bytes = bincode::serialize(&self.journal).map_err(|e| trouble(e.to_string()))?;
        aevor_storage::history::replace(&dir.join(JOURNAL), &bytes).map_err(|e| trouble(format!("cannot save the journal of confirmations: {e}")))
    }

    /// Whether this validator can stand by a checkpoint on the present state without helping a
    /// second list come to count (`29` §1.8, rule 2): the last one with something of the
    /// kind that it has seen followed by more than half is below it, or something later is.
    fn may_confirm(&self, checkpoint: &Checkpoint) -> bool {
        let Some((locked, id)) = self.journal.locked else { return true };
        let lowest = checkpoint.height - self.open.len() as u64;
        locked < lowest
            || self.open.iter().any(|taken| taken.id == id)
            || self.open.iter().map(|taken| &taken.checkpoint).chain([checkpoint]).any(|c| c.names_enough() && c.height > locked + 1)
    }

    /// Who stands by a checkpoint: with a confirmation of it, or of one that builds on it.
    fn stand_by(&self, height: u64, id: &Hash) -> BTreeSet<Hash> {
        let all = self.confirmations.range((height, [0; 32])..).flat_map(|((_, other), by)| by.values().map(move |c| (other, c)));
        all.filter(|(other, c)| *other == id || c.above.contains(&(height, *id))).map(|(_, c)| c.voter).collect()
    }

    /// At how many of the open checkpoints everybody on the list has come in. From there nobody has to step back any more,
    /// so they need not be kept in memory. Nothing waits for it: whoever does not show itself leaves the list (`29`
    /// §1.8, rule 4).
    fn known_to_all(&self) -> usize {
        let place = |who: &Hash| {
            let stands_by = |n: usize| {
                let here = (self.open[n].checkpoint.height, self.open[n].id);
                self.confirmations.get(&here).is_some_and(|by| by.contains_key(who))
            };
            (0..self.open.len()).rev().find(|n| stands_by(*n)).map_or(0, |n| n + 1)
        };
        let everybody = self.lists.iter().chain(self.open.iter().flat_map(|taken| &taken.lists)).flat_map(BTreeMap::keys);
        let everybody: BTreeSet<&Hash> = everybody.collect();
        // The newest stays open: the next one names what it needs of it.
        everybody.into_iter().map(place).min().unwrap_or(0).min(self.open.len().saturating_sub(1))
    }

    /// How many of the open checkpoints hold a new list that counts: more than half have
    /// followed it, and more than half the next one that names them (`29` §1.8, rule 2).
    fn moved_for_good(&self) -> usize {
        let counts = |pair: &[Taken]| {
            let next = &pair[1];
            pair[0].checkpoint.moves_only_once() && next.checkpoint.names_enough() && self.has_enough(next.checkpoint.height, &next.id, &next.lists)
        };
        self.open.windows(2).rposition(counts).map_or(0, |n| n + 1)
    }

    /// Give clients the confirmations there are, for those who want to go by how many have followed
    /// (`29` §1.10). Nothing in the network depends on it.
    fn tell_clients(&mut self, engine: &RwLock<NodeEngine>) {
        let enough = |taken: &&Taken| {
            let height = taken.checkpoint.height;
            taken.checkpoint.names_enough() && !self.told_clients.contains(&height) && self.has_enough(height, &taken.id, &taken.lists)
        };
        let new: Vec<(u64, Hash)> = self.open.iter().filter(enough).map(|taken| (taken.checkpoint.height, taken.id)).collect();
        for (height, id) in new {
            let by = self.confirmations.get(&(height, id)).into_iter().flat_map(BTreeMap::values);
            let signatures = by.map(|c| (c.voter, c.signature.clone())).collect();
            write_lock(engine).confirmed_by(height, signatures);
            self.told_clients.insert(height);
        }
    }

    /// Tell the engine who has each lane, for the sender to see (`29` §1.4, §1.10, D41): whoever says that it has
    /// calculated it, and whoever has confirmed a checkpoint that covers it, since that takes the same.
    /// Nothing in the network depends on it.
    fn say_who_has_what(&mut self, engine: &RwLock<NodeEngine>) {
        if !std::mem::take(&mut self.somebody_has) {
            return;
        }
        let with = |(lane, by): (&Hash, &BTreeMap<Hash, Calculated>)| {
            let has: BTreeSet<Hash> = by.values().filter(|c| c.same && c.by != c.producer).map(|c| c.by).collect();
            (*lane, has)
        };
        let mut has: Vec<(Hash, BTreeSet<Hash>)> = self.calculated.iter().map(with).collect();
        // A confirmation covers every checkpoint before it.
        let mut confirmed: BTreeSet<Hash> = BTreeSet::new();
        for taken in self.open.iter().rev() {
            confirmed.extend(self.confirmations.get(&(taken.checkpoint.height, taken.id)).into_iter().flat_map(BTreeMap::keys));
            let lanes = taken.checkpoint.round.iter().filter(|(_, lane)| self.lanes.contains_key(lane));
            has.extend(lanes.map(|(maker, lane)| (*lane, confirmed.iter().filter(|who| *who != maker).copied().collect())));
        }
        write_lock(engine).others_have(has);
    }

    /// Ask for a lane, and again only when an answer would have come.
    fn want(&mut self, digest: Hash) {
        let step = self.step();
        if self.wanted.get(&digest).is_none_or(|when| when.elapsed() >= step) {
            self.wanted.insert(digest, Instant::now());
            self.send(&Message::WantLaneCalled(digest));
        }
    }

    fn want_lanes_of(&mut self, checkpoint: &Checkpoint) {
        let missing: Vec<Hash> = checkpoint.lanes().filter(|digest| !self.lanes.contains_key(*digest)).copied().collect();
        missing.into_iter().for_each(|digest| self.want(digest));
    }

    /// Write for good what everybody has, and go on along the one row (`29` §1.8f): take the next checkpoint, or come in there if
    /// this node was elsewhere. Returns what the newest one did.
    fn go_on(&mut self, engine: &RwLock<NodeEngine>) -> NodeResult<Option<LaneRoundOutcome>> {
        self.tell_clients(engine);
        self.say_who_has_what(engine);
        self.ask_for_the_rest();
        // The last one settled is what clients are answered from if those after it are laid aside. So it is one
        // that they can go by.
        let known = self.known_to_all();
        let told = self.open[..known].iter().rposition(|taken| self.told_clients.contains(&taken.checkpoint.height)).map_or(0, |n| n + 1);
        let nobody_told = read_lock(engine).followed_height().is_none();
        let may_go = if nobody_told { known } else { told };
        let settled = may_go.max(self.moved_for_good());
        if settled > 0 {
            self.settle(engine, settled)?;
        }
        let (own, way) = self.find_the_row(engine);
        if own < self.open.len() {
            if let Some(done) = self.come_in(engine, own, &way)? {
                self.find_the_row(engine);
                return Ok(Some(done));
            }
            if self.holds_back {
                return Ok(None);
            }
            // It hears nobody who is there. So it goes on by itself, as before.
        }
        self.take_next(engine)
    }

    /// Go on with the checkpoint established on the present state, as soon as it is there. Nobody has to
    /// confirm it first (`29` §1.8c). Only with one that holds against this node's own calculation: how
    /// many stand by another says nothing (`29` §1.0a). It neither stops nor rebuilds because others
    /// have something else.
    fn take_next(&mut self, engine: &RwLock<NodeEngine>) -> NodeResult<Option<LaneRoundOutcome>> {
        let height = self.present(engine);
        let line = self.in_line(&read_lock(engine));
        // One that cannot be told here does not hold up another that can.
        for id in line {
            let checkpoint = self.checkpoints[&(height, id)].clone();
            if !self.right_about_the_one_before(&checkpoint) {
                continue;
            }
            let mut e = write_lock(engine);
            if self.take(&mut e, &checkpoint)? {
                return Ok(Some(self.outcome(&e, &checkpoint)));
            }
        }
        Ok(None)
    }

    /// Whether a checkpoint covers a lane that this node knows to be false.
    fn has_a_false_lane(&self, checkpoint: &Checkpoint) -> bool {
        checkpoint.lanes().any(|digest| self.known(digest) == Some(Known::False))
    }

    fn outcome(&self, e: &NodeEngine, checkpoint: &Checkpoint) -> LaneRoundOutcome {
        let lanes = checkpoint.lanes().count();
        LaneRoundOutcome {
            ordered_lanes: Vec::new(),
            state_root: aevor_core::storage::MerkleRoot(e.checkpoint_root()),
            lanes_applied: lanes,
            objects_applied: checkpoint.lanes().filter_map(|d| self.lanes.get(d)).map(|h| h.lane.lane.delta.objects.len()).sum(),
        }
    }

    /// It is none for this node, however many have confirmed it. Whoever established it is off the true path.
    fn is_false(&mut self, checkpoint: &Checkpoint) {
        self.bad.insert(checkpoint.id(), checkpoint.height);
        if checkpoint.height == self.present_height() {
            self.drop_out(checkpoint.proposer);
        }
        self.something_is_new();
    }

    /// Apply a checkpoint on the present state, and put the other lanes back on top.
    /// `false`: it does not hold.
    fn take(&mut self, e: &mut NodeEngine, checkpoint: &Checkpoint) -> NodeResult<bool> {
        let Some(mut decision) = self.decision(checkpoint) else { return Ok(false) };
        decision.lists.clone_from(&self.lists);
        let lanes: Vec<Arc<ChainLane>> = checkpoint.lanes().filter_map(|digest| self.lanes.get(digest)).map(|h| h.lane.clone()).collect();
        let new = |answer: &ServiceAnswer| {
            let (validator, key) = new_key(answer)?;
            Some(NewKey { validator, key, runs: e.runs_in(&answer.evidence)? })
        };
        let keys = checkpoint.keys.iter().map(new).collect::<Option<Vec<NewKey>>>();
        let Some(keys) = keys.filter(|_| row::could_establish(e, checkpoint, &self.weights) && row::are_away(e, checkpoint)) else {
            self.is_false(checkpoint);
            return Ok(false);
        };
        let root = SignedRoot {
            height: checkpoint.height,
            round: u32::from(checkpoint.names_enough()),
            state_root: Hash256(checkpoint.base.state_root),
            block_hash: Hash256(checkpoint.base.block),
            lanes: Hash256(round_lanes_hash(&checkpoint.round)),
            signatures: decision.confirmations.iter().map(|c| (c.voter, c.signature.clone())).collect(),
        };
        let bytes = bincode::serialize(&decision).map_err(|e| trouble(e.to_string()))?;
        // Where this node cannot tell itself, it goes by others who have calculated: whoever has
        // said so, and whoever stands by the checkpoint or one above it, but for the producer.
        let id = checkpoint.id();
        let stand_by = self.stand_by(checkpoint.height, &id);
        let me = self.me();
        let looked_at = |lane: &&Arc<ChainLane>| {
            self.others_have_calculated(&lane.digest()) || stand_by.iter().any(|by| *by != me && *by != lane.producer())
        };
        let vouched: Vec<Hash> = lanes.iter().filter(looked_at).map(|lane| lane.digest()).collect();
        e.others_have_calculated(vouched);
        let ahead = e.back_to_checkpoint();
        let applied = e.open_checkpoint(&lanes, &keys, &checkpoint.round, &bytes, root);
        if let Err(error) = applied {
            tracing::warn!(height = checkpoint.height, %error, "a checkpoint does not apply");
            if e.could_not_tell() {
                let not_here = lanes.iter().map(|lane| (lane.head.base, lane.head.on)).filter(|place| !e.has_bookmark(*place));
                not_here.for_each(|place| {
                    self.places.entry(place).or_default();
                });
            } else {
                self.is_false(checkpoint);
            }
            self.reason = format!("checkpoint {}: {error}", checkpoint.height);
            self.on_top(e, ahead);
            return Ok(false);
        }
        self.bookmarks.insert((e.height(), e.newest_block().0), id);
        self.moved.set(true);
        self.open.push(Taken { checkpoint: checkpoint.clone(), id, lists: self.lists.clone() });
        #[cfg(test)]
        self.was_established_by.insert(checkpoint.height, checkpoint.proposer);
        #[cfg(test)]
        tests::same_result(id, e);
        self.begin_height(e)?;
        self.on_top(e, ahead);
        self.forget(e);
        Ok(true)
    }

    /// Its own lanes that follow the newest one here, one after the other: true, and still to be laid here (`29` §1.0,
    /// point 8).
    fn own_to_come(&self, e: &NodeEngine) -> Vec<Hash> {
        let me = self.me();
        let (mut number, mut newest) = e.lane_tip(&me);
        let own: Vec<(&Hash, &Held)> = self.lanes.iter().filter(|(digest, held)| held.lane.producer() == me && held.lane.head.number > number && !self.laid_aside.contains(*digest)).collect();
        let mut line = Vec::new();
        // Of two that follow the same one, that of the enclave it works with now.
        let working = self.enclave.lane_key();
        let next = |number: u64, newest: Hash| {
            let after = own.iter().filter(|(_, held)| held.lane.head.number == number + 1 && held.lane.head.previous == newest);
            after.max_by_key(|(digest, held)| (held.lane.head.lane_key == working, **digest)).map(|(digest, _)| **digest)
        };
        while let Some(digest) = next(number, newest) {
            line.push(digest);
            (number, newest) = (number + 1, digest);
        }
        line
    }

    /// Own lanes that do not follow here any more, because another one of the same number was woven in: what its users had
    /// signed is as good as before, and is entered again unless it has been carried out (`29` §1.4a, U8).
    fn take_up_again(&mut self, e: &mut NodeEngine) {
        let me = self.me();
        let mut here: BTreeSet<Hash> = self.open.iter().flat_map(|taken| taken.checkpoint.lanes()).copied().collect();
        here.extend(e.lanes_ahead().iter().map(|lane| lane.digest()));
        here.extend(self.own_to_come(e));
        let aside = |digest: &Hash, held: &Held| held.lane.producer() == me && !here.contains(digest) && !self.laid_aside.contains(digest);
        let mut aside: Vec<Arc<ChainLane>> = self.lanes.iter().filter(|(digest, held)| aside(digest, held)).map(|(_, held)| held.lane.clone()).collect();
        aside.sort_by_key(|lane| lane.head.number);
        for lane in aside {
            lane.txs.all.iter().for_each(|tx| e.requeue(tx));
            self.laid_aside.insert(lane.digest());
        }
    }

    /// Look at the places that lanes name and that this node does not have: the way there is calculated as a
    /// section, from the last bookmark that it has itself (`29` §1.0c, §1.8f), beside its own work. What is missing it
    /// asks for, one bookmark after the other.
    fn look_at_places(&mut self, engine: &RwLock<NodeEngine>) {
        let step = self.step();
        let due: Vec<(u64, Hash)> = self.places.iter().rev().filter(|(_, when)| when.is_none_or(|when| when.elapsed() >= step)).map(|(place, _)| *place).collect();
        for place in due {
            // The furthest comes first. On the way there the others have been calculated as well.
            if self.seen.contains(&place) {
                let e = read_lock(engine);
                if self.lanes.values().all(|held| (held.lane.head.base, held.lane.head.on) != place || held.accepted != Some(true) || e.has_calculated(&held.lane)) {
                    self.places.remove(&place);
                    continue;
                }
            }
            let (mut at, mut way, mut from_disk) = (place, Vec::new(), HashMap::new());
            let whole = loop {
                if read_lock(engine).has_bookmark(at) || way.len() >= LONGEST_SECTION {
                    break true;
                }
                if read_lock(engine).is_on_path(at.0, &at.1) {
                    // It has been there itself and has no bookmark there any more: from the last one before it, along
                    // what it has decided. If there is none, somebody else has to have calculated it.
                    let own = at.0.checked_sub(1).filter(|_| read_lock(engine).has_bookmark_below(at.0)).and_then(|height| self.decided(engine, height));
                    let Some(own) = own else { break true };
                    from_disk.extend(own.lanes.into_iter().map(|lane| (lane.digest(), Arc::new(lane))));
                    at = (own.checkpoint.height, own.checkpoint.base.block);
                    way.push(own.checkpoint);
                    continue;
                }
                let here = self.bookmarks.get(&at).and_then(|id| self.checkpoints.get(&(at.0.checked_sub(1)?, *id))).cloned();
                let Some(checkpoint) = here else {
                    self.places.insert(at, Some(Instant::now()));
                    self.send(&Message::WantBookmark(at.0, at.1));
                    break false;
                };
                if !checkpoint.lanes().all(|lane| self.lanes.get(lane).is_some_and(|held| held.accepted == Some(true))) {
                    if self.places.get(&at).is_none_or(|when| when.is_none_or(|when| when.elapsed() >= step)) {
                        self.places.insert(at, Some(Instant::now()));
                        self.send(&Message::WantBookmark(at.0, at.1));
                    }
                    break false;
                }
                at = (checkpoint.height, checkpoint.base.block);
                way.push(checkpoint);
            };
            if !whole {
                continue;
            }
            way.reverse();
            self.places.insert(place, Some(Instant::now()));
            if !read_lock(engine).has_bookmark(at) {
                tracing::warn!(height = at.0, "the bookmark is gone here; going by others who have calculated from it");
                write_lock(engine).cannot_reach(place);
                self.places.remove(&place);
                self.lanes.values_mut().filter(|held| (held.lane.head.base, held.lane.head.on) == place).for_each(|held| held.misfit = None);
                continue;
            }
            if !from_disk.is_empty() {
                write_lock(engine).has_been_past(&from_disk.values().cloned().collect::<Vec<_>>());
                // Those that came a little later can have been there already for whoever stood here.
                let later = (place.0..place.0 + WINDOW).map_while(|height| self.decided(engine, height)).flat_map(|decision| decision.lanes);
                let later: Vec<_> = later.map(|lane| (lane.digest(), Arc::new(lane))).collect();
                from_disk.extend(later);
            }
            let places: BTreeSet<(u64, Hash)> = way.iter().map(|c| (c.height, c.base.block)).chain([place]).collect();
            // A lane on that way can name yet another place: that one first.
            let before: Vec<(u64, Hash)> = {
                let e = read_lock(engine);
                let lanes = way.iter().flat_map(Checkpoint::lanes).filter_map(|digest| self.lanes.get(digest)).map(|held| &held.lane);
                lanes.filter(|lane| !e.has_calculated(lane)).map(|lane| (lane.head.base, lane.head.on)).filter(|at| !places.contains(at) && !e.has_bookmark(*at) && !e.is_out_of_reach(*at)).collect()
            };
            if !before.is_empty() {
                for at in before {
                    self.places.entry(at).or_default();
                }
                continue;
            }
            self.look_along(engine, at, &way, place, &places, &from_disk);
        }
        let e = read_lock(engine);
        let named: BTreeSet<(u64, Hash)> = self.lanes.values().map(|held| (held.lane.head.base, held.lane.head.on)).collect();
        // Those that lanes name, and those on the way there as long as somebody may answer.
        let asked = step * 16;
        self.places.retain(|place, when| !e.has_bookmark(*place) && (named.contains(place) || when.is_some_and(|when| when.elapsed() < asked)));
    }

    /// What this node decided at this height, from the store.
    fn decided(&self, engine: &RwLock<NodeEngine>, height: u64) -> Option<Decision> {
        read_lock(engine).decided_round(height).and_then(|bytes| bincode::deserialize::<Decision>(&bytes).ok())
    }

    /// Calculate one way from the bookmark `from` to `place`, and all lanes here that name something on it. `from_disk`: lanes
    /// of checkpoints that this node has gone past long ago.
    fn look_along(&mut self, engine: &RwLock<NodeEngine>, from: (u64, Hash), way: &[Checkpoint], place: (u64, Hash), places: &BTreeSet<(u64, Hash)>, from_disk: &HashMap<Hash, Arc<ChainLane>>) {
        let steps = {
            let e = read_lock(engine);
            way.iter().map(|c| self.as_a_step(&e, c, from_disk)).collect::<Option<Vec<_>>>()
        };
        let Some(steps) = steps else { return };
        let wanted: Vec<Arc<ChainLane>> = self.lanes.values().filter(|held| held.accepted == Some(true) && places.contains(&(held.lane.head.base, held.lane.head.on))).map(|held| held.lane.clone()).collect();
        let more: Vec<Arc<ChainLane>> = self.lanes.values().filter(|held| held.accepted == Some(true)).map(|held| held.lane.clone()).chain(from_disk.values().cloned()).collect();
        let before = way.first().map(|c| c.base.before);
        let parent = self.open.iter().chain(&self.newest_settled).find(|taken| Some(taken.id) == before).map(|taken| taken.lists.clone());
        let from_store = || way.first()?.height.checked_sub(1).and_then(|height| self.decided(engine, height)).filter(|decision| Some(decision.checkpoint.id()) == before);
        let mut lists = parent.or_else(|| Some(from_store()?.lists));
        let ask: Vec<bool> = way.iter().map(|c| self.enclave_to_ask.contains(&c.id())).collect();
        let right = |e: &NodeEngine, n: usize| {
            let here: Vec<Weights> = e.lists().iter().map(|seats| seats.iter().map(|seat| (seat.key, seat.weight)).collect()).collect();
            let of_before = lists.replace(here.clone()).unwrap_or(here);
            let c = &way[n];
            (!ask[n] || e.knows_lane_key(&c.proposer, &c.enclave)) && is_right_there(e, c, &of_before)
        };
        let mut e = write_lock(engine);
        let mut false_one = None;
        match e.look_along(from, &steps, &wanted, &more, right) {
            Ok(reached) if reached == place => {
                drop(e);
                self.places.remove(&place);
                self.seen.extend(places.iter().copied());
                for checkpoint in way {
                    self.enclave_to_ask.remove(&checkpoint.id());
                }
                for lane in wanted {
                    // Now it can be told what they are.
                    self.lanes.entry(lane.digest()).and_modify(|held| held.misfit = None);
                }
                self.moved.set(true);
                self.something_is_new();
            }
            Ok(_) => {
                // Somebody has said that this checkpoint leads there, and it does not.
                self.bookmarks.remove(&place);
            }
            Err(super::super::engine::along::Halted { at, error }) => {
                tracing::warn!(%error, "a section does not hold");
                self.reason = format!("the way to {}: {error}", place.0);
                false_one = at.filter(|_| !e.could_not_tell());
            }
        }
        if let Some(checkpoint) = false_one.and_then(|n| way.get(n)) {
            // Something of it is false by this node's own calculation, on the very state it names.
            self.is_false(checkpoint);
        }
    }

    /// What the engine needs to calculate a checkpoint, if all of it is here.
    fn as_a_step(&self, e: &NodeEngine, checkpoint: &Checkpoint, from_disk: &HashMap<Hash, Arc<ChainLane>>) -> Option<crate::engine::along::Step> {
        let find = |digest: &Hash| self.lanes.get(digest).map(|held| &held.lane).or_else(|| from_disk.get(digest)).cloned();
        let new = |answer: &ServiceAnswer| {
            let (validator, key) = new_key(answer)?;
            Some(NewKey { validator, key, runs: e.runs_in(&answer.evidence)? })
        };
        Some(crate::engine::along::Step {
            lanes: checkpoint.lanes().map(find).collect::<Option<Vec<_>>>()?,
            keys: checkpoint.keys.iter().map(new).collect::<Option<Vec<NewKey>>>()?,
            round: checkpoint.round.clone(),
            root: SignedRoot {
                height: checkpoint.height,
                round: u32::from(checkpoint.names_enough()),
                state_root: Hash256(checkpoint.base.state_root),
                block_hash: Hash256(checkpoint.base.block),
                lanes: Hash256(round_lanes_hash(&checkpoint.round)),
                signatures: Vec::new(),
            },
        })
    }

    /// One of its own lanes that nobody else has does not hold here. What its users had signed is entered again, and what is
    /// in those after it, because they stand on it. Another enclave does so: one never signs a number twice.
    fn make_anew(&mut self, digest: Hash, e: &mut NodeEngine) {
        let line = self.own_to_come(e);
        for digest in line.iter().skip_while(|here| **here != digest) {
            if let Some(held) = self.lanes.get(digest) {
                held.lane.txs.all.iter().for_each(|tx| e.requeue(tx));
                self.start_anew |= held.lane.head.lane_key == self.enclave.lane_key();
                self.laid_aside.insert(*digest);
            }
        }
    }

    /// Put lanes on top of the newest checkpoint again. What no longer fits is given up; the
    /// transactions of this validator's own lanes wait for the next.
    fn on_top(&mut self, e: &mut NodeEngine, ahead: Vec<Arc<ChainLane>>) {
        let me = self.keys.public_key_bytes();
        let there: BTreeSet<Hash> = e.lanes_ahead().iter().map(|lane| lane.digest()).collect();
        for lane in ahead {
            if lane.head.number <= e.covered_tip(&lane.producer()).0 || there.contains(&lane.digest()) {
                continue;
            }
            if let Err(why) = e.take_in(&lane, false) {
                let soon = matches!(why, LaneTrouble::Key(_)) && lane.head.lane_key == self.enclave.lane_key();
                let no_longer_follows = lane.producer() == me && !self.own_to_come(e).contains(&lane.digest());
                let shared = self.others_have_calculated(&lane.digest());
                if soon || no_longer_follows || shared || matches!(why, LaneTrouble::Old | LaneTrouble::Needs(..) | LaneTrouble::Elsewhere(_)) {
                    // Its turn comes a little later, or once the key of its enclave is taken in. It stays among the lanes
                    // held here.
                    continue;
                }
                tracing::debug!(validator = %hex::encode(lane.producer()), number = lane.head.number, ?why, "a lane is not carried over");
                if lane.producer() == me {
                    self.make_anew(lane.digest(), e);
                }
            }
        }
        if let Err(error) = e.lay_in_order() {
            tracing::error!(%error, "could not lay down what was on top of the checkpoint before");
        }
    }

    /// For tests: as after a start, when only `keep` of the open checkpoints were on disk.
    #[cfg(test)]
    fn back_to(&mut self, engine: &RwLock<NodeEngine>, keep: usize) -> NodeResult<()> {
        let mut e = write_lock(engine);
        let ahead = self.unwind(&mut e, keep)?;
        self.on_top(&mut e, ahead);
        Ok(())
    }

    /// Leave its own checkpoints until `keep` are left, to go on along the row. Returns all lanes that came after.
    fn unwind(&mut self, e: &mut NodeEngine, keep: usize) -> NodeResult<Vec<Arc<ChainLane>>> {
        self.laid_aside.clear();
        self.unanswered.clear();
        let first_undone = self.present_height().saturating_sub((self.open.len() - keep) as u64);
        self.told_clients.retain(|height| *height < first_undone);
        let mut ahead = e.back_to_checkpoint();
        while self.open.len() > keep {
            let Some(undone) = self.open.pop() else { break };
            e.undo_checkpoint();
            let mut lanes: Vec<_> = undone.checkpoint.lanes().filter_map(|digest| self.lanes.get(digest)).map(|h| h.lane.clone()).collect();
            if let Some(ordered) = e.in_order(&lanes, &IN_THE_PREVIEW) {
                lanes = ordered;
            }
            lanes.extend(ahead);
            ahead = lanes;
        }
        self.begin_height(e)?;
        Ok(ahead)
    }

    /// Settle the first `n` open checkpoints: write them to disk.
    fn settle(&mut self, engine: &RwLock<NodeEngine>, n: usize) -> NodeResult<()> {
        let mut decisions = Vec::with_capacity(n);
        for taken in &self.open[..n] {
            let Some(mut decision) = self.decision(&taken.checkpoint) else {
                return Err(trouble("a lane of an open checkpoint is gone"));
            };
            decision.lists.clone_from(&taken.lists);
            let signatures = decision.confirmations.iter().map(|c| (c.voter, c.signature.clone())).collect();
            decisions.push((bincode::serialize(&decision).map_err(|e| trouble(e.to_string()))?, signatures));
        }
        let mut e = write_lock(engine);
        e.close_oldest(&decisions)?;
        // The state of the ones before these is on disk for certain now; that of these is on
        // its way. Until it is there, they stay among the kept.
        let on_disk = self.newest_settled.as_ref().map(|taken| taken.checkpoint.height);
        // Its lanes go with `forget`, unless a checkpoint of the others needs one of them too.
        self.newest_settled = self.open.drain(..n).next_back();
        self.something_is_new();
        self.forget_kept(on_disk);
        self.forget(&mut e);
        Ok(())
    }

    /// The state is another one now.
    fn begin_height(&mut self, e: &mut NodeEngine) -> NodeResult<()> {
        self.prepare_on(e)?;
        self.started = Instant::now();
        self.repeats = 0;
        self.hinted = 0;
        // Whoever was out was out for the checkpoint before (`29` §1.8f).
        self.out.clear();
        self.something_is_new();
        // Whoever has confirmed or sent something for this height already is there.
        let height = self.present_height();
        let early = self.confirmations.range((height, [0; 32])..).flat_map(|(_, by)| by.keys());
        let last = self.confirmations.range((height.saturating_sub(1), [0; 32])..(height, [0; 32])).flat_map(|(_, by)| by.keys());
        self.heard = early.chain(last).copied().collect();
        Ok(())
    }

    /// Drop what settled checkpoints no longer need.
    fn forget(&mut self, e: &mut NodeEngine) {
        let settled_height = self.lowest_open();
        // The last beacon of whoever drops out stays, however long it is away (`29` §1.0p).
        e.others_stood_at(self.signs.values().map(row::Sign::stood_at).collect());
        // Before any of its own lanes goes.
        self.take_up_again(e);
        // Those too that lead to a place where this node has not been itself, and which a lane names that is still on its
        // way or lies in one that is open. Where it has been it can go back by its own state.
        let on_its_way = self.lanes.values().filter(|held| held.lane.head.number > e.covered_tip(&held.lane.producer()).0);
        let in_open = self.checkpoints.range((settled_height, [0; 32])..).flat_map(|(_, c)| c.lanes()).filter_map(|digest| self.lanes.get(digest));
        let named: BTreeSet<(u64, Hash)> = on_its_way.chain(in_open).map(|held| (held.lane.head.base, held.lane.head.on)).collect();
        let mut lead: BTreeSet<Hash> = BTreeSet::new();
        for mut at in named {
            while !e.is_on_path(at.0, &at.1) {
                let Some(id) = self.bookmarks.get(&at).filter(|id| lead.insert(**id)) else { break };
                let Some(c) = at.0.checked_sub(1).and_then(|h| self.checkpoints.get(&(h, *id))) else { break };
                at = (c.height, c.base.block);
            }
        }
        self.checkpoints.retain(|(h, id), _| *h >= settled_height || lead.contains(id));
        let checkpoints = &self.checkpoints;
        self.enclave_to_ask.retain(|id| lead.contains(id));
        self.seen.retain(|(h, _)| *h + WINDOW >= settled_height);
        self.bookmarks.retain(|(h, _), id| h.checked_sub(1).is_some_and(|h| checkpoints.contains_key(&(h, *id))));
        self.confirmations.retain(|(h, _), _| *h + 2 >= settled_height);
        self.crossings.retain(|(h, _), _| *h >= settled_height);
        self.told_clients.retain(|h| *h >= settled_height);
        self.tried.retain(|id, _| checkpoints.keys().any(|(_, known)| known == id));
        self.bad.retain(|_, height| *height >= settled_height);
        self.accepted_before.retain(|_, height| *height + 1 >= settled_height);
        self.served.retain(|h, _| *h + WINDOW >= settled_height);
        {
            // Also those of checkpoints at which it may still have to come in.
            let needed: BTreeSet<Hash> = self.checkpoints.values().chain(self.open.iter().map(|taken| &taken.checkpoint)).flat_map(Checkpoint::lanes).copied().collect();
            self.lanes.retain(|digest, held| {
                let covered = e.covered_tip(&held.lane.producer()).0;
                needed.contains(digest) || held.lane.head.number > covered
            });
            let lanes = &self.lanes;
            self.verdicts.retain(|digest, _| lanes.contains_key(digest));
            self.calculated.retain(|digest, _| lanes.contains_key(digest));
            self.unanswered.retain(|(at, _)| *at + 2 >= settled_height);
            self.given.retain(|digest, _| lanes.contains_key(digest));
            self.laid_aside.retain(|digest| lanes.contains_key(digest));
            let (peers, lists) = (&self.peers, &self.lists);
            self.signs.retain(|validator, _| peers.contains_key(validator) || lists.iter().any(|list| list.contains_key(validator)));
            self.announced.retain(|validator, (key, _)| e.accepted_lane_key(validator) != Some(*key));
            self.back.retain(|validator, back| e.away_since(validator) == Some(back.since));
            let known: BTreeSet<Hash> = self.announced.values().map(|(key, _)| *key).chain(self.accepted_before.keys().map(|(_, key)| *key)).collect();
            self.environments.retain(|key, _| known.contains(key));
        }
    }

    /// After a restart: the newest settled checkpoint, whose confirmations the next one names.
    fn remember_newest(&mut self, engine: &RwLock<NodeEngine>) {
        let Some(height) = self.present_height().checked_sub(1) else { return };
        let stored = read_lock(engine).decided_round(height).and_then(|bytes| bincode::deserialize::<Decision>(&bytes).ok());
        let Some(decision) = stored else { return };
        let id = decision.checkpoint.id();
        for confirmation in decision.confirmations {
            self.confirmations.entry((height, id)).or_default().insert(confirmation.voter, confirmation);
        }
        self.newest_settled = Some(Taken { checkpoint: decision.checkpoint, id, lists: decision.lists });
        self.something_is_new();
    }

    #[cfg(test)]
    fn describe(&self, engine: &RwLock<NodeEngine>) -> String {
        use std::fmt::Write as _;
        let lowest = self.present_height() - self.open.len() as u64;
        let mut out = format!(
            "at {} settled below {lowest}, holds back {}, the row reaches {}, seen {}, asked {:?}, confirmed {:?}, locked {:?}, reason {:?}",
            read_lock(engine).height(), self.holds_back, self.row_reaches, self.seen_height, self.asked.map(|(h, _)| h), self.journal.confirmed.map(|(h, i)| (h, i[0])), self.journal.locked.map(|(h, i)| (h, i[0])), self.reason
        );
        {
            let e = read_lock(engine);
            let own: Vec<_> = self.lanes.values().filter(|h| h.lane.producer() == self.me()).map(|h| (h.lane.head.number, h.lane.head.lane_key == self.enclave.lane_key(), h.accepted, h.same, h.misfit.is_some())).collect();
            let elsewhere: Vec<_> = self.lanes.values().filter(|h| h.lane.producer() != self.me()).map(|h| (h.lane.producer()[0], h.lane.head.number, h.accepted, h.same)).collect();
            let _ = write!(
                out,
                "\n   {:3} member {} step {:?} way {:?} started {:?} waiting {} tip {} covered {} own lanes {own:?} others {elsewhere:?} enclave new {} trail {:?} candidate {:?}",
                self.me()[0], self.is_member(), self.step(), self.way(), self.started.elapsed(), e.pending_count(), e.lane_tip(&self.me()).0, e.covered_tip(&self.me()).0,
                e.accepted_lane_key(&self.me()) != Some(self.enclave.lane_key()), self.trail(&e).iter().map(|who| who[0]).collect::<Vec<_>>(), self.candidate(&e).map(|who| who[0])
            );
            let short = |list: &BTreeSet<Hash>| list.iter().map(|who| who[0]).collect::<Vec<_>>();
            let _ = write!(
                out,
                "\n       heard {:?} expected {:?} on the list {:?} time {} ahead {:?} aside {:?}",
                short(&self.heard), short(&self.expected), self.weights.keys().map(|who| who[0]).collect::<Vec<_>>(), e.time(),
                e.lanes_ahead().iter().map(|lane| (lane.producer()[0], lane.head.number, lane.head.time, self.others_have_calculated(&lane.digest()))).collect::<Vec<_>>(),
                self.laid_aside.iter().map(|digest| digest[0]).collect::<Vec<_>>()
            );
        }
        for ((h, id), c) in self.checkpoints.range((lowest, [0; 32])..).take(14) {
            let mine = self.open.iter().any(|taken| taken.id == *id);
            let by = self.confirmations.get(&(*h, *id)).map_or(0, BTreeMap::len);
            let lanes = c.lanes().map(|d| self.lanes.get(d).map(|l| l.accepted)).collect::<Vec<_>>();
            let _ = write!(out, "\n   {h} {:3} on {:3} {} by {by} names {} {:?} lanes {lanes:?} bad {}", id[0], c.base.before[0], if mine { "OPEN" } else { "    " }, c.names_enough(), self.standing().weighs.get(id), self.bad.contains_key(id));
        }
        out
    }

    /// Ask for the checkpoint this node lacks.
    fn catch_up(&mut self, engine: &RwLock<NodeEngine>) {
        // The oldest that is open here: the others may have taken another.
        let height = self.present(engine) - self.open.len() as u64;
        let quiet = self.started.elapsed() > self.timing.idle_interval.max(self.step()) * 2;
        let behind = self.seen_height > height || self.hinted > height || quiet;
        // Whoever is behind and has gone on asks for the next at once.
        let from_here = (self.present(engine), self.row_reaches);
        let went_on = (self.seen_height > from_here.0 || self.row_reaches > 0) && self.asked_from != from_here;
        if went_on {
            self.asked_in_vain = 0;
        }
        // For a mere hint it does not ask more often than an answer takes, and what nobody answers less and less often.
        let pause = if self.seen_height > height { self.step() / 10 } else { self.step() } * (1 << self.asked_in_vain.min(10));
        let new = went_on || self.asked.is_none_or(|(asked, when)| asked != height || when.elapsed() >= pause);
        if behind && new {
            self.asked = Some((height, Instant::now()));
            self.asked_from = from_here;
            self.asked_in_vain = self.asked_in_vain.saturating_add(1);
            self.ticks = self.ticks.wrapping_add(1);
            // Of a long stretch some at a time.
            let present = self.present(engine);
            let from = if self.open.len() as u64 > WINDOW { u64::from(self.ticks) * WINDOW / 2 % self.open.len() as u64 } else { 0 };
            // The first ones always: from there the row goes on, and without that place nothing above it helps.
            let reached = self.row_reaches;
            let next = if reached > 0 { reached..reached + 2 * WINDOW } else { 0..0 };
            let of_use = |h: &u64| *h < height + WINDOW || *h == present || next.contains(h) || (height + from..height + from + WINDOW).contains(h);
            for wanted in (height..=present).filter(of_use) {
                self.send(&Message::WantDecision(wanted));
            }
            // And what comes after, so that it is faster than those who go on meanwhile.
            for wanted in present + 1..=self.seen_height.max(self.hinted).min(self.furthest_kept(present)) {
                if !self.checkpoints.range((wanted, [0; 32])..=(wanted, [255; 32])).any(|((h, id), _)| self.confirmations.contains_key(&(*h, *id))) {
                    self.send(&Message::WantDecision(wanted));
                }
            }
        }
    }

    /// Say that it is back, if this validator was taken off the list while it was away and has caught up.
    fn come_back(&self, engine: &RwLock<NodeEngine>) {
        let lately = self.at_the_front.is_some_and(|when| when.elapsed() < self.timing.idle_interval.max(self.step()) * 2);
        let caught_up = lately && !self.holds_back && self.seen_height <= self.present(engine) + 1;
        let (since, network) = {
            let e = read_lock(engine);
            (e.away_since(&self.me()), e.genesis_hash().0)
        };
        let Some(since) = since.filter(|_| caught_up && self.again) else { return };
        let mut back = Return { who: self.me(), since, signature: Vec::new() };
        back.signature = self.keys.sign(&back.bytes(&network)).0 .0.to_vec();
        self.send(&Message::Back(back));
    }

    /// Say again what others may have missed.
    fn repeat(&self, engine: &RwLock<NodeEngine>) {
        let me = self.me();
        let covered = read_lock(engine).covered_tip(&me).0;
        for held in self.lanes.values().filter(|h| h.lane.producer() == me && h.lane.head.number > covered) {
            self.send_with_verdicts(held);
        }
        // Of the checkpoints on which it stands, and of what is under way now. What it had established for itself before it came in
        // elsewhere is none.
        let height = self.present(engine);
        let own = self.open.iter().map(|taken| (taken.checkpoint.height, taken.id));
        let now = self.checkpoints.range((height, [0; 32])..=(height, [255; 32])).map(|(place, _)| *place);
        for place in own.chain(now) {
            if let Some(checkpoint) = self.checkpoints.get(&place).filter(|checkpoint| checkpoint.proposer == me) {
                self.send(&Message::Checkpoint(Box::new(checkpoint.clone())));
            }
        }
        // But at which it has come in it goes on saying, wherever it stands now: that tells who was there (`29` §1.8f).
        for (_, by) in self.confirmations.range((self.lowest_open(), [0; 32])..) {
            if let Some(own) = by.get(&me) {
                self.send(&Message::Confirmation(own.clone()));
            }
        }
        if let Some((own, _)) = self.crossings.get(&(height, me)) {
            self.send(&Message::Crossing(own.clone()));
        }
    }

    /// Advance as far as the messages received so far allow.
    ///
    /// # Errors
    /// Production and storage failures, and the need to rebuild the state.
    pub fn tick(&mut self, engine: &RwLock<NodeEngine>) -> NodeResult<Progress> {
        if self.prepared_for.is_none() {
            self.begin_height(&mut write_lock(engine))?;
            self.remember_newest(engine);
            self.remember_open(engine)?;
        }
        self.prepare(engine)?;
        let began = Instant::now();
        self.moved.set(false);
        // The first time at once, then after twice, four, eight times as long as an answer takes,
        // as long as the height stays the same.
        let pause = self.step() * 2 * (1 << self.repeats.min(16));
        self.again = self.repeated.is_none_or(|when| when.elapsed() >= pause);
        if self.again {
            self.repeated = Some(began);
            self.repeats += 1;
        }
        self.receive(engine);
        // What users have given to this home is passed on before anybody works on it (`29` §1.4a, U3).
        let signed = write_lock(engine).take_what_is_to_be_passed_on();
        for some in signed.chunks(SIGNED_IN_ONE) {
            self.send(&Message::Signed(some.to_vec()));
        }
        self.note_answers();
        self.judge(engine);
        self.look_at_places(engine);
        self.apply_lanes(engine);
        self.find_the_row(engine);
        let mut made = Ok(());
        if self.is_member() {
            // Without its TEE it can vouch for nothing. It follows the others.
            made = self.announce(engine).and_then(|()| self.make(engine));
            if made.is_ok() {
                self.apply_lanes(engine);
                self.propose(engine);
                self.confirm(engine)?;
            }
        } else {
            self.confirm(engine)?;
            self.come_back(engine);
        }
        let mut done = self.go_on(engine)?;
        // One that is behind takes several, and writes them down together.
        for _ in 1..WINDOW {
            if done.is_none() || self.seen_height <= self.present_height() {
                break;
            }
            match self.take_next(engine)? {
                None => break,
                next => done = next,
            }
        }
        self.catch_up(engine);
        if self.again {
            self.repeat(engine);
        }
        made?;
        self.wanted.retain(|digest, _| !self.lanes.contains_key(digest));
        self.answers.worked(began.elapsed());
        Ok(done.map_or_else(|| Progress::Waiting(self.validators.len() - self.heard.len().min(self.validators.len())), Progress::Completed))
    }
}

/// Who says whether a producer's reports hold, besides checking them for itself.
struct Checkers {
    drawn: BTreeMap<Hash, u128>,
    /// Every validator with the environment of its producer, except the producer.
    #[cfg_attr(not(test), allow(dead_code))] // what a flag about a report needs (R-154)
    group: BTreeMap<Hash, u128>,
}

#[cfg(test)]
mod tests;
