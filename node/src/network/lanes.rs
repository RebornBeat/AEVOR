//! Validators side by side: lanes that wait for nobody, and checkpoints without a leader or a
//! vote on results (`29` §1.5–1.8).
//!
//! **Lanes.** Whenever there is work, a validator makes its next lane and sends it out. Everybody
//! applies it as soon as its evidence is accepted and the lanes it names are there. Validators
//! of the producer's TEE platform, drawn for it, check the evidence and say so, signed inside
//! their enclaves; others rely on two thirds of them. Nobody waits for lanes that are not needed.
//!
//! **Checkpoints.** Any validator can publish the next one: the lanes it has applied since the
//! last, who is there, and new enclave keys. Its enclave signs it, so it says nothing false. A
//! drawn order only decides whose is taken first. Everybody goes on with the one it has;
//! confirmations come in meanwhile, and the next checkpoint names them if they are more
//! than half of the list.
//!
//! **Final** is a checkpoint once the next one names more than half for it and has more than half
//! itself. One such step alone would not do: some could know of it while others, who do not,
//! make another one final (`docs/review/models/finality.py`). For the same reason nobody
//! confirms on another branch than the one it has last seen confirmed, unless that branch
//! has been confirmed since. Only what is final is written to disk. Nobody waits for it,
//! except a new list of validators: it moves accounts to other homes, and that may happen
//! only once.

use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use aevor_client::rules::Action;
use aevor_client::service::{answer_data, ServiceAnswer};
use aevor_client::trust::{chain_time, enough, round_id, round_lanes_hash, time_in, time_mark, vote_bytes, SignedRoot};
use aevor_core::primitives::Hash256;
use aevor_core::transaction::SignedTransaction;
use aevor_crypto::hash::Blake3Hasher;
use aevor_crypto::signatures::Ed25519KeyPair;
use aevor_network::gossip::{MessageTransport, NetworkMessage};
use aevor_tee::enclave::Enclave;
use serde::{Deserialize, Serialize};

use crate::engine::lanes::{ChainLane, LaneTrouble, NewKey};
use crate::engine::{LaneRoundOutcome, NodeEngine};
use crate::{NodeError, NodeResult};

type Hash = [u8; 32];

/// What a checkpoint names, sorted: every lane it covers with its validator; those who were
/// there without a lane, with [`WITHOUT_LANE`]; and new enclave keys, with [`key_mark`].
pub type Round = Vec<(Hash, Hash)>;

const WITHOUT_LANE: Hash = [0; 32];
/// In a [`Round`], beside a key of zeros: it names enough confirmations of the one before.
const NAMES_ENOUGH: Hash = [1; 32];
const JOURNAL: &str = "confirmations.bin";
/// Checkpoints that are not final, one file each: a hash of the rest, then a [`Decision`].
const KEPT: &str = "open-";

/// The files of `dir` with checkpoints that were not final.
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
/// Lanes of one validator that may wait to be covered.
const MOST_UNCOVERED: u64 = 256;
/// Different checkpoints, lanes or confirmations of one validator for one step that are kept. An
/// honest one makes a single one; two are enough to prove a cheat.
const MOST_VERSIONS: usize = 2;
/// How many more open checkpoints than here a confirmation may build on.
const MOST_OPEN_MORE: usize = 32;
/// Most validators drawn to check a producer's lanes.
const CHECKERS: usize = 64;

/// File in the data directory telling the next start to rebuild the state.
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
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Checkpoint {
    height: u64,
    base: Base,
    round: Round,
    /// New enclave keys, each with the evidence of its enclave.
    keys: Vec<ServiceAnswer>,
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

    /// The lanes it covers.
    fn lanes(&self) -> impl Iterator<Item = &Hash> {
        let marks: BTreeSet<Hash> = self.keys.iter().filter_map(new_key).map(|(_, key)| key_mark(&key)).collect();
        let named = self.round.iter().filter(|(validator, _)| *validator != [0; 32]);
        named.map(|(_, digest)| digest).filter(move |digest| **digest != WITHOUT_LANE && !marks.contains(*digest))
    }
}

/// A validator stands by a checkpoint. It signs one for each height.
#[derive(Clone, Debug, Serialize, Deserialize)]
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
#[derive(Clone, Debug, Serialize, Deserialize)]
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

/// A checkpoint with all it takes to apply it.
#[derive(Clone, Serialize, Deserialize)]
struct Decision {
    checkpoint: Checkpoint,
    lanes: Vec<ChainLane>,
    confirmations: Vec<Confirmation>,
    /// The lists that had to agree. For this node itself, after a restart.
    lists: Vec<Weights>,
}

#[derive(Serialize, Deserialize)]
enum Message {
    Lane(Box<ChainLane>),
    Verdict(Verdict),
    Checkpoint(Box<Checkpoint>),
    Confirmation(Confirmation),
    Key(Box<ServiceAnswer>),
    WantLane(Hash, u64),
    WantLaneCalled(Hash),
    WantDecision(u64),
    Decision(Box<Decision>),
    Transaction(Box<SignedTransaction>),
    /// A validator that had vanished says that it is back: [`Action::Back`], signed.
    Back(Box<SignedTransaction>),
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
    /// Whether its evidence is accepted, by this node or by enough checkers.
    accepted: Option<bool>,
    since: Instant,
    /// The state on which it did not fit: the newest block and how many lanes were on top. It
    /// may fit another.
    misfit: Option<(Hash, usize)>,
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
    checkpoints: BTreeMap<(u64, Hash), Checkpoint>,
    /// Checkpoints that do not hold here.
    bad: BTreeSet<Hash>,
    confirmations: BTreeMap<(u64, Hash), BTreeMap<Hash, Confirmation>>,
    /// Checkpoints applied here that are not final, and the newest that is.
    open: Vec<Taken>,
    newest_final: Option<Taken>,
    /// Those of them that are on disk, with what it takes to apply them again.
    kept: BTreeSet<(u64, Hash)>,
    /// Enclave keys that validators have announced, with evidence that holds.
    announced: BTreeMap<Hash, (Hash, ServiceAnswer)>,
    /// The environment of each of these enclaves, by its key.
    environments: BTreeMap<Hash, Hash>,
    /// Who was heard of since the last checkpoint.
    heard: BTreeSet<Hash>,

    /// When the present height began, and when a lane was made last.
    started: Instant,
    #[cfg(test)]
    made: Option<Instant>,
    /// The highest height that validators with more than a third of the stake have shown to
    /// exist: one alone could claim any.
    seen_height: u64,
    /// What each of them has shown, in messages it really signed.
    shown: BTreeMap<Hash, u64>,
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
    /// How often it has asked for what it lacks.
    ticks: u32,
    halted: bool,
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
            checkpoints: BTreeMap::new(),
            bad: BTreeSet::new(),
            confirmations: BTreeMap::new(),
            open: Vec::new(),
            newest_final: None,
            kept: BTreeSet::new(),
            announced: BTreeMap::new(),
            environments: BTreeMap::new(),
            heard: BTreeSet::new(),
            started: Instant::now(),
            #[cfg(test)]
            made: None,
            seen_height: 0,
            shown: BTreeMap::new(),
            hinted: 0,
            given: HashMap::new(),
            asked: None,
            start_anew: false,
            served: BTreeMap::new(),
            at_the_front: None,
            ticks: 0,
            halted: false,
            reason: String::new(),
        })
    }

    fn me(&self) -> Hash {
        self.keys.public_key_bytes()
    }

    fn is_member(&self) -> bool {
        self.weights.contains_key(&self.me())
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
        self.open.last().or(self.newest_final.as_ref())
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
        if time_in(&checkpoint.round) != time {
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

    /// Read from the state who is on the list and what the next checkpoint builds on.
    fn prepare(&mut self, engine: &RwLock<NodeEngine>) -> NodeResult<()> {
        let mut e = write_lock(engine);
        let now = (e.height(), e.newest_block().0);
        if self.prepared_for == Some(now) {
            return Ok(());
        }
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
        self.enclave.learn_time(self.chain_time);
        #[cfg(test)]
        if self.timing.counts {
            // What is confirmed now is named by the checkpoint after it.
            self.enclave.stand_still_at((now.0 + 2) * 1_000);
        }
        let everybody = self.lists.iter().flat_map(BTreeMap::keys);
        self.clocks = everybody.filter_map(|v| Some((*v, e.accepted_lane_key(v)?))).collect();
        self.expected = self.validators.iter().filter(|key| !e.was_missing(key)).copied().collect();
        self.base = Base { state_root: e.checkpoint_root().0, block: now.1 };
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
            let (e, lanes, weights) = (read_lock(engine), &self.lanes, &self.weights);
            let e = &*e;
            let work = |message: NetworkMessage| {
                let NetworkMessage::Block(bytes) = message else { return None };
                let message = bincode::deserialize::<Message>(&bytes).ok()?;
                let checked = match &message {
                    Message::Lane(lane) if weights.contains_key(&lane.producer()) && !lanes.contains_key(&lane.digest()) => {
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
                    if self.weights.contains_key(&lane.producer()) {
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
        lane.head.number > covered.saturating_sub(MOST_UNCOVERED) && lane.head.number <= covered + 2 * MOST_UNCOVERED
    }

    #[allow(clippy::too_many_lines)] // one arm for each kind of message
    fn handle(&mut self, message: Message, engine: &RwLock<NodeEngine>) {
        match message {
            Message::Lane(lane) => {
                if self.weights.contains_key(&lane.producer()) {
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
                if known && genuine() && self.verdicts.len() < 4 * self.validators.len() * usize::try_from(MOST_UNCOVERED).unwrap_or(256) {
                    self.verdicts.entry(v.lane).or_default().entry(v.checker).or_insert(v);
                }
            }
            Message::Checkpoint(c) => self.take_checkpoint(*c, false, engine),
            Message::Confirmation(c) if self.has_its_size(&c) => self.take_confirmation(c),
            Message::Confirmation(_) => {}
            Message::Key(answer) => self.take_key(*answer, engine),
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
                if height + (self.open.len() as u64) < present || height > present + WINDOW {
                    return;
                }
                for lane in d.lanes {
                    self.hold(Arc::new(lane), None, engine);
                }
                let id = d.checkpoint.id();
                let by: BTreeSet<Hash> =
                    d.confirmations.iter().filter(|c| (c.height, c.id) == (height, id) && c.is_genuine()).map(|c| c.voter).collect();
                let sure = self.lists.iter().all(|list| enough(list.iter().map(|(key, weight)| (*key, *weight)), |key| by.contains(key)));
                self.take_checkpoint(d.checkpoint, sure, engine);
                for confirmation in d.confirmations {
                    self.take_confirmation(confirmation);
                }
            }
            Message::Transaction(tx) => {
                let here = read_lock(engine).sender_is_assigned_to_self(&tx.sender());
                // Checked before the engine is locked.
                if here && aevor_crypto::agility::verify_transaction(&tx) {
                    let _ = write_lock(engine).submit_checked(*tx);
                }
            }
            Message::Back(tx) => {
                if tx.transaction.payload == Action::Back.to_payload() {
                    let _ = write_lock(engine).submit(*tx);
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
        Some(Decision { checkpoint: checkpoint.clone(), lanes, confirmations, lists: Vec::new() })
    }

    /// Keep a lane whose signatures hold, until a final checkpoint covers it.
    /// `checked`: what [`NodeEngine::check_lane_alone`] says about it, if it was asked already.
    fn hold(&mut self, lane: Arc<ChainLane>, checked: Option<NodeResult<()>>, engine: &RwLock<NodeEngine>) {
        let digest = lane.digest();
        if self.lanes.contains_key(&digest) {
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
        if let Some(rival) = rival.filter(|_| self.is_member() && producer != self.me()) {
            tracing::error!(validator = %hex::encode(producer), "a validator signed two lanes for one number; reporting it");
            write_lock(engine).report_two_lanes(&rival.lane, &lane);
        }
        let versions = self.lanes.values().filter(|h| h.lane.producer() == producer && h.lane.head.number == lane.head.number).count();
        if versions >= MOST_VERSIONS && !self.wanted.contains_key(&digest) {
            return;
        }
        self.heard.insert(producer);
        self.lanes.insert(digest, Held { lane, accepted: None, since: Instant::now(), misfit: None });
    }

    fn enclave_is_known(&self, engine: &NodeEngine, validator: &Hash, key: &Hash) -> bool {
        engine.accepted_lane_key(validator) == Some(*key) || self.announced.get(validator).is_some_and(|(announced, _)| announced == key)
    }

    /// Whether somebody stands in the state as a validator: with a seat, one to come, or one it
    /// can take back. Nobody else is heard.
    fn is_known(&self, validator: &Hash) -> bool {
        self.peers.contains_key(validator) || self.lists.iter().any(|list| list.contains_key(validator))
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
        // A new key or a sign of life besides its lanes; under zeros the time and that enough are named.
        let fits = |(validator, count): (&&Hash, &u64)| if **validator == [0; 32] { *count <= 2 } else { *count <= 2 * MOST_UNCOVERED + 2 && self.is_known(validator) };
        let voters: BTreeSet<&Hash> = c.before.iter().map(|c| &c.voter).collect();
        each.iter().all(fits)
            && c.keys.len() <= each.len()
            && voters.len() == c.before.len()
            && c.before.iter().all(|c| self.is_known(&c.voter))
    }

    /// An enclave says what its key is, with evidence that it runs accepted code.
    fn take_key(&mut self, answer: ServiceAnswer, engine: &RwLock<NodeEngine>) {
        let Some((validator, key)) = new_key(&answer) else { return };
        if !self.is_known(&validator) || self.announced.get(&validator).is_some_and(|(known, _)| *known == key) {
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
            self.announced.insert(validator, (key, answer));
        } else if let Err(error) = checked {
            tracing::warn!(validator = %hex::encode(validator), %error, "refused the key of an enclave");
        }
    }

    /// `sure`: enough have confirmed it, so it counts whatever else its proposer has sent.
    fn take_checkpoint(&mut self, c: Checkpoint, sure: bool, engine: &RwLock<NodeEngine>) {
        let (height, id) = (c.height, c.id());
        let present = self.present(engine);
        self.hinted = self.hinted.max(height.min(present + WINDOW));
        let lowest = present.saturating_sub(self.open.len() as u64);
        if height < lowest || height > present + WINDOW || self.checkpoints.contains_key(&(height, id)) || self.bad.contains(&id) || !self.names_what_it_may(&c) {
            return;
        }
        let here = self.checkpoints.range((height, [0; 32])..=(height, [255; 32]));
        if !sure && here.filter(|(_, other)| other.proposer == c.proposer).count() >= MOST_VERSIONS {
            return;
        }
        for key in &c.keys {
            self.take_key(key.clone(), engine);
        }
        let sorted = c.round.windows(2).all(|pair| pair[0] < pair[1]);
        let keys = c.keys.iter().filter_map(new_key).all(|(validator, key)| {
            c.round.contains(&(validator, key_mark(&key))) && self.announced.get(&validator).is_some_and(|(known, _)| *known == key)
        });
        let known = self.enclave_is_known(&read_lock(engine), &c.proposer, &c.enclave);
        if sorted && keys && known && Enclave::checkpoint_is_signed(&c.enclave, height, &id, &c.proof) {
            self.saw(c.proposer, height, present);
            self.heard.insert(c.proposer);
            self.checkpoints.insert((height, id), c);
        }
    }

    fn take_confirmation(&mut self, c: Confirmation) {
        let Some((present, _)) = self.prepared_for else { return };
        self.hinted = self.hinted.max(c.height.min(present + WINDOW));
        let listed = self.lists.iter().chain(self.open.iter().chain(&self.newest_final).flat_map(|taken| &taken.lists));
        if !listed.into_iter().any(|list| list.contains_key(&c.voter)) || !c.is_genuine() {
            return;
        }
        self.saw(c.voter, c.height, present);
        self.heard.insert(c.voter);
        // Those of the newest final one are named by the next.
        let lowest = present.saturating_sub(self.open.len() as u64 + 1);
        if c.height < lowest || c.height > present + WINDOW {
            return;
        }
        // Of checkpoints it does not know it keeps only a few for each validator. An honest one
        // has confirmed a single one, and says so again.
        let known = self.checkpoints.contains_key(&(c.height, c.id)) || self.open.iter().chain(&self.newest_final).any(|taken| taken.id == c.id);
        let here = self.confirmations.range((c.height, [0; 32])..=(c.height, [255; 32]));
        if known || here.filter(|(_, by)| by.contains_key(&c.voter)).count() < MOST_VERSIONS {
            self.confirmations.entry((c.height, c.id)).or_default().entry(c.voter).or_insert(c);
        }
    }

    /// This validator has shown that somebody works at `height`.
    fn saw(&mut self, who: Hash, height: u64, present: u64) {
        let shown = self.shown.entry(who).or_default();
        *shown = (*shown).max(height);
        self.seen_height = chain_time(self.seen_height, &self.lists, &self.shown);
        if height.saturating_add(1) >= present {
            self.at_the_front = Some(Instant::now());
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

    /// Tell the others this enclave's key until the network has accepted it.
    fn announce(&mut self, engine: &RwLock<NodeEngine>) -> NodeResult<()> {
        if std::mem::take(&mut self.start_anew) {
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
            if e.accepted_lane_key(&me).is_some_and(|key| key != self.enclave.lane_key()) {
                return Ok(());
            }
            let uncovered = e.lane_tip(&me).0 - e.covered_tip(&me).0;
            if !e.has_work() || uncovered >= MOST_UNCOVERED {
                return Ok(());
            }
            let Some(lane) = e.make_lane_of_waiting(&mut self.enclave, self.lane_id)? else { return Ok(()) };
            Arc::new(lane)
        };
        #[cfg(test)]
        {
            self.made = Some(Instant::now());
        }
        self.send(&Message::Lane(Box::new(lane.as_ref().clone())));
        // It is proven by its own evidence; its home goes on.
        self.lanes.insert(lane.digest(), Held { lane, accepted: Some(true), since: Instant::now(), misfit: None });
        Ok(())
    }

    /// Check the evidence of lanes this node was drawn for, and take the word of the checkers
    /// for others.
    fn judge(&mut self, engine: &RwLock<NodeEngine>) {
        let me = self.me();
        let member = self.is_member();
        let open: Vec<Arc<ChainLane>> = self.lanes.values().filter(|h| h.accepted.is_none()).map(|h| h.lane.clone()).collect();
        // Evidence that this node has to check itself, all of it side by side.
        let mut evidence: Vec<(Arc<ChainLane>, Option<Hash>, bool)> = Vec::new();
        for lane in open {
            let digest = lane.digest();
            let e = read_lock(engine);
            // Its own of before a split may come back from others.
            if lane.producer() == me {
                evidence.push((lane, None, false));
                continue;
            }
            let Some((environment, checkers)) = self.checkers(&e, &lane) else { continue };
            let waited = self.lanes.get(&digest).is_some_and(|h| h.since.elapsed() >= self.step());
            let mine = checkers.group.contains_key(&me) && (checkers.drawn.contains_key(&me) || waited);
            // One that follows and has the same platform, or a network without platforms, can
            // check for itself.
            let alone = !member && e.declared_platform(&lane.producer()).is_none();
            // Nobody else has its environment: its evidence proves it, against what the network
            // has approved.
            let nobody = checkers.group.is_empty();
            if mine || alone || nobody {
                evidence.push((lane, Some(environment), mine));
                continue;
            }
            drop(e);
            for accepted in [true, false] {
                let said = self.verdicts.get(&digest).into_iter().flat_map(BTreeMap::values);
                let voters: BTreeSet<Hash> = said.filter(|v| v.accepted == accepted).map(|v| v.checker).collect();
                if checkers.are_enough(&voters) {
                    self.set_accepted(&digest, accepted);
                    break;
                }
            }
        }
        let results: Vec<NodeResult<()>> = {
            let e = read_lock(engine);
            let e = &*e;
            let check = |(lane, environment, _): &(Arc<ChainLane>, Option<Hash>, bool)| {
                e.check_evidence(&lane.lane)?;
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
            // others take that one, it counts.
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
    }

    /// Apply every accepted lane whose turn it is.
    fn apply_lanes(&mut self, engine: &RwLock<NodeEngine>) {
        let mut waiting: Vec<Arc<ChainLane>> = self.lanes.values().filter(|h| h.accepted == Some(true)).map(|h| h.lane.clone()).collect();
        waiting.sort_by_key(|lane| (lane.head.number, lane.producer()));
        let mut e = write_lock(engine);
        let state = |e: &NodeEngine| (e.newest_block().0, e.lanes_ahead().len());
        let now = state(&e);
        waiting.retain(|lane| self.lanes.get(&lane.digest()).is_none_or(|held| held.misfit != Some(now)));
        let mut misfits = Vec::new();
        let mut wanted = BTreeSet::new();
        loop {
            let before = waiting.len();
            wanted.clear();
            waiting.retain(|lane| match e.add_lane(lane) {
                Ok(()) | Err(LaneTrouble::Old) => false,
                Err(LaneTrouble::Needs(producer, number)) => {
                    wanted.insert((producer, number));
                    true
                }
                Err(LaneTrouble::Wrong(error)) => {
                    tracing::warn!(validator = %hex::encode(lane.producer()), %error, "a lane does not fit the present state");
                    misfits.push(lane.digest());
                    false
                }
            });
            if waiting.len() == before {
                break;
            }
        }
        let now = state(&e);
        drop(e);
        for digest in misfits {
            self.lanes.entry(digest).and_modify(|held| held.misfit = Some(now));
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

    /// When to look around next if nothing arrives until then: at the next moment at which
    /// something is due.
    #[must_use]
    pub fn next_look(&self) -> Duration {
        if self.moved.get() {
            return Duration::ZERO;
        }
        let (step, since) = (self.step(), self.started.elapsed());
        let turns = (0..=self.validators.len().min(16) as u32).map(|rank| self.pause() + step * ((1 << rank.min(8)) - 1));
        let repeat = self.repeated.map_or(Duration::ZERO, |when| {
            let pause = step * 2 * (1 << self.repeats.min(16));
            since + pause.saturating_sub(when.elapsed())
        });
        let idle = self.timing.idle_interval;
        let due = turns.chain([repeat, idle, idle.max(step) * 2]).filter(|at| *at > since).min();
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
        for (_, at) in self.unanswered.extract_if(.., |(height, _)| *height <= up_to) {
            self.answers.note(at.elapsed());
        }
    }

    fn pause(&self) -> Duration {
        #[cfg(test)]
        return self.timing.pause;
        #[cfg(not(test))]
        Duration::ZERO
    }

    /// The order in which validators' checkpoints are taken at this height. Those last heard
    /// of come first.
    fn rank(&self, proposer: &Hash) -> u32 {
        let place = |v: &Hash| (!self.expected.contains(v), sha(&[b"aevor-turn", &self.base.block, v]));
        let own = place(proposer);
        u32::try_from(self.validators.iter().filter(|v| place(v) < own).count()).unwrap_or(u32::MAX)
    }

    /// Whether it is late enough for the validator of this rank. For each one that stays silent
    /// the wait doubles, so that a network which has become slow still finds together.
    fn waited_for(&self, rank: u32) -> bool {
        self.started.elapsed() >= self.pause() + self.step() * ((1 << rank.min(8)) - 1)
    }

    /// Publish the next checkpoint, if it is this validator's turn.
    fn propose(&mut self, engine: &RwLock<NodeEngine>) {
        let height = self.present(engine);
        let me = self.me();
        let taken = self.checkpoints.range((height, [0; 32])..=(height, [255; 32])).any(|(_, c)| c.base == self.base);
        let rank = self.rank(&me);
        if taken || !self.waited_for(rank) {
            return;
        }
        let before = self.confirmations_before();
        // They are on their way. But nobody waits for long.
        if before.is_none() && !self.waited_for(rank + 1) {
            return;
        }
        let (lanes, keys, changes) = {
            let e = read_lock(engine);
            let lanes: Vec<(Hash, Hash)> = e.lanes_ahead().iter().map(|lane| (lane.producer(), lane.digest())).collect();
            let new = self.announced.iter().filter(|(v, (key, _))| self.weights.contains_key(*v) && e.accepted_lane_key(v) != Some(*key) && !e.lane_key_is_closing(v));
            let closing = self.validators.iter().any(|v| e.lane_key_is_closing(v));
            (lanes, new.map(|(_, (_, answer))| answer.clone()).collect::<Vec<_>>(), closing || e.seats().next.is_some() || self.lists.len() > 1)
        };
        // What an open checkpoint covers becomes final with those that follow. It does not wait
        // for the pause of a quiet network.
        let unfinished = self.open.iter().any(|taken| taken.checkpoint.lanes().next().is_some());
        if lanes.is_empty() && keys.is_empty() && !changes && !unfinished && self.started.elapsed() < self.timing.idle_interval {
            return;
        }
        let mut round: Round = lanes;
        round.extend(keys.iter().filter_map(new_key).map(|(validator, key)| (validator, key_mark(&key))));
        let with: BTreeSet<Hash> = round.iter().map(|(v, _)| *v).collect();
        let there = self.heard.iter().chain([&me]).filter(|v| self.weights.contains_key(*v) && !with.contains(*v));
        round.extend(there.collect::<BTreeSet<_>>().into_iter().map(|v| (*v, WITHOUT_LANE)));
        if let Some(before) = &before {
            round.push(([0; 32], NAMES_ENOUGH));
            round.push(time_mark(self.time_after(before)));
        }
        round.sort_unstable();
        round.dedup();
        let before = before.unwrap_or_default();
        let mut checkpoint = Checkpoint { height, base: self.base, round, keys, before, proposer: me, enclave: self.enclave.lane_key(), proof: Vec::new() };
        let id = checkpoint.id();
        let Ok(proof) = self.enclave.sign_checkpoint(height, &id) else { return };
        checkpoint.proof = proof;
        self.send(&Message::Checkpoint(Box::new(checkpoint.clone())));
        self.checkpoints.insert((height, id), checkpoint);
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
            let fits = e.in_order(&wanted).is_some_and(|ordered| ordered.iter().all(|lane| e.add_lane(lane).is_ok()));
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

    /// Whether a checkpoint that changes the list covers all lanes that this node knows and
    /// that could touch what moves: those made before the change was known.
    fn covers_what_moves(checkpoint: &Checkpoint, engine: &RwLock<NodeEngine>) -> bool {
        let e = read_lock(engine);
        let Some(known) = e.moves_with(checkpoint.names_enough()) else { return true };
        let covered: BTreeSet<&Hash> = checkpoint.lanes().collect();
        e.lanes_ahead().iter().all(|lane| lane.head.base >= known || covered.contains(&lane.digest()))
    }

    /// Stand by a checkpoint: the one whose turn it is first. One for each height.
    fn confirm(&mut self, engine: &RwLock<NodeEngine>) -> NodeResult<()> {
        let height = self.present(engine);
        if !self.is_member() || self.journal.confirmed.is_some_and(|(newest, _)| newest >= height) {
            return Ok(());
        }
        let mut here: Vec<(u32, Hash)> = self
            .checkpoints
            .range((height, [0; 32])..=(height, [255; 32]))
            .filter(|((_, id), c)| c.base == self.base && !self.bad.contains(id) && self.weights.contains_key(&c.proposer))
            .map(|((_, id), c)| (self.rank(&c.proposer), *id))
            .collect();
        here.sort_unstable();
        let mut choice = None;
        for (rank, id) in here {
            let checkpoint = self.checkpoints[&(height, id)].clone();
            if self.waited_for(rank)
                && self.right_about_the_one_before(&checkpoint)
                && self.may_confirm(&checkpoint)
                && self.have_all(&checkpoint, engine)
                && Self::covers_what_moves(&checkpoint, engine)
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
        if let Some(parent) = self.parent().filter(|_| names_enough) {
            self.journal.locked = Some((parent.checkpoint.height, parent.id));
        }
        self.save()?;
        self.send(&Message::Confirmation(confirmation.clone()));
        self.unanswered.push((height, Instant::now()));
        self.confirmations.entry((height, id)).or_default().insert(confirmation.voter, confirmation);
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

    /// After a restart: the checkpoints this validator stood on that were not final. They are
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
            self.seen_height = self.seen_height.max(height);
            for key in &decision.checkpoint.keys {
                self.take_key(key.clone(), engine);
            }
            for lane in decision.lanes {
                let held = Held { lane: Arc::new(lane), accepted: Some(true), since: Instant::now(), misfit: None };
                self.lanes.insert(held.lane.digest(), held);
            }
            for confirmation in decision.confirmations {
                self.confirmations.entry((height, id)).or_default().insert(confirmation.voter, confirmation);
            }
            self.checkpoints.insert((height, id), decision.checkpoint);
            self.kept.insert((height, id));
        }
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
    /// second one become final: the last one it has seen confirmed by enough is below it, or
    /// something later that enough have confirmed.
    fn may_confirm(&self, checkpoint: &Checkpoint) -> bool {
        let Some((locked, id)) = self.journal.locked else { return true };
        let lowest = checkpoint.height - self.open.len() as u64;
        locked < lowest
            || self.open.iter().any(|taken| taken.id == id)
            || self.open.iter().map(|taken| &taken.checkpoint).chain([checkpoint]).any(|c| c.names_enough() && c.height > locked + 1)
    }

    /// Which of two branches to follow from the same place: the one with the later checkpoint
    /// that enough have confirmed, then the one more stand by, then the lower hash.
    fn worth(&self, height: u64, id: &Hash) -> (u64, u128, std::cmp::Reverse<Hash>) {
        let builds_on = |by: &BTreeMap<Hash, Confirmation>| by.values().any(|c| c.above.contains(&(height, *id)));
        let branch: Vec<_> = self
            .confirmations
            .range((height, [0; 32])..)
            .filter(|((h, other), by)| *h == height && other == id || *h > height && builds_on(by))
            .collect();
        let certified = branch.iter().filter(|((h, other), _)| self.has_enough(*h, other, &self.lists)).map(|((h, _), _)| *h + 1).max();
        let voters: BTreeSet<&Hash> = branch
            .iter()
            .flat_map(|((h, _), by)| by.values().filter(move |c| *h == height || c.above.contains(&(height, *id))))
            .map(|c| &c.voter)
            .collect();
        let support = voters.into_iter().filter_map(|v| self.weights.get(v)).fold(0u128, |sum, weight| sum.saturating_add(*weight));
        (certified.unwrap_or(0), support, std::cmp::Reverse(*id))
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

    /// Make final what is, change to another branch if it is worth more, and take the next
    /// checkpoint. Returns what the newest one did.
    fn go_on(&mut self, engine: &RwLock<NodeEngine>) -> NodeResult<Option<LaneRoundOutcome>> {
        let is_proven = |pair: &[Taken]| pair[1].checkpoint.names_enough() && self.has_enough(pair[1].checkpoint.height, &pair[1].id, &pair[1].lists);
        if let Some(newest) = self.open.windows(2).rposition(is_proven) {
            self.settle(engine, newest + 1)?;
        }
        for depth in 0..self.open.len() {
            let (height, id, base) = (self.open[depth].checkpoint.height, self.open[depth].id, self.open[depth].checkpoint.base);
            let others = self.checkpoints.range((height, [0; 32])..=(height, [255; 32]));
            let mut others = others.filter(|((_, other), c)| *other != id && c.base == base && !self.bad.contains(other)).peekable();
            // Weighing a long branch takes time. Mostly there is nothing to choose.
            if others.peek().is_none() {
                continue;
            }
            let own = self.worth(height, &id);
            let better = others.map(|((_, other), _)| (self.worth(height, other), *other)).filter(|(worth, _)| *worth > own).max();
            if let Some((_, other)) = better {
                let checkpoint = self.checkpoints[&(height, other)].clone();
                if self.decision(&checkpoint).is_some() {
                    tracing::info!(height, "the others hold another checkpoint; changing to it");
                    self.back_to(engine, depth)?;
                    return if self.take(engine, &checkpoint)? { Ok(Some(self.outcome(engine, &checkpoint))) } else { Ok(None) };
                }
                self.want_lanes_of(&checkpoint);
            }
        }
        self.take_next(engine)
    }

    /// Go on with a checkpoint for the present height: at once if enough have confirmed it,
    /// after a while with the one most stand by.
    fn take_next(&mut self, engine: &RwLock<NodeEngine>) -> NodeResult<Option<LaneRoundOutcome>> {
        let height = self.present(engine);
        let here: Vec<Hash> = self
            .checkpoints
            .range((height, [0; 32])..=(height, [255; 32]))
            .filter(|((_, id), _)| !self.bad.contains(id))
            .map(|((_, id), _)| *id)
            .collect();
        let on_mine = |id: &Hash| self.checkpoints[&(height, *id)].base == self.base;
        let confirmed = here.iter().copied().find(|id| on_mine(id) && self.has_enough(height, id, &self.lists));
        // With another state below something that is final here, one of the two is wrong. Which
        // of several open branches to follow is decided in `go_on`.
        let elsewhere = here.iter().any(|id| !on_mine(id) && self.has_enough(height, id, &self.lists));
        if confirmed.is_none() && elsewhere && self.open.is_empty() {
            return Err(self.require_resync("this node's state is not the one the validators have confirmed"));
        }
        let behind = self.seen_height > height;
        let patience = if behind { Duration::ZERO } else { self.step() };
        let choice = confirmed.or_else(|| {
            let known = here.iter().filter(|id| self.checkpoints[&(height, **id)].base == self.base && self.confirmations.contains_key(&(height, **id)));
            let best = known.max_by_key(|id| self.worth(height, id)).copied();
            best.filter(|_| self.started.elapsed() >= self.pause() + patience)
        });
        let Some(id) = choice else { return Ok(None) };
        let checkpoint = self.checkpoints[&(height, id)].clone();
        if self.decision(&checkpoint).is_none() {
            self.want_lanes_of(&checkpoint);
            return Ok(None);
        }
        // Without this node's own check or that of its platform's validators, a lane counts
        // only if enough stand by the checkpoint.
        let accepted = checkpoint.lanes().all(|digest| self.lanes[digest].accepted == Some(true));
        if !accepted && confirmed.is_none() || !self.right_about_the_one_before(&checkpoint) {
            return Ok(None);
        }
        if self.take(engine, &checkpoint)? {
            return Ok(Some(self.outcome(engine, &checkpoint)));
        }
        if confirmed.is_some() {
            return Err(self.require_resync("a checkpoint that most validators confirm does not apply here"));
        }
        Ok(None)
    }

    fn outcome(&self, engine: &RwLock<NodeEngine>, checkpoint: &Checkpoint) -> LaneRoundOutcome {
        let lanes = checkpoint.lanes().count();
        LaneRoundOutcome {
            ordered_lanes: Vec::new(),
            state_root: aevor_core::storage::MerkleRoot(read_lock(engine).checkpoint_root()),
            lanes_applied: lanes,
            objects_applied: checkpoint.lanes().filter_map(|d| self.lanes.get(d)).map(|h| h.lane.lane.delta.objects.len()).sum(),
        }
    }

    /// Apply a checkpoint on the present state, and put the other lanes back on top.
    /// `false`: it does not hold.
    fn take(&mut self, engine: &RwLock<NodeEngine>, checkpoint: &Checkpoint) -> NodeResult<bool> {
        let Some(mut decision) = self.decision(checkpoint) else { return Ok(false) };
        decision.lists.clone_from(&self.lists);
        let lanes: Vec<Arc<ChainLane>> = checkpoint.lanes().filter_map(|digest| self.lanes.get(digest)).map(|h| h.lane.clone()).collect();
        let keys = {
            let e = read_lock(engine);
            let new = |answer: &ServiceAnswer| {
                let (validator, key) = new_key(answer)?;
                Some(NewKey { validator, key, environment: e.environment_in(&answer.evidence)? })
            };
            checkpoint.keys.iter().map(new).collect::<Option<Vec<NewKey>>>()
        };
        let Some(keys) = keys else {
            self.bad.insert(checkpoint.id());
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
        let mut e = write_lock(engine);
        let ahead = e.back_to_checkpoint();
        let applied = e.open_checkpoint(&lanes, &keys, &checkpoint.round, &bytes, root);
        let id = checkpoint.id();
        if let Err(error) = applied {
            tracing::warn!(height = checkpoint.height, %error, "a checkpoint does not apply");
            self.bad.insert(id);
            self.reason = format!("checkpoint {}: {error}", checkpoint.height);
            self.on_top(&mut e, ahead);
            return Ok(false);
        }
        drop(e);
        self.moved.set(true);
        self.open.push(Taken { checkpoint: checkpoint.clone(), id, lists: self.lists.clone() });
        #[cfg(test)]
        tests::same_result(id, &read_lock(engine));
        self.begin_height(engine)?;
        let mut e = write_lock(engine);
        self.on_top(&mut e, ahead);
        drop(e);
        self.forget(engine);
        Ok(true)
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
            if let Err(why) = e.add_lane(&lane) {
                tracing::debug!(validator = %hex::encode(lane.producer()), number = lane.head.number, ?why, "a lane is not carried over");
                if lane.producer() == me {
                    self.start_anew = true;
                    self.lanes.remove(&lane.digest());
                    for tx in &lane.txs.all {
                        e.requeue(tx.clone());
                    }
                }
            }
        }
    }

    /// Undo open checkpoints until `keep` are left, and put their lanes on top.
    fn back_to(&mut self, engine: &RwLock<NodeEngine>, keep: usize) -> NodeResult<()> {
        let ahead = self.unwind(engine, keep)?;
        self.on_top(&mut write_lock(engine), ahead);
        Ok(())
    }

    /// Undo open checkpoints until `keep` are left. Returns all lanes that came after.
    fn unwind(&mut self, engine: &RwLock<NodeEngine>, keep: usize) -> NodeResult<Vec<Arc<ChainLane>>> {
        let mut e = write_lock(engine);
        let mut ahead = e.back_to_checkpoint();
        while self.open.len() > keep {
            let Some(undone) = self.open.pop() else { break };
            e.undo_checkpoint();
            let mut lanes: Vec<_> = undone.checkpoint.lanes().filter_map(|digest| self.lanes.get(digest)).map(|h| h.lane.clone()).collect();
            if let Some(ordered) = e.in_order(&lanes) {
                lanes = ordered;
            }
            lanes.extend(ahead);
            ahead = lanes;
        }
        drop(e);
        self.begin_height(engine)?;
        Ok(ahead)
    }

    /// Make the first `n` open checkpoints final: on disk, for good.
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
        // The one after them is what makes them final, and what clients check the state by.
        let next = self.open.get(n).and_then(|taken| Some((taken.checkpoint.height, self.decision(&taken.checkpoint)?)));
        let mut e = write_lock(engine);
        if let Some((height, decision)) = next {
            e.confirmed_by(height, decision.confirmations.into_iter().map(|c| (c.voter, c.signature)).collect());
        }
        e.close_oldest(&decisions)?;
        drop(e);
        // The state of the ones before these is on disk for certain now; that of these is on
        // its way. Until it is there, they stay among the kept.
        let on_disk = self.newest_final.as_ref().map(|taken| taken.checkpoint.height);
        self.newest_final = self.open.drain(..n).next_back();
        self.forget_kept(on_disk);
        self.forget(engine);
        Ok(())
    }

    /// The state is another one now.
    fn begin_height(&mut self, engine: &RwLock<NodeEngine>) -> NodeResult<()> {
        self.prepare(engine)?;
        self.started = Instant::now();
        self.repeats = 0;
        self.hinted = 0;
        // Whoever has confirmed or sent something for this height already is there.
        let height = self.present(engine);
        let early = self.confirmations.range((height, [0; 32])..).flat_map(|(_, by)| by.keys());
        let last = self.confirmations.range((height.saturating_sub(1), [0; 32])..(height, [0; 32])).flat_map(|(_, by)| by.keys());
        self.heard = early.chain(last).copied().collect();
        Ok(())
    }

    /// Drop what final checkpoints have settled.
    fn forget(&mut self, engine: &RwLock<NodeEngine>) {
        let height = self.present(engine);
        let final_height = height.saturating_sub(self.open.len() as u64);
        self.checkpoints.retain(|(h, _), _| *h >= final_height);
        self.confirmations.retain(|(h, _), _| *h + 2 >= final_height);
        self.served.retain(|h, _| *h + WINDOW >= final_height);
        {
            let e = read_lock(engine);
            let needed: BTreeSet<Hash> = self.open.iter().flat_map(|taken| taken.checkpoint.lanes().copied().collect::<Vec<_>>()).collect();
            self.lanes.retain(|digest, held| {
                let covered = e.covered_tip(&held.lane.producer()).0;
                needed.contains(digest) || held.lane.head.number > covered
            });
            let lanes = &self.lanes;
            self.verdicts.retain(|digest, _| lanes.contains_key(digest));
            self.unanswered.retain(|(at, _)| *at + 2 >= final_height);
            self.given.retain(|digest, _| lanes.contains_key(digest));
            let lists = &self.lists;
            self.shown.retain(|validator, _| lists.iter().any(|list| list.contains_key(validator)));
            self.announced.retain(|validator, (key, _)| e.accepted_lane_key(validator) != Some(*key));
            let announced: BTreeSet<Hash> = self.announced.values().map(|(key, _)| *key).collect();
            self.environments.retain(|key, _| announced.contains(key));
        }
    }

    /// After a restart: the newest final checkpoint, whose confirmations the next one names.
    fn remember_newest(&mut self, engine: &RwLock<NodeEngine>) {
        let Some(height) = self.present_height().checked_sub(1) else { return };
        let stored = read_lock(engine).decided_round(height).and_then(|bytes| bincode::deserialize::<Decision>(&bytes).ok());
        let Some(decision) = stored else { return };
        let id = decision.checkpoint.id();
        for confirmation in decision.confirmations {
            self.confirmations.entry((height, id)).or_default().insert(confirmation.voter, confirmation);
        }
        self.newest_final = Some(Taken { checkpoint: decision.checkpoint, id, lists: decision.lists });
    }

    #[cfg(test)]
    fn describe(&self, engine: &RwLock<NodeEngine>) -> String {
        use std::fmt::Write as _;
        let lowest = self.present_height() - self.open.len() as u64;
        let mut out = format!(
            "at {} final below {lowest}, seen {}, asked {:?}, confirmed {:?}, locked {:?}, reason {:?}",
            read_lock(engine).height(), self.seen_height, self.asked.map(|(h, _)| h), self.journal.confirmed.map(|(h, i)| (h, i[0])), self.journal.locked.map(|(h, i)| (h, i[0])), self.reason
        );
        for ((h, id), c) in self.checkpoints.range((lowest, [0; 32])..).take(14) {
            let mine = self.open.iter().any(|taken| taken.id == *id);
            let by = self.confirmations.get(&(*h, *id)).map_or(0, BTreeMap::len);
            let lanes = c.lanes().map(|d| self.lanes.get(d).map(|l| l.accepted)).collect::<Vec<_>>();
            let _ = write!(out, "\n   {h} {:3} on {:3} {} by {by} names {} worth {:?} lanes {lanes:?} bad {}", id[0], c.base.block[0], if mine { "OPEN" } else { "    " }, c.names_enough(), (self.worth(*h, id).0, self.worth(*h, id).1), self.bad.contains(id));
        }
        out
    }

    fn require_resync(&mut self, why: &str) -> NodeError {
        self.halted = true;
        if let Some(dir) = &self.dir {
            if let Err(error) = std::fs::write(dir.join(RESYNC_MARKER), why) {
                tracing::error!(%error, "cannot write the marker for rebuilding the state");
            }
        }
        trouble(format!("{why} ({}); restart this node and it will rebuild its state from the other validators", self.reason))
    }

    /// Ask for the checkpoint this node lacks.
    fn catch_up(&mut self, engine: &RwLock<NodeEngine>) {
        // The oldest that is not final here: the others may have taken another.
        let height = self.present(engine) - self.open.len() as u64;
        let quiet = self.started.elapsed() > self.timing.idle_interval.max(self.step()) * 2;
        let behind = self.seen_height > height || self.hinted > height || quiet;
        // For a mere hint it does not ask more often than an answer takes.
        let pause = if self.seen_height > height { self.step() / 10 } else { self.step() };
        let new = self.asked.is_none_or(|(asked, when)| asked != height || when.elapsed() >= pause);
        if behind && new {
            self.asked = Some((height, Instant::now()));
            self.ticks = self.ticks.wrapping_add(1);
            // Of a long stretch some at a time.
            let present = self.present(engine);
            let from = if self.open.len() as u64 > WINDOW { u64::from(self.ticks) * WINDOW / 2 % self.open.len() as u64 } else { 0 };
            // The first ones always: there the others' branch parts from this one, and without
            // that place nothing above it helps.
            let of_use = |h: &u64| *h < height + WINDOW || *h == present || (height + from..height + from + WINDOW).contains(h);
            for wanted in (height..=present).filter(of_use) {
                self.send(&Message::WantDecision(wanted));
            }
            // And what comes after, so that it is faster than those who go on meanwhile.
            for wanted in present + 1..=self.seen_height.max(self.hinted).min(present + WINDOW) {
                if !self.checkpoints.range((wanted, [0; 32])..=(wanted, [255; 32])).any(|((h, id), _)| self.confirmations.contains_key(&(*h, *id))) {
                    self.send(&Message::WantDecision(wanted));
                }
            }
        }
    }

    /// Ask for this node's seat back, if it was taken off the list while it was away and has
    /// caught up.
    fn come_back(&self, engine: &RwLock<NodeEngine>) {
        use aevor_crypto::agility::Signer;
        let lately = self.at_the_front.is_some_and(|when| when.elapsed() < self.timing.idle_interval.max(self.step()) * 2);
        let caught_up = lately && self.seen_height <= self.present(engine) + 1;
        if !caught_up || !self.again || !read_lock(engine).is_away(&self.me()) {
            return;
        }
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
        let nonce = aevor_core::primitives::Nonce(u64::try_from(now.as_millis()).unwrap_or(u64::MAX));
        let mut tx = aevor_core::transaction::Transaction::new_simple(self.keys.public_key_multi(), nonce, &[], &[], Action::Back.to_payload());
        tx.tx_type = aevor_core::transaction::TransactionType::Governance;
        tx.chain_id = read_lock(engine).chain_id();
        self.send(&Message::Back(Box::new(aevor_crypto::agility::sign_without_program(tx, &self.keys))));
    }

    /// Say again what others may have missed.
    fn repeat(&self, engine: &RwLock<NodeEngine>) {
        let me = self.me();
        let covered = read_lock(engine).covered_tip(&me).0;
        for held in self.lanes.values().filter(|h| h.lane.producer() == me && h.lane.head.number > covered) {
            self.send_with_verdicts(held);
        }
        let height = self.present(engine);
        let from = height.saturating_sub(self.open.len() as u64);
        for ((_, id), checkpoint) in self.checkpoints.range((from, [0; 32])..) {
            if checkpoint.proposer == me {
                self.send(&Message::Checkpoint(Box::new(checkpoint.clone())));
            }
            if let Some(own) = self.confirmations.get(&(checkpoint.height, *id)).and_then(|by| by.get(&me)) {
                self.send(&Message::Confirmation(own.clone()));
            }
        }
    }

    /// Advance as far as the messages received so far allow.
    ///
    /// # Errors
    /// Production and storage failures, and the need to rebuild the state.
    pub fn tick(&mut self, engine: &RwLock<NodeEngine>) -> NodeResult<Progress> {
        if self.halted {
            // It waits for its operator, and does not look around without end meanwhile.
            self.moved.set(false);
            return Ok(Progress::Waiting(self.validators.len()));
        }
        if self.prepared_for.is_none() {
            self.begin_height(engine)?;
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
        self.note_answers();
        self.judge(engine);
        self.apply_lanes(engine);
        for tx in write_lock(engine).take_for_other_homes() {
            self.send(&Message::Transaction(Box::new(tx)));
        }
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

/// Who may vouch for a lane, and what each counts.
struct Checkers {
    drawn: BTreeMap<Hash, u128>,
    /// Every validator with the environment of its producer, except the producer.
    group: BTreeMap<Hash, u128>,
}

impl Checkers {
    /// Two thirds of those drawn, by stake.
    fn are_enough(&self, voters: &BTreeSet<Hash>) -> bool {
        // Only those drawn. If all others counted as well, two groups that share nobody could
        // approve two lanes. Whoever is drawn and gone is replaced by the next draw.
        let whole = self.drawn.values().fold(0u128, |sum, w| sum.saturating_add(*w));
        let by = self.drawn.iter().filter(|(v, _)| voters.contains(*v)).fold(0u128, |sum, (_, w)| sum.saturating_add(*w));
        whole > 0 && whole - by <= whole / 3
    }
}

#[cfg(test)]
mod tests;
