//! Agreement on each round: which validators' lanes it contains.
//!
//! Every validator produces one lane per height. The set of lanes is then
//! agreed with the Tendermint algorithm (propose, prevote, precommit, with
//! locking and round changes), one vote per genesis validator. A decision needs
//! more than two thirds of the validators, so a network of `n` keeps running
//! with fewer than `n / 3` of them offline or faulty. With three validators or
//! fewer, all of them are needed.
//!
//! Every decision is stored with its lanes and precommit signatures. A node
//! that was away replays them.
//!
//! A node applies its own lane when it produces it. If the network decides a
//! round without that lane and the lane changed state, the node's state has
//! left the chain: it writes [`RESYNC_MARKER`] and stops taking part until it is
//! restarted, when it rebuilds from the stored decisions of its peers.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use crate::engine::LaneTxs;
use aevor_crypto::hash::Blake3Hasher;
use aevor_crypto::signatures::Ed25519KeyPair;
use aevor_network::gossip::{MessageTransport, NetworkMessage};
use serde::{Deserialize, Serialize};

use crate::engine::{LaneBlock, LaneRoundOutcome, NodeEngine, VerifiedLane};
use crate::{NodeError, NodeResult};

/// File in the data directory telling the next start to rebuild the state.
pub const RESYNC_MARKER: &str = "resync-required";
/// Ticks between repeats of this node's messages for the current height.
const REPEAT_TICKS: u32 = 20;
/// Rounds ahead of the current one whose messages are kept.
const ROUND_WINDOW: u32 = 100;

type Hash = [u8; 32];

/// The lanes of a round, as `(producer, lane hash)` sorted by producer.
pub type Value = Vec<(Hash, Hash)>;

/// Waiting times of the protocol.
#[derive(Clone, Copy, Debug)]
pub struct RoundTiming {
    /// Shortest time between a decision and the next lane.
    pub min_interval: Duration,
    /// Longest wait for a transaction before producing an empty lane.
    pub idle_interval: Duration,
    /// How long the proposer waits for every lane before proposing without some.
    pub collect: Duration,
    /// Base timeout of each voting step; it grows with the round number.
    pub step: Duration,
}

impl RoundTiming {
    /// Timing for a live network with the given round interval.
    #[must_use]
    pub fn live(min_interval: Duration) -> Self {
        Self {
            min_interval,
            idle_interval: Duration::from_secs(5).max(min_interval),
            collect: Duration::from_secs(3),
            step: Duration::from_secs(2),
        }
    }

    /// Short waits, for tests.
    #[must_use]
    pub fn fast() -> Self {
        Self {
            min_interval: Duration::ZERO,
            idle_interval: Duration::ZERO,
            collect: Duration::from_millis(100),
            step: Duration::from_millis(100),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
enum VoteKind {
    Prevote,
    Precommit,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Vote {
    height: u64,
    round: u32,
    kind: VoteKind,
    /// `None` is a vote for nothing.
    id: Option<Hash>,
    voter: Hash,
    signature: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Proposal {
    height: u64,
    round: u32,
    value: Value,
    /// The round in which this value last had a prevote quorum.
    valid_round: Option<u32>,
    proposer: Hash,
    signature: Vec<u8>,
}

#[derive(Clone, Serialize, Deserialize)]
struct LaneMessage {
    height: u64,
    /// The producer's ledger digest before it built the lane.
    ledger: Hash,
    lane: LaneBlock,
    /// What the lane claims to have executed; the receiver executes it too.
    txs: LaneTxs,
}

/// A decided round, self-certifying.
#[derive(Clone, Serialize, Deserialize)]
struct Decision {
    height: u64,
    round: u32,
    value: Value,
    lanes: Vec<(LaneBlock, LaneTxs)>,
    precommits: Vec<Vote>,
}

#[derive(Serialize, Deserialize)]
enum Message {
    Lane(Box<LaneMessage>),
    Proposal(Proposal),
    Vote(Vote),
    /// Send me the decision of this height, or this lane.
    WantDecision(u64),
    WantLane(u64, Hash),
    Decision(Box<Decision>),
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, Debug)]
enum Step {
    #[default]
    Propose,
    Prevote,
    Precommit,
}

/// What must survive a restart: a validator must never offer two lanes for one
/// height or vote twice for one step.
#[derive(Default, Serialize, Deserialize)]
struct Journal {
    height: u64,
    /// This node's lane for `height`, its transactions and the ledger digest
    /// it was built on.
    own: Option<(LaneBlock, LaneTxs, Hash)>,
    round: u32,
    step: Step,
    locked: Option<(u32, Value)>,
    valid: Option<(u32, Value)>,
    votes: Vec<Vote>,
    proposals: Vec<Proposal>,
}

/// A lane of the current height that this node has executed itself.
struct Held {
    verified: VerifiedLane,
    /// The ledger digest its producer built it on.
    ledger: Hash,
}

impl Held {
    fn message(&self, height: u64) -> Message {
        let (lane, txs) = (self.verified.lane.clone(), self.verified.txs.clone());
        Message::Lane(Box::new(LaneMessage { height, ledger: self.ledger, lane, txs }))
    }
}

/// What one [`RoundDriver::tick`] did.
#[derive(Debug)]
pub enum RoundProgress {
    /// A round was decided and applied.
    Completed(LaneRoundOutcome),
    /// Still collecting lanes or votes; this many validators have not sent a
    /// lane for the current height.
    Waiting(usize),
}

/// Runs one validator's side of the rounds.
pub struct RoundDriver<T: MessageTransport> {
    transport: T,
    keys: Ed25519KeyPair,
    lane_id: u32,
    /// The validators of the current height, sorted.
    validators: Vec<Hash>,
    /// Validator sets by the height they take effect, oldest first.
    schedule: Vec<(u64, Vec<Hash>)>,
    timing: RoundTiming,
    dir: Option<PathBuf>,
    journal: Journal,
    /// Verified lanes of the current height by hash.
    lanes: HashMap<Hash, Held>,
    proposals: BTreeMap<u32, Proposal>,
    votes: BTreeMap<(u32, VoteKind), HashMap<Hash, Vote>>,
    /// Messages for the next height, replayed once this one is decided.
    early: Vec<Message>,
    /// Decisions received or made, for heights not yet applied.
    decided: BTreeMap<u64, Decision>,
    /// Decisions kept in memory when there is no directory.
    memory: BTreeMap<u64, Decision>,
    served: BTreeSet<u64>,
    behind: bool,
    /// Valid proposals this node has already judged, by round.
    started: Instant,
    last_decision: Instant,
    prevote_timer: Option<Instant>,
    precommit_timer: Option<Instant>,
    polka_seen: bool,
    ticks: u32,
    halted: bool,
}

fn sha(parts: &[&[u8]]) -> Hash {
    let mut h = Blake3Hasher::new();
    for part in parts {
        h.update(&(part.len() as u64).to_le_bytes());
        h.update(part);
    }
    h.finalize().0 .0
}

fn lane_hash(lane: &LaneBlock) -> Hash {
    sha(&[b"aevor-lane", &bincode::serialize(lane).unwrap_or_default()])
}

fn value_id(height: u64, value: &Value) -> Hash {
    sha(&[b"aevor-round-value", &height.to_le_bytes(), &bincode::serialize(value).unwrap_or_default()])
}

fn vote_bytes(height: u64, round: u32, kind: VoteKind, id: Option<Hash>) -> Hash {
    sha(&[
        b"aevor-round-vote",
        &height.to_le_bytes(),
        &round.to_le_bytes(),
        &[kind as u8, u8::from(id.is_some())],
        &id.unwrap_or_default(),
    ])
}

fn proposal_bytes(height: u64, round: u32, value: &Value, valid_round: Option<u32>) -> Hash {
    sha(&[
        b"aevor-round-proposal",
        &round.to_le_bytes(),
        &value_id(height, value),
        &bincode::serialize(&valid_round).unwrap_or_default(),
    ])
}

fn signed_by(key: &Hash, message: &Hash, signature: &[u8]) -> bool {
    <[u8; 64]>::try_from(signature).is_ok_and(|s| Ed25519KeyPair::verify_raw(key, message, &s))
}

fn write_file(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)
}

fn read_lock(engine: &RwLock<NodeEngine>) -> std::sync::RwLockReadGuard<'_, NodeEngine> {
    engine.read().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn write_lock(engine: &RwLock<NodeEngine>) -> std::sync::RwLockWriteGuard<'_, NodeEngine> {
    engine.write().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn network_error(reason: impl Into<String>) -> NodeError {
    NodeError::SubsystemCrash { subsystem: "network".to_string(), reason: reason.into() }
}

impl<T: MessageTransport> RoundDriver<T> {
    /// `validators` are the Ed25519 producer keys of the network; messages from
    /// any other key are ignored. `dir` holds the journal and the decided
    /// rounds; without it they are kept in memory only.
    pub fn new(
        transport: T,
        keys: Ed25519KeyPair,
        lane_id: u32,
        validators: impl IntoIterator<Item = Hash>,
        dir: Option<PathBuf>,
        timing: RoundTiming,
    ) -> Self {
        let mut set: BTreeSet<Hash> = validators.into_iter().collect();
        if set.is_empty() {
            set.insert(keys.public_key_bytes());
        }
        if let Some(dir) = &dir {
            if let Err(error) = std::fs::create_dir_all(dir.join("rounds")) {
                tracing::error!(%error, "cannot create the round directory");
            }
        }
        let journal: Journal = dir
            .as_ref()
            .and_then(|d| std::fs::read(d.join("round-journal.bin")).ok())
            .and_then(|b| bincode::deserialize(&b).ok())
            .unwrap_or_default();
        let mut driver = Self {
            transport,
            keys,
            lane_id,
            validators: set.iter().copied().collect(),
            schedule: vec![(0, set.into_iter().collect())],
            timing,
            dir,
            journal,
            lanes: HashMap::new(),
            proposals: BTreeMap::new(),
            votes: BTreeMap::new(),
            early: Vec::new(),
            decided: BTreeMap::new(),
            memory: BTreeMap::new(),
            served: BTreeSet::new(),
            behind: false,
            started: Instant::now(),
            last_decision: Instant::now(),
            prevote_timer: None,
            precommit_timer: None,
            polka_seen: false,
            ticks: 0,
            halted: false,
        };
        driver.restore();
        driver
    }

    /// Replace the validator set from the given heights on. Every validator
    /// must be given the same changes before the first of them takes effect.
    #[must_use]
    pub fn with_changes(mut self, changes: impl IntoIterator<Item = (u64, Vec<Hash>)>) -> Self {
        for (from, keys) in changes {
            let mut set: Vec<Hash> = keys.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
            set.sort_unstable();
            if !set.is_empty() {
                self.schedule.push((from, set));
            }
        }
        self.schedule.sort_by_key(|(from, _)| *from);
        self.validators = self.set_at(self.journal.height).to_vec();
        self
    }

    fn set_at(&self, height: u64) -> &[Hash] {
        self.schedule.iter().rev().find(|(from, _)| *from <= height).map_or(&[], |(_, set)| set)
    }

    /// Whether this node votes and produces at the current height. A node
    /// outside the set only follows.
    fn is_member(&self) -> bool {
        self.validators.contains(&self.me())
    }

    fn restore(&mut self) {
        for vote in self.journal.votes.clone() {
            self.votes.entry((vote.round, vote.kind)).or_default().insert(vote.voter, vote);
        }
        for proposal in self.journal.proposals.clone() {
            self.proposals.insert(proposal.round, proposal);
        }
    }

    fn save(&self) -> NodeResult<()> {
        let Some(dir) = &self.dir else { return Ok(()) };
        let bytes = bincode::serialize(&self.journal).map_err(|e| network_error(e.to_string()))?;
        write_file(&dir.join("round-journal.bin"), &bytes)
            .map_err(|e| network_error(format!("cannot save the round journal: {e}")))
    }

    /// More than two thirds of the validators.
    fn quorum(&self) -> usize {
        self.validators.len() * 2 / 3 + 1
    }

    /// Enough validators that at least one of them is honest.
    fn one_honest(&self) -> usize {
        (self.validators.len() - 1) / 3 + 1
    }

    fn proposer(&self, height: u64, round: u32) -> Hash {
        let n = self.validators.len() as u64;
        let index = (height % n + u64::from(round) % n) % n;
        self.validators[usize::try_from(index).unwrap_or(0)]
    }

    fn me(&self) -> Hash {
        self.keys.public_key_bytes()
    }

    fn send(&self, message: &Message) {
        match bincode::serialize(message) {
            Ok(bytes) => self.transport.broadcast(NetworkMessage::Block(bytes)),
            Err(error) => tracing::error!(%error, "could not encode a round message"),
        }
    }

    fn stored(&self, height: u64) -> Option<Decision> {
        match &self.dir {
            Some(dir) => std::fs::read(dir.join("rounds").join(height.to_string()))
                .ok()
                .and_then(|b| bincode::deserialize(&b).ok()),
            None => self.memory.get(&height).cloned(),
        }
    }

    fn store(&mut self, decision: &Decision) -> NodeResult<()> {
        let Some(dir) = &self.dir else {
            self.memory.insert(decision.height, decision.clone());
            return Ok(());
        };
        let bytes = bincode::serialize(decision).map_err(|e| network_error(e.to_string()))?;
        write_file(&dir.join("rounds").join(decision.height.to_string()), &bytes)
            .map_err(|e| network_error(format!("cannot store a decided round: {e}")))
    }

    /// Whether the precommits of `decision` really commit its lanes.
    fn certified(&self, decision: &Decision) -> bool {
        let id = value_id(decision.height, &decision.value);
        let message = vote_bytes(decision.height, decision.round, VoteKind::Precommit, Some(id));
        let voters: BTreeSet<Hash> = decision
            .precommits
            .iter()
            .filter(|v| self.set_at(decision.height).contains(&v.voter) && signed_by(&v.voter, &message, &v.signature))
            .map(|v| v.voter)
            .collect();
        let lanes: Value = sorted_value(decision.lanes.iter().map(|(l, _)| l));
        voters.len() > self.set_at(decision.height).len() * 2 / 3 && lanes == decision.value
    }

    fn receive(&mut self, engine: &RwLock<NodeEngine>, roots: &aevor_tee::evidence::TeeTrustRoots) {
        for msg in self.transport.drain_inbound() {
            let NetworkMessage::Block(bytes) = msg else { continue };
            let Ok(message) = bincode::deserialize::<Message>(&bytes) else { continue };
            self.handle(message, engine, roots);
        }
    }

    fn handle(&mut self, message: Message, engine: &RwLock<NodeEngine>, roots: &aevor_tee::evidence::TeeTrustRoots) {
        let height = self.journal.height;
        let at = match &message {
            Message::Lane(m) => m.height,
            Message::Proposal(p) => p.height,
            Message::Vote(v) => v.height,
            Message::WantDecision(h) => {
                if *h < height && self.served.insert(*h) {
                    if let Some(decision) = self.stored(*h) {
                        self.send(&Message::Decision(Box::new(decision)));
                    }
                }
                return;
            }
            Message::WantLane(h, hash) => {
                if *h == height {
                    if let Some(held) = self.lanes.get(hash) {
                        self.send(&held.message(height));
                    }
                }
                return;
            }
            Message::Decision(d) => {
                // Far-ahead decisions are asked for again later.
                if d.height >= height && d.height <= height + 8 && self.certified(d) {
                    self.decided.insert(d.height, d.as_ref().clone());
                }
                return;
            }
        };
        if at < height {
            // A peer is still on an older height: give it the decision.
            if self.served.insert(at) {
                if let Some(decision) = self.stored(at) {
                    self.send(&Message::Decision(Box::new(decision)));
                }
            }
            return;
        }
        if at > height {
            // Only a sign that this node is behind; a validator of that height
            // must have signed it.
            let set = self.set_at(at).to_vec();
            let trusted = match &message {
                Message::Vote(v) => set.contains(&v.voter) && self.vote_is_signed(v),
                Message::Lane(m) => set.contains(&m.lane.attestation.producer.0) && m.lane.attestation.verify(roots),
                Message::Proposal(p) => set.contains(&p.proposer),
                _ => false,
            };
            if trusted {
                self.behind = true;
                if at == height + 1 && self.early.len() < 4 * set.len() {
                    self.early.push(message);
                }
            }
            return;
        }
        match message {
            Message::Lane(m) => {
                let producer = m.lane.attestation.producer.0;
                if !self.validators.contains(&producer) {
                    tracing::warn!(producer = %hex::encode(producer), "ignored a lane from a key that is not a validator");
                    return;
                }
                // Signed by its producer, at most two versions of each so nobody
                // can fill the table, and only what its attestation supports.
                let hash = lane_hash(&m.lane);
                let held = self.lanes.values().filter(|h| h.verified.lane.attestation.producer.0 == producer).count();
                if held < 2 && !self.lanes.contains_key(&hash) && m.lane.attestation.verify(roots) {
                    let verified = write_lock(engine).verify_lane(&m.lane, m.txs);
                    match verified {
                        Ok(verified) => {
                            self.lanes.insert(hash, Held { verified, ledger: m.ledger });
                        }
                        Err(error) => tracing::warn!(
                            validator = %hex::encode(producer), %error,
                            "refused a lane; if this repeats, check that genesis and chain settings are identical"
                        ),
                    }
                }
            }
            Message::Proposal(p) => {
                if p.round <= self.journal.round + ROUND_WINDOW && self.proposal_is_genuine(&p) {
                    self.proposals.entry(p.round).or_insert(p);
                }
            }
            Message::Vote(v) if v.round <= self.journal.round + ROUND_WINDOW && self.vote_is_genuine(&v) => {
                self.votes.entry((v.round, v.kind)).or_default().entry(v.voter).or_insert(v);
            }
            _ => {}
        }
    }

    fn vote_is_genuine(&self, vote: &Vote) -> bool {
        self.validators.contains(&vote.voter) && self.vote_is_signed(vote)
    }

    #[allow(clippy::unused_self)]
    fn vote_is_signed(&self, vote: &Vote) -> bool {
        signed_by(&vote.voter, &vote_bytes(vote.height, vote.round, vote.kind, vote.id), &vote.signature)
    }

    fn proposal_is_genuine(&self, p: &Proposal) -> bool {
        p.proposer == self.proposer(p.height, p.round)
            && p.value.len() <= self.validators.len()
            && signed_by(&p.proposer, &proposal_bytes(p.height, p.round, &p.value, p.valid_round), &p.signature)
    }

    fn count(&self, round: u32, kind: VoteKind, id: Option<Hash>) -> usize {
        self.votes.get(&(round, kind)).map_or(0, |v| v.values().filter(|x| x.id == id).count())
    }

    fn any(&self, round: u32, kind: VoteKind) -> usize {
        self.votes.get(&(round, kind)).map_or(0, HashMap::len)
    }

    fn vote(&mut self, kind: VoteKind, id: Option<Hash>) -> NodeResult<()> {
        let (height, round, voter) = (self.journal.height, self.journal.round, self.me());
        self.journal.step = if kind == VoteKind::Prevote { Step::Prevote } else { Step::Precommit };
        if self.journal.votes.iter().any(|v| v.round == round && v.kind == kind) {
            return Ok(());
        }
        let signature = self.keys.sign(&vote_bytes(height, round, kind, id)).0 .0.to_vec();
        let vote = Vote { height, round, kind, id, voter, signature };
        self.journal.votes.push(vote.clone());
        // Saved before it leaves, so a restart cannot vote differently.
        self.save()?;
        self.votes.entry((round, kind)).or_default().insert(voter, vote.clone());
        self.send(&Message::Vote(vote));
        Ok(())
    }

    fn start_round(&mut self, round: u32) {
        self.journal.round = round;
        self.journal.step = Step::Propose;
        self.started = Instant::now();
        self.prevote_timer = None;
        self.precommit_timer = None;
        self.polka_seen = false;
    }

    /// Whether the lanes apply together on the current state.
    fn apply_together(engine: &RwLock<NodeEngine>, lanes: &[LaneBlock]) -> NodeResult<()> {
        let engine = read_lock(engine);
        let Some((first, rest)) = lanes.split_first() else { return Ok(()) };
        engine.check_foreign_lanes_against_own(first, rest, engine.state_root().0 .0)
    }

    /// Whether `value` is a round this node can apply.
    fn valid(&self, engine: &RwLock<NodeEngine>, value: &Value) -> bool {
        let Some((_, _, ledger)) = &self.journal.own else { return false };
        if value.len() < self.quorum() || !value.windows(2).all(|w| w[0].0 < w[1].0) {
            return false;
        }
        let mut lanes = Vec::with_capacity(value.len());
        for (producer, hash) in value {
            let Some(held) = self.lanes.get(hash) else { return false };
            if held.verified.lane.attestation.producer.0 != *producer || held.ledger != *ledger {
                return false;
            }
            lanes.push(held.verified.lane.clone());
        }
        let checked = Self::apply_together(engine, &lanes);
        if let Err(error) = &checked {
            tracing::warn!(%error, "a proposed round does not apply");
        }
        checked.is_ok()
    }

    /// The proposer's choice: its own lane and every held lane that applies
    /// with those already chosen.
    fn compose(&self, engine: &RwLock<NodeEngine>) -> Option<Value> {
        let (own, _, ledger) = self.journal.own.as_ref()?;
        let me = self.me();
        let mut candidates: Vec<&Held> = self
            .lanes
            .values()
            .filter(|h| h.verified.lane.attestation.producer.0 != me && h.ledger == *ledger)
            .collect();
        candidates.sort_by_key(|h| h.verified.lane.attestation.producer.0);
        let mut chosen = vec![own.clone()];
        for held in candidates {
            let lane = &held.verified.lane;
            if chosen.iter().any(|c| c.attestation.producer == lane.attestation.producer) {
                continue;
            }
            chosen.push(lane.clone());
            if let Err(error) = Self::apply_together(engine, &chosen) {
                tracing::warn!(%error, "left a lane out of the round");
                chosen.pop();
            }
        }
        (chosen.len() >= self.quorum()).then(|| sorted_value(chosen.iter()))
    }

    fn propose(&mut self, engine: &RwLock<NodeEngine>) -> NodeResult<()> {
        let (height, round) = (self.journal.height, self.journal.round);
        if self.proposer(height, round) != self.me() || self.journal.proposals.iter().any(|p| p.round == round) {
            return Ok(());
        }
        let (value, valid_round) = if let Some((r, v)) = &self.journal.valid { (v.clone(), Some(*r)) } else {
            let producers = self.producers();
            if producers.len() < self.validators.len() && self.started.elapsed() < self.timing.collect {
                return Ok(());
            }
            let Some(value) = self.compose(engine) else { return Ok(()) };
            (value, None)
        };
        let signature = self.keys.sign(&proposal_bytes(height, round, &value, valid_round)).0 .0.to_vec();
        let proposal = Proposal { height, round, value, valid_round, proposer: self.me(), signature };
        self.journal.proposals.push(proposal.clone());
        self.save()?;
        self.proposals.insert(round, proposal.clone());
        self.send(&Message::Proposal(proposal));
        Ok(())
    }

    /// The validators whose lane for this height is held.
    fn producers(&self) -> BTreeSet<Hash> {
        self.lanes.values().map(|h| h.verified.lane.attestation.producer.0).collect()
    }

    /// Ask for any lane a proposal names that this node does not hold.
    fn want_missing(&self, value: &Value) {
        for (_, hash) in value {
            if !self.lanes.contains_key(hash) {
                self.send(&Message::WantLane(self.journal.height, *hash));
            }
        }
    }

    fn holds(&self, value: &Value) -> bool {
        value.iter().all(|(_, hash)| self.lanes.contains_key(hash))
    }

    /// The Tendermint rules that apply to the messages held now.
    fn step_rules(&mut self, engine: &RwLock<NodeEngine>) -> NodeResult<()> {
        let step = self.timing.step;
        let quorum = self.quorum();
        // Others have moved on to a later round.
        let later = self
            .votes
            .keys()
            .map(|(r, _)| *r)
            .filter(|r| *r > self.journal.round)
            .filter(|r| {
                let voters: BTreeSet<&Hash> = [VoteKind::Prevote, VoteKind::Precommit]
                    .iter()
                    .filter_map(|k| self.votes.get(&(*r, *k)))
                    .flat_map(HashMap::keys)
                    .collect();
                voters.len() >= self.one_honest()
            })
            .max();
        if let Some(round) = later {
            self.start_round(round);
        }
        self.propose(engine)?;
        let round = self.journal.round;
        let timeout = step + step / 2 * round.min(20);

        if let Some(p) = self.proposals.get(&round).cloned() {
            let id = value_id(p.height, &p.value);
            if self.journal.step == Step::Propose {
                let justified = match p.valid_round {
                    None => true,
                    Some(vr) => vr < round && self.count(vr, VoteKind::Prevote, Some(id)) >= quorum,
                };
                if justified {
                    if self.holds(&p.value) {
                        let unlocked = match (&self.journal.locked, p.valid_round) {
                            (None, _) => true,
                            (Some((r, v)), vr) => *v == p.value || vr.is_some_and(|vr| *r <= vr),
                        };
                        let ok = unlocked && self.valid(engine, &p.value);
                        self.vote(VoteKind::Prevote, ok.then_some(id))?;
                    } else {
                        self.want_missing(&p.value);
                    }
                }
            }
            if !self.polka_seen
                && self.journal.step != Step::Propose
                && self.count(round, VoteKind::Prevote, Some(id)) >= quorum
                && self.holds(&p.value)
                && self.valid(engine, &p.value)
            {
                self.polka_seen = true;
                self.journal.valid = Some((round, p.value.clone()));
                if self.journal.step == Step::Prevote {
                    self.journal.locked = Some((round, p.value.clone()));
                    self.vote(VoteKind::Precommit, Some(id))?;
                }
                self.save()?;
            }
        }

        if self.journal.step == Step::Propose && self.started.elapsed() >= self.timing.collect + timeout {
            self.vote(VoteKind::Prevote, None)?;
        }
        if self.journal.step == Step::Prevote {
            if self.count(round, VoteKind::Prevote, None) >= quorum {
                self.vote(VoteKind::Precommit, None)?;
            } else if self.any(round, VoteKind::Prevote) >= quorum {
                let since = *self.prevote_timer.get_or_insert_with(Instant::now);
                if since.elapsed() >= timeout {
                    self.vote(VoteKind::Precommit, None)?;
                }
            }
        }
        if self.any(round, VoteKind::Precommit) >= quorum {
            let since = *self.precommit_timer.get_or_insert_with(Instant::now);
            if since.elapsed() >= timeout {
                self.start_round(round + 1);
                self.save()?;
            }
        }
        Ok(())
    }

    /// A proposal with a precommit quorum, in any round.
    fn find_decision(&self) -> Option<Decision> {
        for (round, p) in &self.proposals {
            let id = value_id(p.height, &p.value);
            if self.count(*round, VoteKind::Precommit, Some(id)) < self.quorum() {
                continue;
            }
            if !self.holds(&p.value) {
                self.want_missing(&p.value);
                continue;
            }
            let lanes = p
                .value
                .iter()
                .filter_map(|(_, h)| self.lanes.get(h).map(|x| (x.verified.lane.clone(), x.verified.txs.clone())))
                .collect();
            let precommits = self
                .votes
                .get(&(*round, VoteKind::Precommit))?
                .values()
                .filter(|v| v.id == Some(id))
                .cloned()
                .collect();
            return Some(Decision { height: p.height, round: *round, value: p.value.clone(), lanes, precommits });
        }
        None
    }

    fn require_resync(&mut self, why: &str) -> NodeError {
        self.halted = true;
        if let Some(dir) = &self.dir {
            if let Err(error) = std::fs::write(dir.join(RESYNC_MARKER), why) {
                tracing::error!(%error, "cannot write the resync marker");
            }
        }
        network_error(format!("{why}; restart this node and it will rebuild its state from the other validators"))
    }

    fn apply(&mut self, engine: &RwLock<NodeEngine>, decision: &Decision) -> NodeResult<LaneRoundOutcome> {
        let mut lanes = Vec::with_capacity(decision.lanes.len());
        for (lane, txs) in &decision.lanes {
            let verified = if let Some(held) = self.lanes.get(&lane_hash(lane)) {
                held.verified.clone()
            } else {
                let checked = write_lock(engine).verify_lane(lane, txs.clone());
                checked.map_err(|error| {
                    self.require_resync(&format!("a decided round does not check out here ({error})"))
                })?
            };
            lanes.push(verified);
        }
        self.store(decision)?;
        let committed = write_lock(engine).commit_round(lanes);
        let outcome = committed
            .map_err(|error| self.require_resync(&format!("a decided round does not apply here ({error})")))?;
        // Transactions in a lane the round left out wait for the next one.
        if let Some((own, txs, _)) = &self.journal.own {
            if !decision.lanes.iter().any(|(l, _)| lane_hash(l) == lane_hash(own)) {
                let mut engine = write_lock(engine);
                for tx in &txs.all {
                    let _ = engine.submit(tx.clone());
                }
            }
        }
        self.advance(decision.height + 1)?;
        Ok(outcome)
    }

    fn advance(&mut self, height: u64) -> NodeResult<()> {
        self.journal = Journal { height, ..Journal::default() };
        self.validators = self.set_at(height).to_vec();
        self.save()?;
        self.lanes.clear();
        self.proposals.clear();
        self.votes.clear();
        self.served.clear();
        self.decided.retain(|h, _| *h >= height);
        self.behind = !self.decided.is_empty();
        self.last_decision = Instant::now();
        self.start_round(0);
        Ok(())
    }

    fn produce(&mut self, engine: &RwLock<NodeEngine>) -> NodeResult<()> {
        let (verified, ledger) = {
            let mut e = write_lock(engine);
            let ledger = e.ledger_digest();
            e.set_attestation_key(self.keys.clone());
            let txs = e.drain_mempool();
            (e.build_lane(self.lane_id, txs)?, ledger)
        };
        self.journal.own = Some((verified.lane.clone(), verified.txs.clone(), ledger));
        // Saved before it leaves, so a restart cannot offer a different one.
        self.save()?;
        let held = Held { verified, ledger };
        self.send(&held.message(self.journal.height));
        self.lanes.insert(lane_hash(&held.verified.lane), held);
        self.start_round(self.journal.round);
        Ok(())
    }

    /// Repeat this node's messages, since peers may have been unreachable.
    fn repeat(&self) {
        if let Some((own, _, _)) = &self.journal.own {
            if let Some(held) = self.lanes.get(&lane_hash(own)) {
                self.send(&held.message(self.journal.height));
            }
        }
        let round = self.journal.round;
        for p in self.journal.proposals.iter().filter(|p| p.round == round) {
            self.send(&Message::Proposal(p.clone()));
        }
        for v in self.journal.votes.iter().filter(|v| v.round + 1 >= round) {
            self.send(&Message::Vote(v.clone()));
        }
        // A peer stuck on the previous height learns the outcome from this.
        if let Some(last) = self.journal.height.checked_sub(1).and_then(|h| self.stored(h)) {
            if self.journal.own.is_some() && self.started.elapsed() > self.timing.step {
                self.send(&Message::Decision(Box::new(last)));
            }
        }
    }

    /// Advance as far as the messages received so far allow. The engine is
    /// locked only while producing, checking or applying, never while waiting.
    ///
    /// # Errors
    /// Production and storage failures, and the need to rebuild the state.
    pub fn tick(&mut self, engine: &RwLock<NodeEngine>) -> NodeResult<RoundProgress> {
        if self.halted {
            return Ok(RoundProgress::Waiting(self.validators.len()));
        }
        let (height, roots) = {
            let mut e = write_lock(engine);
            e.set_in_rounds();
            (e.height(), e.trust_roots().clone())
        };
        if self.journal.height != height {
            self.advance(height)?;
        }
        // After a restart, this node's lane is in the journal only.
        if let Some((own, txs, ledger)) = self.journal.own.clone() {
            let hash = lane_hash(&own);
            if !self.lanes.contains_key(&hash) {
                let checked = write_lock(engine).verify_lane(&own, txs);
                let verified = checked.map_err(|error| {
                    self.require_resync(&format!("this node's own lane no longer checks out ({error})"))
                })?;
                self.lanes.insert(hash, Held { verified, ledger });
            }
        }
        self.ticks = self.ticks.wrapping_add(1);
        if self.ticks.is_multiple_of(REPEAT_TICKS) {
            self.served.clear();
        }
        self.receive(engine, &roots);

        if let Some(decision) = self.decided.remove(&self.journal.height) {
            return self.apply(engine, &decision).map(RoundProgress::Completed);
        }
        if self.journal.own.is_none() {
            if !self.is_member() {
                // Follow the chain by asking for each decision.
                if self.ticks % 25 == 1 {
                    self.send(&Message::WantDecision(self.journal.height));
                }
                return Ok(RoundProgress::Waiting(0));
            }
            if self.behind {
                // Catch up before producing anything.
                if self.ticks % 5 == 1 {
                    self.send(&Message::WantDecision(self.journal.height));
                }
                if self.ticks.is_multiple_of(REPEAT_TICKS * 5) {
                    self.behind = false;
                }
                return Ok(RoundProgress::Waiting(self.validators.len()));
            }
            let since = self.last_decision.elapsed();
            let wanted = since >= self.timing.idle_interval
                || !self.lanes.is_empty()
                || read_lock(engine).pending_count() > 0;
            if since < self.timing.min_interval || !wanted {
                return Ok(RoundProgress::Waiting(self.validators.len()));
            }
            self.produce(engine)?;
            for message in std::mem::take(&mut self.early) {
                self.handle(message, engine, &roots);
            }
            self.receive(engine, &roots);
        }

        self.step_rules(engine)?;
        if let Some(decision) = self.find_decision() {
            return self.apply(engine, &decision).map(RoundProgress::Completed);
        }
        if self.ticks.is_multiple_of(REPEAT_TICKS) {
            self.repeat();
            if self.behind {
                self.send(&Message::WantDecision(self.journal.height));
            }
        }
        Ok(RoundProgress::Waiting(self.validators.len().saturating_sub(self.producers().len())))
    }
}

fn sorted_value<'a>(lanes: impl Iterator<Item = &'a LaneBlock>) -> Value {
    let mut value: Value = lanes.map(|l| (l.attestation.producer.0, lane_hash(l))).collect();
    value.sort_unstable();
    value
}

/// A running round loop.
pub struct SyncHandle {
    pub(super) should_stop: Arc<std::sync::atomic::AtomicBool>,
    pub(super) thread: Option<std::thread::JoinHandle<()>>,
}

impl SyncHandle {
    /// Stop the round loop and wait for it to exit.
    pub fn shutdown(mut self) {
        self.should_stop.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aevor_core::primitives::{Address, Amount, Nonce};
    use aevor_network::gossip::{LocalEndpoint, LocalNetwork};

    fn engine(tag: &str) -> RwLock<NodeEngine> {
        let dir = std::env::temp_dir().join(format!("aevor-rounds-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut e = NodeEngine::open(
            dir,
            Address::from_bytes([1; 32]),
            aevor_core::privacy::PrivacyLevel::Public,
            aevor_core::consensus::SecurityLevel::Minimal,
        )
        .unwrap();
        e.fund(funded().1, Amount::from_nano(1_000_000_000));
        RwLock::new(e)
    }

    fn funded() -> (Ed25519KeyPair, Address) {
        use aevor_crypto::agility::Signer;
        let key = Ed25519KeyPair::from_seed([200; 32]);
        let address = aevor_crypto::agility::derive_address(&key.public_key_multi());
        (key, address)
    }

    fn transfer(to: u8, amount: u128, nonce: u64) -> aevor_core::transaction::SignedTransaction {
        use aevor_crypto::agility::Signer;
        let (key, _) = funded();
        let mut tx = aevor_core::transaction::Transaction::new_simple(
            key.public_key_multi(),
            Nonce(nonce),
            &[],
            &[],
            vec![to; 32],
        );
        tx.tx_type = aevor_core::transaction::TransactionType::Transfer;
        tx.value = Amount::from_nano(amount);
        aevor_crypto::agility::sign_transaction(tx, &key)
    }

    fn keys(i: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed([i + 10; 32])
    }

    fn set(n: u8) -> Vec<Hash> {
        (0..n).map(|i| keys(i).public_key_bytes()).collect()
    }

    fn driver(net: &LocalNetwork, i: u8, n: u8) -> RoundDriver<LocalEndpoint> {
        RoundDriver::new(net.connect(), keys(i), u32::from(i), set(n), None, RoundTiming::fast())
    }

    struct Node {
        driver: RoundDriver<LocalEndpoint>,
        engine: RwLock<NodeEngine>,
    }

    fn network(tag: &str, n: u8, running: u8) -> (LocalNetwork, Vec<Node>) {
        let net = LocalNetwork::new();
        let nodes = (0..running)
            .map(|i| Node { driver: driver(&net, i, n), engine: engine(&format!("{tag}-{i}")) })
            .collect();
        (net, nodes)
    }

    /// Tick every node until all of them reach `height`.
    fn run(nodes: &mut [Node], height: u64) {
        let deadline = Instant::now() + Duration::from_secs(60);
        while nodes.iter().any(|n| read_lock(&n.engine).height() < height) {
            for node in nodes.iter_mut() {
                if read_lock(&node.engine).height() < height || node.driver.journal.own.is_some() {
                    node.driver.tick(&node.engine).unwrap();
                }
            }
            std::thread::sleep(Duration::from_millis(2));
            assert!(Instant::now() < deadline, "rounds stopped");
        }
    }

    fn ledgers(nodes: &[Node]) -> BTreeSet<(u64, Hash)> {
        nodes.iter().map(|n| (read_lock(&n.engine).height(), read_lock(&n.engine).ledger_digest())).collect()
    }

    #[test]
    fn four_validators_agree_and_apply_each_others_transfers() {
        let (_net, mut nodes) = network("agree", 4, 4);
        assert!(write_lock(&nodes[2].engine).submit(transfer(5, 77, 1)));
        run(&mut nodes, 4);
        for node in &nodes {
            assert_eq!(read_lock(&node.engine).balance_of(Address::from_bytes([5; 32])), Amount::from_nano(77));
        }
        run(&mut nodes, 5);
        assert_eq!(ledgers(&nodes).len(), 1);
    }

    #[test]
    fn one_of_four_offline_does_not_stop_the_chain_and_catches_up() {
        let (net, mut nodes) = network("offline", 4, 3);
        assert!(write_lock(&nodes[0].engine).submit(transfer(6, 5, 1)));
        // Heights 0..6 include ones the absent validator was due to propose.
        run(&mut nodes, 7);
        assert_eq!(ledgers(&nodes).len(), 1);

        nodes.push(Node { driver: driver(&net, 3, 4), engine: engine("offline-late") });
        run(&mut nodes, 12);
        assert_eq!(read_lock(&nodes[3].engine).balance_of(Address::from_bytes([6; 32])), Amount::from_nano(5));
        let digests: BTreeSet<Hash> =
            nodes.iter().map(|n| read_lock(&n.engine).ledger_digest()).collect();
        assert_eq!(digests.len(), 1);
    }

    #[test]
    fn a_scheduled_change_adds_and_then_removes_a_validator() {
        let net = LocalNetwork::new();
        let changes = [(4u64, set(5)), (9u64, set(4))];
        let mut nodes: Vec<Node> = (0..5)
            .map(|i| Node {
                driver: RoundDriver::new(net.connect(), keys(i), u32::from(i), set(4), None, RoundTiming::fast())
                    .with_changes(changes.clone()),
                engine: engine(&format!("change-{i}")),
            })
            .collect();
        assert!(write_lock(&nodes[0].engine).submit(transfer(8, 9, 1)));
        // A validator that has been removed follows by asking the others, so
        // everyone keeps ticking.
        let deadline = Instant::now() + Duration::from_secs(60);
        while nodes.iter().any(|n| read_lock(&n.engine).height() < 13) {
            for node in &mut nodes {
                node.driver.tick(&node.engine).unwrap();
            }
            std::thread::sleep(Duration::from_millis(2));
            assert!(Instant::now() < deadline, "stopped at {:?}", nodes.iter().map(|n| n.driver.journal.height).collect::<Vec<_>>());
        }
        let digests: BTreeSet<Hash> = nodes.iter().map(|n| read_lock(&n.engine).ledger_digest()).collect();
        assert_eq!(digests.len(), 1);
        let producers = |height| nodes[0].driver.stored(height).map_or(0, |d| d.lanes.len());
        assert_eq!(producers(2), 4);
        assert!((5..9).any(|h| producers(h) == 5), "the new validator contributed lanes");
        assert_eq!(producers(11), 4);
    }

    #[test]
    fn a_follower_replays_every_round_without_a_vote() {
        let (net, mut nodes) = network("follow", 4, 4);
        let outsider = RoundDriver::new(net.connect(), keys(7), 7, set(4), None, RoundTiming::fast());
        nodes.push(Node { driver: outsider, engine: engine("follow-full") });
        assert!(write_lock(&nodes[1].engine).submit(transfer(9, 4, 1)));
        let deadline = Instant::now() + Duration::from_secs(60);
        while nodes.iter().any(|n| read_lock(&n.engine).height() < 6) {
            for node in &mut nodes {
                node.driver.tick(&node.engine).unwrap();
            }
            std::thread::sleep(Duration::from_millis(2));
            assert!(Instant::now() < deadline, "rounds stopped");
        }
        assert_eq!(read_lock(&nodes[4].engine).balance_of(Address::from_bytes([9; 32])), Amount::from_nano(4));
    }

    #[test]
    fn two_of_four_offline_stops_the_chain_without_splitting_it() {
        let (_net, mut nodes) = network("halt", 4, 2);
        let until = Instant::now() + Duration::from_millis(1500);
        while Instant::now() < until {
            for node in &mut nodes {
                node.driver.tick(&node.engine).unwrap();
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(nodes.iter().all(|n| n.driver.journal.height == 1 || n.driver.journal.height == 0));
    }

    #[test]
    fn messages_from_outsiders_and_forged_votes_are_ignored() {
        let (net, mut nodes) = network("forged", 2, 1);
        let outsider = net.connect();
        let node = &mut nodes[0];
        node.driver.tick(&node.engine).unwrap();
        let height = node.driver.journal.height;
        let id = Some([9; 32]);
        // A vote naming validator 1 but signed by someone else.
        let forger = keys(9);
        let signature = forger.sign(&vote_bytes(height, 0, VoteKind::Precommit, id)).0 .0.to_vec();
        for voter in [keys(1).public_key_bytes(), forger.public_key_bytes()] {
            let vote = Vote { height, round: 0, kind: VoteKind::Precommit, id, voter, signature: signature.clone() };
            outsider.broadcast(NetworkMessage::Block(bincode::serialize(&Message::Vote(vote)).unwrap()));
        }
        node.driver.tick(&node.engine).unwrap();
        assert_eq!(node.driver.count(0, VoteKind::Precommit, id), 0);
    }

    #[test]
    fn a_decision_without_a_quorum_of_signatures_is_refused() {
        let (_net, mut nodes) = network("cert", 4, 4);
        run(&mut nodes, 3);
        let mut decision = nodes[0].driver.stored(1).expect("height 1 was decided");
        assert!(nodes[1].driver.certified(&decision));
        decision.precommits.truncate(2);
        assert!(!nodes[1].driver.certified(&decision));
    }

    #[test]
    fn a_validator_that_missed_rounds_applies_them_and_resends_its_transactions() {
        let (_net, mut nodes) = network("excluded", 4, 4);
        let mut lonely = nodes.pop().unwrap();
        // Its lane carries a transfer, but nobody receives anything from it.
        assert!(write_lock(&lonely.engine).submit(transfer(7, 3, 1)));
        lonely.driver.tick(&lonely.engine).unwrap();
        for node in &mut nodes {
            node.driver.transport.drain_inbound();
        }
        run(&mut nodes, 2);
        lonely.driver.transport.drain_inbound();
        nodes.push(lonely);
        run(&mut nodes, 6);
        for node in &nodes {
            assert_eq!(read_lock(&node.engine).balance_of(Address::from_bytes([7; 32])), Amount::from_nano(3));
        }
    }

    #[test]
    fn the_producer_is_credited_the_fees_of_its_own_lane() {
        let (_net, mut nodes) = network("rewards", 4, 4);
        let sender = funded().1;
        let at = nodes
            .iter()
            .position(|n| read_lock(&n.engine).sender_is_assigned_to_self(&sender))
            .unwrap_or(0);
        assert!(write_lock(&nodes[at].engine).submit(transfer(9, 4, 1)));
        run(&mut nodes, 3);
        let e = read_lock(&nodes[0].engine);
        let fee = 1_000_000_000 - 4 - e.balance_of(sender).as_nano();
        drop(e);
        assert!(fee > 0, "the default policy charges for a transfer");
        let rewards: Vec<u128> = nodes.iter().map(|n| read_lock(&n.engine).validator_reward().as_nano()).collect();
        assert_eq!(rewards.iter().sum::<u128>(), fee, "{rewards:?}");
    }

    #[test]
    fn object_writes_and_staking_execute_identically_everywhere() {
        use aevor_core::primitives::{Hash256, ObjectId};
        use aevor_core::transaction::{Transaction, TransactionType};
        use aevor_crypto::agility::{sign_transaction, Signer};
        let (_net, mut nodes) = network("mixed", 4, 4);
        let (key, sender) = funded();
        let object = ObjectId(Hash256([5; 32]));
        let signed = |nonce: u64, writes: &[ObjectId], payload: &[u8], kind: TransactionType, value: u128| {
            let mut tx = Transaction::new_simple(key.public_key_multi(), Nonce(nonce), &[], writes, payload.to_vec());
            tx.tx_type = kind;
            tx.value = Amount::from_nano(value);
            sign_transaction(tx, &key)
        };
        let kind = Transaction::new_simple(key.public_key_multi(), Nonce(0), &[], &[], Vec::new()).tx_type;
        // An empty program writing one object, and a payload that is no program.
        let write = signed(1, &[object], &[], kind, 0);
        let garbage = signed(2, &[], b"data", kind, 0);
        let holder = |nodes: &[Node]| {
            nodes.iter().position(|n| read_lock(&n.engine).sender_is_assigned_to_self(&sender)).unwrap_or(0)
        };
        run(&mut nodes, 1);
        let at = holder(&nodes);
        assert!(write_lock(&nodes[at].engine).submit(write));
        assert!(write_lock(&nodes[at].engine).submit(garbage));
        run(&mut nodes, 3);
        let at = holder(&nodes);
        assert!(write_lock(&nodes[at].engine).submit(signed(3, &[], &[], TransactionType::Stake, 500)));
        run(&mut nodes, 5);
        let at = holder(&nodes);
        assert!(write_lock(&nodes[at].engine).submit(signed(4, &[], &[], TransactionType::Unstake, 200)));
        run(&mut nodes, 8);
        let first = read_lock(&nodes[0].engine);
        assert_eq!(first.stake_of(sender), Amount::from_nano(300));
        for node in &nodes[1..] {
            let e = read_lock(&node.engine);
            assert_eq!(e.ledger_digest(), first.ledger_digest());
            assert_eq!(e.state_root(), first.state_root());
        }
    }

    #[test]
    fn a_lane_claiming_hardware_must_carry_evidence_that_verifies() {
        let producer = engine("claims-hardware");
        let checker = engine("checks-hardware");
        let built = {
            let mut e = write_lock(&producer);
            e.set_attestation_key(keys(1));
            e.set_in_rounds();
            e.build_lane(1, vec![transfer(9, 4, 1)]).unwrap()
        };
        let mut lane = built.lane.clone();
        lane.attestation.tee_evidence =
            Some(aevor_tee::evidence::AttestationEvidence::Keystone { report: vec![7; 1352] });
        let error = write_lock(&checker).verify_lane(&lane, built.txs).unwrap_err();
        assert!(error.to_string().contains("evidence"), "{error}");
    }

    /// Nodes that never run a contract still answer for its events, and all of
    /// them give a round the same block hash.
    #[test]
    fn contract_events_and_block_hashes_reach_every_node() {
        use aevor_core::primitives::Hash256;
        use aevor_crypto::agility::Signer;
        use aevor_vm::instructions::Instruction;
        let (_net, mut nodes) = network("events", 4, 4);
        let (key, sender) = funded();
        let program = [Instruction::Ld(7), Instruction::Ld(42), Instruction::Emit, Instruction::Ret];
        let tx = aevor_core::transaction::Transaction::new_simple(
            key.public_key_multi(),
            Nonce(1),
            &[],
            &[],
            aevor_vm::bytecode::BytecodeCodec::encode(&program),
        );
        let tx = aevor_crypto::agility::sign_transaction(tx, &key);
        let hash = tx.transaction.hash;
        run(&mut nodes, 1);
        let at = nodes.iter().position(|n| read_lock(&n.engine).sender_is_assigned_to_self(&sender)).unwrap();
        assert!(write_lock(&nodes[at].engine).submit(tx));
        run(&mut nodes, 4);
        let blocks = |n: &Node| (1..=3).map(|h| read_lock(&n.engine).block_hash_at_height(h)).collect::<Vec<Option<Hash256>>>();
        let first = blocks(&nodes[0]);
        assert!(first.iter().all(Option::is_some));
        for node in &nodes {
            assert_eq!(read_lock(&node.engine).events_for_transaction(hash), Some(vec![(7, 42)]));
            assert_eq!(blocks(node), first);
        }
        // A producer's list of events is part of what it attests.
        let mut producer = write_lock(&nodes[at].engine);
        let built = producer.build_lane(0, vec![transfer(9, 1, 2)]).unwrap();
        let mut txs = built.txs.clone();
        txs.events.push((built.txs.included[0], 1, 1));
        assert!(producer.verify_lane(&built.lane, txs).is_err());
    }

    #[test]
    fn the_software_tee_is_checked_like_any_other_platform() {
        use aevor_tee::evidence::AttestationEvidence;
        let producer = engine("software-producer");
        let checker = engine("software-checker");
        let built = {
            let mut e = write_lock(&producer);
            e.set_attestation_key(keys(1));
            e.set_in_rounds();
            e.build_lane(1, vec![transfer(9, 4, 1)]).unwrap()
        };
        let mut checker = write_lock(&checker);
        checker.set_in_rounds();
        assert!(checker.verify_lane(&built.lane, built.txs.clone()).is_ok());

        // Changing the claimed code breaks the producer's signature.
        let mut lane = built.lane.clone();
        lane.attestation.tee_evidence = Some(AttestationEvidence::Simulation { measurement: vec![1; 32] });
        assert!(!lane.attestation.verify(checker.trust_roots()));
        // A validator honestly running code the network does not list is refused.
        checker.set_permitted_platforms([aevor_core::tee::TeePlatform::AmdSev].into());
        assert!(checker.verify_lane(&built.lane, built.txs.clone()).is_err());
        checker.set_permitted_platforms(std::collections::HashSet::new());
        // Transactions other than the attested ones are refused.
        let mut txs = built.txs.clone();
        txs.included.clear();
        let error = checker.verify_lane(&built.lane, txs).unwrap_err();
        assert!(error.to_string().contains("not the ones it attests"), "{error}");
        let mut txs = built.txs.clone();
        txs.all[0].transaction.value = Amount::from_nano(900);
        assert!(checker.verify_lane(&built.lane, txs).is_err());
        // A lane without evidence is refused.
        let mut lane = built.lane.clone();
        lane.attestation.tee_evidence = None;
        assert!(checker.verify_lane(&lane, built.txs.clone()).is_err());
    }

    #[test]
    fn a_lane_that_says_more_than_its_transactions_is_refused() {
        let honest = engine("forger");
        let checker = engine("checker");
        let forger = keys(1);
        let built = {
            let mut e = write_lock(&honest);
            e.set_attestation_key(forger.clone());
            e.set_in_rounds();
            e.build_lane(1, vec![transfer(9, 4, 1)]).unwrap()
        };
        let mut checker = write_lock(&checker);
        checker.set_in_rounds();
        checker.set_execute_again(true);
        let root = checker.state_root();
        assert!(checker.verify_lane(&built.lane, built.txs.clone()).is_ok());

        // The producer signs a lane that gives its own account a fortune.
        let mut lane = built.lane.clone();
        lane.delta.balances.push((Address::from_bytes([66; 32]), 1_000_000));
        let a = &lane.attestation;
        lane.attestation = crate::engine::ExecutionAttestation::seal(
            &forger,
            a.prior_root,
            a.new_root,
            a.tx_commitment,
            crate::engine::StateDelta::balance_commitment(&lane.delta.balances, &lane.delta.credits),
            a.stake_commitment,
            a.delegation_commitment,
            a.nonce_commitment,
            a.contract_code_commitment,
            a.flow_commitment,
            a.read_commitment,
            a.settled_fees,
            a.issuance,
            a.unbonding_commitment,
        );
        assert!(lane.attestation.verify(checker.trust_roots()), "the forgery is validly signed");
        let error = checker.verify_lane(&lane, built.txs.clone()).unwrap_err();
        assert!(error.to_string().contains("different result"), "{error}");
        // Changing state without changing what was signed is caught too.
        let mut lane = built.lane.clone();
        lane.delta.credits[0].1 += 1;
        assert!(checker.verify_lane(&lane, built.txs.clone()).is_err());
        // So are transactions that were never signed like that.
        let mut txs = built.txs.clone();
        txs.all[0].transaction.value = Amount::from_nano(900);
        assert!(checker.verify_lane(&built.lane, txs).is_err());
        // Checking commits nothing.
        assert_eq!(checker.state_root(), root);
        assert_eq!(checker.balance_of(funded().1), Amount::from_nano(1_000_000_000));
        assert_eq!(checker.height(), 0);
    }

}
