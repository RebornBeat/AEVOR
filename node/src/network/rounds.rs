//! Agreement on each round: which validators' lanes it contains.
//!
//! Every validator produces one lane per height. The set of lanes is then
//! agreed with the Tendermint algorithm (propose, prevote, precommit, with
//! locking and round changes), one vote per genesis validator. A decision needs
//! more than two thirds of the validators, so a network of `n` keeps running
//! with fewer than `n / 3` of them offline or faulty. With three validators or
//! fewer, all of them are needed.
//!
//! Before a lane can be part of a round, validators on the lane's own TEE
//! platform check its evidence and sign a verdict. Two thirds of those assigned
//! form a certificate, which every other validator accepts instead of evidence
//! from hardware it knows nothing about (CHECKLIST §17.230, §17.242). A lane
//! that is not certified is left out and the round goes on; its transactions
//! return in the producer's next lane.
//!
//! Every decision is stored with its lanes, their certificates and the precommit
//! signatures. A node that was away replays them. If a decided round does not
//! apply, the node writes [`RESYNC_MARKER`] and stops taking part until it is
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
const JOURNAL: &str = "round-journal.bin";
const KEPT_JOURNAL: &str = "kept-journal.bin";

/// Carry what this node last signed from one consensus directory to a new one,
/// so rebuilding the state cannot make it sign the same height differently.
///
/// # Errors
/// File errors.
pub fn keep_signatures(old: &std::path::Path, new: &std::path::Path) -> std::io::Result<()> {
    let latest = [JOURNAL, KEPT_JOURNAL].iter().filter_map(|f| read_journal(&old.join(f))).max_by_key(|j| j.height);
    let Some(journal) = latest else { return Ok(()) };
    std::fs::create_dir_all(new)?;
    write_file(&new.join(KEPT_JOURNAL), &bincode::serialize(&journal).map_err(std::io::Error::other)?)
}

fn read_journal(path: &std::path::Path) -> Option<Journal> {
    bincode::deserialize(&std::fs::read(path).ok()?).ok()
}
/// Ticks between repeats of this node's messages for the current height.
const REPEAT_TICKS: u32 = 20;
/// Rounds ahead of the current one whose messages are kept.
const ROUND_WINDOW: u32 = 100;
/// Most validators assigned to check one lane. With a third of a large platform
/// group dishonest, the chance that they hold two thirds of the draw is below
/// one in a million.
const VERIFIERS_PER_LANE: usize = 64;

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

/// One validator's verdict on the TEE evidence of a lane from its own platform.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Verdict {
    height: u64,
    lane: Hash,
    accepted: bool,
    verifier: Hash,
    signature: Vec<u8>,
}

/// A decided round, self-certifying.
#[derive(Clone, Serialize, Deserialize)]
struct Decision {
    height: u64,
    round: u32,
    value: Value,
    lanes: Vec<(LaneBlock, LaneTxs)>,
    precommits: Vec<Vote>,
    /// The verdicts that certify the lanes.
    verdicts: Vec<Verdict>,
}

#[derive(Serialize, Deserialize)]
enum Message {
    Lane(Box<LaneMessage>),
    Proposal(Proposal),
    Vote(Vote),
    Verdict(Verdict),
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
    /// The one lane of each producer this node has certified, so two lanes of
    /// one producer for the same height can never both be certified.
    accepted: BTreeMap<Hash, Hash>,
}

/// Who may certify a lane.
struct Verifiers {
    /// Drawn for this lane.
    assigned: BTreeSet<Hash>,
    /// Every validator on its platform except its producer.
    group: BTreeSet<Hash>,
}

/// Two thirds of `n`, rounded up.
fn two_thirds(n: usize) -> usize {
    (2 * n).div_ceil(3)
}

impl Verifiers {
    /// Whether these validators are enough: two thirds of those assigned, or
    /// of the whole group when too many of those assigned are away.
    fn are_enough(&self, voters: &BTreeSet<Hash>) -> bool {
        let covers = |of: &BTreeSet<Hash>| !of.is_empty() && voters.intersection(of).count() >= two_thirds(of.len());
        covers(&self.assigned) || covers(&self.group)
    }
}

/// A lane of the current height, checked except perhaps for its evidence.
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
    /// The height for which the engine was told the validator set.
    divided_at: Option<u64>,
    /// The journal from before the state was rebuilt, until its height returns.
    kept: Option<Journal>,
    /// Verified lanes of the current height by hash.
    lanes: HashMap<Hash, Held>,
    proposals: BTreeMap<u32, Proposal>,
    votes: BTreeMap<(u32, VoteKind), HashMap<Hash, Vote>>,
    /// Verdicts for the current height by lane and verifier.
    verdicts: HashMap<Hash, HashMap<Hash, Verdict>>,
    /// Lanes certified or, if `false`, refused by their platform's validators.
    certified: HashMap<Hash, bool>,
    /// The last lane of each producer that this node refused outright.
    refused: HashMap<Hash, Hash>,
    /// Messages for the next height, replayed once this one is decided.
    early: Vec<Message>,
    /// Decisions received or made, for heights not yet applied.
    decided: BTreeMap<u64, Decision>,
    /// Decisions kept in memory when there is no directory.
    memory: BTreeMap<u64, Decision>,
    served: BTreeSet<u64>,
    behind: bool,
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

fn verdict_bytes(height: u64, lane: &Hash, accepted: bool) -> Hash {
    sha(&[b"aevor-lane-verdict", &height.to_le_bytes(), lane, &[u8::from(accepted)]])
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
            .and_then(|d| read_journal(&d.join(JOURNAL)))
            .unwrap_or_default();
        let kept = dir.as_ref().and_then(|d| read_journal(&d.join(KEPT_JOURNAL)));
        let mut driver = Self {
            transport,
            keys,
            lane_id,
            validators: set.iter().copied().collect(),
            schedule: vec![(0, set.into_iter().collect())],
            timing,
            dir,
            journal,
            kept,
            divided_at: None,
            lanes: HashMap::new(),
            proposals: BTreeMap::new(),
            votes: BTreeMap::new(),
            verdicts: HashMap::new(),
            certified: HashMap::new(),
            refused: HashMap::new(),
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
        write_file(&dir.join(JOURNAL), &bytes)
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

    /// The validators that may certify this producer's lane at the current
    /// height. Everyone computes the same ones. The draw depends on the state
    /// and the producer, not on the lane, so a producer cannot choose them.
    fn verifiers(&self, engine: &NodeEngine, lane: &LaneBlock) -> Verifiers {
        let producer = lane.attestation.producer.0;
        let platform = lane.attestation.platform();
        let group: Vec<Hash> = self
            .validators
            .iter()
            .filter(|v| **v != producer && engine.declared_platform(v).is_none_or(|p| p == platform))
            .copied()
            .collect();
        let draw = sha(&[b"aevor-verifiers", &self.journal.height.to_le_bytes(), &lane.attestation.prior_root, &producer]);
        let mut ranked: Vec<(Hash, Hash)> = group.iter().map(|v| (sha(&[&draw, v]), *v)).collect();
        ranked.sort_unstable();
        let assigned = ranked.into_iter().take(VERIFIERS_PER_LANE).map(|(_, v)| v).collect();
        Verifiers { assigned, group: group.into_iter().collect() }
    }

    /// Check the evidence of held lanes from this node's own platform, and tell
    /// the others. Validators that were not drawn step in after a while.
    fn judge(&mut self, engine: &RwLock<NodeEngine>) -> NodeResult<()> {
        let (me, height) = (self.me(), self.journal.height);
        let waited = self.started.elapsed() >= self.timing.step;
        let mut made = Vec::new();
        for (hash, held) in &self.lanes {
            if self.verdicts.get(hash).is_some_and(|v| v.contains_key(&me)) {
                continue;
            }
            let lane = &held.verified.lane;
            let engine = read_lock(engine);
            let verifiers = self.verifiers(&engine, lane);
            if !(verifiers.assigned.contains(&me) || waited && verifiers.group.contains(&me)) {
                continue;
            }
            let producer = lane.attestation.producer.0;
            let earlier = made.iter().any(|(p, v): &(Hash, Verdict)| *p == producer && v.accepted);
            let second = earlier || self.journal.accepted.get(&producer).is_some_and(|first| first != hash);
            let checked = engine.check_evidence(lane);
            if let Err(error) = &checked {
                tracing::warn!(producer = %hex::encode(producer), %error, "refused a lane's TEE evidence");
            }
            let accepted = checked.is_ok() && !second;
            let signature = self.keys.sign(&verdict_bytes(height, hash, accepted)).0 .0.to_vec();
            made.push((producer, Verdict { height, lane: *hash, accepted, verifier: me, signature }));
        }
        if made.is_empty() {
            return Ok(());
        }
        for (producer, verdict) in &made {
            if verdict.accepted {
                self.journal.accepted.entry(*producer).or_insert(verdict.lane);
            }
        }
        // Saved before it leaves, so a restart cannot certify a second lane.
        self.save()?;
        for (_, verdict) in made {
            self.verdicts.entry(verdict.lane).or_default().insert(me, verdict.clone());
            self.send(&Message::Verdict(verdict));
        }
        Ok(())
    }

    fn verdict_is_genuine(verdict: &Verdict) -> bool {
        signed_by(
            &verdict.verifier,
            &verdict_bytes(verdict.height, &verdict.lane, verdict.accepted),
            &verdict.signature,
        )
    }

    /// Settle the held lanes whose platform's validators have judged them.
    fn certify(&mut self, engine: &RwLock<NodeEngine>) {
        let mut settled = Vec::new();
        for (hash, held) in &self.lanes {
            if self.certified.contains_key(hash) {
                continue;
            }
            if self.validators.len() == 1 {
                settled.push((*hash, true));
                continue;
            }
            let Some(verdicts) = self.verdicts.get(hash) else { continue };
            let verifiers = self.verifiers(&read_lock(engine), &held.verified.lane);
            for accepted in [true, false] {
                let voters = verdicts.values().filter(|v| v.accepted == accepted).map(|v| v.verifier).collect();
                if verifiers.are_enough(&voters) {
                    settled.push((*hash, accepted));
                    break;
                }
            }
        }
        for (hash, accepted) in settled {
            self.certified.insert(hash, accepted);
            if accepted {
                write_lock(engine).accept_certified(hash);
            }
        }
    }

    fn is_certified(&self, lane: &Hash) -> bool {
        self.certified.get(lane) == Some(&true)
    }

    /// The approvals held for a lane.
    fn approvals(&self, lane: &Hash) -> impl Iterator<Item = &Verdict> {
        self.verdicts.get(lane).into_iter().flat_map(HashMap::values).filter(|v| v.accepted)
    }

    /// Whether every lane of a decision for the current height comes with a
    /// certificate.
    fn lanes_certified(&self, engine: &NodeEngine, decision: &Decision) -> bool {
        self.validators.len() == 1
            || decision.lanes.iter().all(|(lane, _)| {
                let hash = lane.digest();
                if self.is_certified(&hash) {
                    return true;
                }
                let verifiers = self.verifiers(engine, lane);
                let voters = decision
                    .verdicts
                    .iter()
                    .filter(|v| v.lane == hash && v.height == decision.height && v.accepted)
                    .filter(|v| verifiers.group.contains(&v.verifier) && Self::verdict_is_genuine(v))
                    .map(|v| v.verifier)
                    .collect();
                verifiers.are_enough(&voters)
            })
    }

    fn receive(&mut self, engine: &RwLock<NodeEngine>) {
        for msg in self.transport.drain_inbound() {
            let NetworkMessage::Block(bytes) = msg else { continue };
            let Ok(message) = bincode::deserialize::<Message>(&bytes) else { continue };
            self.handle(message, engine);
        }
    }

    #[allow(clippy::too_many_lines)] // one arm per message kind
    fn handle(&mut self, message: Message, engine: &RwLock<NodeEngine>) {
        let height = self.journal.height;
        let at = match &message {
            Message::Lane(m) => m.height,
            Message::Proposal(p) => p.height,
            Message::Vote(v) => v.height,
            Message::Verdict(v) => v.height,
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
                        for verdict in self.approvals(hash) {
                            self.send(&Message::Verdict(verdict.clone()));
                        }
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
                Message::Lane(m) => set.contains(&m.lane.attestation.producer.0) && m.lane.attestation.signed_by_producer(),
                Message::Verdict(v) => set.contains(&v.verifier) && Self::verdict_is_genuine(v),
                Message::Proposal(p) => set.contains(&p.proposer),
                _ => false,
            };
            if trusted {
                self.behind = true;
                if at == height + 1 && self.early.len() < (4 + set.len()) * set.len() {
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
                // Signed by its producer, and at most two versions of each so
                // nobody can fill the table. The evidence is judged later, by
                // the validators of its platform.
                let hash = m.lane.digest();
                let held = self.lanes.values().filter(|h| h.verified.lane.attestation.producer.0 == producer).count();
                let new = !self.lanes.contains_key(&hash) && self.refused.get(&producer) != Some(&hash);
                if held < 2 && new && m.lane.attestation.signed_by_producer() {
                    let verified = write_lock(engine).admit_lane(&m.lane, m.txs);
                    match verified {
                        Ok(verified) => {
                            let same = |h: &&Held| h.verified.lane.attestation.producer.0 == producer;
                            if let Some(first) = self.lanes.values().find(same).filter(|_| self.is_member()) {
                                tracing::error!(producer = %hex::encode(producer), height, "a validator signed two lanes for one height; reporting it");
                                write_lock(engine).report_double_signing(&first.verified.lane.attestation, &m.lane.attestation);
                            }
                            self.lanes.insert(hash, Held { verified, ledger: m.ledger });
                        }
                        Err(error) => {
                            self.refused.insert(producer, hash);
                            tracing::warn!(
                                validator = %hex::encode(producer), %error,
                                "refused a lane; if this repeats, check that genesis and chain settings are identical"
                            );
                        }
                    }
                }
            }
            Message::Proposal(p) => {
                if p.round <= self.journal.round + ROUND_WINDOW && self.proposal_is_genuine(&p) {
                    self.proposals.entry(p.round).or_insert(p);
                }
            }
            Message::Verdict(v) => {
                let room = self.verdicts.contains_key(&v.lane) || self.verdicts.len() < 4 * self.validators.len();
                if room && self.validators.contains(&v.verifier) && Self::verdict_is_genuine(&v) {
                    self.verdicts.entry(v.lane).or_default().entry(v.verifier).or_insert(v);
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
        read_lock(engine).check_round(lanes)
    }

    /// Whether a round may consist of these lanes. A proposer may leave out only
    /// what this node also sees without a certificate, or in conflict with the
    /// rest. So neither absent verifiers nor conflicting transactions stop the
    /// chain, and nobody is left out quietly.
    fn enough_lanes(&self, engine: &RwLock<NodeEngine>, lanes: &[LaneBlock]) -> bool {
        let mut accounted: BTreeSet<Hash> = lanes.iter().map(|l| l.attestation.producer.0).collect();
        if accounted.is_empty() {
            return false;
        }
        accounted.extend(self.refused.keys());
        for (hash, held) in &self.lanes {
            if accounted.len() >= self.quorum() {
                return true;
            }
            let lane = &held.verified.lane;
            let excused = !self.is_certified(hash) || {
                let mut together = lanes.to_vec();
                together.push(lane.clone());
                Self::apply_together(engine, &together).is_err()
            };
            if excused {
                accounted.insert(lane.attestation.producer.0);
            }
        }
        accounted.len() >= self.quorum()
    }

    /// Whether `value` is a round this node can apply.
    fn valid(&self, engine: &RwLock<NodeEngine>, value: &Value) -> bool {
        let Some((_, _, ledger)) = &self.journal.own else { return false };
        if !value.windows(2).all(|w| w[0].0 < w[1].0) {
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
        checked.is_ok() && self.enough_lanes(engine, &lanes)
    }

    /// The proposer's choice: its own lane and every other certified lane that
    /// applies with those already chosen.
    fn compose(&self, engine: &RwLock<NodeEngine>) -> Option<Value> {
        let (_, _, ledger) = self.journal.own.as_ref()?;
        let me = self.me();
        let mut candidates: Vec<&Held> = self
            .lanes
            .iter()
            .filter(|(hash, h)| self.is_certified(hash) && h.ledger == *ledger)
            .map(|(_, h)| h)
            .collect();
        candidates.sort_by_key(|h| (h.verified.lane.attestation.producer.0 != me, h.verified.lane.attestation.producer.0));
        let mut chosen: Vec<LaneBlock> = Vec::new();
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
        self.enough_lanes(engine, &chosen).then(|| sorted_value(chosen.iter()))
    }

    fn propose(&mut self, engine: &RwLock<NodeEngine>) -> NodeResult<()> {
        let (height, round) = (self.journal.height, self.journal.round);
        if self.proposer(height, round) != self.me() || self.journal.proposals.iter().any(|p| p.round == round) {
            return Ok(());
        }
        let (value, valid_round) = if let Some((r, v)) = &self.journal.valid { (v.clone(), Some(*r)) } else {
            if self.settled_producers() < self.validators.len() && self.started.elapsed() < self.timing.collect {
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

    /// How many validators have a lane that is certified or refused.
    fn settled_producers(&self) -> usize {
        let settled = self.certified.keys().filter_map(|hash| self.lanes.get(hash));
        let producers = settled.map(|h| h.verified.lane.attestation.producer.0);
        producers.chain(self.refused.keys().copied()).collect::<BTreeSet<_>>().len()
    }

    /// Ask for any lane a proposal names that this node does not hold with its
    /// certificate.
    fn want_missing(&self, value: &Value) {
        for (_, hash) in value {
            if !self.is_certified(hash) {
                self.send(&Message::WantLane(self.journal.height, *hash));
            }
        }
    }

    fn holds(&self, value: &Value) -> bool {
        value.iter().all(|(_, hash)| self.lanes.contains_key(hash) && self.is_certified(hash))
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
            let verdicts = p.value.iter().flat_map(|(_, h)| self.approvals(h)).cloned().collect();
            return Some(Decision { height: p.height, round: *round, value: p.value.clone(), lanes, precommits, verdicts });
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
            let hash = lane.digest();
            write_lock(engine).accept_certified(hash);
            let verified = if let Some(held) = self.lanes.get(&hash) {
                held.verified.clone()
            } else {
                let checked = write_lock(engine).admit_lane(lane, txs.clone());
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
            if !decision.lanes.iter().any(|(l, _)| l.digest() == own.digest()) {
                let mut engine = write_lock(engine);
                for tx in &txs.all {
                    engine.requeue(tx.clone());
                }
            }
        }
        self.advance(decision.height + 1)?;
        Ok(outcome)
    }

    fn advance(&mut self, height: u64) -> NodeResult<()> {
        let kept = self.kept.take_if(|j| j.height <= height).filter(|j| j.height == height);
        self.journal = kept.unwrap_or(Journal { height, ..Journal::default() });
        self.validators = self.set_at(height).to_vec();
        self.save()?;
        self.lanes.clear();
        self.proposals.clear();
        self.votes.clear();
        self.verdicts.clear();
        self.certified.clear();
        self.refused.clear();
        self.served.clear();
        self.decided.retain(|h, _| *h >= height);
        self.behind = !self.decided.is_empty();
        self.last_decision = Instant::now();
        let (round, step) = (self.journal.round, self.journal.step);
        self.start_round(round);
        self.journal.step = step;
        self.restore();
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
        self.lanes.insert(held.verified.lane.digest(), held);
        self.start_round(self.journal.round);
        Ok(())
    }

    /// Repeat this node's messages, since peers may have been unreachable.
    fn repeat(&self) {
        if let Some((own, _, _)) = &self.journal.own {
            if let Some(held) = self.lanes.get(&own.digest()) {
                self.send(&held.message(self.journal.height));
            }
        }
        let me = self.me();
        for verdict in self.verdicts.values().filter_map(|v| v.get(&me)) {
            self.send(&Message::Verdict(verdict.clone()));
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
        let height = {
            let mut e = write_lock(engine);
            e.set_in_rounds();
            e.height()
        };
        if self.journal.height != height {
            self.advance(height)?;
        }
        if self.divided_at != Some(height) {
            let mut e = write_lock(engine);
            e.set_attestation_key(self.keys.clone());
            e.set_round_validators(&self.validators);
            self.divided_at = Some(height);
        }
        // After a restart, this node's lane is in the journal only.
        if let Some((own, txs, ledger)) = self.journal.own.clone() {
            let hash = own.digest();
            let missing = !self.lanes.contains_key(&hash);
            if missing {
                let checked = write_lock(engine).admit_lane(&own, txs.clone());
                match checked {
                    Ok(verified) => {
                        self.lanes.insert(hash, Held { verified, ledger });
                    }
                    // Built on a state this node has since replaced, so it
                    // belongs nowhere and a new one contradicts nothing.
                    Err(_) if own.attestation.position != write_lock(engine).lane_position() => {
                        self.journal.own = None;
                        let mut engine = write_lock(engine);
                        for tx in txs.all {
                            engine.requeue(tx);
                        }
                    }
                    Err(error) => {
                        return Err(self.require_resync(&format!("this node's own lane no longer checks out ({error})")));
                    }
                }
            }
        }
        self.ticks = self.ticks.wrapping_add(1);
        if self.ticks.is_multiple_of(REPEAT_TICKS) {
            self.served.clear();
        }
        self.receive(engine);

        if let Some(decision) = self.decided.remove(&self.journal.height) {
            if self.lanes_certified(&read_lock(engine), &decision) {
                return self.apply(engine, &decision).map(RoundProgress::Completed);
            }
            tracing::warn!(height = self.journal.height, "ignored a decided round without certificates for its lanes");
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
                self.handle(message, engine);
            }
            self.receive(engine);
        }

        self.judge(engine)?;
        self.certify(engine);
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
    let mut value: Value = lanes.map(|l| (l.attestation.producer.0, l.digest())).collect();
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
        aevor_crypto::agility::sign_without_program(tx, &key)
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
        // Not only counted: every node has the money in the producer's account.
        let account = read_lock(&nodes[at].engine).attestation_address();
        for node in &nodes {
            assert_eq!(read_lock(&node.engine).balance_of(account).as_nano(), fee);
        }
    }

    #[test]
    fn object_writes_and_staking_execute_identically_everywhere() {
        use aevor_core::primitives::ObjectId;
        use aevor_core::transaction::{Transaction, TransactionType};
        use aevor_crypto::agility::{sign_transaction, Signer};
        let (_net, mut nodes) = network("mixed", 4, 4);
        let (key, sender) = funded();
        let object = aevor_vm::cross_contract::slot_object_id(&sender, &[5; 32]);
        let word = aevor_vm::instructions::Instruction::Ld(u64::from_be_bytes([5; 8]));
        let program = [aevor_vm::instructions::Instruction::Ld(7), word, word, word, word, aevor_vm::instructions::Instruction::SlotWrite];
        let program = aevor_vm::bytecode::BytecodeCodec::encode(&program);
        let signed = |nonce: u64, writes: &[ObjectId], payload: &[u8], kind: TransactionType, value: u128| {
            let mut tx = Transaction::new_simple(key.public_key_multi(), Nonce(nonce), &[], writes, payload.to_vec());
            tx.tx_type = kind;
            tx.value = Amount::from_nano(value);
            sign_transaction(tx, &key)
        };
        let kind = Transaction::new_simple(key.public_key_multi(), Nonce(0), &[], &[], Vec::new()).tx_type;
        // A program writing one object, and a payload that is no program.
        let write = signed(1, &[object], &program, kind, 0);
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

    /// Created, handed over with conditions, and deleted, across four validators
    /// that each run only their own lane. Everyone ends with the same objects.
    #[test]
    fn objects_live_and_change_hands_identically_everywhere() {
        use aevor_core::privacy::PrivacyLevel;
        use aevor_core::transaction::{created_object_id, InputAccessType, Transaction, TransactionInput, TransactionOutput};
        use aevor_crypto::agility::{sign_without_program, Signer};
        let (_net, mut nodes) = network("objects", 4, 4);
        let (key, sender) = funded();
        let bob = aevor_core::primitives::Address([0xB0; 32]);
        let id = |n| created_object_id(&sender, &sender, Nonce(1), n);
        let new = |data: &[u8], level| TransactionOutput::Create { kind: 4, data: data.to_vec(), privacy_level: level, owner: sender };
        let act = |nonce, inputs: Vec<TransactionInput>, outputs: Vec<TransactionOutput>| {
            let mut tx = Transaction::new_simple(key.public_key_multi(), Nonce(nonce), &[], &[], Vec::new());
            (tx.inputs, tx.outputs) = (inputs, outputs);
            tx.metadata.push(("reference".into(), format!("no. {nonce}").into_bytes()));
            tx
        };
        let on = |id, version, access_type| TransactionInput { object_id: id, expected_version: version, content_hash: None, access_type };
        let give = |id| TransactionOutput::HandOver { object_id: id, owner: bob };

        run(&mut nodes, 1);
        let submit = |nodes: &[Node], tx: Transaction| {
            let signed = sign_without_program(tx, &key);
            nodes.iter().filter(|n| write_lock(&n.engine).submit(signed.clone())).count()
        };
        // What cannot be kept, or would do nothing, is not let in anywhere.
        let mut long_note = act(1, vec![], vec![new(b"a", PrivacyLevel::Public)]);
        long_note.metadata[0].1 = vec![0; 1024];
        let mut with_program = act(1, vec![], vec![new(b"a", PrivacyLevel::Public)]);
        with_program.payload = vec![0];
        let mut paying = act(1, vec![], vec![new(b"a", PrivacyLevel::Public)]);
        paying.tx_type = aevor_core::transaction::TransactionType::Transfer;
        for refused in [act(1, vec![], vec![]), act(1, vec![], vec![new(b"a", PrivacyLevel::Private)]), long_note, with_program, paying] {
            assert_eq!(submit(&nodes, refused), 0);
        }

        assert_eq!(submit(&nodes, act(1, vec![], vec![new(b"house", PrivacyLevel::Public), new(b"car", PrivacyLevel::Public)])), 1);
        run(&mut nodes, 3);
        // The car is given away; giving the house insists on a version it does not have.
        assert_eq!(submit(&nodes, act(2, vec![on(id(1), Some(0), InputAccessType::ReadWrite)], vec![give(id(1))])), 1);
        assert_eq!(submit(&nodes, act(3, vec![on(id(0), Some(9), InputAccessType::ReadWrite)], vec![give(id(0))])), 1);
        run(&mut nodes, 5);
        assert_eq!(submit(&nodes, act(4, vec![on(id(0), None, InputAccessType::Consume)], vec![])), 1);
        // No longer the sender's.
        assert_eq!(submit(&nodes, act(5, vec![on(id(1), None, InputAccessType::Consume)], vec![])), 1);
        run(&mut nodes, 8);

        let look = |node: &Node, n| {
            let proof = read_lock(&node.engine).prove_object(&id(n)).unwrap().unwrap();
            aevor_client::exec::object_in(&proof, id(n)).unwrap()
        };
        let (house, car) = (look(&nodes[0], 0), look(&nodes[0], 1));
        assert_eq!((house.metadata.owner, house.metadata.version, house.metadata.deleted, &house.data[..]), (sender, 1, true, &b"house"[..]));
        assert_eq!((car.metadata.owner, car.metadata.version, car.metadata.deleted, &car.data[..]), (bob, 1, false, &b"car"[..]));
        let root = read_lock(&nodes[0].engine).state_root();
        for node in &nodes {
            assert_eq!((look(node, 0), look(node, 1)), (house.clone(), car.clone()));
            let engine = read_lock(&node.engine);
            assert_eq!(engine.state_root(), root);
            for (nonce, succeeded) in [(1, true), (2, true), (3, false), (4, true), (5, false)] {
                let block = (1..=engine.height()).filter_map(|h| engine.block(h)).flat_map(|b| b.transactions);
                let found: Vec<_> = block
                    .filter_map(|t| engine.transaction_outcome(t.hash))
                    .filter(|o| o.metadata == [("reference".to_string(), format!("no. {nonce}").into_bytes())])
                    .collect();
                assert_eq!((found.len(), found[0].succeeded), (1, succeeded), "{nonce}");
            }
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
    /// Each of these is alone in its lane while the other lanes are empty.
    #[test]
    fn every_kind_of_transaction_and_every_failure_keeps_the_chain_going() {
        use aevor_core::transaction::{SignedTransaction, TransactionType};
        let (_net, mut nodes) = network("kinds", 4, 4);
        let nothing = aevor_vm::bytecode::BytecodeCodec::encode(&[aevor_vm::instructions::Instruction::Ret]);
        let of = |kind: TransactionType, amount: u128, payload: Vec<u8>, nonce: u64| {
            let mut tx = transfer(0, amount, nonce).transaction;
            tx.tx_type = kind;
            tx.payload = payload;
            aevor_crypto::agility::sign_without_program(tx, &funded().0)
        };
        let mut upgrade_of_nothing = vec![9; 32];
        upgrade_of_nothing.extend(&nothing);
        let cases: Vec<(SignedTransaction, bool)> = vec![
            (of(TransactionType::Deploy, 0, nothing.clone(), 1), true),
            (of(TransactionType::Deploy, 0, vec![0xEE; 9], 2), false),
            (of(TransactionType::Upgrade, 0, upgrade_of_nothing, 3), false),
            (transfer(5, u128::MAX / 2, 4), false),
            (transfer(5, 6, 5), true),
            (of(TransactionType::Unstake, 5, Vec::new(), 6), false),
        ];
        let mut height = 0;
        for (tx, succeeds) in cases {
            let hash = tx.transaction.hash;
            let at = nodes.iter().position(|n| read_lock(&n.engine).sender_is_assigned_to_self(&funded().1)).unwrap();
            let before = read_lock(&nodes[at].engine).balance_of(funded().1);
            assert!(write_lock(&nodes[at].engine).submit(tx.clone()), "{:?}", tx.transaction.tx_type);
            height += 3;
            run(&mut nodes, height);
            for node in &nodes {
                let engine = read_lock(&node.engine);
                let outcome = engine.transaction_outcome(hash).expect("the network processed it");
                assert_eq!(outcome.succeeded, succeeds, "{:?}", tx.transaction.tx_type);
                assert!(engine.balance_of(funded().1) < before, "every transaction pays, failed ones too");
            }
        }
        let digests: BTreeSet<Hash> = nodes.iter().map(|n| read_lock(&n.engine).ledger_digest()).collect();
        assert_eq!(digests.len(), 1);
    }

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

    /// Six validators on two platforms: `on(i)` names the platform of each.
    fn mixed(tag: &str, on: impl Fn(u8) -> &'static str) -> (LocalNetwork, Vec<Node>) {
        let (net, nodes) = network(tag, 6, 6);
        for node in &nodes {
            declare(&node.engine, &on);
        }
        (net, nodes)
    }

    fn declare(engine: &RwLock<NodeEngine>, on: impl Fn(u8) -> &'static str) {
        let platforms = (0..6).map(|i| {
            (keys(i).public_key_bytes(), NodeEngine::platform_by_name(on(i)).unwrap())
        });
        write_lock(engine).set_declared_platforms(platforms);
    }

    #[test]
    fn a_lane_is_judged_only_by_validators_of_its_own_platform() {
        use aevor_core::tee::TeePlatform::{IntelSgx, Simulation};
        let (_net, mut nodes) = mixed("groups", |i| if i < 4 { "simulation" } else { "intel-sgx" });
        assert!(write_lock(&nodes[1].engine).submit(transfer(5, 7, 1)));
        // No SGX machine here, so validators 4 and 5 have no evidence to offer:
        // their lanes are refused and the others go on without them.
        run(&mut nodes, 4);
        assert_eq!(ledgers(&nodes).len(), 1);
        let decision = nodes[5].driver.stored(1).unwrap();
        let engine = read_lock(&nodes[5].engine);
        assert_eq!(engine.balance_of(Address::from_bytes([5; 32])), Amount::from_nano(7));
        assert_eq!(decision.lanes.len(), 4);
        for (lane, _) in &decision.lanes {
            assert_eq!(lane.attestation.platform(), Simulation);
            let verifiers = nodes[5].driver.verifiers(&engine, lane);
            assert_eq!(verifiers.group.len(), 3, "the other software TEE validators");
            assert!(!verifiers.group.contains(&lane.attestation.producer.0));
        }
        let sgx: Vec<Hash> = (4..6).map(|i| keys(i).public_key_bytes()).collect();
        assert!(sgx.iter().all(|k| engine.declared_platform(k) == Some(IntelSgx)));
        assert!(decision.verdicts.iter().all(|v| !sgx.contains(&v.verifier)));
        // Without its certificates the same decision is worthless.
        let driver = &nodes[5].driver;
        assert!(driver.lanes_certified(&engine, &decision));
        let mut bare = decision.clone();
        bare.verdicts.clear();
        assert!(!driver.lanes_certified(&engine, &bare));
        // Approvals by validators of another platform count for nothing.
        let mut foreign = decision.clone();
        foreign.verdicts.clear();
        for (lane, _) in &decision.lanes {
            for i in 4..6 {
                let lane = lane.digest();
                let signature = keys(i).sign(&verdict_bytes(1, &lane, true)).0 .0.to_vec();
                let verifier = keys(i).public_key_bytes();
                foreign.verdicts.push(Verdict { height: 1, lane, accepted: true, verifier, signature });
            }
        }
        assert!(!driver.lanes_certified(&engine, &foreign));
        // Turning a verdict around breaks its signature.
        let mut flipped = decision.verdicts[0].clone();
        assert!(RoundDriver::<LocalEndpoint>::verdict_is_genuine(&flipped));
        flipped.accepted = false;
        assert!(!RoundDriver::<LocalEndpoint>::verdict_is_genuine(&flipped));
    }

    /// A validator needs no roots or code list for platforms it does not run:
    /// here node 0 accepts no software TEE code at all.
    #[test]
    fn a_certificate_replaces_knowledge_of_another_platform() {
        let producer = engine("bridge-producer");
        let other = engine("bridge-other");
        let built = {
            let mut e = write_lock(&producer);
            e.set_attestation_key(keys(1));
            e.set_in_rounds();
            e.build_lane(1, vec![transfer(9, 4, 1)]).unwrap()
        };
        let mut other = write_lock(&other);
        other.set_in_rounds();
        other.forget_accepted_code();
        assert!(other.verify_lane(&built.lane, built.txs.clone()).is_err());
        let admitted = other.admit_lane(&built.lane, built.txs.clone()).unwrap();
        // Admitted is not enough to apply it.
        assert!(other.check_round(std::slice::from_ref(&built.lane)).is_err());
        assert!(other.commit_round(vec![admitted.clone()]).is_err());
        other.accept_certified(built.lane.digest());
        assert!(other.check_round(std::slice::from_ref(&built.lane)).is_ok());
        // A certificate covers one exact lane and does not excuse its contents.
        let mut altered = built.lane.clone();
        altered.delta.credits[0].1 += 1;
        assert!(other.check_round(std::slice::from_ref(&altered)).is_err());
        other.accept_certified(altered.digest());
        assert!(other.check_round(std::slice::from_ref(&altered)).is_err());
        other.commit_round(vec![admitted]).unwrap();
        assert_eq!(other.balance_of(Address::from_bytes([9; 32])), Amount::from_nano(4));
    }

    #[test]
    fn a_validator_never_certifies_two_lanes_of_one_producer() {
        let (net, mut nodes) = network("two-lanes", 4, 1);
        let cheat = engine("two-lanes-cheat");
        let node = &mut nodes[0];
        node.driver.tick(&node.engine).unwrap();
        let ledger = read_lock(&node.engine).ledger_digest();
        let sender = net.connect();
        for amount in [1, 2] {
            let mut e = write_lock(&cheat);
            e.set_attestation_key(keys(1));
            e.set_in_rounds();
            let built = e.build_lane(1, vec![transfer(9, amount, 1)]).unwrap();
            let message = LaneMessage { height: 0, ledger, lane: built.lane, txs: built.txs };
            sender.broadcast(NetworkMessage::Block(bincode::serialize(&Message::Lane(Box::new(message))).unwrap()));
            node.driver.tick(&node.engine).unwrap();
        }
        let me = node.driver.me();
        let mine: Vec<&Verdict> = node.driver.verdicts.values().filter_map(|v| v.get(&me)).collect();
        assert_eq!(mine.len(), 2);
        assert_eq!(mine.iter().filter(|v| v.accepted).count(), 1);
    }

    /// The producer and a validator that only checked the lane must agree on the
    /// next base fee, and it must survive a restart.
    #[test]
    fn the_base_fee_follows_demand_the_same_way_on_every_validator() {
        let (producer, other) = (engine("fee-producer"), engine("fee-other"));
        let mut a = write_lock(&producer);
        let mut b = write_lock(&other);
        for e in [&mut a, &mut b] {
            e.set_attestation_key(keys(1));
            e.set_in_rounds();
        }
        let start = a.current_base_fee();
        let round = |a: &mut NodeEngine, b: &mut NodeEngine, txs: Vec<aevor_core::transaction::SignedTransaction>| {
            let built = a.build_lane(1, txs).unwrap();
            let checked = b.verify_lane(&built.lane, built.txs.clone()).unwrap();
            let agreed = a.current_base_fee();
            assert_eq!(built.lane.attestation.settled_fees % u128::from(agreed), 0);
            b.commit_round(vec![checked]).unwrap();
            a.commit_round(vec![built]).unwrap();
            assert_eq!(a.ledger_digest(), b.ledger_digest());
            assert_eq!(a.current_base_fee(), b.current_base_fee());
            a.current_base_fee()
        };
        let idle = round(&mut a, &mut b, vec![]);
        assert!(idle < start, "an empty round makes gas cheaper");
        for e in [&mut a, &mut b] {
            e.set_block_gas_limit(100);
        }
        let busy = round(&mut a, &mut b, vec![transfer(9, 4, 1)]);
        assert!(busy > idle, "a full round makes gas dearer");

        // A sender's limit holds: the transaction waits instead of overpaying.
        let mut capped = transfer(9, 4, 2).transaction;
        capped.max_gas_price = aevor_core::primitives::GasPrice(busy - 1);
        let capped = aevor_crypto::agility::sign_transaction(capped, &funded().0);
        assert!(!a.submit(capped.clone()), "too low from the start");
        assert!(a.requeue(capped));
        assert!(a.drain_mempool().is_empty());
        assert_eq!(a.pending_count(), 1);
    }

    /// State roots do not cover balances, so two heights can share one.
    #[test]
    fn a_lane_belongs_to_one_height_only() {
        let first = engine("position-a");
        let second = engine("position-b");
        let mut a = write_lock(&first);
        let mut b = write_lock(&second);
        for e in [&mut a, &mut b] {
            e.set_attestation_key(keys(1));
            e.set_in_rounds();
        }
        let old = a.build_lane(1, vec![transfer(9, 4, 1)]).unwrap();
        for e in [&mut a, &mut b] {
            let verified = e.verify_lane(&old.lane, old.txs.clone()).unwrap();
            e.commit_round(vec![verified]).unwrap();
        }
        let new = a.build_lane(1, vec![transfer(9, 5, 2)]).unwrap();
        assert_eq!(old.lane.attestation.prior_root, new.lane.attestation.prior_root, "the premise");
        assert!(b.verify_lane(&new.lane, new.txs.clone()).is_ok());
        assert!(b.verify_lane(&old.lane, old.txs.clone()).is_err(), "an old lane must not be applied again");

        let evidence = |x: &LaneBlock, y: &LaneBlock| aevor_consensus::slashing::SlashingEvidence {
            offender: x.producer,
            evidence_type: aevor_consensus::slashing::SlashingEvidenceType::Equivocation,
            evidence_a: bincode::serialize(&x.attestation).unwrap(),
            evidence_b: Some(bincode::serialize(&y.attestation).unwrap()),
            timestamp: aevor_core::consensus::ConsensusTimestamp { round: 0, sequence: 0, block_height: 0 },
        };
        assert!(b.submit_verified_slashing_evidence(evidence(&old.lane, &new.lane)).is_err(), "consecutive lanes are honest");
        let rival = a.build_lane(1, vec![transfer(9, 6, 2)]).unwrap();
        assert!(b.submit_verified_slashing_evidence(evidence(&rival.lane, &new.lane)).is_ok(), "two lanes for one height");
    }

    #[test]
    fn double_signing_is_reported_and_punished_once() {
        let (net, mut nodes) = network("report", 4, 4);
        let offender = keys(1);
        let address = {
            use aevor_crypto::agility::Signer;
            aevor_crypto::agility::derive_address(&offender.public_key_multi())
        };
        let stake = Amount::from_nano(10_000);
        for node in &nodes {
            let mut e = write_lock(&node.engine);
            e.fund(address, stake);
            e.stake(address, stake).unwrap();
            // Reporting costs a fee like any transaction.
            for i in 0..4 {
                e.fund(aevor_core::primitives::PublicKey(keys(i).public_key_bytes()).to_address(), Amount::from_nano(crate::engine::FEES));
            }
        }
        // Everyone's lane for height 0, then a rival from validator 1.
        for node in &mut nodes {
            node.driver.tick(&node.engine).unwrap();
        }
        let ledger = read_lock(&nodes[0].engine).ledger_digest();
        let rival = write_lock(&nodes[1].engine).build_lane(1, vec![transfer(9, 1, 1)]).unwrap();
        let message = LaneMessage { height: 0, ledger, lane: rival.lane.clone(), txs: rival.txs };
        net.connect().broadcast(NetworkMessage::Block(bincode::serialize(&Message::Lane(Box::new(message))).unwrap()));
        run(&mut nodes, 6);
        assert_eq!(ledgers(&nodes).len(), 1);
        for node in &nodes {
            let e = read_lock(&node.engine);
            assert_eq!(e.slashing_history().slash_count_for(&rival.lane.producer), 1);
            assert!(e.stake_of(address) < stake);
        }
    }

    #[test]
    fn rebuilding_the_state_does_not_forget_what_was_signed() {
        let base = std::env::temp_dir().join(format!("aevor-kept-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (old, new) = (base.join("old"), base.join("new"));
        let start = |dir: &std::path::Path| {
            RoundDriver::new(LocalNetwork::new().connect(), keys(0), 0, set(4), Some(dir.to_path_buf()), RoundTiming::fast())
        };
        let mut before = start(&old);
        before.tick(&engine("kept-before")).unwrap();
        let own = before.journal.own.clone().unwrap().0.digest();
        keep_signatures(&old, &new).unwrap();
        let mut after = start(&new);
        after.advance(0).unwrap();
        let rebuilt = engine("kept-after");
        after.tick(&rebuilt).unwrap();
        assert_eq!(after.journal.own.clone().unwrap().0.digest(), own, "the same lane, not a second one");
        // On a different ledger the old lane belongs nowhere: a new one is made.
        let mut other = start(&base.join("other"));
        other.kept = read_journal(&new.join(KEPT_JOURNAL));
        other.advance(0).unwrap();
        let different = engine("kept-different");
        write_lock(&different).fund(Address::from_bytes([3; 32]), Amount::from_nano(5));
        other.tick(&different).unwrap();
        assert_ne!(other.journal.own.clone().unwrap().0.digest(), own);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn staking_does_not_give_accounts_to_someone_who_produces_no_lanes() {
        use aevor_crypto::agility::Signer;
        let (_net, mut nodes) = network("outside-staker", 4, 4);
        run(&mut nodes, 1);
        let handlers = |nodes: &[Node], account: u8| {
            let account = Address::from_bytes([account; 32]);
            nodes.iter().filter(|n| read_lock(&n.engine).sender_is_assigned_to_self(&account)).count()
        };
        assert!((0..50).all(|a| handlers(&nodes, a) == 1));
        // The staker is an ordinary account, not one of the four.
        let (key, sender) = funded();
        let mut tx = aevor_core::transaction::Transaction::new_simple(key.public_key_multi(), Nonce(1), &[], &[], Vec::new());
        tx.tx_type = aevor_core::transaction::TransactionType::Stake;
        tx.value = Amount::from_nano(1_000);
        let tx = aevor_crypto::agility::sign_transaction(tx, &key);
        for node in &nodes {
            let mut e = write_lock(&node.engine);
            assert_eq!(e.submit(tx.clone()), e.sender_is_assigned_to_self(&sender));
        }
        run(&mut nodes, 5);
        assert_eq!(read_lock(&nodes[0].engine).stake_of(sender), Amount::from_nano(1_000), "the stake went through");
        assert!((0..50).all(|a| handlers(&nodes, a) == 1));
    }

    #[test]
    fn enough_verifiers_is_two_thirds_of_those_drawn_or_of_the_group() {
        let set = |r: std::ops::Range<u8>| r.map(|i| [i; 32]).collect::<BTreeSet<Hash>>();
        let verifiers = Verifiers { assigned: set(0..3), group: set(0..9) };
        assert!(verifiers.are_enough(&set(0..2)));
        assert!(!verifiers.are_enough(&set(1..2)));
        assert!(!verifiers.are_enough(&set(3..8)));
        assert!(verifiers.are_enough(&set(3..9)));
        assert!(!verifiers.are_enough(&set(20..40)));
        let nobody = Verifiers { assigned: set(0..0), group: set(0..0) };
        assert!(!nobody.are_enough(&set(0..9)));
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
        lane.attestation = crate::engine::ExecutionAttestation::seal_with(
            &forger,
            false,
            a.position,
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
