//! Agreement on each round: which validators' lanes it contains.
//!
//! Every validator produces one lane per height. The set of lanes is then
//! agreed with the Tendermint algorithm (propose, prevote, precommit, with
//! locking and round changes). Votes count by the stake behind each validator, as
//! the state before the round names them; a decision needs more than half (`enough`).
//! Whoever is away for long leaves the list, so the others go on (`29` §1.8). That every
//! height is agreed on at all is not the design and goes with step 7.
//!
//! Every vote also covers the state and the block it builds on. The votes behind a
//! decision are therefore what clients check answers against
//! ([`aevor_client::trust`]).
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
use aevor_client::rules::Action;
use aevor_client::trust::{enough, round_id, vote_bytes as signed_vote_bytes, SignedRoot};
use aevor_core::primitives::Hash256;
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

/// Everyone who took part in a round, as `(producer, lane hash)` sorted by producer; the
/// hash is [`WITHOUT_LANE`] for those whose lane had to be left out.
pub type Value = Vec<(Hash, Hash)>;

/// A validator was there, but its lane could not be certified or did not fit.
const WITHOUT_LANE: Hash = [0; 32];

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
    /// What it builds on.
    base: Base,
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

/// What a round builds on: the root of the state and the newest block.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Base {
    state_root: Hash,
    block: Hash,
}

/// A decided round, self-certifying.
#[derive(Clone, Serialize, Deserialize)]
struct Decision {
    height: u64,
    round: u32,
    /// The state and block it builds on.
    base: Base,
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
    /// A validator that had vanished says that it is back: [`Action::Back`], signed.
    Back(Box<aevor_core::transaction::SignedTransaction>),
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

/// Who may certify a lane, and what each counts.
struct Verifiers {
    /// Drawn for this lane.
    assigned: BTreeMap<Hash, u128>,
    /// Every validator on its platform except its producer.
    group: BTreeMap<Hash, u128>,
}

impl Verifiers {
    /// Whether these validators are enough: two thirds of the stake of those
    /// assigned, or of the whole group when too many of those assigned are away.
    fn are_enough(&self, voters: &BTreeSet<Hash>) -> bool {
        let covers = |of: &BTreeMap<Hash, u128>| {
            let whole = weight_of(of, of.keys());
            // At least two thirds: the rest is no more than a third.
            whole > 0 && whole - weight_of(of, voters) <= whole / 3
        };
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
    /// Those of them who took part in the last height, as the state says. Nobody waits
    /// for the others.
    expected: Vec<Hash>,
    /// What each of their votes counts.
    weights: BTreeMap<Hash, u128>,
    /// The same for the next height.
    next_weights: BTreeMap<Hash, u128>,
    /// What the current height builds on.
    base: Base,
    /// Whom the transport was last told of.
    peers: BTreeMap<Hash, String>,
    /// The decision last asked for, and when.
    asked: Option<(u64, Instant)>,
    timing: RoundTiming,
    dir: Option<PathBuf>,
    journal: Journal,
    /// The height for which validators and base were read from the state.
    prepared_for: Option<u64>,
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
    served: BTreeSet<u64>,
    behind: bool,
    /// When this node last heard something about its own height or the next.
    at_the_front: Option<Instant>,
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

fn value_hash(value: &Value) -> Hash {
    aevor_client::trust::round_lanes_hash(value)
}

/// What a vote for `value` at `height` names.
fn value_id(height: u64, base: &Base, value: &Value) -> Hash {
    round_id(height, &base.state_root, &base.block, &value_hash(value))
}

fn vote_bytes(height: u64, round: u32, kind: VoteKind, id: Option<Hash>) -> Hash {
    signed_vote_bytes(height, round, kind as u8, id)
}

/// The combined weight of `voters`, each counted once.
fn weight_of<'a>(weights: &BTreeMap<Hash, u128>, voters: impl IntoIterator<Item = &'a Hash>) -> u128 {
    let voters: BTreeSet<&Hash> = voters.into_iter().collect();
    voters.into_iter().filter_map(|v| weights.get(v)).fold(0, |sum, w| sum.saturating_add(*w))
}

fn is_quorum<'a>(weights: &BTreeMap<Hash, u128>, voters: impl IntoIterator<Item = &'a Hash>) -> bool {
    let voters: BTreeSet<&Hash> = voters.into_iter().collect();
    enough(weights.iter().map(|(key, weight)| (*key, *weight)), |key| voters.contains(key))
}

fn proposal_bytes(round: u32, id: &Hash, valid_round: Option<u32>) -> Hash {
    sha(&[
        b"aevor-round-proposal",
        &round.to_le_bytes(),
        id,
        &bincode::serialize(&valid_round).unwrap_or_default(),
    ])
}

fn signed_by(key: &Hash, message: &Hash, signature: &[u8]) -> bool {
    <[u8; 64]>::try_from(signature).is_ok_and(|s| Ed25519KeyPair::verify_raw(key, message, &s))
}

/// Store what this node has signed, and return only when it is on disk. Otherwise a
/// power cut could make it forget, and sign something else for the same step.
fn write_file(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    aevor_storage::history::replace(path, bytes).map_err(std::io::Error::other)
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
    /// The validators come from the state; messages from any other key are
    /// ignored. A node on its own begins a network of one. `dir` holds the journal
    /// and the decided rounds; without it they are kept in memory only.
    pub fn new(
        transport: T,
        keys: Ed25519KeyPair,
        lane_id: u32,
        dir: Option<PathBuf>,
        timing: RoundTiming,
    ) -> Self {
        if let Some(dir) = &dir {
            if let Err(error) = std::fs::create_dir_all(dir) {
                tracing::error!(%error, "cannot create the directory of the journal");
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
            validators: Vec::new(),
            expected: Vec::new(),
            weights: BTreeMap::new(),
            next_weights: BTreeMap::new(),
            base: Base::default(),
            peers: BTreeMap::new(),
            asked: None,
            timing,
            dir,
            journal,
            kept,
            prepared_for: None,
            lanes: HashMap::new(),
            proposals: BTreeMap::new(),
            votes: BTreeMap::new(),
            verdicts: HashMap::new(),
            certified: HashMap::new(),
            refused: HashMap::new(),
            early: Vec::new(),
            decided: BTreeMap::new(),
            served: BTreeSet::new(),
            behind: false,
            at_the_front: None,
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

    /// Read from the state who votes at this height, whom to talk to, and what the
    /// height builds on.
    fn prepare(&mut self, engine: &RwLock<NodeEngine>) -> NodeResult<()> {
        let height = self.journal.height;
        if self.prepared_for == Some(height) {
            return Ok(());
        }
        let mut engine = write_lock(engine);
        engine.set_attestation_key(self.keys.clone());
        if engine.seats().now.is_empty() {
            let alone = engine.seats_for([self.me()]);
            engine.begin_with(alone.into_iter().map(|seat| aevor_client::trust::Seat { weight: 1, ..seat }).collect())?;
        }
        let weights = |seats: &[aevor_client::trust::Seat]| seats.iter().map(|s| (s.key, s.weight)).collect();
        let seats = engine.seats();
        self.weights = weights(&seats.now);
        self.next_weights = weights(seats.next.as_ref().unwrap_or(&seats.now));
        self.validators = self.weights.keys().copied().collect();
        self.expected = self.validators.iter().filter(|key| !engine.was_missing(key)).copied().collect();
        self.base = Base { state_root: engine.state_root().0 .0, block: engine.newest_block().0 };
        engine.set_round_validators(&self.validators);
        engine.set_follower(!self.is_member());
        let peers = engine.peers_in_state();
        if peers != self.peers {
            let me = self.me();
            let others = || peers.iter().filter(|(key, _)| **key != me);
            let keys: Vec<Hash> = others().map(|(key, _)| *key).collect();
            let addresses: Vec<_> = others().filter_map(|(_, endpoint)| endpoint.parse().ok()).collect();
            self.transport.set_peers(&keys, &addresses);
            self.peers = peers;
        }
        self.prepared_for = Some(height);
        Ok(())
    }

    /// Ask the others for the decision of the current height, at most once in
    /// `pause`.
    fn ask(&mut self, pause: Duration) {
        let height = self.journal.height;
        if self.asked.is_none_or(|(asked, when)| asked != height || when.elapsed() >= pause) {
            self.asked = Some((height, Instant::now()));
            self.send(&Message::WantDecision(height));
        }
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

    /// Whether `voters` may decide, see [`enough`].
    fn quorum<'a>(&self, voters: impl IntoIterator<Item = &'a Hash>) -> bool {
        is_quorum(&self.weights, voters)
    }

    /// Whether `voters` hold so much that at least one of them is honest.
    fn one_honest<'a>(&self, voters: impl IntoIterator<Item = &'a Hash>) -> bool {
        let whole = weight_of(&self.weights, self.weights.keys());
        weight_of(&self.weights, voters) > whole.saturating_sub(1) / 3
    }

    /// Whose turn it is. First those who were there in the last height, then all.
    fn proposer(&self, height: u64, round: u32) -> Hash {
        let all = self.expected.is_empty() || round as usize >= self.expected.len();
        let list = if all { &self.validators } else { &self.expected };
        let n = list.len() as u64;
        let index = (height % n + u64::from(round) % n) % n;
        list[usize::try_from(index).unwrap_or(0)]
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

    /// A round decided earlier, if this node still keeps it.
    fn stored(engine: &RwLock<NodeEngine>, height: u64) -> Option<Decision> {
        let bytes = read_lock(engine).decided_round(height)?;
        bincode::deserialize(&bytes).ok()
    }

    /// Whether the precommits of `decision`, of this height or the next, really
    /// commit its lanes.
    fn certified(&self, decision: &Decision) -> bool {
        let weights = if decision.height == self.journal.height { &self.weights } else { &self.next_weights };
        let id = value_id(decision.height, &decision.base, &decision.value);
        let message = vote_bytes(decision.height, decision.round, VoteKind::Precommit, Some(id));
        let voters = decision
            .precommits
            .iter()
            .filter(|v| weights.contains_key(&v.voter) && signed_by(&v.voter, &message, &v.signature))
            .map(|v| &v.voter);
        let lanes: Value = sorted_value(decision.lanes.iter().map(|(l, _)| l));
        is_quorum(weights, voters) && lanes.iter().eq(decision.value.iter().filter(|(_, hash)| *hash != WITHOUT_LANE))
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
        let weighed = |keys: Vec<Hash>| keys.into_iter().filter_map(|v| Some((v, *self.weights.get(&v)?))).collect();
        let assigned = weighed(ranked.into_iter().take(VERIFIERS_PER_LANE).map(|(_, v)| v).collect());
        Verifiers { assigned, group: weighed(group) }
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
            if !(verifiers.assigned.contains_key(&me) || waited && verifiers.group.contains_key(&me)) {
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
                    .filter(|v| verifiers.group.contains_key(&v.verifier) && Self::verdict_is_genuine(v))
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
                    if let Some(decision) = Self::stored(engine, *h) {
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
                if (d.height == height || d.height == height + 1) && self.certified(d) {
                    self.decided.insert(d.height, d.as_ref().clone());
                }
                return;
            }
            Message::Back(tx) => {
                if tx.transaction.payload == Action::Back.to_payload() {
                    let _ = write_lock(engine).submit((**tx).clone());
                }
                return;
            }
        };
        if at <= height + 1 && at >= height {
            self.at_the_front = Some(Instant::now());
        }
        if at < height {
            // A peer is still on an older height: give it the decision.
            if self.served.insert(at) {
                if let Some(decision) = Self::stored(engine, at) {
                    self.send(&Message::Decision(Box::new(decision)));
                }
            }
            return;
        }
        if at > height {
            // Only a sign that this node is behind; a validator of that height
            // must have signed it.
            let set = &self.next_weights;
            let trusted = match &message {
                Message::Vote(v) => set.contains_key(&v.voter) && self.vote_is_signed(v),
                Message::Lane(m) => set.contains_key(&m.lane.attestation.producer.0) && m.lane.attestation.signed_by_producer(),
                Message::Verdict(v) => set.contains_key(&v.verifier) && Self::verdict_is_genuine(v),
                Message::Proposal(p) => set.contains_key(&p.proposer) && Self::proposal_is_signed(p),
                _ => false,
            };
            if trusted {
                let room = self.early.len() < (4 + set.len()) * set.len();
                self.behind = true;
                if at == height + 1 && room {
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
            && p.base == self.base
            && p.value.len() <= self.validators.len()
            && Self::proposal_is_signed(p)
    }

    fn proposal_is_signed(p: &Proposal) -> bool {
        let id = value_id(p.height, &p.base, &p.value);
        signed_by(&p.proposer, &proposal_bytes(p.round, &id, p.valid_round), &p.signature)
    }

    /// What a vote for this proposal names.
    fn id_of(&self, p: &Proposal) -> Hash {
        value_id(p.height, &self.base, &p.value)
    }

    /// Whether a quorum has voted for `id`, or for nothing.
    fn agreed(&self, round: u32, kind: VoteKind, id: Option<Hash>) -> bool {
        let votes = self.votes.get(&(round, kind)).into_iter().flat_map(HashMap::values);
        self.quorum(votes.filter(|v| v.id == id).map(|v| &v.voter))
    }

    /// Whether a quorum has voted, for whatever.
    fn voted(&self, round: u32, kind: VoteKind) -> bool {
        self.quorum(self.votes.get(&(round, kind)).into_iter().flat_map(HashMap::keys))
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
    /// chain, and nobody is left out quietly. A round without any lane only notes who
    /// is there: it takes somebody missing, and a second try unless that was so before.
    fn enough_lanes(&self, engine: &RwLock<NodeEngine>, lanes: &[LaneBlock]) -> bool {
        let mut accounted: BTreeSet<Hash> = lanes.iter().map(|l| l.attestation.producer.0).collect();
        let known = self.expected.len() < self.validators.len();
        if accounted.is_empty() && (self.journal.round == 0 && !known || self.producers().len() == self.validators.len()) {
            return false;
        }
        accounted.extend(self.refused.keys());
        for (hash, held) in &self.lanes {
            if self.quorum(&accounted) {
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
        self.quorum(&accounted)
    }

    /// Whether `value` is a round this node can apply.
    fn valid(&self, engine: &RwLock<NodeEngine>, value: &Value) -> bool {
        let Some((_, _, ledger)) = &self.journal.own else { return false };
        if !value.windows(2).all(|w| w[0].0 < w[1].0) {
            return false;
        }
        let mut lanes = Vec::with_capacity(value.len());
        let there = self.producers();
        for (producer, hash) in value {
            if *hash == WITHOUT_LANE {
                if !there.contains(producer) {
                    return false;
                }
                continue;
            }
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
        self.enough_lanes(engine, &chosen).then(|| {
            let mut value = sorted_value(chosen.iter());
            let without = |producer: &Hash| chosen.iter().all(|lane| lane.attestation.producer.0 != *producer);
            value.extend(self.producers().into_iter().filter(without).map(|producer| (producer, WITHOUT_LANE)));
            value.sort_unstable();
            value
        })
    }

    fn propose(&mut self, engine: &RwLock<NodeEngine>) -> NodeResult<()> {
        let (height, round) = (self.journal.height, self.journal.round);
        if self.proposer(height, round) != self.me() || self.journal.proposals.iter().any(|p| p.round == round) {
            return Ok(());
        }
        let (value, valid_round) = if let Some((r, v)) = &self.journal.valid { (v.clone(), Some(*r)) } else {
            if !self.has_all_it_can_get(engine) && self.started.elapsed() < self.timing.collect {
                return Ok(());
            }
            // Whoever missed the last height may be back, and only slower.
            if self.producers().len() < self.validators.len() && self.started.elapsed() < self.timing.collect / 10 {
                return Ok(());
            }
            let Some(value) = self.compose(engine) else { return Ok(()) };
            (value, None)
        };
        let id = value_id(height, &self.base, &value);
        let signature = self.keys.sign(&proposal_bytes(round, &id, valid_round)).0 .0.to_vec();
        let proposal = Proposal { height, round, base: self.base, value, valid_round, proposer: self.me(), signature };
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

    /// Whether the lane of everyone expected is certified or refused, or cannot be
    /// certified now because too many of its verifiers are missing.
    fn has_all_it_can_get(&self, engine: &RwLock<NodeEngine>) -> bool {
        let expected: BTreeSet<Hash> = self.expected.iter().copied().collect();
        self.expected.iter().all(|producer| {
            self.refused.contains_key(producer)
                || self.lanes.iter().filter(|(_, held)| held.verified.lane.attestation.producer.0 == *producer).any(|(hash, held)| {
                    self.certified.contains_key(hash) || !self.verifiers(&read_lock(engine), &held.verified.lane).are_enough(&expected)
                })
        })
    }

    /// Ask for any lane a proposal names that this node does not hold with its
    /// certificate.
    fn want_missing(&self, value: &Value) {
        for (_, hash) in value {
            if *hash != WITHOUT_LANE && !self.is_certified(hash) {
                self.send(&Message::WantLane(self.journal.height, *hash));
            }
        }
    }

    fn holds(&self, value: &Value) -> bool {
        let there = self.producers();
        value.iter().all(|(producer, hash)| match *hash {
            WITHOUT_LANE => there.contains(producer),
            _ => self.lanes.contains_key(hash) && self.is_certified(hash),
        })
    }

    /// The Tendermint rules that apply to the messages held now.
    fn step_rules(&mut self, engine: &RwLock<NodeEngine>) -> NodeResult<()> {
        let step = self.timing.step;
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
                self.one_honest(voters)
            })
            .max();
        if let Some(round) = later {
            self.start_round(round);
        }
        self.propose(engine)?;
        let round = self.journal.round;
        let timeout = step + step / 2 * round.min(20);

        if let Some(p) = self.proposals.get(&round).cloned() {
            let id = self.id_of(&p);
            if self.journal.step == Step::Propose {
                let justified = match p.valid_round {
                    None => true,
                    Some(vr) => vr < round && self.agreed(vr, VoteKind::Prevote, Some(id)),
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
                && self.agreed(round, VoteKind::Prevote, Some(id))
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
            if self.agreed(round, VoteKind::Prevote, None) {
                self.vote(VoteKind::Precommit, None)?;
            } else if self.voted(round, VoteKind::Prevote) {
                let since = *self.prevote_timer.get_or_insert_with(Instant::now);
                if since.elapsed() >= timeout {
                    self.vote(VoteKind::Precommit, None)?;
                }
            }
        }
        if self.voted(round, VoteKind::Precommit) {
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
            let id = self.id_of(p);
            if !self.agreed(*round, VoteKind::Precommit, Some(id)) {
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
            return Some(Decision { height: p.height, round: *round, base: self.base, value: p.value.clone(), lanes, precommits, verdicts });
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
        if decision.base != self.base {
            return Err(self.require_resync("this node's state is not the one the validators have signed"));
        }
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
        let bytes = bincode::serialize(decision).map_err(|e| network_error(e.to_string()))?;
        let root = SignedRoot {
            height: decision.height,
            round: decision.round,
            state_root: Hash256(decision.base.state_root),
            block_hash: Hash256(decision.base.block),
            lanes: Hash256(value_hash(&decision.value)),
            signatures: decision.precommits.iter().map(|v| (v.voter, v.signature.clone())).collect(),
        };
        let committed = write_lock(engine).commit_signed_round(lanes, &decision.value, &bytes, root);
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
        self.prepared_for = None;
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
            match e.build_lane(self.lane_id, txs.clone()) {
                Ok(lane) => (lane, ledger),
                Err(error) => {
                    for tx in txs {
                        e.requeue(tx);
                    }
                    return Err(error);
                }
            }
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

    /// Ask for this node's seat back, if it was taken off the list while it was away and
    /// has caught up.
    fn come_back(&self, engine: &RwLock<NodeEngine>) {
        use aevor_crypto::agility::Signer;
        let caught_up = self.at_the_front.is_some_and(|when| when.elapsed() < self.timing.idle_interval.max(self.timing.step) * 2);
        if !caught_up || !self.ticks.is_multiple_of(REPEAT_TICKS) || !read_lock(engine).is_away(&self.me()) {
            return;
        }
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
        let nonce = aevor_core::primitives::Nonce(u64::try_from(now.as_millis()).unwrap_or(u64::MAX));
        let mut tx =
            aevor_core::transaction::Transaction::new_simple(self.keys.public_key_multi(), nonce, &[], &[], Action::Back.to_payload());
        tx.tx_type = aevor_core::transaction::TransactionType::Governance;
        tx.chain_id = read_lock(engine).chain_id();
        self.send(&Message::Back(Box::new(aevor_crypto::agility::sign_without_program(tx, &self.keys))));
    }

    /// Repeat this node's messages, since peers may have been unreachable.
    fn repeat(&self, engine: &RwLock<NodeEngine>) {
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
        if self.journal.own.is_some() && self.started.elapsed() > self.timing.step {
            if let Some(last) = self.journal.height.checked_sub(1).and_then(|h| Self::stored(engine, h)) {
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
        self.prepare(engine)?;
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
                self.ask(self.timing.step / 4);
                self.come_back(engine);
                return Ok(RoundProgress::Waiting(0));
            }
            if self.behind {
                // Catch up before producing anything.
                self.ask(self.timing.step / 20);
                if self.ticks.is_multiple_of(REPEAT_TICKS * 5) {
                    self.behind = false;
                }
                return Ok(RoundProgress::Waiting(self.validators.len()));
            }
            let since = self.last_decision.elapsed();
            let wanted = since >= self.timing.idle_interval
                || !self.lanes.is_empty()
                || read_lock(engine).pending_count() > 0
                || read_lock(engine).calls_wait_here();
            if since < self.timing.min_interval || !wanted {
                return Ok(RoundProgress::Waiting(self.validators.len()));
            }
            if let Err(error) = self.produce(engine) {
                // Without its TEE it can vouch for nothing. It follows the others.
                self.ask(self.timing.step / 4);
                return Err(error);
            }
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
            self.repeat(engine);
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

    fn driver(net: &LocalNetwork, i: u8) -> RoundDriver<LocalEndpoint> {
        RoundDriver::new(net.connect(), keys(i), u32::from(i), None, RoundTiming::fast())
    }

    /// An engine of a network of `n` validators with one vote each.
    fn seated(tag: &str, n: u8) -> RwLock<NodeEngine> {
        let engine = engine(tag);
        let seats = read_lock(&engine).seats_for(set(n));
        write_lock(&engine).begin_with(seats).unwrap();
        engine
    }

    /// The engine of validator `i`, which knows from its start whose home it is.
    fn validator(tag: &str, i: u8, n: u8) -> RwLock<NodeEngine> {
        let engine = seated(&format!("{tag}-{i}"), n);
        write_lock(&engine).set_attestation_key(keys(i));
        write_lock(&engine).know_the_list();
        engine
    }

    struct Node {
        driver: RoundDriver<LocalEndpoint>,
        engine: RwLock<NodeEngine>,
    }

    fn network(tag: &str, n: u8, running: u8) -> (LocalNetwork, Vec<Node>) {
        let net = LocalNetwork::new();
        let nodes = (0..running)
            .map(|i| Node { driver: driver(&net, i), engine: validator(tag, i, n) })
            .collect();
        (net, nodes)
    }

    /// The node that is home to the funded account.
    fn home(nodes: &[Node]) -> usize {
        nodes.iter().position(|n| read_lock(&n.engine).sender_is_assigned_to_self(&funded().1)).expect("its home is running")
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
            assert!(Instant::now() < deadline, "rounds stopped at {:?}", nodes.iter().map(|n| n.driver.journal.height).collect::<Vec<_>>());
        }
    }

    /// As [`run`], but everyone goes on until the last is there: whoever has no
    /// vote has to ask the others.
    fn tick_all_until(nodes: &mut [Node], height: u64) {
        let deadline = Instant::now() + Duration::from_secs(60);
        while nodes.iter().any(|n| read_lock(&n.engine).height() < height) {
            for node in nodes.iter_mut() {
                node.driver.tick(&node.engine).unwrap();
            }
            std::thread::sleep(Duration::from_millis(2));
            assert!(Instant::now() < deadline, "rounds stopped");
        }
    }

    /// All nodes have the same blocks up to `height`, and so the same state after each: its
    /// root is part of the block. Some may be further by now.
    fn same_blocks(nodes: &[Node], height: u64) {
        for h in 1..=height {
            let blocks: Vec<_> = nodes.iter().map(|n| read_lock(&n.engine).block_hash_at_height(h)).collect();
            assert!(blocks[0].is_some() && blocks.iter().all(|b| *b == blocks[0]), "block {h}: {blocks:?}");
        }
    }

    fn ledgers(nodes: &[Node]) -> BTreeSet<(u64, Hash)> {
        nodes.iter().map(|n| (read_lock(&n.engine).height(), read_lock(&n.engine).ledger_digest())).collect()
    }

    /// Contracts that each count how often they are called, deployed by the funded account at
    /// `engines` that have never made a block, and what else a test of calls needs.
    mod calls {
        use super::*;
        use aevor_core::primitives::{GasAmount, Hash256, ObjectId};
        use aevor_core::transaction::{FailureReason, SignedTransaction, Transaction, TransactionType};
        use aevor_crypto::agility::Signer;
        use aevor_vm::cross_contract::{contract_code_object_id, slot_object_id};
        use aevor_vm::instructions::Instruction as I;

        const KEY: [u8; 32] = [1; 32];

        fn words(bytes: [u8; 32]) -> Vec<I> {
            bytes.chunks(8).map(|word| I::Ld(u64::from_be_bytes(word.try_into().unwrap()))).collect()
        }

        fn signed(nonce: u64, reads: &[ObjectId], writes: &[ObjectId], program: &[I], kind: Option<TransactionType>) -> SignedTransaction {
            let key = funded().0;
            let payload = aevor_vm::bytecode::BytecodeCodec::encode(program);
            let mut tx = Transaction::new_simple(key.public_key_multi(), Nonce(nonce), reads, writes, payload);
            tx.gas_limit = GasAmount(100_000);
            tx.tx_type = kind.unwrap_or(tx.tx_type);
            aevor_crypto::agility::sign_transaction(tx, &key)
        }

        /// A transaction that calls each of these contracts once.
        fn call(nonce: u64, contracts: &[Address]) -> SignedTransaction {
            let mut program = Vec::new();
            for contract in contracts {
                program.extend(words(contract.0));
                program.push(I::CallContract);
            }
            let reads: Vec<_> = contracts.iter().map(contract_code_object_id).collect();
            let writes: Vec<_> = contracts.iter().map(|c| slot_object_id(c, &KEY)).collect();
            signed(nonce, &reads, &writes, &program, None)
        }

        pub struct Network {
            engines: Vec<RwLock<NodeEngine>>,
            money: u128,
        }

        impl Network {
            fn new(tag: &str) -> Self {
                let engines: Vec<_> = (0..4).map(|i| validator(tag, i, 4)).collect();
                for engine in &engines {
                    // Enough for the gas of all calls that are on their way together.
                    write_lock(engine).fund(funded().1, Amount::from_nano(1_000_000_000_000));
                    write_lock(engine).set_in_rounds();
                }
                let money = read_lock(&engines[0]).all_money();
                Self { engines, money }
            }

            fn home_of(&self, account: &Address) -> usize {
                self.engines.iter().position(|e| read_lock(e).sender_is_assigned_to_self(account)).unwrap()
            }

            /// The lanes for one height, `txs` at the home of their sender.
            fn lanes(&self, txs: &[SignedTransaction]) -> Vec<crate::engine::VerifiedLane> {
                let at = self.home_of(&funded().1);
                let build = |i: usize| write_lock(&self.engines[i]).build_lane(u32::try_from(i).unwrap(), if i == at { txs.to_vec() } else { Vec::new() });
                (0..4).map(|i| build(i).unwrap()).collect()
            }

            /// One height: every validator makes its lane, everybody checks and applies all.
            /// None runs what another ran, and all end with the same state and as much money.
            fn height(&self, txs: &[SignedTransaction]) {
                let lanes = self.lanes(txs);
                let plain: Vec<_> = lanes.iter().map(|l| l.lane.clone()).collect();
                let mut roots = BTreeSet::new();
                for engine in &self.engines {
                    let mut e = write_lock(engine);
                    e.check_round(&plain).unwrap();
                    let verified = lanes.iter().map(|l| e.verify_lane(&l.lane, l.txs.clone()).unwrap()).collect();
                    e.commit_round(verified).unwrap();
                    assert_eq!(e.all_money(), self.money, "money was made or lost");
                    roots.insert((e.height(), e.state_root().0 .0));
                }
                assert_eq!(roots.len(), 1, "the nodes disagree");
            }

            fn count(&self, contract: &Address) -> u64 {
                let record = read_lock(&self.engines[0]).object(&slot_object_id(contract, &KEY));
                record.map_or(0, |r| u64::from_be_bytes(r.data[..8].try_into().unwrap()))
            }

            fn outcome(&self, hash: Hash256) -> Option<Result<(), FailureReason>> {
                let of = |e: &RwLock<NodeEngine>| read_lock(e).transaction_outcome(hash).map(|o| o.failure.map_or(Ok(()), Err));
                let first = of(&self.engines[0]);
                assert!(self.engines.iter().all(|e| of(e) == first));
                first
            }

            /// `n` counting contracts, each deployed by its own transaction.
            fn deploy(&self, n: u64) -> Vec<Address> {
                let mut code: Vec<I> = words(KEY);
                code.extend([I::SlotRead, I::Ld(1), I::Add]);
                code.extend(words(KEY));
                code.push(I::SlotWrite);
                let txs: Vec<_> = (1..=n).map(|nonce| signed(nonce, &[], &[], &code, Some(TransactionType::Deploy))).collect();
                self.height(&txs);
                self.height(&[]);
                txs.iter().map(|tx| {
                    assert_eq!(self.outcome(tx.hash()), Some(Ok(())));
                    crate::engine::deployed_address(&tx.transaction)
                }).collect()
            }

            fn quiet(&self) -> bool {
                read_lock(&self.engines[0]).no_calls_under_way()
            }
        }

        /// A contract comes into being at its own home, and is called there. Its caller's
        /// home only sends the call.
        #[test]
        fn a_call_runs_at_the_home_of_its_contract() {
            let net = Network::new("calls-home");
            let contracts = net.deploy(8);
            let homes: BTreeSet<usize> = contracts.iter().map(|c| net.home_of(c)).collect();
            assert!(homes.len() > 1, "one developer's contracts are spread: {homes:?}");
            let (sender, start) = (funded().1, read_lock(&net.engines[0]).balance_of(funded().1));
            let away = contracts.iter().find(|c| net.home_of(c) != net.home_of(&sender)).unwrap();
            let tx = call(9, &[*away]);
            net.height(&[tx.clone()]);
            assert_eq!((net.count(away), net.outcome(tx.hash())), (0, None), "it is on its way");
            assert!(!net.quiet());
            net.height(&[]);
            assert_eq!((net.count(away), net.outcome(tx.hash())), (1, Some(Ok(()))));
            assert!(net.quiet());
            // It paid for what it used, not for the whole of its limit.
            let paid = start.0 - read_lock(&net.engines[0]).balance_of(sender).0;
            let price = read_lock(&net.engines[0]).current_base_fee();
            assert!(paid > 0 && paid < 100_000 * u128::from(price), "{paid} at {price}");
        }

        /// Forty calls, most of which need several homes, in every order. All get through,
        /// none is lost or counted twice, and nothing stays lent.
        #[test]
        fn calls_that_cross_each_other_all_get_through() {
            let net = Network::new("calls-cross");
            let contracts = net.deploy(6);
            let mut expected = vec![0u64; 6];
            let calls: Vec<_> = (0..40u64)
                .map(|n| {
                    // Every choice of the six, from one contract to all of them.
                    let chosen: Vec<usize> = (0..6).filter(|c| (n * 7 % 63 + 1) >> c & 1 == 1).collect();
                    chosen.iter().for_each(|c| expected[*c] += 1);
                    call(7 + n, &chosen.iter().map(|c| contracts[*c]).collect::<Vec<_>>())
                })
                .collect();
            for some in calls.chunks(10) {
                net.height(some);
            }
            let mut more = 0;
            while !net.quiet() {
                net.height(&[]);
                more += 1;
                assert!(more < 400, "calls wait for each other");
            }
            for tx in &calls {
                assert_eq!(net.outcome(tx.hash()), Some(Ok(())), "{:?}", tx.transaction.nonce);
            }
            assert_eq!(contracts.iter().map(|c| net.count(c)).collect::<Vec<_>>(), expected);
        }

        /// The TEE of the producer is broken: what it signs is genuine, but not allowed.
        #[test]
        fn a_lane_cannot_touch_calls_or_objects_of_another_home() {
            let net = Network::new("calls-forged");
            let contracts = net.deploy(8);
            let at = net.home_of(&funded().1);
            let away = *contracts.iter().find(|c| net.home_of(c) != at).unwrap();
            let home = net.home_of(&away);
            let tx = call(9, &[away]);
            net.height(&[tx.clone()]);
            let lanes = net.lanes(&[]);
            let checks = |lane: &LaneBlock| read_lock(&net.engines[3]).check_homes(lane).map_err(|e| e.to_string());
            assert!(lanes.iter().all(|l| checks(&l.lane).is_ok()));
            let good = lanes[home].lane.clone();
            assert_eq!(good.delta.calls.taken.len(), 1);

            // Somebody else runs it.
            let mut lane = lanes[at].lane.clone();
            lane.delta.calls = good.delta.calls.clone();
            assert!(checks(&lane).unwrap_err().contains("does not wait there"));
            // Somebody else changes the contract's storage.
            let mut lane = lanes[at].lane.clone();
            lane.delta.objects = good.delta.objects.clone();
            assert!(checks(&lane).unwrap_err().contains("another home"));
            // Its home helps itself to the money that came along.
            let mut lane = good.clone();
            lane.delta.calls.taken[0].2 += 1;
            assert!(checks(&lane).is_err());
            let mut lane = good.clone();
            let twice = lane.delta.calls.taken[0];
            lane.delta.calls.taken.push(twice);
            assert!(checks(&lane).unwrap_err().contains("twice"));
            // A call that nobody sent, from an account at home elsewhere.
            let mut lane = good.clone();
            let waiting = read_lock(&net.engines[0]).waiting_calls();
            let (place, mut invented) = waiting[0].clone();
            invented.since = read_lock(&net.engines[0]).height();
            lane.delta.calls.taken.clear();
            lane.delta.objects.clear();
            lane.delta.calls.passed.push((place, invented));
            assert!(checks(&lane).unwrap_err().contains("not its to send"));
            // An object lent to nobody, and one given back that was never lent.
            let object = (slot_object_id(&away, &KEY), tx.hash());
            let mut lane = good.clone();
            lane.delta.calls.lent.push(object);
            assert!(checks(&lane).unwrap_err().contains("lend"));
            let mut lane = good.clone();
            lane.delta.calls.returned.push(object);
            assert!(checks(&lane).unwrap_err().contains("gives back"));
        }

        /// The object it needs is never given back. It fails, and gets back all that was set
        /// aside for running it.
        #[test]
        fn a_call_that_waits_too_long_fails_and_is_paid_back() {
            let net = Network::new("calls-late");
            let contract = net.deploy(1)[0];
            let lost = crate::engine::CallChanges {
                lent: vec![(contract_code_object_id(&contract), Hash256([9; 32]))],
                ..Default::default()
            };
            net.engines.iter().for_each(|e| write_lock(e).lend_for_test(&lost));
            let tx = call(2, &[contract]);
            net.height(&[tx.clone()]);
            let left = read_lock(&net.engines[0]).balance_of(funded().1);
            let start = read_lock(&net.engines[0]).height();
            while net.outcome(tx.hash()).is_none() {
                net.height(&[]);
                assert!(read_lock(&net.engines[0]).height() < start + 30, "it waits for ever");
            }
            assert!(read_lock(&net.engines[0]).height() >= start + 19, "too early");
            assert_eq!(net.outcome(tx.hash()), Some(Err(FailureReason::WaitedTooLong)));
            assert_eq!(net.count(&contract), 0);
            assert!(read_lock(&net.engines[0]).balance_of(funded().1) > left);
            assert!(read_lock(&net.engines[0]).waiting_calls().is_empty());
        }
    }

    #[test]
    fn four_validators_agree_and_apply_each_others_transfers() {
        let (_net, mut nodes) = network("agree", 4, 4);
        let at = home(&nodes);
        assert!(write_lock(&nodes[at].engine).submit(transfer(5, 77, 1)));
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
        let at = home(&nodes);
        assert!(write_lock(&nodes[at].engine).submit(transfer(6, 5, 1)));
        // Heights 0..6 include ones the absent validator was due to propose.
        run(&mut nodes, 7);
        assert_eq!(ledgers(&nodes).len(), 1);

        nodes.push(Node { driver: driver(&net, 3), engine: seated("offline-late", 4) });
        // By then it may be off the list and has to ask the others.
        tick_all_until(&mut nodes, 12);
        assert_eq!(read_lock(&nodes[3].engine).balance_of(Address::from_bytes([6; 32])), Amount::from_nano(5));
        same_blocks(&nodes, 12);
    }

    /// Say something about the rules, at whichever node takes the sender's transactions.
    fn govern(nodes: &[Node], who: &Ed25519KeyPair, nonce: u64, action: &aevor_client::rules::Action) {
        use aevor_crypto::agility::Signer;
        let nonce = Nonce(nonce);
        let mut tx = aevor_core::transaction::Transaction::new_simple(who.public_key_multi(), nonce, &[], &[], action.to_payload());
        tx.tx_type = aevor_core::transaction::TransactionType::Governance;
        let tx = aevor_crypto::agility::sign_transaction(tx, who);
        assert!(nodes.iter().any(|n| write_lock(&n.engine).submit(tx.clone())), "nobody took it");
    }

    /// Validators 0, 1 and 2 of four decide `change`; the first proposes it.
    fn decide(nodes: &[Node], nonce: u64, by: [u8; 3], change: &aevor_client::rules::Change) {
        use aevor_client::rules::Action;
        govern(nodes, &keys(by[0]), nonce, &Action::Propose(Box::new(change.clone())));
        for who in &by[1..] {
            govern(nodes, &keys(*who), nonce, &Action::Propose(Box::new(change.clone())));
        }
    }

    fn no_change(from_height: u64) -> aevor_client::rules::Change {
        let earlier = aevor_client::rules::Earlier::Keep;
        aevor_client::rules::Change { from_height, subnet: None, tee: None, validators: None, earlier }
    }

    fn tick_until(nodes: &mut [Node], height: u64) {
        let deadline = Instant::now() + Duration::from_secs(90);
        while nodes.iter().any(|n| read_lock(&n.engine).height() < height) {
            for node in nodes.iter_mut() {
                node.driver.tick(&node.engine).unwrap();
            }
            std::thread::sleep(Duration::from_millis(2));
            assert!(Instant::now() < deadline, "stopped at {:?}", nodes.iter().map(|n| n.driver.journal.height).collect::<Vec<_>>());
        }
    }

    /// The validators themselves add one and remove it again, on the chain. A node that
    /// comes long after and has been told nothing arrives at the same state.
    #[test]
    fn validators_decide_who_votes_and_newcomers_learn_it_from_the_chain() {
        let listed = |n: u8| -> Vec<aevor_client::rules::ListedValidator> {
            let validator = |key| aevor_client::rules::ListedValidator {
                key,
                platform: aevor_core::tee::TeePlatform::Simulation,
                endpoint: String::new(),
            };
            set(n).into_iter().map(validator).collect()
        };
        let (net, mut nodes) = network("decide", 4, 4);
        nodes.push(Node { driver: driver(&net, 4), engine: seated("decide-4", 4) });
        for node in &nodes {
            write_lock(&node.engine).set_epoch(2);
        }
        let at = home(&nodes);
        assert!(write_lock(&nodes[at].engine).submit(transfer(8, 9, 1)));
        tick_until(&mut nodes, 2);
        decide(&nodes, 1, [0, 1, 2], &aevor_client::rules::Change { validators: Some(listed(5)), ..no_change(14) });
        tick_until(&mut nodes, 7);
        decide(&nodes, 2, [1, 2, 3], &aevor_client::rules::Change { validators: Some(listed(4)), ..no_change(20) });
        tick_until(&mut nodes, 24);

        let late = seated("decide-late", 4);
        write_lock(&late).set_epoch(2);
        nodes.push(Node { driver: driver(&net, 9), engine: late });
        tick_until(&mut nodes, 26);
        let states: BTreeMap<u64, BTreeSet<Hash256>> = nodes.iter().fold(BTreeMap::new(), |mut all, n| {
            let e = read_lock(&n.engine);
            all.entry(e.height()).or_insert_with(BTreeSet::new).insert(e.state_root().0);
            all
        });
        assert!(states.values().all(|roots| roots.len() == 1), "{states:?}");
        let last = read_lock(&nodes[5].engine);
        assert_eq!((last.rules().number(), last.seats().now.len()), (3, 4));
        assert_eq!(last.rules().at(13).unwrap().0, 1);
        assert_eq!(last.rules().at(14).unwrap().0, 2);
        drop(last);
        // A round has the number of the state it starts from, one below its block.
        let lanes = |block: u64| RoundDriver::<LocalEndpoint>::stored(&nodes[0].engine, block - 1).map_or(0, |d| d.lanes.len());
        let made: Vec<usize> = (1..25).map(lanes).collect();
        let (first, second, third) = (&made[..13], &made[13..19], &made[19..]);
        assert!(first.iter().all(|n| *n <= 4) && third.iter().all(|n| *n <= 4), "{made:?}");
        assert!(second.contains(&5), "the new validator made lanes from block 14 to 19: {made:?}");
    }

    #[test]
    fn a_follower_replays_every_round_without_a_vote() {
        let (net, mut nodes) = network("follow", 4, 4);
        nodes.push(Node { driver: driver(&net, 7), engine: seated("follow-full", 4) });
        let at = home(&nodes);
        assert!(write_lock(&nodes[at].engine).submit(transfer(9, 4, 1)));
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

    /// Votes count by stake: with 60, 10, 10 and 10, the first and any other go on
    /// without the rest, and the three others together do not.
    #[test]
    fn stake_decides_and_not_the_number_of_validators() {
        let weights = [60, 10, 10, 10];
        let start = |tag: &str, running: &[u8]| -> Vec<Node> {
            let net = LocalNetwork::new();
            let node = |i: &u8| {
                let engine = engine(&format!("{tag}-{i}"));
                let mut seats = read_lock(&engine).seats_for(set(4));
                for seat in &mut seats {
                    seat.weight = weights[(0..4).position(|n| keys(n).public_key_bytes() == seat.key).unwrap()];
                }
                write_lock(&engine).begin_with(seats).unwrap();
                Node { driver: driver(&net, *i), engine }
            };
            running.iter().map(node).collect()
        };
        let mut heavy = start("heavy", &[0, 1]);
        run(&mut heavy, 4);
        assert_eq!(ledgers(&heavy).len(), 1);
        let mut light = start("light", &[1, 2, 3]);
        let until = Instant::now() + Duration::from_millis(1500);
        while Instant::now() < until {
            for node in &mut light {
                node.driver.tick(&node.engine).unwrap();
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(light.iter().all(|n| read_lock(&n.engine).height() == 0));
    }

    /// Someone registers with a transaction, catches up, votes, and leaves by
    /// unstaking. A client that knows only the first validators checks every answer
    /// on the way.
    #[test]
    fn validators_join_and_leave_on_the_chain_and_clients_follow() {
        use crate::engine::EngineConnection;
        use aevor_client::trust::{Reader, Trust};
        use aevor_core::transaction::{StakePurpose, Transaction, TransactionType};
        use aevor_crypto::agility::{sign_transaction, Signer};
        const STAKE: u128 = 1_000;
        const EPOCH: u64 = 60;
        let net = LocalNetwork::new();
        let account = |i: u8| aevor_crypto::agility::derive_address(&keys(i).public_key_multi());
        let start = |i: u8| {
            let engine = engine(&format!("join-{i}"));
            {
                let mut e = write_lock(&engine);
                e.set_min_validator_stake(Amount::from_nano(STAKE));
                e.set_epoch(EPOCH);
                for n in 0..5 {
                    e.fund(account(n), Amount::from_nano(crate::engine::FEES));
                }
                for n in 0..4 {
                    e.stake(account(n), Amount::from_nano(STAKE)).unwrap();
                    e.offer_for_test(account(n), set(4)[usize::from(n)]);
                }
                let seats = e.seats_for(set(4));
                e.begin_with(seats).unwrap();
            }
            Node { driver: driver(&net, i), engine }
        };
        let mut nodes: Vec<Node> = (0..4).map(start).collect();
        let reader = |nodes: &[Node]| {
            let mut e = write_lock(&nodes[0].engine);
            Reader::Checked(Trust::first_contact(&EngineConnection::new(&mut e), None).unwrap())
        };
        let mut client = reader(&nodes);
        run(&mut nodes, 2);
        let submit = |nodes: &[Node], signer: u8, nonce, kind, amount, purpose: &StakePurpose| {
            let mut tx = Transaction::new_simple(keys(signer).public_key_multi(), Nonce(nonce), &[], &[], purpose.to_payload());
            tx.tx_type = kind;
            tx.value = Amount::from_nano(amount);
            let signed = sign_transaction(tx, &keys(signer));
            assert_eq!(nodes.iter().filter(|n| write_lock(&n.engine).submit(signed.clone())).count(), 1);
            signed.hash()
        };
        let platform = aevor_core::tee::TeePlatform::Simulation;
        let at = |endpoint: &str| StakePurpose::Validate { platform, endpoint: endpoint.to_string() };
        // Without an address others can reach, or with too little stake: refused.
        let nowhere = submit(&nodes, 4, 1, TransactionType::Stake, STAKE, &at("0.0.0.0:0"));
        let poor = submit(&nodes, 4, 2, TransactionType::Stake, STAKE - 1, &at("10.0.0.5:26800"));
        let joins = submit(&nodes, 4, 3, TransactionType::Stake, 2 * STAKE, &at("10.0.0.5:26800"));
        run(&mut nodes, 5);
        let ask = |nodes: &[Node], client: &mut Reader, hash| {
            let mut e = write_lock(&nodes[0].engine);
            client.outcome(&EngineConnection::new(&mut e), hash).unwrap().map(|found| found.outcome.succeeded)
        };
        assert_eq!([nowhere, poor, joins].map(|tx| ask(&nodes, &mut client, tx)), [Some(false), Some(false), Some(true)]);
        // Everybody would talk to it already; it has no vote yet.
        assert_eq!(read_lock(&nodes[0].engine).peers_in_state()[&set(5)[4]], "10.0.0.5:26800");
        assert_eq!(read_lock(&nodes[0].engine).seats().now.len(), 4);
        nodes.push(start(4));
        run(&mut nodes, EPOCH + 6);
        let seats = read_lock(&nodes[0].engine).seats().now.clone();
        let mut weights: Vec<u128> = seats.iter().map(|s| s.weight).collect();
        weights.sort_unstable();
        assert_eq!(weights, [STAKE, STAKE, STAKE, STAKE, 2 * STAKE]);
        let lanes = |nodes: &[Node], height| RoundDriver::<LocalEndpoint>::stored(&nodes[0].engine, height).map_or(0, |d| d.lanes.len());
        assert_eq!((lanes(&nodes, 10), lanes(&nodes, EPOCH)), (4, 4));
        assert!((EPOCH + 1..EPOCH + 6).any(|h| lanes(&nodes, h) == 5), "the new one contributes");

        // The client follows, and money moved is proven, before and after.
        let moved = transfer(77, 5, 1);
        assert_eq!(nodes.iter().filter(|n| write_lock(&n.engine).submit(moved.clone())).count(), 1);
        run(&mut nodes, EPOCH + 10);
        let look = |nodes: &[Node], client: &mut Reader| {
            let mut e = write_lock(&nodes[0].engine);
            client.balance(&EngineConnection::new(&mut e), Address::from_bytes([77; 32])).unwrap()
        };
        let mut late = reader(&nodes);
        for client in [&mut client, &mut late] {
            assert_eq!(look(&nodes, client), Amount::from_nano(5));
            assert_eq!(ask(&nodes, client, moved.hash()), Some(true));
            assert_eq!(ask(&nodes, client, joins), Some(true), "from before the change");
            let Reader::Checked(trust) = client else { unreachable!() };
            assert_eq!(trust.seats(), seats);
        }

        // It takes its stake back, and has no vote from the next change on.
        submit(&nodes, 4, 4, TransactionType::Unstake, 2 * STAKE, &StakePurpose::Own);
        // Until then it is needed: the others have two thirds, not more.
        tick_all_until(&mut nodes, 2 * EPOCH + 2);
        nodes.truncate(4);
        let on = nodes.iter().map(|n| read_lock(&n.engine).height()).max().unwrap() + 3;
        run(&mut nodes, on);
        assert_eq!(read_lock(&nodes[0].engine).seats().now.len(), 4);
        assert!(!read_lock(&nodes[0].engine).peers_in_state().contains_key(&set(5)[4]));
        assert_eq!(look(&nodes, &mut client), Amount::from_nano(5));
        assert_eq!(look(&nodes, &mut late), Amount::from_nano(5));
        assert_eq!(ledgers(&nodes).len(), 1);
    }

    /// An object and what became of a transaction are proven by the lane that did it,
    /// at once: at the very height, before the next vote makes it a checkpoint.
    #[test]
    fn what_a_lane_did_is_proven_at_once_on_every_node() {
        use crate::engine::EngineConnection;
        use aevor_client::trust::{Reader, StateItem, Trust};
        use aevor_core::privacy::PrivacyLevel;
        use aevor_core::transaction::{created_object_id, Transaction, TransactionOutput};
        use aevor_crypto::agility::{sign_without_program, Signer};
        let (_net, mut nodes) = network("at-once", 4, 4);
        run(&mut nodes, 1);
        let (key, sender) = funded();
        let mut tx = Transaction::new_simple(key.public_key_multi(), Nonce(1), &[], &[], Vec::new());
        let output = TransactionOutput::Create { kind: 1, data: b"deed".to_vec(), privacy_level: PrivacyLevel::Public, owner: sender };
        tx.outputs.push(output);
        tx.metadata.push(("for".into(), b"the house".to_vec()));
        let tx = sign_without_program(tx, &key);
        assert_eq!(nodes.iter().filter(|n| write_lock(&n.engine).submit(tx.clone())).count(), 1);
        let id = created_object_id(&sender, &sender, Nonce(1), 0);
        let mut height = 1;
        while read_lock(&nodes[0].engine).transaction_outcome(tx.hash()).is_none() {
            height += 1;
            run(&mut nodes, height);
        }
        for node in &nodes {
            let mut e = write_lock(&node.engine);
            assert_eq!(e.signed_height(), Some(height - 1), "no checkpoint covers it");
            let connection = EngineConnection::new(&mut e);
            let mut trust = Trust::first_contact(&connection, None).unwrap();
            let deed = trust.ask(&connection, &StateItem::Object(id)).unwrap();
            assert_eq!((deed.height, deed.checkpoint, deed.value.is_some()), (height, false, true));
            let Some(found) = Reader::Checked(trust).outcome(&connection, tx.hash()).unwrap() else { panic!("not found") };
            assert_eq!((found.outcome.height, found.outcome.succeeded, found.checkpoint), (height, true, false));
            assert_eq!(found.outcome.metadata[0].1, b"the house");
        }
        // One height later a checkpoint covers it; nothing else has changed.
        run(&mut nodes, height + 1);
        let mut e = write_lock(&nodes[0].engine);
        let connection = EngineConnection::new(&mut e);
        let mut trust = Trust::first_contact(&connection, None).unwrap();
        assert!(trust.ask(&connection, &StateItem::Object(id)).unwrap().checkpoint);
        assert!(trust.ask_outcome(&connection, tx.hash()).unwrap().unwrap().checkpoint);
    }

    /// While heights go on, what is signed is always one height behind; whatever
    /// has changed since is still proven as it was.
    #[test]
    fn what_the_validators_signed_is_proven_as_it_was() {
        use aevor_client::trust::StateItem;
        use aevor_core::storage::AccountRecord;
        let (_net, mut nodes) = network("proven", 4, 4);
        assert!(read_lock(&nodes[0].engine).proven(&StateItem::Validators).unwrap().is_none(), "nothing signed yet");
        let target = StateItem::Account(Address::from_bytes([9; 32]));
        let mut seen = Vec::new();
        run(&mut nodes, 1);
        for n in 1..=6u64 {
            let tx = transfer(9, 10, n);
            assert_eq!(nodes.iter().filter(|node| write_lock(&node.engine).submit(tx.clone())).count(), 1);
            run(&mut nodes, n + 1);
            for node in &nodes {
                let e = read_lock(&node.engine);
                let answer = e.proven(&target).unwrap().unwrap();
                assert_eq!(answer.root.height + 1, e.height());
                assert!(answer.root.is_signed_by(&e.seats().now));
                let (area, key) = target.key();
                let value = answer.proof.is_inclusion.then(|| answer.proof.value.0.clone());
                assert!(answer.proof.verify_against(&answer.root.state_root, area, &key, value.as_deref()));
                let balance = value.map_or(0, |v| bincode::deserialize::<AccountRecord>(&v).unwrap().balance.0);
                seen.push((balance, e.balance_of(Address::from_bytes([9; 32])).0));
            }
        }
        assert!(seen.iter().any(|(signed, now)| signed < now), "a change of the last height: {seen:?}");
        assert!(seen.iter().all(|(signed, now)| signed <= now));
        let e = read_lock(&nodes[0].engine);
        for height in 1..e.height() {
            assert!(e.proven_block(height).unwrap().is_some());
        }
        assert!(e.proven_block(e.height()).unwrap().is_none());
    }

    /// A node whose state differs from the signed one says so and rebuilds; it does
    /// not go on with another state.
    #[test]
    fn a_node_with_another_state_than_the_signed_one_stops() {
        let (_net, mut nodes) = network("other-state", 4, 4);
        run(&mut nodes, 2);
        {
            let mut e = write_lock(&nodes[3].engine);
            e.stake(funded().1, Amount::from_nano(1)).unwrap();
        }
        nodes[3].driver.prepared_for = None;
        let until = Instant::now() + Duration::from_secs(20);
        let error = loop {
            assert!(Instant::now() < until, "it never noticed: {:?}", nodes.iter().map(|n| (n.driver.journal.height, n.driver.behind, n.driver.journal.own.is_some(), n.driver.lanes.len())).collect::<Vec<_>>());
            let mut found = None;
            for node in &mut nodes {
                found = node.driver.tick(&node.engine).err().or(found);
            }
            if let Some(error) = found {
                break error.to_string();
            }
            std::thread::sleep(Duration::from_millis(2));
        };
        assert!(error.contains("rebuild its state"), "{error}");
        assert!(nodes[3].driver.halted);
        run(&mut nodes[..3], 5);
    }

    /// `29` §1.8: nobody waits for those who are gone. This test once demanded that the
    /// network stands still with two of four away; that was the voting's fault, never the
    /// design.
    #[test]
    fn a_network_goes_on_when_validators_vanish_down_to_the_last_and_takes_them_back() {
        // The first on the list, by key, is among those who stay.
        let mut order: Vec<u8> = (0..4).collect();
        order.sort_by_key(|n| keys(*n).public_key_bytes());
        let net = LocalNetwork::new();
        let mut nodes: Vec<Node> =
            order.iter().map(|i| Node { driver: driver(&net, *i), engine: validator("vanish", *i, 4) }).collect();
        assert!(nodes.iter().any(|n| write_lock(&n.engine).submit(transfer(5, 1, 1))));
        tick_until(&mut nodes, 2);
        let listed = |nodes: &[Node]| read_lock(&nodes[0].engine).seats().now.len();
        let mut gone = nodes.split_off(2);
        // Two of four at the same moment.
        while listed(&nodes) == 4 {
            let next = read_lock(&nodes[0].engine).height() + 1;
            tick_until(&mut nodes, next);
        }
        assert_eq!(listed(&nodes), 2);
        // The next tick reads the new list.
        nodes.iter_mut().for_each(|node| drop(node.driver.tick(&node.engine).unwrap()));
        assert!(nodes.iter().any(|n| write_lock(&n.engine).submit(transfer(5, 2, 2))));
        let next = read_lock(&nodes[0].engine).height() + 3;
        tick_until(&mut nodes, next);
        gone.extend(nodes.split_off(1));
        while listed(&nodes) == 2 {
            let next = read_lock(&nodes[0].engine).height() + 1;
            tick_until(&mut nodes, next);
        }
        // The next tick reads the new list.
        nodes.iter_mut().for_each(|node| drop(node.driver.tick(&node.engine).unwrap()));
        assert!(nodes.iter().any(|n| write_lock(&n.engine).submit(transfer(5, 3, 3))), "alone it takes everybody's");
        let next = read_lock(&nodes[0].engine).height() + 3;
        tick_until(&mut nodes, next);
        assert_eq!(read_lock(&nodes[0].engine).balance_of(Address::from_bytes([5; 32])), Amount::from_nano(6));

        // They come back, catch up and get their seats without anybody's doing.
        nodes.extend(gone);
        // As a live network does; without any pause nobody could catch up.
        nodes.iter_mut().for_each(|node| node.driver.timing.min_interval = Duration::from_millis(60));
        let until = Instant::now() + Duration::from_secs(30);
        while listed(&nodes) < 4 || nodes.iter().any(|n| !n.driver.is_member()) {
            nodes.iter_mut().for_each(|node| drop(node.driver.tick(&node.engine).unwrap()));
            std::thread::sleep(Duration::from_millis(2));
            assert!(
                Instant::now() < until,
                "{:?}",
                nodes
                    .iter()
                    .map(|n| {
                        let e = read_lock(&n.engine);
                        (e.height(), n.driver.is_member(), e.is_away(&n.driver.me()), e.seats().now.len(), n.driver.at_the_front.map(|w| w.elapsed()))
                    })
                    .collect::<Vec<_>>()
            );
        }
        let next = nodes.iter().map(|n| read_lock(&n.engine).height()).max().unwrap() + 3;
        run(&mut nodes, next);
        assert_eq!(ledgers(&nodes).len(), 1);
        assert_eq!(read_lock(&nodes[3].engine).balance_of(Address::from_bytes([5; 32])), Amount::from_nano(6));
    }

    /// A validator that was away for a few heights and is back in time keeps its seat.
    #[test]
    fn a_short_absence_is_forgotten() {
        let (_net, mut nodes) = network("short", 4, 4);
        tick_until(&mut nodes, 2);
        let away = nodes.pop().unwrap();
        tick_until(&mut nodes, 6);
        assert!(nodes.iter().all(|n| read_lock(&n.engine).was_missing(&away.driver.me())));
        let me = away.driver.me();
        nodes.push(away);
        nodes.iter_mut().for_each(|node| node.driver.timing.min_interval = Duration::from_millis(60));
        let until = Instant::now() + Duration::from_secs(30);
        while nodes.iter().any(|n| read_lock(&n.engine).was_missing(&me)) || read_lock(&nodes[3].engine).height() < 7 {
            nodes.iter_mut().for_each(|node| drop(node.driver.tick(&node.engine).unwrap()));
            std::thread::sleep(Duration::from_millis(2));
            assert!(Instant::now() < until, "still counted as missing");
        }
        let next = read_lock(&nodes[0].engine).height() + 12;
        tick_until(&mut nodes, next);
        assert!(nodes.iter().all(|n| read_lock(&n.engine).seats().now.len() == 4 && !read_lock(&n.engine).is_away(&me)));
    }

    /// The other half of a split network must not go on by itself: both would spend the
    /// same money. Nor can one of four that lost all others at once. As long as every
    /// height is voted on, that one stands still; with independent lanes (steps 3 to 7) it
    /// goes on with what is at home, and only moves wait.
    #[test]
    fn at_most_one_part_of_a_split_network_goes_on() {
        let mut order: Vec<u8> = (0..4).collect();
        order.sort_by_key(|n| keys(*n).public_key_bytes());
        for part in [&order[2..], &order[1..2]] {
            let net = LocalNetwork::new();
            let mut nodes: Vec<Node> =
                part.iter().map(|i| Node { driver: driver(&net, *i), engine: seated(&format!("split-{}-{i}", part.len()), 4) }).collect();
            let until = Instant::now() + Duration::from_millis(1500);
            while Instant::now() < until {
                nodes.iter_mut().for_each(|node| drop(node.driver.tick(&node.engine).unwrap()));
                std::thread::sleep(Duration::from_millis(2));
            }
            assert!(nodes.iter().all(|n| read_lock(&n.engine).height() == 0));
        }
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
        assert!(!node.driver.votes.contains_key(&(0, VoteKind::Precommit)));
    }

    /// Taking it as a sign of being behind stops a validator from producing, so
    /// anyone could stop everyone by naming a validator.
    #[test]
    fn a_later_proposal_counts_only_if_its_validator_signed_it() {
        let (net, mut nodes) = network("later", 2, 1);
        let other = net.connect();
        let node = &mut nodes[0];
        node.driver.tick(&node.engine).unwrap();
        let (height, base) = (node.driver.journal.height + 1, node.driver.base);
        for (signer, trusted) in [(9, false), (1, true)] {
            let value = Value::default();
            let bytes = proposal_bytes(0, &value_id(height, &base, &value), None);
            let signature = keys(signer).sign(&bytes).0 .0.to_vec();
            let proposer = keys(1).public_key_bytes();
            let message = Message::Proposal(Proposal { height, round: 0, base, value, valid_round: None, proposer, signature });
            other.broadcast(NetworkMessage::Block(bincode::serialize(&message).unwrap()));
            for message in node.driver.transport.drain_inbound() {
                let NetworkMessage::Block(bytes) = message else { continue };
                let message = bincode::deserialize(&bytes).unwrap();
                node.driver.handle(message, &node.engine);
            }
            assert_eq!((node.driver.behind, node.driver.early.len()), (trusted, usize::from(trusted)));
        }
    }

    /// The state says which TEE code counts, and a change the validators decide begins on
    /// every node with the same height.
    #[test]
    fn accepted_code_changes_for_everyone_at_one_height() {
        use aevor_client::rules::{Action, Change};
        use aevor_client::trust::AcceptedCode;
        use aevor_core::tee::TeePlatform;
        use aevor_tee::registry::CodeIdentity;
        let (_net, mut nodes) = network("accepted", 4, 4);
        for node in &nodes {
            write_lock(&node.engine).set_epoch(2);
        }
        let with = |identity: CodeIdentity, platforms: Vec<TeePlatform>, from_height| {
            let mut accepted = AcceptedCode { platforms, ..AcceptedCode::default() };
            accepted.code.allow(identity);
            Change { tee: Some(accepted), ..no_change(from_height) }
        };
        let nitro = || CodeIdentity::new(TeePlatform::AwsNitro, vec![vec![5; 48]; 4]);
        let says = |node: &Node| {
            let mut e = write_lock(&node.engine);
            let mut trust = aevor_client::trust::Trust::from_genesis(e.first_validators().to_vec());
            let connection = crate::engine::EngineConnection::new(&mut e);
            (trust.accepted(&connection).unwrap(), trust.rules(&connection).unwrap().number())
        };
        run(&mut nodes, 2);
        // One that leaves all validators without a platform they may use is not taken.
        let harmful = with(nitro(), vec![TeePlatform::AwsNitro], 12);
        govern(&nodes, &keys(3), 1, &Action::Propose(Box::new(harmful)));
        decide(&nodes, 1, [0, 1, 2], &with(nitro(), Vec::new(), 12));
        run(&mut nodes, 9);
        assert!(nodes.iter().all(|node| read_lock(&node.engine).rules().proposals.is_empty()));
        // From height 18 on another release counts, so this one makes no lanes any more.
        let next_release = CodeIdentity::new(TeePlatform::Simulation, vec![vec![1; 32]]);
        decide(&nodes, 2, [0, 1, 2], &with(next_release, Vec::new(), 18));
        assert!(nodes.iter().all(|node| !says(node).0.code.lists(TeePlatform::AwsNitro)));
        run(&mut nodes, 14);
        for node in &nodes {
            let (accepted, version) = says(node);
            assert!(accepted.code.lists(TeePlatform::AwsNitro) && version == 2);
            assert!(read_lock(&node.engine).accepts_this_release());
        }
        run(&mut nodes, 17);
        assert!(nodes.iter().all(|node| !read_lock(&node.engine).accepts_this_release()));
    }

    /// A free subnet begins to charge. What the members had agreed to holds or ends, as the
    /// change says; nobody pays without having agreed; who left keeps what is theirs.
    #[test]
    fn a_subnet_changes_its_rules_and_treats_earlier_commitments_as_decided() {
        use aevor_client::rules::{Action, Change, Earlier, SubnetRules};
        use aevor_config::economics::FeeConfig;
        use aevor_core::primitives::{GasAmount, GasPrice};
        use aevor_core::transaction::TransactionType;
        use aevor_crypto::agility::Signer;
        let member = |n: u8| Ed25519KeyPair::from_seed([n; 32]);
        let account = |n: u8| aevor_crypto::agility::derive_address(&member(n).public_key_multi());
        let rules = |price: u64, members: &[u8]| {
            let fee = match price {
                0 => FeeConfig::feeless(),
                _ => FeeConfig { base_fee_nano: price, min_gas_price_nano: price, fee_adjustment_bps: 0, ..FeeConfig::default() },
            };
            let mut members: Vec<Address> = members.iter().map(|n| account(*n)).collect();
            members.sort_unstable();
            SubnetRules { fee, permissioned: true, members, commit_for: 1_000 }
        };
        let pay = |from: u8, nonce: u64, highest: u64| {
            let mut tx = aevor_core::transaction::Transaction::new_simple(member(from).public_key_multi(), Nonce(nonce), &[], &[], vec![99; 32]);
            (tx.tx_type, tx.value) = (TransactionType::Transfer, Amount::from_nano(1));
            (tx.gas_limit, tx.max_gas_price) = (GasAmount(10_000), GasPrice(highest));
            aevor_crypto::agility::sign_transaction(tx, &member(from))
        };
        for (tag, earlier) in [("keep", Earlier::Keep), ("end", Earlier::End)] {
            let (_net, mut nodes) = network(&format!("rules-{tag}"), 1, 1);
            {
                let mut e = write_lock(&nodes[0].engine);
                (50..53).for_each(|n| assert!(e.fund(account(n), Amount::from_nano(1_000_000))));
                assert!(e.begin_subnet(("s".into(), "S".into()), rules(0, &[50, 51, 52])));
                e.set_epoch(2);
            }
            run(&mut nodes, 1);
            govern(&nodes, &member(50), 1, &Action::Commit { version: 1, until: 900 });
            let change = Change { subnet: Some(rules(3, &[50, 51])), earlier, ..no_change(8) };
            govern(&nodes, &keys(0), 1, &Action::Propose(Box::new(change)));
            run(&mut nodes, 7);
            // Signed while nothing cost anything, and too late to run then.
            let unaware = pay(51, 1, 0);
            assert_eq!(read_lock(&nodes[0].engine).rules().number(), 2);
            {
                let mut e = write_lock(&nodes[0].engine);
                assert!(!e.submit(unaware), "it never agreed to pay");
                assert!(e.submit(pay(51, 2, 5)));
                // 50 had committed to the free version.
                assert_eq!(e.submit(pay(50, 2, 0)), earlier == Earlier::Keep);
                assert_eq!(e.submit(pay(50, 3, 5)), true);
                // 52 is no longer a member. It can take its money out, and nothing else.
                assert!(e.submit(pay(52, 1, 5)));
                let mut call = pay(52, 2, 5).transaction;
                (call.tx_type, call.value) = (TransactionType::Call, Amount::ZERO);
                assert!(!e.submit(aevor_crypto::agility::sign_transaction(call, &member(52))));
            }
            let height = read_lock(&nodes[0].engine).height();
            run(&mut nodes, height + 3);
            let e = read_lock(&nodes[0].engine);
            let paid = |n: u8| 1_000_000 - e.balance_of(account(n)).0;
            let (fee_of_51, fee_of_50) = (paid(51) - 1, paid(50) - if earlier == Earlier::Keep { 2 } else { 1 });
            assert!(fee_of_51 > 0 && fee_of_51 % 3 == 0, "{fee_of_51}");
            assert_eq!(fee_of_50 == 0, earlier == Earlier::Keep, "{tag}: {fee_of_50}");
            assert!(paid(52) > 1);
            // All that was paid is in the validator's account; nothing came or went.
            let fees = fee_of_50 + fee_of_51 + paid(52) - 1;
            assert_eq!(e.balance_of(e.attestation_address()).0, fees);
        }
    }

    #[test]
    fn a_decision_without_a_quorum_of_signatures_is_refused() {
        let (_net, mut nodes) = network("cert", 4, 4);
        run(&mut nodes, 3);
        let mut decision = RoundDriver::<LocalEndpoint>::stored(&nodes[0].engine, 1).expect("height 1 was decided");
        assert!(nodes[1].driver.certified(&decision));
        decision.precommits.truncate(1);
        assert!(!nodes[1].driver.certified(&decision));
    }

    #[test]
    fn a_validator_that_missed_rounds_applies_them_and_resends_its_transactions() {
        let (_net, mut nodes) = network("excluded", 4, 4);
        let at = home(&nodes);
        let mut lonely = nodes.remove(at);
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
            // The money covers all that wait together.
            tx.gas_limit = aevor_core::primitives::GasAmount(100_000);
            sign_transaction(tx, &key)
        };
        let kind = Transaction::new_simple(key.public_key_multi(), Nonce(0), &[], &[], Vec::new()).tx_type;
        // A program writing one object, and a payload that is no program.
        let write = signed(1, &[object], &program, kind, 0);
        let garbage = signed(2, &[], b"data", kind, 0);
        let (written, no_program) = (write.hash(), garbage.hash());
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
        for node in &nodes {
            let e = read_lock(&node.engine);
            let became = |hash| e.transaction_outcome(hash).map(|o| (o.succeeded, o.failure));
            assert_eq!(became(written), Some((true, None)));
            assert_eq!(became(no_program), Some((false, Some(aevor_core::transaction::FailureReason::BadProgram))));
        }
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
            let proof = read_lock(&node.engine).prove_object(&id(n)).unwrap();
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
            // The car is Bob's; the house was deleted and is nobody's.
            assert_eq!((engine.objects_of(&bob, None, 9), engine.objects_of(&sender, None, 9)), (vec![id(1)], vec![]));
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
        same_blocks(&nodes, height);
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

    fn declare(engine: &RwLock<NodeEngine>, on: impl Fn(u8) -> &'static str) {
        let platforms = (0..6).map(|i| {
            (keys(i).public_key_bytes(), NodeEngine::platform_by_name(on(i)).unwrap())
        });
        write_lock(engine).set_declared_platforms(platforms);
    }

    #[test]
    fn a_lane_is_judged_only_by_validators_of_its_own_platform() {
        use aevor_core::tee::TeePlatform::{IntelSgx, Simulation};
        let (_net, mut nodes) = network("groups", 6, 6);
        // The payer's home is one of the four with the software TEE.
        let at = home(&nodes);
        let others: Vec<u8> = (0..6).rev().filter(|i| usize::from(*i) != at).take(2).collect();
        nodes.iter().for_each(|node| declare(&node.engine, |i| if others.contains(&i) { "intel-sgx" } else { "simulation" }));
        let viewer = usize::from(others[0]);
        assert!(write_lock(&nodes[at].engine).submit(transfer(5, 7, 1)));
        // No SGX machine here, so two validators make no lanes. They follow the others,
        // who go on without them.
        let until = Instant::now() + Duration::from_secs(60);
        while nodes.iter().any(|n| read_lock(&n.engine).height() < 4) {
            assert!(Instant::now() < until, "{:?}", nodes.iter().map(|n| read_lock(&n.engine).height()).collect::<Vec<_>>());
            for (i, node) in nodes.iter_mut().enumerate() {
                let ticked = node.driver.tick(&node.engine);
                assert!(ticked.is_ok() || others.iter().any(|o| usize::from(*o) == i), "{ticked:?}");
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(ledgers(&nodes).len(), 1);
        let decision = RoundDriver::<LocalEndpoint>::stored(&nodes[viewer].engine, 1).unwrap();
        let engine = read_lock(&nodes[viewer].engine);
        assert_eq!(engine.balance_of(Address::from_bytes([5; 32])), Amount::from_nano(7));
        assert_eq!(decision.lanes.len(), 4);
        for (lane, _) in &decision.lanes {
            assert_eq!(lane.attestation.platform(), Simulation);
            let verifiers = nodes[viewer].driver.verifiers(&engine, lane);
            assert_eq!(verifiers.group.len(), 3, "the other software TEE validators");
            assert!(!verifiers.group.contains_key(&lane.attestation.producer.0));
        }
        let sgx: Vec<Hash> = others.iter().map(|i| keys(*i).public_key_bytes()).collect();
        assert!(sgx.iter().all(|k| engine.declared_platform(k) == Some(IntelSgx)));
        assert!(decision.verdicts.iter().all(|v| !sgx.contains(&v.verifier)));
        // Without its certificates the same decision is worthless.
        let driver = &nodes[viewer].driver;
        assert!(driver.lanes_certified(&engine, &decision));
        let mut bare = decision.clone();
        bare.verdicts.clear();
        assert!(!driver.lanes_certified(&engine, &bare));
        // Approvals by validators of another platform count for nothing.
        let mut foreign = decision.clone();
        foreign.verdicts.clear();
        for (lane, _) in &decision.lanes {
            for &i in &others {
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
        let cheat = seated("two-lanes-cheat", 4);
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
        a.requeue(capped);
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
    fn double_signing_is_reported_and_punished_once_and_costs_the_vote() {
        let (net, mut nodes) = network("report", 4, 4);
        let offender = keys(1);
        let address = {
            use aevor_crypto::agility::Signer;
            aevor_crypto::agility::derive_address(&offender.public_key_multi())
        };
        let stake = Amount::from_nano(10_000);
        for node in &nodes {
            let mut e = write_lock(&node.engine);
            // Reporting costs a fee like any transaction.
            for key in set(4) {
                let account = aevor_core::primitives::PublicKey(key).to_address();
                e.fund(account, Amount::from_nano(stake.0 + crate::engine::FEES));
                e.stake(account, stake).unwrap();
                e.offer_for_test(account, key);
            }
            // The offender backs another validator as well. Its home is not the reporter's.
            let other = aevor_core::primitives::PublicKey(set(4)[2]).to_address();
            e.fund(address, stake);
            e.delegate_stake(address, stake, other).unwrap();
            // Far more than the least stake: it is not the loss that excludes.
            e.set_min_validator_stake(Amount::from_nano(1));
            let seats = e.seats_for(set(4));
            e.begin_with(seats).unwrap();
        }
        // Everyone's lane for height 0, then a rival from validator 1.
        for node in &mut nodes {
            node.driver.tick(&node.engine).unwrap();
        }
        let ledger = read_lock(&nodes[0].engine).ledger_digest();
        let rival = write_lock(&nodes[1].engine).build_lane(1, vec![transfer(9, 1, 1)]).unwrap();
        let message = LaneMessage { height: 0, ledger, lane: rival.lane.clone(), txs: rival.txs };
        net.connect().broadcast(NetworkMessage::Block(bincode::serialize(&Message::Lane(Box::new(message))).unwrap()));
        tick_all_until(&mut nodes, 6);
        let blocks: BTreeSet<_> = nodes.iter().map(|n| read_lock(&n.engine).block_hash_at_height(6)).collect();
        assert_eq!(blocks.len(), 1);
        for node in &nodes {
            let e = read_lock(&node.engine);
            assert_eq!(e.slashing_history().slash_count_for(&rival.lane.producer), 1);
            assert!(e.stake_of(address) < stake.saturating_add(stake));
            // It has no vote any more, long before the epoch ends.
            let voters: Vec<Hash> = e.seats().now.iter().map(|seat| seat.key).collect();
            assert!(voters.len() == 3 && !voters.contains(&offender.public_key_bytes()));
            assert!(e.handover_after(0).is_some());
        }
    }

    #[test]
    fn rebuilding_the_state_does_not_forget_what_was_signed() {
        let base = std::env::temp_dir().join(format!("aevor-kept-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (old, new) = (base.join("old"), base.join("new"));
        let start = |dir: &std::path::Path| {
            RoundDriver::new(LocalNetwork::new().connect(), keys(0), 0, Some(dir.to_path_buf()), RoundTiming::fast())
        };
        let mut before = start(&old);
        before.tick(&seated("kept-before", 4)).unwrap();
        let own = before.journal.own.clone().unwrap().0.digest();
        keep_signatures(&old, &new).unwrap();
        let mut after = start(&new);
        after.advance(0).unwrap();
        let rebuilt = seated("kept-after", 4);
        after.tick(&rebuilt).unwrap();
        assert_eq!(after.journal.own.clone().unwrap().0.digest(), own, "the same lane, not a second one");
        // On a different ledger the old lane belongs nowhere: a new one is made.
        let mut other = start(&base.join("other"));
        other.kept = read_journal(&new.join(KEPT_JOURNAL));
        other.advance(0).unwrap();
        let different = seated("kept-different", 4);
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
    fn enough_verifiers_is_two_thirds_of_the_stake_drawn_or_of_the_group() {
        let set = |r: std::ops::Range<u8>| r.map(|i| [i; 32]).collect::<BTreeSet<Hash>>();
        let one_each = |r: std::ops::Range<u8>| r.map(|i| ([i; 32], 1)).collect::<BTreeMap<Hash, u128>>();
        let verifiers = Verifiers { assigned: one_each(0..3), group: one_each(0..9) };
        assert!(verifiers.are_enough(&set(0..2)));
        assert!(!verifiers.are_enough(&set(1..2)));
        assert!(!verifiers.are_enough(&set(3..8)));
        assert!(verifiers.are_enough(&set(3..9)));
        assert!(!verifiers.are_enough(&set(20..40)));
        let four = Verifiers { assigned: one_each(0..4), group: one_each(0..4) };
        assert!(!four.are_enough(&set(0..2)) && four.are_enough(&set(0..3)));
        let heavy: BTreeMap<Hash, u128> = [([0; 32], 60), ([1; 32], 10), ([2; 32], 10)].into();
        let heavy = Verifiers { assigned: heavy.clone(), group: heavy };
        assert!(heavy.are_enough(&set(0..1)) && !heavy.are_enough(&set(1..3)));
        let nobody = Verifiers { assigned: one_each(0..0), group: one_each(0..0) };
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

        // Its report binds the work by itself, as a chip's does.
        let Some(AttestationEvidence::Simulation { report }) = &built.lane.attestation.tee_evidence else { panic!("no report") };
        let read = report.verify().unwrap();
        assert_eq!(read.user_data, aevor_client::lane::report_data(&built.lane.attestation.own_body()));
        // Neither other code nor evidence for other work can be put in its place.
        for (code, data) in [(vec![1; 32], &read.user_data[..]), (report.measurement.clone(), &[0; 64][..])] {
            let mut lane = built.lane.clone();
            let report = aevor_tee::software::attest(&code, data).unwrap();
            lane.attestation.tee_evidence = Some(AttestationEvidence::Simulation { report });
            assert!(!lane.attestation.verify(checker.trust_roots()));
        }
        // An outdated version is refused, as with SGX and SEV-SNP.
        let next = aevor_tee::software::SECURITY_VERSION + 1;
        let (mut accepted, roots) = (aevor_tee::registry::CodeRegistry::new(), checker.trust_roots().clone());
        accepted.allow(aevor_tee::registry::CodeIdentity::new(aevor_core::tee::TeePlatform::Simulation, vec![report.measurement.clone()]));
        assert!(built.lane.attestation.check_measurement(&accepted, &roots, 0, u64::MAX));
        accepted.require_version(aevor_core::tee::TeePlatform::Simulation, next);
        assert!(!built.lane.attestation.check_measurement(&accepted, &roots, 0, u64::MAX));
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

    /// The code of the forger's TEE is broken: it takes transactions of senders that have
    /// another home. Every node refuses the lane, whatever its evidence says.
    #[test]
    fn a_lane_reaches_only_accounts_at_home_with_its_validator() {
        let (validators, sender) = (set(4), funded().1);
        let engines: Vec<_> = (0..4).map(|i| seated(&format!("homes-{i}"), 4)).collect();
        for (i, engine) in engines.iter().enumerate() {
            let mut engine = write_lock(engine);
            engine.set_attestation_key(keys(u8::try_from(i).unwrap()));
            engine.set_round_validators(&validators);
            engine.set_in_rounds();
        }
        let home = engines.iter().position(|e| read_lock(e).sender_is_assigned_to_self(&sender)).unwrap();
        for (i, engine) in engines.iter().enumerate() {
            let lane = write_lock(engine).build_lane(0, vec![transfer(9, 4, 1)]).unwrap();
            for checker in &engines {
                let checked = read_lock(checker).check_round(std::slice::from_ref(&lane.lane));
                assert_eq!(checked.is_ok(), i == home, "{checked:?}");
                assert!(i == home || checked.unwrap_err().to_string().contains("another home"));
            }
        }
    }

    /// What a validator registered decides which TEE attests, not what the machine has.
    #[test]
    fn a_validator_attests_only_with_the_tee_it_registered() {
        use aevor_core::tee::TeePlatform::{IntelSgx, Simulation};
        let (_net, mut nodes) = network("registered", 1, 1);
        assert_eq!(read_lock(&nodes[0].engine).registered_platform(), Simulation);
        write_lock(&nodes[0].engine).set_declared_platforms([(keys(0).public_key_bytes(), IntelSgx)]);
        assert!(write_lock(&nodes[0].engine).submit(transfer(5, 7, 1)));
        // No SGX here: no lane at all, and what waited for one still waits.
        let Node { driver, engine } = &mut nodes[0];
        assert!((0..50).any(|_| driver.tick(engine).is_err_and(|e| e.to_string().contains("made no report"))));
        assert!(driver.lanes.is_empty());
        assert_eq!(read_lock(engine).pending_count(), 1);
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
            crate::engine::StateDelta::balance_commitment(&lane.delta.balances, &lane.delta.credits, &lane.delta.calls, &lane.delta.requests),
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
