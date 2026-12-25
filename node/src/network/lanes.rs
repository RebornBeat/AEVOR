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
//! confirmations come in meanwhile. More than half of the list makes it final, and only
//! then is it written to disk. Whoever went on with another takes that back.
//!
//! Only a new list of validators waits for more than half of those on the old one, because it
//! moves accounts to other homes, and that may happen only once.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use aevor_client::rules::Action;
use aevor_client::service::{answer_data, ServiceAnswer};
use aevor_client::trust::{enough, round_id, round_lanes_hash, vote_bytes, SignedRoot};
use aevor_core::primitives::Hash256;
use aevor_core::transaction::SignedTransaction;
use aevor_crypto::hash::Blake3Hasher;
use aevor_crypto::signatures::Ed25519KeyPair;
use aevor_network::gossip::{MessageTransport, NetworkMessage};
use aevor_tee::enclave::Enclave;
use serde::{Deserialize, Serialize};

use super::rounds::{RoundProgress, RoundTiming, RESYNC_MARKER};
use crate::engine::lanes::{ChainLane, LaneTrouble};
use crate::engine::{LaneRoundOutcome, NodeEngine};
use crate::{NodeError, NodeResult};

type Hash = [u8; 32];

/// What a checkpoint names, sorted: every lane it covers with its validator; those who were
/// there without a lane, with [`WITHOUT_LANE`]; and new enclave keys, with [`key_mark`].
pub type Round = Vec<(Hash, Hash)>;

const WITHOUT_LANE: Hash = [0; 32];
const JOURNAL: &str = "confirmations.bin";
/// Ticks between repeats of what others may have missed.
const REPEAT_TICKS: u32 = 20;
/// Checkpoints ahead of the present one whose messages are kept.
const WINDOW: u64 = 8;
/// Lanes of one validator that may wait to be covered.
const MOST_UNCOVERED: u64 = 256;
/// Most validators drawn to check a producer's lanes.
const CHECKERS: usize = 64;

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
    proposer: Hash,
    /// The key of the enclave that worked it out, and its signature.
    enclave: Hash,
    proof: Vec<u8>,
}

impl Checkpoint {
    fn id(&self) -> Hash {
        round_id(self.height, &self.base.state_root, &self.base.block, &round_lanes_hash(&self.round))
    }

    /// The lanes it covers.
    fn lanes(&self) -> impl Iterator<Item = &Hash> {
        let marks: BTreeSet<Hash> = self.keys.iter().filter_map(new_key).map(|(_, key)| key_mark(&key)).collect();
        self.round.iter().map(|(_, digest)| digest).filter(move |digest| **digest != WITHOUT_LANE && !marks.contains(*digest))
    }
}

/// A validator stands by a checkpoint. It signs one for each height.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Confirmation {
    height: u64,
    id: Hash,
    voter: Hash,
    /// What clients check, see [`SignedRoot`].
    signature: Vec<u8>,
    /// The open checkpoints it builds on, and a signature over all of this.
    above: Vec<(u64, Hash)>,
    above_signature: Vec<u8>,
}

impl Confirmation {
    fn above_bytes(&self) -> Hash {
        sha(&[b"aevor-builds-on", &self.height.to_le_bytes(), &self.id, &bincode::serialize(&self.above).unwrap_or_default()])
    }

    fn is_genuine(&self) -> bool {
        signed_by(&self.voter, &vote_bytes(self.height, 0, 1, Some(self.id)), &self.signature)
            && signed_by(&self.voter, &self.above_bytes(), &self.above_signature)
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

/// The newest confirmation this validator signed. It must survive a restart.
#[derive(Clone, Default, Serialize, Deserialize)]
struct Journal {
    confirmed: Option<(u64, Hash)>,
}

struct Held {
    lane: Arc<ChainLane>,
    /// Whether its evidence is accepted, by this node or by enough checkers.
    accepted: Option<bool>,
    since: Instant,
}

/// Runs one validator's side of the network, or that of a node that follows.
pub struct LaneDriver<T: MessageTransport> {
    transport: T,
    keys: Ed25519KeyPair,
    enclave: Enclave,
    lane_id: u32,
    timing: RoundTiming,
    dir: Option<PathBuf>,
    journal: Journal,

    /// The height for which the next fields were read from the state.
    prepared_for: Option<(u64, Hash)>,
    base: Base,
    validators: Vec<Hash>,
    weights: BTreeMap<Hash, u128>,
    /// Those last heard of, as the state says.
    expected: BTreeSet<Hash>,
    peers: BTreeMap<Hash, String>,

    lanes: HashMap<Hash, Held>,
    verdicts: HashMap<Hash, BTreeMap<Hash, Verdict>>,
    checkpoints: BTreeMap<(u64, Hash), Checkpoint>,
    /// Checkpoints that do not hold here.
    bad: BTreeSet<Hash>,
    confirmations: BTreeMap<(u64, Hash), BTreeMap<Hash, Confirmation>>,
    /// Checkpoints applied here that are not final.
    open: Vec<Checkpoint>,
    /// Enclave keys that validators have announced, with evidence that holds.
    announced: BTreeMap<Hash, (Hash, ServiceAnswer)>,
    /// Who was heard of since the last checkpoint.
    heard: BTreeSet<Hash>,

    /// When the present height began, and when a lane was made last.
    started: Instant,
    made: Option<Instant>,
    /// The highest height somebody else has shown to exist.
    seen_height: u64,
    asked: Option<Instant>,
    served: BTreeMap<u64, Instant>,
    at_the_front: Option<Instant>,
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
    pub fn new(transport: T, keys: Ed25519KeyPair, lane_id: u32, dir: Option<PathBuf>, timing: RoundTiming) -> NodeResult<Self> {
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
            base: Base::default(),
            validators: Vec::new(),
            weights: BTreeMap::new(),
            expected: BTreeSet::new(),
            peers: BTreeMap::new(),
            lanes: HashMap::new(),
            verdicts: HashMap::new(),
            checkpoints: BTreeMap::new(),
            bad: BTreeSet::new(),
            confirmations: BTreeMap::new(),
            open: Vec::new(),
            announced: BTreeMap::new(),
            heard: BTreeSet::new(),
            started: Instant::now(),
            made: None,
            seen_height: 0,
            asked: None,
            served: BTreeMap::new(),
            at_the_front: None,
            ticks: 0,
            halted: false,
        })
    }

    fn me(&self) -> Hash {
        self.keys.public_key_bytes()
    }

    fn is_member(&self) -> bool {
        self.weights.contains_key(&self.me())
    }

    fn send(&self, message: &Message) {
        match bincode::serialize(message) {
            Ok(bytes) => self.transport.broadcast(NetworkMessage::Block(bytes)),
            Err(error) => tracing::error!(%error, "could not encode a message"),
        }
    }

    fn enough<'a>(&self, voters: impl IntoIterator<Item = &'a Hash>) -> bool {
        let voters: BTreeSet<&Hash> = voters.into_iter().collect();
        enough(self.weights.iter().map(|(key, weight)| (*key, *weight)), |key| voters.contains(key))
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
        self.weights = e.seats().now.iter().map(|seat| (seat.key, seat.weight)).collect();
        self.validators = self.weights.keys().copied().collect();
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

    /// The validators that check this producer's lanes until the next checkpoint: drawn by
    /// stake among those of its platform.
    fn checkers(&self, engine: &NodeEngine, lane: &ChainLane) -> Checkers {
        let (producer, platform) = (lane.producer(), lane.lane.attestation.platform());
        let group: BTreeMap<Hash, u128> = self
            .weights
            .iter()
            .filter(|(v, _)| **v != producer && engine.declared_platform(v).is_none_or(|p| p == platform))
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
        Checkers { drawn, group }
    }

    fn receive(&mut self, engine: &RwLock<NodeEngine>) {
        for message in self.transport.drain_inbound() {
            let NetworkMessage::Block(bytes) = message else { continue };
            if let Ok(message) = bincode::deserialize::<Message>(&bytes) {
                self.handle(message, engine);
            }
        }
    }

    #[allow(clippy::too_many_lines)] // one arm for each kind of message
    fn handle(&mut self, message: Message, engine: &RwLock<NodeEngine>) {
        match message {
            Message::Lane(lane) => {
                if self.weights.contains_key(&lane.producer()) {
                    self.hold(Arc::new(*lane), engine);
                }
            }
            Message::Verdict(v) => {
                let known = self.weights.contains_key(&v.checker) && self.enclave_is_known(&read_lock(engine), &v.checker, &v.enclave);
                let genuine = || Enclave::verdict_is_signed(&v.enclave, &v.producer, v.number, &v.lane, v.accepted, &v.signature);
                if known && genuine() && self.verdicts.len() < 4 * self.validators.len() * usize::try_from(MOST_UNCOVERED).unwrap_or(256) {
                    self.verdicts.entry(v.lane).or_default().entry(v.checker).or_insert(v);
                }
            }
            Message::Checkpoint(c) => self.take_checkpoint(*c, engine),
            Message::Confirmation(c) => self.take_confirmation(c),
            Message::Key(answer) => self.take_key(*answer, engine),
            Message::WantLane(producer, number) => {
                let found = self.lanes.values().find(|h| h.lane.producer() == producer && h.lane.head.number == number);
                if let Some(held) = found {
                    self.send_with_verdicts(held);
                }
            }
            Message::WantLaneCalled(digest) => {
                if let Some(held) = self.lanes.get(&digest) {
                    self.send_with_verdicts(held);
                }
            }
            Message::WantDecision(height) => {
                let lately = self.served.get(&height).is_some_and(|when| when.elapsed() < self.timing.step / 4);
                if !lately {
                    self.served.insert(height, Instant::now());
                    self.serve(height, engine);
                }
            }
            Message::Decision(d) => {
                let height = d.checkpoint.height;
                if height < read_lock(engine).height() || height > self.present(engine) + WINDOW {
                    return;
                }
                for lane in d.lanes {
                    self.hold(Arc::new(lane), engine);
                }
                self.take_checkpoint(d.checkpoint, engine);
                for confirmation in d.confirmations {
                    self.take_confirmation(confirmation);
                }
            }
            Message::Transaction(tx) => {
                let mut e = write_lock(engine);
                if e.sender_is_assigned_to_self(&tx.sender()) {
                    let _ = e.submit(*tx);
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

    fn send_with_verdicts(&self, held: &Held) {
        self.send(&Message::Lane(Box::new(held.lane.as_ref().clone())));
        for verdict in self.verdicts.get(&held.lane.digest()).into_iter().flat_map(BTreeMap::values) {
            self.send(&Message::Verdict(verdict.clone()));
        }
    }

    /// Send the checkpoint of `height`, if this node has it.
    fn serve(&self, height: u64, engine: &RwLock<NodeEngine>) {
        let open = self.open.iter().find(|c| c.height == height);
        let decision = match open {
            Some(checkpoint) => self.decision(checkpoint),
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
        Some(Decision { checkpoint: checkpoint.clone(), lanes, confirmations })
    }

    /// Keep a lane whose signatures hold, until a final checkpoint covers it.
    fn hold(&mut self, lane: Arc<ChainLane>, engine: &RwLock<NodeEngine>) {
        let digest = lane.digest();
        if self.lanes.contains_key(&digest) {
            return;
        }
        let producer = lane.producer();
        let checked = {
            let e = read_lock(engine);
            let covered = e.covered_tip(&producer).0;
            if lane.head.number <= covered.saturating_sub(MOST_UNCOVERED) || lane.head.number > covered + 2 * MOST_UNCOVERED {
                return;
            }
            e.check_lane_alone(&lane)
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
        self.heard.insert(producer);
        self.lanes.insert(digest, Held { lane, accepted: None, since: Instant::now() });
    }

    fn enclave_is_known(&self, engine: &NodeEngine, validator: &Hash, key: &Hash) -> bool {
        engine.accepted_lane_key(validator) == Some(*key) || self.announced.get(validator).is_some_and(|(announced, _)| announced == key)
    }

    /// An enclave says what its key is, with evidence that it runs accepted code.
    fn take_key(&mut self, answer: ServiceAnswer, engine: &RwLock<NodeEngine>) {
        let Some((validator, key)) = new_key(&answer) else { return };
        if self.announced.get(&validator).is_some_and(|(known, _)| *known == key) {
            return;
        }
        let e = read_lock(engine);
        let registered = e.declared_platform(&validator).is_none_or(|p| p == answer.evidence.platform());
        let network = e.accepted_code();
        let checked = answer.check(&key_question(&e), &validator, &network.code, &network);
        if registered && checked.is_ok() {
            self.heard.insert(validator);
            self.announced.insert(validator, (key, answer));
        } else if let Err(error) = checked {
            tracing::warn!(validator = %hex::encode(validator), %error, "refused the key of an enclave");
        }
    }

    fn take_checkpoint(&mut self, c: Checkpoint, engine: &RwLock<NodeEngine>) {
        let (height, id) = (c.height, c.id());
        let present = self.present(engine);
        self.saw(height, present);
        let lowest = present.saturating_sub(self.open.len() as u64);
        if height < lowest || height > present + WINDOW || self.checkpoints.contains_key(&(height, id)) || self.bad.contains(&id) {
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
            self.heard.insert(c.proposer);
            self.checkpoints.insert((height, id), c);
        }
    }

    fn take_confirmation(&mut self, c: Confirmation) {
        let Some((present, _)) = self.prepared_for else { return };
        if !self.weights.contains_key(&c.voter) || !c.is_genuine() {
            return;
        }
        self.saw(c.height, present);
        self.heard.insert(c.voter);
        let lowest = present.saturating_sub(self.open.len() as u64);
        if c.height >= lowest && c.height <= present + WINDOW {
            self.confirmations.entry((c.height, c.id)).or_default().entry(c.voter).or_insert(c);
        }
    }

    /// Somebody works at `height`.
    fn saw(&mut self, height: u64, present: u64) {
        self.seen_height = self.seen_height.max(height);
        if height + 1 >= present {
            self.at_the_front = Some(Instant::now());
        }
    }

    /// Tell the others this enclave's key until the network has accepted it.
    fn announce(&mut self, engine: &RwLock<NodeEngine>) -> NodeResult<()> {
        let (me, key) = (self.me(), self.enclave.lane_key());
        let e = read_lock(engine);
        if e.accepted_lane_key(&me) == Some(key) {
            return Ok(());
        }
        if !self.announced.get(&me).is_some_and(|(known, _)| *known == key) {
            let question = key_question(&e);
            let data = answer_data(&me, &question, &key);
            let evidence = e.attest(&data)?;
            let message = aevor_client::lane::signed_message(data.to_vec(), Some(&evidence));
            let signature = self.keys.sign(&message).0 .0.to_vec();
            self.announced.insert(me, (key, ServiceAnswer { answer: key.to_vec(), provider: me, evidence, signature }));
        } else if !self.ticks.is_multiple_of(REPEAT_TICKS) {
            return Ok(());
        }
        self.send(&Message::Key(Box::new(self.announced[&me].1.clone())));
        Ok(())
    }

    /// Make a lane if there is work.
    fn make(&mut self, engine: &RwLock<NodeEngine>) -> NodeResult<()> {
        let pause = self.timing.min_interval / 10;
        if self.made.is_some_and(|when| when.elapsed() < pause) {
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
            let txs = e.drain_mempool();
            if txs.is_empty() && !e.calls_wait_here() && !e.calls_arrive_here() {
                return Ok(());
            }
            match e.make_lane(&mut self.enclave, self.lane_id, txs.clone()) {
                Ok(lane) => Arc::new(lane),
                Err(error) => {
                    for tx in txs {
                        e.requeue(tx);
                    }
                    return Err(error);
                }
            }
        };
        self.made = Some(Instant::now());
        self.send(&Message::Lane(Box::new(lane.as_ref().clone())));
        // It is proven by its own evidence; its home goes on.
        self.lanes.insert(lane.digest(), Held { lane, accepted: Some(true), since: Instant::now() });
        Ok(())
    }

    /// Check the evidence of lanes this node was drawn for, and take the word of the checkers
    /// for others.
    fn judge(&mut self, engine: &RwLock<NodeEngine>) {
        let me = self.me();
        let member = self.is_member();
        let open: Vec<Arc<ChainLane>> = self.lanes.values().filter(|h| h.accepted.is_none()).map(|h| h.lane.clone()).collect();
        for lane in open {
            let digest = lane.digest();
            let e = read_lock(engine);
            let checkers = self.checkers(&e, &lane);
            let waited = self.lanes.get(&digest).is_some_and(|h| h.since.elapsed() >= self.timing.step);
            let mine = checkers.group.contains_key(&me) && (checkers.drawn.contains_key(&me) || waited);
            // One that follows and has the same platform, or a network without platforms, can
            // check for itself.
            let alone = !member && e.declared_platform(&lane.producer()).is_none();
            if mine || alone || self.weights.len() == 1 {
                let holds = e.check_evidence(&lane.lane);
                drop(e);
                if let Err(error) = &holds {
                    tracing::warn!(validator = %hex::encode(lane.producer()), %error, "refused a lane's TEE evidence");
                }
                let mut accepted = holds.is_ok();
                if member {
                    let (producer, number) = (lane.producer(), lane.head.number);
                    let (verdict, signature) = self.enclave.judge_lane(&producer, number, &digest, accepted);
                    accepted = verdict;
                    let enclave = self.enclave.lane_key();
                    let verdict = Verdict { producer, number, lane: digest, accepted, checker: me, enclave, signature };
                    self.verdicts.entry(digest).or_default().insert(me, verdict.clone());
                    self.send(&Message::Verdict(verdict));
                }
                self.set_accepted(&digest, accepted);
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
                    tracing::warn!(validator = %hex::encode(lane.producer()), %error, "a lane does not apply");
                    self.lanes.entry(lane.digest()).and_modify(|held| held.accepted = Some(false));
                    false
                }
            });
            if waiting.len() == before {
                break;
            }
        }
        drop(e);
        if self.ticks.is_multiple_of(REPEAT_TICKS) {
            let here = |producer: &Hash, number: u64| self.lanes.values().any(|h| h.lane.producer() == *producer && h.lane.head.number == number);
            for (producer, number) in wanted {
                if !here(&producer, number) {
                    self.send(&Message::WantLane(producer, number));
                }
            }
        }
    }

    /// The order in which validators' checkpoints are taken at this height. Those last heard
    /// of come first.
    fn rank(&self, proposer: &Hash) -> u32 {
        let place = |v: &Hash| (!self.expected.contains(v), sha(&[b"aevor-turn", &self.base.block, v]));
        let own = place(proposer);
        u32::try_from(self.validators.iter().filter(|v| place(v) < own).count()).unwrap_or(u32::MAX)
    }

    fn waited_for(&self, rank: u32) -> bool {
        self.started.elapsed() >= self.timing.min_interval + self.timing.step * rank
    }

    /// Publish the next checkpoint, if it is this validator's turn.
    fn propose(&mut self, engine: &RwLock<NodeEngine>) -> NodeResult<()> {
        let height = self.present(engine);
        let me = self.me();
        let taken = self.checkpoints.range((height, [0; 32])..=(height, [255; 32])).any(|(_, c)| c.base == self.base);
        if taken || !self.waited_for(self.rank(&me)) {
            return Ok(());
        }
        let (lanes, keys, changes) = {
            let e = read_lock(engine);
            let lanes: Vec<(Hash, Hash)> = e.lanes_ahead().iter().map(|lane| (lane.producer(), lane.digest())).collect();
            let new = self.announced.iter().filter(|(v, (key, _))| self.weights.contains_key(*v) && e.accepted_lane_key(v) != Some(*key) && !e.lane_key_is_closing(v));
            let closing = self.validators.iter().any(|v| e.lane_key_is_closing(v));
            (lanes, new.map(|(_, (_, answer))| answer.clone()).collect::<Vec<_>>(), closing || e.list_changes())
        };
        if lanes.is_empty() && keys.is_empty() && !changes && self.started.elapsed() < self.timing.idle_interval {
            return Ok(());
        }
        let mut round: Round = lanes;
        round.extend(keys.iter().filter_map(new_key).map(|(validator, key)| (validator, key_mark(&key))));
        let with: BTreeSet<Hash> = round.iter().map(|(v, _)| *v).collect();
        let there = self.heard.iter().chain([&me]).filter(|v| self.weights.contains_key(*v) && !with.contains(*v));
        round.extend(there.collect::<BTreeSet<_>>().into_iter().map(|v| (*v, WITHOUT_LANE)));
        round.sort_unstable();
        round.dedup();
        let mut checkpoint = Checkpoint { height, base: self.base, round, keys, proposer: me, enclave: self.enclave.lane_key(), proof: Vec::new() };
        let id = checkpoint.id();
        let Ok(proof) = self.enclave.sign_checkpoint(height, &id) else { return Ok(()) };
        checkpoint.proof = proof;
        self.send(&Message::Checkpoint(Box::new(checkpoint.clone())));
        self.checkpoints.insert((height, id), checkpoint);
        Ok(())
    }

    /// Whether all it covers is applied here. Asks for what is missing.
    fn have_all(&self, checkpoint: &Checkpoint, engine: &RwLock<NodeEngine>) -> bool {
        let ahead: BTreeSet<Hash> = read_lock(engine).lanes_ahead().iter().map(|lane| lane.digest()).collect();
        let mut all = true;
        for digest in checkpoint.lanes() {
            if !ahead.contains(digest) {
                all = false;
                if !self.lanes.contains_key(digest) && self.ticks.is_multiple_of(4) {
                    self.send(&Message::WantLaneCalled(*digest));
                }
            }
        }
        all
    }

    /// Whether a checkpoint that changes the list covers all lanes that this node knows and
    /// that could touch what moves: those made before the change was known.
    fn covers_what_moves(&self, checkpoint: &Checkpoint, engine: &RwLock<NodeEngine>) -> bool {
        let e = read_lock(engine);
        if !e.list_changes() {
            return true;
        }
        let covered: BTreeSet<&Hash> = checkpoint.lanes().collect();
        e.lanes_ahead().iter().all(|lane| lane.head.base >= checkpoint.height || covered.contains(&lane.digest()))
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
        let choice = here.into_iter().find(|(rank, id)| {
            let checkpoint = &self.checkpoints[&(height, *id)];
            self.waited_for(*rank) && self.have_all(checkpoint, engine) && self.covers_what_moves(checkpoint, engine)
        });
        let Some((_, id)) = choice else { return Ok(()) };
        // On disk before it leaves, so that a restart cannot sign another.
        self.journal.confirmed = Some((height, id));
        self.save()?;
        let mut confirmation = Confirmation {
            height,
            id,
            voter: self.me(),
            signature: self.keys.sign(&vote_bytes(height, 0, 1, Some(id))).0 .0.to_vec(),
            above: self.open.iter().map(|c| (c.height, c.id())).collect(),
            above_signature: Vec::new(),
        };
        confirmation.above_signature = self.keys.sign(&confirmation.above_bytes()).0 .0.to_vec();
        self.send(&Message::Confirmation(confirmation.clone()));
        self.confirmations.entry((height, id)).or_default().insert(confirmation.voter, confirmation);
        Ok(())
    }

    fn save(&self) -> NodeResult<()> {
        let Some(dir) = &self.dir else { return Ok(()) };
        let bytes = bincode::serialize(&self.journal).map_err(|e| trouble(e.to_string()))?;
        aevor_storage::history::replace(&dir.join(JOURNAL), &bytes).map_err(|e| trouble(format!("cannot save the journal of confirmations: {e}")))
    }

    /// Whether more than half have confirmed exactly this.
    fn is_final(&self, height: u64, id: &Hash) -> bool {
        self.confirmations.get(&(height, *id)).is_some_and(|by| self.enough(by.keys()))
    }

    /// The stake of all who stand by this checkpoint, or by one that builds on it.
    fn support(&self, height: u64, id: &Hash) -> u128 {
        let direct = self.confirmations.get(&(height, *id)).into_iter().flat_map(BTreeMap::keys);
        let later = self.confirmations.range((height + 1, [0; 32])..).flat_map(|(_, by)| by.values());
        let above = later.filter(|c| c.above.contains(&(height, *id))).map(|c| &c.voter);
        let voters: BTreeSet<&Hash> = direct.chain(above).collect();
        voters.into_iter().filter_map(|v| self.weights.get(v)).fold(0, |sum, weight| sum.saturating_add(*weight))
    }

    /// Go on with a checkpoint: make it final if enough have confirmed it, otherwise hold it
    /// open. Returns what the newest of them did.
    fn go_on(&mut self, engine: &RwLock<NodeEngine>) -> NodeResult<Option<LaneRoundOutcome>> {
        // Something this node holds open has become final, or is no longer what most hold.
        for depth in 0..self.open.len() {
            let (height, id) = (self.open[depth].height, self.open[depth].id());
            let base = self.open[depth].base;
            let newest = (depth..self.open.len()).rev().find(|d| self.is_final(self.open[*d].height, &self.open[*d].id()));
            if let Some(newest) = newest {
                return self.settle(engine, newest + 1).map(Some);
            }
            let own = (self.support(height, &id), std::cmp::Reverse(id));
            let others = self.checkpoints.range((height, [0; 32])..=(height, [255; 32]));
            let better = others
                .filter(|((_, other), c)| *other != id && c.base == base && !self.bad.contains(other))
                .map(|((_, other), _)| (self.is_final(height, other), self.support(height, other), std::cmp::Reverse(*other)))
                .filter(|(done, support, other)| *done || (*support, *other) > own)
                .max();
            if let Some((_, _, std::cmp::Reverse(other))) = better {
                let checkpoint = self.checkpoints[&(height, other)].clone();
                if self.decision(&checkpoint).is_some() {
                    tracing::info!(height, "most validators hold another checkpoint; taking this one back");
                    self.back_to(engine, depth)?;
                    return Ok(None);
                }
                for digest in checkpoint.lanes().filter(|digest| !self.lanes.contains_key(*digest)) {
                    self.send(&Message::WantLaneCalled(*digest));
                }
            }
        }
        let height = self.present(engine);
        let here: Vec<Hash> = self
            .checkpoints
            .range((height, [0; 32])..=(height, [255; 32]))
            .filter(|((_, id), _)| !self.bad.contains(id))
            .map(|((_, id), _)| *id)
            .collect();
        if let Some(id) = here.iter().find(|id| self.is_final(height, id)) {
            let checkpoint = self.checkpoints[&(height, *id)].clone();
            if checkpoint.base != self.base {
                return if self.open.is_empty() {
                    Err(self.require_resync("this node's state is not the one the validators have confirmed"))
                } else {
                    self.back_to(engine, 0).map(|()| None)
                };
            }
            if self.decision(&checkpoint).is_none() {
                for digest in checkpoint.lanes().filter(|digest| !self.lanes.contains_key(*digest)) {
                    self.send(&Message::WantLaneCalled(*digest));
                }
                return Ok(None);
            }
            if !self.take(engine, &checkpoint, self.open.is_empty())? {
                return Err(self.require_resync("a checkpoint that is final does not apply here"));
            }
            return Ok(Some(self.outcome(engine, &checkpoint)));
        }
        // Not final yet. Nobody waits for that, except where accounts move to other homes.
        if read_lock(engine).list_changes() {
            return Ok(None);
        }
        let behind = self.seen_height > height;
        let patience = if behind { Duration::ZERO } else { self.timing.step };
        let best = here
            .iter()
            .filter(|id| self.checkpoints[&(height, **id)].base == self.base)
            .max_by_key(|id| (self.support(height, id), self.journal.confirmed == Some((height, **id)), std::cmp::Reverse(**id)));
        let Some(id) = best.copied().filter(|_| self.started.elapsed() >= self.timing.min_interval + patience) else { return Ok(None) };
        let checkpoint = self.checkpoints[&(height, id)].clone();
        if self.support(height, &id) == 0 || self.decision(&checkpoint).is_none() {
            return Ok(None);
        }
        let accepted = checkpoint.lanes().all(|digest| self.lanes[digest].accepted == Some(true));
        if !accepted || !self.take(engine, &checkpoint, false)? {
            return Ok(None);
        }
        Ok(Some(self.outcome(engine, &checkpoint)))
    }

    #[allow(clippy::unused_self)]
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
    fn take(&mut self, engine: &RwLock<NodeEngine>, checkpoint: &Checkpoint, forever: bool) -> NodeResult<bool> {
        let Some(decision) = self.decision(checkpoint) else { return Ok(false) };
        let lanes: Vec<Arc<ChainLane>> = checkpoint.lanes().filter_map(|digest| self.lanes.get(digest)).map(|h| h.lane.clone()).collect();
        let keys: Vec<(Hash, Hash)> = checkpoint.keys.iter().filter_map(new_key).collect();
        let root = SignedRoot {
            height: checkpoint.height,
            round: 0,
            state_root: Hash256(checkpoint.base.state_root),
            block_hash: Hash256(checkpoint.base.block),
            lanes: Hash256(round_lanes_hash(&checkpoint.round)),
            signatures: decision.confirmations.iter().map(|c| (c.voter, c.signature.clone())).collect(),
        };
        let bytes = bincode::serialize(&decision).map_err(|e| trouble(e.to_string()))?;
        let mut e = write_lock(engine);
        let ahead = e.back_to_checkpoint();
        let applied = if forever {
            e.commit_checkpoint(&lanes, &keys, &checkpoint.round, &bytes, root)
        } else {
            e.open_checkpoint(&lanes, &keys, &checkpoint.round, &bytes, root)
        };
        let id = checkpoint.id();
        if let Err(error) = applied {
            tracing::warn!(height = checkpoint.height, %error, "a checkpoint does not apply");
            self.bad.insert(id);
            self.on_top(&mut e, ahead);
            return Ok(false);
        }
        drop(e);
        if !forever {
            self.open.push(checkpoint.clone());
        }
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
        for lane in ahead {
            if lane.head.number <= e.covered_tip(&lane.producer()).0 {
                continue;
            }
            if let Err(why) = e.add_lane(&lane) {
                tracing::debug!(validator = %hex::encode(lane.producer()), number = lane.head.number, ?why, "a lane is not carried over");
                if lane.producer() == me {
                    self.lanes.remove(&lane.digest());
                    for tx in &lane.txs.all {
                        e.requeue(tx.clone());
                    }
                }
            }
        }
    }

    /// Undo open checkpoints until `keep` are left.
    fn back_to(&mut self, engine: &RwLock<NodeEngine>, keep: usize) -> NodeResult<()> {
        let mut e = write_lock(engine);
        let mut ahead = e.back_to_checkpoint();
        while self.open.len() > keep {
            let Some(undone) = self.open.pop() else { break };
            e.undo_checkpoint();
            let mut lanes: Vec<_> = undone.lanes().filter_map(|digest| self.lanes.get(digest)).map(|h| h.lane.clone()).collect();
            if let Some(ordered) = e.in_order(&lanes) {
                lanes = ordered;
            }
            lanes.extend(ahead);
            ahead = lanes;
        }
        drop(e);
        self.begin_height(engine)?;
        let mut e = write_lock(engine);
        self.on_top(&mut e, ahead);
        Ok(())
    }

    /// Make the first `n` open checkpoints final: on disk, for good.
    fn settle(&mut self, engine: &RwLock<NodeEngine>, n: usize) -> NodeResult<LaneRoundOutcome> {
        let all = self.open.clone();
        self.back_to(engine, 0)?;
        for (place, checkpoint) in all.iter().enumerate() {
            if !self.take(engine, checkpoint, place < n)? {
                if place < n {
                    return Err(self.require_resync("a checkpoint that is final does not apply here"));
                }
                break;
            }
        }
        Ok(self.outcome(engine, &all[n - 1]))
    }

    /// The state is another one now.
    fn begin_height(&mut self, engine: &RwLock<NodeEngine>) -> NodeResult<()> {
        self.prepare(engine)?;
        self.started = Instant::now();
        // Whoever has confirmed or sent something for this height already is there.
        let height = self.present(engine);
        let early = self.confirmations.range((height, [0; 32])..).flat_map(|(_, by)| by.keys());
        let last = self.confirmations.range((height.saturating_sub(1), [0; 32])..(height, [0; 32])).flat_map(|(_, by)| by.keys());
        self.heard = early.chain(last).copied().collect();
        Ok(())
    }

    /// Drop what final checkpoints have settled.
    fn forget(&mut self, engine: &RwLock<NodeEngine>) {
        let (height, final_height) = {
            let height = self.present(engine);
            (height, height.saturating_sub(self.open.len() as u64))
        };
        let _ = height;
        self.checkpoints.retain(|(h, _), _| *h >= final_height);
        self.confirmations.retain(|(h, _), _| *h + 1 >= final_height);
        self.served.retain(|h, _| *h + WINDOW >= final_height);
        if self.open.is_empty() {
            let e = read_lock(engine);
            self.lanes.retain(|_, held| {
                let covered = e.covered_tip(&held.lane.producer()).0;
                held.lane.head.number + 16 > covered && held.lane.head.base + 4 > height
            });
            let lanes = &self.lanes;
            self.verdicts.retain(|digest, _| lanes.contains_key(digest));
            self.bad.clear();
            self.announced.retain(|validator, (key, _)| e.accepted_lane_key(validator) != Some(*key));
        }
    }

    fn require_resync(&mut self, why: &str) -> NodeError {
        self.halted = true;
        if let Some(dir) = &self.dir {
            if let Err(error) = std::fs::write(dir.join(RESYNC_MARKER), why) {
                tracing::error!(%error, "cannot write the marker for rebuilding the state");
            }
        }
        trouble(format!("{why}; restart this node and it will rebuild its state from the other validators"))
    }

    /// Ask for the checkpoint this node lacks.
    fn catch_up(&mut self, engine: &RwLock<NodeEngine>) {
        let height = self.present(engine);
        let quiet = self.started.elapsed() > self.timing.idle_interval.max(self.timing.step) * 2;
        let behind = self.seen_height > height || quiet;
        if behind && self.asked.is_none_or(|when| when.elapsed() >= self.timing.step / 10) {
            self.asked = Some(Instant::now());
            self.send(&Message::WantDecision(height));
        }
    }

    /// Ask for this node's seat back, if it was taken off the list while it was away and has
    /// caught up.
    fn come_back(&self, engine: &RwLock<NodeEngine>) {
        use aevor_crypto::agility::Signer;
        let lately = self.at_the_front.is_some_and(|when| when.elapsed() < self.timing.idle_interval.max(self.timing.step) * 2);
        let caught_up = lately && self.seen_height <= self.present(engine) + 1;
        if !caught_up || !self.ticks.is_multiple_of(REPEAT_TICKS) || !read_lock(engine).is_away(&self.me()) {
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
    pub fn tick(&mut self, engine: &RwLock<NodeEngine>) -> NodeResult<RoundProgress> {
        if self.halted {
            return Ok(RoundProgress::Waiting(self.validators.len()));
        }
        if self.prepared_for.is_none() {
            self.begin_height(engine)?;
        }
        self.prepare(engine)?;
        self.ticks = self.ticks.wrapping_add(1);
        self.receive(engine);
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
                self.propose(engine)?;
                self.confirm(engine)?;
            }
        } else {
            self.come_back(engine);
        }
        let done = self.go_on(engine)?;
        self.catch_up(engine);
        if self.ticks.is_multiple_of(REPEAT_TICKS) {
            self.repeat(engine);
        }
        made?;
        Ok(done.map_or_else(|| RoundProgress::Waiting(self.validators.len() - self.heard.len().min(self.validators.len())), RoundProgress::Completed))
    }
}

/// Who may vouch for a lane, and what each counts.
struct Checkers {
    drawn: BTreeMap<Hash, u128>,
    /// Every validator on its platform except its producer.
    group: BTreeMap<Hash, u128>,
}

impl Checkers {
    /// Two thirds of those drawn, or of the whole platform when too many of them are away.
    fn are_enough(&self, voters: &BTreeSet<Hash>) -> bool {
        let covers = |of: &BTreeMap<Hash, u128>| {
            let whole = of.values().fold(0u128, |sum, w| sum.saturating_add(*w));
            let by = of.iter().filter(|(v, _)| voters.contains(*v)).fold(0u128, |sum, (_, w)| sum.saturating_add(*w));
            whole > 0 && whole - by <= whole / 3
        };
        covers(&self.drawn) || covers(&self.group)
    }
}
