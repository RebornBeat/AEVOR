//! What a client can know without trusting the node it asks (`29` §1.8).
//!
//! At every height the validators vote on what comes next, and that vote covers
//! the root of the state they stand on. More than half of the stake behind a root
//! make a [`SignedRoot`]. The state also names the validators, so whoever knows
//! them once can follow every later change ([`Handover`]).
//!
//! What this cannot do: tell a client that has been away for longer than stake
//! stays bound, and asks only dishonest nodes, that all validators it knew have
//! left and sign another history. Then it should begin again from a published
//! [`Trust`].

use std::sync::{Mutex, PoisonError};

use aevor_core::primitives::{Address, Amount, Hash256, LaneId, ObjectId};
use aevor_core::storage::{AccountRecord, account_state_key, object_state_key, setting_state_key, MerkleProof, StateArea, StorageKey};
use aevor_storage::objects::ObjectRecord;
use serde::{Deserialize, Serialize};

use crate::exec::NodeConnection;
use crate::lane::{lane_digest, transactions_commitment, ExecutionAttestation};
use crate::transport::{AccountNow, BlockSummary, BlockTransaction};
use crate::{ClientError, ClientResult};

/// A validator with a vote.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Seat {
    /// Its Ed25519 key.
    pub key: [u8; 32],
    /// The stake it votes with.
    pub weight: u128,
    /// Where it is reached (`host:port`); empty if it did not say.
    pub endpoint: String,
}

/// The validators as the state names them, under the setting [`SEATS`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Seats {
    /// Those who vote, sorted by key.
    pub now: Vec<Seat>,
    /// Those who vote from the next height on, if they are others.
    pub next: Option<Vec<Seat>>,
}

/// The name of the setting that holds [`Seats`].
pub const SEATS: &str = "validators";

impl Seats {
    /// The form covered by the state root.
    ///
    /// # Panics
    /// Never in practice: plain data always serializes.
    #[must_use]
    pub fn to_state(&self) -> Vec<u8> {
        bincode::serialize(self).expect("plain data always serializes")
    }
}

/// The identity of a network: a fingerprint of the validators it began with.
#[must_use]
pub fn network_fingerprint(genesis: &[Seat]) -> Hash256 {
    let mut hasher = aevor_crypto::hash::Blake3Hasher::new();
    hasher.update(b"aevor-network");
    for seat in genesis {
        hasher.update(&seat.key);
        hasher.update(&seat.weight.to_le_bytes());
    }
    hasher.finalize().0
}

/// The name of the setting that holds the [`BlockList`].
pub const BLOCKS: &str = "blocks";

/// All blocks before the newest, in a few hashes (a Merkle mountain range): one
/// for each power of two in their number, the largest first.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockList {
    /// The height of the first block in it.
    pub first: u64,
    pub count: u64,
    peaks: Vec<Hash256>,
}

fn above(left: &Hash256, right: &Hash256) -> Hash256 {
    Hash256(hash(&[b"aevor-blocks", &left.0, &right.0]))
}

impl BlockList {
    /// Add the block of the next height. Returns the hashes above it that are now
    /// complete, with their level and place, to be kept for later proofs.
    pub fn add(&mut self, height: u64, block: Hash256) -> Vec<(u32, u64, Hash256)> {
        if self.count == 0 {
            self.first = height;
        }
        let (mut top, mut place, mut level, mut made) = (block, self.count, 0, Vec::new());
        while place % 2 == 1 {
            let Some(left) = self.peaks.pop() else { break };
            (top, place, level) = (above(&left, &top), place / 2, level + 1);
            made.push((level, place, top));
        }
        self.peaks.push(top);
        self.count += 1;
        made
    }

    /// Where the hashes beside the way up from the block at `height` are: level
    /// and place. `None` if it is not in the list.
    #[must_use]
    pub fn way(&self, height: u64) -> Option<Vec<(u32, u64)>> {
        let place = height.checked_sub(self.first).filter(|place| *place < self.count)?;
        // The highest bit in which place and count differ is the size of its tree.
        let levels = (place ^ self.count).ilog2();
        Some((0..levels).map(|level| (level, (place >> level) ^ 1)).collect())
    }

    /// Whether `block` is the one at `height`.
    #[must_use]
    pub fn contains(&self, height: u64, block: &Hash256, beside: &[Hash256]) -> bool {
        let Some(way) = self.way(height).filter(|way| way.len() == beside.len()) else { return false };
        let top = way.iter().zip(beside).fold(*block, |below, ((_, place), other)| {
            if place % 2 == 1 { above(&below, other) } else { above(other, &below) }
        });
        // Larger trees stand first: as many as the count has bits above this one.
        let peak = (self.count >> way.len()).count_ones() as usize - 1;
        self.peaks.get(peak) == Some(&top)
    }

    /// The form covered by the state root.
    ///
    /// # Panics
    /// Never in practice: plain data always serializes.
    #[must_use]
    pub fn to_state(&self) -> Vec<u8> {
        bincode::serialize(self).expect("plain data always serializes")
    }
}

/// The lanes of the height after a signed state: validator and lane, sorted.
pub type RoundLanes = Vec<([u8; 32], [u8; 32])>;

/// What the votes of a height name for its lanes.
#[must_use]
pub fn round_lanes_hash(lanes: &RoundLanes) -> [u8; 32] {
    hash(&[b"aevor-round-lanes", &bincode::serialize(lanes).unwrap_or_default()])
}

/// A lane of the height after a signed state, by itself: enough to check it from
/// that state on.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FreshLane {
    pub lane_id: u32,
    /// The lane as its validator and its TEE signed it.
    pub attestation: ExecutionAttestation,
    /// Stands for its changes.
    pub delta_hash: [u8; 32],
    /// All lanes of that height; the votes behind the signed state name them.
    pub round: RoundLanes,
}

/// A transaction in a [`FreshLane`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FreshOutcome {
    pub root: SignedRoot,
    pub lane: FreshLane,
    /// The transaction, for its note.
    pub transaction: aevor_core::transaction::Transaction,
    /// What the lane says about its transactions: those that took effect, those
    /// that failed, and events with transaction, topic and data.
    pub included: Vec<Hash256>,
    pub failed: Vec<(Hash256, aevor_core::transaction::FailureReason)>,
    pub events: Vec<(Hash256, u64, u64)>,
}

/// Which code each TEE may run, on which platforms, and the vendors' keys to check
/// that. The state holds it under the setting [`ACCEPTED`], so every node goes by the
/// same and a client need not take a node's word for it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptedCode {
    pub code: aevor_tee::registry::CodeRegistry,
    pub roots: aevor_tee::evidence::TeeTrustRoots,
    /// The platforms that may make lanes, by name; empty: all.
    pub platforms: Vec<aevor_core::tee::TeePlatform>,
}

/// The name of the setting that holds the [`AcceptedCode`].
pub const ACCEPTED: &str = "tee";

impl AcceptedCode {
    /// The value the state holds.
    #[must_use]
    pub fn to_state(&self) -> Vec<u8> {
        bincode::serialize(self).unwrap_or_default()
    }

    /// Whether lanes may be made on `platform`.
    #[must_use]
    pub fn permits(&self, platform: aevor_core::tee::TeePlatform) -> bool {
        self.platforms.is_empty() || self.platforms.contains(&platform)
    }
}

/// The lanes of a network, in the order in which they were approved (`29` §1.4, §1.7b). A lane is a TEE
/// platform with the code and the versions that [`AcceptedCode`] lists for it. Upgrading it approves
/// another version and changes nothing here (E3). A lane that is taken off is never approved again: the
/// same platform gets a new number then, so what lies in the limbo lane stays there until its user signs
/// it into an approved one (E9, E10). The state holds it under the setting [`LANES`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lanes {
    /// Which platform each one is, and whether it is approved now. The first has the number 1.
    all: Vec<(aevor_core::tee::TeePlatform, bool)>,
}

/// The name of the setting that holds the [`Lanes`].
pub const LANES: &str = "approved-lanes";

impl Lanes {
    /// The value the state holds.
    #[must_use]
    pub fn to_state(&self) -> Vec<u8> {
        bincode::serialize(self).unwrap_or_default()
    }

    fn place(lane: LaneId) -> Option<usize> {
        usize::try_from(lane.0).ok()?.checked_sub(1)
    }

    /// Whether governance has this lane approved. The limbo lane is none of these.
    #[must_use]
    pub fn is_approved(&self, lane: LaneId) -> bool {
        Self::place(lane).and_then(|at| self.all.get(at)).is_some_and(|(_, approved)| *approved)
    }

    /// The platform of a lane, approved or not.
    #[must_use]
    pub fn platform(&self, lane: LaneId) -> Option<aevor_core::tee::TeePlatform> {
        Self::place(lane).and_then(|at| self.all.get(at)).map(|(platform, _)| *platform)
    }

    /// The approved lane of a platform, if it has one.
    #[must_use]
    pub fn of(&self, platform: aevor_core::tee::TeePlatform) -> Option<LaneId> {
        self.approved().find(|(_, of)| *of == platform).map(|(lane, _)| lane)
    }

    /// The approved ones, each with its platform.
    pub fn approved(&self) -> impl Iterator<Item = (LaneId, aevor_core::tee::TeePlatform)> + '_ {
        let numbered = self.all.iter().zip(1u32..).filter(|((_, approved), _)| *approved);
        numbered.map(|((platform, _), number)| (LaneId(number), *platform))
    }

    /// Where something lies whose lane is `locked`: there, or in the limbo lane if that one has been
    /// taken off.
    #[must_use]
    pub fn now(&self, locked: LaneId) -> LaneId {
        if self.is_approved(locked) { locked } else { LaneId::LIMBO }
    }

    /// Go by the platforms that are approved now. Returns the lanes that are taken off with it.
    pub fn go_by(&mut self, approved: &[aevor_core::tee::TeePlatform]) -> Vec<LaneId> {
        let mut gone = Vec::new();
        for ((platform, is_approved), number) in self.all.iter_mut().zip(1u32..) {
            if *is_approved && !approved.contains(platform) {
                *is_approved = false;
                gone.push(LaneId(number));
            }
        }
        let new: Vec<_> = approved.iter().filter(|platform| self.of(**platform).is_none()).copied().collect();
        for platform in new {
            if self.of(platform).is_none() {
                self.all.push((platform, true));
            }
        }
        gone
    }
}

/// A block with everything needed to check it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProvenBlock {
    pub block: BlockSummary,
    pub root: SignedRoot,
    /// For a block before the signed one: the list of blocks in the signed
    /// state, and the hashes on the way up in it.
    pub older: Option<(MerkleProof, Vec<Hash256>)>,
}

fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = aevor_crypto::hash::Blake3Hasher::new();
    for part in parts {
        h.update(&(part.len() as u64).to_le_bytes());
        h.update(part);
    }
    h.finalize().0 .0
}

/// What a vote at `height` is about: the state and block it builds on, and the
/// lanes it adds.
#[must_use]
pub fn round_id(height: u64, state_root: &[u8; 32], block_hash: &[u8; 32], lanes: &[u8; 32]) -> [u8; 32] {
    hash(&[b"aevor-round", &height.to_le_bytes(), state_root, block_hash, lanes])
}

/// The bytes a validator signs. `kind` is 0 for the first vote and 1 for the
/// second, which decides.
#[must_use]
pub fn vote_bytes(height: u64, round: u32, kind: u8, id: Option<[u8; 32]>) -> [u8; 32] {
    hash(&[
        b"aevor-round-vote",
        &height.to_le_bytes(),
        &round.to_le_bytes(),
        &[kind, u8::from(id.is_some())],
        &id.unwrap_or_default(),
    ])
}

/// A state root with the signatures of the validators.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRoot {
    /// The height of the state it is the root of. The vote on what comes next
    /// signed it.
    pub height: u64,
    pub round: u32,
    pub state_root: Hash256,
    /// The block it belongs to. Each names the one before.
    pub block_hash: Hash256,
    /// Stands for the lanes the same vote was about.
    pub lanes: Hash256,
    /// Validator keys with their signatures.
    pub signatures: Vec<([u8; 32], Vec<u8>)>,
}

impl SignedRoot {
    /// Whether [`enough`] of `seats` signed it.
    #[must_use]
    pub fn is_signed_by(&self, seats: &[Seat]) -> bool {
        let id = round_id(self.height, &self.state_root.0, &self.block_hash.0, &self.lanes.0);
        let message = vote_bytes(self.height, self.round, 1, Some(id));
        let signed = |seat: &&Seat| {
            self.signatures.iter().any(|(key, signature)| {
                *key == seat.key
                    && <[u8; 64]>::try_from(signature.as_slice())
                        .is_ok_and(|s| aevor_crypto::signatures::Ed25519KeyPair::verify_raw(key, &message, &s))
            })
        };
        enough(seats.iter().map(|seat| (seat.key, seat.weight)), |key| seats.iter().any(|seat| seat.key == *key && signed(&seat)))
    }
}

/// Whether those who `agree` may decide what can happen only once in a network: more than
/// half of the weight on the list, or exactly half with the first on it, by key (`29` §1.8).
/// Two halves of a split network never both can. Everything else needs no agreement: it is
/// proven by its evidence.
#[must_use]
pub fn enough(list: impl IntoIterator<Item = ([u8; 32], u128)>, agree: impl Fn(&[u8; 32]) -> bool) -> bool {
    let (mut with, mut without, mut first) = (0u128, 0u128, None);
    for (key, weight) in list {
        let agrees = agree(&key);
        let side = if agrees { &mut with } else { &mut without };
        *side = side.saturating_add(weight);
        if first.is_none_or(|(least, _)| key < least) {
            first = Some((key, agrees));
        }
    }
    with > without || with > 0 && with == without && first.is_some_and(|(_, agrees)| agrees)
}

/// The chain's time after `readings` ([`Enclave` clocks](aevor_tee::enclave::Enclave::sign_time),
/// milliseconds): the latest that members of each list with more than a third of its whole
/// weight have reached, never before `now` (`29` §1.8). At least one of them is honest, so the
/// chain is never ahead of all honest clocks, whoever chose which readings are carried.
#[must_use]
pub fn chain_time(now: u64, lists: &[std::collections::BTreeMap<[u8; 32], u128>], readings: &std::collections::BTreeMap<[u8; 32], u64>) -> u64 {
    let reached = |list: &std::collections::BTreeMap<[u8; 32], u128>| {
        let whole = list.values().fold(0u128, |sum, weight| sum.saturating_add(*weight));
        let mut told: Vec<(u64, u128)> = readings.iter().filter_map(|(key, time)| Some((*time, *list.get(key)?))).collect();
        told.sort_unstable_by_key(|(time, _)| std::cmp::Reverse(*time));
        let mut with = 0u128;
        told.into_iter().find_map(|(time, weight)| {
            with = with.saturating_add(weight);
            (with > whole / 3).then_some(time)
        })
    };
    lists.iter().map(reached).min().flatten().map_or(now, |time| time.max(now))
}

const TIME: &[u8; 24] = b"aevor-time-of-checkpoint";

/// The time of a checkpoint among what it names ([`RoundLanes`]), beside a key of zeros.
#[must_use]
pub fn time_mark(time: u64) -> ([u8; 32], [u8; 32]) {
    let mut mark = [0; 32];
    mark[..24].copy_from_slice(TIME);
    mark[24..].copy_from_slice(&time.to_be_bytes());
    ([0; 32], mark)
}

/// The time that a checkpoint names, if it does.
#[must_use]
pub fn time_in(round: &RoundLanes) -> Option<u64> {
    let mark = round.iter().find(|(key, mark)| *key == [0; 32] && mark[..24] == TIME[..])?.1;
    mark[24..].try_into().ok().map(u64::from_be_bytes)
}

/// Something in the state that can be proven.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StateItem {
    Object(ObjectId),
    /// An account; its value is an [`AccountRecord`].
    Account(Address),
    /// The validators; the value is a [`Seats`].
    Validators,
    /// The blocks; the value is a [`BlockList`].
    Blocks,
    /// The code the network accepts; the value is an [`AcceptedCode`].
    Accepted,
    /// All versions of the network's rules; the value is a [`crate::rules::RuleBook`], or
    /// nothing where they never changed.
    Rules,
    /// The lanes the network has approved; the value is a [`Lanes`].
    Lanes,
}

impl StateItem {
    /// Where it stands in the state.
    #[must_use]
    pub fn key(&self) -> (StateArea, StorageKey) {
        match self {
            Self::Object(id) => (StateArea::Objects, object_state_key(id)),
            Self::Account(address) => (StateArea::Accounts, account_state_key(address)),
            Self::Validators => (StateArea::Accounts, setting_state_key(SEATS)),
            Self::Blocks => (StateArea::Accounts, setting_state_key(BLOCKS)),
            Self::Accepted => (StateArea::Accounts, setting_state_key(ACCEPTED)),
            Self::Rules => (StateArea::Accounts, setting_state_key(crate::rules::RULES)),
            Self::Lanes => (StateArea::Accounts, setting_state_key(LANES)),
        }
    }
}

/// An answer with everything needed to check it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProvenAnswer {
    pub proof: MerkleProof,
    pub root: SignedRoot,
    /// For an object a lane has changed since: that lane, and the object in the
    /// state it leads to.
    pub newer: Option<(FreshLane, MerkleProof)>,
}

/// A signed state that names new validators, signed by the ones before.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Handover {
    pub answer: ProvenAnswer,
}

/// The validators a client knows, from which it can check every answer.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Trust {
    /// See [`network_fingerprint`].
    pub network: Hash256,
    seats: Vec<Seat>,
    /// The height of the last change of validators it has followed.
    height: u64,
    /// The height up to which it has asked for changes.
    looked: u64,
    /// The code the network accepts, as last proven.
    accepted: Option<AcceptedCode>,
}

/// Heights after which a client asks for changes of the validators.
const LOOK_EVERY: u64 = 60;

/// A value the network vouches for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    /// `None`: there is nothing there.
    pub value: Option<Vec<u8>>,
    /// The height it was so.
    pub height: u64,
    /// Whether a checkpoint covers it, or it stands on its lane's evidence alone.
    /// Both are proven.
    pub checkpoint: bool,
}

/// What became of a transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvenOutcome {
    pub outcome: aevor_core::transaction::TransactionOutcome,
    /// Topic and data of the events it emitted.
    pub events: Vec<(u64, u64)>,
    /// As in [`Checked`].
    pub checkpoint: bool,
}

/// The choice between checking answers and taking them as they are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reading {
    /// See [`Reader::Checked`]. `network` is the published [`network_fingerprint`];
    /// without it the node is believed once about the first validators.
    Checked { network: Option<Hash256> },
    /// See [`Reader::Fast`].
    Fast,
}

impl Default for Reading {
    fn default() -> Self {
        Self::Checked { network: None }
    }
}

/// One [`Reader`] for many questions at a time. It begins with the first.
#[derive(Debug, Default)]
pub struct SharedReader {
    how: Reading,
    reader: Mutex<Option<Reader>>,
}

impl SharedReader {
    #[must_use]
    pub fn new(how: Reading) -> Self {
        Self { how, reader: Mutex::new(None) }
    }

    /// Go on from what is already known.
    #[must_use]
    pub fn knowing(trust: Trust) -> Self {
        let how = Reading::Checked { network: Some(trust.network) };
        Self { how, reader: Mutex::new(Some(Reader::Checked(trust))) }
    }

    /// Whether answers are checked.
    pub fn is_checked(&self) -> bool {
        self.how != Reading::Fast
    }

    /// What is known about the network by now.
    pub fn trust(&self) -> Option<Trust> {
        match self.reader.lock().unwrap_or_else(PoisonError::into_inner).as_ref()? {
            Reader::Checked(trust) => Some(trust.clone()),
            Reader::Fast => None,
        }
    }

    /// Put a question to `node`. Others are not kept waiting meanwhile.
    ///
    /// # Errors
    /// Those of the question, or the first contact fails.
    pub fn ask<C: NodeConnection, R>(
        &self,
        node: &C,
        question: impl FnOnce(&mut Reader, &C) -> ClientResult<R>,
    ) -> ClientResult<R> {
        let known = self.reader.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let mut reader = match (known, self.how) {
            (Some(reader), _) => reader,
            (None, Reading::Fast) => Reader::Fast,
            (None, Reading::Checked { network }) => Reader::Checked(Trust::first_contact(node, network)?),
        };
        let answer = question(&mut reader, node);
        let mut known = self.reader.lock().unwrap_or_else(PoisonError::into_inner);
        let newer = match (&*known, &reader) {
            (Some(Reader::Checked(old)), Reader::Checked(new)) => {
                old.network == new.network && (new.height, new.looked) > (old.height, old.looked)
            }
            (old, _) => old.is_none(),
        };
        if newer {
            *known = Some(reader);
        }
        answer
    }
}

/// How a client reads: each answer checked against the state the validators have
/// signed and the evidence of the lanes since, or taken from the node as it is,
/// which is faster but trusts the node.
#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)] // one per client
pub enum Reader {
    Checked(Trust),
    Fast,
}

impl Reader {
    /// The network's rules in all their versions, and what is under way.
    ///
    /// # Errors
    /// As [`Self::object`].
    pub fn rules(&mut self, node: &impl NodeConnection) -> ClientResult<crate::rules::RuleBook> {
        match self {
            Self::Checked(trust) => trust.rules(node),
            Self::Fast => {
                let answer = node.proven(&StateItem::Rules)?.filter(|answer| answer.proof.is_inclusion);
                let book = answer.map(|answer| bincode::deserialize(&answer.proof.value.0));
                book.transpose().map(Option::unwrap_or_default).map_err(|_| refused("the rules cannot be read"))
            }
        }
    }

    /// The object `id`; `None` if there is none.
    ///
    /// # Errors
    /// The node cannot be reached, or its answer does not hold.
    pub fn object(&mut self, node: &impl NodeConnection, id: ObjectId) -> ClientResult<Option<ObjectRecord>> {
        let Self::Checked(trust) = self else {
            return node.query_object(id)?.map(|proof| crate::exec::object_in(&proof, id)).transpose();
        };
        let value = trust.ask(node, &StateItem::Object(id))?.value;
        value.map(|b| ObjectRecord::from_state(&b).ok_or_else(|| refused("the answer is not an object"))).transpose()
    }

    /// The objects of `owner` by id, after `after`, and the id to go on from if there may be
    /// more. Each is checked like any other; one that changed hands a moment ago is left out.
    /// That the node names all of them cannot be proven.
    ///
    /// # Errors
    /// As [`Self::object`].
    #[allow(clippy::type_complexity)] // the objects, and where to go on
    pub fn objects_of(
        &mut self,
        node: &impl NodeConnection,
        owner: Address,
        after: Option<ObjectId>,
        most: u32,
    ) -> ClientResult<(Vec<ObjectRecord>, Option<ObjectId>)> {
        let ids = node.objects_of(owner, after, most)?;
        let more = ids.last().copied().filter(|_| ids.len() >= most as usize);
        let mut found = Vec::with_capacity(ids.len());
        for id in ids {
            found.extend(self.object(node, id)?.filter(|object| object.metadata.owner == owner));
        }
        Ok((found, more))
    }

    /// The lanes the network has approved.
    ///
    /// # Errors
    /// As [`Self::object`].
    pub fn lanes(&mut self, node: &impl NodeConnection) -> ClientResult<Lanes> {
        let value = match self {
            Self::Checked(trust) => trust.ask(node, &StateItem::Lanes)?.value,
            Self::Fast => node.proven(&StateItem::Lanes)?.filter(|answer| answer.proof.is_inclusion).map(|answer| answer.proof.value.0),
        };
        value.map_or_else(|| Ok(Lanes::default()), |bytes| bincode::deserialize(&bytes).map_err(|_| refused("the lanes cannot be read")))
    }

    /// What it takes to sign something for `account` (`29` §1.4a, U1). `sent`: the last version that this user has
    /// signed itself and that the state may not show yet; 0 if there is none.
    ///
    /// The node's word about the version is not enough. If it named one too high, what is signed with it would lie
    /// there until the one before it is used, and count then as well, on top of what the user has signed instead. So
    /// one that checks believes no more than the state proves and what it has sent itself. Where the node knows of
    /// more, it waits up to `patience` for the state to prove that.
    ///
    /// # Errors
    /// As [`Self::object`]; or more is under way than can be proven.
    pub fn account_now(&mut self, node: &impl NodeConnection, account: Address, sent: u64, patience: std::time::Duration) -> ClientResult<AccountNow> {
        let started = std::time::Instant::now();
        loop {
            let said = node.account_now(account)?;
            let Self::Checked(trust) = self else {
                return Ok(AccountNow { version: said.version.max(sent.saturating_add(1)), ..said });
            };
            let proven = trust.ask(node, &StateItem::Account(account))?;
            let record: AccountRecord = match &proven.value {
                Some(bytes) => bincode::deserialize(bytes).map_err(|_| refused("the answer is not an account"))?,
                None => AccountRecord::default(),
            };
            let version = record.nonce.unwrap_or(0).max(sent).saturating_add(1);
            if said.version <= version {
                let time = trust.ask_block(node, proven.height)?.map_or(said.time, |block| block.time);
                return Ok(AccountNow { version, lane: self.lanes(node)?.now(record.lane), time });
            }
            if started.elapsed() >= patience {
                return Err(ClientError::NotProvenYet {
                    reason: format!("the node says that version {version} of this account is used, and no checkpoint shows it yet"),
                });
            }
            std::thread::sleep(std::time::Duration::from_millis(100).min(patience));
        }
    }

    /// The money an account can spend.
    ///
    /// # Errors
    /// As [`Self::object`].
    pub fn balance(&mut self, node: &impl NodeConnection, account: Address) -> ClientResult<Amount> {
        let Self::Checked(trust) = self else { return node.balance(account) };
        let Some(bytes) = trust.ask(node, &StateItem::Account(account))?.value else { return Ok(Amount::ZERO) };
        let record: AccountRecord = bincode::deserialize(&bytes).map_err(|_| refused("the answer is not an account"))?;
        Ok(record.balance)
    }

    /// What became of a transaction, with its events. `None` if the node knows
    /// nothing of it.
    ///
    /// # Errors
    /// As [`Self::object`].
    pub fn outcome(&mut self, node: &impl NodeConnection, hash: Hash256) -> ClientResult<Option<ProvenOutcome>> {
        let Self::Checked(trust) = self else {
            let Some(outcome) = node.transaction_status(hash)? else { return Ok(None) };
            return Ok(Some(ProvenOutcome { outcome, events: node.events_for_transaction(hash)?.unwrap_or_default(), checkpoint: false }));
        };
        trust.ask_outcome(node, hash)
    }

    /// As [`Self::block`], but also the newest one, which no checkpoint covers yet.
    /// The second part tells whether one does. Its transactions can be proven one by
    /// one at once ([`Self::outcome`]).
    ///
    /// # Errors
    /// As [`Self::object`].
    pub fn block_so_far(&mut self, node: &impl NodeConnection, height: u64) -> ClientResult<Option<(BlockSummary, bool)>> {
        let checked = matches!(self, Self::Checked(_));
        if let Some(block) = self.block(node, height)? {
            return Ok(Some((block, checked)));
        }
        Ok(node.block(height)?.map(|block| (block, false)))
    }

    /// The block at `height`. `None` as for [`Self::outcome`].
    ///
    /// # Errors
    /// As [`Self::object`].
    pub fn block(&mut self, node: &impl NodeConnection, height: u64) -> ClientResult<Option<BlockSummary>> {
        match self {
            Self::Checked(trust) => trust.ask_block(node, height),
            Self::Fast => node.block(height),
        }
    }
}

fn refused(reason: &str) -> ClientError {
    ClientError::VerificationFailed { reason: reason.to_string() }
}

impl Trust {
    /// Begin with the validators the network began with. A client gets them from
    /// any node, and compares the [`network_fingerprint`] with a published one.
    #[must_use]
    pub fn from_genesis(genesis: Vec<Seat>) -> Self {
        Self { network: network_fingerprint(&genesis), seats: genesis, height: 0, looked: 0, accepted: None }
    }

    /// Begin with what `node` says the first validators were. With `network`, the
    /// published [`network_fingerprint`], the node cannot lie about them; without
    /// it, the client believes the node once and then holds it, and every other
    /// node, to that.
    ///
    /// # Errors
    /// The node cannot be reached, or it is of another network.
    pub fn first_contact(node: &impl NodeConnection, network: Option<Hash256>) -> ClientResult<Self> {
        let trust = Self::from_genesis(node.first_validators()?);
        if trust.seats.is_empty() {
            return Err(refused("the node names no validators"));
        }
        if network.is_some_and(|network| network != trust.network) {
            return Err(refused("the node belongs to another network"));
        }
        Ok(trust)
    }

    /// The validators known at present.
    #[must_use]
    pub fn seats(&self) -> &[Seat] {
        &self.seats
    }

    fn check_proof(&self, item: &StateItem, proof: &MerkleProof, root: &SignedRoot) -> ClientResult<Option<Vec<u8>>> {
        let (area, key) = item.key();
        if !root.is_signed_by(&self.seats) {
            return Err(refused("the state is not signed by the validators this client knows"));
        }
        let value = proof.is_inclusion.then(|| proof.value.0.clone());
        if !proof.verify_against(&root.state_root, area, &key, value.as_deref()) {
            return Err(refused("the answer does not belong to the signed state"));
        }
        Ok(value)
    }

    fn check(&self, item: &StateItem, answer: &ProvenAnswer) -> ClientResult<Checked> {
        let value = self.check_proof(item, &answer.proof, &answer.root)?;
        Ok(Checked { value, height: answer.root.height, checkpoint: true })
    }

    /// Whether the evidence of `lane` holds and it belongs to the height after
    /// `root`.
    fn check_lane(&self, lane: &FreshLane, root: &SignedRoot, accepted: &AcceptedCode) -> ClientResult<()> {
        let digest = lane_digest(lane.lane_id, &lane.attestation, &lane.delta_hash);
        let named = lane.round.contains(&(lane.attestation.producer.0, digest));
        if !named || round_lanes_hash(&lane.round) != root.lanes.0 || !root.is_signed_by(&self.seats) {
            return Err(refused("the lane is not one of this height"));
        }
        let a = &lane.attestation;
        // Its age is not judged: it names the state it starts from.
        if accepted.permits(a.platform()) && a.verify(&accepted.roots) && a.check_measurement(&accepted.code, &accepted.roots, 0, u64::MAX) {
            Ok(())
        } else {
            Err(refused("the lane's TEE evidence does not hold, or its code is not accepted"))
        }
    }

    /// The newest value of `item`: the last checkpoint is the baseline, and what a
    /// lane has changed since stands on that lane's evidence.
    fn check_newest(&self, item: &StateItem, answer: &ProvenAnswer, accepted: &AcceptedCode) -> ClientResult<Checked> {
        let base = self.check(item, answer)?;
        let Some((lane, proof)) = &answer.newer else { return Ok(base) };
        self.check_lane(lane, &answer.root, accepted)?;
        let (area, key) = item.key();
        let leads_there = proof.root_of_area() == Some(Hash256(lane.attestation.new_root));
        if area != StateArea::Objects || proof.area != area || proof.key != key || !leads_there {
            return Err(refused("the newer value does not follow from the lane"));
        }
        let value = proof.is_inclusion.then(|| proof.value.0.clone());
        Ok(Checked { value, height: base.height + 1, checkpoint: false })
    }

    /// Follow the changes of validators before `root`. This is asked for now and
    /// then even if those known have signed it: whoever has given up its stake has
    /// nothing to lose, and must not be believed for longer than necessary.
    fn catch_up(&mut self, node: &impl NodeConnection, root: &SignedRoot) -> ClientResult<()> {
        while root.height >= self.looked.saturating_add(LOOK_EVERY) || !root.is_signed_by(&self.seats) {
            let next = node.handover_after(self.height)?.filter(|h| h.answer.root.height < root.height);
            let Some(handover) = next else {
                self.looked = root.height;
                break;
            };
            self.follow(&handover)?;
        }
        Ok(())
    }

    /// Learn of new validators from a state the present ones have signed.
    ///
    /// # Errors
    /// It does not hold, is not newer, or names nobody.
    pub fn follow(&mut self, handover: &Handover) -> ClientResult<()> {
        let checked = self.check(&StateItem::Validators, &handover.answer)?;
        if checked.height <= self.height && self.height > 0 {
            return Err(refused("an old change of validators"));
        }
        let seats: Seats = checked
            .value
            .and_then(|bytes| bincode::deserialize(&bytes).ok())
            .ok_or_else(|| refused("the signed state names no validators"))?;
        let next = seats.next.filter(|next| !next.is_empty()).ok_or_else(|| refused("no change of validators"))?;
        (self.seats, self.height) = (next, checked.height);
        Ok(())
    }

    /// The code this network accepts, as its state says. Asked for once, and again
    /// when a lane does not fit it.
    ///
    /// # Errors
    /// As [`Self::ask`].
    pub fn accepted(&mut self, node: &impl NodeConnection) -> ClientResult<AcceptedCode> {
        if let Some(accepted) = &self.accepted {
            return Ok(accepted.clone());
        }
        let accepted: AcceptedCode = self
            .ask(node, &StateItem::Accepted)?
            .value
            .and_then(|bytes| bincode::deserialize(&bytes).ok())
            .ok_or_else(|| refused("the state does not say which code the network accepts"))?;
        self.accepted = Some(accepted.clone());
        Ok(accepted)
    }

    /// The network's rules in all their versions.
    ///
    /// # Errors
    /// As [`Self::ask`].
    pub fn rules(&mut self, node: &impl NodeConnection) -> ClientResult<crate::rules::RuleBook> {
        match self.ask(node, &StateItem::Rules)?.value {
            None => Ok(crate::rules::RuleBook::default()),
            Some(bytes) => bincode::deserialize(&bytes).map_err(|_| refused("the rules in the state cannot be read")),
        }
    }

    /// Ask `node` for `item` and check the answer, following changes of the
    /// validators on the way. An object is as new as the node has it. Anything else
    /// is as the last checkpoint has it, one height before.
    ///
    /// # Errors
    /// The node cannot be reached or has nothing signed yet, or what it says
    /// does not hold.
    pub fn ask(&mut self, node: &impl NodeConnection, item: &StateItem) -> ClientResult<Checked> {
        let answer = node.proven(item)?.ok_or_else(|| ClientError::InvalidResponse {
            reason: "the node has no signed state yet; try again in a few seconds".to_string(),
        })?;
        self.catch_up(node, &answer.root)?;
        if answer.newer.is_none() {
            return self.check(item, &answer);
        }
        let accepted = self.accepted(node)?;
        self.check_newest(item, &answer, &accepted).or_else(|error| {
            // The network may have accepted new code since.
            self.accepted = None;
            let now = self.accepted(node)?;
            self.check_newest(item, &answer, &now).map_err(|_| error)
        })
    }

    /// The block at `height`, or `None` if no signed state covers it yet.
    ///
    /// # Errors
    /// As [`Self::ask`].
    pub fn ask_block(&mut self, node: &impl NodeConnection, height: u64) -> ClientResult<Option<BlockSummary>> {
        let Some(ProvenBlock { block, root, older }) = node.proven_block(height)? else { return Ok(None) };
        self.catch_up(node, &root)?;
        let hash = block.computed_hash();
        let holds = block.height == height && block.block_hash == hash && match &older {
            None => root.height == height && root.block_hash == hash && root.is_signed_by(&self.seats),
            Some((proof, beside)) => self
                .check_proof(&StateItem::Blocks, proof, &root)?
                .and_then(|bytes| bincode::deserialize::<BlockList>(&bytes).ok())
                .is_some_and(|list| list.contains(height, &hash, beside)),
        };
        if holds { Ok(Some(block)) } else { Err(refused("the block is not the one the network made")) }
    }

    /// A transaction of the newest height, from the evidence of its lane.
    fn ask_fresh(&mut self, node: &impl NodeConnection, hash: Hash256) -> ClientResult<Option<ProvenOutcome>> {
        let Some(fresh) = node.fresh_outcome(hash)? else { return Ok(None) };
        self.catch_up(node, &fresh.root)?;
        let accepted = self.accepted(node)?;
        self.check_lane(&fresh.lane, &fresh.root, &accepted).or_else(|error| {
            self.accepted = None;
            let now = self.accepted(node)?;
            self.check_lane(&fresh.lane, &fresh.root, &now).map_err(|_| error)
        })?;
        let mut hasher = aevor_crypto::hash::Blake3Hasher::new();
        hasher.update(&fresh.transaction.signing_bytes());
        let committed = transactions_commitment(&fresh.included, &fresh.failed, &fresh.events);
        let succeeded = fresh.included.contains(&hash);
        let failure = fresh.failed.iter().find(|(tx, _)| *tx == hash).map(|(_, reason)| *reason);
        if hasher.finalize().0 != hash
            || committed != fresh.lane.attestation.tx_commitment
            || succeeded == failure.is_some()
        {
            return Err(refused("the lane says something else about the transaction"));
        }
        let outcome = aevor_core::transaction::TransactionOutcome {
            height: fresh.root.height + 1,
            succeeded,
            failure,
            metadata: fresh.transaction.metadata,
        };
        let events = fresh.events.iter().filter(|(tx, ..)| *tx == hash).map(|(_, topic, data)| (*topic, *data)).collect();
        Ok(Some(ProvenOutcome { outcome, events, checkpoint: false }))
    }

    /// What became of a transaction, with its events. `None`: the node knows nothing
    /// of it. A node can conceal a transaction, but not invent one or its outcome.
    ///
    /// # Errors
    /// As [`Self::ask`].
    pub fn ask_outcome(&mut self, node: &impl NodeConnection, hash: Hash256) -> ClientResult<Option<ProvenOutcome>> {
        let Some(outcome) = node.transaction_status(hash)? else { return Ok(None) };
        let events = node.events_for_transaction(hash)?.unwrap_or_default();
        let Some(block) = self.ask_block(node, outcome.height)? else { return self.ask_fresh(node, hash) };
        let details = BlockTransaction::details_of(&outcome.metadata, &events, outcome.failure);
        let same = |t: &BlockTransaction| t.hash == hash && t.succeeded == outcome.succeeded && t.details == details;
        if block.transactions.iter().any(same) {
            Ok(Some(ProvenOutcome { outcome, events, checkpoint: true }))
        } else {
            Err(refused("the block says something else about the transaction"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aevor_crypto::signatures::Ed25519KeyPair;
    use aevor_storage::merkle::StateTree;

    fn key(n: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed([n; 32])
    }

    fn seats(weights: &[(u8, u128)]) -> Vec<Seat> {
        let mut seats: Vec<_> = weights
            .iter()
            .map(|(n, weight)| Seat { key: key(*n).public_key_bytes(), weight: *weight, endpoint: String::new() })
            .collect();
        seats.sort_by_key(|s| s.key);
        seats
    }

    fn sign(height: u64, state_root: Hash256, signers: &[u8]) -> SignedRoot {
        let (block_hash, lanes) = (Hash256([3; 32]), Hash256([4; 32]));
        let id = round_id(height, &state_root.0, &block_hash.0, &lanes.0);
        let message = vote_bytes(height, 2, 1, Some(id));
        let signatures =
            signers.iter().map(|n| (key(*n).public_key_bytes(), key(*n).sign(&message).0 .0.to_vec())).collect();
        SignedRoot { height, round: 2, state_root, block_hash, lanes, signatures }
    }

    #[test]
    fn a_third_of_the_stake_cannot_put_the_clock_forward() {
        let list: std::collections::BTreeMap<[u8; 32], u128> = (0..9u8).map(|n| ([n; 32], 10)).collect();
        let told = |of: &[(u8, u64)]| of.iter().map(|(n, time)| ([*n; 32], *time)).collect();
        let time = |of: &[(u8, u64)]| chain_time(100, std::slice::from_ref(&list), &told(of));
        assert_eq!(time(&[(0, 900), (1, 900), (2, 900), (3, 130), (4, 120)]), 130, "a third is not enough");
        assert_eq!(time(&[(0, 900), (1, 900), (2, 900), (3, 900), (4, 120)]), 900);
        assert_eq!(time(&[(0, 900), (1, 900), (2, 900)]), 100, "too few say anything");
        assert_eq!(time(&[(0, 5), (1, 5), (2, 5), (3, 5), (4, 5)]), 100, "never back");
        assert_eq!(time(&[(20, 900), (21, 900), (22, 900), (23, 900)]), 100, "strangers do not count");
        // While two lists have to agree, both have to have reached it. By weight, not by number.
        let other = [([0; 32], 1), ([1; 32], 1), ([2; 32], 1), ([3; 32], 97)].into();
        let readings = told(&[(0, 900), (1, 900), (2, 900), (3, 500), (4, 120)]);
        assert_eq!(chain_time(100, &[list.clone(), other], &readings), 500);
        let round = vec![([0; 32], [1; 32]), time_mark(77), ([5; 32], [0; 32])];
        assert_eq!((time_in(&round), time_in(&round[..1].to_vec())), (Some(77), None));
    }

    #[test]
    fn a_root_needs_more_than_half_of_the_stake_not_of_the_heads() {
        let set = seats(&[(1, 60), (2, 10), (3, 10), (4, 10)]);
        let by = |signers: &[u8]| sign(5, Hash256([1; 32]), signers).is_signed_by(&set);
        assert!(by(&[1]), "60 of 90");
        assert!(!by(&[2, 3, 4]), "three of four heads, 30 of 90");
        assert!(!by(&[2, 2, 2, 2, 2, 2]), "nobody counts twice");
        assert!(!by(&[2, 9]), "a stranger does not count");
        assert!(!sign(5, Hash256([1; 32]), &[]).is_signed_by(&[]), "no validators, no root");
        // Whatever is altered, the signatures no longer fit.
        let good = sign(5, Hash256([1; 32]), &[1, 2]);
        let changes: [fn(&mut SignedRoot); 6] = [
            |r| r.height += 1,
            |r| r.round += 1,
            |r| r.state_root.0[0] ^= 1,
            |r| r.block_hash.0[0] ^= 1,
            |r| r.lanes.0[0] ^= 1,
            |r| r.signatures[0].1[0] ^= 1,
        ];
        for change in changes {
            let mut forged = good.clone();
            change(&mut forged);
            assert!(!forged.is_signed_by(&set));
        }
    }

    #[test]
    fn two_parts_of_a_network_never_both_decide() {
        for weights in [vec![1, 1, 1, 1], vec![1, 1, 1], vec![3, 1, 1, 1], vec![5], vec![2, 2], vec![0, 0], vec![u128::MAX, 1, 7]] {
            let list = || weights.iter().zip(1u8..).map(|(w, n)| ([n; 32], *w));
            for part in 0u32..1 << weights.len() {
                let side = |key: &[u8; 32]| part >> (key[0] - 1) & 1 == 1;
                assert!(!(enough(list(), side) && enough(list(), |key| !side(key))), "{weights:?} {part:b}");
                if weights.iter().any(|w| *w > 0) && !weights.contains(&u128::MAX) {
                    assert!(enough(list(), side) || enough(list(), |key| !side(key)), "one of them goes on");
                }
            }
        }
        assert!(!enough([], |_| true));
    }

    /// A node that answers from a list of states and may lie.
    #[derive(Default)]
    struct Node {
        accepted: AcceptedCode,
        /// Who signed the state that holds it; without: validators 1 and 2.
        accepted_by: Option<&'static [u8]>,
        fresh: Option<FreshOutcome>,
        blocks: Vec<ProvenBlock>,
        outcome: Option<(aevor_core::transaction::TransactionOutcome, Vec<(u64, u64)>)>,
        proven: Vec<(StateItem, ProvenAnswer)>,
        handovers: Vec<(u64, Handover)>,
    }

    impl NodeConnection for Node {
        fn submit_transaction(
            &mut self,
            _: &aevor_core::transaction::SignedTransaction,
        ) -> ClientResult<crate::exec::SubmitResponse> {
            unreachable!()
        }
        fn query_object(&self, _: ObjectId) -> ClientResult<Option<MerkleProof>> {
            unreachable!()
        }
        fn balance(&self, _: Address) -> ClientResult<aevor_core::primitives::Amount> {
            unreachable!()
        }
        fn transaction_status(&self, _: Hash256) -> ClientResult<Option<aevor_core::transaction::TransactionOutcome>> {
            Ok(self.outcome.clone().map(|(o, _)| o))
        }
        fn events_for_transaction(&self, _: Hash256) -> ClientResult<Option<Vec<(u64, u64)>>> {
            Ok(self.outcome.clone().map(|(_, e)| e))
        }
        fn block(&self, _: u64) -> ClientResult<Option<BlockSummary>> {
            unreachable!()
        }
        fn register_tee_provider(&mut self, _: &crate::transport::SignedTeeProviderRequest) -> ClientResult<bool> {
            unreachable!()
        }
        fn allocate_tee_service(
            &mut self,
            _: &aevor_tee::service::TeeServiceRequest,
        ) -> ClientResult<aevor_tee::service::TeeServiceResponse> {
            unreachable!()
        }
        fn proven_block(&self, height: u64) -> ClientResult<Option<ProvenBlock>> {
            Ok(self.blocks.iter().find(|b| b.block.height == height).cloned())
        }
        fn fresh_outcome(&self, _: Hash256) -> ClientResult<Option<FreshOutcome>> {
            Ok(self.fresh.clone())
        }
        fn first_validators(&self) -> ClientResult<Vec<Seat>> {
            Ok(seats(&[(1, 5), (2, 5)]))
        }
        fn proven(&self, item: &StateItem) -> ClientResult<Option<ProvenAnswer>> {
            if *item == StateItem::Accepted {
                let mut tree = StateTree::new();
                let ((area, key), value) = (item.key(), self.accepted.to_state());
                tree.set(area, &key, Some(&value)).unwrap();
                tree.settle();
                let proof = tree.prove(area, &key, Some(&value)).unwrap();
                let root = sign(199, tree.root().0, self.accepted_by.unwrap_or(&[1, 2]));
                return Ok(Some(ProvenAnswer { proof, root, newer: None }));
            }
            Ok(self.proven.iter().find(|(i, _)| i == item).map(|(_, a)| a.clone()))
        }
        fn handover_after(&self, height: u64) -> ClientResult<Option<Handover>> {
            Ok(self.handovers.iter().find(|(h, _)| *h > height).map(|(_, h)| h.clone()))
        }
    }

    fn state(object: Option<&[u8]>, validators: &Seats) -> StateTree {
        let mut tree = StateTree::new();
        let (area, key) = StateItem::Object(ObjectId(Hash256([7; 32]))).key();
        tree.set(area, &key, object).unwrap();
        let (area, key) = StateItem::Validators.key();
        tree.set(area, &key, Some(&validators.to_state())).unwrap();
        tree
    }

    fn proven(tree: &StateTree, item: &StateItem, value: Option<&[u8]>, height: u64, by: &[u8]) -> ProvenAnswer {
        let (area, key) = item.key();
        ProvenAnswer { proof: tree.prove(area, &key, value).unwrap(), root: sign(height, tree.root().0, by), newer: None }
    }

    #[test]
    fn a_client_follows_the_validators_and_believes_only_them() {
        let object = StateItem::Object(ObjectId(Hash256([7; 32])));
        let (old, middle, new) = (seats(&[(1, 5), (2, 5)]), seats(&[(2, 5), (3, 9)]), seats(&[(3, 9), (4, 9)]));
        // At 60 the old validators sign that others follow; at 120 those do.
        let first = Seats { now: old.clone(), next: Some(middle.clone()) };
        let second = Seats { now: middle.clone(), next: Some(new.clone()) };
        let handover = |seats: &Seats, at, by: &[u8]| Handover {
            answer: proven(&state(None, seats), &StateItem::Validators, Some(&seats.to_state()), at, by),
        };
        let now = state(Some(b"house"), &Seats { now: new.clone(), next: None });
        let mut node = Node {
            proven: vec![(object.clone(), proven(&now, &object, Some(b"house"), 200, &[3, 4]))],
            handovers: vec![(60, handover(&first, 60, &[1, 2])), (120, handover(&second, 120, &[2, 3]))],
            ..Node::default()
        };
        let mut trust = Trust::from_genesis(old.clone());
        let fresh = trust.clone();
        let answer = trust.ask(&node, &object).unwrap();
        assert_eq!(answer, Checked { value: Some(b"house".to_vec()), height: 200, checkpoint: true });
        assert_eq!(trust.seats(), new);
        // From now on without the way there.
        let handovers = std::mem::take(&mut node.handovers);
        assert!(trust.ask(&node, &object).is_ok());

        // Those of the past could still sign: a client that comes back asks first.
        let old = proven(&now, &object, Some(b"house"), 200, &[1, 2]);
        let gone = Node { proven: vec![(object.clone(), old)], handovers: handovers.clone(), ..Node::default() };
        assert!(fresh.clone().ask(&gone, &object).is_err());

        // Validators of the past, or invented ones, cannot speak for the state.
        for by in [&[1u8, 2][..], &[3], &[8, 9]] {
            node.proven[0].1 = proven(&now, &object, Some(b"house"), 200, by);
            assert!(trust.ask(&node, &object).is_err(), "{by:?}");
        }
        // A handover needs the signatures of those who go.
        node.proven[0].1 = proven(&now, &object, Some(b"house"), 200, &[3, 4]);
        node.handovers = vec![(60, handover(&second, 60, &[3, 4]))];
        assert!(fresh.clone().ask(&node, &object).is_err());

        // An honest signature under a dishonest answer.
        let mut lie = proven(&now, &object, Some(b"house"), 200, &[3, 4]);
        lie.proof.value.0 = b"horse".to_vec();
        node.proven[0].1 = lie;
        assert!(trust.ask(&node, &object).is_err());
        let gone = StateItem::Object(ObjectId(Hash256([8; 32])));
        node.proven = vec![(gone.clone(), proven(&now, &gone, None, 200, &[3, 4]))];
        assert_eq!(trust.ask(&node, &gone).unwrap().value, None);
    }

    #[test]
    fn every_block_is_found_in_the_list_and_nothing_else() {
        let block = |height: u64| Hash256(hash(&[b"block", &height.to_le_bytes()]));
        let (mut list, mut kept) = (BlockList::default(), std::collections::HashMap::new());
        for count in 1..=70u64 {
            let height = 4 + count;
            kept.insert((0, count - 1), block(height));
            kept.extend(list.add(height, block(height)).into_iter().map(|(level, place, hash)| ((level, place), hash)));
            assert_eq!((list.first, list.count, list.peaks.len()), (5, count, count.count_ones() as usize));
            assert!(list.way(4).is_none() && list.way(height + 1).is_none());
            for at in 5..=height {
                let beside: Vec<_> = list.way(at).unwrap().iter().map(|place| kept[place]).collect();
                assert!(list.contains(at, &block(at), &beside), "{at} of {count}");
                assert!(!list.contains(at, &block(at + 1), &beside));
                assert!(at == 5 || !list.contains(at - 1, &block(at), &beside), "another height");
                assert!(!list.contains(at, &block(at), &[&beside[..], &[block(1)]].concat()));
            }
        }
    }

    #[test]
    fn blocks_and_outcomes_are_believed_only_as_the_network_made_them() {
        let set = seats(&[(1, 5), (2, 5)]);
        let (tx, notes) = (Hash256([5; 32]), vec![("invoice".to_string(), b"17".to_vec())]);
        let make = |height, previous| {
            let transactions = vec![BlockTransaction {
                hash: tx,
                sender: Address([6; 32]),
                succeeded: true,
                details: BlockTransaction::details_of(&notes, &[(1, 2)], None),
            }];
            let mut block =
                BlockSummary { height, block_hash: Hash256::ZERO, previous, state_root: Hash256([1; 32]), time: height * 1_000, transactions };
            block.block_hash = block.computed_hash();
            block
        };
        let old = make(1, Hash256::ZERO);
        let new = make(2, old.block_hash);
        let mut list = BlockList::default();
        list.add(1, old.block_hash);
        let mut tree = StateTree::new();
        let (area, place) = StateItem::Blocks.key();
        tree.set(area, &place, Some(&list.to_state())).unwrap();
        let signed = |by: &[u8]| {
            let mut root = sign(2, tree.root().0, &[]);
            root.block_hash = new.block_hash;
            let id = round_id(2, &root.state_root.0, &root.block_hash.0, &root.lanes.0);
            let message = vote_bytes(2, 2, 1, Some(id));
            root.signatures = by.iter().map(|n| (key(*n).public_key_bytes(), key(*n).sign(&message).0 .0.to_vec())).collect();
            root
        };
        let proof = tree.prove(area, &place, Some(&list.to_state())).unwrap();
        let honest = vec![
            ProvenBlock { block: old, root: signed(&[1, 2]), older: Some((proof, vec![])) },
            ProvenBlock { root: signed(&[1, 2]), block: new.clone(), older: None },
        ];
        let outcome = |height| aevor_core::transaction::TransactionOutcome { height, succeeded: true, failure: None, metadata: notes.clone() };
        let mut node = Node { blocks: honest.clone(), outcome: Some((outcome(1), vec![(1, 2)])), ..Node::default() };
        let mut trust = Trust::from_genesis(set);
        assert_eq!(trust.ask_block(&node, 1).unwrap().unwrap().height, 1);
        assert_eq!(trust.ask_block(&node, 2).unwrap().unwrap().height, 2);
        assert_eq!(trust.ask_block(&node, 3).unwrap(), None);
        assert_eq!(trust.ask_outcome(&node, tx).unwrap().unwrap().events, vec![(1, 2)]);

        // Another outcome, note, event or height than the block has.
        let mut lies = vec![(outcome(1), vec![(1, 3)]), (outcome(1), vec![]), (outcome(1), vec![(1, 2)]), (outcome(1), vec![(1, 2)])];
        lies[2].0.succeeded = false;
        lies[3].0.metadata[0].1 = b"18".to_vec();
        for lie in lies {
            node.outcome = Some(lie);
            assert!(trust.ask_outcome(&node, tx).is_err());
        }
        // A block altered, with or without a fitting hash, or signed by too few.
        for at in 0..2 {
            let height = at as u64 + 1;
            let ask = |trust: &mut Trust, block: ProvenBlock| {
                trust.ask_block(&Node { blocks: vec![block], ..Node::default() }, height)
            };
            let mut altered = honest[at].clone();
            altered.block.transactions[0].succeeded = false;
            assert!(ask(&mut trust, altered.clone()).is_err());
            altered.block.block_hash = altered.block.computed_hash();
            assert!(ask(&mut trust, altered).is_err());
            let few = ProvenBlock { root: signed(&[1]), ..honest[at].clone() };
            assert!(ask(&mut trust, few).is_err());
        }
    }

    /// E2, E3, E9, `29` §1.7b: a lane is an approved platform. Another version of it changes nothing. One
    /// that is taken off is gone for good: what was locked in it lies in the limbo lane, and the same
    /// platform approved again is another lane.
    #[test]
    fn a_lane_that_is_taken_off_never_comes_back_under_its_number() {
        use aevor_core::tee::TeePlatform::{AmdSev, IntelSgx, Simulation};
        let mut lanes = Lanes::default();
        assert!(lanes.go_by(&[Simulation, AmdSev]).is_empty());
        let (first, second) = (LaneId::FIRST, LaneId(2));
        assert_eq!((lanes.of(Simulation), lanes.of(AmdSev), lanes.of(IntelSgx)), (Some(first), Some(second), None));
        assert!(lanes.go_by(&[AmdSev, Simulation, IntelSgx]).is_empty(), "nothing is taken off by approving another");
        assert_eq!(lanes.go_by(&[Simulation, IntelSgx]), [second]);
        assert_eq!((lanes.now(first), lanes.now(second)), (first, LaneId::LIMBO));
        assert_eq!((lanes.platform(second), lanes.of(AmdSev)), (Some(AmdSev), None));
        assert!(lanes.go_by(&[Simulation, IntelSgx, AmdSev]).is_empty());
        assert_eq!(lanes.of(AmdSev), Some(LaneId(4)), "approved again it is another lane");
        assert_eq!(lanes.now(second), LaneId::LIMBO, "what lies in limbo waits for its user");
        assert_eq!(lanes.approved().collect::<Vec<_>>(), [(first, Simulation), (LaneId(3), IntelSgx), (LaneId(4), AmdSev)]);
        assert!(!lanes.is_approved(LaneId::LIMBO) && !lanes.is_approved(LaneId(9)));
    }

    /// What a lane did is proven by its evidence, with the last checkpoint as the
    /// baseline and nothing older.
    #[test]
    fn a_lane_proves_what_it_did_before_any_checkpoint_covers_it() {
        use crate::lane::software_measurement;
        use aevor_core::tee::TeePlatform;
        let object = StateItem::Object(ObjectId(Hash256([7; 32])));
        let set = seats(&[(1, 5), (2, 5)]);
        let state = |value: &[u8]| state(Some(value), &Seats { now: set.clone(), next: None });
        let half = |tree: &StateTree| tree.root_of(StateArea::Objects).0;
        let (before, after) = (state(b"old"), state(b"new"));
        let mut transaction = aevor_core::transaction::Transaction::new_simple(
            aevor_crypto::agility::Signer::public_key_multi(&key(5)),
            aevor_core::primitives::Nonce(1),
            &[],
            &[],
            vec![],
        );
        transaction.metadata.push(("invoice".into(), b"17".to_vec()));
        let mut hasher = aevor_crypto::hash::Blake3Hasher::new();
        hasher.update(&transaction.signing_bytes());
        let tx = hasher.finalize().0;
        let events = vec![(tx, 1, 2)];
        let make = |producer: u8, from: [u8; 32], to: [u8; 32]| {
            let no = [0; 32];
            let committed = transactions_commitment(&[tx], &[], &events);
            let attestation = ExecutionAttestation::seal_with(
                &key(producer), false, no, from, to, committed, no, no, no, no, no, no, no, 0, 0, no,
            );
            let digest = lane_digest(3, &attestation, &no);
            let mut round = vec![(key(producer).public_key_bytes(), digest), ([9; 32], [9; 32])];
            round.sort_unstable();
            FreshLane { lane_id: 3, attestation, delta_hash: no, round }
        };
        // The votes behind the checkpoint name the lanes that follow it.
        let checkpoint = |round: &RoundLanes, by: &[u8]| {
            let mut root = sign(200, before.root().0, &[]);
            root.lanes = Hash256(round_lanes_hash(round));
            let id = round_id(200, &root.state_root.0, &root.block_hash.0, &root.lanes.0);
            let message = vote_bytes(200, 2, 1, Some(id));
            root.signatures = by.iter().map(|n| (key(*n).public_key_bytes(), key(*n).sign(&message).0 .0.to_vec())).collect();
            root
        };
        let (area, place) = object.key();
        let accepted = |code: Vec<u8>| {
            let mut registry = aevor_tee::registry::CodeRegistry::new();
            registry.allow(aevor_tee::registry::CodeIdentity::new(TeePlatform::Simulation, vec![code]));
            AcceptedCode { code: registry, ..AcceptedCode::default() }
        };
        let answer = |lane: FreshLane, by: &[u8], value: &[u8]| ProvenAnswer {
            proof: before.prove(area, &place, Some(b"old")).unwrap(),
            root: checkpoint(&lane.round, by),
            newer: Some((lane, state(value).prove(area, &place, Some(value)).unwrap())),
        };
        let ask = |answer: ProvenAnswer, code: Vec<u8>| {
            let node = Node { proven: vec![(object.clone(), answer)], accepted: accepted(code), ..Node::default() };
            Trust::from_genesis(set.clone()).ask(&node, &object)
        };
        let good = make(1, half(&before), half(&after));
        let code = software_measurement;
        let found = ask(answer(good.clone(), &[1, 2], b"new"), code()).unwrap();
        assert_eq!(found, Checked { value: Some(b"new".to_vec()), height: 201, checkpoint: false });

        // Another value; code nobody accepts; another start; a lane the votes do not
        // name; votes that are too few; evidence that was changed.
        assert!(ask(answer(good.clone(), &[1, 2], b"mine"), code()).is_err());
        assert!(ask(answer(good.clone(), &[1, 2], b"new"), vec![1; 32]).is_err());
        // Which code is accepted is not the node's to say, nor on which platforms.
        let with = |accepted: AcceptedCode, accepted_by: &'static [u8]| {
            let proven = vec![(object.clone(), answer(good.clone(), &[1, 2], b"new"))];
            let node = Node { proven, accepted, accepted_by: Some(accepted_by), ..Node::default() };
            Trust::from_genesis(set.clone()).ask(&node, &object).is_ok()
        };
        assert!(with(accepted(code()), &[1, 2]));
        assert!(!with(accepted(code()), &[1]) && !with(accepted(code()), &[9]));
        assert!(!with(AcceptedCode { platforms: vec![TeePlatform::AmdSev], ..accepted(code()) }, &[1, 2]));
        assert!(ask(answer(make(1, half(&before), [5; 32]), &[1, 2], b"new"), code()).is_err());
        let mut unnamed = answer(good.clone(), &[1, 2], b"new");
        unnamed.newer.as_mut().unwrap().0 = make(2, half(&before), half(&after));
        assert!(ask(unnamed, code()).is_err());
        assert!(ask(answer(good.clone(), &[1], b"new"), code()).is_err());
        let mut changed = good.clone();
        changed.attestation.settled_fees = 1;
        changed.round = vec![(changed.attestation.producer.0, lane_digest(3, &changed.attestation, &[0; 32]))];
        assert!(ask(answer(changed, &[1, 2], b"new"), code()).is_err());

        // The same for what became of a transaction, with its note and events.
        let fresh = FreshOutcome {
            root: checkpoint(&good.round, &[1, 2]),
            lane: good,
            transaction,
            included: vec![tx],
            failed: vec![],
            events,
        };
        let ask = |fresh: FreshOutcome| {
            let stated = aevor_core::transaction::TransactionOutcome { height: 201, succeeded: true, failure: None, metadata: vec![] };
            let node = Node { outcome: Some((stated, vec![])), fresh: Some(fresh), accepted: accepted(code()), ..Node::default() };
            Trust::from_genesis(set.clone()).ask_outcome(&node, tx)
        };
        let found = ask(fresh.clone()).unwrap().unwrap();
        assert_eq!((found.outcome.height, found.outcome.succeeded, found.checkpoint), (201, true, false));
        assert_eq!((&found.outcome.metadata[0].1[..], found.events), (&b"17"[..], vec![(1, 2)]));
        let lies: [fn(&mut FreshOutcome); 4] = [
            |f| f.transaction.metadata[0].1 = b"18".to_vec(),
            |f| f.events[0].2 = 3,
            |f| (f.failed, f.included) = (vec![(f.included[0], aevor_core::transaction::FailureReason::OutOfGas)], vec![]),
            |f| f.root.signatures.truncate(1),
        ];
        for lie in lies {
            let mut fresh = fresh.clone();
            lie(&mut fresh);
            assert!(ask(fresh).is_err());
        }
    }

    #[test]
    fn a_network_is_known_by_the_validators_it_began_with() {
        let one = network_fingerprint(&seats(&[(1, 5), (2, 5)]));
        assert_eq!(one, network_fingerprint(&seats(&[(2, 5), (1, 5)])));
        assert_ne!(one, network_fingerprint(&seats(&[(1, 5), (2, 6)])));
        assert_ne!(one, network_fingerprint(&seats(&[(1, 5), (3, 5)])));
        assert_eq!(Trust::first_contact(&Node::default(), None).unwrap().network, one);
        assert!(Trust::first_contact(&Node::default(), Some(one)).is_ok());
        assert!(Trust::first_contact(&Node::default(), Some(Hash256([1; 32]))).is_err());
        // One reader for many: what it learns stays, and a wrong network stays out.
        let shared = SharedReader::new(Reading::Checked { network: Some(one) });
        assert!(shared.trust().is_none() && shared.is_checked());
        assert!(shared.ask(&Node::default(), |reader, _| Ok(matches!(reader, Reader::Checked(_)))).unwrap());
        assert_eq!(shared.trust().unwrap().network, one);
        let other = SharedReader::new(Reading::Checked { network: Some(Hash256([1; 32])) });
        assert!(other.ask(&Node::default(), |_, _| Ok(())).is_err());
        let fast = SharedReader::new(Reading::Fast);
        assert!(fast.ask(&Node::default(), |reader, _| Ok(matches!(reader, Reader::Fast))).unwrap() && !fast.is_checked());
    }
}
