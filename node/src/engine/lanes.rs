//! Strands that wait for nobody, and the one order (`29` §1.4a, §1.5; `35` A4, A6 to A8, A22, A49).
//!
//! Every validator has a strand of its own: a chain of pieces (`ChainLane` here). A piece names the one
//! before, the checkpoint it builds on, and what its home had taken in of every other strand. It is judged
//! by what it names and never by what somebody happens to see, so all come to the same result whatever
//! order things arrive in.
//!
//! What a piece may change is what users have unlocked by signing, each version once. No validator is needed
//! for it: any home of the lane can enter it. Where two have entered something that does not go together,
//! the one order decides which comes first ([`NodeEngine::in_order`]): what a piece names comes before it, and
//! two that had not seen each other are head to head, where a number picks that nobody can aim at. Whatever
//! still stands when its turn comes is put in as it was calculated; what does not is carried out again
//! on the state as it is, and what has been carried out already never was.
//!
//! The engine's state is that of the newest checkpoint with the pieces since then on top, in that order. When
//! the next one comes they are taken back. It covers some of them, in an order that everybody works out
//! alike, and the rest goes on top again. Within a lane everything is there as soon as the lane has it;
//! what goes to another one arrives with the checkpoint.
//!
//! What concerns the whole network (who joins, the rules, punishments) a piece only asks for. It takes
//! effect with the checkpoint.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Instant;

use rayon::prelude::*;

use aevor_core::primitives::{Address, Amount, Hash256, LaneId, ObjectId, PublicKey};
use aevor_consensus::slashing::SlashingEvidence;
use aevor_core::transaction::{FailureReason, SignedTransaction, TransactionType};
use aevor_crypto::hash::Blake3Hasher;
use aevor_tee::enclave::Enclave;
use aevor_tee::registry::Environment;
use serde::{Deserialize, Serialize};

use super::along::{Calculated, Objects};
use super::approved::ON_ITS_WAY;
use super::calls::Calls;
use super::taking_up::Fresh;
use super::{ledger, parts_after, transactions_commitment, LaneBlock, LaneTxs, NodeEngine, SeenAs, StateDelta, Switches, VerifiedLane, BURN_ADDRESS, REPORTER_SHARE};
use crate::{NodeError, NodeResult};

pub(crate) type Hash = [u8; 32];

/// Where a lane belongs. The attestation binds it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaneHead {
    /// Its place in the chain of its validator, from 1.
    pub number: u64,
    /// The digest of the lane before; zero for the first.
    pub previous: Hash,
    /// The checkpoint it builds on: its height and its block. What goes from lane to lane, the
    /// time and the price are as they are there.
    pub base: u64,
    pub on: Hash,
    /// The chain's time in that checkpoint, in milliseconds, or that of its home's last piece if that is later
    /// (`29` §1.18). This is the time of the lane. It may be old, so it does not prove when the lane was made.
    pub time: u64,
    /// The price of a unit of gas in that checkpoint, before what a sender's own rules make of it. So it can be
    /// carried out again later without going back there.
    pub price: u64,
    /// The approved environment in which it was made. It takes up only what lies there.
    pub lane: LaneId,
    /// What its home had taken in of every other strand, as far as that checkpoint does not cover it: the newest
    /// piece of each, by validator, number and digest, sorted. What those name is among it (`29` §1.4a, U6, U7).
    pub names: Vec<(Hash, u64, Hash)>,
    /// The key of the enclave that made it.
    pub lane_key: Hash,
}

impl LaneHead {
    pub(super) fn hash(&self, network: &Hash256) -> Hash {
        let mut h = Blake3Hasher::new();
        h.update(b"aevor-lane-head");
        h.update(&network.0);
        h.update(&bincode::serialize(self).unwrap_or_default());
        h.finalize().0 .0
    }

    /// Up to which number it names the strand of `validator`; 0 if it names nothing of it.
    #[must_use]
    pub fn has_seen(&self, validator: &Hash) -> u64 {
        self.names.binary_search_by_key(validator, |(v, ..)| *v).map_or(0, |at| self.names[at].1)
    }
}

/// The hash of a lane's changes and its digest, once somebody asked. A copy works them out for
/// itself, so one that is changed never has those of another.
#[derive(Debug, Default)]
struct Fingerprint {
    hashes: std::sync::OnceLock<(Hash, Hash)>,
    /// See [`ChainLane::mentioned`].
    mentioned: std::sync::OnceLock<Vec<(Hash256, Option<Address>)>>,
    /// Where in it each signature is, by the version it uses. See [`ChainLane::signed_for`].
    signed: std::sync::OnceLock<HashMap<(Address, u64), usize>>,
    /// See [`ChainLane::touches`].
    touched: std::sync::OnceLock<std::collections::HashSet<Address>>,
}

impl Clone for Fingerprint {
    fn clone(&self) -> Self {
        Self::default()
    }
}

/// A lane as its validator sends it out.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChainLane {
    pub head: LaneHead,
    pub lane: LaneBlock,
    /// By the enclave. It signs each number once.
    pub signature: Vec<u8>,
    pub txs: LaneTxs,
    #[serde(skip)]
    known: Fingerprint,
}

impl ChainLane {
    #[must_use]
    pub fn producer(&self) -> Hash {
        self.lane.attestation.producer.0
    }

    #[must_use]
    pub fn digest(&self) -> Hash {
        self.fingerprint().1
    }

    /// The hash of its changes alone.
    #[must_use]
    pub fn delta_hash(&self) -> Hash {
        self.fingerprint().0
    }

    fn fingerprint(&self) -> &(Hash, Hash) {
        self.known.hashes.get_or_init(|| {
            let changes = self.lane.delta_hash();
            (changes, aevor_client::lane::lane_digest(self.lane.lane_id, &self.lane.attestation, &changes))
        })
    }

    /// What a user has signed in it for this version of its account.
    #[must_use]
    pub fn signed_for(&self, account: &Address, version: u64) -> Option<&SignedTransaction> {
        let signed = self.known.signed.get_or_init(|| {
            self.txs.all.iter().enumerate().map(|(at, tx)| ((tx.sender(), tx.transaction.nonce.0), at)).collect()
        });
        signed.get(&(*account, version)).and_then(|at| self.txs.all.get(*at))
    }

    /// Whether it changes anything about an account: what its user has signed, or money that comes in.
    fn touches(&self, account: &Address) -> bool {
        let touched = self.known.touched.get_or_init(|| {
            let d = &self.lane.delta;
            let changed = d.balances.iter().map(|(a, _)| a).chain(d.credits.iter().map(|(a, _)| a)).chain(d.nonces.iter().map(|(a, ..)| a));
            changed.chain(d.stakes.iter().map(|(a, _)| a)).chain(d.delegations.iter().map(|(a, _)| a)).chain(d.switches.accounts.iter().map(|(a, _)| a)).copied().collect()
        });
        touched.contains(account)
    }

    /// Whether anything in it could make a difference to `other`, if that had not seen it.
    pub(super) fn meets(&self, other: &ChainLane) -> bool {
        let governs = |tx: &SignedTransaction| tx.transaction.tx_type == TransactionType::Governance;
        let stake = !self.lane.delta.stakes.is_empty() || !self.lane.delta.delegations.is_empty();
        if other.txs.all.iter().any(|tx| self.touches(&tx.sender()) || stake && governs(tx)) {
            return true;
        }
        let d = &other.lane.delta;
        let mut writes = self.writes().peekable();
        if writes.peek().is_none() || d.seen.is_empty() {
            return false;
        }
        let used: std::collections::HashSet<&ObjectId> = d.seen.iter().map(|(id, _)| id).collect();
        writes.any(|id| used.contains(id))
    }

    /// The objects it changes.
    fn writes(&self) -> impl Iterator<Item = &ObjectId> {
        let d = &self.lane.delta;
        d.objects.iter().chain(&d.contract_code).map(|record| &record.metadata.id)
    }

    /// The transactions it says it ran, first those that succeeded, and who sent them; `None`
    /// for one it does not carry itself.
    #[must_use]
    pub fn mentioned(&self) -> &[(Hash256, Option<Address>)] {
        self.known.mentioned.get_or_init(|| {
            // Mostly they stand in the order in which it carries them.
            let mut carried = self.txs.all.iter();
            let told = || self.txs.included.iter().chain(self.txs.failed.iter().map(|(hash, _)| hash));
            let in_order: Option<Vec<_>> =
                told().map(|hash| carried.next().filter(|tx| tx.transaction.hash == *hash).map(|tx| (*hash, Some(tx.sender())))).collect();
            in_order.unwrap_or_else(|| {
                let senders: HashMap<Hash256, Address> = self.txs.all.iter().map(|tx| (tx.transaction.hash, tx.sender())).collect();
                told().map(|hash| (*hash, senders.get(hash).copied())).collect()
            })
        })
    }

    /// Whether the enclave and the validator signed it, for this network.
    #[must_use]
    pub fn is_signed(&self, network: &Hash256) -> bool {
        let a = &self.lane.attestation;
        a.position == self.head.hash(network)
            && a.prior_root == self.head.previous
            && self.lane.producer == a.producer
            && a.signed_by_producer()
            && Enclave::lane_is_signed(&self.head.lane_key, self.head.number, &self.digest(), &self.signature)
    }

    /// What proves that it was signed, without what it did.
    #[must_use]
    pub fn receipt(&self) -> LaneReceipt {
        LaneReceipt {
            head: self.head.clone(),
            lane_id: self.lane.lane_id,
            attestation: self.lane.attestation.clone(),
            delta_hash: self.delta_hash(),
            signature: self.signature.clone(),
        }
    }
}

/// See [`ChainLane::receipt`]. Two of them for one number convict a validator.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LaneReceipt {
    pub head: LaneHead,
    pub lane_id: u32,
    pub attestation: super::ExecutionAttestation,
    pub delta_hash: Hash,
    pub signature: Vec<u8>,
}

impl LaneReceipt {
    fn digest(&self) -> Hash {
        aevor_client::lane::lane_digest(self.lane_id, &self.attestation, &self.delta_hash)
    }

    fn is_signed(&self, network: &Hash256) -> bool {
        self.attestation.position == self.head.hash(network)
            && self.attestation.signed_by_producer()
            && Enclave::lane_is_signed(&self.head.lane_key, self.head.number, &self.digest(), &self.signature)
    }
}

/// A new enclave, as a checkpoint takes note of it.
#[derive(Clone, Debug)]
pub struct NewKey {
    pub validator: Hash,
    pub key: Hash,
    /// What it runs in and what it runs, as its evidence shows it.
    pub runs: Environment,
}

/// The newest piece of a strand.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tip {
    pub number: u64,
    pub digest: Hash,
    /// Its time. The next piece of that home has none before it (`29` §1.18).
    pub time: u64,
}

impl Tip {
    fn at(lane: &ChainLane) -> Self {
        Self { number: lane.head.number, digest: lane.digest(), time: lane.head.time }
    }
}

/// What a lane asks the whole network for. It takes effect with the checkpoint that covers it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Requests {
    /// Accounts that staked for themselves.
    pub joining: Vec<Address>,
    /// Who wants to be a validator, and how.
    pub(crate) offers: Vec<(Address, super::signed::Offer)>,
    /// What accounts say about the rules.
    pub governed: Vec<(Address, aevor_client::rules::Action)>,
    /// Who reports whom, with the proof.
    pub reports: Vec<(Address, Vec<u8>)>,
}

/// What came out of a piece where it did not stand and was carried out again.
#[derive(Clone, Debug, Default)]
pub struct Anew {
    pub delta: StateDelta,
    pub included: Vec<Hash256>,
    pub failed: Vec<(Hash256, FailureReason)>,
    pub events: Vec<(Hash256, u64, u64)>,
    pub fees: u128,
}

/// What came out of a piece where it lies: what it says itself, or what came out when it was carried out again.
#[derive(Clone, Copy)]
pub(super) struct CameOut<'a> {
    pub delta: &'a StateDelta,
    pub included: &'a [Hash256],
    pub failed: &'a [(Hash256, FailureReason)],
    pub events: &'a [(Hash256, u64, u64)],
    pub fees: u128,
}

impl<'a> CameOut<'a> {
    pub fn of(lane: &'a ChainLane, anew: Option<&'a Anew>) -> Self {
        match anew {
            Some(anew) => Self { delta: &anew.delta, included: &anew.included, failed: &anew.failed, events: &anew.events, fees: anew.fees },
            None => Self {
                delta: &lane.lane.delta,
                included: &lane.txs.included,
                failed: &lane.txs.failed,
                events: &lane.txs.events,
                fees: lane.lane.attestation.settled_fees,
            },
        }
    }
}

/// What is on its way from one lane to another. It arrives with the checkpoint that weaves in the piece in which it
/// set out.
#[derive(Clone, Debug, Default)]
struct OnItsWay {
    credits: Vec<(Address, u128)>,
    switches: Switches,
}

/// The pieces applied since the newest checkpoint.
#[derive(Clone, Debug, Default)]
pub(crate) struct LaneState {
    /// The newest of each validator: number and digest.
    tips: BTreeMap<Hash, Tip>,
    /// What set out in them, in the order in which they lie.
    on_its_way: Vec<Arc<OnItsWay>>,
}

/// The state on top of the newest checkpoint.
pub(crate) struct Ahead {
    pub start: ledger::Start,
    /// In the order in which they lie.
    pub lanes: Vec<Arc<ChainLane>>,
    /// Objects as the checkpoint has them, where pieces have changed them since.
    pub replaced: Objects,
    /// What came out of those that did not stand where they lie, by digest.
    pub anew: HashMap<Hash, Arc<Anew>>,
    /// Money that has come in with them, by account (U9). Noted only where there is a margin.
    pub(super) fresh: HashMap<Address, Vec<Fresh>>,
    /// Which of them have taken an object from the state, by validator and number.
    read: HashMap<ObjectId, Vec<(Hash, u64)>>,
    /// Accounts that nobody had before, and the lane in which the first money for them came.
    founded: HashMap<Address, LaneId>,
    /// Something came that belongs before one of them, and what it does is not the same in any order. They are to be laid
    /// anew before anybody goes by them.
    in_disorder: bool,
}

impl std::fmt::Debug for Ahead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ahead").field("lanes", &self.lanes.len()).finish_non_exhaustive()
    }
}

impl Ahead {
    /// Whether all of them lie in the one order, and each as it was calculated.
    pub fn lies_as_calculated(&self) -> bool {
        !self.in_disorder && self.anew.is_empty()
    }

    fn new(start: ledger::Start) -> Self {
        Self {
            start,
            lanes: Vec::new(),
            replaced: Objects::new(),
            anew: HashMap::new(),
            fresh: HashMap::new(),
            read: HashMap::new(),
            founded: HashMap::new(),
            in_disorder: false,
        }
    }
}

/// Why a lane cannot be applied.
#[derive(Debug)]
pub enum LaneTrouble {
    /// It needs this lane of this validator first.
    Needs(Hash, u64),
    /// It is applied or covered already, or belongs to a chain that has ended.
    Old,
    /// What it says of itself does not hold, or does not hold here.
    Wrong(NodeError),
    /// It is false: on the very state it names, this node's own calculation gives something else.
    /// Nobody's word changes that.
    False(NodeError),
    /// This node cannot tell yet: the lane names a bookmark that is not here, or was too long ago, and on the present
    /// checkpoint its result does not come out.
    Elsewhere(NodeError),
    /// It comes from an enclave whose key is not known here, or not yet: a checkpoint takes it in first.
    Key(NodeError),
}

impl From<NodeError> for LaneTrouble {
    fn from(error: NodeError) -> Self {
        Self::Wrong(error)
    }
}

pub(super) fn wrong(lane: &ChainLane, reason: &str) -> NodeError {
    NodeError::SubsystemCrash {
        subsystem: "lanes".to_string(),
        reason: format!("lane {} of {}: {reason}", lane.head.number, hex::encode(&lane.producer()[..4])),
    }
}

pub(super) fn account_of(key: &Hash) -> Address {
    PublicKey(*key).to_address()
}

/// What stands in the preview for the random value of a checkpoint that is not there yet (`35` A49, 5). Where
/// nobody is head to head, the preview shows what will come out.
pub const IN_THE_PREVIEW: Hash = [0; 32];

/// The value that picks who goes first of two that had not seen each other, in the checkpoint on the block
/// `before` that names `lanes`. Nobody can choose it who does not establish the checkpoint. (☐ With R-142 it is a random
/// value that nobody knows beforehand, whoever establishes it too: `29` §1.7a. The fingerprint stands for it until
/// then, and where fewer than half are there.)
#[must_use]
pub fn picks_by(before: &Hash256, lanes: &Hash256) -> Hash {
    let mut h = Blake3Hasher::new();
    h.update(b"aevor-the-one-order");
    h.update(&before.0);
    h.update(&lanes.0);
    h.finalize().0 .0
}

/// The number by which a piece goes before or after another that it has not seen.
fn place_in_order(value: &Hash, lane: &ChainLane) -> Hash {
    let mut h = Blake3Hasher::new();
    h.update(value);
    h.update(&lane.producer());
    h.update(&lane.head.number.to_le_bytes());
    h.finalize().0 .0
}

/// Note the money that came in with a piece. What somebody has paid is settled after some time; what comes from
/// anything else, such as fees, with the checkpoint (U9).
fn note_fresh(fresh: &mut HashMap<Address, Vec<Fresh>>, lane: &ChainLane, out: CameOut<'_>, came: Instant, is_own: bool) {
    let own = is_own.then(|| lane.digest());
    let mut paid: HashMap<Address, u128> = HashMap::new();
    let included: std::collections::HashSet<&Hash256> = out.included.iter().collect();
    for tx in lane.txs.all.iter().filter(|tx| tx.transaction.tx_type == TransactionType::Transfer && included.contains(&tx.hash())) {
        let Ok(to) = <[u8; 32]>::try_from(tx.transaction.payload.as_slice()) else { continue };
        let (to, amount) = (Address(to), tx.transaction.value.0);
        *paid.entry(to).or_default() += amount;
        fresh.entry(to).or_default().push(Fresh { amount, from: Some((tx.sender(), tx.transaction.nonce.0)), own, came });
    }
    let mut all: HashMap<Address, u128> = HashMap::new();
    out.delta.credits.iter().for_each(|(account, amount)| *all.entry(*account).or_default() += amount);
    for (account, amount) in all {
        let rest = amount.saturating_sub(paid.get(&account).copied().unwrap_or(0));
        if rest > 0 {
            fresh.entry(account).or_default().push(Fresh { amount: rest, from: None, own, came });
        }
    }
}

/// Whether a transaction's hash, which its sender signed, belongs to what it says.
fn is_as_signed(tx: &SignedTransaction) -> bool {
    let mut hasher = aevor_crypto::hash::Blake3Hasher::new();
    hasher.update(&tx.transaction.signing_bytes());
    hasher.finalize().0 == tx.transaction.hash
}

impl NodeEngine {
    /// The newest lane of this validator that is applied here.
    #[must_use]
    pub fn lane_tip(&self, producer: &Hash) -> (u64, Hash) {
        let tip = self.newest_of(producer);
        (tip.number, tip.digest)
    }

    fn newest_of(&self, producer: &Hash) -> Tip {
        let tip = self.lane_state.tips.get(producer).or_else(|| self.chain.lane_tips.get(producer));
        tip.copied().unwrap_or_default()
    }

    /// The time that holds in the next piece of this home on the state as it is: that of the checkpoint, and never before
    /// the time of its last piece (`29` §1.18).
    pub(super) fn time_for(&self, producer: &Hash) -> u64 {
        self.chain.time.max(self.newest_of(producer).time)
    }

    /// The newest lane of this validator that a checkpoint covers.
    #[must_use]
    pub fn covered_tip(&self, producer: &Hash) -> (u64, Hash) {
        self.chain.lane_tips.get(producer).map(|tip| (tip.number, tip.digest)).unwrap_or_default()
    }

    /// The environment of the enclave whose lanes the network accepts from this validator.
    #[must_use]
    pub fn accepted_environment(&self, producer: &Hash) -> Option<Hash> {
        self.chain.environments.get(&self.accepted_lane_key(producer)?).copied()
    }

    #[cfg(test)]
    pub(crate) fn set_environment(&mut self, key: Hash, environment: Hash) {
        self.chain.environments.insert(key, environment);
    }

    /// The environment that evidence shows: which TEE, which code, which version. `None` if the
    /// evidence is not genuine.
    #[must_use]
    pub fn environment_in(&self, evidence: &aevor_tee::evidence::AttestationEvidence) -> Option<Hash> {
        self.runs_in(evidence).map(|runs| runs.id())
    }

    /// As [`Self::environment_in`], with what it is.
    #[must_use]
    pub fn runs_in(&self, evidence: &aevor_tee::evidence::AttestationEvidence) -> Option<Environment> {
        evidence.verify(&self.chain.trust_roots).ok().map(|enclave| enclave.runs())
    }

    /// Whether what an enclave runs in and what it runs is approved now, by its key (`29` §1.7b, E4, E5). One that the state does
    /// not know yet was held against what is approved when it said its key.
    #[must_use]
    pub fn enclave_counts(&self, key: &Hash) -> bool {
        let runs = self.chain.environments.get(key).and_then(|environment| self.chain.runs.get(environment));
        runs.is_none_or(|runs| self.chain.approves(runs))
    }

    /// The enclave key this validator's lanes must come from, if the network knows one.
    #[must_use]
    pub fn accepted_lane_key(&self, producer: &Hash) -> Option<Hash> {
        self.chain.lane_keys.get(producer).map(|(key, _)| *key)
    }

    /// Whether the network has accepted this enclave of that validator, or is about to.
    #[must_use]
    pub fn knows_lane_key(&self, producer: &Hash, enclave: &Hash) -> bool {
        self.chain.lane_keys.get(producer).is_some_and(|(key, next)| key == enclave || next.as_ref() == Some(enclave))
    }

    /// Whether this validator's enclave key is being replaced: no more lanes of the old one
    /// are approved.
    #[must_use]
    pub fn lane_key_is_closing(&self, producer: &Hash) -> bool {
        self.chain.lane_keys.get(producer).is_some_and(|(_, next)| next.is_some())
    }

    /// The number of this validator's next lane, and the digest of the one before.
    pub(super) fn next_place(&self, producer: &Hash) -> (u64, Hash) {
        let (number, digest) = self.lane_tip(producer);
        (number + 1, digest)
    }

    /// Lanes applied since the newest checkpoint, in the order in which they were.
    #[must_use]
    pub fn lanes_ahead(&self) -> &[Arc<ChainLane>] {
        self.ahead.as_ref().map_or(&[], |ahead| &ahead.lanes)
    }

    /// The root of the newest checkpoint's state, without the lanes on top of it.
    #[must_use]
    pub fn checkpoint_root(&self) -> Hash256 {
        self.ahead.as_ref().map_or_else(|| self.state_root().0, |ahead| ahead.start.root())
    }

    /// Make this validator's next lane out of `txs`, and have the enclave sign it. It is not
    /// applied yet.
    ///
    /// # Errors
    /// The programs cannot be run, the registered TEE makes no report, or the enclave has
    /// signed this number already.
    pub fn make_lane(&mut self, enclave: &mut Enclave, lane_id: u32, txs: Vec<SignedTransaction>) -> NodeResult<ChainLane> {
        let made = self.make_lane_of(enclave, lane_id, txs, false)?;
        made.ok_or_else(|| NodeError::SubsystemCrash { subsystem: "lanes".to_string(), reason: "there is nothing in it".to_string() })
    }

    /// As [`Self::make_lane`], with what waits here. The same accepted code checked the
    /// signature of each when it came in, and only that code can put anything on the waiting
    /// list, so they are not checked a second time. The list belongs inside the TEE like the
    /// lane key does. `None` if there is nothing to do.
    ///
    /// # Errors
    /// As [`Self::make_lane`]. What waited waits again then.
    pub fn make_lane_of_waiting(&mut self, enclave: &mut Enclave, lane_id: u32) -> NodeResult<Option<ChainLane>> {
        self.lay_in_order()?;
        let txs = self.drain_mempool();
        if txs.is_empty() {
            return Ok(None);
        }
        match self.make_lane_of(enclave, lane_id, txs.clone(), true) {
            Ok(lane) => {
                // What needs something first that has not come yet goes on waiting.
                let not_yet: BTreeSet<Hash256> = std::mem::take(&mut self.not_yet).into_iter().collect();
                txs.into_iter().filter(|tx| not_yet.contains(&tx.hash())).for_each(|tx| self.put_back(tx));
                Ok(lane)
            }
            Err(error) => {
                txs.into_iter().for_each(|tx| self.put_back(tx));
                Err(error)
            }
        }
    }

    /// `waited`: they come from the waiting list. Then a piece in which nothing is carried out is none, and its number
    /// is still free: the enclave signs each only once.
    fn make_lane_of(&mut self, enclave: &mut Enclave, lane_id: u32, txs: Vec<SignedTransaction>, waited: bool) -> NodeResult<Option<ChainLane>> {
        let trouble = |reason: &str| NodeError::SubsystemCrash { subsystem: "attestation".to_string(), reason: reason.to_string() };
        let me = self.attestation_key.public_key_bytes();
        if self.accepted_lane_key(&me).is_some_and(|key| key != enclave.lane_key()) {
            return Err(trouble("the network does not know this enclave's key yet"));
        }
        let lane = self.own_lane();
        if lane == LaneId::LIMBO {
            return Err(trouble("the environment of this validator is not approved, so nothing it makes would count"));
        }
        self.lay_in_order()?;
        let (number, previous) = self.lane_tip(&me);
        let mut head = LaneHead {
            number: number + 1,
            previous,
            base: self.chain.height,
            on: self.newest_block().0,
            time: self.time_for(&me),
            price: self.current_base_fee(),
            lane,
            names: self.lane_state.tips.iter().filter(|(who, _)| **who != me).map(|(who, tip)| (*who, tip.number, tip.digest)).collect(),
            lane_key: enclave.lane_key(),
        };
        head.names.sort_unstable();
        let kept = txs.clone();
        let (lane, txs) = self.on_trial(|engine| {
            let produced = engine.carry_out(&head, me, txs, waited, false);
            let (attestation, delta) = produced?;
            let lane = LaneBlock { lane_id, producer: attestation.producer, attestation, delta };
            let txs = LaneTxs {
                all: kept,
                included: std::mem::take(&mut engine.last_included),
                failed: std::mem::take(&mut engine.last_failed),
                events: std::mem::take(&mut engine.last_events),
            };
            Ok::<_, NodeError>((lane, txs))
        })?;
        if waited && txs.included.is_empty() && txs.failed.is_empty() && lane.delta.calls.waits.is_empty() {
            return Ok(None);
        }
        let signature = enclave.sign_lane(head.number, &lane.digest()).map_err(|e| trouble(&e.to_string()))?;
        let lane = ChainLane { head, lane, signature, txs, known: Fingerprint::default() };
        self.made(&lane);
        Ok(Some(lane))
    }

    /// Carry out `txs` on the state as it is, as the piece with this head does it: by its time, its price and its
    /// lane, and for `maker`. Only on trial. `along`: only to see what comes out; no evidence is made.
    pub(super) fn carry_out(
        &mut self,
        head: &LaneHead,
        maker: Hash,
        txs: Vec<SignedTransaction>,
        checked: bool,
        along: bool,
    ) -> NodeResult<(super::ExecutionAttestation, StateDelta)> {
        let at = head.hash(&self.chain.genesis);
        self.making = Some(Making { previous: head.previous, at, lane: head.lane, checked, reports: Vec::new() });
        // What programs only look at, they see as the checkpoint has it on which this lies (`29` §1.3a): a moment old
        // perhaps, but the same for everybody.
        let before = self.replaced_objects.as_ref().or_else(|| self.ahead.as_ref().map(|ahead| &ahead.replaced));
        let place = self.place_for(txs.iter(), before);
        self.executor.run_in(place);
        (self.chain.height, self.chain.time) = (head.base, head.time);
        if self.current_base_fee() != head.price {
            self.chain.base_fee = Some(head.price);
        }
        self.running_lane_of = along.then(|| account_of(&maker));
        self.building_at = at;
        self.governed.clear();
        let produced = self.produce_attested_batch(txs);
        (self.making, self.running_lane_of, self.building_at) = (None, None, [0; 32]);
        produced.map(|(_, attestation, delta)| (attestation, delta))
    }

    /// Whether a lane holds in itself: signatures, and that it is what its attestation says.
    /// Whether the evidence is genuine the validators of its platform say.
    ///
    /// # Errors
    /// It does not.
    pub fn check_lane_alone(&self, lane: &ChainLane) -> NodeResult<()> {
        let (a, d) = (&lane.lane.attestation, &lane.lane.delta);
        if !lane.is_signed(&self.chain.genesis) {
            return Err(wrong(lane, "is not signed by its validator and enclave for this network"));
        }
        // Every place goes by the rules of its time (`29` §1.7b, E6).
        if !self.rules_for(lane).unwrap_or(&self.chain).takes_evidence_from(a) {
            return Err(wrong(lane, "its TEE is not the one its validator registered, or not accepted here"));
        }
        let bound = StateDelta::balance_commitment(&d.balances, &d.credits, &d.calls, &d.switches, &d.requests) == a.balance_commitment
            && StateDelta::stake_commitment(&d.stakes) == a.stake_commitment
            && StateDelta::delegation_commitment(&d.delegations) == a.delegation_commitment
            && StateDelta::nonce_commitment(&d.nonces) == a.nonce_commitment
            && StateDelta::contract_code_commitment(&d.contract_code) == a.contract_code_commitment
            && StateDelta::read_commitment(&d.seen, &d.looked_at) == a.read_commitment
            && StateDelta::unbonding_commitment(&d.unbondings, &d.unbonding_cuts) == a.unbonding_commitment
            && transactions_commitment(&lane.txs.included, &lane.txs.failed, &lane.txs.events) == a.tx_commitment
            && d.changed_root() == a.new_root;
        if !bound {
            return Err(wrong(lane, "its changes are not the ones it attests"));
        }
        if a.settled_fees > 0 && !d.credits.contains(&(account_of(&lane.producer()), a.settled_fees)) {
            return Err(wrong(lane, "its fees do not go to its producer"));
        }
        if !d.unbonding_cuts.is_empty() || !d.calls.ended.is_empty() {
            return Err(wrong(lane, "only a checkpoint punishes, and lets calls run that have waited"));
        }
        if a.issuance != 0 {
            return Err(wrong(lane, "nobody makes money"));
        }
        let (me, names) = (lane.producer(), &lane.head.names);
        if !names.is_sorted_by(|(a, ..), (b, ..)| a < b) || names.iter().any(|(who, number, _)| *who == me || *number == 0) {
            return Err(wrong(lane, "what it names of other strands is not in order"));
        }
        if lane.txs.all.iter().any(|tx| tx.transaction.chain_id != self.chain_id) {
            return Err(wrong(lane, "it carries another network's transaction"));
        }
        // Worked out here, where lanes are checked side by side.
        if !lane.mentioned().iter().all(|(_, sender)| sender.is_some()) {
            return Err(wrong(lane, "mentions transactions it does not carry"));
        }
        // Everybody shows its transactions as they are here, and a call runs as it is here.
        let waits = d.calls.waits.iter().map(|(_, call)| &call.tx);
        if !lane.txs.all.par_iter().with_min_len(64).chain(waits.par_bridge()).all(is_as_signed) {
            return Err(wrong(lane, "a transaction in it is not what its sender signed"));
        }
        Ok(())
    }

    /// Take in a piece on top of the newest checkpoint, and put everything here in order. Its evidence must have been
    /// accepted.
    ///
    /// # Errors
    /// It needs another first, is old, or false. Nothing of it stays then.
    pub fn add_lane(&mut self, lane: &Arc<ChainLane>) -> Result<(), LaneTrouble> {
        self.take_in(lane, false)?;
        self.lay_in_order()?;
        Ok(())
    }

    /// As [`Self::add_lane`], for one of several. After the last of them comes [`Self::lay_in_order`]; until then
    /// what is here may not be in the one order. `vouched`: whoever calculates it cannot be this node, and others
    /// have done it.
    ///
    /// # Errors
    /// As there.
    pub fn take_in(&mut self, lane: &Arc<ChainLane>, vouched: bool) -> Result<(), LaneTrouble> {
        self.fits(lane)?;
        // Its own it has calculated when it made them.
        let own = lane.producer() == self.attestation_key.public_key_bytes() && self.is_on_path(lane.head.base, &lane.head.on);
        if !own {
            match self.calculate(lane, &[]) {
                Calculated::Same => {}
                Calculated::Different(error) => return Err(LaneTrouble::False(error)),
                Calculated::NotYet(_) | Calculated::CannotTell(_) if vouched => {}
                Calculated::NotYet(error) | Calculated::CannotTell(error) => return Err(LaneTrouble::Elsewhere(error)),
            }
        }
        if self.ahead.is_none() {
            let start = self.begin();
            self.ahead = Some(Ahead::new(start));
        }
        self.put_on_top(lane)?;
        Ok(())
    }

    /// Where a piece belongs before others that are here, and it makes a difference, nothing is laid now:
    /// [`Self::lay_in_order`] does it for all of them.
    fn put_on_top(&mut self, lane: &Arc<ChainLane>) -> NodeResult<()> {
        let digest = lane.digest();
        let Some(ahead) = &self.ahead else { return Ok(()) };
        let on_top = !ahead.in_disorder && {
            let as_it_is = ahead.anew.is_empty() && !self.somebody_would_have_seen_it(ahead, lane) && self.stands(lane)?;
            as_it_is || self.comes_last(ahead, lane)
        };
        self.came.entry(digest).or_insert_with(Instant::now);
        if on_top {
            self.lay_on_top(lane)?;
            self.are_used_now(lane);
        } else if let Some(ahead) = &mut self.ahead {
            ahead.in_disorder = true;
            ahead.lanes.push(lane.clone());
            self.lane_state.tips.insert(lane.producer(), Tip::at(lane));
        }
        Ok(())
    }

    /// Whether what `lane` does would have made a difference to one of those here that it does not name, if it had been
    /// there first. (That none of them has made a difference to it shows whether it stands.)
    fn somebody_would_have_seen_it(&self, ahead: &Ahead, lane: &ChainLane) -> bool {
        let beside = |(who, number): &(Hash, u64)| *who != lane.producer() && *number > lane.head.has_seen(who);
        let read = !ahead.read.is_empty() && lane.writes().any(|id| ahead.read.get(id).is_some_and(|by| by.iter().any(beside)));
        read || lane.lane.delta.credits.iter().any(|(account, _)| ahead.founded.get(account).is_some_and(|first| *first != lane.head.lane))
    }

    /// Whether `lane` is the last one in the one order, with all that are here.
    fn comes_last(&self, ahead: &Ahead, lane: &Arc<ChainLane>) -> bool {
        let all: Vec<_> = ahead.lanes.iter().chain([lane]).cloned().collect();
        self.in_order(&all, &IN_THE_PREVIEW).is_some_and(|order| order.last().is_some_and(|last| Arc::ptr_eq(last, lane)))
    }

    /// Lay everything that is here since the newest checkpoint in the one order. Where nothing came that makes a
    /// difference, there is nothing to do.
    ///
    /// # Errors
    /// The store fails.
    pub fn lay_in_order(&mut self) -> NodeResult<()> {
        if !self.ahead.as_ref().is_some_and(|ahead| ahead.in_disorder) {
            return Ok(());
        }
        let Some(ahead) = self.ahead.take() else { return Ok(()) };
        self.take_back(ahead.start);
        let ordered = self.in_order(&ahead.lanes, &IN_THE_PREVIEW).ok_or_else(|| NodeError::SubsystemCrash {
            subsystem: "lanes".to_string(),
            reason: "something is here that needs what is not".to_string(),
        })?;
        let start = self.begin();
        self.ahead = Some(Ahead::new(start));
        for lane in &ordered {
            if let Err(error) = self.lay_on_top(lane) {
                self.back_to_checkpoint();
                return Err(error);
            }
        }
        ordered.iter().for_each(|lane| self.are_used_now(lane));
        Ok(())
    }

    /// Lay a piece on top of those that are here, and note what the next ones have to know of it.
    fn lay_on_top(&mut self, lane: &Arc<ChainLane>) -> NodeResult<()> {
        let Some(mut ahead) = self.ahead.take() else { return Ok(()) };
        let several = self.chain.lanes.approved().count() > 1;
        let new = |engine: &Self| -> Vec<Address> {
            let credited = lane.lane.delta.credits.iter().map(|(account, _)| *account);
            if several { credited.filter(|account| engine.ledger.is_new(account)).collect() } else { Vec::new() }
        };
        let founded = new(self);
        self.replaced_objects = Some(std::mem::take(&mut ahead.replaced));
        let laid = self.as_one(|engine| engine.lay(lane));
        ahead.replaced = self.replaced_objects.take().unwrap_or_default();
        match laid {
            Ok(anew) => {
                let (digest, producer) = (lane.digest(), lane.producer());
                let out = CameOut::of(lane, anew.as_deref());
                for (id, _) in &out.delta.seen {
                    ahead.read.entry(*id).or_default().push((producer, lane.head.number));
                }
                ahead.founded.extend(founded.into_iter().map(|account| (account, lane.head.lane)));
                if !self.margin.is_zero() {
                    let came = self.came.get(&digest).copied().unwrap_or_else(Instant::now);
                    note_fresh(&mut ahead.fresh, lane, out, came, producer == self.attestation_key.public_key_bytes());
                }
                ahead.anew.extend(anew.map(|anew| (digest, anew)));
                ahead.lanes.push(lane.clone());
                self.ahead = Some(ahead);
                Ok(())
            }
            Err(error) => {
                self.ahead = Some(ahead);
                Err(error)
            }
        }
    }

    /// Go back to the newest checkpoint, and say which lanes were on top of it.
    pub fn back_to_checkpoint(&mut self) -> Vec<Arc<ChainLane>> {
        let Some(ahead) = self.ahead.take() else { return Vec::new() };
        self.take_back(ahead.start);
        ahead.lanes
    }

    /// Whether it is the turn of this lane.
    fn fits(&self, lane: &ChainLane) -> Result<(), LaneTrouble> {
        let (producer, head) = (lane.producer(), &lane.head);
        let (number, digest) = self.lane_tip(&producer);
        if head.number <= number {
            return Err(LaneTrouble::Old);
        }
        if head.number > number + 1 {
            return Err(LaneTrouble::Needs(producer, number + 1));
        }
        if head.previous != digest {
            return Err(wrong(lane, "does not follow the one before").into());
        }
        // It names a checkpoint that is not here yet, or one that its home had for itself while it did not hear the
        // others. How old it is does not matter (`29` §1.8a): calculating it tells whether it holds.
        if head.base > self.chain.height && !self.has_calculated(lane) {
            return Err(LaneTrouble::Elsewhere(wrong(lane, "names a checkpoint that is not here yet")));
        }
        // What its home had taken in of the others has to be here too.
        for (other, up_to, _) in &head.names {
            let (here, _) = self.lane_tip(other);
            if here < *up_to {
                return Err(LaneTrouble::Needs(*other, here + 1));
            }
        }
        if self.accepted_lane_key(&producer).is_some_and(|key| key != head.lane_key) {
            // Another enclave can have taken its place while somebody was not heard. What this one had
            // shared there stands (`29` §1.8, rule 7, §1.8f), if this node has calculated it on the very
            // checkpoint it names, where that enclave was accepted. Here, where it has been replaced, it signs
            // nothing more: nobody runs two at once.
            if self.is_on_path(head.base, &head.on) || self.is_out_of_reach((head.base, head.on)) {
                return Err(LaneTrouble::Key(wrong(lane, "comes from an enclave the network does not know")));
            }
            if !self.has_calculated(lane) {
                return Err(LaneTrouble::Elsewhere(wrong(lane, "names a checkpoint that this node does not have yet")));
            }
        }
        Ok(())
    }

    /// Whether everything a piece has used is still as it was when it used it: the versions are the next ones of
    /// their accounts, every object it took is the same, nothing is overdrawn, and nothing is away. Then what
    /// came out of it comes out here too (`35` A49).
    fn stands(&self, lane: &ChainLane) -> NodeResult<bool> {
        let d = &lane.lane.delta;
        let covers = |table: &ledger::Table<Amount>, changes: &[(Address, i128)]| {
            let holds = |(account, change): &(Address, i128)| table.get(account).map_or(0, |amount| amount.0).checked_add_signed(*change).is_some();
            changes.par_iter().with_min_len(512).all(holds)
        };
        let money = self.are_next(&d.nonces) && covers(&self.ledger.balances, &d.balances) && covers(&self.ledger.stakes, &d.stakes);
        let backing = |(account, changes): &super::Delegated| parts_after(&self.delegations_of(*account), changes).is_some();
        // Nor has a lane been taken off meanwhile into which something was to go.
        let targets = d.switches.accounts.iter().map(|(_, to)| to).chain(d.switches.objects.iter().map(|(_, to)| to));
        let there = targets.into_iter().all(|to| self.chain.lanes.is_approved(*to));
        if !money || !there || !d.delegations.iter().all(backing) || !self.still_have_to_wait(&d.calls) {
            return Ok(false);
        }
        let nothing_away = self.ledger.lent.is_empty() || d.seen.iter().all(|(id, _)| !self.is_away_now(id));
        let as_it_was = |(id, seen): &(ObjectId, SeenAs)| {
            if !self.sharding.owns_object(id) {
                return Ok(true);
            }
            let now = self.executor.object(id).map_err(|e| NodeError::SubsystemCrash { subsystem: "storage".to_string(), reason: e.to_string() })?;
            Ok(SeenAs::of(now.as_ref()) == *seen)
        };
        let same = d.seen.par_iter().with_min_len(64).map(as_it_was).try_reduce(|| true, |a, b| Ok(a && b));
        Ok(nothing_away && same?)
    }

    /// Lay a piece on the state as it is: as it was calculated if it stands there. Otherwise what was signed in it is
    /// carried out again here, in the same way: what has been carried out already, or uses a version that is used up,
    /// never was. Everybody does the same and gets the same. Returns what came out if it was done again.
    pub(super) fn lay(&mut self, lane: &ChainLane) -> NodeResult<Option<Arc<Anew>>> {
        let anew = if !self.counts(lane) {
            Some(Arc::default())
        } else if self.stands(lane)? {
            None
        } else {
            Some(Arc::new(self.do_again(lane)?))
        };
        let on_its_way = self.put_in(lane, CameOut::of(lane, anew.as_deref()))?;
        self.lane_state.on_its_way.push(Arc::new(on_its_way));
        self.lane_state.tips.insert(lane.producer(), Tip::at(lane));
        Ok(anew)
    }

    /// Whether the environment in which a piece was made is still approved, on the state as it is (`29` §1.7b, E4, E9).
    /// If it has been taken off meanwhile, nothing in the piece is carried out: its users sign again, or another home of
    /// the lane takes it up. The piece keeps its place in its strand, so that whoever had taken it in goes on.
    fn counts(&self, lane: &ChainLane) -> bool {
        let same_code = || self.rules_for(lane).is_some_and(|there| there.accepts_the_same_code_as(&self.chain));
        self.chain.lanes.is_approved(lane.head.lane) && (same_code() || self.check_evidence(&lane.lane).is_ok())
    }

    /// The settings of the checkpoint on which a piece builds, if this node has them still.
    pub(super) fn rules_for(&self, lane: &ChainLane) -> Option<&ledger::ChainState> {
        if (lane.head.base, lane.head.on) == (self.chain.height, self.newest_block().0) {
            return Some(&self.chain);
        }
        self.settings_then(lane.head.base, &lane.head.on)
    }

    fn do_again(&mut self, lane: &ChainLane) -> NodeResult<Anew> {
        // Whoever has calculated it has checked the signatures in it.
        let checked = self.has_calculated(lane);
        self.on_trial(|engine| {
            let (attested, delta) = engine.carry_out(&lane.head, lane.producer(), lane.txs.all.clone(), checked, true)?;
            Ok(Anew {
                delta,
                included: std::mem::take(&mut engine.last_included),
                failed: std::mem::take(&mut engine.last_failed),
                events: std::mem::take(&mut engine.last_events),
                fees: attested.settled_fees,
            })
        })
    }

    /// Put in what came out of a piece. What goes to another lane is on its way until the checkpoint that weaves the
    /// piece in.
    fn put_in(&mut self, lane: &ChainLane, out: CameOut<'_>) -> NodeResult<OnItsWay> {
        let d = out.delta;
        let of = |table: &ledger::Table<Amount>, account: &Address| table.get(account).map_or(0, |amount| amount.0);
        let money = d.conservation_report(|account| of(&self.ledger.balances, account), |account| of(&self.ledger.stakes, account), out.fees, 0);
        if !money.holds() {
            return Err(wrong(lane, &format!("does not add up: {money}")));
        }
        self.apply_owned_delta(&d.objects, &d.balances, &d.stakes, &d.delegations, &d.nonces, &d.contract_code)?;
        self.apply_unbondings(&d.unbondings, &d.unbonding_cuts);
        self.apply_calls(&d.calls);
        for (account, _) in &d.switches.accounts {
            self.ledger.put_in_lane(*account, ON_ITS_WAY);
        }
        let credits = self.receive(lane.head.lane, &d.credits);
        Ok(OnItsWay { credits, switches: d.switches.clone() })
    }

    /// Money that comes in from a piece made in `lane`. In the same lane it is there at once; what is for another one is
    /// returned. The money of somebody who never had any is locked where it came in.
    fn receive(&mut self, lane: LaneId, credits: &[(Address, u128)]) -> Vec<(Address, u128)> {
        if lane == LaneId::FIRST && self.ledger.lanes.is_empty() {
            self.ledger.credit_many(credits);
            return Vec::new();
        }
        let mut here = Vec::with_capacity(credits.len());
        let mut elsewhere = Vec::new();
        for (account, amount) in credits {
            if self.ledger.is_new(account) {
                self.ledger.put_in_lane(*account, lane);
            }
            let list = if self.lane_of(account) == lane { &mut here } else { &mut elsewhere };
            list.push((*account, *amount));
        }
        self.ledger.credit_many(&here);
        elsewhere
    }

    /// What was on its way is there now (`29` §1.5, step 4). Money is only added, wherever it lies.
    fn arrive(&mut self, what: &OnItsWay) -> NodeResult<()> {
        self.ledger.credit_many(&what.credits);
        for (account, to) in &what.switches.accounts {
            self.ledger.put_in_lane(*account, *to);
        }
        let failed = |e: aevor_execution::ExecutionError| NodeError::SubsystemCrash { subsystem: "storage".to_string(), reason: e.to_string() };
        let mut there = Vec::with_capacity(what.switches.objects.len());
        for (id, to) in &what.switches.objects {
            let thing = self.executor.object(id).map_err(failed)?;
            there.extend(thing.map(|thing| thing.changed(|thing| thing.metadata.lane = *to)));
        }
        self.apply_objects(&there.iter().collect::<Vec<_>>())
    }

    /// Money on its way from one lane to another.
    #[cfg(test)]
    pub(crate) fn money_on_its_way(&self) -> u128 {
        self.lane_state.on_its_way.iter().flat_map(|what| &what.credits).map(|(_, amount)| *amount).sum()
    }

    /// The one order (`35` A49): what a piece names comes before it, and of all whose turn it could be, the one with
    /// the lowest number from `value` goes first. The same pieces and the same value give the same order, however
    /// they came. `None` if one is missing that another needs.
    ///
    /// Whoever puts more pieces in after it changes nothing in the order of those before.
    #[must_use]
    pub fn in_order(&self, lanes: &[Arc<ChainLane>], value: &Hash) -> Option<Vec<Arc<ChainLane>>> {
        let mut strands: BTreeMap<Hash, Vec<&Arc<ChainLane>>> = BTreeMap::new();
        for lane in lanes {
            strands.entry(lane.producer()).or_default().push(lane);
        }
        for strand in strands.values_mut() {
            strand.sort_by_key(|lane| std::cmp::Reverse(lane.head.number));
        }
        let mut placed: HashMap<Hash, u64> = HashMap::new();
        // Whose turn it could be, by its number; and who waits for which number of which strand.
        let mut free: BTreeMap<(Hash, Hash), ()> = BTreeMap::new();
        let mut waits: HashMap<Hash, Vec<(u64, Hash)>> = HashMap::new();
        let mut look: Vec<Hash> = strands.keys().copied().collect();
        let mut order = Vec::with_capacity(lanes.len());
        loop {
            while let Some(who) = look.pop() {
                let Some(lane) = strands.get(&who).and_then(|strand| strand.last()) else { continue };
                let up_to = |other: &Hash| placed.get(other).copied().unwrap_or_else(|| self.covered_tip(other).0);
                if lane.head.number != up_to(&who) + 1 {
                    return None;
                }
                match lane.head.names.iter().find(|(other, number, _)| up_to(other) < *number) {
                    Some((other, number, _)) => waits.entry(*other).or_default().push((*number, who)),
                    None => drop(free.insert((place_in_order(value, lane), who), ())),
                }
            }
            let Some(((_, who), ())) = free.pop_first() else { break };
            let lane = strands.get_mut(&who)?.pop()?;
            placed.insert(who, lane.head.number);
            order.push(lane.clone());
            look.push(who);
            if let Some(waiting) = waits.remove(&who) {
                let (now, later): (Vec<_>, Vec<_>) = waiting.into_iter().partition(|(number, _)| *number <= lane.head.number);
                look.extend(now.into_iter().map(|(_, who)| who));
                if !later.is_empty() {
                    waits.insert(who, later);
                }
            }
        }
        (order.len() == lanes.len()).then_some(order)
    }

    /// Carry out what a checkpoint covers: its pieces in the one order, all that was on its way, and what they asked
    /// the network for. The engine must be at the checkpoint before. `time`: what it names.
    pub(super) fn cover(&mut self, ordered: &[Arc<ChainLane>], new_keys: &[NewKey], certified: bool, time: Option<u64>) -> NodeResult<super::LaneRoundOutcome> {
        let mut verified = Vec::with_capacity(ordered.len());
        let mut objects_applied = 0;
        self.covered_anew.clear();
        for lane in ordered {
            self.fits(lane).map_err(|trouble| match trouble {
                LaneTrouble::Wrong(error) | LaneTrouble::False(error) | LaneTrouble::Elsewhere(error) | LaneTrouble::Key(error) => error,
                other => wrong(lane, &format!("{other:?}")),
            })?;
            let anew = self.lay(lane)?;
            let out = CameOut::of(lane, anew.as_deref());
            objects_applied += out.delta.objects.len() + out.delta.contract_code.len();
            self.covered_anew.extend(anew.clone().map(|anew| (lane.digest(), anew)));
            verified.push(VerifiedLane::covered(lane, anew));
        }
        // Whatever is on its way arrives now, for everybody alike (`29` §1.5).
        for what in std::mem::take(&mut self.lane_state.on_its_way) {
            self.arrive(&what)?;
        }
        for (producer, tip) in std::mem::take(&mut self.lane_state).tips {
            self.chain.lane_tips.insert(producer, tip);
        }
        for lane in ordered {
            let known = self.chain.lane_keys.contains_key(&lane.producer());
            self.chain.lane_keys.entry(lane.producer()).or_insert((lane.head.lane_key, None));
            let shown = lane.lane.attestation.tee_evidence.as_ref().filter(|_| !known);
            if let Some(runs) = shown.and_then(|evidence| self.runs_in(evidence)) {
                self.chain.environments.insert(lane.head.lane_key, runs.id());
                self.chain.runs.insert(runs.id(), runs);
            }
        }
        self.turn_lane_keys(new_keys);
        for lane in &verified {
            for (reporter, proof) in &lane.came_out().delta.requests.reports {
                self.punish_reported(*reporter, proof);
            }
        }
        self.go_on_at(time);
        self.persist_height();
        self.process_matured_unbonding();
        let waited = self.call_those_that_waited()?;
        self.publish_checkpoint_established();
        let mut outcome = super::LaneRoundOutcome {
            ordered_lanes: ordered.iter().map(|lane| lane.lane.lane_id).collect(),
            state_root: aevor_core::storage::MerkleRoot(Hash256::ZERO),
            lanes_applied: ordered.len(),
            objects_applied,
        };
        self.finish_height(&verified, waited, &mut outcome, certified);
        Ok(outcome)
    }

    /// Let the calls run for which everything is back now, in the order in which they came, and give up those that have
    /// waited too long (`29` §1.5; `35` A27, 7). Everybody does so with the same checkpoint, whoever entered them.
    fn call_those_that_waited(&mut self) -> NodeResult<Option<super::replay::Waited>> {
        if self.ledger.waiting.is_empty() {
            return Ok(None);
        }
        let mut calls = self.those_that_waited();
        if calls.changes.ended.is_empty() {
            return Ok(None);
        }
        let mut all = super::replay::Waited { txs: self.ended_calls(&calls.changes), ..super::replay::Waited::default() };
        let mut h = Blake3Hasher::new();
        h.update(b"aevor-waited");
        h.update(&self.chain.height.to_le_bytes());
        h.update(&self.newest_block().0);
        let at = h.finalize().0 .0;
        // Each runs in the lane of its caller. Those of one lane run in one go.
        let mut lanes: BTreeSet<LaneId> = calls.here.iter().map(|tx| tx.transaction.lane).collect();
        if lanes.is_empty() {
            lanes.insert(self.own_lane());
        }
        for lane in lanes {
            let mut part = Calls { given_up: std::mem::take(&mut calls.given_up), ..Calls::default() };
            part.here = calls.here.extract_if(.., |tx| tx.transaction.lane == lane).collect();
            part.waited = part.here.iter().filter_map(|tx| calls.waited.remove_entry(&tx.hash())).collect();
            let of_these: BTreeSet<Hash256> = part.waited.keys().copied().chain(part.given_up.iter().map(|call| call.tx.hash())).collect();
            part.changes.ended = calls.changes.ended.extract_if(.., |(_, hash, _)| of_these.contains(hash)).collect();
            let (gas, delta) = self.on_trial(|engine| {
                engine.making = Some(Making { previous: [0; 32], at, lane, checked: true, reports: Vec::new() });
                engine.running_lane_of = Some(BURN_ADDRESS);
                let place = engine.place_for(part.here.iter(), engine.replaced_objects.as_ref());
                engine.executor.run_in(place);
                let done = engine.work_out(Vec::new(), part);
                (engine.making, engine.running_lane_of) = (None, None);
                let (outcome, _, delta) = done?;
                all.included.append(&mut engine.last_included);
                all.failed.append(&mut engine.last_failed);
                all.events.append(&mut engine.last_events);
                Ok::<_, NodeError>((outcome.gas_used, delta))
            })?;
            all.gas = all.gas.saturating_add(gas);
            self.apply_owned_delta(&delta.objects, &delta.balances, &delta.stakes, &delta.delegations, &delta.nonces, &delta.contract_code)?;
            self.apply_calls(&delta.calls);
            self.ledger.credit_many(&delta.credits);
        }
        Ok(Some(all))
    }

    /// Keys announced last time count from now on; those in `new` are announced. In between
    /// nobody approves lanes of the old key, so none is left out that somebody relies on.
    fn turn_lane_keys(&mut self, new: &[NewKey]) {
        for (key, next) in self.chain.lane_keys.values_mut() {
            if let Some(next) = next.take() {
                *key = next;
            }
        }
        for new in new {
            let entry = self.chain.lane_keys.entry(new.validator).or_insert((new.key, None));
            if entry.0 != new.key {
                entry.1 = Some(new.key);
            }
            self.chain.environments.insert(new.key, new.runs.id());
            self.chain.runs.insert(new.runs.id(), new.runs.clone());
        }
        let used: BTreeSet<Hash> = self.chain.lane_keys.values().flat_map(|(key, next)| [Some(*key), *next]).flatten().collect();
        self.chain.environments.retain(|key, _| used.contains(key));
        let there: BTreeSet<&Hash> = self.chain.environments.values().collect();
        self.chain.runs.retain(|environment, _| there.contains(environment));
    }

    /// Whether two receipts prove that a validator signed two lanes for one number; its key
    /// and that number. The enclave must be the same: after a restart the numbers go on
    /// from the newest checkpoint.
    ///
    /// # Errors
    /// What is missing for a proof.
    pub fn double_signing(&self, proof: &[u8]) -> Result<(Hash, Hash), String> {
        let (a, b): (LaneReceipt, LaneReceipt) = bincode::deserialize(proof).map_err(|_| "it holds no two lanes")?;
        let producer = a.attestation.producer.0;
        if b.attestation.producer.0 != producer {
            return Err("the lanes are not of one validator".into());
        }
        if !a.is_signed(&self.chain.genesis) || !b.is_signed(&self.chain.genesis) {
            return Err("a lane is not signed".into());
        }
        if a.head.number != b.head.number || a.head.lane_key != b.head.lane_key || a.digest() == b.digest() {
            return Err("they do not contradict each other".into());
        }
        let mut place = Blake3Hasher::new();
        place.update(&a.head.lane_key);
        place.update(&a.head.number.to_le_bytes());
        Ok((producer, place.finalize().0 .0))
    }

    /// Punish a validator that signed twice: a tenth of what it loses goes to the reporter,
    /// the rest to nobody. Once for each number.
    fn punish_reported(&mut self, reporter: Address, proof: &[u8]) {
        let Ok((offender, place)) = self.double_signing(proof) else { return };
        if !self.note_punished((offender, place)) {
            return;
        }
        let evidence = SlashingEvidence {
            offender: aevor_core::primitives::Hash256(offender),
            evidence_type: aevor_consensus::slashing::SlashingEvidenceType::DoubleSign,
            evidence_a: proof.to_vec(),
            evidence_b: None,
            timestamp: aevor_core::consensus::ConsensusTimestamp { round: self.chain.height, sequence: 0, block_height: self.chain.height },
        };
        let recorded = self.chain.slashings;
        let taken = self.apply_slashing_evidence(&[evidence]).iter().fold(0u128, |sum, p| sum.saturating_add(p.slash_amount.0));
        for record in self.slashings_from(recorded) {
            self.bar(&record);
        }
        self.somebody_barred = true;
        let reward = taken / REPORTER_SHARE;
        self.ledger.credit(reporter, Amount::from_nano(reward));
        self.ledger.credit(BURN_ADDRESS, Amount::from_nano(taken - reward));
    }

    /// Report that a validator signed two lanes for one number. The report is a transaction of
    /// this validator's own.
    pub fn report_two_lanes(&mut self, a: &ChainLane, b: &ChainLane) {
        let proof = bincode::serialize(&(a.receipt(), b.receipt())).unwrap_or_default();
        self.send_report(proof);
    }
}

/// While a lane is being made, or carried out again.
#[derive(Clone, Debug)]
pub(crate) struct Making {
    pub previous: Hash,
    /// Stands for its head.
    pub at: Hash,
    /// The lane in which it is made.
    pub lane: LaneId,
    /// Whether the signatures of its transactions were checked already.
    pub checked: bool,
    /// Reports of cheating it carries.
    pub reports: Vec<(Address, Vec<u8>)>,
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use aevor_client::trust::{round_lanes_hash, RoundLanes, SignedRoot};
    use aevor_core::primitives::{GasAmount, Nonce, ObjectId};
    use aevor_core::tee::TeePlatform;
    use aevor_core::transaction::{created_object_id, InputAccessType, LaneSwitch, Transaction, TransactionInput, TransactionOutput, TransactionType, Word};
    use aevor_crypto::agility::Signer;
    use aevor_crypto::signatures::Ed25519KeyPair;
    use aevor_vm::cross_contract::{contract_code_object_id, slot_object_id};
    use aevor_vm::instructions::Instruction as I;

    /// Random numbers that are the same each time.
    struct Dice(u64);

    impl Dice {
        fn roll(&mut self, sides: usize) -> usize {
            self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            usize::try_from(self.0 >> 33).unwrap() % sides
        }
    }

    fn validator(i: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed([i + 10; 32])
    }

    fn user(i: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed([i + 100; 32])
    }

    fn address(i: u8) -> Address {
        aevor_crypto::agility::derive_address(&user(i).public_key_multi())
    }

    const USERS: u8 = 12;
    const KEY: [u8; 32] = [1; 32];
    /// The platforms of the lanes here, in the order in which they are approved. All pieces come from the software
    /// TEE; see [`NodeEngine::plays`].
    const PLATFORMS: [TeePlatform; 3] = [TeePlatform::Simulation, TeePlatform::IntelSgx, TeePlatform::AmdSev];

    struct Net {
        nodes: Vec<NodeEngine>,
        enclaves: Vec<Enclave>,
        /// All pieces ever made.
        made: Vec<Arc<ChainLane>>,
        /// The version of its account that each user has signed last, and the lane in which that lies.
        signed: Vec<u64>,
        lanes: Vec<LaneId>,
        money: u128,
        dice: Dice,
        /// How long a checkpoint takes, in milliseconds of the chain's time.
        step: u64,
    }

    fn words(bytes: [u8; 32]) -> Vec<I> {
        bytes.chunks(8).map(|word| I::Ld(u64::from_be_bytes(word.try_into().unwrap()))).collect()
    }

    impl Net {
        /// Validators that are all in one lane.
        fn new(tag: &str, validators: u8, seed: u64) -> Self {
            Self::of_lanes(tag, &[validators], seed)
        }

        /// So many validators in each lane, those of the first lane first. The users take turns: the account of the first
        /// lies in the first lane, that of the next one in the next.
        fn of_lanes(tag: &str, lanes: &[u8], seed: u64) -> Self {
            let validators: u8 = lanes.iter().sum();
            let runs: Vec<usize> = lanes.iter().enumerate().flat_map(|(lane, n)| std::iter::repeat_n(lane, usize::from(*n))).collect();
            let number = |lane: usize| LaneId(u32::try_from(lane).unwrap() + 1);
            let of_user: Vec<LaneId> = (0..usize::from(USERS)).map(|u| number(u % lanes.len())).collect();
            let nodes: Vec<NodeEngine> = (0..validators)
                .map(|i| {
                    let dir = std::env::temp_dir().join(format!("aevor-lanes-{tag}-{seed}-{i}-{}", std::process::id()));
                    let _ = std::fs::remove_dir_all(&dir);
                    let level = aevor_core::consensus::SecurityLevel::Minimal;
                    let mut e = NodeEngine::open(dir, Address([1; 32]), aevor_core::privacy::PrivacyLevel::Public, level).unwrap();
                    PLATFORMS[1..lanes.len()].iter().for_each(|platform| e.approve_for_test(*platform));
                    for (v, lane) in (0..validators).zip(&runs).filter(|(_, lane)| **lane > 0) {
                        e.plays(validator(v).public_key_bytes(), PLATFORMS[*lane]);
                    }
                    for u in 0..USERS {
                        e.ledger.put_in_lane(address(u), of_user[usize::from(u)]);
                        e.fund(address(u), Amount::from_nano(10_000_000_000));
                    }
                    e.set_attestation_key(validator(i));
                    let seats = e.seats_for((0..validators).map(|v| validator(v).public_key_bytes()));
                    e.begin_with(seats).unwrap();
                    e.know_the_list();
                    e.set_in_rounds();
                    assert_eq!(e.own_lane(), number(runs[usize::from(i)]));
                    e
                })
                .collect();
            let enclaves = nodes.iter().map(|_| Enclave::start().unwrap()).collect();
            let money = nodes[0].all_money();
            Self { nodes, enclaves, made: Vec::new(), signed: vec![0; usize::from(USERS)], lanes: of_user, money, dice: Dice(seed), step: 1_000 }
        }

        fn sign(&mut self, from: u8, kind: Option<TransactionType>, reads: &[ObjectId], writes: &[ObjectId], payload: Vec<u8>, value: u128) -> SignedTransaction {
            self.signed[usize::from(from)] += 1;
            let nonce = Nonce(self.signed[usize::from(from)]);
            let mut tx = Transaction::new_simple(user(from).public_key_multi(), nonce, reads, writes, payload);
            tx.tx_type = kind.unwrap_or(tx.tx_type);
            tx.lane = self.lanes[usize::from(from)];
            tx.value = Amount::from_nano(value);
            tx.gas_limit = GasAmount(100_000);
            aevor_crypto::agility::sign_transaction(tx, &user(from))
        }

        /// What it signs next uses the same version of its account as what it has signed last.
        fn once_more(&mut self, from: u8) {
            self.signed[usize::from(from)] -= 1;
        }

        fn pay(&mut self, from: u8, to: u8, amount: u128) -> SignedTransaction {
            self.sign(from, Some(TransactionType::Transfer), &[], &[], address(to).0.to_vec(), amount)
        }

        /// The version of a thing as this user sees it at a home of its lane.
        fn version_of(&self, from: u8, thing: &ObjectId) -> u64 {
            self.nodes[self.one_for(from)].object(thing).map_or(0, |record| record.metadata.version)
        }

        /// Its account goes into another lane, or only things of its own.
        fn switch(&mut self, from: u8, to: LaneId, account: bool, things: &[ObjectId]) -> SignedTransaction {
            let mut tx = self.sign(from, Some(TransactionType::SwitchLane), &[], things, LaneSwitch { to, account }.to_payload(), 0).transaction;
            things.iter().for_each(|thing| tx.about(*thing, self.version_of(from, thing)));
            aevor_crypto::agility::sign_transaction(tx, &user(from))
        }

        /// A thing of its own, that no contract has made.
        fn create(&mut self, from: u8) -> (SignedTransaction, ObjectId) {
            let mut tx = self.sign(from, None, &[], &[], Vec::new(), 0).transaction;
            let privacy_level = aevor_core::privacy::PrivacyLevel::Public;
            tx.outputs.push(TransactionOutput::Create { kind: 1, data: vec![from], privacy_level, owner: address(from) });
            let id = created_object_id(&tx.sender, &tx.sender, tx.nonce, 0);
            (aevor_crypto::agility::sign_transaction(tx, &user(from)), id)
        }

        fn give(&mut self, from: u8, thing: ObjectId, to: u8) -> SignedTransaction {
            let mut tx = self.sign(from, None, &[], &[thing], Vec::new(), 0).transaction;
            tx.about(thing, self.version_of(from, &thing));
            tx.outputs.push(TransactionOutput::HandOver { object_id: thing, owner: address(to) });
            aevor_crypto::agility::sign_transaction(tx, &user(from))
        }

        fn call(&mut self, from: u8, contracts: &[Address]) -> SignedTransaction {
            let mut program = Vec::new();
            for contract in contracts {
                program.extend(words(contract.0));
                program.push(I::CallContract);
            }
            let reads: Vec<_> = contracts.iter().map(contract_code_object_id).collect();
            let writes: Vec<_> = contracts.iter().map(|c| slot_object_id(c, &KEY)).collect();
            self.sign(from, None, &reads, &writes, aevor_vm::bytecode::BytecodeCodec::encode(&program), 0)
        }

        /// Looks at the first word of objects elsewhere and says what it sees, and calls contracts that are declared as a
        /// whole.
        fn call_whole(&mut self, from: u8, contracts: &[Address], looks: &[ObjectId]) -> SignedTransaction {
            let mut program = Vec::new();
            for id in looks {
                program.push(I::Ld(1));
                program.extend(words(id.0 .0));
                program.extend([I::Ld(0), I::LookAt, I::Emit]);
            }
            for contract in contracts {
                program.extend(words(contract.0));
                program.push(I::CallContract);
            }
            let mut tx = self.sign(from, None, &[], &[], aevor_vm::bytecode::BytecodeCodec::encode(&program), 0).transaction;
            let input = |object_id, access_type| TransactionInput { object_id, expected_version: None, content_hash: None, access_type };
            tx.inputs.extend(contracts.iter().map(|c| input(ObjectId(Hash256(c.0)), InputAccessType::ChangeContract)));
            tx.inputs.extend(looks.iter().map(|id| input(*id, InputAccessType::LookElsewhere)));
            aevor_crypto::agility::sign_transaction(tx, &user(from))
        }

        /// Counts, and leaves something under a key that follows from the count: nobody can say
        /// beforehand which.
        fn deploy_chooser(&mut self, from: u8) -> (SignedTransaction, Address) {
            let mut code = words(KEY);
            code.extend([I::SlotRead, I::Ld(1), I::Add, I::Ld(0), I::St, I::Ld(0), I::Ldm]);
            code.extend(words(KEY));
            code.extend([I::SlotWrite, I::Pop, I::Ld(7), I::Ld(0), I::Ldm, I::Ld(0), I::Ld(0), I::Ld(0), I::SlotWrite]);
            self.deploy_code(from, &code)
        }

        /// Counts the calls, and tells each which one it is.
        fn deploy(&mut self, from: u8) -> (SignedTransaction, Address) {
            let mut code = words(KEY);
            code.extend([I::SlotRead, I::Ld(1), I::Add, I::Ld(0), I::St, I::Ld(0), I::Ldm]);
            code.extend(words(KEY));
            code.extend([I::SlotWrite, I::Pop, I::Ld(9), I::Ld(0), I::Ldm, I::Emit]);
            self.deploy_code(from, &code)
        }

        fn deploy_code(&mut self, from: u8, code: &[I]) -> (SignedTransaction, Address) {
            let code = aevor_vm::bytecode::BytecodeCodec::encode(code);
            let tx = self.sign(from, Some(TransactionType::Deploy), &[], &[], code, 0);
            let at = crate::engine::deployed_address(&tx.transaction);
            (tx, at)
        }

        /// A validator of the lane in which this user's account lies.
        fn one_for(&self, from: u8) -> usize {
            self.nodes.iter().position(|e| e.own_lane() == self.lanes[usize::from(from)]).unwrap()
        }

        /// The first users of these accounts deploy a contract each, and everybody has them.
        fn contracts(&mut self, of: std::ops::Range<u8>) -> Vec<Address> {
            let mut all = Vec::new();
            for from in of {
                let (tx, at) = self.deploy(from);
                self.make(self.one_for(from), vec![tx]);
                all.push(at);
            }
            self.everybody_hears();
            self.checkpoint(0, true);
            all
        }

        /// Validator `v` makes a piece and applies it.
        fn make(&mut self, v: usize, txs: Vec<SignedTransaction>) -> Arc<ChainLane> {
            let id = u32::try_from(v).unwrap();
            let lane = self.nodes[v].make_lane(&mut self.enclaves[v], id, txs).unwrap();
            self.take_down(v, lane)
        }

        /// The same with what users have given to it. `None`: there is nothing it could enter.
        fn make_of_waiting(&mut self, v: usize) -> Option<Arc<ChainLane>> {
            let id = u32::try_from(v).unwrap();
            let lane = self.nodes[v].make_lane_of_waiting(&mut self.enclaves[v], id).unwrap()?;
            Some(self.take_down(v, lane))
        }

        fn take_down(&mut self, v: usize, lane: ChainLane) -> Arc<ChainLane> {
            let lane = Arc::new(lane);
            self.nodes[v].check_lane_alone(&lane).unwrap();
            self.nodes[v].check_evidence_there(&lane).unwrap();
            self.nodes[v].add_lane(&lane).unwrap();
            self.made.push(lane.clone());
            lane
        }

        /// Node `n` gets the lanes it lacks, in random order, except for some.
        fn hear(&mut self, n: usize, all: bool) {
            let mut left: Vec<Arc<ChainLane>> = self.made.clone();
            left.retain(|lane| lane.head.number > self.nodes[n].lane_tip(&lane.producer()).0);
            if !all {
                let keep = self.dice.roll(left.len() + 1);
                while left.len() > keep {
                    let at = self.dice.roll(left.len());
                    left.swap_remove(at);
                }
            }
            loop {
                let before = left.len();
                for i in (1..left.len()).rev() {
                    let j = self.dice.roll(i + 1);
                    left.swap(i, j);
                }
                left.retain(|lane| match self.nodes[n].add_lane(lane) {
                    Ok(()) | Err(LaneTrouble::Old) => false,
                    Err(LaneTrouble::Needs(..)) => true,
                    Err(LaneTrouble::Wrong(error) | LaneTrouble::False(error) | LaneTrouble::Elsewhere(error) | LaneTrouble::Key(error)) => panic!("{error}"),
                });
                if left.is_empty() || left.len() == before {
                    assert!(!all || left.is_empty());
                    return;
                }
            }
        }

        /// All have all there is. So all see the same preview, whatever order it came in (U6).
        fn everybody_hears(&mut self) {
            (0..self.nodes.len()).for_each(|n| self.hear(n, true));
            let all: BTreeSet<Hash> = self.nodes.iter().map(|e| e.attestation_key.public_key_bytes()).collect();
            for node in &mut self.nodes {
                node.others_have(self.made.iter().map(|lane| (lane.digest(), all.iter().copied().filter(|who| *who != lane.producer()).collect())));
            }
            let previews: BTreeSet<Hash> = self.nodes.iter().map(|e| e.state_root().0 .0).collect();
            assert_eq!(previews.len(), 1, "they have the same strands and see different states");
        }

        /// All nodes take the same checkpoint. It covers what node `by` has applied, all or
        /// a part of it.
        fn checkpoint(&mut self, by: usize, all: bool) {
            self.checkpoint_and_then(by, all, |_| ());
        }

        /// `with_it`: what else happens with this checkpoint, on every node.
        fn checkpoint_and_then(&mut self, by: usize, all: bool, with_it: impl Fn(&mut NodeEngine)) {
            let mut covered = self.nodes[by].lanes_ahead().to_vec();
            if !all {
                // The beginning of the order in which they lie needs nothing else.
                covered.truncate(self.dice.roll(covered.len() + 1));
            }
            let mut roots = BTreeSet::new();
            for node in &mut self.nodes {
                let ahead = node.back_to_checkpoint();
                take_after(node, &covered, &[], self.step);
                with_it(node);
                roots.insert((node.height(), node.state_root().0 .0));
                assert_eq!(node.all_money(), self.money, "money was made or lost");
                for lane in &ahead {
                    if lane.head.number <= node.covered_tip(&lane.producer()).0 {
                        continue;
                    }
                    match node.add_lane(lane) {
                        Ok(()) => {}
                        trouble => panic!("it has to go on top again: {trouble:?}"),
                    }
                }
            }
            assert_eq!(roots.len(), 1, "the nodes disagree");
        }

        fn count(&self, contract: &Address) -> u64 {
            let record = self.nodes[0].object(&slot_object_id(contract, &KEY));
            record.map_or(0, |r| u64::from_be_bytes(r.data[..8].try_into().unwrap()))
        }

        fn balance(&self, n: usize, u: u8) -> u128 {
            self.nodes[n].balance_of(address(u)).0
        }
    }

    fn take(node: &mut NodeEngine, covered: &[Arc<ChainLane>], keys: &[NewKey]) {
        take_after(node, covered, keys, 1_000);
    }

    fn take_after(node: &mut NodeEngine, covered: &[Arc<ChainLane>], keys: &[NewKey], step: u64) {
        let mut round: RoundLanes = covered.iter().map(|lane| (lane.producer(), lane.digest())).collect();
        round.push(aevor_client::trust::time_mark(node.time() + step));
        round.sort_unstable();
        let root = SignedRoot {
            height: node.height(),
            round: 1,
            state_root: node.state_root().0,
            block_hash: node.newest_block(),
            lanes: Hash256(round_lanes_hash(&round)),
            signatures: Vec::new(),
        };
        node.commit_checkpoint(covered, keys, &round, b"", root).unwrap();
    }

    /// `good` with a change, proven and signed again as a cheat with a broken enclave would.
    pub(crate) fn forge(good: &ChainLane, by: &Ed25519KeyPair, network: &Hash256, broken: &mut Enclave, change: &dyn Fn(&mut ChainLane)) -> ChainLane {
        let mut lane = good.clone();
        change(&mut lane);
        lane.known = Fingerprint::default();
        lane.head.lane_key = broken.lane_key();
        let d = &lane.lane.delta;
        let a = &lane.lane.attestation;
        lane.lane.attestation = super::super::ExecutionAttestation::seal_with(
            by, false, lane.head.hash(network), lane.head.previous, d.changed_root(),
            transactions_commitment(&lane.txs.included, &lane.txs.failed, &lane.txs.events),
            StateDelta::balance_commitment(&d.balances, &d.credits, &d.calls, &d.switches, &d.requests),
            StateDelta::stake_commitment(&d.stakes), StateDelta::delegation_commitment(&d.delegations),
            StateDelta::nonce_commitment(&d.nonces), StateDelta::contract_code_commitment(&d.contract_code),
            a.flow_commitment, StateDelta::read_commitment(&d.seen, &d.looked_at), a.settled_fees, a.issuance,
            StateDelta::unbonding_commitment(&d.unbondings, &d.unbonding_cuts),
        );
        broken.forget_for_test();
        lane.signature = broken.sign_lane(lane.head.number, &lane.digest()).unwrap();
        lane
    }

    /// The money goes to somebody else than its sender said. The sums still add up, the report
    /// is genuine and all signatures hold: only whoever calculates it along can see it.
    pub(crate) fn redirect(lane: &mut ChainLane, from: Address, to: Address) {
        let credit = lane.lane.delta.credits.iter_mut().find(|(account, _)| *account == from).expect("it was paid");
        credit.0 = to;
    }

    // ---- An object is locked in a lane, and its user unlocks it (`29` §1.4, §1.4a, §1.5, §1.7b).

    /// L1, `29` §1.4: what somebody has not signed for nobody can touch, whoever makes the piece: not a balance, a
    /// stake, a thing, a contract, a version, nor the lane in which something lies. The enclave of validator 0 is
    /// broken and proves whatever its operator wants. All sums add up.
    #[test]
    fn nobody_can_touch_what_nobody_has_unlocked() {
        let mut net = Net::new("locked", 2, 5);
        let (tx, thing) = net.create(2);
        net.make(1, vec![tx]);
        let contract = net.contracts(3..4)[0];
        let tx = net.pay(0, 1, 1_000);
        let good = net.nodes[0].make_lane(&mut net.enclaves[0], 0, vec![tx]).unwrap();
        let network = net.nodes[0].chain.genesis;
        let (victim, thief) = (address(2), address(0));
        let stolen = net.nodes[0].object(&thing).unwrap().changed(|thing| thing.metadata.owner = thief);
        let code = net.nodes[0].object(&contract_code_object_id(&contract)).unwrap().changed(|code| code.data.push(0));
        type Change<'a> = &'a dyn Fn(&mut ChainLane);
        let changes: [(&str, Change<'_>); 8] = [
            ("nothing", &|_| {}),
            ("money", &|l| {
                l.lane.delta.balances.push((victim, -5));
                l.lane.delta.credits.push((thief, 5));
            }),
            ("stake", &|l| {
                l.lane.delta.stakes.push((victim, -5));
                l.lane.delta.credits.push((thief, 5));
            }),
            ("a thing", &|l| l.lane.delta.objects.push(stolen.clone())),
            ("a contract", &|l| l.lane.delta.contract_code.push(code.clone())),
            ("a version", &|l| l.lane.delta.nonces.push((victim, 1, 2))),
            ("an account's lane", &|l| l.lane.delta.switches.accounts.push((victim, LaneId::FIRST))),
            ("a thing's lane", &|l| l.lane.delta.switches.objects.push((thing, LaneId::FIRST))),
        ];
        for (what, change) in changes {
            let lane = forge(&good, &validator(0), &network, &mut net.enclaves[0], change);
            let node = &mut net.nodes[1];
            node.check_lane_alone(&lane).unwrap();
            node.check_evidence_there(&lane).unwrap();
            let taken = node.add_lane(&Arc::new(lane));
            node.back_to_checkpoint();
            assert_eq!(matches!(taken, Err(LaneTrouble::False(_))), what != "nothing", "{what}: {taken:?}");
        }
    }

    /// X3, `29` §1.5: within a lane everything is there as soon as the lane has it, and can be passed on. In another
    /// lane it is there with the checkpoint that weaves it in, once.
    #[test]
    fn within_a_lane_at_once_and_between_lanes_at_the_checkpoint() {
        let mut net = Net::of_lanes("crossing", &[2, 1], 23);
        // 0, 2 and 4 are in the first lane, 1 and 3 in the second. Each has 10.
        let (start, four, twelve) = (net.balance(0, 0), 4_000_000_000, 12_000_000_000);
        let txs = vec![net.pay(0, 2, four), net.pay(0, 1, four)];
        let hashes: Vec<Hash256> = txs.iter().map(SignedTransaction::hash).collect();
        net.make(0, txs);
        assert!(net.balance(0, 0) < start - 2 * four, "the sender cannot use it any more");
        net.everybody_hears();
        for (n, node) in net.nodes.iter().enumerate() {
            assert_eq!((net.balance(n, 2), net.balance(n, 1)), (start + four, start), "one is there, the other on its way");
            assert_eq!(hashes.iter().map(|hash| node.word_of(*hash)).collect::<Vec<_>>(), [Some(Word::Arrived), Some(Word::OnItsWay)]);
        }
        // What has come in within the lane goes on at once, also at another home; what is on its way does not.
        let on = net.pay(2, 4, twelve);
        assert_eq!(net.make(1, vec![on]).txs.failed, vec![]);
        let not_yet = net.pay(1, 3, twelve);
        let lane = net.make(2, vec![not_yet]);
        let fee = lane.lane.attestation.settled_fees;
        assert_eq!((lane.txs.included.len(), lane.txs.failed.len()), (0, 1));
        net.everybody_hears();
        net.checkpoint(0, true);
        for (n, node) in net.nodes.iter().enumerate() {
            assert_eq!((net.balance(n, 1), net.balance(n, 4)), (start + four - fee, start + twelve), "now it has arrived");
            assert_eq!(node.word_of(hashes[1]), Some(Word::Arrived));
        }
        net.checkpoint(1, true);
        assert_eq!(net.balance(0, 1), start + four - fee, "and only once");
    }

    /// X5, `29` §1.4, step 8, §1.5: an object is in one lane at any time, or on its way to one; never in two and never in
    /// none. It arrives once, and on the way nobody can use it, on neither side.
    #[test]
    fn an_object_is_in_one_lane_at_any_time() {
        let mut net = Net::of_lanes("one-lane", &[1, 1], 41);
        let (first, second) = (LaneId(1), LaneId(2));
        let (tx, thing) = net.create(0);
        net.make(0, vec![tx]);
        net.everybody_hears();
        net.checkpoint(0, true);
        let lies = |net: &Net| -> BTreeSet<(LaneId, LaneId)> {
            net.nodes.iter().map(|e| (e.lane_of(&address(0)), e.object(&thing).unwrap().metadata.lane)).collect()
        };
        assert_eq!(lies(&net), [(first, first)].into());
        let start = net.balance(0, 0);
        let switch = net.switch(0, second, true, &[thing]);
        let fee = net.make(0, vec![switch.clone()]).lane.attestation.settled_fees;
        net.everybody_hears();
        assert_eq!(lies(&net), [(ON_ITS_WAY, ON_ITS_WAY)].into());
        assert!(net.nodes.iter().all(|e| e.word_of(switch.hash()) == Some(Word::OnItsWay)));
        // Neither the lane it has left nor the one it goes to can use it, however it is signed.
        for lane in [first, second] {
            net.lanes[0] = lane;
            let use_it = [net.pay(0, 1, 5), { net.once_more(0); net.give(0, thing, 1) }];
            net.once_more(0);
            for tx in use_it {
                for v in 0..2 {
                    let made = net.nodes[v].make_lane(&mut Enclave::start().unwrap(), 0, vec![tx.clone()]);
                    // Another enclave than the one the network knows makes nothing at validator 0.
                    let made = made.or_else(|_| net.nodes[v].on_trial(|e| {
                        e.chain.lane_keys.clear();
                        e.make_lane(&mut Enclave::start().unwrap(), 0, vec![tx.clone()])
                    }));
                    let lane = made.unwrap();
                    assert!(lane.txs.included.is_empty() && lane.txs.failed.is_empty() && lane.lane.delta.balances.is_empty(), "{lane:?}");
                }
            }
        }
        net.everybody_hears();
        net.checkpoint(1, true);
        assert_eq!(lies(&net), [(second, second)].into(), "it is there, with its money");
        assert!(net.nodes.iter().all(|e| e.word_of(switch.hash()) == Some(Word::Arrived)));
        assert!(fee > 0 && net.balance(1, 0) == start - fee, "all of its money went along");
        // Now the other lane takes up what its user signs, and the first one does not.
        net.lanes[0] = second;
        let tx = net.give(0, thing, 1);
        assert!(net.nodes[0].make_lane(&mut net.enclaves[0], 0, vec![tx.clone()]).unwrap().txs.included.is_empty());
        assert_eq!(net.make(1, vec![tx]).txs.included.len(), 1);
    }

    /// X6, `29` §1.5: a payment asks nothing of the other side. It arrives.
    #[test]
    fn a_payment_arrives_though_the_other_lane_is_silent() {
        let mut net = Net::of_lanes("silent", &[1, 1], 42);
        let start = net.balance(0, 1);
        let tx = net.pay(0, 1, 1_000);
        net.make(0, vec![tx]);
        // Nobody in the second lane has said anything.
        net.checkpoint(0, true);
        assert!((0..2).all(|n| net.balance(n, 1) == start + 1_000));
    }

    /// C8, `29` §1.17: only the strand counts. Whoever needs something asks about the strand it stands in, and waits for
    /// no other.
    #[test]
    fn what_one_needs_from_a_strand_waits_for_no_other() {
        let mut net = Net::of_lanes("strand", &[1, 1, 1], 44);
        let start = net.balance(0, 1);
        let tx = net.pay(0, 1, 1_000);
        net.make(0, vec![tx]);
        net.hear(1, true);
        let own = net.pay(1, 1, 1);
        let fee = net.make(1, vec![own]).lane.attestation.settled_fees;
        net.hear(0, true);
        net.checkpoint(0, true);
        // The third home has made nothing and heard nothing.
        assert_eq!(net.balance(0, 1), start + 1_000 - fee);
    }

    /// X9, `29` §1.3a: looking elsewhere shows the last checkpoint: a moment old, never false. For the program and for
    /// whoever calculates it along it is the same, whatever has changed since.
    #[test]
    fn looking_elsewhere_shows_the_last_checkpoint() {
        let mut net = Net::of_lanes("looks", &[1, 1], 43);
        let contract = net.contracts(1..2)[0];
        let slot = slot_object_id(&contract, &KEY);
        let tx = net.call(1, &[contract]);
        net.make(1, vec![tx]);
        net.everybody_hears();
        net.checkpoint(0, true);
        let there = SeenAs::of(net.nodes[0].object(&slot).as_ref());
        // Changed once more, and no checkpoint has woven it in.
        let tx = net.call(1, &[contract]);
        net.make(1, vec![tx]);
        net.hear(0, true);
        assert_eq!(net.count(&contract), 2);
        let tx = net.call_whole(0, &[], &[slot]);
        let lane = net.make(0, vec![tx.clone()]);
        assert_eq!(lane.lane.delta.looked_at, [(slot, there)]);
        assert_eq!(lane.txs.events, [(tx.hash(), 1, 1)], "the program sees one call, not two");
        net.everybody_hears();
        net.checkpoint(1, true);
        assert_eq!(net.nodes[1].transaction_outcome(tx.hash()).map(|outcome| outcome.succeeded), Some(true));
    }

    /// X10, `29` §1.5: a call takes all it needs, from whatever lane, into its execution lane at once, and gives it back.
    /// Its caller pays for what it used, not for its limit, to whoever entered it.
    #[test]
    fn a_call_runs_in_an_execution_lane_and_pays_for_what_it_used() {
        let mut net = Net::of_lanes("execution", &[1, 1, 1], 9);
        let contracts = net.contracts(0..3);
        let code = |net: &Net| -> Vec<_> { contracts.iter().map(|c| net.nodes[0].object(&contract_code_object_id(c)).unwrap()).collect() };
        let before = code(&net);
        assert_eq!(before.iter().map(|code| code.metadata.lane).collect::<Vec<_>>(), [LaneId(1), LaneId(2), LaneId(3)]);
        let maker = account_of(&validator(0).public_key_bytes());
        let (start, earned) = (net.balance(0, 0), net.nodes[0].balance_of(maker).0);
        let tx = net.call(0, &contracts);
        let lane = net.make(0, vec![tx.clone()]);
        assert_eq!((&lane.txs.included, lane.lane.delta.calls.waits.len()), (&vec![tx.hash()], 0), "in one step, not from lane to lane");
        assert_eq!(contracts.iter().map(|c| net.count(c)).collect::<Vec<_>>(), [1, 1, 1]);
        // Two more touch the same contracts at the same moment, in the two other lanes. They run one behind the other.
        let more = [1u8, 2].map(|from| {
            let tx = net.call(from, &contracts);
            net.make(usize::from(from), vec![tx.clone()]);
            tx
        });
        net.everybody_hears();
        net.checkpoint(0, true);
        assert_eq!(contracts.iter().map(|c| net.count(c)).collect::<Vec<_>>(), [3, 3, 3]);
        assert!(more.iter().chain([&tx]).all(|tx| net.nodes[2].transaction_outcome(tx.hash()).unwrap().succeeded), "none is refused for coming second");
        // What it called lies where it lay before, and nobody holds it.
        assert_eq!(code(&net), before);
        assert!(net.nodes.iter().all(NodeEngine::no_calls_under_way));
        let (paid, price) = (start - net.balance(0, 0), u128::from(lane.head.price));
        assert!(paid > 0 && paid < 100_000 * price, "{paid} at {price}");
        assert_eq!(net.nodes[0].balance_of(maker).0 - earned, paid, "to the home that entered it");
    }

    /// X11, `29` §1.5: what it needs is away in a side lane and never comes back. The call fails, and gets back all that was
    /// set aside.
    #[test]
    fn a_call_that_waits_too_long_fails_and_is_paid_back() {
        let mut net = Net::new("late", 1, 9);
        let contract = net.contracts(0..1)[0];
        net.nodes[0].lend_for_test(&[(contract_code_object_id(&contract), Hash256([9; 32]))], &[]);
        let tx = net.call(0, &[contract]);
        let lane = net.make(0, vec![tx.clone()]);
        assert_eq!((lane.txs.included.len(), lane.lane.delta.calls.waits.len()), (0, 1));
        assert_eq!(net.nodes[0].word_of(tx.hash()), Some(Word::OnItsWay));
        net.checkpoint(0, true);
        let (left, start) = (net.balance(0, 0), net.nodes[0].height());
        while net.nodes[0].transaction_outcome(tx.hash()).is_none() {
            net.checkpoint(0, true);
            assert!(net.nodes[0].height() < start + 30, "it waits for ever");
        }
        let outcome = net.nodes[0].transaction_outcome(tx.hash()).unwrap();
        assert_eq!(outcome.failure, Some(FailureReason::WaitedTooLong));
        assert!(net.nodes[0].height() >= start + 19, "too early");
        assert_eq!(net.count(&contract), 0);
        assert!(net.balance(0, 0) > left);
        assert!(net.nodes[0].waiting_calls().is_empty());
    }

    /// The same, but it comes back in time: then the call runs, once, with the checkpoint from which on it is back, on
    /// every node alike and whoever entered it.
    #[test]
    fn a_call_runs_as_soon_as_what_it_waits_for_is_back() {
        let mut net = Net::of_lanes("back", &[1, 1], 10);
        let contracts = net.contracts(0..2);
        let away = [(contract_code_object_id(&contracts[1]), Hash256([9; 32]))];
        net.nodes.iter_mut().for_each(|e| e.lend_for_test(&away, &[]));
        let (waits, runs) = (net.call(0, &contracts), net.call(1, &contracts[..1]));
        net.make(0, vec![waits.clone()]);
        net.make(1, vec![runs.clone()]);
        net.everybody_hears();
        for _ in 0..3 {
            net.checkpoint(0, true);
        }
        assert_eq!((net.count(&contracts[0]), net.count(&contracts[1])), (1, 0), "only the one that needs nothing else");
        net.checkpoint_and_then(1, true, |e| e.lend_for_test(&[], &away));
        net.checkpoint(1, true);
        assert_eq!((net.count(&contracts[0]), net.count(&contracts[1])), (2, 1));
        assert!(net.nodes.iter().all(|e| e.transaction_outcome(waits.hash()).unwrap().succeeded && e.no_calls_under_way()));
        net.checkpoint(0, true);
        assert_eq!(net.count(&contracts[1]), 1, "and only once");
    }

    /// U1, `29` §1.4a: a signature counts for its network, its lane and its version, and until its time is over. Which
    /// home it is given to makes no difference.
    #[test]
    fn a_signature_counts_for_its_network_its_lane_its_version_and_its_time() {
        let mut net = Net::of_lanes("signed", &[2, 1], 51);
        net.checkpoint(0, true);
        let good = net.pay(0, 2, 5).transaction;
        let time = net.nodes[0].time();
        let signed = |change: &dyn Fn(&mut Transaction)| {
            let mut tx = good.clone();
            change(&mut tx);
            aevor_crypto::agility::sign_transaction(tx, &user(0))
        };
        let refused: [(&str, SignedTransaction); 5] = [
            ("another network", signed(&|tx| tx.chain_id = aevor_core::primitives::ChainId(77))),
            ("another lane", signed(&|tx| tx.lane = LaneId(2))),
            ("no lane", signed(&|tx| tx.lane = LaneId::LIMBO)),
            ("a version that is used", signed(&|tx| tx.nonce = Nonce(0))),
            ("its time is over", signed(&|tx| tx.until = time - 1)),
        ];
        for (why, tx) in refused {
            for v in 0..3 {
                assert!(!net.nodes[v].submit(tx.clone()), "{why}, at {v}");
                assert_eq!(net.nodes[v].pending_count(), 0);
            }
        }
        // Just in time, at whichever of the lane.
        let tx = signed(&|tx| tx.until = time);
        assert!((0..2).all(|v| net.nodes[v].submit(tx.clone())));
        // Nobody has entered it, and time goes on. Then nobody does.
        net.checkpoint(0, true);
        net.checkpoint(0, true);
        for v in 0..2 {
            assert!(net.make_of_waiting(v).is_none());
            assert_eq!(net.nodes[v].pending_count(), 0);
            assert!(net.nodes[v].why_dropped(&tx.hash()).unwrap().contains("time"));
        }
        // It has used no version, so the same one can be signed again.
        let again = signed(&|tx| tx.value = Amount::from_nano(6));
        assert!(net.nodes[1].submit(again));
        assert_eq!(net.make_of_waiting(1).unwrap().txs.included.len(), 1);
    }

    /// U1, `29` §1.4, §1.4a: this object, in this version. Whoever hands a thing over, deletes it, takes it into another lane,
    /// gives it to a program or replaces a contract's code names the version it has. If it has another one when its turn
    /// comes, the signature does nothing to it, whoever else has had it meanwhile.
    #[test]
    fn what_a_signature_unlocks_it_names_in_its_version() {
        let mut net = Net::of_lanes("named", &[2, 1], 60);
        let (made, thing) = net.create(0);
        let (deployed, contract) = net.deploy(2);
        net.make(0, vec![made, deployed]);
        net.everybody_hears();
        net.checkpoint(0, true);
        let code = contract_code_object_id(&contract);
        let write = |value: u64| {
            let mut program = vec![I::Ld(value)];
            program.extend(words(thing.0 .0));
            program.push(I::ObjWrite);
            aevor_vm::bytecode::BytecodeCodec::encode(&program)
        };
        // One of each kind, about the version `about`, if it names one.
        let kinds = |net: &mut Net, about: Option<u64>| {
            let mut all = Vec::new();
            for kind in 0..5u8 {
                let from = if kind == 4 { 2 } else { 0 };
                let (id, writes) = if kind == 4 { (code, vec![]) } else { (thing, vec![thing]) };
                let new_code = [&contract.0[..], &aevor_vm::bytecode::BytecodeCodec::encode(&[I::Ret])].concat();
                let (tx_type, payload) = match kind {
                    2 => (Some(TransactionType::SwitchLane), LaneSwitch { to: LaneId(2), account: false }.to_payload()),
                    3 => (None, write(9)),
                    4 => (Some(TransactionType::Upgrade), new_code),
                    _ => (None, Vec::new()),
                };
                let mut tx = net.sign(from, tx_type, &[], &writes, payload, 0).transaction;
                net.once_more(from);
                match kind {
                    0 => tx.outputs.push(TransactionOutput::HandOver { object_id: thing, owner: address(4) }),
                    1 => tx.inputs[0].access_type = InputAccessType::Consume,
                    _ => {}
                }
                if let Some(version) = about {
                    tx.about(id, version);
                }
                all.push((from, aevor_crypto::agility::sign_transaction(tx, &user(from))));
            }
            all
        };
        let as_it_was = net.nodes[0].object(&thing).unwrap();
        for (kind, (_, tx)) in kinds(&mut net, None).into_iter().enumerate() {
            // What a program will change is only known once it has run.
            assert_eq!(net.nodes[0].submit(tx.clone()), kind == 3, "kind {kind}");
            if kind == 3 {
                net.signed[0] += 1;
                assert_eq!(net.make_of_waiting(0).unwrap().txs.failed, vec![(tx.hash(), FailureReason::VersionNotNamed)]);
            }
        }
        // A version that it does not have, sooner or later.
        for kind in 0..5 {
            let (from, tx) = kinds(&mut net, Some(7)).swap_remove(kind);
            net.signed[usize::from(from)] += 1;
            assert!(net.nodes[0].submit(tx.clone()), "kind {kind}");
            assert_eq!(net.make_of_waiting(0).unwrap().txs.failed, vec![(tx.hash(), FailureReason::ConditionNotMet)], "kind {kind}");
        }
        assert_eq!(net.nodes[0].object(&thing).unwrap(), as_it_was);
        // It goes to somebody else and comes back. What was signed for it as it was before does nothing.
        let before = net.version_of(0, &thing);
        let (give, back) = (net.give(0, thing, 4), 2);
        net.make(0, vec![give]);
        let again = net.give(4, thing, 0);
        net.make(0, vec![again]);
        assert_eq!((net.nodes[0].object(&thing).unwrap().metadata.owner, net.version_of(0, &thing)), (address(0), before + back));
        for (about, works) in [(before, false), (before + back, true)] {
            let (_, tx) = kinds(&mut net, Some(about)).swap_remove(3);
            net.signed[0] += 1;
            let piece = net.make(0, vec![tx]);
            assert_eq!(piece.txs.included.len(), usize::from(works));
        }
        assert_eq!(net.nodes[0].object(&thing).unwrap().data, 9u64.to_be_bytes());
        let now = net.version_of(2, &code);
        let (_, upgrade) = kinds(&mut net, Some(now)).swap_remove(4);
        net.signed[2] += 1;
        assert_eq!(net.make(0, vec![upgrade]).txs.included.len(), 1);
        net.everybody_hears();
        net.checkpoint(1, true);
    }

    /// U2 and U3, `29` §1.4a: any home of the lane takes up what is signed for it, and passes it on before working on it. A
    /// home of another lane enters nothing of it and brings it to its lane. What does not hold goes no further.
    #[test]
    fn any_home_of_the_lane_takes_it_up_and_passes_it_on_first() {
        let mut net = Net::of_lanes("any", &[2, 1], 52);
        net.nodes.iter_mut().for_each(NodeEngine::set_independent);
        let tx = net.pay(0, 2, 5);
        for v in 0..2 {
            let node = &mut net.nodes[v];
            assert!(node.submit(tx.clone()), "none is the right one");
            assert!(!node.submit(tx.clone()), "it has one name");
            assert_eq!(node.take_what_is_to_be_passed_on(), vec![tx.clone()], "once, and before it is entered");
            assert!(node.waits_here(&tx.hash()));
        }
        let elsewhere = &mut net.nodes[2];
        assert!(elsewhere.submit(tx.clone()) && !elsewhere.waits_here(&tx.hash()));
        assert_eq!(elsewhere.take_what_is_to_be_passed_on(), vec![tx.clone()]);
        // From another home it is taken up like that too, and not passed on once more by everybody.
        let next = net.pay(0, 2, 6);
        assert!(net.nodes[1].hear(next.clone()) && net.nodes[1].take_what_is_to_be_passed_on().is_empty());
        assert!(!net.nodes[2].hear(next));
        let mut false_one = net.pay(4, 2, 7);
        false_one.transaction.value = Amount::from_nano(700);
        for node in &mut net.nodes {
            assert!(!node.submit(false_one.clone()) && node.take_what_is_to_be_passed_on().is_empty());
        }
    }

    /// U4, `29` §1.4a: whoever has one signature for a version takes up no other for it, however much that one pays, and
    /// shows both to everybody. Also when the first one is entered already.
    #[test]
    fn whoever_has_one_signature_for_a_version_takes_up_no_other_and_shows_both() {
        let mut net = Net::new("rivals", 2, 53);
        net.nodes.iter_mut().for_each(NodeEngine::set_independent);
        let first = net.pay(0, 1, 5);
        net.once_more(0);
        let mut second = net.pay(0, 2, 6).transaction;
        // Far more than the first one, and covered.
        second.max_gas_price = aevor_core::primitives::GasPrice(20_000);
        let second = aevor_crypto::agility::sign_transaction(second, &user(0));
        let node = &mut net.nodes[0];
        assert!(node.submit(first.clone()) && !node.speaks_against(&first));
        node.take_what_is_to_be_passed_on();
        assert!(!node.submit(second.clone()));
        assert_eq!(node.take_what_is_to_be_passed_on(), vec![first.clone(), second.clone()]);
        assert!(node.waits_here(&first.hash()) && node.speaks_against(&first) && node.speaks_against(&second));
        assert!(!node.submit(second.clone()) && node.take_what_is_to_be_passed_on().is_empty(), "everybody has seen it");
        let lane = net.make_of_waiting(0).unwrap();
        assert_eq!(lane.txs.included, vec![first.hash()]);
        // The other home gets the second one first, and then the piece with the first one.
        assert!(net.nodes[1].submit(second.clone()));
        net.nodes[1].take_what_is_to_be_passed_on();
        net.hear(1, true);
        assert!(!net.nodes[1].waits_here(&second.hash()) && net.nodes[1].speaks_against(&first));
        assert_eq!(net.nodes[1].take_what_is_to_be_passed_on(), vec![first, second.clone()]);
        assert!(net.nodes[1].why_dropped(&second.hash()).is_some());
    }

    /// U4, U6 and U8, `29` §1.4a: two signatures for one version, entered by two homes at the same moment. Everybody
    /// comes to the same one of them, the other one never was, and everything else in its piece stands. Nobody can aim
    /// at which one it is.
    #[test]
    fn of_two_signatures_for_one_version_only_one_ever_counts() {
        let mut picked = [0; 2];
        for seed in 1..=24 {
            let mut net = Net::new("twice-signed", 3, seed);
            let start = net.balance(0, 0);
            let first = net.pay(0, 1, 1_000);
            net.once_more(0);
            let second = net.pay(0, 2, 2_000);
            let beside = [net.pay(3, 5, 7), net.pay(4, 6, 8)];
            let fees = [
                net.make(0, vec![first.clone(), beside[0].clone()]).lane.attestation.settled_fees,
                net.make(1, vec![second.clone(), beside[1].clone()]).lane.attestation.settled_fees,
            ];
            net.everybody_hears();
            net.checkpoint(usize::try_from(seed).unwrap() % 3, true);
            // Whoever brings the other one now is too late.
            let node = &mut net.nodes[2];
            assert!(!node.submit(first.clone()) && !node.submit(second.clone()));
            let came: Vec<BTreeSet<bool>> =
                [&first, &second].into_iter().map(|tx| net.nodes.iter().map(|e| e.transaction_outcome(tx.hash()).is_some()).collect()).collect();
            let which = usize::from(came[1] == BTreeSet::from([true]));
            assert_eq!([&came[which], &came[1 - which]], [&BTreeSet::from([true]), &BTreeSet::from([false])], "one of them, and the same one for all");
            picked[which] += 1;
            let sent = [1_000, 2_000];
            assert_eq!(net.balance(1, u8::try_from(which).unwrap() + 1), start + sent[which]);
            assert_eq!(net.balance(1, 2 - u8::try_from(which).unwrap()), start);
            assert!(net.balance(1, 0) >= start - sent[which] - fees[which], "it has paid once");
            assert!(beside.iter().all(|tx| net.nodes[0].transaction_outcome(tx.hash()).unwrap().succeeded), "nothing else falls with it");
            assert_eq!(net.nodes[1].next_version(&address(0)), 2);
        }
        assert!(picked.iter().all(|n| *n > 0), "{picked:?}");
    }

    /// U4 and U5, `29` §1.4a, §1.5: the same call reaches three homes, and all of them enter it. It is one thing with one
    /// result: it runs once, is paid once, and what else is in the three pieces stands.
    #[test]
    fn a_call_runs_once_however_often_it_is_entered() {
        let mut net = Net::new("entered", 3, 54);
        let contract = net.contracts(0..1)[0];
        let start = net.balance(0, 1);
        let call = net.call(1, &[contract]);
        let mut fees = 0;
        for v in 0..3u8 {
            let own = net.pay(5 + v, 9, 100);
            assert!(net.nodes[usize::from(v)].submit(call.clone()) && net.nodes[usize::from(v)].submit(own));
            let lane = net.make_of_waiting(usize::from(v)).unwrap();
            assert_eq!(lane.txs.included.len(), 2);
            fees = lane.lane.attestation.settled_fees;
        }
        net.everybody_hears();
        assert_eq!(net.count(&contract), 1, "in the preview too");
        net.checkpoint(1, true);
        assert_eq!(net.count(&contract), 1);
        assert_eq!(net.balance(2, 9), 10_000_000_300, "all three payments beside it");
        assert!(start - net.balance(2, 1) < fees, "one fee");
        assert_eq!(net.nodes[0].next_version(&address(1)), 2);
        assert!(net.nodes.iter().all(|e| e.pending_count() == 0));
    }

    /// U5, `29` §1.4a, `35` A31: what another home has from its user that one enters first. If it shows nowhere within the
    /// margin, the others do, one after the other. So nobody can hold it up, and mostly nobody does it twice.
    #[test]
    fn what_one_home_does_not_enter_the_next_one_does() {
        let mut net = Net::new("next", 4, 55);
        let margin = std::time::Duration::from_millis(60);
        net.nodes.iter_mut().for_each(|e| e.set_margin(margin));
        let tx = net.pay(0, 1, 5);
        // Validator 0 got it from its user, has passed it on, and does nothing.
        let since = Instant::now();
        assert!((1..4).all(|v| net.nodes[v].hear(tx.clone())));
        let mut when = Vec::new();
        while when.len() < 3 {
            for v in 1..4 {
                let early = since.elapsed() < margin;
                if let Some(lane) = net.nodes[v].make_lane_of_waiting(&mut net.enclaves[v], 0).unwrap() {
                    assert!(!early, "it is the turn of validator 0");
                    assert_eq!(lane.txs.included, vec![tx.hash()]);
                    when.push(since.elapsed());
                }
            }
            assert!(since.elapsed() < margin * 20, "nobody enters it: {when:?}");
            std::thread::sleep(margin / 20);
        }
        // Nobody of these has heard of the other's piece here. The turns are a margin apart, that of validator 0 included.
        assert!(when[2] >= margin * 3, "all at once: {when:?}");
        // Whoever has it from its user itself does not wait.
        let own = net.pay(1, 2, 5);
        assert!(net.nodes[0].submit(own) && net.make_of_waiting(0).is_some());
    }

    /// U6, `29` §1.4a, `35` A49: what a strand had taken in when it entered something comes before that, whatever the value. Two
    /// that had not seen each other are head to head, and the value picks. More pieces after them change nothing in the
    /// order of those before.
    #[test]
    fn what_was_seen_comes_before_and_head_to_head_a_value_picks() {
        let values = || (0..64u8).map(|n| picks_by(&Hash256([n; 32]), &Hash256([7; 32])));
        let mut net = Net::new("order", 3, 56);
        let contract = net.contracts(0..1)[0];
        let place = |net: &Net, tx: &SignedTransaction, lanes: &[Arc<ChainLane>]| {
            let e = &net.nodes[0];
            let told = lanes.iter().flat_map(|lane| e.ahead.as_ref().and_then(|ahead| ahead.anew.get(&lane.digest())).map_or_else(|| lane.txs.events.clone(), |anew| anew.events.clone()));
            told.into_iter().find(|(hash, ..)| *hash == tx.hash()).map(|(_, _, at)| at)
        };
        // One after the other.
        let (one, two) = (net.call(1, &[contract]), net.call(2, &[contract]));
        let first = net.make(1, vec![one.clone()]);
        net.hear(2, true);
        let second = net.make(2, vec![two.clone()]);
        assert_eq!(second.head.has_seen(&first.producer()), first.head.number);
        net.everybody_hears();
        let both = [second.clone(), first.clone()];
        assert!(values().all(|value| net.nodes[0].in_order(&both, &value).unwrap()[0].digest() == first.digest()));
        assert_eq!((place(&net, &one, &both), place(&net, &two, &both)), (Some(1), Some(2)));
        assert!(net.nodes[0].in_order(&both[..1], &IN_THE_PREVIEW).is_none(), "one is missing that the other needs");
        net.checkpoint(0, true);
        // At the same moment.
        let (three, four) = (net.call(1, &[contract]), net.call(2, &[contract]));
        let (a, b) = (net.make(1, vec![three.clone()]), net.make(2, vec![four.clone()]));
        assert_eq!((a.head.has_seen(&b.producer()), b.head.has_seen(&a.producer())), (0, 0));
        let ahead = values().filter(|value| net.nodes[0].in_order(&[a.clone(), b.clone()], value).unwrap()[0].digest() == a.digest()).count();
        assert!((16..=48).contains(&ahead), "{ahead} of 64");
        net.everybody_hears();
        let places = [place(&net, &three, &[a.clone(), b.clone()]), place(&net, &four, &[a.clone(), b.clone()])];
        assert!(places == [Some(3), Some(4)] || places == [Some(4), Some(3)], "{places:?}");
        net.checkpoint(0, true);
        assert_eq!(net.count(&contract), 4);
        // Any beginning of a net of strands, with all that it names, has the same order by itself.
        for _ in 0..30 {
            let v = net.dice.roll(3);
            net.hear(v, false);
            net.make(v, Vec::new());
        }
        net.everybody_hears();
        let all = net.nodes[0].lanes_ahead().to_vec();
        for value in values().take(16) {
            let whole = net.nodes[0].in_order(&all, &value).unwrap();
            for part in 1..all.len() {
                let alone: Vec<Hash> = net.nodes[0].in_order(&all[..part], &value).unwrap().iter().map(|lane| lane.digest()).collect();
                let within: Vec<Hash> = whole.iter().map(|lane| lane.digest()).filter(|digest| alone.contains(digest)).collect();
                assert_eq!(alone, within);
            }
        }
    }

    /// U9 and U4, `29` §1.4a: what somebody has just been paid can be passed on after three margins in which nothing has spoken
    /// against it. If there are two signatures, with the checkpoint, which picks one of them. That holds too if nobody
    /// has passed the second one on and it is only seen in what another home has entered.
    #[test]
    fn what_has_just_come_in_is_passed_on_once_it_is_settled() {
        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Signed {
            Once,
            TwiceAndOneWaits,
            TwiceAndBothAreEntered,
        }
        let margin = std::time::Duration::from_millis(80);
        // Which of two that are both entered goes first depends on the number of the piece, so there are a few of these.
        let both = (1..=4).map(|number| (Signed::TwiceAndBothAreEntered, number));
        let mut went_first = BTreeSet::new();
        for (signed, number) in [(Signed::Once, 1), (Signed::TwiceAndOneWaits, 1)].into_iter().chain(both) {
            let mut net = Net::new(&format!("settled-{signed:?}"), 2, number);
            net.nodes.iter_mut().for_each(|e| e.set_margin(margin));
            (1..number).for_each(|_| drop(net.make(1, Vec::new())));
            net.everybody_hears();
            let (had, four) = (10_000_000_000, 4_000_000_000);
            let tx = net.pay(0, 1, four);
            net.make(0, vec![tx]);
            if signed != Signed::Once {
                net.once_more(0);
                let other = net.pay(0, 2, four);
                if signed == Signed::TwiceAndOneWaits {
                    assert!(net.nodes[1].submit(other));
                } else {
                    let piece = net.make(1, vec![other]);
                    // Validator 0 has it too, so it is transmitted.
                    let has = BTreeSet::from([validator(0).public_key_bytes()]);
                    net.nodes[1].others_have([(piece.digest(), has)]);
                }
            }
            let came = Instant::now();
            net.hear(1, true);
            // If both are entered, the one that goes first in the one order is there, and the other one is not.
            let paid: Vec<u8> = [1, 2].into_iter().filter(|u| net.balance(1, *u) == had + four).collect();
            assert!(paid.len() == 1 && (paid[0] == 1 || signed == Signed::TwiceAndBothAreEntered), "{signed:?}: {paid:?}");
            went_first.insert(paid[0]);
            // More than it had, and something that somebody could pay before.
            let (on, small) = (net.pay(paid[0], 3, 12_000_000_000), net.pay(4, 3, 1));
            assert!(net.nodes[1].submit(on.clone()) && net.nodes[1].submit(small.clone()));
            assert_eq!(net.make_of_waiting(1).unwrap().txs.included, vec![small.hash()], "only that");
            let mut made = None;
            while made.is_none() && came.elapsed() < margin * 6 {
                made = net.make_of_waiting(1);
                std::thread::sleep(margin / 20);
            }
            assert_eq!(made.is_some(), signed == Signed::Once, "{signed:?}");
            if let Some(made) = made {
                assert!(came.elapsed() >= margin * 3 - margin / 10, "too early");
                assert_eq!(made.txs.included, vec![on.hash()]);
            } else {
                net.everybody_hears();
                net.checkpoint(0, true);
                // Now it is certain, whichever it was.
                let was_paid = net.balance(1, paid[0]) > had;
                assert_eq!(net.make_of_waiting(1).is_some_and(|lane| lane.txs.included == [on.hash()]), was_paid, "{signed:?}");
            }
        }
        assert_eq!(went_first.len(), 2, "always the same one went first; that shows only half of it");
    }

    /// X13, E9 and E10, `29` §1.7b: governance takes a lane off. What was locked in it lies in the limbo lane from that
    /// checkpoint on, with everybody. Nothing runs there, nothing that was signed for it ever counts, money for somebody
    /// arrives all the same, and only its user takes a thing out, into an approved lane.
    #[test]
    fn what_a_removed_lane_has_locked_waits_in_the_limbo_lane_for_its_user() {
        let mut net = Net::of_lanes("limbo", &[2, 1], 58);
        let (first, second) = (LaneId(1), LaneId(2));
        let (tx, thing) = net.create(1);
        net.make(2, vec![tx]);
        net.everybody_hears();
        net.checkpoint(0, true);
        let start = net.balance(0, 1);
        // One payment has been entered and is in no checkpoint yet; somebody of the other lane builds on that piece. One
        // waits, and one goes from the first lane to an account in the second.
        let (entered, waits, to_it) = (net.pay(1, 3, 100), net.pay(1, 3, 200), net.pay(0, 1, 1_000));
        net.make(2, vec![entered.clone()]);
        assert!(net.nodes[2].submit(waits.clone()));
        net.hear(0, true);
        let on_top = net.make(0, vec![to_it]);
        assert_eq!(on_top.head.names.len(), 1);
        net.everybody_hears();
        // The checkpoint weaves in nothing, and with it the lane is taken off.
        for node in &mut net.nodes {
            let ahead = node.back_to_checkpoint();
            take(node, &[], &[]);
            node.take_off_for_test(PLATFORMS[1]);
            ahead.iter().for_each(|lane| node.add_lane(lane).unwrap());
        }
        net.checkpoint(1, true);
        for (n, node) in net.nodes.iter().enumerate() {
            assert_eq!(node.lane_of(&address(1)), LaneId::LIMBO);
            assert_eq!(node.lies_in(node.object(&thing).unwrap().metadata.lane), LaneId::LIMBO);
            assert_eq!(net.balance(n, 1), start + 1_000, "nothing went out, and what was sent has arrived");
            assert!([&entered, &waits].iter().all(|tx| node.transaction_outcome(tx.hash()).is_none()));
            assert_eq!(node.pending_count(), 0, "nobody waits with it any longer");
        }
        // Its validator goes on following and makes nothing that counts.
        assert!(net.nodes[2].make_lane(&mut net.enclaves[2], 0, Vec::new()).is_err());
        // The old signatures are worth nothing, anywhere, and neither is a new one in the limbo lane or in a lane in which
        // it does not lie.
        net.signed[1] = 1;
        let mut useless = vec![entered, waits];
        for lane in [LaneId::LIMBO, first, second] {
            net.lanes[1] = lane;
            useless.push(net.pay(1, 3, 300));
            net.once_more(1);
        }
        for tx in useless {
            assert!(net.nodes.iter_mut().all(|node| !node.submit(tx.clone())), "{tx:?}");
        }
        // Nobody else can take it out, its account in an approved lane or not.
        let theft = net.switch(0, first, false, &[thing]);
        assert_eq!(net.make(0, vec![theft]).txs.failed.len(), 1);
        // Its user signs it into the first lane, and gives that to any home there.
        net.lanes[1] = LaneId::LIMBO;
        let out = net.switch(1, first, true, &[thing]);
        assert!(net.nodes[1].submit(out.clone()));
        assert_eq!(net.make_of_waiting(1).unwrap().txs.included, vec![out.hash()]);
        net.everybody_hears();
        assert!(net.nodes.iter().all(|node| node.lane_of(&address(1)) == ON_ITS_WAY));
        net.checkpoint(0, true);
        for node in &net.nodes {
            assert_eq!((node.lane_of(&address(1)), node.object(&thing).unwrap().metadata.lane), (first, first));
        }
        // And there it is like everything else.
        net.lanes[1] = first;
        let tx = net.give(1, thing, 0);
        assert_eq!(net.make(1, vec![tx]).txs.included.len(), 1);
        // Approved once more, the platform is another lane: what still lies in the limbo lane stays there until its user
        // says otherwise (`29` §1.7b).
        net.everybody_hears();
        net.checkpoint_and_then(0, true, |node| node.approve_for_test(PLATFORMS[1]));
        assert_eq!(net.nodes[2].own_lane(), LaneId(3));
        assert!(net.nodes.iter().all(|node| node.lane_of(&address(3)) == LaneId::LIMBO));
    }

    /// E9, `29` §1.7b, `35` A51, 5: a contract goes along with the first call into the lane in which that call runs, so nobody
    /// is stuck because its maker is gone. What it has stored comes with it.
    #[test]
    fn a_contract_leaves_the_limbo_lane_with_the_first_call() {
        let mut net = Net::of_lanes("goes-along", &[2, 1], 59);
        let contract = net.contracts(1..2)[0];
        let tx = net.call(1, &[contract]);
        net.make(2, vec![tx]);
        net.everybody_hears();
        net.checkpoint_and_then(0, true, |node| node.take_off_for_test(PLATFORMS[1]));
        let lanes = |net: &Net| [contract_code_object_id(&contract), slot_object_id(&contract, &KEY)].map(|id| net.nodes[1].lies_in(net.nodes[1].object(&id).unwrap().metadata.lane));
        assert_eq!(lanes(&net), [LaneId::LIMBO; 2]);
        let tx = net.call(0, &[contract]);
        assert_eq!(net.make(0, vec![tx]).txs.included.len(), 1);
        net.everybody_hears();
        net.checkpoint(1, true);
        assert_eq!((lanes(&net), net.count(&contract)), ([LaneId::FIRST; 2], 2));
    }

    // ---- Whoever follows calculates it itself; whatever order things come in, all have the same.

    /// C12, `29` §1.8e, D39: validators come in at a checkpoint side by side, each with the strands it brings.
    /// In whatever order they are laid down, everybody has the same.
    #[test]
    fn strands_laid_together_in_any_order_give_the_same_picture() {
        for seed in 1..=12 {
            let mut net = Net::of_lanes("any-order", if seed % 2 == 0 { &[4] } else { &[2, 2] }, seed);
            for round in 0..3 {
                for step in 0..10 {
                    let from = u8::try_from(net.dice.roll(usize::from(USERS))).unwrap();
                    let to = (from + 1 + step % (USERS - 1)) % USERS;
                    // One home for each user here: what another one enters it could build on only once it has it.
                    let homes: Vec<usize> = (0..4).filter(|v| net.nodes[*v].own_lane() == net.lanes[usize::from(from)]).collect();
                    let at = homes[usize::from(from / 2) % homes.len()];
                    let tx = net.pay(from, to, 3);
                    net.make(at, vec![tx]);
                }
                // Each lays down what it has not got, in an order of its own.
                net.everybody_hears();
                let orders: Vec<Vec<Hash>> = net.nodes.iter().map(|e| e.lanes_ahead().iter().map(|lane| lane.digest()).collect()).collect();
                assert!(orders.iter().any(|order| *order != orders[0]), "the orders were alike; this shows nothing");
                let mut pictures = BTreeSet::new();
                for node in &mut net.nodes {
                    // It goes into the checkpoint in that order too.
                    let covered = node.back_to_checkpoint();
                    assert_eq!(covered.len(), 10);
                    take(node, &covered, &[]);
                    pictures.insert((node.state_root().0 .0, node.accounts_and_objects()));
                }
                assert_eq!(pictures.len(), 1, "seed {seed}, round {round}: the order made a difference");
            }
        }
    }

    /// C13, `29` §1.8e: what one has calculated on its way is there when it comes in. At the checkpoint only
    /// what is missing is calculated.
    #[test]
    fn whoever_comes_in_calculates_only_what_is_missing() {
        let mut net = Net::new("only-missing", 2, 3);
        for _ in 0..8 {
            let tx = net.pay(0, 1, 3);
            net.make(0, vec![tx]);
        }
        let all = net.made.clone();
        // It has six of the eight on its way.
        let node = &mut net.nodes[1];
        for lane in &all[..6] {
            node.add_lane(lane).unwrap();
        }
        let before = node.along.runs;
        assert_eq!(before, 6);
        node.back_to_checkpoint();
        take(node, &all, &[]);
        assert_eq!(node.along.runs - before, 2, "only the two it lacked");
    }

    /// `35` A8, 1: a piece is calculated on what it names, all of it and nothing else, whatever is here besides. Where
    /// something here has touched what it uses, the way there is calculated exactly.
    #[test]
    fn a_piece_is_judged_by_what_it_names_and_not_by_what_is_here() {
        let mut net = Net::new("names", 4, 60);
        let contract = net.contracts(0..1)[0];
        // Validator 1 names the piece of 0, and 2 has not seen it. All three count at the same contract.
        let calls = [1u8, 2, 3].map(|from| net.call(from, &[contract]));
        let first = net.make(0, vec![calls[0].clone()]);
        net.hear(1, true);
        let named = net.make(1, vec![calls[1].clone()]);
        let alone = net.make(2, vec![calls[2].clone()]);
        assert_eq!((first.txs.events[0].2, named.txs.events[0].2, alone.txs.events[0].2), (1, 2, 1));
        // Whichever comes last to validator 3, each is right.
        for order in [[&first, &named, &alone], [&alone, &first, &named], [&first, &alone, &named]] {
            let node = &mut net.nodes[3];
            order.iter().for_each(|lane| node.add_lane(lane).unwrap());
            assert!(order.iter().all(|lane| node.has_calculated(lane)));
            node.back_to_checkpoint();
        }
        // It says that it has not seen it, and has used it. Or that it has seen what it had not.
        let network = net.nodes[0].chain.genesis;
        let hides = forge(&named, &validator(1), &network, &mut net.enclaves[1], &|lane| lane.head.names.clear());
        let boasts = forge(&alone, &validator(2), &network, &mut net.enclaves[2], &|lane| lane.head.names = vec![(first.producer(), first.head.number, first.digest())]);
        for lane in [hides, boasts] {
            let node = &mut net.nodes[3];
            node.add_lane(&first).unwrap();
            node.check_lane_alone(&lane).unwrap();
            assert!(matches!(node.add_lane(&Arc::new(lane)), Err(LaneTrouble::False(_))));
            node.back_to_checkpoint();
        }
    }

    /// R5, `29` §1.7b E4 and E5: a lane of a version that is no longer approved is refused, and
    /// being out of date costs no stake. Approved again, the same lane holds.
    #[test]
    fn a_lane_of_a_removed_version_is_refused_and_costs_no_stake() {
        use aevor_core::tee::TeePlatform::Simulation;
        let mut net = Net::new("version", 2, 45);
        let lane = net.nodes[0].make_lane(&mut net.enclaves[0], 0, Vec::new()).unwrap();
        let node = &mut net.nodes[1];
        let account = account_of(&lane.producer());
        let stake = node.stake_of(account);
        let approved = node.chain.code_registry.clone();
        node.chain.code_registry.require_version(Simulation, aevor_tee::software::SECURITY_VERSION + 1);
        assert!(node.check_evidence_there(&lane).is_err());
        assert_eq!(node.stake_of(account), stake);
        node.chain.code_registry = approved;
        node.check_evidence_there(&lane).unwrap();
    }

    /// E4 and E6, `29` §1.7b: a piece was made while its version was approved, and with the next checkpoint that ends.
    /// Everybody judges it by the rules of its time, whenever it comes. Nothing in it counts any more; whoever had built
    /// on it goes on all the same, and what its users had signed another home of the lane takes up.
    #[test]
    fn what_no_checkpoint_wove_in_before_its_version_was_removed_has_no_effect() {
        let mut net = Net::new("ended", 3, 61);
        let (in_it, on_top) = (net.pay(0, 1, 1_000), net.pay(2, 3, 5));
        let ended = net.make(0, vec![in_it.clone()]);
        net.hear(1, true);
        let named = net.make(1, vec![on_top.clone()]);
        let start = net.balance(2, 0);
        let approved = net.nodes[0].chain.code_registry.clone();
        for node in &mut net.nodes {
            let ahead = node.back_to_checkpoint();
            take(node, &[], &[]);
            node.chain.code_registry.require_version(TeePlatform::Simulation, aevor_tee::software::SECURITY_VERSION + 1);
            ahead.iter().for_each(|lane| node.add_lane(lane).unwrap());
        }
        // To validator 2 they come only now.
        for lane in [&ended, &named] {
            net.nodes[2].check_evidence_there(lane).unwrap();
            net.nodes[2].add_lane(lane).unwrap();
        }
        net.checkpoint(2, true);
        for (n, node) in net.nodes.iter_mut().enumerate() {
            assert_eq!(node.balance_of(address(0)).0, start, "at {n}");
            assert!(node.transaction_outcome(in_it.hash()).is_none() && node.transaction_outcome(on_top.hash()).is_none());
            assert_eq!((node.covered_tip(&ended.producer()).0, node.covered_tip(&named.producer()).0), (1, 1), "their strands go on");
            assert_eq!(node.pending_count(), 2, "what was signed is taken up again");
            node.chain.code_registry = approved.clone();
        }
        let lane = net.make_of_waiting(2).unwrap();
        assert_eq!(lane.txs.included.len(), 2);
    }

    /// D40, C16, `29` §1.8f: what is valid stands. A node that has calculated a piece knows for good that it is right,
    /// however many checkpoints it takes until one weaves it in. Nothing in it goes away meanwhile.
    #[test]
    fn what_is_right_stays_right_until_it_is_woven_in_however_long_that_takes() {
        let mut net = Net::new("stays-right", 2, 71);
        let tx = net.pay(0, 1, 1_000);
        net.make(0, vec![tx]);
        net.hear(1, true);
        let there = [0, 1].map(|n| net.balance(n, 1));
        for _ in 0..super::super::along::REACH + 6 {
            for node in &mut net.nodes {
                let ahead = node.back_to_checkpoint();
                take(node, &[], &[]);
                ahead.iter().for_each(|lane| node.add_lane(lane).unwrap());
            }
            assert_eq!([0, 1].map(|n| net.balance(n, 1)), there);
        }
        net.checkpoint(1, true);
        assert_eq!([0, 1].map(|n| net.balance(n, 1)), there);
    }

    /// S4, `29` §1.0d: stake is taken on proof alone. One lane shown twice, or a lane and the one
    /// after it, prove nothing.
    #[test]
    fn nothing_but_a_proof_takes_stake() {
        let mut net = Net::new("no-proof", 2, 46);
        let [accused, reporter] = [0, 1].map(|v| account_of(&validator(v).public_key_bytes()));
        let stake = Amount::from_nano(1_000_000);
        for node in &mut net.nodes {
            node.fund(accused, stake);
            node.fund(reporter, Amount::from_nano(1_000_000_000));
            node.stake(accused, stake).unwrap();
        }
        net.money = net.nodes[0].all_money();
        let first = net.make(0, Vec::new());
        let second = net.make(0, Vec::new());
        net.hear(1, true);
        net.nodes[1].report_two_lanes(&first, &first);
        net.nodes[1].report_two_lanes(&first, &second);
        let lane = net.make_of_waiting(1).unwrap();
        assert_eq!((lane.txs.included.len(), lane.txs.failed.len()), (0, 2), "the reports are looked at, and paid for");
        for _ in 0..3 {
            net.everybody_hears();
            net.checkpoint(1, true);
        }
        assert!(net.nodes.iter().all(|node| node.stake_of(accused) == stake));
    }

    /// What only version 3 can answer. Whoever builds R-165 connects it to the lane.
    fn stated_gas(_lane: &ChainLane) -> (u64, u64) {
        panic!("not built yet: R-165, a lane states its gas")
    }

    /// M3, `29` §5.1: every lane states its gas, for calculating and for keeping.
    #[test]
    #[ignore = "version 3, R-165: every lane states its gas"]
    fn a_lane_states_the_gas_it_used_and_the_gas_it_keeps() {
        let mut net = Net::new("gas", 1, 47);
        let tx = net.pay(0, 1, 5);
        let (calculating, keeping) = stated_gas(&net.make(0, vec![tx]));
        assert!(calculating > 0);
        let (tx, _) = net.deploy(0);
        let (_, more) = stated_gas(&net.make(0, vec![tx]));
        assert!(more > keeping, "{keeping} for a payment, {more} for a contract that stays");
    }

    // ---- Version 3. These say what `29` demands. Those that the program does not do yet are left out until the item named
    // ---- in each is built: `cargo test -- --ignored`.

    #[test]
    fn whoever_follows_finds_a_false_result() {
        let mut net = Net::new("follows", 2, 21);
        let tx = net.pay(0, 1, 1_000);
        let good = net.nodes[0].make_lane(&mut net.enclaves[0], 0, vec![tx]).unwrap();
        let network = net.nodes[0].chain.genesis;
        let thief = Address([0xEE; 32]);
        let lane = forge(&good, &validator(0), &network, &mut Enclave::start().unwrap(), &|lane| redirect(lane, address(1), thief));
        let node = &mut net.nodes[1];
        node.check_lane_alone(&lane).unwrap();
        node.check_evidence_there(&lane).unwrap();
        assert!(node.add_lane(&Arc::new(lane)).is_err(), "its report is genuine and its result is not");
        node.add_lane(&Arc::new(good)).unwrap();
    }

    #[test]
    fn a_false_result_is_found_on_an_older_checkpoint_too() {
        let mut net = Net::new("older", 2, 22);
        let tx = net.pay(0, 1, 1_000);
        let good = net.nodes[0].make_lane(&mut net.enclaves[0], 0, vec![tx]).unwrap();
        let network = net.nodes[0].chain.genesis;
        // Meanwhile the others are one checkpoint further.
        net.checkpoint(1, true);
        let lane = forge(&good, &validator(0), &network, &mut Enclave::start().unwrap(), &|lane| redirect(lane, address(1), Address([0xEE; 32])));
        assert_eq!((lane.head.base, net.nodes[1].height()), (0, 1));
        assert!(net.nodes[1].add_lane(&Arc::new(lane)).is_err());
        net.nodes[1].add_lane(&Arc::new(good)).unwrap();
    }

    #[test]
    fn no_lane_is_too_old_because_an_epoch_has_passed() {
        let mut net = Net::new("epoch", 2, 24);
        let tx = net.pay(0, 0, 1);
        let lane = net.nodes[0].make_lane(&mut net.enclaves[0], 0, vec![tx]).unwrap();
        for node in &mut net.nodes {
            node.set_epoch(2);
        }
        for _ in 0..5 {
            net.checkpoint(1, true);
        }
        let applied = net.nodes[1].add_lane(&Arc::new(lane));
        assert!(applied.is_ok(), "nothing it touched has moved: {applied:?}");
    }

    /// `29` §5.1: a busy home makes everything dearer for all alike, itself included. The price is one for the whole
    /// network, whatever lane something lies in.
    #[test]
    fn the_price_is_one_for_the_whole_network() {
        let mut net = Net::of_lanes("price", &[1, 1], 25);
        let (busy, quiet) = (0, 1);
        for node in &mut net.nodes {
            node.set_block_gas_limit(100);
        }
        let fees = |net: &mut Net| [(0, busy), (1, quiet)].map(|(home, user)| {
            let tx = net.pay(user, user, 1);
            net.make(home, vec![tx]).lane.attestation.settled_fees
        });
        let before = fees(&mut net);
        for _ in 0..4 {
            let txs = (0..10).map(|_| net.pay(busy, busy, 1)).collect();
            net.make(0, txs);
            net.everybody_hears();
            net.checkpoint(0, true);
        }
        let after = fees(&mut net);
        assert!(before[0] == before[1] && after[0] == after[1] && after[0] > before[0], "{before:?} {after:?}");
    }

    #[test]
    #[ignore = "version 3, R-165: more validators bring more room"]
    fn the_same_work_costs_less_where_more_validators_share_it() {
        let price = |validators: u8| {
            let mut net = Net::new("room", validators, 26 + u64::from(validators));
            for node in &mut net.nodes {
                node.set_block_gas_limit(4_000);
            }
            for _ in 0..6 {
                let txs = (0..10).map(|_| net.pay(0, 0, 1)).collect();
                net.make(0, txs);
                net.everybody_hears();
                net.checkpoint(0, true);
            }
            net.nodes[0].current_base_fee()
        };
        let (few, many) = (price(1), price(8));
        assert!(many < few, "{few} with one validator, {many} with eight");
    }

    #[test]
    fn a_lane_that_charges_another_price_than_its_checkpoint_had_is_refused() {
        let mut net = Net::new("charged", 2, 27);
        let tx = net.pay(0, 0, 1);
        let good = net.nodes[0].make_lane(&mut net.enclaves[0], 0, vec![tx]).unwrap();
        let network = net.nodes[0].chain.genesis;
        let fee = good.lane.attestation.settled_fees;
        // The price has moved since, which is no excuse.
        net.checkpoint(1, true);
        let own = account_of(&good.producer());
        let twice = |says_so: bool| forge(&good, &validator(0), &network, &mut Enclave::start().unwrap(), &|lane| {
            lane.lane.attestation.settled_fees = 2 * fee;
            lane.lane.delta.credits.iter_mut().find(|(account, _)| *account == own).expect("its fee").1 += fee;
            lane.lane.delta.balances.iter_mut().find(|(account, _)| *account == address(0)).expect("the payer").1 -= i128::try_from(fee).unwrap();
            if says_so {
                lane.head.price *= 2;
            }
        });
        for says_so in [false, true] {
            assert!(net.nodes[1].add_lane(&Arc::new(twice(says_so))).is_err(), "it takes twice the price");
        }
        net.nodes[1].add_lane(&Arc::new(good)).unwrap();
    }

    #[test]
    #[ignore = "version 3, R-165: whatever is kept is paid for"]
    fn a_payment_that_creates_an_account_pays_for_keeping_it() {
        let mut net = Net::new("creates", 1, 28);
        let fee = |net: &mut Net, to: Address| {
            let tx = net.sign(0, Some(TransactionType::Transfer), &[], &[], to.0.to_vec(), 5);
            net.make(0, vec![tx]).lane.attestation.settled_fees
        };
        let (known, new) = (fee(&mut net, address(1)), fee(&mut net, Address([0xAB; 32])));
        assert!(new > known, "{known} to an account that exists, {new} to a new one");
    }

    /// Tells the last word of the random value of the piece in which it runs.
    fn plays() -> Vec<u8> {
        aevor_vm::bytecode::BytecodeCodec::encode(&[I::Entropy, I::Ld(1), I::Swap, I::Emit, I::Pop, I::Pop, I::Pop])
    }

    /// What only version 3 can answer. Whoever builds R-142 connects it to the instruction.
    fn value_of(_node: &NodeEngine, _bet: &SignedTransaction) -> Option<u64> {
        panic!("not built yet: R-142, the random value that belongs to something stored")
    }

    /// T2, `29` §1.7a: nobody chooses a random value and nobody knows it beforehand. A bet gets that of the first checkpoint
    /// after the one that covers it. Until then there is none, for whoever enters it neither.
    #[test]
    #[ignore = "version 3, R-142: nobody chooses a random value"]
    fn a_random_value_is_there_only_after_what_it_belongs_to() {
        let mut net = Net::new("bet", 3, 62);
        let (bet, _) = net.create(0);
        net.make(0, vec![bet.clone()]);
        for covered in 0..2 {
            assert!(net.nodes.iter().all(|node| value_of(node, &bet).is_none()), "known after {covered} checkpoints");
            net.everybody_hears();
            net.checkpoint(0, true);
        }
        let values: BTreeSet<Option<u64>> = net.nodes.iter().map(|node| value_of(node, &bet)).collect();
        assert!(values.len() == 1 && values.first().unwrap().is_some(), "{values:?}");
    }

    /// `29` §1.14: what else is in a piece plays no part in the value that a program gets today, so nobody picks it by adding
    /// something. Its maker can still pick it in another way; see the open weakness below.
    #[test]
    fn what_else_is_in_a_lane_does_not_change_a_random_value() {
        let mut net = Net::new("chosen", 1, 3);
        let play = net.sign(0, None, &[], &[], plays(), 0);
        let mut words = BTreeSet::new();
        for extra in 0..4 {
            net.signed[1] = 0;
            let own = net.sign(1, None, &[], &[], aevor_vm::bytecode::BytecodeCodec::encode(&[I::Ld(extra)]), 0);
            net.enclaves[0].forget_for_test();
            let lane = net.nodes[0].make_lane(&mut net.enclaves[0], 0, vec![own, play.clone()]).unwrap();
            words.insert(lane.txs.events[0].2);
        }
        assert_eq!(words.len(), 1, "the maker of the lane picks the value by picking what else is in it");
    }

    /// An open weakness, shown (`29` §1.14): the value follows from where a piece belongs, and its maker knows that before
    /// anybody else. It puts something in only when the value suits it, and goes on with empty pieces until then. Its
    /// enclave signs each number only once, and nothing about it is false. (R-142.)
    #[test]
    fn open_weakness_the_maker_of_a_lane_can_choose_its_random_value() {
        let mut net = Net::new("choose", 1, 3);
        let play = net.sign(0, None, &[], &[], plays(), 0);
        for tries in 1.. {
            // What it would come to in the next piece. It follows from the head alone, so an operator can work it out by
            // itself; here it is simply run.
            let seen = net.nodes[0].make_lane(&mut net.enclaves[0], 0, vec![play.clone()]).unwrap();
            let word = seen.txs.events[0].2;
            net.enclaves[0].forget_for_test();
            if word % 20 != 0 {
                net.make(0, Vec::new());
                continue;
            }
            let lane = net.make(0, vec![play.clone()]);
            assert_eq!(lane.txs.events, [(play.hash(), 1, word)], "it wins, after {tries} tries");
            return;
        }
    }

    /// An open weakness, shown (`29` §2.6, P-10): whoever makes the lane gets the whole fee, so work
    /// that a validator gives itself costs it nothing. Work done alone cannot tell who is fast.
    #[test]
    fn open_weakness_a_validator_pays_itself_for_its_own_transactions() {
        let mut net = Net::new("itself", 1, 3);
        let own = account_of(&validator(0).public_key_bytes());
        net.nodes[0].fund(own, Amount::from_nano(1_000_000_000));
        net.money = net.nodes[0].all_money();
        let before = net.nodes[0].balance_of(own);
        let key = validator(0);
        let txs = (1..=50).map(|nonce| {
            let mut tx = Transaction::new_simple(key.public_key_multi(), Nonce(nonce), &[], &[], own.0.to_vec());
            (tx.tx_type, tx.value) = (TransactionType::Transfer, Amount::from_nano(1));
            tx.chain_id = net.nodes[0].chain_id();
            aevor_crypto::agility::sign_without_program(tx, &key)
        });
        let lane = net.make(0, txs.collect());
        assert_eq!(lane.txs.included.len(), 50);
        let fees = lane.lane.attestation.settled_fees;
        net.checkpoint(0, true);
        assert!(fees > 0, "there are fees");
        assert_eq!(net.nodes[0].balance_of(own), before, "and all of them came back");
    }

    /// The operator gives its enclave an old state from its own disk, or claims to have seen what nobody has. A number
    /// alone would not show it: two that did not know of each other can both have made version 5 of something. So the
    /// lane says the contents as well, and every node finds it, also in what was only looked at.
    #[test]
    fn a_lane_that_worked_on_an_old_state_is_refused() {
        let mut net = Net::of_lanes("stale", &[1, 1], 4);
        let contracts = net.contracts(0..2);
        let (code, look) = (contract_code_object_id(&contracts[0]), contract_code_object_id(&contracts[1]));
        let tx = net.call_whole(0, &contracts[..1], &[look]);
        let good = net.nodes[0].make_lane(&mut net.enclaves[0], 0, vec![tx]).unwrap();
        let d = &good.lane.delta;
        let at = |id: ObjectId| d.seen.iter().position(|(seen, _)| *seen == id).expect("it was seen");
        let (code, slot) = (at(code), at(slot_object_id(&contracts[0], &KEY)));
        assert_eq!((d.seen[code].1.version, d.seen[slot].1, d.looked_at.len()), (1, SeenAs::default(), 1), "nothing was in the slot");
        let network = net.nodes[0].chain.genesis;
        let changes: [&dyn Fn(&mut StateDelta); 6] = [
            &|d| d.seen[code].1.version = 2,
            &|d| d.seen[code].1.content = Hash256([5; 32]),
            &|d| d.seen[code].1.lane = LaneId(2),
            &|d| {
                d.seen.remove(slot);
            },
            &|d| d.looked_at[0].1.version = 0,
            &|d| d.looked_at[0].1.content = Hash256([5; 32]),
        ];
        for (n, change) in changes.into_iter().enumerate() {
            let lane = forge(&good, &validator(0), &network, &mut net.enclaves[0], &|lane| change(&mut lane.lane.delta));
            net.nodes[1].check_lane_alone(&lane).unwrap();
            assert!(matches!(net.nodes[1].add_lane(&Arc::new(lane)), Err(LaneTrouble::False(_))), "{n}");
        }
        net.nodes[1].add_lane(&Arc::new(good)).unwrap();
    }

    /// The enclave of a validator is broken and signs whatever its operator wants.
    #[test]
    fn false_lanes_are_refused_by_everybody() {
        let mut net = Net::new("false", 2, 3);
        let tx = net.pay(0, 1, 1_000);
        let good = net.nodes[0].make_lane(&mut net.enclaves[0], 0, vec![tx]).unwrap();
        let network = net.nodes[0].chain.genesis;
        // Signed again after each change, as a broken enclave would.
        let forge = |change: &dyn Fn(&mut ChainLane)| forge(&good, &validator(0), &network, &mut Enclave::start().unwrap(), change);
        let mut refused = |lane: ChainLane| {
            let node = &mut net.nodes[1];
            let alone = node.check_lane_alone(&lane);
            let applied = alone.map_err(LaneTrouble::Wrong).and_then(|()| node.add_lane(&Arc::new(lane)));
            node.back_to_checkpoint();
            applied.err().map(|trouble| format!("{trouble:?}"))
        };
        assert_eq!(refused(forge(&|_| {})), None, "without a change it holds");
        let says = |trouble: Option<String>, what: &str| assert!(trouble.as_ref().is_some_and(|t| t.contains(what)), "{what}: {trouble:?}");
        // Money out of nothing, or somebody else's.
        says(refused(forge(&|l| l.lane.delta.credits.push((address(0), 5)))), "another result");
        says(refused(forge(&|l| l.lane.delta.balances.push((address(1), -5)))), "another result");
        says(refused(forge(&|l| l.lane.attestation.issuance = 5)), "nobody makes money");
        says(refused(forge(&|l| l.lane.attestation.settled_fees += 5)), "fees do not go to its producer");
        // Its place.
        says(refused(forge(&|l| l.head.number = 2)), "Needs");
        says(refused(forge(&|l| l.head.previous = [5; 32])), "does not follow");
        // A checkpoint that is not here says nothing against it, whatever its height: it may be one that its home had for
        // itself. Nothing is taken in from it before that is here (`29` §1.8f).
        says(refused(forge(&|l| l.head.base = 7)), "Elsewhere");
        says(refused(forge(&|l| l.head.on = [7; 32])), "Elsewhere");
        let changes: [fn(&mut LaneHead); 4] = [|head| head.time += 1, |head| head.price += 1, |head| head.lane = LaneId(2), |head| head.lane = LaneId::LIMBO];
        for change in changes {
            says(refused(forge(&|l| change(&mut l.head))), "against the time, the price or the lanes");
        }
        // What it says it has taken in.
        let (me, other) = (validator(0).public_key_bytes(), validator(1).public_key_bytes());
        says(refused(forge(&|l| l.head.names = vec![(me, 1, [0; 32])])), "not in order");
        says(refused(forge(&|l| l.head.names = vec![(other, 0, [0; 32])])), "not in order");
        says(refused(forge(&|l| l.head.names = vec![([255; 32], 1, [0; 32]), (other, 1, [0; 32])])), "not in order");
        says(refused(forge(&|l| l.head.names = vec![(other, 1, [0; 32])])), "Needs");
        // A transaction it does not carry, and one its sender never signed like that.
        says(refused(forge(&|l| l.txs.included.push(Hash256([9; 32])))), "does not carry");
        says(refused(forge(&|l| l.txs.all[0].transaction.value = Amount::from_nano(900))), "not what its sender signed");
        // Changed after it was signed, or signed by the validator but not by the enclave.
        let mut lane = good.clone();
        lane.lane.delta.credits[0].1 += 1;
        says(refused(lane), "not signed");
        let mut lane = good.clone();
        lane.signature = Enclave::start().unwrap().sign_lane(1, &lane.digest()).unwrap();
        says(refused(lane), "not signed");
    }

    /// Two lanes for one number convict; two enclaves of one validator do not, because after
    /// a restart the numbers go on from the checkpoint. The new key counts from the second
    /// checkpoint on.
    #[test]
    fn signing_twice_is_punished_and_a_restart_is_not() {
        let mut net = Net::new("twice", 3, 4);
        let cheat = validator(0).public_key_bytes();
        for node in &mut net.nodes {
            node.fund(account_of(&cheat), Amount::from_nano(1_000_000));
            node.fund(account_of(&validator(1).public_key_bytes()), Amount::from_nano(1_000_000_000));
            node.stake(account_of(&cheat), Amount::from_nano(1_000_000)).unwrap();
        }
        net.money = net.nodes[0].all_money();
        let tx = net.pay(0, 1, 5);
        // A broken enclave: two of them with one key cannot be had here, so the same receipt
        // is checked with keys that differ first.
        let one = net.nodes[0].make_lane(&mut Enclave::start().unwrap(), 0, vec![tx]).unwrap();
        let two = net.nodes[0].make_lane(&mut Enclave::start().unwrap(), 0, Vec::new()).unwrap();
        let proof = |a: &ChainLane, b: &ChainLane| bincode::serialize(&(a.receipt(), b.receipt())).unwrap();
        assert!(net.nodes[1].double_signing(&proof(&one, &two)).unwrap_err().contains("contradict"));
        assert!(net.nodes[1].double_signing(&proof(&one, &one)).is_err());
        let mut broken = Enclave::start().unwrap();
        let first = net.nodes[0].make_lane(&mut broken, 0, Vec::new()).unwrap();
        broken.forget_for_test();
        net.once_more(0);
        let tx = net.pay(0, 1, 6);
        let second = net.nodes[0].make_lane(&mut broken, 0, vec![tx]).unwrap();
        assert!(net.nodes[1].double_signing(&proof(&first, &second)).is_ok());

        net.nodes[1].report_two_lanes(&first, &second);
        assert_eq!(net.make_of_waiting(1).unwrap().txs.included.len(), 1);
        net.everybody_hears();
        let stake = |net: &Net| net.nodes[2].stake_of(account_of(&cheat)).0;
        assert_eq!(stake(&net), 1_000_000, "the lane itself takes nothing from anybody");
        net.checkpoint(1, true);
        let after = stake(&net);
        assert!(after < 1_000_000);
        // Once only.
        net.nodes[1].report_two_lanes(&second, &first);
        net.make_of_waiting(1);
        net.everybody_hears();
        net.checkpoint(1, true);
        assert_eq!(stake(&net), after);
    }

    #[test]
    fn a_new_enclave_counts_from_the_second_checkpoint_on() {
        let mut net = Net::new("restart", 2, 5);
        net.make(0, Vec::new());
        net.everybody_hears();
        net.checkpoint(0, true);
        let producer = validator(0).public_key_bytes();
        let mut fresh = Enclave::start().unwrap();
        let of_new = |net: &mut Net, fresh: &mut Enclave| {
            // Its own node would not even make one. This one does.
            let known = net.nodes[0].chain.lane_keys.clone();
            assert!(known[&producer].0 == fresh.lane_key() || net.nodes[0].make_lane(fresh, 0, Vec::new()).is_err());
            net.nodes[0].chain.lane_keys.clear();
            let lane = Arc::new(net.nodes[0].make_lane(fresh, 0, Vec::new()).unwrap());
            net.nodes[0].chain.lane_keys = known;
            net.nodes[1].add_lane(&lane)
        };
        let mut early = Enclave::start().unwrap();
        assert!(matches!(of_new(&mut net, &mut early), Err(LaneTrouble::Key(_))));
        let environment = net.nodes[0].accepted_environment(&producer).expect("its first lane showed it");
        let runs = net.nodes[0].chain.runs[&environment].clone();
        let keys = [NewKey { validator: producer, key: fresh.lane_key(), runs }];
        for node in &mut net.nodes {
            take(node, &[], &keys);
            assert!(node.lane_key_is_closing(&producer));
        }
        let mut other = Enclave::start().unwrap();
        assert!(matches!(of_new(&mut net, &mut other), Err(LaneTrouble::Key(_))));
        net.nodes.iter_mut().for_each(|node| take(node, &[], &[]));
        assert_eq!(net.nodes[1].accepted_lane_key(&producer), Some(fresh.lane_key()));
        let mut again = Enclave::start().unwrap();
        assert!(matches!(of_new(&mut net, &mut again), Err(LaneTrouble::Key(_))));
        of_new(&mut net, &mut fresh).unwrap();
        assert_eq!(net.nodes[1].lane_tip(&producer).0, 2);
    }

    /// `29` §1.0, §1.15, D30: every kind of work calculated along gives the same, and a false
    /// result shows though its evidence is genuine. It is no extra: nobody switches it on.
    #[test]
    fn every_node_calculates_without_being_told_to() {
        let mut net = Net::of_lanes("again", &[2, 2], 12);
        let contracts = net.contracts(0..4);
        for step in 0..24u8 {
            let from = step % USERS;
            let home = net.one_for(from) + usize::from(step / 2 % 2);
            net.hear(home, true);
            let txs = vec![net.pay(from, step * 5 % USERS, 1_000), net.call(from, &contracts[..=usize::from(step % 4)])];
            assert_eq!(net.make(home, txs).txs.included.len(), 2);
            if step % 6 == 5 {
                net.everybody_hears();
                net.checkpoint(0, true);
            }
        }
        // The program that ran was another one: it claims to have seen what nobody has.
        let good = net.nodes[1].make_lane(&mut net.enclaves[1], 0, Vec::new()).unwrap();
        let network = net.nodes[0].chain.genesis;
        let lane = forge(&good, &validator(1), &network, &mut net.enclaves[1], &|lane| lane.lane.delta.seen.push((ObjectId(Hash256([3; 32])), SeenAs::default())));
        let refused = net.nodes[0].add_lane(&Arc::new(lane));
        assert!(matches!(refused, Err(LaneTrouble::False(_))), "its result is not what it says: {refused:?}");
    }

    /// The enclave is broken and signs again what was changed after the lane was attested. In
    /// whatever part it was changed, everybody notices.
    #[test]
    fn a_lane_does_in_every_part_what_it_attests() {
        let mut net = Net::new("parts", 2, 9);
        let tx = net.pay(0, 1, 1_000);
        let mut enclave = Enclave::start().unwrap();
        let good = net.nodes[0].make_lane(&mut enclave, 0, vec![tx.clone()]).unwrap();
        let (some, hash) = (address(0), Hash256([7; 32]));
        let object = aevor_storage::objects::ObjectRecord::new(ObjectId(hash), some, vec![1]);
        let call = aevor_core::storage::WaitingCall { tx, price: 1, set_aside: Amount(5), balance: Amount(5), since: 0, by: some };
        type Change = Box<dyn Fn(&mut ChainLane)>;
        let changes: Vec<(&str, Change)> = vec![
            ("balances", Box::new(move |l| l.lane.delta.balances[0].1 += 1)),
            ("credits", Box::new(move |l| l.lane.delta.credits[0].1 += 1)),
            ("stakes", Box::new(move |l| l.lane.delta.stakes.push((some, 5)))),
            ("delegations", Box::new(move |l| l.lane.delta.delegations.push((some, vec![(some, 5)])))),
            ("the version used last", Box::new(move |l| l.lane.delta.nonces[0].2 += 9)),
            ("the version before", Box::new(move |l| l.lane.delta.nonces[0].1 += 1)),
            ("withdrawals", Box::new(move |l| l.lane.delta.unbondings.push((some, 5, 9)))),
            ("cuts", Box::new(move |l| l.lane.delta.unbonding_cuts.push((some, 5, 9)))),
            ("what it took from the state", Box::new(move |l| l.lane.delta.seen.push((ObjectId(hash), SeenAs::default())))),
            ("what it looked at", Box::new(move |l| l.lane.delta.looked_at.push((ObjectId(hash), SeenAs::default())))),
            ("objects", Box::new({ let object = object.clone(); move |l| l.lane.delta.objects.push(object.clone()) })),
            ("code", Box::new(move |l| l.lane.delta.contract_code.push(object.clone()))),
            ("calls that wait", Box::new(move |l| l.lane.delta.calls.waits.push((some, call.clone())))),
            ("an account that goes elsewhere", Box::new(move |l| l.lane.delta.switches.accounts.push((some, LaneId(1))))),
            ("a thing that goes elsewhere", Box::new(move |l| l.lane.delta.switches.objects.push((ObjectId(hash), LaneId(1))))),
            ("requests", Box::new(move |l| l.lane.delta.requests.joining.push(some))),
            ("transactions", Box::new(move |l| l.txs.included.clear())),
            ("events", Box::new(move |l| l.txs.events.push((hash, 1, 1)))),
        ];
        for (part, change) in changes {
            let mut lane = good.clone();
            change(&mut lane);
            enclave.forget_for_test();
            lane.signature = enclave.sign_lane(lane.head.number, &lane.digest()).unwrap();
            assert!(lane.is_signed(&net.nodes[1].chain.genesis), "{part}: the enclave did sign it");
            let error = net.nodes[1].check_lane_alone(&lane).unwrap_err().to_string();
            assert!(error.contains("not the ones it attests"), "{part}: {error}");
        }
        // The fees, the producer and the place are part of what the validator itself signed.
        let resign: Vec<(&str, Change)> = vec![
            ("fees", Box::new(|l| l.lane.attestation.settled_fees += 1)),
            ("another validator", Box::new(|l| l.lane.producer = Hash256(validator(1).public_key_bytes()))),
            ("another validator, attested", Box::new(|l| l.lane.attestation.producer = Hash256(validator(1).public_key_bytes()))),
            ("half a signature", Box::new(|l| l.lane.attestation.signature.truncate(32))),
            ("another lane", Box::new(|l| l.head.lane = LaneId(2))),
            ("another price", Box::new(|l| l.head.price += 1)),
            ("what it had taken in", Box::new(|l| l.head.names.push((validator(1).public_key_bytes(), 1, [0; 32])))),
        ];
        for (part, change) in resign {
            let mut lane = good.clone();
            change(&mut lane);
            enclave.forget_for_test();
            lane.signature = enclave.sign_lane(lane.head.number, &lane.digest()).unwrap();
            assert!(net.nodes[1].check_lane_alone(&lane).is_err(), "{part}");
        }
        assert!(net.nodes[1].check_lane_alone(&good).is_ok());
    }

    /// Signatures are checked once, on the way in. A lane of what waits is the same as one whose
    /// transactions are all checked again, and nothing false gets in by any other way.
    #[test]
    fn what_waits_was_checked_and_nothing_false_gets_among_it() {
        let mut net = Net::new("checked", 1, 9);
        let txs: Vec<_> = (0..USERS).map(|from| net.pay(from, (from + 1) % USERS, 1_000 + u128::from(from))).collect();
        let mut again = net.nodes[0].make_lane(&mut Enclave::start().unwrap(), 0, txs.clone()).unwrap();
        for tx in &txs {
            assert!(net.nodes[0].submit(tx.clone()));
        }
        let mut waiting = net.nodes[0].make_lane_of_waiting(&mut Enclave::start().unwrap(), 0).unwrap().unwrap();
        assert_eq!(net.nodes[0].pending_count(), 0);
        for lane in [&mut again, &mut waiting] {
            lane.txs.included.sort_unstable_by_key(|hash| hash.0);
        }
        assert_eq!(again.lane.delta, waiting.lane.delta);
        assert_eq!((again.txs.included, again.txs.failed), (waiting.txs.included, waiting.txs.failed));
        assert!(net.nodes[0].make_lane_of_waiting(&mut Enclave::start().unwrap(), 0).unwrap().is_none(), "nothing waits");

        // Another amount than was signed, with the hash that belongs to it; and no signature.
        let mut dearer = txs[0].clone();
        dearer.transaction.value = Amount::from_nano(9_000);
        let mut hasher = Blake3Hasher::new();
        hasher.update(&dearer.transaction.signing_bytes());
        dearer.transaction.hash = hasher.finalize().0;
        let mut unsigned = txs[1].clone();
        unsigned.signature = txs[0].signature.clone();
        for false_one in [dearer, unsigned] {
            let node = &mut net.nodes[0];
            assert!(!node.submit(false_one.clone()));
            node.requeue(&false_one);
            assert_eq!(node.pending_count(), 0, "nor out of a file");
            let lane = node.make_lane(&mut Enclave::start().unwrap(), 0, vec![false_one]).unwrap();
            assert!(lane.txs.included.is_empty() && lane.lane.delta.balances.is_empty());
        }
    }

    /// Payments side by side do exactly what they do one after the other, whatever senders try:
    /// more than they have, a version twice, backwards or left out, nothing at all, to nobody, several in a
    /// row, and among programs and stakes of the same sender and of others.
    #[test]
    fn payments_side_by_side_do_what_they_do_one_after_the_other() {
        let (mut failed_ones, mut left_out) = (0, 0);
        for seed in 1..=12u64 {
            let mut net = Net::new("side", 1, seed);
            let contract = net.contracts(0..1)[0];
            let mut txs = Vec::new();
            for _ in 0..400 {
                let from = u8::try_from(net.dice.roll(usize::from(USERS))).unwrap();
                let to = u8::try_from(net.dice.roll(usize::from(USERS))).unwrap();
                let version = &mut net.signed[usize::from(from)];
                match net.dice.roll(40) {
                    0..=3 => *version = version.saturating_sub(1),
                    // Whoever leaves one out has to come back to it.
                    4 => *version += 1,
                    5 | 6 => *version = version.saturating_sub(3),
                    _ => {}
                }
                let mixed = from < 3;
                let tx = match net.dice.roll(12) {
                    0 => net.pay(from, to, 0),
                    1 => net.pay(from, to, 9_900_000_000),
                    2 => net.sign(from, Some(TransactionType::Transfer), &[], &[], vec![1, 2, 3], 5),
                    3 if mixed => net.call(from, &[contract]),
                    4 if mixed => net.sign(from, Some(TransactionType::Stake), &[], &[], Vec::new(), 700),
                    _ => net.pay(from, to, 1 + u128::from(seed) * 1_000_003),
                };
                txs.push(tx);
            }
            let node = &mut net.nodes[0];
            let mut made = [false, true].map(|one_by_one| {
                node.one_by_one = one_by_one;
                net.enclaves[0].forget_for_test();
                let lane = node.make_lane(&mut net.enclaves[0], 0, txs.clone()).unwrap();
                let not_yet: BTreeSet<Hash> = std::mem::take(&mut node.not_yet).into_iter().map(|hash| hash.0).collect();
                (lane, not_yet)
            });
            for (lane, _) in &mut made {
                lane.lane.delta.credits.sort_unstable();
                lane.txs.included.sort_unstable_by_key(|hash| hash.0);
                lane.txs.failed.sort_unstable_by_key(|(hash, _)| hash.0);
            }
            let [(side, side_left), (one, one_left)] = made;
            assert_eq!(side.lane.delta, one.lane.delta, "seed {seed}");
            assert_eq!(side.lane.attestation.settled_fees, one.lane.attestation.settled_fees);
            assert_eq!((&side.txs.included, &side.txs.failed), (&one.txs.included, &one.txs.failed));
            assert_eq!(side_left, one_left, "what has to wait for an earlier version");
            assert!(side.txs.included.len() > 50);
            failed_ones += side.txs.failed.len();
            left_out += side_left.len();
        }
        assert!(failed_ones > 100 && left_out > 20, "some of them have to fail or wait: {failed_ones}, {left_out}");
    }

    /// Users pay, call contracts, make things, give them away and switch lanes. They give what they sign to one home of
    /// their lane or to several, and now and then sign one version twice. Homes hear each other late and in any order, and
    /// checkpoints weave in all or a part. `taken_off`: after a while governance takes the last lane off, and those whose
    /// accounts lay there sign themselves into another one.
    ///
    /// Whoever has the same strands sees the same preview, and at every checkpoint all have the same state with all the
    /// money in it. In the end every version of an account has been used by one signature and no more, each call that
    /// succeeded has run once, and nothing waits. (`docs/review/models/object_path.py` tries the same rules in more
    /// networks.) Returns how many versions were signed twice, how many calls ran, and how many accounts switched lanes.
    fn everything_at_once(tag: &str, lanes: &[u8], seed: u64, taken_off: bool) -> [usize; 3] {
        let mut net = Net::of_lanes(tag, lanes, seed);
        let (validators, count) = (net.nodes.len(), u32::try_from(lanes.len()).unwrap());
        let contracts = net.contracts(0..4);
        let (mut all, mut twins, mut things): (Vec<(u8, SignedTransaction, Vec<usize>)>, Vec<[Hash256; 2]>, Vec<ObjectId>) = Default::default();
        // Where somebody is on its way to, with what it has signed for that.
        let mut moving: BTreeMap<u8, (Hash256, LaneId)> = BTreeMap::new();
        let mut switched = 0;
        let mut approved: Vec<LaneId> = (1..=count).map(LaneId).collect();
        let homes = |net: &Net, lane: LaneId| -> Vec<usize> { (0..validators).filter(|v| net.nodes[*v].own_lane() == lane).collect() };
        for step in 0..70 {
            let v = net.dice.roll(validators);
            net.hear(v, false);
            for _ in 0..net.dice.roll(4) {
                let from = u8::try_from(net.dice.roll(usize::from(USERS))).unwrap();
                let u = usize::from(from);
                if let Some((hash, _)) = moving.get(&from).copied() {
                    if net.nodes[0].transaction_outcome(hash).is_none() {
                        continue;
                    }
                    moving.remove(&from);
                    net.lanes[u] = net.nodes[0].lane_of(&address(from));
                    switched += 1;
                }
                let kind = if net.lanes[u] == LaneId::LIMBO { 0 } else { net.dice.roll(14) };
                let mut at = homes(&net, net.lanes[u]);
                let mut some = Vec::new();
                let tx = match kind {
                    0 if approved.len() > 1 || net.lanes[u] == LaneId::LIMBO => {
                        let others: Vec<LaneId> = approved.iter().copied().filter(|lane| *lane != net.lanes[u]).collect();
                        let to = others[net.dice.roll(others.len())];
                        if net.lanes[u] == LaneId::LIMBO {
                            at = homes(&net, to);
                        }
                        let tx = net.switch(from, to, true, &[]);
                        moving.insert(from, (tx.hash(), to));
                        tx
                    }
                    1 => {
                        let (tx, thing) = net.create(from);
                        things.push(thing);
                        tx
                    }
                    2 if !things.is_empty() => {
                        let (thing, to) = (things[net.dice.roll(things.len())], u8::try_from(net.dice.roll(usize::from(USERS))).unwrap());
                        net.give(from, thing, to)
                    }
                    3..=7 => {
                        some = (0..contracts.len()).filter(|_| net.dice.roll(2) == 0).collect();
                        some.is_empty().then(|| some.push(0));
                        net.call(from, &some.iter().map(|c| contracts[*c]).collect::<Vec<_>>())
                    }
                    _ => {
                        // Now and then nearly all it has, so that it lives on what others send.
                        let has = net.balance(v, from);
                        let amount = if kind < 10 && has > 600_000_000 { has - 500_000_000 } else { 1_000 };
                        let to = u8::try_from(net.dice.roll(usize::from(USERS))).unwrap();
                        net.pay(from, to, amount)
                    }
                };
                let (begin, times) = (net.dice.roll(at.len()), 1 + net.dice.roll(at.len()));
                let mut given = false;
                for n in 0..times {
                    given |= net.nodes[at[(begin + n) % at.len()]].submit(tx.clone());
                }
                if !given {
                    // Nobody takes it up, because there is no money for it. It has used no version.
                    net.once_more(from);
                    moving.remove(&from);
                    continue;
                }
                let hash = tx.hash();
                all.push((from, tx, some));
                if !moving.contains_key(&from) && net.dice.roll(5) == 0 {
                    net.once_more(from);
                    let to = u8::try_from(net.dice.roll(usize::from(USERS))).unwrap();
                    let other = net.pay(from, to, 2_000 + u128::from(seed));
                    let there = at[net.dice.roll(at.len())];
                    let _ = net.nodes[there].submit(other.clone());
                    twins.push([hash, other.hash()]);
                    all.push((from, other, Vec::new()));
                }
            }
            if net.nodes[v].own_lane() != LaneId::LIMBO {
                net.make_of_waiting(v);
            }
            if step % 7 == 6 {
                let by = net.dice.roll(validators);
                net.everybody_hears();
                if taken_off && step == 34 {
                    let gone = approved.pop().unwrap();
                    let platform = PLATFORMS[lanes.len() - 1];
                    net.checkpoint_and_then(by, false, |node| node.take_off_for_test(platform));
                    // What was signed for that lane, or to get there, ends with it. They ask how things stand.
                    for from in 0..USERS {
                        let u = usize::from(from);
                        if net.lanes[u] == gone || moving.get(&from).is_some_and(|(_, to)| *to == gone) {
                            moving.remove(&from);
                            net.signed[u] = net.nodes[0].ledger.version(&address(from));
                            net.lanes[u] = net.nodes[0].lane_of(&address(from));
                        }
                    }
                } else {
                    net.checkpoint(by, step % 2 == 0);
                }
            }
        }
        let working: Vec<usize> = (0..validators).filter(|v| net.nodes[*v].own_lane() != LaneId::LIMBO).collect();
        for round in 0.. {
            assert!(round < 40, "seed {seed}: it does not come to an end");
            for v in &working {
                net.hear(*v, true);
                net.make_of_waiting(*v);
            }
            net.everybody_hears();
            net.checkpoint(working[round % working.len()], true);
            let mut signs = false;
            for from in 0..USERS {
                // Something was let go because its money had gone meanwhile, and what follows waits for its version. Its
                // user signs something else for it.
                let (u, account) = (usize::from(from), address(from));
                let next = net.nodes[0].ledger.version(&account) + 1;
                net.lanes[u] = net.nodes[0].lane_of(&account);
                if next > net.signed[u] || net.lanes[u] == LaneId::LIMBO || net.nodes.iter().any(|e| e.mempool.at(&account, next).is_some()) {
                    continue;
                }
                let last = std::mem::replace(&mut net.signed[u], next - 1);
                let tx = net.pay(from, from, 1);
                net.signed[u] = last;
                let at = net.one_for(from);
                assert!(net.nodes[at].submit(tx.clone()), "seed {seed}");
                all.push((from, tx, Vec::new()));
                signs = true;
            }
            if !signs && net.nodes.iter().all(|e| e.pending_count() == 0 && e.lanes_ahead().is_empty() && e.no_calls_under_way()) {
                break;
            }
        }
        let outcome = |e: &NodeEngine, hash: Hash256| e.transaction_outcome(hash).map(|outcome| outcome.succeeded);
        for (_, tx, _) in &all {
            let told: BTreeSet<Option<bool>> = net.nodes.iter().map(|e| outcome(e, tx.hash())).collect();
            assert_eq!(told.len(), 1, "seed {seed}");
        }
        let e = &net.nodes[0];
        for [one, other] in &twins {
            assert!(outcome(e, *one).is_none() || outcome(e, *other).is_none(), "seed {seed}: both signatures for one version count");
        }
        let mut ran = vec![0; contracts.len()];
        let mut calls = 0;
        for (_, tx, some) in all.iter().filter(|(_, tx, _)| outcome(e, tx.hash()) == Some(true)) {
            some.iter().for_each(|c| ran[*c] += 1);
            calls += usize::from(!some.is_empty() && !tx.transaction.payload.is_empty());
        }
        assert_eq!(contracts.iter().map(|c| net.count(c)).collect::<Vec<_>>(), ran, "seed {seed}: calls ran twice, or were lost");
        for from in 0..USERS {
            let used: BTreeSet<Hash> = all.iter().filter(|(who, tx, _)| *who == from && outcome(e, tx.hash()).is_some()).map(|(_, tx, _)| tx.hash().0).collect();
            // The first four have deployed a contract before.
            let before = u64::from(from < 4);
            assert_eq!(used.len() as u64 + before, e.ledger.version(&address(from)), "seed {seed}: one version, one use");
        }
        [twins.len(), calls, switched]
    }

    /// L8, U4, U6 and U8, `29` §1.4a, §1.5: see [`everything_at_once`].
    #[test]
    fn nodes_agree_in_whatever_order_lanes_arrive() {
        let mut seen = [0; 3];
        for seed in 1..=8 {
            let lanes: &[u8] = [&[4][..], &[2, 2], &[3, 1], &[1, 1, 2]][usize::try_from(seed).unwrap() % 4];
            let more = everything_at_once("agree", lanes, seed, false);
            seen = std::array::from_fn(|n| seen[n] + more[n]);
        }
        assert!(seen.iter().all(|n| *n > 20), "{seen:?}");
    }

    /// The same, and a lane is taken off while pieces of it lie in no checkpoint yet (E9, E10, X13).
    #[test]
    fn nodes_agree_while_a_lane_is_taken_off() {
        let mut seen = [0; 3];
        for seed in 11..=18 {
            let lanes: &[u8] = [&[2, 2][..], &[2, 1], &[1, 1, 2]][usize::try_from(seed).unwrap() % 3];
            let more = everything_at_once("taken-off", lanes, seed, true);
            seen = std::array::from_fn(|n| seen[n] + more[n]);
        }
        assert!(seen.iter().all(|n| *n > 20), "{seen:?}");
    }

    /// X2, `29` §1.5: contracts that choose what they touch only when they run, declared as a whole, among
    /// others whose objects are named, and programs that look at what may lie elsewhere: all
    /// nodes agree in whatever order lanes arrive, nothing is lost, and every call ends well.
    #[test]
    fn whole_contracts_and_looks_elsewhere_are_the_same_on_every_node() {
        for seed in 21..=25u64 {
            let mut net = Net::of_lanes("whole", if seed % 2 == 0 { &[4] } else { &[2, 2] }, seed);
            let mut contracts = Vec::new();
            for from in 0..6 {
                let (tx, at) = if from % 2 == 0 { net.deploy_chooser(from) } else { net.deploy(from) };
                net.make(net.one_for(from), vec![tx]);
                contracts.push(at);
            }
            net.everybody_hears();
            net.checkpoint(0, true);
            let (mut calls, mut expected) = (Vec::new(), vec![0u64; contracts.len()]);
            for step in 0..50 {
                let v = net.dice.roll(4);
                net.hear(v, false);
                for from in (0..USERS).filter(|u| net.nodes[v].own_lane() == net.lanes[usize::from(*u)]).collect::<Vec<_>>() {
                    if net.dice.roll(3) > 0 {
                        continue;
                    }
                    let mut some: Vec<usize> = (0..contracts.len()).filter(|_| net.dice.roll(3) == 0).collect();
                    let named = net.dice.roll(2) == 0;
                    some.retain(|c| !named || c % 2 == 1);
                    if some.is_empty() {
                        continue;
                    }
                    some.iter().for_each(|c| expected[*c] += 1);
                    let which: Vec<Address> = some.iter().map(|c| contracts[*c]).collect();
                    let looks: Vec<ObjectId> = contracts.iter().filter(|_| net.dice.roll(2) == 0).map(|c| slot_object_id(c, &KEY)).collect();
                    let tx = if named { net.call(from, &which) } else { net.call_whole(from, &which, &looks) };
                    calls.push(tx.hash());
                    assert!(net.nodes[v].submit(tx));
                }
                net.make_of_waiting(v);
                if step % 7 == 6 {
                    let by = net.dice.roll(4);
                    net.everybody_hears();
                    net.checkpoint(by, step % 2 == 0);
                }
            }
            for round in 0.. {
                assert!(round < 40, "calls do not end");
                for v in 0..4 {
                    net.hear(v, true);
                    net.make_of_waiting(v);
                }
                net.everybody_hears();
                net.checkpoint(0, true);
                if net.nodes.iter().all(|e| e.pending_count() == 0 && e.lanes_ahead().is_empty()) {
                    break;
                }
            }
            for hash in &calls {
                let outcome = net.nodes[1].transaction_outcome(*hash).expect("every call has an end");
                assert!(outcome.succeeded, "{outcome:?}");
            }
            assert_eq!(contracts.iter().map(|c| net.count(c)).collect::<Vec<_>>(), expected, "seed {seed}");
            for (contract, count) in contracts.iter().zip(&expected).step_by(2) {
                for n in 1..=count + 1 {
                    let mut key = [0; 32];
                    key[..8].copy_from_slice(&n.to_be_bytes());
                    assert_eq!(net.nodes[2].object(&slot_object_id(contract, &key)).is_some(), n <= *count);
                }
            }
            assert!(calls.len() > 20 && expected.iter().all(|count| *count > 0));
        }
    }

    /// Made for one network, a lane is worth nothing on another.
    #[test]
    fn a_lane_belongs_to_one_network() {
        let mut net = Net::new("one-network", 2, 9);
        let lane = net.nodes[0].make_lane(&mut Enclave::start().unwrap(), 0, Vec::new()).unwrap();
        assert!(net.nodes[1].check_lane_alone(&lane).is_ok());
        net.nodes[1].chain.genesis = Hash256([1; 32]);
        assert!(net.nodes[1].check_lane_alone(&lane).is_err());
    }
}
