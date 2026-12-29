//! Lanes that wait for nobody (`29` §1.5).
//!
//! Every validator has a chain of lanes of its own. A lane names the one before and the
//! checkpoint it builds on, and needs nothing else. So it can be applied in whatever order the
//! lanes of different homes arrive. Within a home everything counts at once; what goes to another
//! home is on its way until a checkpoint weaves the lane in, and arrives with it.
//!
//! The engine's state is that of the newest checkpoint. Lanes since then are applied on top
//! of it and taken back when the next one comes. It covers some of them, in an order everybody
//! works out alike, and the rest goes on top again.
//!
//! What concerns the whole network (who joins, the rules, punishments) a lane only asks for.
//! It takes effect with the checkpoint, so no lane runs twice and none changes what is at
//! home elsewhere.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use rayon::prelude::*;

use aevor_core::primitives::{Address, Amount, Hash256, PublicKey};
use aevor_consensus::slashing::SlashingEvidence;
use aevor_core::transaction::SignedTransaction;
use aevor_crypto::hash::Blake3Hasher;
use aevor_tee::enclave::Enclave;
use serde::{Deserialize, Serialize};

use super::along::Calculated;
use super::calls::{place, CallChanges};
use super::{ledger, transactions_commitment, LaneBlock, LaneTxs, NodeEngine, StateDelta, VerifiedLane, BURN_ADDRESS, REPORTER_SHARE};
use crate::{NodeError, NodeResult};

pub(crate) type Hash = [u8; 32];

/// Where a lane belongs. The attestation binds it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaneHead {
    /// Its place in the chain of its validator, from 1.
    pub number: u64,
    /// The digest of the lane before; zero for the first.
    pub previous: Hash,
    /// The checkpoint it builds on: its height and its block. Everything from other homes, the
    /// time and the price are as they are there.
    pub base: u64,
    pub on: Hash,
    /// The chain's time in that checkpoint, in milliseconds. This is the time of the lane. It may
    /// be up to an epoch old, so it does not prove when the lane was made.
    pub time: u64,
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
}

/// The hash of a lane's changes and its digest, once somebody asked. A copy works them out for
/// itself, so one that is changed never has those of another.
#[derive(Debug, Default)]
struct Fingerprint {
    hashes: std::sync::OnceLock<(Hash, Hash)>,
    /// See [`ChainLane::mentioned`].
    mentioned: std::sync::OnceLock<Vec<(Hash256, Option<Address>)>>,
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

    /// The transactions it says it ran, first those that succeeded, and who sent them; `None`
    /// for one it does not carry itself, as a call from elsewhere.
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
#[derive(Clone, Copy, Debug)]
pub struct NewKey {
    pub validator: Hash,
    pub key: Hash,
    /// What it runs in and what it runs; see [`NodeEngine::environment_in`].
    pub environment: Hash,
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

/// What a lane sends to accounts at home elsewhere.
#[derive(Debug, Default)]
struct Sent {
    credits: Vec<(Address, u128)>,
    calls: CallChanges,
    /// The time of the lane: when its calls set out.
    time: u64,
}

/// The lanes applied since the newest checkpoint.
#[derive(Clone, Debug, Default)]
pub(crate) struct LaneState {
    /// The newest of each validator: number and digest.
    tips: BTreeMap<Hash, (u64, Hash)>,
    /// What they sent to other homes, by validator and number. It is on its way until the
    /// checkpoint that weaves the lane in.
    sent: BTreeMap<(Hash, u64), Arc<Sent>>,
}

/// The state on top of the newest checkpoint.
pub(crate) struct Ahead {
    pub start: ledger::Start,
    pub lanes: Vec<Arc<ChainLane>>,
    /// Objects as the checkpoint has them, where lanes changed them since.
    pub replaced: HashMap<aevor_core::primitives::ObjectId, Option<Vec<u8>>>,
}

impl std::fmt::Debug for Ahead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ahead").field("lanes", &self.lanes.len()).finish_non_exhaustive()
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
    /// It does not hold here, or this node cannot tell: the lane builds on a checkpoint that is not on
    /// this path, or was too long ago, and on the present one its result does not come out.
    Elsewhere(NodeError),
    /// It comes from an enclave whose key this path does not know, or not yet: a checkpoint takes it in first.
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
        let tip = self.lane_state.tips.get(producer).or_else(|| self.chain.lane_tips.get(producer));
        tip.copied().unwrap_or_default()
    }

    /// The newest lane of this validator that a checkpoint covers.
    #[must_use]
    pub fn covered_tip(&self, producer: &Hash) -> (u64, Hash) {
        self.chain.lane_tips.get(producer).copied().unwrap_or_default()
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
        evidence.verify(&self.chain.trust_roots).ok().map(|enclave| enclave.environment())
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

    /// Whether a new lane would do anything: transactions or calls wait here.
    #[must_use]
    pub fn has_work(&self) -> bool {
        self.pending_count() > 0 || self.calls_wait_here()
    }

    /// Carry out what was sent to the accounts that `here` picks.
    fn receive_for(&mut self, sent: &Sent, here: impl Fn(&Self, &Address) -> bool + Sync) {
        let credits: Vec<(Address, u128)> = sent.credits.par_iter().with_min_len(512).filter(|(account, _)| here(self, account)).copied().collect();
        self.ledger.credit_many(&credits);
        let changes = CallChanges {
            passed: sent.calls.passed.iter().filter(|(at, _)| here(self, at)).cloned().collect(),
            returned: sent.calls.returned.iter().filter(|(id, _)| here(self, &place(&id.0 .0))).copied().collect(),
            ..CallChanges::default()
        };
        self.apply_calls_at(&changes, sent.time);
    }

    /// Make this validator's next lane out of `txs`, and have the enclave sign it. It is not
    /// applied yet.
    ///
    /// # Errors
    /// The programs cannot be run, the registered TEE makes no report, or the enclave has
    /// signed this number already.
    pub fn make_lane(&mut self, enclave: &mut Enclave, lane_id: u32, txs: Vec<SignedTransaction>) -> NodeResult<ChainLane> {
        self.make_lane_of(enclave, lane_id, txs, false)
    }

    /// As [`Self::make_lane`], with what waits here. The same accepted code checked the
    /// signature of each when it came in, and only that code can put anything on the waiting
    /// list, so they are not checked a second time. The list belongs inside the TEE like the
    /// lane key does. `None` if there is nothing to do.
    ///
    /// # Errors
    /// As [`Self::make_lane`]. What waited waits again then.
    pub fn make_lane_of_waiting(&mut self, enclave: &mut Enclave, lane_id: u32) -> NodeResult<Option<ChainLane>> {
        let txs = self.drain_mempool();
        if txs.is_empty() && !self.calls_wait_here() {
            return Ok(None);
        }
        match self.make_lane_of(enclave, lane_id, txs.clone(), true) {
            Ok(lane) => Ok(Some(lane)),
            Err(error) => {
                for tx in txs {
                    self.put_back(tx);
                }
                Err(error)
            }
        }
    }

    fn make_lane_of(&mut self, enclave: &mut Enclave, lane_id: u32, txs: Vec<SignedTransaction>, checked: bool) -> NodeResult<ChainLane> {
        let me = self.attestation_key.public_key_bytes();
        if self.accepted_lane_key(&me).is_some_and(|key| key != enclave.lane_key()) {
            return Err(NodeError::SubsystemCrash {
                subsystem: "attestation".to_string(),
                reason: "the network does not know this enclave's key yet".to_string(),
            });
        }
        let (number, previous) = self.lane_tip(&me);
        let on = self.newest_block().0;
        let head = LaneHead { number: number + 1, previous, base: self.chain.height, on, time: self.chain.time, lane_key: enclave.lane_key() };
        let position = head.hash(&self.chain.genesis);
        let kept = txs.clone();
        let (lane, txs) = self.on_trial(|engine| {
            engine.look_from_the_checkpoint(&txs)?;
            engine.building_at = position;
            engine.governed.clear();
            engine.making = Some(Making { previous, checked, reports: Vec::new() });
            let produced = engine.produce_attested_batch(txs);
            engine.making = None;
            engine.building_at = [0; 32];
            let (_, attestation, delta) = produced?;
            let lane = LaneBlock { lane_id, producer: attestation.producer, attestation, delta };
            let txs = LaneTxs {
                all: kept,
                included: std::mem::take(&mut engine.last_included),
                failed: std::mem::take(&mut engine.last_failed),
                events: std::mem::take(&mut engine.last_events),
            };
            Ok::<_, NodeError>((lane, txs))
        })?;
        let signature = enclave.sign_lane(head.number, &lane.digest()).map_err(|e| NodeError::SubsystemCrash {
            subsystem: "attestation".to_string(),
            reason: e.to_string(),
        })?;
        let lane = ChainLane { head, lane, signature, txs, known: Fingerprint::default() };
        self.made(&lane);
        Ok(lane)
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
        if !self.platform_is_permitted(a.platform()) || !self.declared_platform_is_proven(a) {
            return Err(wrong(lane, "its TEE is not the one its validator registered, or not accepted here"));
        }
        let bound = StateDelta::balance_commitment(&d.balances, &d.credits, &d.calls, &d.requests) == a.balance_commitment
            && StateDelta::stake_commitment(&d.stakes) == a.stake_commitment
            && StateDelta::delegation_commitment(&d.delegations) == a.delegation_commitment
            && StateDelta::nonce_commitment(&d.nonces) == a.nonce_commitment
            && StateDelta::contract_code_commitment(&d.contract_code) == a.contract_code_commitment
            && StateDelta::read_commitment(&d.seen) == a.read_commitment
            && StateDelta::unbonding_commitment(&d.unbondings, &d.unbonding_cuts) == a.unbonding_commitment
            && transactions_commitment(&lane.txs.included, &lane.txs.failed, &lane.txs.events) == a.tx_commitment
            && d.changed_root() == a.new_root;
        if !bound {
            return Err(wrong(lane, "its changes are not the ones it attests"));
        }
        if a.settled_fees > 0 && !d.credits.contains(&(account_of(&lane.producer()), a.settled_fees)) {
            return Err(wrong(lane, "its fees do not go to its producer"));
        }
        if !d.unbonding_cuts.is_empty() {
            return Err(wrong(lane, "only a checkpoint punishes"));
        }
        if lane.txs.all.iter().any(|tx| tx.transaction.chain_id != self.chain_id) {
            return Err(wrong(lane, "it carries another network's transaction"));
        }
        // Worked out here, where lanes are checked side by side.
        let _ = lane.mentioned();
        // Everybody shows its transactions as they are here, and a call runs as it is here.
        let passed = d.calls.passed.iter().map(|(_, call)| &call.tx);
        if !lane.txs.all.par_iter().with_min_len(64).chain(passed.par_bridge()).all(is_as_signed) {
            return Err(wrong(lane, "a transaction in it is not what its sender signed"));
        }
        Ok(())
    }

    /// Apply a lane on top of the newest checkpoint. Its evidence must have been accepted.
    ///
    /// # Errors
    /// It needs another first, is old, or false. Nothing of it stays then.
    pub fn add_lane(&mut self, lane: &Arc<ChainLane>) -> Result<(), LaneTrouble> {
        self.fits(lane)?;
        if self.ahead.is_none() {
            let start = self.begin();
            self.ahead = Some(Ahead { start, lanes: Vec::new(), replaced: HashMap::new() });
        }
        // Its own it has calculated when it made them.
        let own = lane.producer() == self.attestation_key.public_key_bytes() && self.is_on_path(lane.head.base, &lane.head.on);
        if !own {
            match self.calculate(lane, &[]) {
                Calculated::Same => {}
                Calculated::Different(error) => return Err(LaneTrouble::False(error)),
                Calculated::NotYet(error) | Calculated::CannotTell(error) => return Err(LaneTrouble::Elsewhere(error)),
            }
        }
        self.replaced_objects = Some(HashMap::new());
        let applied = self.as_one(|engine| engine.apply_chain_lane(lane));
        let replaced = self.replaced_objects.take().unwrap_or_default();
        applied?;
        if let Some(ahead) = &mut self.ahead {
            for (id, before) in replaced {
                ahead.replaced.entry(id).or_insert(before);
            }
            ahead.lanes.push(lane.clone());
        }
        Ok(())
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
        // It needs a checkpoint that is not there yet. How old it is does not matter (`29` §1.8a):
        // calculating it tells whether it holds.
        if head.base > self.chain.height {
            return Err(LaneTrouble::Old);
        }
        if self.accepted_lane_key(&producer).is_some_and(|key| key != head.lane_key) {
            // In one part of a cut network another enclave can have taken its place meanwhile. What this one had
            // shared in the other part stands (`29` §1.8, rule 7, §1.8f), if this node has calculated it on the very
            // checkpoint it names, where that enclave was accepted. Here, where it has been replaced, it signs
            // nothing more: nobody runs two at once.
            if self.is_on_path(head.base, &head.on) || self.is_out_of_reach((head.base, head.on)) {
                return Err(LaneTrouble::Key(wrong(lane, "comes from an enclave the network does not know")));
            }
            if !self.has_calculated_there(lane) {
                return Err(LaneTrouble::Elsewhere(wrong(lane, "names a checkpoint that this node does not have yet")));
            }
        }
        let named = self.along.past.iter().find(|past| past.height == head.base).map(|past| past.chain.time);
        let named = if head.base == self.chain.height { Some(self.chain.time) } else { named };
        if self.is_on_path(head.base, &head.on) && (head.time > self.chain.time || named.is_some_and(|time| time != head.time)) {
            return Err(wrong(lane, "names another time than its checkpoint has").into());
        }
        Ok(())
    }

    /// Check a lane against the state and carry it out. What it sends to other homes is on its way
    /// until the checkpoint that weaves it in.
    pub(super) fn apply_chain_lane(&mut self, lane: &ChainLane) -> NodeResult<()> {
        let (producer, head) = (lane.producer(), &lane.head);
        let home = account_of(&producer);
        let block = &lane.lane;
        // Who is home to what is told by the checkpoint it names, like price and time (`29` §1.8f). If that is one of the
        // other part of a cut network, it was looked at there, when the lane was calculated from it.
        if self.is_on_path(head.base, &head.on) || !self.has_calculated_there(lane) {
            self.check_homes_at(block, head.time, true)?;
        }
        if !self.nonces_are_genuinely_valid(&block.delta.nonces) {
            return Err(wrong(lane, "uses a nonce again"));
        }
        let of = |table: &ledger::Table<Amount>, account: &Address| table.get(account).map_or(0, |amount| amount.0);
        let money = block.delta.conservation_report(
            |account| of(&self.ledger.balances, account),
            |account| of(&self.ledger.stakes, account),
            block.attestation.settled_fees,
            block.attestation.issuance,
        );
        if !money.holds() || block.attestation.issuance != 0 {
            return Err(wrong(lane, &format!("does not add up: {money}")));
        }
        let called = self.calls_taken_by(block);
        let from_elsewhere: std::collections::HashSet<Hash256> = called.iter().map(|tx| tx.transaction.hash).collect();
        if !lane.mentioned().iter().all(|(hash, sender)| sender.is_some() || from_elsewhere.contains(hash)) {
            return Err(wrong(lane, "mentions transactions it does not carry"));
        }

        let d = &block.delta;
        self.apply_owned_delta(&d.objects, &d.balances, &d.stakes, &d.delegations, &d.nonces, &d.contract_code)?;
        self.apply_unbondings(&d.unbondings, &d.unbonding_cuts);
        let own = CallChanges { taken: d.calls.taken.clone(), lent: d.calls.lent.clone(), ..CallChanges::default() };
        self.apply_calls_at(&own, head.time);
        // What stays at home counts at once; the rest is on its way.
        let sent = Sent {
            credits: d.credits.clone(),
            calls: CallChanges { passed: d.calls.passed.clone(), returned: d.calls.returned.clone(), ..CallChanges::default() },
            time: head.time,
        };
        self.receive_for(&sent, |engine, account| engine.homes.of(account).is_none_or(|h| *h == home));
        self.lane_state.sent.insert((producer, head.number), Arc::new(sent));
        self.lane_state.tips.insert(producer, (head.number, lane.digest()));
        Ok(())
    }

    /// The order in which a checkpoint applies its lanes: every lane after those it needs,
    /// and otherwise by validator. `None` if one is missing.
    #[must_use]
    pub fn in_order(&self, lanes: &[Arc<ChainLane>]) -> Option<Vec<Arc<ChainLane>>> {
        let mut chains: BTreeMap<Hash, Vec<&Arc<ChainLane>>> = BTreeMap::new();
        for lane in lanes {
            chains.entry(lane.producer()).or_default().push(lane);
        }
        let mut done: BTreeMap<Hash, u64> = chains.keys().map(|p| (*p, self.covered_tip(p).0)).collect();
        for chain in chains.values_mut() {
            chain.sort_by_key(|lane| std::cmp::Reverse(lane.head.number));
        }
        let mut order = Vec::with_capacity(lanes.len());
        while order.len() < lanes.len() {
            let before = order.len();
            for (producer, chain) in &mut chains {
                while let Some(lane) = chain.last() {
                    let has = |other: &Hash| done.get(other).copied().unwrap_or_else(|| self.covered_tip(other).0);
                    if lane.head.number != has(producer) + 1 {
                        break;
                    }
                    done.insert(*producer, lane.head.number);
                    order.extend(chain.pop().cloned());
                }
            }
            if order.len() == before {
                return None;
            }
        }
        Some(order)
    }

    /// Carry out what a checkpoint covers: its lanes, all that they sent, and what they asked
    /// the network for. The engine must be at the checkpoint before.
    pub(super) fn cover(&mut self, lanes: &[Arc<ChainLane>], new_keys: &[NewKey], certified: bool) -> NodeResult<super::LaneRoundOutcome> {
        let ordered = self.in_order(lanes).ok_or_else(|| NodeError::SubsystemCrash {
            subsystem: "lanes".to_string(),
            reason: "the checkpoint leaves out a lane that another needs".to_string(),
        })?;
        let mut verified = Vec::with_capacity(ordered.len());
        let mut objects_applied = 0;
        for lane in &ordered {
            self.fits(lane).map_err(|trouble| match trouble {
                LaneTrouble::Wrong(error) | LaneTrouble::False(error) | LaneTrouble::Elsewhere(error) | LaneTrouble::Key(error) => error,
                other => wrong(lane, &format!("{other:?}")),
            })?;
            let called = self.calls_taken_by(&lane.lane);
            self.apply_chain_lane(lane)?;
            objects_applied += lane.lane.delta.objects.len() + lane.lane.delta.contract_code.len();
            verified.push(VerifiedLane::covered(lane, called));
        }
        // Whatever is on its way arrives now, for everybody alike (`29` §1.5).
        for ((producer, _), sent) in std::mem::take(&mut self.lane_state.sent) {
            let from = account_of(&producer);
            self.receive_for(&sent, |engine, account| engine.homes.of(account).is_some_and(|home| *home != from));
        }
        for (producer, tip) in std::mem::take(&mut self.lane_state).tips {
            self.chain.lane_tips.insert(producer, tip);
        }
        for lane in &ordered {
            let known = self.chain.lane_keys.contains_key(&lane.producer());
            self.chain.lane_keys.entry(lane.producer()).or_insert((lane.head.lane_key, None));
            let shown = lane.lane.attestation.tee_evidence.as_ref().filter(|_| !known);
            if let Some(environment) = shown.and_then(|evidence| self.environment_in(evidence)) {
                self.chain.environments.insert(lane.head.lane_key, environment);
            }
        }
        self.turn_lane_keys(new_keys);
        for lane in &ordered {
            for (reporter, proof) in &lane.lane.delta.requests.reports {
                self.punish_reported(*reporter, proof);
            }
        }
        self.go_on_to_the_next_height();
        // A lane goes by the time of the checkpoint it names (`29` §1.18). If that is one of the other part of a cut
        // network, where time went on, the chain's time has got as far: more than a third of the stake had reached it
        // there, as everybody has seen who has calculated the way. It never goes back.
        let reached = ordered.iter().map(|lane| lane.head.time).max().unwrap_or_default();
        self.chain.time = self.chain.time.max(reached);
        self.persist_height();
        self.process_matured_unbonding();
        self.publish_checkpoint_established();
        let mut outcome = super::LaneRoundOutcome {
            ordered_lanes: ordered.iter().map(|lane| lane.lane.lane_id).collect(),
            state_root: aevor_core::storage::MerkleRoot(Hash256::ZERO),
            lanes_applied: ordered.len(),
            objects_applied,
        };
        self.finish_height(verified, &mut outcome, certified);
        Ok(outcome)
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
            self.chain.environments.insert(new.key, new.environment);
        }
        let used: BTreeSet<Hash> = self.chain.lane_keys.values().flat_map(|(key, next)| [Some(*key), *next]).flatten().collect();
        self.chain.environments.retain(|key, _| used.contains(key));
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

/// While a lane is being made.
#[derive(Clone, Debug)]
pub(crate) struct Making {
    pub previous: Hash,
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
    use aevor_core::transaction::{InputAccessType, Transaction, TransactionInput, TransactionType};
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

    struct Net {
        nodes: Vec<NodeEngine>,
        enclaves: Vec<Enclave>,
        /// All lanes ever made.
        made: Vec<Arc<ChainLane>>,
        nonces: Vec<u64>,
        money: u128,
        dice: Dice,
        /// How long a checkpoint takes, in milliseconds of the chain's time.
        step: u64,
    }

    fn words(bytes: [u8; 32]) -> Vec<I> {
        bytes.chunks(8).map(|word| I::Ld(u64::from_be_bytes(word.try_into().unwrap()))).collect()
    }

    impl Net {
        fn new(tag: &str, validators: u8, seed: u64) -> Self {
            let nodes: Vec<NodeEngine> = (0..validators)
                .map(|i| {
                    let dir = std::env::temp_dir().join(format!("aevor-lanes-{tag}-{seed}-{i}-{}", std::process::id()));
                    let _ = std::fs::remove_dir_all(&dir);
                    let level = aevor_core::consensus::SecurityLevel::Minimal;
                    let mut e = NodeEngine::open(dir, Address([1; 32]), aevor_core::privacy::PrivacyLevel::Public, level).unwrap();
                    for u in 0..USERS {
                        e.fund(address(u), Amount::from_nano(10_000_000_000));
                    }
                    e.set_attestation_key(validator(i));
                    let seats = e.seats_for((0..validators).map(|v| validator(v).public_key_bytes()));
                    e.begin_with(seats).unwrap();
                    e.know_the_list();
                    e.set_in_rounds();
                    e
                })
                .collect();
            let enclaves = nodes.iter().map(|_| Enclave::start().unwrap()).collect();
            let money = nodes[0].all_money();
            Self { nodes, enclaves, made: Vec::new(), nonces: vec![0; usize::from(USERS)], money, dice: Dice(seed), step: 1_000 }
        }

        fn sign(&mut self, from: u8, kind: Option<TransactionType>, reads: &[ObjectId], writes: &[ObjectId], payload: Vec<u8>, value: u128) -> SignedTransaction {
            self.nonces[usize::from(from)] += 1;
            let nonce = Nonce(self.nonces[usize::from(from)]);
            let mut tx = Transaction::new_simple(user(from).public_key_multi(), nonce, reads, writes, payload);
            tx.tx_type = kind.unwrap_or(tx.tx_type);
            tx.value = Amount::from_nano(value);
            tx.gas_limit = GasAmount(100_000);
            aevor_crypto::agility::sign_transaction(tx, &user(from))
        }

        fn pay(&mut self, from: u8, to: u8, amount: u128) -> SignedTransaction {
            self.sign(from, Some(TransactionType::Transfer), &[], &[], address(to).0.to_vec(), amount)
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

        /// Calls of contracts that are declared as a whole, after a look at objects elsewhere.
        fn call_whole(&mut self, from: u8, contracts: &[Address], looks: &[ObjectId]) -> SignedTransaction {
            let mut program = Vec::new();
            for id in looks {
                program.extend(words(id.0 .0));
                program.extend([I::Ld(0), I::LookAt, I::Pop]);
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

        fn deploy(&mut self, from: u8) -> (SignedTransaction, Address) {
            let mut code = words(KEY);
            code.extend([I::SlotRead, I::Ld(1), I::Add]);
            code.extend(words(KEY));
            code.push(I::SlotWrite);
            self.deploy_code(from, &code)
        }

        fn deploy_code(&mut self, from: u8, code: &[I]) -> (SignedTransaction, Address) {
            let code = aevor_vm::bytecode::BytecodeCodec::encode(code);
            let tx = self.sign(from, Some(TransactionType::Deploy), &[], &[], code, 0);
            let at = crate::engine::deployed_address(&tx.transaction);
            (tx, at)
        }

        fn home_of(&self, account: &Address) -> usize {
            self.nodes.iter().position(|e| e.sender_is_assigned_to_self(account)).unwrap()
        }

        /// Validator `v` makes a lane and applies it.
        fn make(&mut self, v: usize, txs: Vec<SignedTransaction>) -> Arc<ChainLane> {
            let id = u32::try_from(v).unwrap();
            let lane = Arc::new(self.nodes[v].make_lane(&mut self.enclaves[v], id, txs).unwrap());
            self.nodes[v].check_lane_alone(&lane).unwrap();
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

        /// All nodes take the same checkpoint. It covers what node `by` has applied, all or
        /// a part of it.
        fn checkpoint(&mut self, by: usize, all: bool) {
            let mut covered = self.nodes[by].lanes_ahead().to_vec();
            if !all {
                // The beginning of the order in which it applied them needs nothing else.
                covered.truncate(self.dice.roll(covered.len() + 1));
            }
            let mut roots = BTreeSet::new();
            for node in &mut self.nodes {
                let ahead = node.back_to_checkpoint();
                take_after(node, &covered, &[], self.step);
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
            StateDelta::balance_commitment(&d.balances, &d.credits, &d.calls, &d.requests),
            StateDelta::stake_commitment(&d.stakes), StateDelta::delegation_commitment(&d.delegations),
            StateDelta::nonce_commitment(&d.nonces), StateDelta::contract_code_commitment(&d.contract_code),
            a.flow_commitment, StateDelta::read_commitment(&d.seen), a.settled_fees, a.issuance,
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

    /// Two users: the first at home with validator 0, the other with validator 1.
    fn one_at_each_home(net: &Net) -> (u8, u8) {
        let at = |home| (0..USERS).find(|u| net.home_of(&address(*u)) == home).unwrap();
        (at(0), at(1))
    }

    // ---- The rules of `29` §1.19 that had no test.

    /// X5, `29` §1.17, D34: what was sent to another home can only be answered by that home. The
    /// sender's home never takes it back by itself, however long the other is silent.
    #[test]
    fn only_the_home_it_went_to_answers_for_it() {
        let mut net = Net::new("word", 2, 41);
        let (from, to) = one_at_each_home(&net);
        let contract = loop {
            let (tx, at) = net.deploy(to);
            net.make(1, vec![tx]);
            if net.home_of(&at) == 1 {
                break at;
            }
        };
        (0..2).for_each(|n| net.hear(n, true));
        net.checkpoint(0, true);
        let start = net.nodes[0].balance_of(address(from)).0;
        let tx = net.call(from, &[contract]);
        net.make(0, vec![tx]);
        let set_aside = net.nodes[0].balance_of(address(from)).0;
        assert!(set_aside < start);
        // However long its own home goes on without a word from there.
        for _ in 0..40 {
            net.make(0, Vec::new());
        }
        assert_eq!(net.nodes[0].balance_of(address(from)).0, set_aside, "its own home took it back");
        assert_eq!(net.count(&contract), 0);
        // Now that home is away for so long that its successor has the word: it answers, once.
        for _ in 0..40 {
            net.make(0, Vec::new());
            net.checkpoint(0, true);
        }
        assert_eq!((net.home_of(&contract), net.count(&contract)), (0, 1));
        assert!(net.nodes[0].balance_of(address(from)).0 > set_aside, "the rest came back with the answer");
    }

    /// C12, `29` §1.8e, D39: validators come in at a checkpoint side by side, each with the strands it brings.
    /// In whatever order they are laid down, everybody has the same.
    #[test]
    fn strands_laid_together_in_any_order_give_the_same_picture() {
        for seed in 1..=12 {
            let mut net = Net::new("any-order", 4, seed);
            for round in 0..3 {
                for step in 0..10 {
                    let from = u8::try_from(net.dice.roll(usize::from(USERS))).unwrap();
                    let to = (from + 1 + step % (USERS - 1)) % USERS;
                    let at = net.home_of(&address(from));
                    // What this home has not taken in yet cannot be sent on by it.
                    let tx = net.pay(from, to, 3);
                    net.make(at, vec![tx]);
                }
                // Each lays down what it has not got, in an order of its own.
                (0..4).for_each(|n| net.hear(n, true));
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
            let (from, to) = one_at_each_home(&net);
            let tx = net.pay(from, to, 3);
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

    /// X6, `29` §1.5: a payment asks nothing of the other side. It arrives.
    #[test]
    fn a_payment_arrives_though_its_home_is_silent() {
        let mut net = Net::new("silent-home", 2, 42);
        let (from, to) = one_at_each_home(&net);
        let start = net.nodes[0].balance_of(address(to)).0;
        let tx = net.pay(from, to, 1_000);
        net.make(0, vec![tx]);
        net.hear(1, true);
        net.checkpoint(0, true);
        for node in &net.nodes {
            assert_eq!(node.balance_of(address(to)).0, start + 1_000);
        }
    }

    /// X9, `29` §1.3a: looking elsewhere shows the last checkpoint: a moment old, never false.
    #[test]
    fn looking_elsewhere_shows_the_last_checkpoint() {
        let mut net = Net::new("looks", 2, 43);
        let (from, to) = one_at_each_home(&net);
        let contract = loop {
            let (tx, at) = net.deploy(to);
            net.make(1, vec![tx]);
            if net.home_of(&at) == 1 {
                break at;
            }
        };
        let tx = net.call(to, &[contract]);
        net.make(1, vec![tx]);
        (0..2).for_each(|n| net.hear(n, true));
        net.checkpoint(0, true);
        // Changed once more, and no checkpoint has woven it in.
        let tx = net.call(to, &[contract]);
        net.make(1, vec![tx]);
        net.hear(0, true);
        let slot = slot_object_id(&contract, &KEY);
        let tx = net.call_whole(from, &[], &[slot]);
        let lane = net.nodes[0].make_lane(&mut net.enclaves[0], 0, vec![tx]).unwrap();
        let seen = lane.lane.delta.seen.iter().find(|(id, _)| *id == slot).map(|(_, version)| *version);
        assert_eq!(seen, Some(1));
    }

    /// C8, `29` §1.17: whoever needs something asks about that home's lane and no other.
    #[test]
    fn what_one_needs_from_a_home_waits_for_no_other() {
        let mut net = Net::new("strand", 3, 44);
        let (from, to) = one_at_each_home(&net);
        let start = net.nodes[0].balance_of(address(to)).0;
        let tx = net.pay(from, to, 1_000);
        net.make(0, vec![tx]);
        net.hear(1, true);
        let own = net.pay(to, to, 1);
        let fee = net.make(1, vec![own]).lane.attestation.settled_fees;
        net.hear(0, true);
        net.checkpoint(0, true);
        // The third home has made nothing and heard nothing.
        assert_eq!(net.nodes[0].balance_of(address(to)).0, start + 1_000 - fee);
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
        assert!(node.check_evidence(&lane.lane).is_err());
        assert_eq!(node.stake_of(account), stake);
        node.chain.code_registry = approved;
        node.check_evidence(&lane.lane).unwrap();
    }

    /// S4, `29` §1.0d: stake is taken on proof alone. One lane shown twice, or a lane and the one
    /// after it, prove nothing.
    #[test]
    fn nothing_but_a_proof_takes_stake() {
        let mut net = Net::new("no-proof", 2, 46);
        let first = net.make(0, Vec::new());
        let second = net.make(0, Vec::new());
        net.hear(1, true);
        let account = account_of(&first.producer());
        let stake = net.nodes[1].stake_of(account);
        net.nodes[1].report_two_lanes(&first, &first);
        net.nodes[1].report_two_lanes(&first, &second);
        for _ in 0..3 {
            net.make(1, Vec::new());
            net.hear(0, true);
            net.checkpoint(1, true);
        }
        assert!(net.nodes.iter().all(|node| node.stake_of(account) == stake));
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

    // ---- Version 3. These say what `29` demands and the program does not do yet, so they are
    // ---- left out until the item named in each is built: `cargo test -- --ignored`.

    #[test]
    fn whoever_follows_finds_a_false_result() {
        let mut net = Net::new("follows", 2, 21);
        let (from, to) = one_at_each_home(&net);
        let tx = net.pay(from, to, 1_000);
        let good = net.nodes[0].make_lane(&mut net.enclaves[0], 0, vec![tx]).unwrap();
        let network = net.nodes[0].chain.genesis;
        let thief = Address([0xEE; 32]);
        let lane = forge(&good, &validator(0), &network, &mut Enclave::start().unwrap(), &|lane| redirect(lane, address(to), thief));
        let node = &mut net.nodes[1];
        node.check_lane_alone(&lane).unwrap();
        node.check_evidence(&lane.lane).unwrap();
        assert!(node.add_lane(&Arc::new(lane)).is_err(), "its report is genuine and its result is not");
        node.add_lane(&Arc::new(good)).unwrap();
    }

    #[test]
    fn a_false_result_is_found_on_an_older_checkpoint_too() {
        let mut net = Net::new("older", 2, 22);
        let (from, to) = one_at_each_home(&net);
        let tx = net.pay(from, to, 1_000);
        let good = net.nodes[0].make_lane(&mut net.enclaves[0], 0, vec![tx]).unwrap();
        let network = net.nodes[0].chain.genesis;
        // Meanwhile the others are one checkpoint further.
        net.checkpoint(1, true);
        let lane = forge(&good, &validator(0), &network, &mut Enclave::start().unwrap(), &|lane| redirect(lane, address(to), Address([0xEE; 32])));
        assert_eq!((lane.head.base, net.nodes[1].height()), (0, 1));
        assert!(net.nodes[1].add_lane(&Arc::new(lane)).is_err());
        net.nodes[1].add_lane(&Arc::new(good)).unwrap();
    }

    #[test]
    fn what_comes_from_another_home_counts_at_the_checkpoint() {
        let mut net = Net::new("crossing", 2, 23);
        let (from, to) = one_at_each_home(&net);
        let start = net.nodes[0].balance_of(address(to)).0;
        let tx = net.pay(from, to, 1_000);
        net.make(0, vec![tx]);
        assert!(net.nodes[0].balance_of(address(from)).0 < start, "the sender cannot use it any more");
        net.hear(1, true);
        // Its home knows of it, goes on with other work, and does not use it yet.
        let own = net.pay(to, to, 1);
        let fee = net.make(1, vec![own]).lane.attestation.settled_fees;
        assert_eq!(net.nodes[1].balance_of(address(to)).0, start - fee, "on its way, not there");
        net.hear(0, true);
        net.checkpoint(0, true);
        for node in &net.nodes {
            assert_eq!(node.balance_of(address(to)).0, start + 1_000 - fee, "now it has arrived, once");
        }
    }

    #[test]
    fn no_lane_is_too_old_because_an_epoch_has_passed() {
        let mut net = Net::new("epoch", 2, 24);
        let (from, _) = one_at_each_home(&net);
        let tx = net.pay(from, from, 1);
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

    /// `29` §5.1: a busy home makes everything dearer for all alike, itself included.
    #[test]
    fn the_price_is_one_for_the_whole_network() {
        let mut net = Net::new("price", 2, 25);
        let (busy, quiet) = one_at_each_home(&net);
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
            (0..2).for_each(|n| net.hear(n, true));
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
            let user = (0..USERS).find(|u| net.home_of(&address(*u)) == 0).unwrap();
            for node in &mut net.nodes {
                node.set_block_gas_limit(4_000);
            }
            for _ in 0..6 {
                let txs = (0..10).map(|_| net.pay(user, user, 1)).collect();
                net.make(0, txs);
                (0..usize::from(validators)).for_each(|n| net.hear(n, true));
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
        let (from, _) = one_at_each_home(&net);
        let tx = net.pay(from, from, 1);
        let good = net.nodes[0].make_lane(&mut net.enclaves[0], 0, vec![tx]).unwrap();
        let network = net.nodes[0].chain.genesis;
        let fee = good.lane.attestation.settled_fees;
        // The price has moved since, which is no excuse.
        net.checkpoint(1, true);
        let own = account_of(&good.producer());
        let twice = forge(&good, &validator(0), &network, &mut Enclave::start().unwrap(), &|lane| {
            lane.lane.attestation.settled_fees = 2 * fee;
            lane.lane.delta.credits.iter_mut().find(|(account, _)| *account == own).expect("its fee").1 += fee;
            lane.lane.delta.balances.iter_mut().find(|(account, _)| *account == address(from)).expect("the payer").1 -= i128::try_from(fee).unwrap();
        });
        assert!(net.nodes[1].add_lane(&Arc::new(twice)).is_err(), "it takes twice the price");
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

    #[test]
    #[ignore = "version 3, R-142: nobody chooses a random value"]
    fn what_else_is_in_a_lane_does_not_change_a_random_value() {
        let program = aevor_vm::bytecode::BytecodeCodec::encode(&[I::Entropy, I::Ld(1), I::Swap, I::Emit, I::Pop, I::Pop, I::Pop]);
        let word = |extra: u64| {
            let mut net = Net::new(&format!("chosen-{extra}"), 1, 3);
            let play = net.sign(0, None, &[], &[], program.clone(), 0);
            let own = net.sign(1, None, &[], &[], aevor_vm::bytecode::BytecodeCodec::encode(&[I::Ld(extra)]), 0);
            net.make(0, vec![play, own]).txs.events[0].2
        };
        assert_eq!(word(1), word(2), "the maker of the lane picks the value by picking what else is in it");
    }

    /// Payments that are spent as soon as they arrive, contracts that are called from
    /// everywhere, lanes that arrive in any order, and checkpoints that cover any part.
    /// Every node has the same state after each checkpoint, and all money is there.
    #[test]
    fn nodes_agree_in_whatever_order_lanes_arrive() {
        for seed in 1..=6u64 {
            let mut net = Net::new("agree", 4, seed);
            let mut contracts = Vec::new();
            for from in 0..4 {
                let (tx, at) = net.deploy(from);
                let home = net.home_of(&address(from));
                net.make(home, vec![tx]);
                contracts.push(at);
            }
            (0..4).for_each(|n| net.hear(n, true));
            net.checkpoint(0, true);
            let mut calls = Vec::new();
            let mut expected = vec![0u64; contracts.len()];
            for step in 0..60 {
                let v = net.dice.roll(4);
                net.hear(v, false);
                let mut txs = Vec::new();
                for from in (0..USERS).filter(|u| net.home_of(&address(*u)) == v).collect::<Vec<_>>() {
                    if net.dice.roll(3) == 0 {
                        // Nearly all it has, so that it lives on what others send.
                        let has = net.nodes[v].balance_of(address(from)).0;
                        let to = u8::try_from(net.dice.roll(usize::from(USERS))).unwrap();
                        if has > 600_000_000 {
                            txs.push(net.pay(from, to, has - 500_000_000));
                        }
                    } else if net.dice.roll(4) == 0 && net.nodes[v].balance_of(address(from)).0 > 200_000_000 {
                        let some: Vec<usize> = (0..contracts.len()).filter(|_| net.dice.roll(2) == 0).collect();
                        if !some.is_empty() {
                            some.iter().for_each(|c| expected[*c] += 1);
                            let tx = net.call(from, &some.iter().map(|c| contracts[*c]).collect::<Vec<_>>());
                            calls.push(tx.hash());
                            txs.push(tx);
                        }
                    }
                }
                net.make(v, txs);
                if step % 7 == 6 {
                    // The proposer decides what it covers; the others have to have it.
                    let by = net.dice.roll(4);
                    (0..4).for_each(|n| net.hear(n, true));
                    net.checkpoint(by, step % 2 == 0);
                }
            }
            let mut rounds = 0;
            while !net.nodes[0].no_calls_under_way() || rounds < 2 {
                for v in 0..4 {
                    net.hear(v, true);
                    net.make(v, Vec::new());
                }
                (0..4).for_each(|n| net.hear(n, true));
                net.checkpoint(0, true);
                rounds += 1;
                assert!(rounds < 200, "calls do not end");
            }
            for hash in &calls {
                let outcome = net.nodes[1].transaction_outcome(*hash).expect("every call has an end");
                assert!(outcome.succeeded, "{outcome:?}");
            }
            assert_eq!(contracts.iter().map(|c| net.count(c)).collect::<Vec<_>>(), expected, "seed {seed}");
        }
    }

    /// Contracts that choose what they touch only when they run, declared as a whole, among
    /// others whose objects are named, and programs that look at what is at home elsewhere: all
    /// nodes agree in whatever order lanes arrive, nothing is lost, and every call ends well.
    #[test]
    fn whole_contracts_and_looks_elsewhere_are_the_same_on_every_node() {
        for seed in 21..=25u64 {
            let mut net = Net::new("whole", 4, seed);
            // Each step to another home takes a checkpoint, and up to six contracts wait for each
            // other. With a second for each, somebody would wait too long; that is another test.
            net.step = 100;
            let mut contracts = Vec::new();
            for from in 0..6 {
                let (tx, at) = if from % 2 == 0 { net.deploy_chooser(from) } else { net.deploy(from) };
                let home = net.home_of(&address(from));
                net.make(home, vec![tx]);
                contracts.push(at);
            }
            for _ in 0..2 {
                (0..4).for_each(|n| net.hear(n, true));
                net.checkpoint(0, true);
                (0..4).for_each(|v| drop(net.make(v, Vec::new())));
            }
            let (mut calls, mut expected) = (Vec::new(), vec![0u64; contracts.len()]);
            for step in 0..50 {
                let v = net.dice.roll(4);
                net.hear(v, false);
                let mut txs = Vec::new();
                for from in (0..USERS).filter(|u| net.home_of(&address(*u)) == v).collect::<Vec<_>>() {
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
                    txs.push(tx);
                }
                net.make(v, txs);
                if step % 7 == 6 {
                    let by = net.dice.roll(4);
                    (0..4).for_each(|n| net.hear(n, true));
                    net.checkpoint(by, step % 2 == 0);
                }
            }
            let mut rounds = 0;
            while !net.nodes[0].no_calls_under_way() || rounds < 2 {
                for v in 0..4 {
                    net.hear(v, true);
                    net.make(v, Vec::new());
                }
                (0..4).for_each(|n| net.hear(n, true));
                net.checkpoint(0, true);
                rounds += 1;
                assert!(rounds < 300, "calls do not end");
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

    /// An open weakness, shown (`29` §1.14): the operator works out beforehand what `Entropy` will
    /// be and adds a transaction of its own until its user wins one in a hundred. Its enclave
    /// signs the lane only once, and nothing about it is false.
    #[test]
    fn open_weakness_the_maker_of_a_lane_can_choose_its_random_value() {
        let mut net = Net::new("choose", 1, 3);
        // Tells the last word of the random value.
        let program = [I::Entropy, I::Ld(1), I::Swap, I::Emit, I::Pop, I::Pop, I::Pop];
        let play = net.sign(0, None, &[], &[], aevor_vm::bytecode::BytecodeCodec::encode(&program), 0);
        let height = net.nodes[0].height();
        let nonce = net.nonces[1];
        let (tries, chosen) = (0u64..)
            .find_map(|n| {
                net.nonces[1] = nonce;
                let own = net.sign(1, None, &[], &[], aevor_vm::bytecode::BytecodeCodec::encode(&[I::Ld(n)]), 0);
                let mut hasher = Blake3Hasher::new();
                hasher.update(&height.to_le_bytes());
                [&play, &own].into_iter().for_each(|tx| hasher.update(&tx.hash().0));
                let word = u64::from_be_bytes(hasher.finalize().0 .0[24..].try_into().unwrap());
                (word % 100 == 0).then_some((n + 1, own))
            })
            .unwrap();
        let lane = net.make(0, vec![play.clone(), chosen]);
        let (hash, _, word) = lane.txs.events[0];
        assert_eq!((hash, word % 100), (play.hash(), 0), "it wins, after {tries} tries");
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

    /// The operator gives its enclave an old state from its own disk, or claims to have seen
    /// what nobody has: every node notices. What was only looked at elsewhere may be old.
    #[test]
    fn a_lane_that_worked_on_an_old_state_is_refused() {
        let mut net = Net::new("stale", 2, 4);
        let from = (0..USERS).find(|u| net.home_of(&address(*u)) == 0).unwrap();
        let (mut here, mut there) = (None, None);
        while here.is_none() || there.is_none() {
            let (tx, at) = net.deploy(from);
            net.make(0, vec![tx]);
            *(if net.home_of(&at) == 0 { &mut here } else { &mut there }) = Some(at);
        }
        let (here, there) = (here.unwrap(), there.unwrap());
        for _ in 0..4 {
            for v in 0..2 {
                net.hear(v, true);
                net.make(v, Vec::new());
            }
            (0..2).for_each(|n| net.hear(n, true));
            net.checkpoint(0, true);
        }
        let look = contract_code_object_id(&there);
        let tx = net.call_whole(from, &[here], &[look]);
        let good = net.nodes[0].make_lane(&mut net.enclaves[0], 0, vec![tx]).unwrap().lane;
        let seen = |id: ObjectId| good.delta.seen.iter().position(|(seen, _)| *seen == id).expect("it was seen");
        let base = net.nodes[1].time();
        let check = |lane: &LaneBlock| net.nodes[1].check_homes_at(lane, base, true).map_err(|e| e.to_string());
        check(&good).unwrap();
        let (code, elsewhere) = (seen(contract_code_object_id(&here)), seen(look));
        assert_eq!((good.delta.seen[code].1, good.delta.seen[elsewhere].1), (1, 1));
        assert_eq!(good.delta.seen[seen(slot_object_id(&here, &KEY))].1, 0, "nothing was there");
        for (at, version, holds) in [(code, 0, false), (code, 2, false), (elsewhere, 0, true), (elsewhere, 2, false)] {
            let mut lane = good.clone();
            lane.delta.seen[at].1 = version;
            let found = check(&lane);
            assert_eq!(found.is_ok(), holds, "{at} {version}: {found:?}");
            assert!(holds || found.unwrap_err().contains("as it was not"));
        }
    }

    /// The enclave of a validator is broken and signs whatever its operator wants.
    #[test]
    fn false_lanes_are_refused_by_everybody() {
        let mut net = Net::new("false", 2, 3);
        let from = (0..USERS).find(|u| net.home_of(&address(*u)) == 0).unwrap();
        let other = (0..USERS).find(|u| net.home_of(&address(*u)) == 1).unwrap();
        let tx = net.pay(from, other, 1_000);
        let mut enclave = Enclave::start().unwrap();
        let good = net.nodes[0].make_lane(&mut enclave, 0, vec![tx]).unwrap();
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
        says(refused(forge(&|l| l.lane.delta.credits.push((address(from), 5)))), "add up");
        says(refused(forge(&|l| l.lane.delta.balances.push((address(other), -5)))), "another home");
        says(refused(forge(&|l| {
            l.lane.delta.stakes.push((address(other), -5));
            l.lane.delta.credits.push((address(from), 5));
        })), "another home");
        says(refused(forge(&|l| l.head.number = 2)), "Needs");
        says(refused(forge(&|l| l.head.previous = [5; 32])), "does not follow");
        says(refused(forge(&|l| l.head.base = 7)), "Old");
        says(refused(forge(&|l| l.txs.included.push(Hash256([9; 32])))), "does not carry");
        // A transaction its sender never signed like that.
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
        let from = (0..USERS).find(|u| net.home_of(&address(*u)) == 0).unwrap();
        let tx = net.pay(from, 1, 5);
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
        let tx = net.pay(from, 1, 6);
        let second = net.nodes[0].make_lane(&mut broken, 0, vec![tx]).unwrap();
        assert!(net.nodes[1].double_signing(&proof(&first, &second)).is_ok());

        net.nodes[1].report_two_lanes(&first, &second);
        let waiting = net.nodes[1].drain_mempool();
        assert_eq!(waiting.len(), 1);
        net.make(1, waiting);
        (0..3).for_each(|n| net.hear(n, true));
        let stake = |net: &Net| net.nodes[2].stake_of(account_of(&cheat)).0;
        assert_eq!(stake(&net), 1_000_000, "the lane itself takes nothing from anybody");
        net.checkpoint(1, true);
        let after = stake(&net);
        assert!(after < 1_000_000);
        // Once only.
        net.nodes[1].report_two_lanes(&second, &first);
        let waiting = net.nodes[1].drain_mempool();
        net.make(1, waiting);
        (0..3).for_each(|n| net.hear(n, true));
        net.checkpoint(1, true);
        assert_eq!(stake(&net), after);
    }

    #[test]
    fn a_new_enclave_counts_from_the_second_checkpoint_on() {
        let mut net = Net::new("restart", 2, 5);
        net.make(0, Vec::new());
        (0..2).for_each(|n| net.hear(n, true));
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
        let keys = [NewKey { validator: producer, key: fresh.lane_key(), environment }];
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

    /// A contract comes into being at its own home and is called there. The caller's home
    /// only sends the call, and the caller pays for what it used, not for its limit.
    #[test]
    fn a_call_runs_at_the_home_of_its_contract() {
        let mut net = Net::new("home", 4, 9);
        let (mut contracts, home) = (Vec::new(), net.home_of(&address(0)));
        for _ in 0..8 {
            let (tx, at) = net.deploy(0);
            net.make(home, vec![tx]);
            contracts.push(at);
        }
        (0..4).for_each(|n| net.hear(n, true));
        net.checkpoint(0, true);
        let homes: BTreeSet<usize> = contracts.iter().map(|c| net.home_of(c)).collect();
        assert!(homes.len() > 1, "one developer's contracts are spread: {homes:?}");
        // Their homes make them.
        for v in 0..4 {
            net.make(v, Vec::new());
        }
        (0..4).for_each(|n| net.hear(n, true));
        net.checkpoint(0, true);
        let away = *contracts.iter().find(|c| net.home_of(c) != home).unwrap();
        let start = net.nodes[0].balance_of(address(0)).0;
        let tx = net.call(0, &[away]);
        let sending = net.make(home, vec![tx.clone()]);
        assert!(sending.txs.included.is_empty() && sending.lane.delta.calls.passed.len() == 1);
        let there = net.home_of(&away);
        // From home to home it crosses at the checkpoint (`29` §1.5).
        (0..4).for_each(|n| net.hear(n, true));
        net.checkpoint(0, true);
        let running = net.make(there, Vec::new());
        assert_eq!(running.txs.included, vec![tx.hash()]);
        (0..4).for_each(|n| net.hear(n, true));
        net.checkpoint(0, true);
        assert_eq!(net.count(&away), 1);
        let paid = start - net.nodes[0].balance_of(address(0)).0;
        let price = net.nodes[0].current_base_fee();
        assert!(paid > 0 && paid < 100_000 * u128::from(price), "{paid} at {price}");
    }

    /// The enclave of a home is broken: what it signs is genuine, but not allowed.
    #[test]
    fn a_lane_cannot_touch_calls_or_objects_of_another_home() {
        let mut net = Net::new("forged-calls", 4, 9);
        let home = net.home_of(&address(0));
        let (tx, contract) = loop {
            let (tx, at) = net.deploy(0);
            if net.home_of(&at) != home {
                break (tx, at);
            }
        };
        net.make(home, vec![tx.clone()]);
        let there = net.home_of(&contract);
        (0..4).for_each(|n| net.hear(n, true));
        // As everybody has it once the contract's home names the call.
        net.checkpoint(0, true);
        let good = net.nodes[there].make_lane(&mut Enclave::start().unwrap(), 0, Vec::new()).unwrap().lane;
        let idle = net.nodes[home].make_lane(&mut Enclave::start().unwrap(), 0, Vec::new());
        assert!(idle.is_err(), "another enclave than the one the network knows");
        let idle = net.nodes[home].make_lane(&mut net.enclaves[home], 0, Vec::new()).unwrap().lane;
        let base = net.nodes[3].time();
        let check = |lane: &LaneBlock| net.nodes[3].check_homes_at(lane, base, true).map_err(|e| e.to_string());
        assert_eq!(good.delta.calls.taken.len(), 1);
        assert!(check(&good).is_ok() && check(&idle).is_ok());
        let says = |lane: LaneBlock, what: &str| assert!(check(&lane).is_err_and(|e| e.contains(what)), "{what}: {:?}", check(&lane));
        // Somebody else runs it, or changes the contract.
        let mut lane = idle.clone();
        lane.delta.calls = good.delta.calls.clone();
        says(lane, "does not wait there");
        let mut lane = idle.clone();
        lane.delta.contract_code = good.delta.contract_code.clone();
        says(lane, "another home");
        // Or what a contract there has stored.
        let mut lane = idle.clone();
        lane.delta.objects = good.delta.contract_code.clone();
        says(lane, "another home");
        // Its home helps itself to the money that came along, or takes the call twice.
        let mut lane = good.clone();
        lane.delta.calls.taken[0].2 += 1;
        says(lane, "does not wait there");
        let mut lane = good.clone();
        let twice = lane.delta.calls.taken[0];
        lane.delta.calls.taken.push(twice);
        says(lane, "twice");
        // A call that nobody sent, an object lent to nobody, one given back that was not lent.
        let (at, mut invented) = net.nodes[3].waiting_calls()[0].clone();
        invented.since = base;
        let mut lane = good.clone();
        (lane.delta.calls.taken, lane.delta.contract_code) = (Vec::new(), Vec::new());
        lane.delta.calls.passed.push((at, invented));
        says(lane, "not its to send");
        let object = (contract_code_object_id(&contract), tx.hash());
        let mut lane = good.clone();
        lane.delta.calls.lent.push(object);
        says(lane, "lend");
        let mut lane = good.clone();
        lane.delta.calls.returned.push(object);
        says(lane, "gives back");
    }

    /// The object it needs is never given back. It fails, and gets back all that was set aside.
    #[test]
    fn a_call_that_waits_too_long_fails_and_is_paid_back() {
        let mut net = Net::new("late", 1, 9);
        let (tx, contract) = net.deploy(0);
        net.make(0, vec![tx]);
        net.checkpoint(0, true);
        let lost = CallChanges { lent: vec![(contract_code_object_id(&contract), Hash256([9; 32]))], ..CallChanges::default() };
        net.nodes[0].lend_for_test(&lost);
        let tx = net.call(0, &[contract]);
        net.make(0, vec![tx.clone()]);
        net.checkpoint(0, true);
        let (left, start) = (net.nodes[0].balance_of(address(0)), net.nodes[0].height());
        while net.nodes[0].transaction_outcome(tx.hash()).is_none() {
            net.make(0, Vec::new());
            net.checkpoint(0, true);
            assert!(net.nodes[0].height() < start + 30, "it waits for ever");
        }
        let outcome = net.nodes[0].transaction_outcome(tx.hash()).unwrap();
        assert_eq!(outcome.failure, Some(aevor_core::transaction::FailureReason::WaitedTooLong));
        assert!(net.nodes[0].height() >= start + 19, "too early");
        assert_eq!(net.count(&contract), 0);
        assert!(net.nodes[0].balance_of(address(0)) > left);
        assert!(net.nodes[0].waiting_calls().is_empty());
    }

    /// `29` §1.0, §1.15, D30: every kind of work calculated along gives the same, and a false
    /// result shows though its evidence is genuine. It is no extra: nobody switches it on.
    #[test]
    fn every_node_calculates_without_being_told_to() {
        let mut net = Net::new("again", 4, 12);
        let mut contracts = Vec::new();
        for from in 0..4 {
            let (tx, at) = net.deploy(from);
            let home = net.home_of(&address(from));
            net.make(home, vec![tx]);
            contracts.push(at);
        }
        (0..4).for_each(|n| net.hear(n, true));
        net.checkpoint(0, true);
        for step in 0..24u8 {
            let from = step % USERS;
            let home = net.home_of(&address(from));
            let txs = vec![net.pay(from, step * 5 % USERS, 1_000), net.call(from, &contracts[..=usize::from(step % 4)])];
            net.hear(home, false);
            net.make(home, txs);
            if step % 6 == 5 {
                (0..4).for_each(|n| net.hear(n, true));
                net.checkpoint(0, true);
            }
        }
        // The program that ran was another one: it claims to have seen what nobody has.
        let v = 1 + usize::from(net.home_of(&address(1)) == 1);
        let mut lane = net.nodes[v].make_lane(&mut net.enclaves[v], 0, Vec::new()).unwrap();
        lane.lane.delta.seen.push((ObjectId(Hash256([3; 32])), 0));
        assert!(net.nodes[0].add_lane(&Arc::new(lane)).is_err(), "its result is not what it says");
    }

    /// The enclave is broken and signs again what was changed after the lane was attested. In
    /// whatever part it was changed, everybody notices.
    #[test]
    fn a_lane_does_in_every_part_what_it_attests() {
        let mut net = Net::new("parts", 2, 9);
        let from = (0..USERS).find(|u| net.home_of(&address(*u)) == 0).unwrap();
        let tx = net.pay(from, (from + 1) % USERS, 1_000);
        let mut enclave = Enclave::start().unwrap();
        let good = net.nodes[0].make_lane(&mut enclave, 0, vec![tx]).unwrap();
        let (some, hash) = (address(from), Hash256([7; 32]));
        let object = aevor_storage::objects::ObjectRecord::new(ObjectId(hash), some, vec![1]);
        type Change = Box<dyn Fn(&mut ChainLane)>;
        let changes: Vec<(&str, Change)> = vec![
            ("balances", Box::new(move |l| l.lane.delta.balances[0].1 += 1)),
            ("credits", Box::new(move |l| l.lane.delta.credits[0].1 += 1)),
            ("stakes", Box::new(move |l| l.lane.delta.stakes.push((some, 5)))),
            ("delegations", Box::new(move |l| l.lane.delta.delegations.push((some, vec![(some, 5)])))),
            ("nonces", Box::new(move |l| l.lane.delta.nonces[0].1 += 9)),
            ("withdrawals", Box::new(move |l| l.lane.delta.unbondings.push((some, 5, 9)))),
            ("cuts", Box::new(move |l| l.lane.delta.unbonding_cuts.push((some, 5, 9)))),
            ("what it saw", Box::new(move |l| l.lane.delta.seen.push((ObjectId(hash), 0)))),
            ("objects", Box::new({ let object = object.clone(); move |l| l.lane.delta.objects.push(object.clone()) })),
            ("code", Box::new(move |l| l.lane.delta.contract_code.push(object.clone()))),
            ("loans", Box::new(move |l| l.lane.delta.calls.lent.push((ObjectId(hash), hash)))),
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
        // The fees and the producer are part of what the validator itself signed.
        let resign: Vec<(&str, Change)> = vec![
            ("fees", Box::new(|l| l.lane.attestation.settled_fees += 1)),
            ("another validator", Box::new(|l| l.lane.producer = Hash256(validator(1).public_key_bytes()))),
            ("another validator, attested", Box::new(|l| l.lane.attestation.producer = Hash256(validator(1).public_key_bytes()))),
            ("half a signature", Box::new(|l| l.lane.attestation.signature.truncate(32))),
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
            assert!(!node.accept_transaction(false_one.clone()));
            node.requeue(false_one.clone());
            assert_eq!(node.pending_count(), 0, "nor out of a file");
            let lane = node.make_lane(&mut Enclave::start().unwrap(), 0, vec![false_one]).unwrap();
            assert!(lane.txs.included.is_empty() && lane.lane.delta.balances.is_empty());
        }
    }

    /// Payments side by side do exactly what they do one after the other, whatever senders try:
    /// more than they have, a nonce twice or backwards, nothing at all, to nobody, several in a
    /// row, and among programs and stakes of the same sender and of others.
    #[test]
    fn payments_side_by_side_do_what_they_do_one_after_the_other() {
        let mut failed_ones = 0;
        for seed in 1..=12u64 {
            let mut net = Net::new("side", 1, seed);
            let (deploy, contract) = net.deploy(0);
            net.make(0, vec![deploy]);
            net.checkpoint(0, true);
            let mut txs = Vec::new();
            for _ in 0..400 {
                let from = u8::try_from(net.dice.roll(usize::from(USERS))).unwrap();
                let to = u8::try_from(net.dice.roll(usize::from(USERS))).unwrap();
                let nonce = &mut net.nonces[usize::from(from)];
                match net.dice.roll(14) {
                    0 => *nonce = nonce.saturating_sub(1),
                    1 => *nonce += 3,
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
                let mut again = Enclave::start().unwrap();
                node.chain.lane_keys.clear();
                node.make_lane(&mut again, 0, txs.clone()).unwrap()
            });
            for lane in &mut made {
                lane.lane.delta.credits.sort_unstable();
                lane.txs.included.sort_unstable_by_key(|hash| hash.0);
                lane.txs.failed.sort_unstable_by_key(|(hash, _)| hash.0);
            }
            let [side, one] = made;
            assert_eq!(side.lane.delta, one.lane.delta, "seed {seed}");
            assert_eq!(side.lane.attestation.settled_fees, one.lane.attestation.settled_fees);
            assert_eq!((&side.txs.included, &side.txs.failed), (&one.txs.included, &one.txs.failed));
            assert!(side.txs.included.len() > 50);
            failed_ones += side.txs.failed.len();
        }
        assert!(failed_ones > 100, "some of them have to fail: {failed_ones}");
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
