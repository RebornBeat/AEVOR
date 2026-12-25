//! Building lanes by executing without committing, and checking the lanes of
//! others.
//!
//! Proof of Uncorruption detects corruption by verifying the producer's TEE
//! attestation and code measurement, not by executing again
//! (`docs/review/29_CANONICAL_DESIGN_RECORD.md` §1.1). Every platform takes
//! that path, the software TEE included. Executing again is an optional extra
//! check ([`NodeEngine::set_execute_again`]).

use aevor_client::transport::{BlockSummary, BlockTransaction};
use aevor_consensus::slashing::SlashingRecord;
use aevor_core::primitives::{Address, Amount, Hash256};
use aevor_core::transaction::{FailureReason, SignedTransaction};

use super::{LaneBlock, LaneRoundOutcome, NodeEngine, StateDelta};
use crate::{NodeError, NodeResult};

/// What executing a lane does beyond its state delta.
#[derive(Clone, Debug, Default)]
pub struct LaneEffects {
    included: Vec<(Hash256, Address)>,
    new_validators: Vec<Address>,
    offers: Vec<(Address, super::signed::Offer)>,
    slashed: Vec<SlashingRecord>,
    punished: Vec<([u8; 32], [u8; 32])>,
    /// What accounts said about the rules, in the order of the lane.
    governed: Vec<(Address, aevor_client::rules::Action)>,
    /// Fees the producing validator earns.
    reward: u128,
    /// Calls from elsewhere that it ran. They are not among its transactions.
    called: Vec<SignedTransaction>,
}

/// The transactions behind a lane, and which of them it accepted, in the order
/// its attestation commits to.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct LaneTxs {
    /// Everything the producer ran.
    pub all: Vec<SignedTransaction>,
    /// Hashes of the accepted ones.
    pub included: Vec<Hash256>,
    /// Those that failed and only used up their nonce, and why.
    pub failed: Vec<(Hash256, FailureReason)>,
    /// Contract events they emitted: transaction, topic, data.
    pub events: Vec<(Hash256, u64, u64)>,
}

/// A lane this node has checked.
#[derive(Clone, Debug)]
pub struct VerifiedLane {
    /// The lane as its producer signed it.
    pub lane: LaneBlock,
    /// The transactions that produce it.
    pub txs: LaneTxs,
    effects: LaneEffects,
}

impl VerifiedLane {
    /// A lane that a checkpoint covers. All it does besides its changes it says itself.
    pub(super) fn covered(lane: &super::lanes::ChainLane, called: Vec<SignedTransaction>) -> Self {
        let senders: std::collections::HashMap<Hash256, Address> =
            lane.txs.all.iter().chain(&called).map(|tx| (tx.transaction.hash, tx.sender())).collect();
        let requests = &lane.lane.delta.requests;
        let effects = LaneEffects {
            included: lane.txs.included.iter().filter_map(|h| senders.get(h).map(|s| (*h, *s))).collect(),
            new_validators: requests.joining.clone(),
            offers: requests.offers.clone(),
            governed: requests.governed.clone(),
            reward: lane.lane.attestation.settled_fees,
            called,
            ..LaneEffects::default()
        };
        Self { lane: lane.lane.clone(), txs: lane.txs.clone(), effects }
    }
}

fn mismatch(reason: &str) -> NodeError {
    NodeError::SubsystemCrash { subsystem: "replay".to_string(), reason: reason.to_string() }
}

impl NodeEngine {
    /// Run `action`, then put the engine back exactly as it was.
    pub(super) fn on_trial<R>(&mut self, action: impl FnOnce(&mut Self) -> R) -> R {
        let start = self.begin();
        let result = action(self);
        self.take_back(start);
        result
    }

    /// The lane these transactions produce on the current state, signed by this
    /// node. Nothing is committed.
    ///
    /// # Errors
    /// Execution failures.
    pub fn build_lane(&mut self, lane_id: u32, txs: Vec<SignedTransaction>) -> NodeResult<VerifiedLane> {
        let registry = self.chain.validator_registry.clone();
        let offers = self.chain.offers.clone();
        let recorded = self.chain.slashings;
        let rewarded = self.chain.validator_reward.0;
        let kept = txs.clone();
        let position = self.lane_position();
        let waiting: std::collections::HashMap<Hash256, SignedTransaction> =
            self.ledger.waiting.values().flatten().map(|call| (call.tx.hash(), call.tx.clone())).collect();
        self.on_trial(|engine| {
            engine.building_at = position;
            engine.governed.clear();
            engine.punished_now.clear();
            let produced = engine.produce_attested_batch(txs);
            engine.building_at = [0; 32];
            let (_, attestation, delta) = produced?;
            let lane = LaneBlock { lane_id, producer: attestation.producer, attestation, delta };
            let took_effect: std::collections::HashSet<&Hash256> = engine.last_included.iter().collect();
            let called: Vec<_> = lane.delta.calls.taken.iter().filter_map(|(_, hash, _)| waiting.get(hash).cloned()).collect();
            let effects = LaneEffects {
                included: kept
                    .iter()
                    .chain(&called)
                    .filter(|tx| took_effect.contains(&tx.transaction.hash))
                    .map(|tx| (tx.transaction.hash, tx.sender()))
                    .collect(),
                new_validators: engine.chain.validator_registry.difference(&registry).copied().collect(),
                offers: engine
                    .chain
                    .offers
                    .iter()
                    .filter(|(account, offer)| offers.get(account) != Some(offer))
                    .map(|(account, offer)| (*account, offer.clone()))
                    .collect(),
                slashed: engine.slashings_from(recorded),
                reward: engine.chain.validator_reward.0.saturating_sub(rewarded),
                punished: std::mem::take(&mut engine.punished_now),
                governed: std::mem::take(&mut engine.governed),
                called,
            };
            let txs = LaneTxs { all: kept, included: std::mem::take(&mut engine.last_included), failed: std::mem::take(&mut engine.last_failed), events: std::mem::take(&mut engine.last_events) };
            Ok(VerifiedLane { lane, txs, effects })
        })
    }

    /// Accept a lane on its attestation: genuine evidence, accepted code, the
    /// declared platform, and the transactions it commits to. This is what the
    /// validators on the lane's own TEE platform do; others use
    /// [`Self::admit_lane`].
    ///
    /// # Errors
    /// A transaction for another network, an attestation that does not check
    /// out, or, where the lane is executed again, any different result.
    pub fn verify_lane(&mut self, lane: &LaneBlock, txs: LaneTxs) -> NodeResult<VerifiedLane> {
        self.check_evidence(lane)?;
        self.admit_lane(lane, txs)
    }

    /// Everything about a lane that needs no knowledge of its TEE platform:
    /// its producer's signature, declared platform and transactions. The lane
    /// may be applied only once its platform's validators certified the
    /// evidence. Lanes with staking or slashing also change registries the
    /// attestation does not carry, so they are executed as well.
    ///
    /// # Errors
    /// As [`Self::verify_lane`], except for the evidence.
    pub fn admit_lane(&mut self, lane: &LaneBlock, txs: LaneTxs) -> NodeResult<VerifiedLane> {
        if lane.attestation.position != self.lane_position() {
            return Err(mismatch("the lane was built for another height, network or ledger"));
        }
        if txs.all.iter().any(|tx| tx.transaction.chain_id != self.chain_id) {
            return Err(mismatch("the lane carries another network's transaction"));
        }
        let changes_registries = txs.all.iter().any(super::signed::changes_registries);
        let attested = self.accept_attested(lane, txs)?;
        if !self.execute_again && !changes_registries {
            return Ok(attested);
        }
        self.running_lane_of = Some(super::account_of(lane.producer));
        let ours = self.build_lane(lane.lane_id, attested.txs.all);
        self.running_lane_of = None;
        let ours = ours?;
        let (a, b) = (&ours.lane.attestation, &lane.attestation);
        let same = a.prior_root == b.prior_root
            && a.new_root == b.new_root
            && a.tx_commitment == b.tx_commitment
            && a.balance_commitment == b.balance_commitment
            && a.stake_commitment == b.stake_commitment
            && a.delegation_commitment == b.delegation_commitment
            && a.nonce_commitment == b.nonce_commitment
            && a.contract_code_commitment == b.contract_code_commitment
            && a.flow_commitment == b.flow_commitment
            && a.read_commitment == b.read_commitment
            && a.settled_fees == b.settled_fees
            && a.issuance == b.issuance
            && a.unbonding_commitment == b.unbonding_commitment;
        if !same {
            return Err(mismatch("executing the lane's transactions gives a different result than it claims"));
        }
        if !same_delta(&ours.lane.delta, &lane.delta) {
            return Err(mismatch("the lane's state changes are not what its transactions do"));
        }
        Ok(VerifiedLane { lane: lane.clone(), ..ours })
    }

    /// Proof of Uncorruption proper: the evidence is genuine, attests exactly
    /// this lane, and comes from code this network accepts on that platform.
    ///
    /// # Errors
    /// The evidence does not check out.
    pub fn check_evidence(&self, lane: &LaneBlock) -> NodeResult<()> {
        // Its age is not judged, so a node that was away can still check it. An
        // old lane cannot be replayed: it signs its position on the chain.
        let a = &lane.attestation;
        if a.verify(&self.chain.trust_roots)
            && a.check_measurement(&self.chain.code_registry, &self.chain.trust_roots, 0, u64::MAX) {
            Ok(())
        } else {
            Err(mismatch("the lane's evidence or code measurement is not accepted"))
        }
    }

    /// No bytecode runs and no transaction signature is checked: the attested
    /// code did both.
    fn accept_attested(&self, lane: &LaneBlock, txs: LaneTxs) -> NodeResult<VerifiedLane> {
        let a = &lane.attestation;
        if !self.platform_is_permitted(a.platform()) {
            return Err(mismatch("this network does not accept the lane's TEE platform"));
        }
        if !self.declared_platform_is_proven(a) {
            return Err(mismatch("the lane has no evidence from the platform its validator declared"));
        }
        if lane.producer != a.producer || !a.signed_by_producer() {
            return Err(mismatch("the lane is not signed by its producer"));
        }
        if a.settled_fees > 0 && !lane.delta.credits.contains(&(super::account_of(lane.producer), a.settled_fees)) {
            return Err(mismatch("the lane's fees do not go to its producer"));
        }
        let committed = super::transactions_commitment(&txs.included, &txs.failed, &txs.events);
        let called = self.calls_taken_by(lane);
        let senders: std::collections::HashMap<Hash256, Address> = txs
            .all
            .iter()
            .chain(&called)
            .filter(|tx| {
                let mut h = aevor_crypto::hash::Blake3Hasher::new();
                h.update(&tx.transaction.signing_bytes());
                h.finalize().0 == tx.transaction.hash
            })
            .map(|tx| (tx.transaction.hash, tx.sender()))
            .collect();
        let included: Option<Vec<_>> = txs.included.iter().map(|h| senders.get(h).map(|s| (*h, *s))).collect();
        let (Some(included), true) = (included, committed == a.tx_commitment && txs.failed.iter().all(|(h, _)| senders.contains_key(h))) else {
            return Err(mismatch("the lane's transactions are not the ones it attests"));
        };
        let effects = LaneEffects { included, reward: a.settled_fees, called, ..LaneEffects::default() };
        Ok(VerifiedLane { lane: lane.clone(), txs, effects })
    }

    /// Commit verified lanes nobody has voted on. A decided round is committed with
    /// its signatures by [`Self::commit_signed_round`], so that clients can check it.
    ///
    /// # Errors
    /// As [`Self::apply_decided_round`].
    pub fn commit_round(&mut self, lanes: Vec<VerifiedLane>) -> NodeResult<LaneRoundOutcome> {
        self.as_one(|engine| engine.commit_round_within(lanes))
    }

    pub(super) fn commit_round_within(&mut self, mut lanes: Vec<VerifiedLane>) -> NodeResult<LaneRoundOutcome> {
        let nobody = lanes.is_empty();
        let mut outcome = self.apply_decided_round(lanes.iter().map(|v| v.lane.clone()).collect())?;
        if nobody {
            // It only notes who is there, and is a height like any other.
            self.chain.height += 1;
            self.persist_height();
            self.process_matured_unbonding();
            self.publish_block_finalized();
        }
        lanes.sort_by_key(|v| v.lane.lane_id);
        self.finish_height(lanes, &mut outcome, None);
        Ok(outcome)
    }

    /// What every height does after its lanes, given in the order in which they applied:
    /// fees, joining, rules, punishments, validators, the block and the records.
    pub(super) fn finish_height(&mut self, mut ordered: Vec<VerifiedLane>, outcome: &mut LaneRoundOutcome, certified: Option<bool>) {
        // Every lane signs the fees it settled at the base fee all validators
        // share, so all of them work out the same gas for the round.
        let fees = ordered.iter().fold(0u128, |sum, v| sum.saturating_add(v.lane.attestation.settled_fees));
        self.advance_by_fees(fees);
        let me = self.attestation_key.public_key_bytes();
        let mut punished = std::mem::take(&mut self.somebody_barred);
        for VerifiedLane { lane, effects, .. } in &mut ordered {
            if lane.producer.0 == me {
                self.chain.validator_reward = self.chain.validator_reward.saturating_add(Amount::from_nano(effects.reward));
            }
            self.chain.validator_registry.extend(std::mem::take(&mut effects.new_validators));
            for (account, offer) in std::mem::take(&mut effects.offers) {
                self.offer(account, offer);
            }
            for record in std::mem::take(&mut effects.slashed) {
                self.bar(&record);
                punished = true;
                self.record_slashing(&record);
            }
            for double_signing in std::mem::take(&mut effects.punished) {
                self.note_punished(double_signing);
            }
            for (account, action) in std::mem::take(&mut effects.governed) {
                // Another lane of this height may have made it needless.
                let _ = self.govern(account, action);
            }
        }
        self.punished_now.clear();
        self.close_height(punished, certified);
        outcome.state_root = self.root_now();
        self.certified_lanes.clear();
        self.position = None;
        let mut transactions = Vec::new();
        for lane in &ordered {
            let senders: std::collections::HashMap<_, _> = lane.txs.all.iter().chain(&lane.effects.called).map(|tx| (tx.transaction.hash, tx.sender())).collect();
            let notes = Self::notes_on(lane.txs.all.iter().chain(&lane.effects.called));
            let mut events = std::collections::HashMap::<Hash256, Vec<(u64, u64)>>::new();
            for (tx, topic, data) in &lane.txs.events {
                events.entry(*tx).or_default().push((*topic, *data));
            }
            let done = lane.txs.included.iter().map(|h| (*h, None));
            let all: Vec<_> = done.chain(lane.txs.failed.iter().map(|(h, reason)| (*h, Some(*reason)))).collect();
            transactions.extend(all.iter().filter_map(|(hash, failure)| {
                let note = notes.get(hash).map(Vec::as_slice).unwrap_or_default();
                let events = events.get(hash).map(Vec::as_slice).unwrap_or_default();
                let details = BlockTransaction::details_of(note, events, *failure);
                let succeeded = failure.is_none();
                senders.get(hash).map(|s| BlockTransaction { hash: *hash, sender: *s, succeeded, details })
            }));
            self.persist_emitted_events(&lane.txs.events);
            self.record_outcomes(all, &notes);
        }
        // Each block names the one before, so the newest stands for all of them.
        let previous = self.block_hash_at_height(self.chain.height.saturating_sub(1)).unwrap_or(Hash256::ZERO);
        let mut summary = BlockSummary {
            height: self.chain.height,
            block_hash: Hash256::ZERO,
            previous,
            state_root: outcome.state_root.0,
            transactions,
        };
        summary.block_hash = summary.computed_hash();
        self.persist_block_hash(self.chain.height, summary.block_hash);
        self.remember(&Self::block_purpose(self.chain.height), &summary, false);
        for lane in &ordered {
            self.publish_tx_confirmed(&lane.effects.included);
        }
    }
}

fn same_delta(a: &StateDelta, b: &StateDelta) -> bool {
    bincode::serialize(a).ok() == bincode::serialize(b).ok()
}
