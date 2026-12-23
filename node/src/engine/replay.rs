//! Building lanes by executing without committing, and checking the lanes of
//! others.
//!
//! Proof of Uncorruption detects corruption by verifying the producer's TEE
//! attestation and code measurement, not by executing again
//! (`docs/review/29_CANONICAL_DESIGN_RECORD.md` §1.1). A lane with genuine
//! hardware evidence is checked that way. A simulation lane has no hardware
//! proof, only its producer's word, so it is executed again here.

use aevor_consensus::slashing::SlashingRecord;
use aevor_core::primitives::{Address, Amount, Hash256};
use aevor_core::tee::TeePlatform;
use aevor_core::transaction::{SignedTransaction, TransactionType};

use super::{LaneBlock, LaneRoundOutcome, NodeEngine, StateDelta};
use crate::{NodeError, NodeResult};

/// What executing a lane does beyond its state delta.
#[derive(Clone, Debug, Default)]
pub struct LaneEffects {
    included: Vec<(Hash256, Address)>,
    new_validators: Vec<Address>,
    slashed: Vec<SlashingRecord>,
    /// Fees the producing validator earns.
    reward: u128,
}

/// A lane this node has checked.
#[derive(Clone, Debug)]
pub struct VerifiedLane {
    /// The lane as its producer signed it.
    pub lane: LaneBlock,
    /// The transactions that produce it.
    pub txs: Vec<SignedTransaction>,
    effects: LaneEffects,
}

fn mismatch(reason: &str) -> NodeError {
    NodeError::SubsystemCrash { subsystem: "replay".to_string(), reason: reason.to_string() }
}

impl NodeEngine {
    /// Run `action`, then put the engine back exactly as it was.
    fn on_trial<R>(&mut self, action: impl FnOnce(&mut Self) -> R) -> R {
        let state = self.state.clone();
        let height = self.height;
        let balances = self.balances.clone();
        let stakes = self.stakes.clone();
        let unbonding = self.unbonding.clone();
        let delegations = self.delegations.clone();
        let tx_nonces = self.tx_nonces.clone();
        let tx_heights = self.tx_heights.clone();
        let validator_reward = self.validator_reward;
        let fee_market = self.fee_market.clone();
        let validator_registry = self.validator_registry.clone();
        let validator_platforms = self.validator_platforms.clone();
        let slashing_history = self.slashing_history.clone();
        let validator_info = self.validator_info.clone();
        let topology = (self.own_validator_index, self.validator_count);
        let event_bus = self.event_bus.take();
        self.executor.begin_trial();

        let result = action(self);

        self.executor.end_trial();
        self.event_bus = event_bus;
        (self.own_validator_index, self.validator_count) = topology;
        self.validator_info = validator_info;
        self.slashing_history = slashing_history;
        self.validator_platforms = validator_platforms;
        self.validator_registry = validator_registry;
        self.fee_market = fee_market;
        self.validator_reward = validator_reward;
        self.tx_heights = tx_heights;
        self.tx_nonces = tx_nonces;
        self.delegations = delegations;
        self.unbonding = unbonding;
        self.stakes = stakes;
        self.balances = balances;
        self.height = height;
        self.state = state;
        result
    }

    /// The lane these transactions produce on the current state, signed by this
    /// node. Nothing is committed.
    ///
    /// # Errors
    /// Execution failures.
    pub fn build_lane(&mut self, lane_id: u32, txs: Vec<SignedTransaction>) -> NodeResult<VerifiedLane> {
        let registry = self.validator_registry.clone();
        let recorded = self.slashing_history.records().len();
        let rewarded = self.validator_reward.0;
        let kept = txs.clone();
        self.on_trial(|engine| {
            let (_, attestation, delta) = engine.produce_attested_batch(txs)?;
            let effects = LaneEffects {
                included: kept
                    .iter()
                    .filter(|tx| engine.tx_heights.get(&tx.transaction.hash) == Some(&engine.height))
                    .map(|tx| (tx.transaction.hash, tx.sender()))
                    .collect(),
                new_validators: engine.validator_registry.difference(&registry).copied().collect(),
                slashed: engine.slashing_history.records().get(recorded..).unwrap_or_default().to_vec(),
                reward: engine.validator_reward.0.saturating_sub(rewarded),
            };
            let lane = LaneBlock { lane_id, producer: attestation.producer, attestation, delta };
            Ok(VerifiedLane { lane, txs: kept, effects })
        })
    }

    /// Accept a lane on its hardware attestation where that is enough, and
    /// otherwise only if executing its transactions here gives exactly what
    /// its producer signed.
    ///
    /// # Errors
    /// A transaction for another network, evidence that does not verify or
    /// whose code measurement the network does not accept, or, for a lane that
    /// is executed again, any difference from the claimed result.
    pub fn verify_lane(&mut self, lane: &LaneBlock, txs: Vec<SignedTransaction>) -> NodeResult<VerifiedLane> {
        if txs.iter().any(|tx| tx.transaction.chain_id != self.chain_id) {
            return Err(mismatch("the lane carries another network's transaction"));
        }
        if attested_by_hardware(lane, &txs) {
            return self.accept_attested(lane, txs);
        }
        let ours = self.build_lane(lane.lane_id, txs)?;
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

    /// Proof of Uncorruption proper: the evidence and the measured code, at
    /// a cost that does not grow with the work the lane did.
    fn accept_attested(&self, lane: &LaneBlock, txs: Vec<SignedTransaction>) -> NodeResult<VerifiedLane> {
        let a = &lane.attestation;
        // Freshness is judged when the round is applied.
        if !a.verify(&self.trust_roots) || !a.check_measurement(&self.code_registry, &self.trust_roots, 0, u64::MAX) {
            return Err(mismatch("the lane's hardware evidence or code measurement is not accepted"));
        }
        let included = txs
            .iter()
            .filter(|tx| {
                lane.delta.nonces.iter().any(|(sender, last)| *sender == tx.sender() && tx.transaction.nonce.0 <= *last)
                    && aevor_crypto::agility::verify_transaction(tx)
            })
            .map(|tx| (tx.transaction.hash, tx.sender()))
            .collect();
        let effects = LaneEffects { included, reward: a.settled_fees, ..LaneEffects::default() };
        Ok(VerifiedLane { lane: lane.clone(), txs, effects })
    }

    /// Commit a decided round of verified lanes.
    ///
    /// # Errors
    /// As [`Self::apply_decided_round`].
    pub fn commit_round(&mut self, lanes: Vec<VerifiedLane>) -> NodeResult<LaneRoundOutcome> {
        let outcome = self.apply_decided_round(lanes.iter().map(|v| v.lane.clone()).collect())?;
        let me = self.attestation_key.public_key_bytes();
        for (producer, effects) in lanes.into_iter().map(|v| (v.lane.producer, v.effects)) {
            if producer.0 == me && effects.reward > 0 {
                self.validator_reward = self.validator_reward.saturating_add(Amount::from_nano(effects.reward));
                Self::persist_state_blob(&mut self.executor, b"validator_reward", &self.validator_reward);
            }
            self.record_tx_heights(&effects.included);
            self.publish_tx_confirmed(&effects.included);
            if !effects.new_validators.is_empty() {
                self.validator_registry.extend(effects.new_validators);
                Self::persist_state_blob(&mut self.executor, b"validator_registry", &self.validator_registry);
            }
            if !effects.slashed.is_empty() {
                for record in effects.slashed {
                    self.slashing_history.record(record);
                }
                Self::persist_state_blob(&mut self.executor, b"slashing_history", &self.slashing_history);
            }
        }
        Ok(outcome)
    }
}

/// Whether the lane's own evidence settles it. Staking and slashing change
/// registries outside the delta, so those few lanes are executed either way.
fn attested_by_hardware(lane: &LaneBlock, txs: &[SignedTransaction]) -> bool {
    let hardware =
        lane.attestation.tee_evidence.as_ref().is_some_and(|e| e.platform() != TeePlatform::Simulation);
    hardware
        && txs.iter().all(|tx| {
            !matches!(tx.transaction.tx_type, TransactionType::Stake | TransactionType::Unstake | TransactionType::Slash)
        })
}

fn same_delta(a: &StateDelta, b: &StateDelta) -> bool {
    bincode::serialize(a).ok() == bincode::serialize(b).ok()
}
