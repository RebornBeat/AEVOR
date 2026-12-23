//! Building and checking lanes by executing their transactions without
//! committing them. A validator trusts another's lane only after executing the
//! same transactions itself and getting the same result, so a lane cannot say
//! anything its signed transactions do not.

use aevor_consensus::slashing::SlashingRecord;
use aevor_core::primitives::{Address, Hash256};
use aevor_core::transaction::SignedTransaction;

use super::{LaneBlock, LaneRoundOutcome, NodeEngine, StateDelta};
use crate::{NodeError, NodeResult};

/// What executing a lane does beyond its state delta.
#[derive(Clone, Debug, Default)]
pub struct LaneEffects {
    included: Vec<(Hash256, Address)>,
    new_validators: Vec<Address>,
    slashed: Vec<SlashingRecord>,
}

/// A lane this node has executed itself.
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
            };
            let lane = LaneBlock { lane_id, producer: attestation.producer, attestation, delta };
            Ok(VerifiedLane { lane, txs: kept, effects })
        })
    }

    /// Execute a lane's transactions here and accept it only if the result is
    /// exactly what its producer signed.
    ///
    /// # Errors
    /// A transaction for another network or with a bad signature, or any
    /// difference from the claimed result.
    pub fn verify_lane(&mut self, lane: &LaneBlock, txs: Vec<SignedTransaction>) -> NodeResult<VerifiedLane> {
        if txs.iter().any(|tx| tx.transaction.chain_id != self.chain_id) {
            return Err(mismatch("the lane carries another network's transaction"));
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

    /// Commit a decided round of verified lanes.
    ///
    /// # Errors
    /// As [`Self::apply_decided_round`].
    pub fn commit_round(&mut self, lanes: Vec<VerifiedLane>) -> NodeResult<LaneRoundOutcome> {
        let outcome = self.apply_decided_round(lanes.iter().map(|v| v.lane.clone()).collect())?;
        for effects in lanes.into_iter().map(|v| v.effects) {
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

fn same_delta(a: &StateDelta, b: &StateDelta) -> bool {
    bincode::serialize(a).ok() == bincode::serialize(b).ok()
}
