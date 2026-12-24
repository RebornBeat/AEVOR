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
use aevor_core::transaction::{SignedTransaction, TransactionType};

use super::{LaneBlock, LaneRoundOutcome, NodeEngine, StateDelta};
use crate::{NodeError, NodeResult};

/// What executing a lane does beyond its state delta.
#[derive(Clone, Debug, Default)]
pub struct LaneEffects {
    included: Vec<(Hash256, Address)>,
    new_validators: Vec<Address>,
    slashed: Vec<SlashingRecord>,
    punished: Vec<([u8; 32], [u8; 32])>,
    /// Fees the producing validator earns.
    reward: u128,
}

/// The transactions behind a lane, and which of them it accepted, in the order
/// its attestation commits to.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct LaneTxs {
    /// Everything the producer ran.
    pub all: Vec<SignedTransaction>,
    /// Hashes of the accepted ones.
    pub included: Vec<Hash256>,
    /// Hashes of those that failed and only used up their nonce.
    pub failed: Vec<Hash256>,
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
        let validator_reward = self.validator_reward;
        let fee_market = self.fee_market.clone();
        let validator_registry = self.validator_registry.clone();
        let validator_platforms = self.validator_platforms.clone();
        let slashing_history = self.slashing_history.clone();
        let punished = self.punished.clone();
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
        self.punished = punished;
        self.validator_platforms = validator_platforms;
        self.validator_registry = validator_registry;
        self.fee_market = fee_market;
        self.validator_reward = validator_reward;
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
        let punished = self.punished.clone();
        let kept = txs.clone();
        let position = self.lane_position();
        self.on_trial(|engine| {
            engine.building_at = position;
            let produced = engine.produce_attested_batch(txs);
            engine.building_at = [0; 32];
            let (_, attestation, delta) = produced?;
            let took_effect: std::collections::HashSet<&Hash256> = engine.last_included.iter().collect();
            let effects = LaneEffects {
                included: kept
                    .iter()
                    .filter(|tx| took_effect.contains(&tx.transaction.hash))
                    .map(|tx| (tx.transaction.hash, tx.sender()))
                    .collect(),
                new_validators: engine.validator_registry.difference(&registry).copied().collect(),
                slashed: engine.slashing_history.records().get(recorded..).unwrap_or_default().to_vec(),
                reward: engine.validator_reward.0.saturating_sub(rewarded),
                punished: engine.punished.difference(&punished).copied().collect(),
            };
            let lane = LaneBlock { lane_id, producer: attestation.producer, attestation, delta };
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
        let changes_registries = txs.all.iter().any(|tx| {
            matches!(tx.transaction.tx_type, TransactionType::Stake | TransactionType::Unstake | TransactionType::Slash)
        });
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
        if a.verify(&self.trust_roots) && a.check_measurement(&self.code_registry, &self.trust_roots, 0, u64::MAX) {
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
        let senders: std::collections::HashMap<Hash256, Address> = txs
            .all
            .iter()
            .filter(|tx| {
                let mut h = aevor_crypto::hash::Blake3Hasher::new();
                h.update(&tx.transaction.signing_bytes());
                h.finalize().0 == tx.transaction.hash
            })
            .map(|tx| (tx.transaction.hash, tx.sender()))
            .collect();
        let included: Option<Vec<_>> = txs.included.iter().map(|h| senders.get(h).map(|s| (*h, *s))).collect();
        let (Some(included), true) = (included, committed == a.tx_commitment && txs.failed.iter().all(|h| senders.contains_key(h))) else {
            return Err(mismatch("the lane's transactions are not the ones it attests"));
        };
        let effects = LaneEffects { included, reward: a.settled_fees, ..LaneEffects::default() };
        Ok(VerifiedLane { lane: lane.clone(), txs, effects })
    }

    /// Commit a decided round of verified lanes.
    ///
    /// # Errors
    /// As [`Self::apply_decided_round`].
    pub fn commit_round(&mut self, lanes: Vec<VerifiedLane>) -> NodeResult<LaneRoundOutcome> {
        let outcome = self.apply_decided_round(lanes.iter().map(|v| v.lane.clone()).collect())?;
        // Every lane signs the fees it settled at the base fee all validators
        // share, so all of them work out the same gas for the round.
        let fees = lanes.iter().fold(0u128, |sum, v| sum.saturating_add(v.lane.attestation.settled_fees));
        let gas = fees.checked_div(u128::from(self.current_base_fee())).unwrap_or(0);
        self.advance_fee_market(u64::try_from(gas).unwrap_or(u64::MAX));
        self.certified_lanes.clear();
        self.position = None;
        let me = self.attestation_key.public_key_bytes();
        let mut ordered: Vec<_> = lanes.iter().collect();
        ordered.sort_by_key(|v| v.lane.lane_id);
        let mut transactions = Vec::new();
        let mut block = aevor_crypto::hash::Blake3Hasher::new();
        block.update(&self.height.to_le_bytes());
        block.update(&outcome.state_root.0 .0);
        for lane in ordered {
            for hash in &lane.txs.included {
                block.update(&hash.0);
            }
            let senders: std::collections::HashMap<_, _> = lane.txs.all.iter().map(|tx| (tx.transaction.hash, tx.sender())).collect();
            for (list, succeeded) in [(&lane.txs.included, true), (&lane.txs.failed, false)] {
                transactions.extend(list.iter().filter_map(|h| {
                    senders.get(h).map(|s| BlockTransaction { hash: *h, sender: *s, succeeded })
                }));
            }
            self.persist_emitted_events(&lane.txs.events);
            let notes = Self::notes_on(&lane.txs.all);
            self.record_outcomes(lane.txs.included.iter().copied(), &notes, true);
            self.record_outcomes(lane.txs.failed.iter().copied(), &notes, false);
        }
        let block_hash = block.finalize().0;
        self.persist_block_hash(self.height, block_hash);
        let summary = BlockSummary { height: self.height, block_hash, state_root: outcome.state_root.0, transactions };
        Self::persist_state_blob(&mut self.executor, &Self::block_purpose(self.height), &summary);
        for (producer, effects) in lanes.into_iter().map(|v| (v.lane.producer, v.effects)) {
            if producer.0 == me && effects.reward > 0 {
                self.validator_reward = self.validator_reward.saturating_add(Amount::from_nano(effects.reward));
                Self::persist_state_blob(&mut self.executor, b"validator_reward", &self.validator_reward);
            }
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
            if !effects.punished.is_empty() {
                self.punished.extend(effects.punished);
                Self::persist_state_blob(&mut self.executor, b"punished", &self.punished);
            }
        }
        Ok(outcome)
    }
}

fn same_delta(a: &StateDelta, b: &StateDelta) -> bool {
    bincode::serialize(a).ok() == bincode::serialize(b).ok()
}
