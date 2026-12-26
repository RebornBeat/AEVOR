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

use super::{LaneBlock, LaneRoundOutcome, NodeEngine};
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
    /// The lane as its producer signed it, with the transactions that produce it.
    pub lane: std::sync::Arc<super::lanes::ChainLane>,
    effects: LaneEffects,
}

impl VerifiedLane {
    /// A lane that a checkpoint covers. All it does besides its changes it says itself.
    pub(super) fn covered(lane: &std::sync::Arc<super::lanes::ChainLane>, called: Vec<SignedTransaction>) -> Self {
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
        Self { lane: lane.clone(), effects }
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

    /// What every height does after its lanes, given in the order in which they applied:
    /// fees, joining, rules, punishments, validators, the block and the records.
    pub(super) fn finish_height(&mut self, mut ordered: Vec<VerifiedLane>, outcome: &mut LaneRoundOutcome, certified: bool) {
        // Every lane signs the fees it settled at the base fee all validators
        // share, so all of them work out the same gas for the round.
        let fees = ordered.iter().fold(0u128, |sum, v| sum.saturating_add(v.lane.lane.attestation.settled_fees));
        self.advance_by_fees(fees);
        let me = self.attestation_key.public_key_bytes();
        let mut punished = std::mem::take(&mut self.somebody_barred);
        for VerifiedLane { lane, effects, .. } in &mut ordered {
            if lane.producer() == me {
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
        let mut transactions = Vec::new();
        for lane in &ordered {
            let senders: std::collections::HashMap<_, _> = lane.lane.txs.all.iter().chain(&lane.effects.called).map(|tx| (tx.transaction.hash, tx.sender())).collect();
            let notes = Self::notes_on(lane.lane.txs.all.iter().chain(&lane.effects.called));
            let mut events = std::collections::HashMap::<Hash256, Vec<(u64, u64)>>::new();
            for (tx, topic, data) in &lane.lane.txs.events {
                events.entry(*tx).or_default().push((*topic, *data));
            }
            let done = lane.lane.txs.included.iter().map(|h| (*h, None));
            let all: Vec<_> = done.chain(lane.lane.txs.failed.iter().map(|(h, reason)| (*h, Some(*reason)))).collect();
            transactions.extend(all.iter().filter_map(|(hash, failure)| {
                let note = notes.get(hash).map(Vec::as_slice).unwrap_or_default();
                let events = events.get(hash).map(Vec::as_slice).unwrap_or_default();
                let details = BlockTransaction::details_of(note, events, *failure);
                let succeeded = failure.is_none();
                senders.get(hash).map(|s| BlockTransaction { hash: *hash, sender: *s, succeeded, details })
            }));
            self.persist_emitted_events(&lane.lane.txs.events);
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
