//! Building lanes by executing without committing, and checking the lanes of
//! others.
//!
//! Proof of Uncorruption detects corruption by verifying the producer's TEE
//! attestation and code measurement, not by executing again
//! (`docs/review/29_CANONICAL_DESIGN_RECORD.md` §1.1). Every platform takes
//! that path, the software TEE included. That its result is right as well, whoever
//! follows finds out by calculating along; see [`super::along`].

use aevor_client::transport::{BlockSummary, BlockTransaction};
use aevor_core::primitives::{Address, Amount, Hash256};
use aevor_core::transaction::{FailureReason, SignedTransaction};
use rayon::prelude::*;

use super::lanes::{Anew, CameOut, ChainLane};
use super::{LaneBlock, LaneRoundOutcome, NodeEngine};
use crate::{NodeError, NodeResult};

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

/// A lane that a checkpoint covers, and what came out of it where it lies there.
#[derive(Clone, Debug)]
pub struct VerifiedLane {
    /// The lane as its producer signed it, with the transactions that produce it.
    pub lane: std::sync::Arc<ChainLane>,
    /// It did not stand there, and this came out when it was carried out again.
    anew: Option<std::sync::Arc<Anew>>,
}

impl VerifiedLane {
    pub(super) fn covered(lane: &std::sync::Arc<ChainLane>, anew: Option<std::sync::Arc<Anew>>) -> Self {
        Self { lane: lane.clone(), anew }
    }

    pub(super) fn came_out(&self) -> CameOut<'_> {
        CameOut::of(&self.lane, self.anew.as_deref())
    }

    /// What it ran, with who sent it: first what succeeded, then what failed, and why.
    fn told(&self) -> Vec<Told> {
        let out = self.came_out();
        if self.anew.is_some() {
            return told(&self.lane.txs.all, out.included, out.failed);
        }
        let failed = out.failed.iter().map(|(_, reason)| Some(*reason));
        let why = std::iter::repeat_n(None, out.included.len()).chain(failed);
        self.lane.mentioned().iter().zip(why).filter_map(|((hash, sender), why)| Some((*hash, (*sender)?, why))).collect()
    }
}

/// A transaction, who sent it, and why it failed, if it did.
type Told = (Hash256, Address, Option<FailureReason>);

/// Those of `txs` that were carried out: first what succeeded, then what failed, and why.
fn told(txs: &[SignedTransaction], included: &[Hash256], failed: &[(Hash256, FailureReason)]) -> Vec<Told> {
    let senders: std::collections::HashMap<Hash256, Address> = txs.iter().map(|tx| (tx.hash(), tx.sender())).collect();
    let all = included.iter().map(|hash| (*hash, None)).chain(failed.iter().map(|(hash, reason)| (*hash, Some(*reason))));
    all.filter_map(|(hash, why)| Some((hash, *senders.get(&hash)?, why))).collect()
}

/// Calls that a checkpoint has let run because what they waited for is back, and those it has given up.
#[derive(Debug, Default)]
pub(super) struct Waited {
    pub txs: Vec<SignedTransaction>,
    pub included: Vec<Hash256>,
    pub failed: Vec<(Hash256, FailureReason)>,
    pub events: Vec<(Hash256, u64, u64)>,
    pub gas: u64,
}

/// What a block says about transactions, and what is kept of each.
type Records = (Vec<BlockTransaction>, Result<Vec<(Vec<u8>, Vec<u8>)>, String>);

/// What a block and the records of `height` say about `told`, which were among `txs`.
fn records(height: u64, txs: &[SignedTransaction], told: &[Told], emitted: &[(Hash256, u64, u64)]) -> Records {
    let notes = NodeEngine::notes_on(txs);
    let mut events = std::collections::HashMap::<Hash256, Vec<(u64, u64)>>::new();
    for (tx, topic, data) in emitted {
        events.entry(*tx).or_default().push((*topic, *data));
    }
    // Most have no note, no events, and did not fail.
    let nothing = BlockTransaction::details_of(&[], &[], None);
    let listed = |(hash, sender, failure): &Told| {
        let note = notes.get(hash).map(Vec::as_slice).unwrap_or_default();
        let events = events.get(hash).map(Vec::as_slice).unwrap_or_default();
        let plain = note.is_empty() && events.is_empty() && failure.is_none();
        let details = if plain { nothing } else { BlockTransaction::details_of(note, events, *failure) };
        BlockTransaction { hash: *hash, sender: *sender, succeeded: failure.is_none(), details }
    };
    let list = told.par_iter().with_min_len(256).map(listed).collect();
    (list, NodeEngine::outcomes_of(height, told.iter().map(|(hash, _, failure)| (*hash, *failure)).collect(), &notes))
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
        Self::evidence_holds(lane, &self.chain)
    }

    /// The same by the rules of the checkpoint on which the lane builds: every place goes by the rules of its time (`29`
    /// §1.7b, E6). So all judge it alike, whenever it reaches them. If its code has been taken off since, it has no
    /// effect where it is woven in.
    ///
    /// # Errors
    /// As [`Self::check_evidence`].
    pub fn check_evidence_there(&self, lane: &ChainLane) -> NodeResult<()> {
        Self::evidence_holds(&lane.lane, self.rules_for(lane).unwrap_or(&self.chain))
    }

    fn evidence_holds(lane: &LaneBlock, by: &super::ledger::ChainState) -> NodeResult<()> {
        // Its age is not judged, so a node that was away can still check it. An
        // old lane cannot be replayed: it signs its position on the chain.
        let a = &lane.attestation;
        if a.verify(&by.trust_roots) && a.check_measurement(&by.code_registry, &by.trust_roots, 0, u64::MAX) {
            Ok(())
        } else {
            Err(mismatch("the lane's evidence or code measurement is not accepted"))
        }
    }

    /// What every height does after its lanes, given in the order in which they lie, and the calls that have waited:
    /// fees, joining, rules, punishments, validators, the block and the records.
    pub(super) fn finish_height(&mut self, ordered: &[VerifiedLane], waited: Option<Waited>, outcome: &mut LaneRoundOutcome, certified: bool) {
        // Every lane settles its fees at the base fee all validators
        // share, so all of them work out the same gas for the round.
        let fees = ordered.iter().fold(0u128, |sum, lane| sum.saturating_add(lane.came_out().fees));
        let waited = waited.unwrap_or_default();
        self.advance_by_fees(fees, waited.gas, self.chain.time);
        let me = self.attestation_key.public_key_bytes();
        let punished = std::mem::take(&mut self.somebody_barred);
        for lane in ordered {
            let out = lane.came_out();
            if lane.lane.producer() == me {
                self.chain.validator_reward = self.chain.validator_reward.saturating_add(Amount::from_nano(out.fees));
            }
            let requests = &out.delta.requests;
            self.chain.validator_registry.extend(requests.joining.iter().copied());
            for (account, offer) in &requests.offers {
                self.offer(*account, offer.clone());
            }
            for (account, action) in &requests.governed {
                // Another lane of this height may have made it needless.
                let _ = self.govern(*account, action.clone());
            }
        }
        self.punished_now.clear();
        self.close_height(punished, certified);
        if let Err(error) = self.tell_tree() {
            tracing::error!(%error, "could not follow a change; restart this node");
        }
        // The root and what the block lists have nothing to do with each other. Both are there
        // before anybody sees this height.
        let (state, height) = (&mut self.state, self.chain.height);
        let of = |lane: &VerifiedLane| {
            let told = lane.told();
            (records(height, &lane.lane.txs.all, &told, lane.came_out().events), told)
        };
        let ((), all) = rayon::join(|| state.settle(), || ordered.par_iter().map(of).collect::<Vec<_>>());
        let after = told(&waited.txs, &waited.included, &waited.failed);
        let all = all.into_iter().chain([(records(height, &waited.txs, &after, &waited.events), after)]);
        outcome.state_root = self.state.root();
        let (mut transactions, mut outcomes, mut confirmed) = (Vec::new(), Ok(Vec::new()), Vec::new());
        for ((list, kept), told) in all {
            transactions.extend(list);
            outcomes = outcomes.and_then(|mut all: Vec<_>| kept.map(|kept| { all.extend(kept); all }));
            confirmed.extend(told.into_iter().filter(|(_, _, why)| why.is_none()).map(|(hash, sender, _)| (hash, sender)));
        }
        for events in ordered.iter().map(|lane| lane.came_out().events).chain([&waited.events[..]]) {
            self.persist_emitted_events(events);
        }
        self.keep_outcomes(outcomes);
        // Each block names the one before, so the newest stands for all of them.
        let previous = self.block_hash_at_height(self.chain.height.saturating_sub(1)).unwrap_or(Hash256::ZERO);
        let mut summary = BlockSummary {
            height: self.chain.height,
            block_hash: Hash256::ZERO,
            previous,
            state_root: outcome.state_root.0,
            time: self.chain.time,
            transactions,
        };
        summary.block_hash = summary.computed_hash();
        self.persist_block_hash(self.chain.height, summary.block_hash);
        self.remember(&Self::block_purpose(self.chain.height), &summary, false);
        if self.event_bus.is_some() {
            self.publish_tx_confirmed(&confirmed);
        }
    }
}
