//! Lanes, and what is locked in them (`29` §1.4, §1.7b).
//!
//! A lane is an environment that governance has approved. An account, with its money and its stake, and
//! every object lie in exactly one. Their users unlock them by signing; no validator holds them. All
//! validators keep them, whatever environment they run themselves, but only those of a lane take up what
//! is signed for it.
//!
//! Nothing is rewritten when a lane is taken off. What was locked in it is locked in a lane that is no
//! longer approved, and that is the limbo lane. Lane and number together are the version, and no lane is
//! ever approved again under its number. So nothing that was signed for it can turn up once more.

use aevor_client::trust::Lanes;
use aevor_core::primitives::{Address, LaneId, PublicKey};
use aevor_core::tee::TeePlatform;
use aevor_core::transaction::{LaneSwitch, SignedTransaction, TransactionType};

use super::NodeEngine;

/// Where something is that is on its way from one lane to another: in neither. Only in what a node sees on
/// top of a checkpoint; with the checkpoint it arrives.
pub(super) const ON_ITS_WAY: LaneId = LaneId(u32::MAX);

impl NodeEngine {
    /// The lanes of this network.
    #[must_use]
    pub fn lanes(&self) -> &Lanes {
        &self.chain.lanes
    }

    /// The lane in which this account lies now, with its money and its stake.
    #[must_use]
    pub fn lane_of(&self, account: &Address) -> LaneId {
        self.lies_in(self.ledger.lanes.get(account).copied().unwrap_or_default())
    }

    /// Where something lies that is locked in `lane`.
    pub(super) fn lies_in(&self, lane: LaneId) -> LaneId {
        if lane == ON_ITS_WAY { lane } else { self.chain.lanes.now(lane) }
    }

    /// The lane whose environment this validator runs. [`LaneId::LIMBO`]: none that is approved.
    #[must_use]
    pub fn lane_of_validator(&self, key: &[u8; 32]) -> LaneId {
        let account = PublicKey(*key).to_address();
        let platform = self.chain.validator_platforms.get(&account).copied().unwrap_or(TeePlatform::Simulation);
        #[cfg(test)]
        let platform = self.plays.get(key).copied().unwrap_or(platform);
        self.chain.lanes.of(platform).unwrap_or(LaneId::LIMBO)
    }

    /// The lane of this validator.
    #[must_use]
    pub fn own_lane(&self) -> LaneId {
        self.lane_of_validator(&self.attestation_key.public_key_bytes())
    }

    /// The lane whose validators take this up: that of the signer's account. What lies in the limbo lane is
    /// taken up by the lane it is to go to (E10).
    #[must_use]
    pub fn taken_up_in(tx: &SignedTransaction) -> LaneId {
        let body = &tx.transaction;
        if body.lane != LaneId::LIMBO || body.tx_type != TransactionType::SwitchLane {
            return body.lane;
        }
        LaneSwitch::from_payload(&body.payload).map_or(LaneId::LIMBO, |switch| switch.to)
    }

    /// Go by the platforms that are approved now. What was locked in a lane that is taken off with it lies in
    /// the limbo lane from here on.
    pub(super) fn turn_lanes(&mut self) {
        let approved = self.chain.approved_platforms();
        for lane in self.chain.lanes.go_by(&approved) {
            tracing::info!(%lane, platform = ?self.chain.lanes.platform(lane), "a lane is taken off; what was locked in it lies in the limbo lane");
        }
    }

    /// For tests: a validator of another platform, whose lanes come from the software TEE all the same. There
    /// is no such hardware where tests run.
    #[cfg(test)]
    pub(crate) fn plays(&mut self, key: [u8; 32], platform: TeePlatform) {
        self.plays.insert(key, platform);
    }

    /// For tests: an account that lies in this lane from the beginning.
    #[cfg(test)]
    pub(crate) fn begin_in_lane(&mut self, account: Address, lane: LaneId) {
        self.ledger.put_in_lane(account, lane);
        self.keep();
    }

    /// For tests: take a platform off, as governance does.
    #[cfg(test)]
    pub(crate) fn take_off_for_test(&mut self, platform: TeePlatform) {
        let mut rest = aevor_tee::registry::CodeRegistry::new();
        for other in self.chain.approved_platforms().into_iter().filter(|other| *other != platform) {
            self.chain.code_registry.builds(other).for_each(|build| rest.allow(build.clone()));
        }
        self.chain.code_registry = rest;
        self.turn_lanes();
        self.keep();
    }

    /// For tests: approve a platform, as governance does.
    #[cfg(test)]
    pub(crate) fn approve_for_test(&mut self, platform: TeePlatform) {
        self.chain.code_registry.allow(aevor_tee::registry::CodeIdentity::new(platform, vec![vec![platform as u8 + 1; 32]]));
        self.turn_lanes();
        self.keep();
    }
}
