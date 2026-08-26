//! The node's Trusted-Execution seam — where a *running node* attests the blocks
//! it produces and refuses to finalize on attestation it cannot verify.
//!
//! # Why this module exists
//!
//! `aevor-execution::enclave` can execute inside an enclave and emit an
//! attestation bound to the outcome, and `aevor-consensus::pou` can admit
//! finality weight only from verified, outcome-bound attestation. Both are real
//! and tested — but until the **node** constructs them, a running node still
//! produces blocks without attesting them and finalizes without verifying
//! anything. This module is that construction point.
//!
//! It does three things:
//!
//! 1. **Derives the enclave identity from configuration** — platform preference
//!    and code measurement come from the operator's [`TeeConfig`], not from
//!    hard-coded constants, so a node is configurable rather than fixed.
//! 2. **Attests a produced block** — the block's outcome is digested and sealed
//!    into an attestation that commits to *that* block, so the attestation
//!    cannot be presented for a different one.
//! 3. **Builds the finality gate** — a [`PouAttestationGate`] carrying the
//!    operator's production/SVN policy and, where a value is involved, the
//!    policy-derived security level (which the submitter cannot weaken).
//!
//! # Fails closed
//!
//! The seam is explicit: a node either has a TEE context or it does not. A node
//! without one cannot produce an attested block — [`attest_block`] returns
//! `None` rather than a placeholder attestation, so an unattested block can
//! never be mistaken for an attested one.

use aevor_config::tee::{PlatformPreference, TeeConfig};
use aevor_consensus::pou::PouAttestationGate;
use aevor_consensus::security_levels::SecurityLevelPolicy;
use aevor_core::consensus::SecurityLevel;
use aevor_core::primitives::{BlockHash, Hash256, ValidatorWeight};
use aevor_core::tee::{AttestationReport, TeePlatform};
use aevor_crypto::hash::Blake3Hasher;
use aevor_tee::attestation::seal;

use crate::engine::BlockOutcome;

/// Domain-separation tag for block-outcome digests, so a block digest can never
/// collide with a hash computed elsewhere for another purpose.
const BLOCK_OUTCOME_DOMAIN: &[u8] = b"aevor.node.block.outcome.v1";

/// Computes the canonical digest of a produced block's outcome.
///
/// This is the value an attestation commits to. It covers the block's identity
/// (height, block hash, state root) *and* what execution actually did (accepted,
/// rejected, dropped-for-bad-signature, gas). Changing any of them changes the
/// digest, so an attestation for one block cannot be replayed onto another.
#[must_use]
pub fn block_outcome_digest(outcome: &BlockOutcome) -> Hash256 {
    let mut bytes: Vec<u8> = Vec::new();
    bytes.extend_from_slice(BLOCK_OUTCOME_DOMAIN);
    bytes.extend_from_slice(&outcome.height.to_le_bytes());
    bytes.extend_from_slice(outcome.block_hash.as_bytes());
    bytes.extend_from_slice(&outcome.state_root.0 .0);
    bytes.extend_from_slice(&(outcome.accepted as u64).to_le_bytes());
    bytes.extend_from_slice(&(outcome.rejected as u64).to_le_bytes());
    bytes.extend_from_slice(&(outcome.bad_signature as u64).to_le_bytes());
    bytes.extend_from_slice(&outcome.gas_used.to_le_bytes());
    let mut hasher = Blake3Hasher::new();
    hasher.update(&bytes);
    hasher.finalize().0
}

/// A node's Trusted-Execution context: the enclave identity it attests as, plus
/// the operator's verification policy.
///
/// Constructed from [`TeeConfig`] so the running node is governed by
/// configuration rather than by constants compiled into the binary.
///
/// **Real, tested, but not wired into the path that actually runs —
/// traced fully rather than assumed, after an earlier pass here wrongly
/// concluded there was nothing left to reconcile.** `NodeTeeContext::from_config`
/// has exactly one real call site anywhere in this workspace: its own test
/// module. `NodeEngine`'s real block production and verification
/// (`produce_attested_batch`/`apply_attested_batch`) never constructs one —
/// it uses `ExecutionAttestation::seal`/`verify` instead, a genuinely
/// different, already-live mechanism: `seal` calls
/// `aevor_tee::evidence::produce()` for real hardware evidence when this
/// machine provides it, and falls back to a simulation signature
/// (`sim_sign`) when it doesn't — "one code path in every environment,"
/// by that function's own honest doc comment. That live path has **no
/// policy check anywhere** for whether a given network should refuse the
/// simulation fallback. This struct's own `require_production` field, and
/// the real `PouAttestationGate::submit` check that reads it, would be
/// exactly the right mechanism for that policy — but neither is reachable
/// from the code that actually produces or verifies a real block today.
///
/// **What a genuine simulation-to-production switch needs, stated
/// plainly rather than left implied:** either (a) `ExecutionAttestation`'s
/// own seal/verify path gains a real enforcement check — refusing to
/// treat a batch as validly attested when `tee_evidence` is `None` and
/// the network's `require_production` is `true` — or (b) this struct's
/// mechanism is what gets wired into that live path instead of the
/// current inline construction. Either way, this is real, unstarted
/// design and implementation work, not a config toggle away from done —
/// the same class of gap as hardware-attested execution itself, which
/// the project's own README already names as the top-priority open item.
#[derive(Clone, Debug)]
pub struct NodeTeeContext {
    platform: TeePlatform,
    code_measurement: Hash256,
    require_production: bool,
    min_svn: u32,
    is_production: bool,
}

impl NodeTeeContext {
    /// Build the context from the operator's configuration and the platform the
    /// node actually detected.
    ///
    /// `PlatformPreference::Require` pins the requested platform even when it
    /// differs from `detected`, so a misconfigured node fails loudly at
    /// verification rather than silently attesting as something else.
    #[must_use]
    pub fn from_config(
        config: &TeeConfig,
        detected: TeePlatform,
        code_measurement: Hash256,
    ) -> Self {
        let platform = match config.platform_preference {
            PlatformPreference::Auto | PlatformPreference::Any => detected,
            PlatformPreference::Prefer(p) => {
                if p == detected {
                    p
                } else {
                    detected
                }
            }
            PlatformPreference::Require(p) => p,
        };
        Self {
            platform,
            code_measurement,
            require_production: config.attestation.require_production,
            min_svn: config.attestation.min_svn,
            is_production: true,
        }
    }

    /// Mark this node's enclave as a debug (non-production) enclave.
    #[must_use]
    pub fn debug_enclave(mut self) -> Self {
        self.is_production = false;
        self
    }

    /// The platform this node attests as.
    #[must_use]
    pub fn platform(&self) -> TeePlatform {
        self.platform
    }

    /// The enclave code measurement bound into every attestation produced.
    #[must_use]
    pub fn measurement(&self) -> Hash256 {
        self.code_measurement
    }

    /// The minimum enclave SVN this node's gate admits.
    #[must_use]
    pub fn min_svn(&self) -> u32 {
        self.min_svn
    }

    /// Whether this node's gate requires production enclaves.
    #[must_use]
    pub fn requires_production(&self) -> bool {
        self.require_production
    }

    /// Attest a produced block: seal an attestation binding this block's outcome
    /// digest, the enclave measurement, and a freshness nonce.
    ///
    /// Returns `None` for a zero nonce — an attestation that cannot prove
    /// freshness is never produced, so a replayable report cannot originate here.
    #[must_use]
    pub fn attest_block(&self, outcome: &BlockOutcome, nonce: [u8; 32]) -> Option<AttestationReport> {
        if nonce == [0u8; 32] {
            return None;
        }
        let digest = block_outcome_digest(outcome);
        Some(seal(AttestationReport {
            platform: self.platform,
            raw_report: Vec::new(),
            code_measurement: self.code_measurement,
            signer_measurement: self.code_measurement,
            nonce,
            is_production: self.is_production,
            svn: self.min_svn.max(1),
            user_data: digest.as_bytes().to_vec(),
        }))
    }

    /// Build the finality gate for a block at a fixed security level, carrying
    /// this node's production and SVN policy.
    #[must_use]
    pub fn gate_for_block(
        &self,
        outcome: &BlockOutcome,
        required: SecurityLevel,
        total_weight: ValidatorWeight,
    ) -> PouAttestationGate {
        let mut gate = PouAttestationGate::new(
            outcome.block_hash,
            required,
            total_weight,
            block_outcome_digest(outcome),
        )
        .requiring_min_svn(self.min_svn);
        if self.require_production {
            gate = gate.requiring_production();
        }
        gate
    }

    /// Build the finality gate with the security level **derived from the
    /// transaction value by policy** (the Security Level Accelerator).
    ///
    /// Returns the gate and the level the policy demanded, so the node can
    /// surface an escalation rather than applying it silently.
    #[must_use]
    pub fn escalating_gate_for_block(
        &self,
        outcome: &BlockOutcome,
        policy: &SecurityLevelPolicy,
        value_nano: u128,
        total_weight: ValidatorWeight,
    ) -> (PouAttestationGate, SecurityLevel) {
        let (gate, level) = PouAttestationGate::with_escalation(
            policy,
            value_nano,
            outcome.block_hash,
            total_weight,
            block_outcome_digest(outcome),
        );
        let mut gate = gate.requiring_min_svn(self.min_svn);
        if self.require_production {
            gate = gate.requiring_production();
        }
        (gate, level)
    }

    /// The block hash this context would gate — exposed for callers that build
    /// their own collection.
    #[must_use]
    pub fn block_hash_of(outcome: &BlockOutcome) -> BlockHash {
        outcome.block_hash
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aevor_core::primitives::Amount;
    use aevor_core::storage::MerkleRoot;
    use aevor_tee::attestation::AttestationVerifier;

    fn outcome(height: u64, accepted: usize) -> BlockOutcome {
        BlockOutcome {
            height,
            block_hash: Hash256([0x22; 32]),
            accepted,
            rejected: 0,
            bad_signature: 0,
            state_root: MerkleRoot(Hash256([0x33; 32])),
            gas_used: 1_000,
            fee_charged: Amount(0),
            insufficient_funds: 0,
            routed_to_other_shard: 0,
        }
    }

    fn ctx() -> NodeTeeContext {
        NodeTeeContext::from_config(
            &TeeConfig::default(),
            TeePlatform::IntelSgx,
            Hash256([7u8; 32]),
        )
    }

    // --- CAPABILITY: a running node attests the blocks it produces ---

    #[test]
    fn a_node_attests_the_block_it_produced() {
        let c = ctx();
        let att = c.attest_block(&outcome(1, 3), [9u8; 32]).expect("attested");
        assert_eq!(att.platform, TeePlatform::IntelSgx);
        assert_eq!(att.code_measurement, c.measurement());
        assert!(!att.raw_report.is_empty(), "must be sealed");
        assert!(AttestationVerifier::verify(&att).expect("verify"));
    }

    #[test]
    fn the_attestation_binds_this_block_outcome() {
        let c = ctx();
        let o = outcome(1, 3);
        let att = c.attest_block(&o, [9u8; 32]).expect("attested");
        assert_eq!(att.user_data, block_outcome_digest(&o).as_bytes());
    }

    #[test]
    fn config_drives_the_platform_the_node_attests_as() {
        let cfg = TeeConfig { platform_preference: PlatformPreference::Require(TeePlatform::AwsNitro), ..Default::default() };
        let c = NodeTeeContext::from_config(&cfg, TeePlatform::IntelSgx, Hash256([7u8; 32]));
        assert_eq!(
            c.platform(),
            TeePlatform::AwsNitro,
            "Require must pin, not silently downgrade to detected"
        );
    }

    #[test]
    fn config_drives_the_nodes_verification_policy() {
        let mut cfg = TeeConfig::default();
        cfg.attestation.require_production = true;
        cfg.attestation.min_svn = 4;
        let c = NodeTeeContext::from_config(&cfg, TeePlatform::IntelSgx, Hash256([7u8; 32]));
        assert!(c.requires_production());
        assert_eq!(c.min_svn(), 4);
        let g = c.gate_for_block(&outcome(1, 1), SecurityLevel::Minimal, ValidatorWeight::from_u64(100));
        assert!(g.requires_production());
        assert_eq!(g.min_svn(), 4);
    }

    #[test]
    fn the_nodes_gate_accepts_the_nodes_own_attestation() {
        let c = ctx();
        let o = outcome(1, 3);
        let att = c.attest_block(&o, [9u8; 32]).expect("attested");
        let mut g = c.gate_for_block(&o, SecurityLevel::Minimal, ValidatorWeight::from_u64(100));
        let ba = aevor_core::block::BlockAttestation {
            block_hash: o.block_hash,
            validator_id: Hash256([1u8; 32]),
            signature: aevor_core::primitives::Signature::default(),
            tee_attestation: None,
            timestamp: aevor_core::consensus::ConsensusTimestamp::default(),
        };
        assert!(g.submit(ba, ValidatorWeight::from_u64(10), &att).is_accepted());
        assert!(g.meets_required_level());
    }

    #[test]
    fn escalation_applies_at_the_node_level() {
        use aevor_consensus::security_levels::EscalationTrigger;
        let c = ctx();
        let policy = SecurityLevelPolicy {
            base_level: SecurityLevel::Minimal,
            escalation_triggers: vec![EscalationTrigger::on_value(1_000, SecurityLevel::Full)],
            allow_degradation: false,
            degradation_floor: SecurityLevel::Minimal,
        };
        let (_, level) = c.escalating_gate_for_block(
            &outcome(1, 1),
            &policy,
            10_000,
            ValidatorWeight::from_u64(100),
        );
        assert_eq!(level, SecurityLevel::Full, "a high-value block escalates at the node");
    }

    // --- SECURITY / NEGATIVE ---

    #[test]
    fn an_attestation_for_one_block_does_not_verify_against_another() {
        let c = ctx();
        let produced = outcome(1, 3);
        let other = outcome(2, 3); // different height => different digest
        let att = c.attest_block(&produced, [9u8; 32]).expect("attested");

        let mut g = c.gate_for_block(&other, SecurityLevel::Minimal, ValidatorWeight::from_u64(100));
        let ba = aevor_core::block::BlockAttestation {
            block_hash: other.block_hash,
            validator_id: Hash256([1u8; 32]),
            signature: aevor_core::primitives::Signature::default(),
            tee_attestation: None,
            timestamp: aevor_core::consensus::ConsensusTimestamp::default(),
        };
        assert!(
            !g.submit(ba, ValidatorWeight::from_u64(10), &att).is_accepted(),
            "an attestation must not carry across blocks"
        );
        assert!(!g.meets_required_level());
    }

    #[test]
    fn changing_any_outcome_field_changes_the_digest() {
        let base = outcome(1, 3);
        let d = block_outcome_digest(&base);
        let mut changed = base.clone();
        changed.accepted = 4;
        assert_ne!(d, block_outcome_digest(&changed), "accepted must be bound");
        let mut changed = base.clone();
        changed.gas_used = 2_000;
        assert_ne!(d, block_outcome_digest(&changed), "gas must be bound");
        let mut changed = base.clone();
        changed.bad_signature = 1;
        assert_ne!(d, block_outcome_digest(&changed), "dropped-sig count must be bound");
        let mut changed = base;
        changed.state_root = MerkleRoot(Hash256([0x44; 32]));
        assert_ne!(d, block_outcome_digest(&changed), "state root must be bound");
    }

    #[test]
    fn a_node_never_produces_a_replayable_zero_nonce_attestation() {
        let c = ctx();
        assert!(
            c.attest_block(&outcome(1, 1), [0u8; 32]).is_none(),
            "freshness must be enforced at production time"
        );
    }

    #[test]
    fn a_debug_node_is_refused_under_a_production_required_policy() {
        let mut cfg = TeeConfig::default();
        cfg.attestation.require_production = true;
        let c = NodeTeeContext::from_config(&cfg, TeePlatform::IntelSgx, Hash256([7u8; 32]))
            .debug_enclave();
        let o = outcome(1, 1);
        let att = c.attest_block(&o, [9u8; 32]).expect("attested");
        let mut g = c.gate_for_block(&o, SecurityLevel::Minimal, ValidatorWeight::from_u64(100));
        let ba = aevor_core::block::BlockAttestation {
            block_hash: o.block_hash,
            validator_id: Hash256([1u8; 32]),
            signature: aevor_core::primitives::Signature::default(),
            tee_attestation: None,
            timestamp: aevor_core::consensus::ConsensusTimestamp::default(),
        };
        assert!(!g.submit(ba, ValidatorWeight::from_u64(10), &att).is_accepted());
        assert!(!g.meets_required_level(), "a debug node must not finalize under a production policy");
    }

    #[test]
    fn a_forged_attestation_never_finalizes_a_node_block() {
        let c = ctx();
        let o = outcome(1, 1);
        let mut att = c.attest_block(&o, [9u8; 32]).expect("attested");
        att.raw_report = vec![0xFF; 64];
        let mut g = c.gate_for_block(&o, SecurityLevel::Minimal, ValidatorWeight::from_u64(100));
        let ba = aevor_core::block::BlockAttestation {
            block_hash: o.block_hash,
            validator_id: Hash256([1u8; 32]),
            signature: aevor_core::primitives::Signature::default(),
            tee_attestation: None,
            timestamp: aevor_core::consensus::ConsensusTimestamp::default(),
        };
        assert!(!g.submit(ba, ValidatorWeight::from_u64(10), &att).is_accepted());
        assert_eq!(g.verified_weight().as_u64(), 0);
    }
}
