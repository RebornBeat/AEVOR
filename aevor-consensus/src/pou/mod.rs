//! The Proof-of-Uncorruption gate: only **verified** TEE attestation, bound to
//! the outcome actually executed, may contribute weight toward finality.
//!
//! # Why this module exists
//!
//! [`AttestationCollection`](crate::engine::AttestationCollection) accumulates
//! validator weight toward a security level. On its own it accepts *any*
//! attestation handed to it — which is correct as a counting primitive, but it
//! means nothing about whether the attesting validator actually ran the
//! computation inside a genuine enclave.
//!
//! This module is the gate in front of it. A validator's attestation only
//! counts if its hardware report:
//!
//! 1. comes from a **supported platform** and carries a **valid signature**
//!    under that platform's trust root (delegated to the canonical
//!    five-platform [`AttestationVerifier`]);
//! 2. is **fresh** (non-zero nonce), so a report from an earlier round cannot
//!    be replayed into this one;
//! 3. commits to a **non-degenerate measurement** (a zero measurement is never
//!    trusted, even if properly sealed); and
//! 4. **binds the outcome digest of this round** — the report's `user_data`
//!    must equal the digest of the execution result being finalized.
//!
//! Condition 4 is what makes this Proof of *Uncorruption* rather than proof
//! that an enclave exists somewhere: an attestation for a different result, or
//! for a different round, contributes nothing.
//!
//! A validator may also attest only once per round: a duplicate submission from
//! the same validator is rejected rather than double-counted, so weight cannot
//! be inflated by resubmission.
//!
//! # Fails closed
//!
//! Every rejection path denies by default. An attestation that cannot be
//! verified does not merely fail to add weight — it is recorded as rejected and
//! the round does not reach finality on its account.

use aevor_core::block::BlockAttestation;
use aevor_core::consensus::SecurityLevel;
use aevor_core::primitives::{BlockHash, Hash256, ValidatorId, ValidatorWeight};
use aevor_core::tee::{AttestationReport, TeePlatform};
use aevor_tee::attestation::AttestationVerifier;

use crate::engine::AttestationCollection;
use crate::security_levels::SecurityLevelPolicy;

/// Why an attestation was refused admission to the finality weight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PouRejection {
    /// The platform is unsupported or the report's signature did not verify.
    UnverifiedReport,
    /// The report carries no freshness nonce (replayable).
    StaleReport,
    /// The report commits to a degenerate (zero) code measurement.
    DegenerateMeasurement,
    /// The report does not bind the outcome digest of this round.
    OutcomeMismatch,
    /// A production enclave was required and this report is from a debug enclave.
    DebugEnclave,
    /// The enclave's security version number is below the configured minimum
    /// (an outdated, potentially vulnerable enclave).
    SvnBelowMinimum,
    /// The report comes from a platform this round does not permit — either the
    /// operator restricted attestation to a specific set of platforms, or a
    /// platform family has been excluded after a disclosure.
    PlatformNotPermitted,
    /// This validator already attested in this round.
    DuplicateValidator,
    /// The attestation is for a different block than this collection.
    WrongBlock,
}

/// Outcome of submitting an attestation to the gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PouAdmission {
    /// Verified and counted toward finality weight.
    Accepted,
    /// Refused, with the reason. No weight was added.
    Rejected(PouRejection),
}

impl PouAdmission {
    /// Returns `true` if the attestation was counted.
    #[must_use]
    pub fn is_accepted(&self) -> bool {
        matches!(self, Self::Accepted)
    }
}

/// Gates attestation weight on verified, outcome-bound TEE attestation.
///
/// Construct one per block being finalized, submit each validator's attestation
/// together with its hardware report, and consult
/// [`meets_required_level`](Self::meets_required_level) to decide finality.
pub struct PouAttestationGate {
    collection: AttestationCollection,
    outcome_digest: Hash256,
    require_production: bool,
    min_svn: u32,
    /// Platforms permitted to contribute weight. Empty means "no restriction" —
    /// an explicit list is a *narrowing*, never a silent widening.
    required_platforms: Vec<TeePlatform>,
    attested_validators: Vec<ValidatorId>,
    rejections: Vec<(ValidatorId, PouRejection)>,
}

impl PouAttestationGate {
    /// Create a gate for a block whose execution produced `outcome_digest`.
    ///
    /// `outcome_digest` is the value the executing enclave bound into its
    /// attestation (see `aevor_execution::enclave::outcome_digest`).
    #[must_use]
    pub fn new(
        block_hash: BlockHash,
        required_security_level: SecurityLevel,
        total_weight: ValidatorWeight,
        outcome_digest: Hash256,
    ) -> Self {
        Self {
            collection: AttestationCollection::new(
                block_hash,
                required_security_level,
                total_weight,
            ),
            outcome_digest,
            require_production: false,
            min_svn: 0,
            required_platforms: Vec::new(),
            attested_validators: Vec::new(),
            rejections: Vec::new(),
        }
    }

    /// Require production (non-debug) enclaves for this round.
    #[must_use]
    pub fn requiring_production(mut self) -> Self {
        self.require_production = true;
        self
    }

    /// Create a gate whose required security level is **derived from the
    /// transaction value by policy**, not chosen by the submitter.
    ///
    /// This is the Security Level Accelerator applied at the admission point:
    /// the policy's escalation triggers are evaluated against `value_nano`, and
    /// the highest triggered level becomes the level finality must reach. A
    /// submitter cannot request a weaker level for a high-value operation,
    /// because the level is never taken from the request — it is computed here.
    ///
    /// Returns the gate together with the level the policy demanded, so the
    /// caller can surface the escalation rather than silently applying it.
    #[must_use]
    pub fn with_escalation(
        policy: &SecurityLevelPolicy,
        value_nano: u128,
        block_hash: BlockHash,
        total_weight: ValidatorWeight,
        outcome_digest: Hash256,
    ) -> (Self, SecurityLevel) {
        let required = policy.effective_level_for_value(value_nano);
        (
            Self::new(block_hash, required, total_weight, outcome_digest),
            required,
        )
    }

    /// The security level this gate requires before finality.
    #[must_use]
    pub fn required_security_level(&self) -> SecurityLevel {
        self.collection.required_security_level
    }

    /// Require a minimum enclave security version number (SVN).
    ///
    /// Reports from enclaves below this SVN are refused, which is how a known
    /// vulnerable enclave version is excluded from consensus after a platform
    /// advisory.
    #[must_use]
    pub fn requiring_min_svn(mut self, min_svn: u32) -> Self {
        self.min_svn = min_svn;
        self
    }

    /// Restrict which TEE platforms may contribute finality weight.
    ///
    /// An empty list (the default) means no restriction. A non-empty list is a
    /// **narrowing**: only reports from a listed platform are admitted. This is
    /// how an operator demands attestation from a specific hardware family, and
    /// how a platform family is excluded wholesale after a disclosure — without
    /// waiting for every affected enclave version to be individually blocked by
    /// SVN.
    #[must_use]
    pub fn requiring_platforms(mut self, platforms: Vec<TeePlatform>) -> Self {
        self.required_platforms = platforms;
        self
    }

    /// The platforms permitted to contribute weight (empty = unrestricted).
    #[must_use]
    pub fn required_platforms(&self) -> &[TeePlatform] {
        &self.required_platforms
    }

    /// Build a gate whose policy comes from the node's TEE configuration.
    ///
    /// This is how an operator's `TeeConfig` actually governs consensus: the
    /// attestation section's `require_production` and `min_svn` become
    /// enforced admission conditions rather than inert settings.
    #[must_use]
    pub fn from_config(
        config: &aevor_config::tee::TeeConfig,
        block_hash: BlockHash,
        required_security_level: SecurityLevel,
        total_weight: ValidatorWeight,
        outcome_digest: Hash256,
    ) -> Self {
        let mut gate = Self::new(block_hash, required_security_level, total_weight, outcome_digest);
        gate.require_production = config.attestation.require_production;
        gate.min_svn = config.attestation.min_svn;
        gate
    }

    /// The minimum enclave SVN this gate admits.
    #[must_use]
    pub fn min_svn(&self) -> u32 {
        self.min_svn
    }

    /// Whether this gate requires production enclaves.
    #[must_use]
    pub fn requires_production(&self) -> bool {
        self.require_production
    }

    /// Submit a validator's attestation together with its hardware report.
    ///
    /// Weight is added **only** if every verification condition holds. The
    /// return value states whether it counted and, if not, precisely why.
    pub fn submit(
        &mut self,
        attestation: BlockAttestation,
        weight: ValidatorWeight,
        report: &AttestationReport,
    ) -> PouAdmission {
        let validator = attestation.validator_id;

        if attestation.block_hash != self.collection.block_hash {
            return self.reject(validator, PouRejection::WrongBlock);
        }
        if self.attested_validators.contains(&validator) {
            return self.reject(validator, PouRejection::DuplicateValidator);
        }
        if self.require_production && !report.is_production {
            return self.reject(validator, PouRejection::DebugEnclave);
        }
        if !self.required_platforms.is_empty()
            && !self.required_platforms.contains(&report.platform)
        {
            return self.reject(validator, PouRejection::PlatformNotPermitted);
        }
        if report.svn < self.min_svn {
            return self.reject(validator, PouRejection::SvnBelowMinimum);
        }
        if report.nonce == [0u8; 32] {
            return self.reject(validator, PouRejection::StaleReport);
        }
        if report.code_measurement.is_zero() {
            return self.reject(validator, PouRejection::DegenerateMeasurement);
        }
        if report.user_data.as_slice() != self.outcome_digest.as_bytes() {
            return self.reject(validator, PouRejection::OutcomeMismatch);
        }
        match AttestationVerifier::verify(report) {
            Ok(true) => {}
            _ => return self.reject(validator, PouRejection::UnverifiedReport),
        }

        self.attested_validators.push(validator);
        self.collection.add(attestation, weight);
        PouAdmission::Accepted
    }

    fn reject(&mut self, validator: ValidatorId, reason: PouRejection) -> PouAdmission {
        self.rejections.push((validator, reason));
        PouAdmission::Rejected(reason)
    }

    /// Whether verified attestation weight has reached the required level.
    ///
    /// This is the finality decision: it is `true` only when enough *verified*
    /// weight has been admitted.
    #[must_use]
    pub fn meets_required_level(&self) -> bool {
        self.collection.meets_required_level()
    }

    /// Fraction of total weight that has been admitted (verified only).
    #[must_use]
    pub fn participation_fraction(&self) -> f64 {
        self.collection.participation_fraction()
    }

    /// Weight admitted so far (verified only).
    #[must_use]
    pub fn verified_weight(&self) -> ValidatorWeight {
        self.collection.current_weight
    }

    /// Number of attestations admitted.
    #[must_use]
    pub fn accepted_count(&self) -> usize {
        self.attested_validators.len()
    }

    /// Number of attestations refused.
    #[must_use]
    pub fn rejected_count(&self) -> usize {
        self.rejections.len()
    }

    /// The recorded rejections, for diagnostics and slashing evidence.
    #[must_use]
    pub fn rejections(&self) -> &[(ValidatorId, PouRejection)] {
        &self.rejections
    }

    /// The underlying collection (for building a finality proof).
    #[must_use]
    pub fn collection(&self) -> &AttestationCollection {
        &self.collection
    }

    /// The outcome digest this round's attestations must bind.
    #[must_use]
    pub fn outcome_digest(&self) -> Hash256 {
        self.outcome_digest
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aevor_core::consensus::ConsensusTimestamp;
    use aevor_core::primitives::Signature;
    use aevor_core::tee::TeePlatform;
    use aevor_tee::attestation::seal;

    fn digest() -> Hash256 {
        Hash256([0x11; 32])
    }

    fn block() -> BlockHash {
        Hash256([0x22; 32])
    }

    fn vid(n: u8) -> ValidatorId {
        Hash256([n; 32])
    }

    fn attestation(v: u8) -> BlockAttestation {
        BlockAttestation {
            block_hash: block(),
            validator_id: vid(v),
            signature: Signature::default(),
            tee_attestation: None,
            timestamp: ConsensusTimestamp::default(),
        }
    }

    fn report_for(d: Hash256) -> AttestationReport {
        seal(AttestationReport {
            platform: TeePlatform::IntelSgx,
            raw_report: Vec::new(),
            code_measurement: Hash256([7u8; 32]),
            signer_measurement: Hash256([7u8; 32]),
            nonce: [9u8; 32],
            is_production: true,
            svn: 1,
            user_data: d.as_bytes().to_vec(),
        })
    }

    fn gate() -> PouAttestationGate {
        PouAttestationGate::new(
            block(),
            SecurityLevel::Minimal,
            ValidatorWeight::from_u64(100),
            digest(),
        )
    }

    // --- CAPABILITY ---

    #[test]
    fn a_verified_outcome_bound_attestation_is_counted() {
        let mut g = gate();
        let a = g.submit(attestation(1), ValidatorWeight::from_u64(10), &report_for(digest()));
        assert_eq!(a, PouAdmission::Accepted);
        assert_eq!(g.accepted_count(), 1);
        assert_eq!(g.verified_weight().as_u64(), 10);
    }

    #[test]
    fn enough_verified_weight_reaches_the_required_level() {
        let mut g = gate();
        assert!(!g.meets_required_level(), "no attestation yet");
        g.submit(attestation(1), ValidatorWeight::from_u64(10), &report_for(digest()));
        assert!(g.meets_required_level(), "10/100 clears the Minimal threshold");
    }

    #[test]
    fn weight_accumulates_across_distinct_validators() {
        let mut g = gate();
        for v in 1..=3u8 {
            assert!(g
                .submit(attestation(v), ValidatorWeight::from_u64(10), &report_for(digest()))
                .is_accepted());
        }
        assert_eq!(g.verified_weight().as_u64(), 30);
        assert_eq!(g.accepted_count(), 3);
    }

    #[test]
    fn all_five_platforms_can_contribute_weight() {
        for (i, platform) in [
            TeePlatform::IntelSgx,
            TeePlatform::AmdSev,
            TeePlatform::ArmTrustZone,
            TeePlatform::RiscvKeystone,
            TeePlatform::AwsNitro,
        ]
        .into_iter()
        .enumerate()
        {
            let mut g = gate();
            let mut r = report_for(digest());
            r.platform = platform;
            let r = seal(r);
            assert!(
                g.submit(attestation(i as u8 + 1), ValidatorWeight::from_u64(10), &r)
                    .is_accepted(),
                "{platform:?} must be able to contribute finality weight"
            );
        }
    }

    // --- SECURITY / NEGATIVE: no finality without verified, bound attestation ---

    #[test]
    fn an_attestation_for_a_different_outcome_adds_no_weight() {
        let mut g = gate();
        let other = Hash256([0xAB; 32]);
        let a = g.submit(attestation(1), ValidatorWeight::from_u64(10), &report_for(other));
        assert_eq!(a, PouAdmission::Rejected(PouRejection::OutcomeMismatch));
        assert_eq!(g.verified_weight().as_u64(), 0);
        assert!(!g.meets_required_level());
    }

    #[test]
    fn a_forged_report_adds_no_weight() {
        let mut g = gate();
        let mut r = report_for(digest());
        r.raw_report = vec![0xFF; 64];
        let a = g.submit(attestation(1), ValidatorWeight::from_u64(10), &r);
        assert_eq!(a, PouAdmission::Rejected(PouRejection::UnverifiedReport));
        assert_eq!(g.verified_weight().as_u64(), 0);
    }

    #[test]
    fn an_unsealed_report_adds_no_weight() {
        let mut g = gate();
        let mut r = report_for(digest());
        r.raw_report.clear();
        assert_eq!(
            g.submit(attestation(1), ValidatorWeight::from_u64(10), &r),
            PouAdmission::Rejected(PouRejection::UnverifiedReport)
        );
    }

    #[test]
    fn a_stale_report_adds_no_weight() {
        let mut g = gate();
        let mut r = report_for(digest());
        r.nonce = [0u8; 32];
        assert_eq!(
            g.submit(attestation(1), ValidatorWeight::from_u64(10), &r),
            PouAdmission::Rejected(PouRejection::StaleReport)
        );
    }

    #[test]
    fn a_degenerate_measurement_adds_no_weight_even_if_sealed() {
        let mut g = gate();
        let mut r = report_for(digest());
        r.code_measurement = Hash256::ZERO;
        let r = seal(r);
        assert_eq!(
            g.submit(attestation(1), ValidatorWeight::from_u64(10), &r),
            PouAdmission::Rejected(PouRejection::DegenerateMeasurement)
        );
    }

    #[test]
    fn a_validator_cannot_inflate_weight_by_resubmitting() {
        let mut g = gate();
        assert!(g
            .submit(attestation(1), ValidatorWeight::from_u64(10), &report_for(digest()))
            .is_accepted());
        let second = g.submit(attestation(1), ValidatorWeight::from_u64(10), &report_for(digest()));
        assert_eq!(second, PouAdmission::Rejected(PouRejection::DuplicateValidator));
        assert_eq!(g.verified_weight().as_u64(), 10, "weight must not double-count");
    }

    #[test]
    fn an_attestation_for_another_block_adds_no_weight() {
        let mut g = gate();
        let mut a = attestation(1);
        a.block_hash = Hash256([0x99; 32]);
        assert_eq!(
            g.submit(a, ValidatorWeight::from_u64(10), &report_for(digest())),
            PouAdmission::Rejected(PouRejection::WrongBlock)
        );
    }

    #[test]
    fn a_debug_enclave_adds_no_weight_when_production_is_required() {
        let mut g = gate().requiring_production();
        let mut r = report_for(digest());
        r.is_production = false;
        let r = seal(r);
        assert_eq!(
            g.submit(attestation(1), ValidatorWeight::from_u64(10), &r),
            PouAdmission::Rejected(PouRejection::DebugEnclave)
        );
        assert!(!g.meets_required_level());
    }

    #[test]
    fn a_round_of_only_unverifiable_attestations_never_finalizes() {
        let mut g = gate();
        for v in 1..=5u8 {
            let mut r = report_for(digest());
            r.raw_report = vec![0xFF; 64];
            g.submit(attestation(v), ValidatorWeight::from_u64(20), &r);
        }
        assert_eq!(g.verified_weight().as_u64(), 0);
        assert_eq!(g.rejected_count(), 5);
        assert!(
            !g.meets_required_level(),
            "finality must not be reachable on unverified attestation"
        );
    }

    #[test]
    fn rejections_name_the_offending_validator_for_evidence() {
        let mut g = gate();
        let mut r = report_for(digest());
        r.raw_report = vec![0xFF; 64];
        g.submit(attestation(3), ValidatorWeight::from_u64(10), &r);
        assert_eq!(g.rejections().len(), 1);
        assert_eq!(g.rejections()[0].0, vid(3));
        assert_eq!(g.rejections()[0].1, PouRejection::UnverifiedReport);
    }

    // --- CONFIG-DRIVEN POLICY (interconnection #5): TeeConfig governs admission ---

    #[test]
    fn config_policy_is_applied_to_the_gate() {
        let mut cfg = aevor_config::tee::TeeConfig::default();
        cfg.attestation.require_production = true;
        cfg.attestation.min_svn = 5;
        let g = PouAttestationGate::from_config(
            &cfg,
            block(),
            SecurityLevel::Minimal,
            ValidatorWeight::from_u64(100),
            digest(),
        );
        assert!(g.requires_production(), "config must drive the production policy");
        assert_eq!(g.min_svn(), 5, "config must drive the minimum SVN");
    }

    #[test]
    fn an_enclave_below_the_configured_min_svn_adds_no_weight() {
        let mut cfg = aevor_config::tee::TeeConfig::default();
        cfg.attestation.min_svn = 5;
        let mut g = PouAttestationGate::from_config(
            &cfg,
            block(),
            SecurityLevel::Minimal,
            ValidatorWeight::from_u64(100),
            digest(),
        );
        let mut r = report_for(digest());
        r.svn = 4; // one below the configured floor
        let r = seal(r);
        assert_eq!(
            g.submit(attestation(1), ValidatorWeight::from_u64(10), &r),
            PouAdmission::Rejected(PouRejection::SvnBelowMinimum),
            "an outdated enclave must be excluded from consensus"
        );
        assert_eq!(g.verified_weight().as_u64(), 0);
        assert!(!g.meets_required_level());
    }

    #[test]
    fn an_enclave_at_or_above_the_min_svn_is_admitted() {
        let mut g = gate().requiring_min_svn(5);
        let mut r = report_for(digest());
        r.svn = 5;
        let r = seal(r);
        assert!(g.submit(attestation(1), ValidatorWeight::from_u64(10), &r).is_accepted());
        let mut r2 = report_for(digest());
        r2.svn = 9;
        let r2 = seal(r2);
        assert!(g.submit(attestation(2), ValidatorWeight::from_u64(10), &r2).is_accepted());
        assert_eq!(g.verified_weight().as_u64(), 20);
    }

    #[test]
    fn a_revoked_enclave_version_can_be_excluded_by_raising_min_svn() {
        // The operational response to a platform advisory: raise the floor and
        // the vulnerable version stops contributing to finality.
        let mut r = report_for(digest());
        r.svn = 3;
        let r = seal(r);

        let mut permissive = gate();
        assert!(permissive.submit(attestation(1), ValidatorWeight::from_u64(10), &r).is_accepted());

        let mut hardened = gate().requiring_min_svn(4);
        assert_eq!(
            hardened.submit(attestation(1), ValidatorWeight::from_u64(10), &r),
            PouAdmission::Rejected(PouRejection::SvnBelowMinimum)
        );
    }

    #[test]
    fn the_default_config_does_not_silently_impose_a_floor() {
        let cfg = aevor_config::tee::TeeConfig::default();
        let g = PouAttestationGate::from_config(
            &cfg,
            block(),
            SecurityLevel::Minimal,
            ValidatorWeight::from_u64(100),
            digest(),
        );
        assert_eq!(g.min_svn(), cfg.attestation.min_svn);
        assert_eq!(g.requires_production(), cfg.attestation.require_production);
    }

    // --- SECURITY-LEVEL ESCALATION IS ENFORCED, NOT REQUESTED (accelerator wiring) ---

    fn escalating_policy() -> SecurityLevelPolicy {
        use crate::security_levels::EscalationTrigger;
        SecurityLevelPolicy {
            base_level: SecurityLevel::Minimal,
            escalation_triggers: vec![EscalationTrigger::on_value(1_000, SecurityLevel::Full)],
            allow_degradation: false,
            degradation_floor: SecurityLevel::Minimal,
        }
    }

    #[test]
    fn a_low_value_transaction_uses_the_base_level() {
        let (g, level) = PouAttestationGate::with_escalation(
            &escalating_policy(),
            10, // below the trigger
            block(),
            ValidatorWeight::from_u64(100),
            digest(),
        );
        assert_eq!(level, SecurityLevel::Minimal);
        assert_eq!(g.required_security_level(), SecurityLevel::Minimal);
    }

    #[test]
    fn a_high_value_transaction_is_escalated_by_policy() {
        let (g, level) = PouAttestationGate::with_escalation(
            &escalating_policy(),
            10_000, // above the trigger
            block(),
            ValidatorWeight::from_u64(100),
            digest(),
        );
        assert_eq!(level, SecurityLevel::Full, "policy must escalate on value");
        assert_eq!(g.required_security_level(), SecurityLevel::Full);
    }

    #[test]
    fn escalation_cannot_be_suppressed_by_the_submitter() {
        // The submitter has no input to the level at all: it is computed from
        // the policy and the value. A high-value operation therefore cannot be
        // admitted at the weak level even if that is what the caller wanted.
        let policy = escalating_policy();
        let (mut escalated, level) = PouAttestationGate::with_escalation(
            &policy,
            10_000,
            block(),
            ValidatorWeight::from_u64(100),
            digest(),
        );
        assert_eq!(level, SecurityLevel::Full);

        // Weight that WOULD have satisfied Minimal does not satisfy Full.
        escalated.submit(attestation(1), ValidatorWeight::from_u64(10), &report_for(digest()));
        assert!(
            !escalated.meets_required_level(),
            "a high-value tx must not finalize on Minimal-sized weight"
        );

        // The same weight at the un-escalated level would have been enough —
        // proving the escalation is what raised the bar.
        let (mut base, _) = PouAttestationGate::with_escalation(
            &policy,
            10,
            block(),
            ValidatorWeight::from_u64(100),
            digest(),
        );
        base.submit(attestation(1), ValidatorWeight::from_u64(10), &report_for(digest()));
        assert!(base.meets_required_level());
    }

    #[test]
    fn an_escalated_round_finalizes_once_the_higher_weight_is_verified() {
        let (mut g, _) = PouAttestationGate::with_escalation(
            &escalating_policy(),
            10_000,
            block(),
            ValidatorWeight::from_u64(100),
            digest(),
        );
        for v in 1..=8u8 {
            g.submit(attestation(v), ValidatorWeight::from_u64(10), &report_for(digest()));
        }
        assert!(g.meets_required_level(), "80/100 meets Full");
    }

    #[test]
    fn escalation_still_requires_verified_attestation() {
        // Escalation raises the bar; it does not change what counts as weight.
        let (mut g, _) = PouAttestationGate::with_escalation(
            &escalating_policy(),
            10_000,
            block(),
            ValidatorWeight::from_u64(100),
            digest(),
        );
        for v in 1..=8u8 {
            let mut r = report_for(digest());
            r.raw_report = vec![0xFF; 64]; // forged
            g.submit(attestation(v), ValidatorWeight::from_u64(10), &r);
        }
        assert_eq!(g.verified_weight().as_u64(), 0);
        assert!(!g.meets_required_level());
    }

    // --- PLATFORM RESTRICTION (merged from aevor-vm::tee_integration's
    //     AttestationIntegration.required_platforms — a policy the gate lacked) ---

    fn report_from(platform: TeePlatform, d: Hash256) -> AttestationReport {
        let mut r = report_for(d);
        r.platform = platform;
        seal(r)
    }

    #[test]
    fn an_unrestricted_gate_admits_any_platform() {
        for p in [
            TeePlatform::IntelSgx,
            TeePlatform::AmdSev,
            TeePlatform::ArmTrustZone,
            TeePlatform::RiscvKeystone,
            TeePlatform::AwsNitro,
        ] {
            let mut g = gate();
            assert!(g.required_platforms().is_empty(), "default is unrestricted");
            assert!(g
                .submit(attestation(1), ValidatorWeight::from_u64(10), &report_from(p, digest()))
                .is_accepted());
        }
    }

    #[test]
    fn a_restricted_gate_admits_a_permitted_platform() {
        let mut g = gate().requiring_platforms(vec![TeePlatform::AwsNitro]);
        assert!(g
            .submit(
                attestation(1),
                ValidatorWeight::from_u64(10),
                &report_from(TeePlatform::AwsNitro, digest())
            )
            .is_accepted());
        assert!(g.meets_required_level());
    }

    #[test]
    fn a_platform_outside_the_permitted_set_adds_no_weight() {
        let mut g = gate().requiring_platforms(vec![TeePlatform::AwsNitro]);
        assert_eq!(
            g.submit(
                attestation(1),
                ValidatorWeight::from_u64(10),
                &report_from(TeePlatform::IntelSgx, digest())
            ),
            PouAdmission::Rejected(PouRejection::PlatformNotPermitted)
        );
        assert_eq!(g.verified_weight().as_u64(), 0);
        assert!(!g.meets_required_level());
    }

    #[test]
    fn a_platform_family_can_be_excluded_wholesale_after_a_disclosure() {
        // The operational response to a platform-wide disclosure: permit
        // everything except the affected family. Every enclave of that family is
        // excluded at once, without waiting to block each version by SVN.
        let permitted = vec![
            TeePlatform::AmdSev,
            TeePlatform::ArmTrustZone,
            TeePlatform::RiscvKeystone,
            TeePlatform::AwsNitro,
        ];
        let mut g = gate().requiring_platforms(permitted);
        assert_eq!(
            g.submit(
                attestation(1),
                ValidatorWeight::from_u64(10),
                &report_from(TeePlatform::IntelSgx, digest())
            ),
            PouAdmission::Rejected(PouRejection::PlatformNotPermitted),
            "the excluded family must contribute nothing"
        );
        // ...while the others still finalize normally.
        assert!(g
            .submit(
                attestation(2),
                ValidatorWeight::from_u64(10),
                &report_from(TeePlatform::AmdSev, digest())
            )
            .is_accepted());
        assert!(g.meets_required_level());
    }

    #[test]
    fn a_round_of_only_disallowed_platforms_never_finalizes() {
        let mut g = gate().requiring_platforms(vec![TeePlatform::AwsNitro]);
        for v in 1..=5u8 {
            g.submit(
                attestation(v),
                ValidatorWeight::from_u64(20),
                &report_from(TeePlatform::IntelSgx, digest()),
            );
        }
        assert_eq!(g.verified_weight().as_u64(), 0);
        assert_eq!(g.rejected_count(), 5);
        assert!(!g.meets_required_level());
    }

    #[test]
    fn platform_restriction_does_not_weaken_the_other_conditions() {
        // A permitted platform still has to pass everything else.
        let mut g = gate().requiring_platforms(vec![TeePlatform::AwsNitro]);
        let mut r = report_from(TeePlatform::AwsNitro, digest());
        r.raw_report = vec![0xFF; 64]; // forged
        assert_eq!(
            g.submit(attestation(1), ValidatorWeight::from_u64(10), &r),
            PouAdmission::Rejected(PouRejection::UnverifiedReport)
        );
    }

    #[test]
    fn a_higher_security_level_requires_more_verified_weight() {
        let mut g = PouAttestationGate::new(
            block(),
            SecurityLevel::Full,
            ValidatorWeight::from_u64(100),
            digest(),
        );
        g.submit(attestation(1), ValidatorWeight::from_u64(10), &report_for(digest()));
        assert!(!g.meets_required_level(), "10/100 does not meet Full");
        for v in 2..=8u8 {
            g.submit(attestation(v), ValidatorWeight::from_u64(10), &report_for(digest()));
        }
        assert!(g.meets_required_level(), "80/100 meets Full");
    }
}
