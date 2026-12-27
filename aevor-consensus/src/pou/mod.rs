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
