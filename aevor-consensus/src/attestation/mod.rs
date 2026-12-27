//! Consensus-layer attestation: collection, verification, cross-platform composition.

use serde::{Deserialize, Serialize};
pub use aevor_core::consensus::{
    AttestationEvidence, ExecutionAttestation, TeeAttestationPlatform,
    MathematicalCertainty,
};

/// A set of attestations from multiple TEE platforms for one execution.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CrossPlatformAttestationSet {
    pub primary: AttestationEvidence,
    pub secondary: Vec<AttestationEvidence>,
    pub agreed_hash: aevor_core::primitives::Hash256,
}

impl CrossPlatformAttestationSet {
    pub fn is_consistent(&self) -> bool {
        self.secondary.iter().all(|s| s.code_measurement == self.primary.code_measurement)
    }
}

/// Proof of mathematical certainty from `PoU` consensus.
pub type MathematicalCertaintyProof = MathematicalCertainty;

/// Seal attestation evidence for submission. Delegates to the shared primitive
/// in `aevor_crypto::attestation` so the consensus layer and the client (and the
/// TEE layer's key) never diverge.
#[must_use]
pub fn seal(evidence: AttestationEvidence) -> AttestationEvidence {
    aevor_crypto::attestation::seal_evidence(evidence)
}

/// Verifies attestation evidence from any TEE platform.
///
/// **Infrastructure vs Policy separation:** `verify` checks *cryptographic*
/// validity — a valid attestation-key signature over the canonical body and a
/// non-degenerate code measurement (shared with the client via
/// `aevor_crypto::attestation`). Whether `is_production` is required is an
/// **application-layer policy** enforced by the caller via `verify_with_policy`.
pub struct AttestationVerifier;

impl AttestationVerifier {
    /// Verify attestation evidence cryptographically (shared implementation);
    /// production vs simulation enforcement is left to `verify_with_policy`.
    ///
    /// # Errors
    /// Returns an error if a future verification step fails; the simulation path
    /// reports validity via the `bool`.
    pub fn verify(evidence: &AttestationEvidence) -> crate::ConsensusResult<bool> {
        Ok(aevor_crypto::attestation::verify_evidence(evidence))
    }

    /// Verify evidence and enforce the `require_production` policy.
    ///
    /// This is a convenience wrapper for consensus configurations that require
    /// production-mode attestations (e.g. mainnet). Devnet and testnet deployments
    /// should call `verify` and handle the production flag themselves.
    ///
    /// # Errors
    /// Returns an error if the underlying structural verification step fails
    /// (delegates to `verify`).
    pub fn verify_with_policy(
        evidence: &AttestationEvidence,
        require_production: bool,
    ) -> crate::ConsensusResult<bool> {
        let structurally_valid = Self::verify(evidence)?;
        if !structurally_valid { return Ok(false); }
        if require_production && !evidence.is_production { return Ok(false); }
        Ok(true)
    }
}

/// Accumulates attestation evidence from multiple validators.
pub struct AttestationCollector {
    target_hash: aevor_core::primitives::Hash256,
    collected: Vec<AttestationEvidence>,
    required_count: usize,
}

impl AttestationCollector {
    pub fn new(target_hash: aevor_core::primitives::Hash256, required_count: usize) -> Self {
        Self { target_hash, collected: Vec::new(), required_count }
    }

    /// The block hash this collector is gathering attestations for.
    pub fn target_hash(&self) -> &aevor_core::primitives::Hash256 { &self.target_hash }

    pub fn add(&mut self, evidence: AttestationEvidence) {
        self.collected.push(evidence);
    }

    pub fn is_complete(&self) -> bool {
        self.collected.len() >= self.required_count
    }

    pub fn count(&self) -> usize { self.collected.len() }

    /// Returns attestations that match the target hash.
    pub fn matching_attestations(&self) -> Vec<&AttestationEvidence> {
        self.collected.iter()
            .filter(|e| e.code_measurement == self.target_hash)
            .collect()
    }
}
