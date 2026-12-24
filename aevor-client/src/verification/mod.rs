//! Response verification: Merkle proofs and attestation checks.

use serde::{Deserialize, Serialize};
use aevor_core::storage::MerkleProof;
use crate::ClientResult;

/// A response that has been (or needs to be) cryptographically verified.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VerifiedResponse<T: Serialize + Clone> {
    /// The response payload.
    pub data: T,
    /// Merkle proof linking this data to a trusted state root (if available).
    pub proof: Option<MerkleProof>,
    /// Whether `proof` was checked and passed.
    pub verified: bool,
}

impl<T: Serialize + Clone> VerifiedResponse<T> {
    /// Wrap data that has already been verified.
    pub fn verified(data: T, proof: MerkleProof) -> Self {
        Self { data, proof: Some(proof), verified: true }
    }

    /// Wrap data without proof (trusted endpoint, e.g. local node).
    pub fn trusted(data: T) -> Self {
        Self { data, proof: None, verified: false }
    }

    /// Returns `true` if the response is backed by a valid Merkle proof.
    pub fn is_verified(&self) -> bool { self.verified }
}

/// Verifies Merkle proofs against a trusted state root.
pub struct MerkleVerifier;

impl MerkleVerifier {
    /// Whether the proof agrees with the root it names itself. That says
    /// nothing about the network: see [`Self::verify_against`].
    pub fn verify(proof: &MerkleProof) -> bool { proof.verify() }

    /// Whether `key` holds `value`, or nothing, under a root the caller trusts.
    pub fn verify_against(
        proof: &MerkleProof,
        trusted_root: &aevor_core::primitives::Hash256,
        area: aevor_core::storage::StateArea,
        key: &aevor_core::storage::StorageKey,
        value: Option<&[u8]>,
    ) -> bool {
        proof.verify_against(trusted_root, area, key, value)
    }
}

/// Verifies TEE attestation reports in API responses.
pub struct AttestationVerifier;

/// Type alias exported in the prelude.
pub type ClientAttestationVerifier = AttestationVerifier;

impl AttestationVerifier {
    /// Verify that an attestation report is genuine.
    ///
    /// Real verification: the attestation evidence must carry a valid seal (the
    /// same cryptographic check a validator performs, shared via
    /// `aevor_crypto::attestation`), and the execution must reference a non-zero
    /// input. Production hardware cert-chain verification is the feature-gated
    /// extension; the production-vs-simulation acceptance policy is a consensus
    /// concern, not the client's.
    #[must_use]
    pub fn verify(attestation: &aevor_core::consensus::ExecutionAttestation) -> bool {
        aevor_crypto::attestation::verify_evidence(&attestation.evidence)
            && !attestation.input_hash.is_zero()
    }
}

/// Verifies complete API responses including optional Merkle proofs.
pub struct ResponseVerifier;

impl ResponseVerifier {
    /// Verify a response that includes an optional Merkle proof.
    ///
    /// With a trusted root and a proof, checks that `key` holds `data` there.
    /// Otherwise the response is returned as unverified.
    ///
    /// # Errors
    /// Returns an error if the data cannot be serialized for leaf hash computation.
    pub fn verify<T: Serialize + Clone + serde::de::DeserializeOwned>(
        key: &aevor_core::storage::StorageKey,
        data: T,
        proof: Option<MerkleProof>,
        root: Option<&aevor_core::primitives::Hash256>,
    ) -> ClientResult<VerifiedResponse<T>> {
        match (proof, root) {
            (Some(p), Some(r)) => {
                let leaf_bytes = bincode::serialize(&data)
                    .map_err(|e| crate::ClientError::InvalidResponse { reason: e.to_string() })?;
                let verified = p.verify_against(r, aevor_core::storage::StateArea::Objects, key, Some(&leaf_bytes));
                Ok(VerifiedResponse { data, proof: Some(p), verified })
            }
            (Some(p), None) => {
                Ok(VerifiedResponse { data, proof: Some(p), verified: false })
            }
            _ => Ok(VerifiedResponse::trusted(data)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aevor_core::primitives::{Hash256, Signature};
    use aevor_core::storage::{MerkleProof, MerkleRoot, StorageKey, StorageValue};
    use aevor_core::consensus::{
        AttestationEvidence, ExecutionAttestation, TeeAttestationPlatform,
    };

    fn empty_proof() -> MerkleProof {
        MerkleProof {
            key: StorageKey(vec![1]),
            value: StorageValue(vec![]),
            siblings: vec![],
            root: MerkleRoot::EMPTY,
            is_inclusion: false,
            instead: None,
            area: aevor_core::storage::StateArea::Objects,
            other_area: Hash256::ZERO,
        }
    }

    fn make_attestation(empty_report: bool) -> ExecutionAttestation {
        let evidence = if empty_report {
            // Invalid: empty quote, zero measurement.
            AttestationEvidence {
                platform: TeeAttestationPlatform::IntelSgx,
                raw_report: vec![],
                code_measurement: Hash256::ZERO,
                nonce: [0u8; 32],
                is_production: false,
                svn: 0,
            }
        } else {
            // Valid: a properly sealed evidence with a real measurement.
            aevor_crypto::attestation::seal_evidence(AttestationEvidence {
                platform: TeeAttestationPlatform::IntelSgx,
                raw_report: vec![],
                code_measurement: Hash256([7u8; 32]),
                nonce: [1u8; 32],
                is_production: false,
                svn: 0,
            })
        };
        ExecutionAttestation {
            evidence,
            input_hash: if empty_report { Hash256::ZERO } else { Hash256([1u8; 32]) },
            output_hash: Hash256::ZERO,
            transaction_hash: Hash256::ZERO,
            validator_id: Hash256::ZERO,
            validator_signature: Signature([0u8; 64]),
        }
    }

    #[test]
    fn verified_response_is_verified() {
        let resp = VerifiedResponse::verified(42u32, empty_proof());
        assert!(resp.is_verified());
        assert!(resp.proof.is_some());
        assert_eq!(resp.data, 42u32);
    }

    #[test]
    fn trusted_response_is_not_verified() {
        let resp = VerifiedResponse::trusted("hello");
        assert!(!resp.is_verified());
        assert!(resp.proof.is_none());
    }

    #[test]
    fn merkle_verifier_empty_siblings_returns_false() {
        // An empty siblings list always fails structural verification
        let proof = empty_proof();
        assert!(!MerkleVerifier::verify(&proof));
    }

    #[test]
    fn attestation_verifier_empty_report_returns_false() {
        let att = make_attestation(true);
        assert!(!AttestationVerifier::verify(&att));
    }

    #[test]
    fn attestation_verifier_non_empty_report_with_non_zero_input_hash() {
        let att = make_attestation(false);
        assert!(AttestationVerifier::verify(&att));
    }

    #[test]
    fn response_verifier_no_proof_returns_trusted() {
        let resp = ResponseVerifier::verify(&StorageKey(vec![1]), 99u32, None, None).unwrap();
        assert!(!resp.is_verified());
        assert!(resp.proof.is_none());
        assert_eq!(resp.data, 99u32);
    }

    #[test]
    fn a_response_is_verified_only_for_its_key_value_and_root() {
        let key = StorageKey(vec![1; 32]);
        let value = bincode::serialize(&42u32).unwrap();
        let objects = aevor_core::storage::StateArea::Objects;
        let mut state = aevor_storage::merkle::StateTree::new();
        state.set(objects, &key, Some(&value)).unwrap();
        state.set(objects, &StorageKey(vec![9; 32]), Some(b"another")).unwrap();
        let root = state.root().0;
        let proof = state.prove(objects, &key, Some(&value)).unwrap();
        let checked = |key: &StorageKey, data: u32, proof: &MerkleProof, root: Hash256| {
            ResponseVerifier::verify(key, data, Some(proof.clone()), Some(&root)).unwrap().is_verified()
        };
        assert!(checked(&key, 42, &proof, root));
        assert!(!checked(&key, 43, &proof, root), "another value");
        assert!(!checked(&StorageKey(vec![2; 32]), 42, &proof, root), "another key");
        assert!(!checked(&key, 42, &proof, Hash256([5; 32])), "another root");
        let mut made_up = proof;
        made_up.siblings = vec![Hash256([4; 32])];
        assert!(!checked(&key, 42, &made_up, root), "names the right root without leading to it");
    }

    #[test]
    fn response_verifier_proof_no_root_returns_unverified() {
        let resp = ResponseVerifier::verify(&StorageKey(vec![1]), 42u32, Some(empty_proof()), None).unwrap();
        assert!(!resp.is_verified());
        assert!(resp.proof.is_some());
    }
}
