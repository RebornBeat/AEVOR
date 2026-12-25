//! Commitment schemes: Pedersen, KZG, hash-based, Poseidon.

use serde::{Deserialize, Serialize};
use aevor_core::primitives::Hash256;
pub use aevor_core::crypto::CommitmentScheme;

/// A Pedersen commitment — additively homomorphic, information-theoretically hiding.
/// It is public; what opens it stays with whoever made it.
///
/// For confidential *amounts*, use [`crate::proofs::pedersen::PedersenCommitment`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PedersenCommitment {
    /// The commitment point (compressed elliptic curve point bytes).
    pub point: Vec<u8>,
}

fn random_blinding() -> crate::CryptoResult<[u8; 32]> {
    let mut blinding = [0u8; 32];
    getrandom::getrandom(&mut blinding).map_err(|e| crate::CryptoError::CommitmentError(e.to_string()))?;
    Ok(blinding)
}

fn opening(scheme: CommitmentScheme, commitment: Vec<u8>, value: &[u8], randomness: [u8; 32]) -> CommitmentOpening {
    let commitment = CommitmentProof { scheme, commitment, wellformedness_proof: None };
    // The value and the randomness are the whole proof in these schemes.
    CommitmentOpening { commitment, value: value.to_vec(), randomness, opening_proof: Vec::new() }
}

impl PedersenCommitment {
    /// Commit to `value`. The second part reveals it, and is secret until it should.
    ///
    /// # Errors
    /// Returns an error if the OS random number generator fails.
    pub fn commit(value: &[u8]) -> crate::CryptoResult<(Self, CommitmentOpening)> {
        Ok(Self::commit_with_blinding(value, random_blinding()?))
    }

    /// As [`Self::commit`] with a given blinding factor, which must be random and
    /// used once.
    #[must_use]
    pub fn commit_with_blinding(value: &[u8], blinding: [u8; 32]) -> (Self, CommitmentOpening) {
        let point = crate::proofs::pedersen::commit_bytes(value, &blinding).to_vec();
        (Self { point: point.clone() }, opening(CommitmentScheme::Pedersen, point, value, blinding))
    }

    /// Whether `opening` reveals what this commits to.
    #[must_use]
    pub fn verify(&self, opening: &CommitmentOpening) -> bool {
        opening.commitment.scheme == CommitmentScheme::Pedersen
            && opening.commitment.commitment == self.point
            && crate::proofs::pedersen::commit_bytes(&opening.value, &opening.randomness)[..] == self.point[..]
    }
}

/// A KZG polynomial commitment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KzgCommitment {
    /// The commitment (compressed G1 point).
    pub commitment: Vec<u8>,
    /// Optional opening proof for a specific evaluation point.
    pub opening_proof: Option<Vec<u8>>,
}

/// A hash-based commitment using BLAKE3. It is public; what opens it stays with
/// whoever made it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashCommitment {
    /// BLAKE3(randomness ‖ value).
    pub commitment: Hash256,
}

impl HashCommitment {
    /// Commit to `value`. The second part reveals it, and is secret until it should.
    ///
    /// # Errors
    /// Returns an error if the OS random number generator fails.
    pub fn commit(value: &[u8]) -> crate::CryptoResult<(Self, CommitmentOpening)> {
        Ok(Self::commit_with_randomness(value, random_blinding()?))
    }

    /// As [`Self::commit`] with given randomness, which must be used once.
    #[must_use]
    pub fn commit_with_randomness(value: &[u8], randomness: [u8; 32]) -> (Self, CommitmentOpening) {
        let commitment = Self::hash(value, &randomness);
        (Self { commitment }, opening(CommitmentScheme::Blake3Hash, commitment.0.to_vec(), value, randomness))
    }

    /// Whether `opening` reveals what this commits to.
    #[must_use]
    pub fn verify(&self, opening: &CommitmentOpening) -> bool {
        opening.commitment.scheme == CommitmentScheme::Blake3Hash
            && opening.commitment.commitment[..] == self.commitment.0[..]
            && Self::hash(&opening.value, &opening.randomness) == self.commitment
    }

    fn hash(value: &[u8], randomness: &[u8; 32]) -> Hash256 {
        let mut hasher = crate::hash::Blake3Hasher::new();
        hasher.update(randomness);
        hasher.update(value);
        hasher.finalize().0
    }
}

/// A Poseidon hash commitment (ZK-friendly, efficient in arithmetic circuits).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoseidonCommitment {
    /// The commitment value (Poseidon hash output).
    pub commitment: Vec<u8>,
}

/// Opening of a commitment — proves the committed value without hiding it.
pub use aevor_core::crypto::CommitmentOpening;
/// A cryptographic commitment with optional wellformedness proof.
pub use aevor_core::crypto::CommitmentProof;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_commitment_opens_to_its_value_only() {
        let (hash, hash_opening) = HashCommitment::commit(b"value").unwrap();
        let (point, point_opening) = PedersenCommitment::commit(b"value").unwrap();
        assert!(hash.verify(&hash_opening) && point.verify(&point_opening));
        assert_eq!((&hash_opening.value[..], &point_opening.value[..]), (&b"value"[..], &b"value"[..]));
        assert!(!hash.verify(&point_opening) && !point.verify(&hash_opening), "of the other kind");
        for (kind, opening) in [(0, hash_opening), (1, point_opening)] {
            let check = |o: &CommitmentOpening| if kind == 0 { hash.verify(o) } else { point.verify(o) };
            assert!(!check(&CommitmentOpening { value: b"other".to_vec(), ..opening.clone() }));
            assert!(!check(&CommitmentOpening { randomness: [1; 32], ..opening }));
        }
    }

    #[test]
    fn what_is_published_does_not_hold_the_secret() {
        let secret = [0xA7; 32];
        let (hash, _) = HashCommitment::commit_with_randomness(b"value", secret);
        let (point, _) = PedersenCommitment::commit_with_blinding(b"value", secret);
        for public in [bincode::serialize(&hash).unwrap(), bincode::serialize(&point).unwrap()] {
            assert!(!public.windows(8).any(|part| part == &secret[..8]));
        }
    }

    #[test]
    fn the_same_value_twice_gives_different_commitments() {
        assert_ne!(HashCommitment::commit(b"v").unwrap().0, HashCommitment::commit(b"v").unwrap().0);
        assert_ne!(PedersenCommitment::commit(b"v").unwrap().0, PedersenCommitment::commit(b"v").unwrap().0);
        let same = [3; 32];
        let of = |value: &[u8]| PedersenCommitment::commit_with_blinding(value, same).0;
        assert_eq!(of(b"v"), of(b"v"));
        assert_ne!(of(b"v"), of(b"w"));
    }
}
