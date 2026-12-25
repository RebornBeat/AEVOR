//! BLS12-381 signature aggregation for consensus finality proofs.
//!
//! Aggregation reduces n validator signatures to a single constant-size
//! signature enabling O(1) aggregate verification regardless of n.

use serde::{Deserialize, Serialize};
use aevor_core::primitives::Hash256;
use crate::signatures::{BlsPublicKey, BlsSignature, OwnedBlsKey};

/// Aggregated BLS signature from multiple validators.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlsAggregateSignature {
    /// The aggregated signature bytes (single BLS12-381 point).
    pub aggregate: Vec<u8>,
    /// Number of individual signatures combined in this aggregate.
    pub signer_count: usize,
    /// Bitmap indicating which validators in the known set signed.
    pub participant_bitmap: ParticipantBitmap,
    /// Hash of the message all signers signed.
    pub message_hash: Hash256,
}

impl BlsAggregateSignature {
    /// Verify the aggregate signature. `public_keys` must hold the key of everyone
    /// marked as having signed.
    ///
    /// # Errors
    /// Returns an error if the aggregate public key assembly fails.
    pub fn verify(
        &self,
        message: &[u8],
        public_keys: &[(usize, OwnedBlsKey)],
    ) -> crate::CryptoResult<bool> {
        use blst::min_sig::{AggregatePublicKey, Signature};

        if self.aggregate.is_empty() {
            return Ok(false);
        }

        let Ok(sig) = Signature::uncompress(&self.aggregate) else {
            return Ok(false);
        };

        let signers: std::collections::BTreeMap<usize, &OwnedBlsKey> =
            public_keys.iter().filter(|(at, _)| self.participant_bitmap.is_set(*at)).map(|(at, key)| (*at, key)).collect();
        if signers.is_empty() || signers.len() != self.participant_bitmap.count() || signers.len() != self.signer_count {
            return Ok(false);
        }
        let pk_refs: Vec<_> = signers.values().filter_map(|key| blst::min_sig::PublicKey::uncompress(&key.key().0).ok()).collect();

        let pk_ref_slice: Vec<&blst::min_sig::PublicKey> = pk_refs.iter().collect();
        let agg_pk = AggregatePublicKey::aggregate(&pk_ref_slice, true)
            .map_err(|e| crate::CryptoError::ProofVerificationFailed {
                system: format!("BLS aggregate key: {e:?}"),
            })?
            .to_public_key();

        let dst = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_";
        Ok(matches!(
            sig.verify(true, message, dst, &[], &agg_pk, true),
            blst::BLST_ERROR::BLST_SUCCESS
        ))
    }

    /// Number of signers in this aggregate.
    pub fn signer_count(&self) -> usize {
        self.signer_count
    }

    /// O(1) verification against a **precomputed** aggregate public key.
    ///
    /// All signers signed the same message, so a committee that caches the
    /// aggregate of its members' public keys (see [`aggregate_public_keys`])
    /// verifies a finality proof with a single pairing check — **constant time
    /// regardless of committee size**. This is the property that lets the
    /// validator set grow without finality verification degrading.
    #[must_use]
    pub fn verify_with_aggregate_key(&self, message: &[u8], aggregate_key: &[u8]) -> bool {
        use blst::min_sig::{PublicKey, Signature};
        if self.aggregate.is_empty() {
            return false;
        }
        let (Ok(sig), Ok(pk)) = (
            Signature::uncompress(&self.aggregate),
            PublicKey::uncompress(aggregate_key),
        ) else {
            return false;
        };
        let dst = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_";
        matches!(
            sig.verify(true, message, dst, &[], &pk, true),
            blst::BLST_ERROR::BLST_SUCCESS
        )
    }
}

/// Aggregate a set of BLS public keys into one compressed aggregate key.
///
/// A committee computes this **once** (or incrementally as membership changes)
/// and caches it, so that each finality proof is then verified in O(1) via
/// [`BlsAggregateSignature::verify_with_aggregate_key`].
///
/// # Errors
/// Returns an error if the set is empty.
pub fn aggregate_public_keys(keys: &[OwnedBlsKey]) -> crate::CryptoResult<Vec<u8>> {
    use blst::min_sig::AggregatePublicKey;

    let pks: Vec<blst::min_sig::PublicKey> = keys
        .iter()
        .filter_map(|k| blst::min_sig::PublicKey::uncompress(&k.key().0).ok())
        .collect();
    if pks.is_empty() {
        return Err(crate::CryptoError::CommitmentError(
            "cannot aggregate zero public keys".into(),
        ));
    }
    let refs: Vec<&blst::min_sig::PublicKey> = pks.iter().collect();
    let agg = AggregatePublicKey::aggregate(&refs, true).map_err(|e| {
        crate::CryptoError::ProofVerificationFailed {
            system: format!("BLS pubkey aggregation: {e:?}"),
        }
    })?;
    Ok(agg.to_public_key().compress().to_vec())
}

/// Accumulates BLS signatures from individual validators before aggregating.
pub struct BlsAggregator {
    signatures: Vec<Vec<u8>>,
    participant_indices: Vec<usize>,
    message_hash: Hash256,
    total_validators: usize,
}

impl BlsAggregator {
    /// Create a new aggregator for signatures over `message_hash`.
    ///
    /// `total_validators` is the size of the full validator set (for the bitmap).
    pub fn new(message_hash: Hash256, total_validators: usize) -> Self {
        Self {
            signatures: Vec::new(),
            participant_indices: Vec::new(),
            message_hash,
            total_validators,
        }
    }

    /// Add a validator's BLS signature. A second one of the same validator is
    /// ignored.
    ///
    /// # Errors
    /// The signature is not a valid point, or the validator is not in the set. It is
    /// not counted.
    pub fn add_signature(
        &mut self,
        validator_index: usize,
        signature: &BlsSignature,
    ) -> crate::CryptoResult<()> {
        if self.participant_indices.contains(&validator_index) {
            return Ok(());
        }
        let valid = blst::min_sig::Signature::sig_validate(&signature.0, true).is_ok();
        if !valid || validator_index >= self.total_validators {
            return Err(crate::CryptoError::BlsAggregationError(format!(
                "the signature of validator {validator_index} is malformed or not of this set"
            )));
        }
        self.signatures.push(signature.0.clone());
        self.participant_indices.push(validator_index);
        Ok(())
    }

    /// Aggregate all collected signatures into a single `BlsAggregateSignature`.
    ///
    /// # Errors
    /// Returns an error if there are no signatures to aggregate, or if the
    /// BLS aggregation step fails (malformed signature bytes).
    pub fn aggregate(self) -> crate::CryptoResult<BlsAggregateSignature> {
        use blst::min_sig::{AggregateSignature as BlstAgg, Signature};

        if self.signatures.is_empty() {
            return Err(crate::CryptoError::CommitmentError(
                "cannot aggregate zero signatures".into(),
            ));
        }

        let sigs: Vec<Signature> = self.signatures.iter()
            .filter_map(|s| Signature::uncompress(s).ok())
            .collect();

        let sig_refs: Vec<&Signature> = sigs.iter().collect();
        let agg = BlstAgg::aggregate(&sig_refs, true).map_err(|e| {
            crate::CryptoError::ProofVerificationFailed {
                system: format!("BLS aggregation: {e:?}"),
            }
        })?;

        let mut bitmap = ParticipantBitmap::new(self.total_validators);
        for idx in &self.participant_indices {
            bitmap.set(*idx);
        }

        Ok(BlsAggregateSignature {
            aggregate: agg.to_signature().compress().to_vec(),
            signer_count: self.participant_indices.len(),
            participant_bitmap: bitmap,
            message_hash: self.message_hash,
        })
    }

    /// Number of signatures collected so far.
    pub fn signature_count(&self) -> usize {
        self.signatures.len()
    }
}

/// Batch verifier for multiple independent BLS signatures in a single pass.
pub struct BlsBatchVerifier {
    items: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)>,
}

impl BlsBatchVerifier {
    /// Create a new batch verifier.
    pub fn new() -> Self {
        Self { items: Vec::new() }
    }

    /// Add a (message, `public_key`, signature) triple to the batch.
    pub fn add(
        &mut self,
        message: Vec<u8>,
        public_key: &BlsPublicKey,
        signature: &BlsSignature,
    ) {
        self.items.push((message, public_key.0.clone(), signature.0.clone()));
    }

    /// Verify all signatures in the batch. Returns `false` if any fail.
    ///
    /// # Errors
    /// This function currently always returns `Ok`; the `Result` type allows
    /// future propagation of internal BLS library errors.
    pub fn verify_all(self) -> crate::CryptoResult<bool> {
        for (msg, pk_bytes, sig_bytes) in &self.items {
            use blst::min_sig::{PublicKey, Signature};
            let Ok(pk) = PublicKey::uncompress(pk_bytes) else {
                return Ok(false);
            };
            let Ok(sig) = Signature::uncompress(sig_bytes) else {
                return Ok(false);
            };
            let dst = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_";
            if !matches!(
                sig.verify(true, msg, dst, &[], &pk, true),
                blst::BLST_ERROR::BLST_SUCCESS
            ) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Number of items in this batch.
    pub fn item_count(&self) -> usize {
        self.items.len()
    }
}

impl Default for BlsBatchVerifier {
    fn default() -> Self { Self::new() }
}

/// Compact bitmap tracking which validators in a set have signed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParticipantBitmap {
    /// The raw bit storage (1 bit per validator, packed into bytes).
    pub bits: Vec<u8>,
    /// Total number of validators this bitmap covers.
    pub total: usize,
}

impl ParticipantBitmap {
    /// Create a new empty bitmap for `total` validators.
    pub fn new(total: usize) -> Self {
        let bytes = total.div_ceil(8);
        Self { bits: vec![0u8; bytes], total }
    }

    /// Mark validator at `index` as participating.
    pub fn set(&mut self, index: usize) {
        if index < self.total {
            self.bits[index / 8] |= 1 << (index % 8);
        }
    }

    /// Check if validator at `index` is marked as participating.
    pub fn is_set(&self, index: usize) -> bool {
        if index >= self.total {
            return false;
        }
        self.bits[index / 8] & (1 << (index % 8)) != 0
    }

    /// Count the number of participating validators.
    pub fn count(&self) -> usize {
        self.bits.iter().map(|b| b.count_ones() as usize).sum()
    }

    /// Participation fraction as a float in [0.0, 1.0].
    #[allow(clippy::cast_precision_loss)] // usize->f64 acceptable for participation metrics
    pub fn participation_fraction(&self) -> f64 {
        if self.total == 0 { 0.0 } else { self.count() as f64 / self.total as f64 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn participant_bitmap_set_and_check() {
        let mut bm = ParticipantBitmap::new(100);
        bm.set(0);
        bm.set(7);
        bm.set(99);
        assert!(bm.is_set(0));
        assert!(bm.is_set(7));
        assert!(bm.is_set(99));
        assert!(!bm.is_set(1));
        assert_eq!(bm.count(), 3);
    }

    #[test]
    fn participant_bitmap_out_of_bounds_is_false() {
        let bm = ParticipantBitmap::new(10);
        assert!(!bm.is_set(100));
    }

    #[test]
    fn participant_bitmap_participation_fraction() {
        let mut bm = ParticipantBitmap::new(4);
        bm.set(0);
        bm.set(1);
        assert!((bm.participation_fraction() - 0.5).abs() < 1e-9);
    }

    #[test]
    fn bls_aggregator_empty_fails() {
        let agg = BlsAggregator::new(Hash256::ZERO, 100);
        assert!(agg.aggregate().is_err());
    }

    #[test]
    fn bls_batch_verifier_empty_succeeds() {
        let verifier = BlsBatchVerifier::new();
        assert_eq!(verifier.item_count(), 0);
        assert!(verifier.verify_all().unwrap());
    }

    #[test]
    fn aggregate_verifies_against_precomputed_committee_key() {
        use crate::signatures::BlsKeyPair;
        use aevor_core::primitives::Hash256;

        let message = b"finalize-block-hash";
        let msg_hash = Hash256([7u8; 32]);

        // A 5-validator committee.
        let keys: Vec<BlsKeyPair> = (0..5u8).map(|i| BlsKeyPair::from_ikm([i; 32])).collect();

        // Each validator signs the same message; the proposer aggregates.
        let mut aggregator = BlsAggregator::new(msg_hash, keys.len());
        for (i, k) in keys.iter().enumerate() {
            aggregator.add_signature(i, &k.sign(message)).unwrap();
        }
        let agg = aggregator.aggregate().unwrap();
        assert_eq!(agg.signer_count(), 5);

        // The committee precomputes its aggregate public key ONCE.
        let pubkeys: Vec<_> = keys.iter().map(BlsKeyPair::owned_key).collect();
        let committee_key = aggregate_public_keys(&pubkeys).unwrap();

        // O(1) verification against the precomputed key succeeds…
        assert!(agg.verify_with_aggregate_key(message, &committee_key));
        // …and rejects a different message and a wrong key.
        assert!(!agg.verify_with_aggregate_key(b"other-message", &committee_key));
        let wrong_key = aggregate_public_keys(&pubkeys[..4]).unwrap();
        assert!(!agg.verify_with_aggregate_key(message, &wrong_key));
    }

    /// Without the proof, someone could name a key made from the others' keys and
    /// then sign for all of them alone.
    #[test]
    fn a_key_counts_only_with_proof_that_its_secret_is_known() {
        use crate::signatures::BlsKeyPair;
        let (a, b) = (BlsKeyPair::from_ikm([1; 32]), BlsKeyPair::from_ikm([2; 32]));
        assert!(OwnedBlsKey::check(a.public_key(), &a.prove_ownership()).is_ok());
        assert!(OwnedBlsKey::check(a.public_key(), &b.prove_ownership()).is_err());
        // An ordinary signature over the key is no proof.
        assert!(OwnedBlsKey::check(a.public_key(), &a.sign(&a.public_key().0)).is_err());
        assert!(OwnedBlsKey::check(BlsPublicKey(vec![7; 96]), &a.prove_ownership()).is_err());
    }

    #[test]
    fn a_malformed_signature_is_refused_and_not_counted() {
        use crate::signatures::BlsKeyPair;
        let keys: Vec<BlsKeyPair> = (1..4u8).map(|i| BlsKeyPair::from_ikm([i; 32])).collect();
        let mut all = BlsAggregator::new(Hash256::ZERO, 3);
        all.add_signature(0, &keys[0].sign(b"m")).unwrap();
        assert!(all.add_signature(1, &BlsSignature(vec![9; 48])).is_err());
        assert!(all.add_signature(3, &keys[2].sign(b"m")).is_err());
        all.add_signature(2, &keys[2].sign(b"m")).unwrap();
        let mut all = all.aggregate().unwrap();
        assert_eq!((all.signer_count(), all.participant_bitmap.is_set(1)), (2, false));
        let owned: Vec<(usize, OwnedBlsKey)> = keys.iter().map(BlsKeyPair::owned_key).enumerate().collect();
        assert!(all.verify(b"m", &owned).unwrap());
        assert!(!all.verify(b"m", &owned[..1]).unwrap(), "the key of a signer is missing");
        all.participant_bitmap.set(1);
        assert!(!all.verify(b"m", &owned).unwrap(), "marked, but did not sign");
    }
}
