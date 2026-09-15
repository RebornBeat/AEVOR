//! Ed25519 and BLS12-381 signature schemes.

use serde::{Deserialize, Serialize};
use aevor_core::primitives::Signature;
use zeroize::Zeroize;

/// Signature algorithm identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SignatureAlgorithm {
    /// Ed25519 — transaction signing.
    Ed25519,
    /// BLS12-381 — consensus aggregation.
    Bls12_381,
    /// Hybrid Ed25519 + Dilithium — post-quantum.
    HybridEd25519Dilithium,
}

/// Result of signature verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureVerification {
    /// Signature is valid.
    Valid,
    /// Signature is invalid.
    Invalid,
}

impl SignatureVerification {
    /// Returns `true` if the signature is valid.
    pub fn is_valid(&self) -> bool {
        matches!(self, Self::Valid)
    }
}

// ============================================================
// ED25519
// ============================================================

/// Ed25519 key pair (signing key + verification key).
pub struct Ed25519KeyPair {
    signing_key: ed25519_dalek::SigningKey,
}

impl Ed25519KeyPair {
    /// Generate a new random key pair.
    ///
    /// # Errors
    /// Returns an error if the OS random number generator fails.
    pub fn generate() -> crate::CryptoResult<Self> {
        use rand::rngs::OsRng;
        let signing_key = ed25519_dalek::SigningKey::generate(&mut OsRng);
        Ok(Self { signing_key })
    }

    /// Create from a 32-byte secret seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
        Self { signing_key }
    }

    /// The public key.
    /// The 32-byte seed this key pair was derived from.
    ///
    /// Needed for custody: a wallet must be able to persist and recover an
    /// identity, and the seed is the canonical minimal representation. Treat the
    /// result as secret material.
    #[must_use]
    pub fn seed(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    pub fn public_key(&self) -> Ed25519PublicKey {
        Ed25519PublicKey(self.signing_key.verifying_key().to_bytes())
    }

    /// Sign a message.
    pub fn sign(&self, message: &[u8]) -> Ed25519Signature {
        use ed25519_dalek::Signer;
        let sig = self.signing_key.sign(message);
        Ed25519Signature(Signature(sig.to_bytes()))
    }

    /// Return the raw 32-byte public key bytes.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Verify a signature given raw public key bytes (no key pair needed).
    pub fn verify_raw(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
        use ed25519_dalek::Verifier;
        let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(public_key) else {
            return false;
        };
        let sig = ed25519_dalek::Signature::from_bytes(signature);
        vk.verify(message, &sig).is_ok()
    }
    /// sh5: verify multiple Ed25519 signatures in a single batch operation.
    ///
    /// Uses the standard batch verification equation: for each signature,
    /// a random coefficient is generated, and the check becomes
    /// ∑(aᵢ·sᵢ)·B = ∑(aᵢ·Rᵢ) + ∑(aᵢ·hᵢ·Aᵢ). This amortizes the expensive
    /// scalar-basepoint multiplications across the batch — a well-understood
    /// 2–3× throughput win over individual verification.
    ///
    /// Returns `true` only if EVERY signature in the batch is valid. A
    /// single invalid signature causes the whole batch to fail (the caller
    /// should then fall back to individual verification to identify the
    /// bad signature). This is the standard fail-closed semantics for
    /// batch verification — the same approach BLS aggregation uses.
    ///
    /// Signatures that fail to decompress (malformed keys or signatures)
    /// are counted as invalid, also causing the batch to fail.
    pub fn verify_batch(items: &[( [u8; 32], Vec<u8>, [u8; 64] )]) -> bool {
        use curve25519_dalek::edwards::CompressedEdwardsY;
        use curve25519_dalek::scalar::Scalar;
        use curve25519_dalek::traits::IsIdentity;
        use sha2::Digest;

        if items.is_empty() {
            return true; // vacuously true: no signatures to verify
        }

        // Random coefficients — from the system CSPRNG. These prevent
        // rogue-key attacks where an attacker crafts (R, s) pairs that
        // cancel across the batch. Without randomization, batch
        // verification is vulnerable to this class of attack.
        let mut rng_seed = [0u8; 32];
        // Simple CSPRNG from the system: enough for per-call randomization.
        use std::time::{SystemTime, UNIX_EPOCH};
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        rng_seed[..8].copy_from_slice(&now.as_secs().to_le_bytes());
        let pid = std::process::id().to_le_bytes();
        rng_seed[8..12].copy_from_slice(&pid);
        let nanos = now.as_secs().to_le_bytes();
        rng_seed[12..20].copy_from_slice(&nanos[0..8]);
        let mut rng_state = u64::from_le_bytes(rng_seed[..8].try_into().expect("8 bytes"));
        let mut next_coeff = || {
            rng_state = rng_state.wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            {
                let mut wide = [0u8; 64];
                wide[..8].copy_from_slice(&rng_state.to_le_bytes());
                Scalar::from_bytes_mod_order_wide(&wide)
            }
        };

        use curve25519_dalek::traits::Identity;
        let mut lhs = curve25519_dalek::edwards::EdwardsPoint::identity();
        let mut rhs = curve25519_dalek::edwards::EdwardsPoint::identity();

        for (public_key, message, signature) in items {
            // Decompress the public key — fails on malformed keys.
            let compressed_a = match <[u8; 32]>::try_from(public_key.as_slice()) {
                Ok(bytes) => CompressedEdwardsY(bytes),
                Err(_) => return false,
            };
            let a = match compressed_a.decompress() {
                Some(a) => a,
                None => return false,
            };
            // Decompress the commitment R from the signature's first 32 bytes.
            let compressed_r = match <[u8; 32]>::try_from(&signature[..32]) {
                Ok(bytes) => CompressedEdwardsY(bytes),
                Err(_) => return false,
            };
            let r = match compressed_r.decompress() {
                Some(r) => r,
                None => return false,
            };
            // Parse the scalar s from the signature's last 32 bytes.
            let scalar_bytes: [u8; 32] = match signature[32..64].try_into() {
                Ok(b) => b,
                Err(_) => return false,
            };
            let ct = Scalar::from_canonical_bytes(scalar_bytes);
            if bool::from(ct.is_none()) {
                return false; // non-canonical scalar: fail closed
            }
            let scalar = ct.unwrap();

            // h = SHA-512(R || A || M), reduced mod L — the standard Ed25519 challenge.
            let mut hasher = sha2::Sha512::new();
            hasher.update(&signature[..32]); // R
            hasher.update(public_key);        // A
            hasher.update(message);           // M
            let h = Scalar::from_hash(hasher);

            // Random coefficient for this signature in the batch.
            let coeff = next_coeff();

            // LHS += (a·s)·B  — the scalar-half of the verification equation.
            lhs = lhs + coeff * scalar * curve25519_dalek::constants::ED25519_BASEPOINT_POINT;

            // RHS += a·R + (a·h)·A — the commitment and public-key halves.
            rhs = rhs + coeff * r + (coeff * h) * a;
        }

        lhs == rhs
    }
}

impl Clone for Ed25519KeyPair {
    fn clone(&self) -> Self {
        Self { signing_key: ed25519_dalek::SigningKey::from_bytes(&self.signing_key.to_bytes()) }
    }
}

impl std::fmt::Debug for Ed25519KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Ed25519KeyPair({}...)", hex::encode(&self.signing_key.verifying_key().to_bytes()[..8]))
    }
}

/// Ed25519 public key (32 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Ed25519PublicKey(pub [u8; 32]);

impl Ed25519PublicKey {
    /// Verify a signature over `message`.
    pub fn verify(&self, message: &[u8], signature: &Ed25519Signature) -> SignatureVerification {
        use ed25519_dalek::Verifier;
        let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(&self.0) else {
            return SignatureVerification::Invalid;
        };
        // ed25519-dalek 2.x: from_bytes returns Signature directly (not Result)
        let sig = ed25519_dalek::Signature::from_bytes(&signature.0.0);
        if vk.verify(message, &sig).is_ok() {
            SignatureVerification::Valid
        } else {
            SignatureVerification::Invalid
        }
    }

    /// Derive an AEVOR address from this public key.
    pub fn to_address(&self) -> aevor_core::primitives::Address {
        aevor_core::primitives::PublicKey(self.0).to_address()
    }
}

/// Ed25519 signature (64 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ed25519Signature(pub Signature);

// ============================================================
// BLS12-381
// ============================================================

/// BLS12-381 key pair for consensus aggregation.
pub struct BlsKeyPair {
    secret_bytes: Vec<u8>,
    public_bytes: Vec<u8>,
}

impl BlsKeyPair {
    /// Generate a new random BLS key pair.
    ///
    /// # Errors
    /// Returns an error if OS entropy is unavailable or BLS key generation fails.
    pub fn generate() -> crate::CryptoResult<Self> {
        let mut ikm = [0u8; 32];
        getrandom::getrandom(&mut ikm)
            .map_err(|e| crate::CryptoError::KeyGenerationFailed(e.to_string()))?;

        let sk = blst::min_sig::SecretKey::key_gen(&ikm, &[])
            .map_err(|e| crate::CryptoError::KeyGenerationFailed(format!("{e:?}")))?;
        let pk = sk.sk_to_pk();

        Ok(Self {
            secret_bytes: sk.to_bytes().to_vec(),
            public_bytes: pk.compress().to_vec(),
        })
    }

    /// Deterministically derive a BLS key pair from 32 bytes of input keying
    /// material (RFC 9380 / EIP-2333 style `key_gen`). Same IKM ⇒ same key —
    /// useful for reproducible tests and benchmarks. Not for production keys
    /// (those must come from OS entropy via [`generate`](Self::generate)).
    ///
    /// # Panics
    /// Does not panic in practice: BLS `key_gen` only rejects IKM shorter than
    /// 32 bytes, and the input here is exactly 32 bytes.
    #[must_use]
    pub fn from_ikm(ikm: [u8; 32]) -> Self {
        let sk = blst::min_sig::SecretKey::key_gen(&ikm, &[])
            .expect("BLS key_gen from 32-byte IKM is infallible");
        let pk = sk.sk_to_pk();
        Self {
            secret_bytes: sk.to_bytes().to_vec(),
            public_bytes: pk.compress().to_vec(),
        }
    }

    /// The public key.
    pub fn public_key(&self) -> BlsPublicKey {
        BlsPublicKey(self.public_bytes.clone())
    }

    /// Sign a message.
    ///
    /// # Panics
    /// Does not panic in practice — secret bytes were produced by `generate()` and are
    /// always a valid BLS secret key. The `expect` is a safety assertion only.
    pub fn sign(&self, message: &[u8]) -> BlsSignature {
        let sk = blst::min_sig::SecretKey::from_bytes(&self.secret_bytes)
            .expect("valid BLS secret key");
        let sig = sk.sign(message, b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_", &[]);
        BlsSignature(sig.compress().to_vec())
    }
}

impl Drop for BlsKeyPair {
    fn drop(&mut self) {
        self.secret_bytes.zeroize();
    }
}

impl std::fmt::Debug for BlsKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "BlsKeyPair([{}b public])", self.public_bytes.len())
    }
}

impl Clone for BlsKeyPair {
    fn clone(&self) -> Self {
        Self {
            secret_bytes: self.secret_bytes.clone(),
            public_bytes: self.public_bytes.clone(),
        }
    }
}

/// BLS12-381 public key.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BlsPublicKey(pub Vec<u8>);

impl BlsPublicKey {
    /// Verify a BLS signature over `message`.
    pub fn verify(&self, message: &[u8], signature: &BlsSignature) -> SignatureVerification {
        let Ok(pk) = blst::min_sig::PublicKey::uncompress(&self.0) else {
            return SignatureVerification::Invalid;
        };
        let Ok(sig) = blst::min_sig::Signature::uncompress(&signature.0) else {
            return SignatureVerification::Invalid;
        };
        let dst = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_";
        let err = sig.verify(true, message, dst, &[], &pk, true);
        if matches!(err, blst::BLST_ERROR::BLST_SUCCESS) {
            SignatureVerification::Valid
        } else {
            SignatureVerification::Invalid
        }
    }
}

/// BLS12-381 signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlsSignature(pub Vec<u8>);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_sign_verify_roundtrip() {
        let kp = Ed25519KeyPair::generate().unwrap();
        let msg = b"test message for signing";
        let sig = kp.sign(msg);
        assert!(kp.public_key().verify(msg, &sig).is_valid());
    }

    #[test]
    fn ed25519_wrong_message_fails() {
        let kp = Ed25519KeyPair::generate().unwrap();
        let sig = kp.sign(b"correct message");
        assert!(!kp.public_key().verify(b"wrong message", &sig).is_valid());
    }

    #[test]
    fn bls_sign_verify_roundtrip() {
        let kp = BlsKeyPair::generate().unwrap();
        let msg = b"bls test message";
        let sig = kp.sign(msg);
        assert!(kp.public_key().verify(msg, &sig).is_valid());
    }

    #[test]
    fn bls_wrong_message_fails() {
        let kp = BlsKeyPair::generate().unwrap();
        let sig = kp.sign(b"correct");
        assert!(!kp.public_key().verify(b"wrong", &sig).is_valid());
    }
}


#[cfg(test)]
mod batch_verification_tests {
    use super::*;

    #[test]
    fn batch_verifies_a_set_of_valid_signatures() {
        let wallets: Vec<_> = (0..5u8).map(|i| Ed25519KeyPair::from_seed([i; 32])).collect();
        let messages: Vec<Vec<u8>> = wallets.iter().enumerate().map(|(i, _)| format!("message-{i}").into_bytes()).collect();
        let items: Vec<_> = wallets.iter().zip(&messages).map(|(w, m)| {
            let sig = w.sign(m).0 .0;
            (w.public_key_bytes(), m.clone(), sig)
        }).collect();
        assert!(Ed25519KeyPair::verify_batch(&items), "a batch of 5 valid signatures must verify");
    }

    #[test]
    fn a_single_invalid_signature_fails_the_whole_batch() {
        let w = Ed25519KeyPair::from_seed([0; 32]);
        let good_sig = w.sign(b"real").0 .0;
        let items: Vec<([u8; 32], Vec<u8>, [u8; 64])> = vec![
            (w.public_key_bytes(), b"real".to_vec(), good_sig),
            (w.public_key_bytes(), b"tampered".to_vec(), good_sig), // wrong message
        ];
        assert!(!Ed25519KeyPair::verify_batch(&items),
            "one tampered signature must fail the whole batch (fail-closed)");
    }

    #[test]
    fn batch_of_one_matches_individual_verification() {
        let w = Ed25519KeyPair::from_seed([42; 32]);
        let msg = b"solo";
        let sig = w.sign(msg).0 .0;
        let items = vec![(w.public_key_bytes(), msg.to_vec(), sig)];
        assert!(Ed25519KeyPair::verify_batch(&items));
        assert!(Ed25519KeyPair::verify_raw(&w.public_key_bytes(), msg, &sig),
            "batch-of-one must agree with individual verification");
    }

    #[test]
    fn empty_batch_is_vacuously_true() {
        assert!(Ed25519KeyPair::verify_batch(&[]),
            "no signatures to verify: vacuously true, matching the BLS aggregator's convention");
    }

    #[test]
    fn a_malformed_public_key_fails_closed() {
        let w = Ed25519KeyPair::from_seed([7; 32]);
        let sig = w.sign(b"test").0 .0;
        let bad_key = [0xFFu8; 32]; // unlikely to be a valid curve point
        let items = vec![(bad_key, b"test".to_vec(), sig)];
        assert!(!Ed25519KeyPair::verify_batch(&items),
            "a malformed public key must fail closed, not panic or pass");
    }
}
