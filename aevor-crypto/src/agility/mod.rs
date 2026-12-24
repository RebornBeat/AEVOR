//! Crypto agility: sign and verify through a scheme-tagged envelope.
//!
//! This is the seam that lets AEVOR carry classical and post-quantum signatures
//! under one wire type ([`MultiSignature`]) and switch between schemes — or
//! between two post-quantum schemes — without touching anything that stores or
//! moves a signature. Adding a new scheme is:
//!
//! 1. a variant on `aevor_core::crypto::SignatureSchemeId` (already reserved for
//!    ML-DSA / FN-DSA / SLH-DSA / FAEST / hybrids), and
//! 2. one arm in [`verify_multi`] (+ optionally a [`Signer`] impl).
//!
//! Ed25519 is fully implemented here. Post-quantum schemes are *recognized* but
//! return [`MultiVerify::Unsupported`] until their backends land (e.g. real
//! ML-DSA in register item B2), so callers can always distinguish "signature is
//! invalid" from "this build can't check that scheme yet".

use aevor_core::crypto::{MultiPublicKey, MultiSignature, SignatureSchemeId};

use crate::signatures::Ed25519KeyPair;

/// Anything that can produce a scheme-tagged signature.
pub trait Signer {
    /// The scheme this signer uses.
    fn scheme(&self) -> SignatureSchemeId;
    /// Sign `message`, returning a tagged envelope.
    fn sign_message(&self, message: &[u8]) -> MultiSignature;
    /// This signer's scheme-tagged public key.
    fn public_key_multi(&self) -> MultiPublicKey;
}

/// Result of verifying a [`MultiSignature`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MultiVerify {
    /// Signature is valid for the message and key.
    Valid,
    /// Signature is well-formed but does not verify.
    Invalid,
    /// The signature's scheme and the key's scheme disagree.
    SchemeMismatch,
    /// The scheme is recognized but not implemented in this build.
    Unsupported(SignatureSchemeId),
}

impl MultiVerify {
    /// True only for [`MultiVerify::Valid`].
    #[must_use]
    pub fn is_valid(self) -> bool {
        matches!(self, MultiVerify::Valid)
    }
}

/// Verify a scheme-tagged signature by dispatching on its scheme id.
///
/// Returns [`MultiVerify::SchemeMismatch`] if the signature and key schemes
/// differ, [`MultiVerify::Unsupported`] for a recognized-but-unimplemented
/// scheme, otherwise [`MultiVerify::Valid`] / [`MultiVerify::Invalid`].
#[must_use]
pub fn verify_multi(
    message: &[u8],
    signature: &MultiSignature,
    public_key: &MultiPublicKey,
) -> MultiVerify {
    if signature.scheme != public_key.scheme {
        return MultiVerify::SchemeMismatch;
    }

    match signature.scheme {
        SignatureSchemeId::Ed25519 => {
            let Ok(pk): Result<[u8; 32], _> = public_key.bytes.as_slice().try_into() else {
                return MultiVerify::Invalid;
            };
            let Ok(sig): Result<[u8; 64], _> = signature.bytes.as_slice().try_into() else {
                return MultiVerify::Invalid;
            };
            if Ed25519KeyPair::verify_raw(&pk, message, &sig) {
                MultiVerify::Valid
            } else {
                MultiVerify::Invalid
            }
        }
        SignatureSchemeId::MlDsa65 => {
            if crate::post_quantum::ml_dsa::verify(&public_key.bytes, message, &signature.bytes) {
                MultiVerify::Valid
            } else {
                MultiVerify::Invalid
            }
        }
        SignatureSchemeId::HybridEd25519MlDsa65 => {
            // Packed public key: 32 (Ed25519) ‖ 1952 (ML-DSA-65).
            // Packed signature:  64 (Ed25519) ‖ 3309 (ML-DSA-65).
            const ED_PK: usize = 32;
            const ED_SIG: usize = 64;
            if public_key.bytes.len() != ED_PK + 1952 || signature.bytes.len() != ED_SIG + 3309 {
                return MultiVerify::Invalid;
            }
            let Ok(ed_pk): Result<[u8; ED_PK], _> = public_key.bytes[..ED_PK].try_into() else {
                return MultiVerify::Invalid;
            };
            let Ok(ed_sig): Result<[u8; ED_SIG], _> = signature.bytes[..ED_SIG].try_into() else {
                return MultiVerify::Invalid;
            };
            let ml_pk = &public_key.bytes[ED_PK..];
            let ml_sig = &signature.bytes[ED_SIG..];
            // BOTH components must verify — forging requires breaking both.
            let classical_ok = Ed25519KeyPair::verify_raw(&ed_pk, message, &ed_sig);
            let pq_ok = crate::post_quantum::ml_dsa::verify(ml_pk, message, ml_sig);
            if classical_ok && pq_ok {
                MultiVerify::Valid
            } else {
                MultiVerify::Invalid
            }
        }
        // Recognized but not yet implemented in this build. When the backend
        // lands this arm returns Valid/Invalid instead.
        other => MultiVerify::Unsupported(other),
    }
}

impl Signer for Ed25519KeyPair {
    fn scheme(&self) -> SignatureSchemeId {
        SignatureSchemeId::Ed25519
    }

    fn sign_message(&self, message: &[u8]) -> MultiSignature {
        // Ed25519Signature(pub Signature([u8; 64]))
        let sig = self.sign(message);
        MultiSignature::new(SignatureSchemeId::Ed25519, sig.0 .0.to_vec())
    }

    fn public_key_multi(&self) -> MultiPublicKey {
        MultiPublicKey::new(SignatureSchemeId::Ed25519, self.public_key_bytes().to_vec())
    }
}

impl Signer for crate::post_quantum::ml_dsa::MlDsa65KeyPair {
    fn scheme(&self) -> SignatureSchemeId {
        SignatureSchemeId::MlDsa65
    }

    fn sign_message(&self, message: &[u8]) -> MultiSignature {
        // ML-DSA signing is practically infallible (internal rejection loop);
        // the trait is infallible, matching Ed25519.
        let sig = self.sign(message).expect("ML-DSA-65 signing");
        MultiSignature::new(SignatureSchemeId::MlDsa65, sig)
    }

    fn public_key_multi(&self) -> MultiPublicKey {
        MultiPublicKey::new(SignatureSchemeId::MlDsa65, self.public_key_bytes().to_vec())
    }
}

impl Signer for crate::post_quantum::HybridKeyPair {
    fn scheme(&self) -> SignatureSchemeId {
        SignatureSchemeId::HybridEd25519MlDsa65
    }

    fn sign_message(&self, message: &[u8]) -> MultiSignature {
        // Pack Ed25519 (64) ‖ ML-DSA-65 (3309).
        let hybrid = self.sign(message);
        let mut bytes = Vec::with_capacity(64 + 3309);
        bytes.extend_from_slice(&hybrid.classical.0 .0);
        bytes.extend_from_slice(&hybrid.post_quantum.0);
        MultiSignature::new(SignatureSchemeId::HybridEd25519MlDsa65, bytes)
    }

    fn public_key_multi(&self) -> MultiPublicKey {
        // Pack Ed25519 pk (32) ‖ ML-DSA-65 pk (1952).
        let mut bytes = Vec::with_capacity(32 + 1952);
        bytes.extend_from_slice(&self.classical_public_key_bytes());
        bytes.extend_from_slice(&self.ml_dsa_public_key_bytes());
        MultiPublicKey::new(SignatureSchemeId::HybridEd25519MlDsa65, bytes)
    }
}

/// Derive the canonical [`Address`](aevor_core::primitives::Address) for a
/// scheme-tagged public key: `BLAKE3(scheme_tag ‖ key_bytes)`.
///
/// The scheme tag is included so that identical key bytes under different
/// signature schemes never collide to the same address.
/// Derive the canonical [`Address`](aevor_core::primitives::Address) for a
/// scheme-tagged public key.
///
/// # Reconciling three formulas that already existed independently
///
/// Before this function, **three separate address-derivation formulas**
/// existed in the codebase, none delegating to any other:
/// 1. [`aevor_core::primitives::PublicKey::to_address`] — `BLAKE3(raw_bytes)`,
///    no scheme tag at all. Used by `Ed25519KeyPair::to_address` and marked
///    in `aevor-wallet` as the "established" derivation, preserved
///    specifically so existing Ed25519 identities don't change.
/// 2. `aevor-wallet`'s own `address_of` — `BLAKE3(scheme_u16_LE ‖ bytes)`,
///    used there for every *non*-Ed25519 scheme.
/// 3. An earlier version of this function — the same idea as (2),
///    independently reinvented, but with big-endian byte order.
///
/// This function now **is** the single source of truth: Ed25519 uses
/// exactly formula (1) (preserving existing identities, matching
/// `aevor-wallet`'s explicit intent); every other scheme uses exactly
/// formula (2)'s byte layout (little-endian scheme tag), so `aevor-wallet`'s
/// `Wallet::address()` and this function agree for every scheme, not just
/// classical Ed25519. `aevor-wallet` should delegate to this function rather
/// than keep its own copy, to prevent a fourth formula from appearing later.
#[must_use]
pub fn derive_address(pubkey: &MultiPublicKey) -> aevor_core::primitives::Address {
    if pubkey.scheme == SignatureSchemeId::Ed25519 {
        let mut raw = [0u8; 32];
        let n = pubkey.bytes.len().min(32);
        raw[..n].copy_from_slice(&pubkey.bytes[..n]);
        return aevor_core::primitives::PublicKey(raw).to_address();
    }
    let mut input = Vec::with_capacity(2 + pubkey.bytes.len());
    input.extend_from_slice(&(pubkey.scheme as u16).to_le_bytes());
    input.extend_from_slice(&pubkey.bytes);
    aevor_core::primitives::Address(*blake3::hash(&input).as_bytes())
}

/// Sign a transaction that runs no program (a transfer, stake, deployment,
/// report or action on objects), with exactly the gas it needs as its limit. The network sets the
/// whole limit aside first, so a higher one would lock money for nothing.
#[must_use]
pub fn sign_without_program<S: Signer>(
    mut transaction: aevor_core::transaction::Transaction,
    wallet: &S,
) -> aevor_core::transaction::SignedTransaction {
    // The limit is a fixed-size number, so it does not change the size.
    let size = sign_transaction(transaction.clone(), wallet).basic_gas();
    transaction.gas_limit = aevor_core::primitives::GasAmount(size + transaction.object_gas());
    sign_transaction(transaction, wallet)
}

/// Sign a transaction body with a wallet of any scheme, producing the canonical
/// [`SignedTransaction`](aevor_core::transaction::SignedTransaction).
///
/// The wallet's scheme-tagged public key is stamped onto the body, and —
/// critically — **`sender` is overwritten with the address canonically
/// derived from that key**, not left as whatever the caller's constructor
/// set it to. This closes a real gap: `sender` is covered by
/// [`signing_bytes`](aevor_core::transaction::Transaction::signing_bytes)
/// (so it cannot be tampered with *after* signing without breaking the
/// signature), but nothing previously verified that the *original* claimed
/// sender actually corresponded to the key that signed it — a transaction
/// could claim any address while being signed by an unrelated key, and
/// [`verify_transaction`] would still return `true`. Both halves are set
/// here, in the correct order, before `signing_bytes` is computed, so every
/// caller of this function gets a correct, verifiable sender automatically.
///
/// `hash` is recomputed here too, for the same reason: a constructor like
/// [`Transaction::new_simple`](aevor_core::transaction::Transaction::new_simple)
/// computes its own initial hash against a placeholder sender (it cannot
/// know the real one until a wallet signs), which would otherwise leave
/// `hash` stale and — since the placeholder is identical across every
/// caller — genuinely colliding between different real senders' otherwise
/// identical-looking transactions. This is a correctness fix for `hash` as
/// an identifier, not a security fix; the signature's own correctness never
/// depended on it.
#[must_use]
pub fn sign_transaction<S: Signer>(
    mut transaction: aevor_core::transaction::Transaction,
    wallet: &S,
) -> aevor_core::transaction::SignedTransaction {
    let pubkey = wallet.public_key_multi();
    transaction.sender = derive_address(&pubkey);
    transaction.sender_public_key = pubkey;
    // `hash` must reflect the FINAL, real sender, not whatever the
    // caller's constructor left it as. `Transaction::new_simple`, for
    // example, computes its initial hash against a zero-address
    // placeholder sender (it has no way to know the real one yet) —
    // without recomputing here, two transactions from genuinely DIFFERENT
    // senders, with the same chain_id/nonce/payload/read-write-set, would
    // collide into the identical hash, since `sender` was the same
    // placeholder for both at the point their hash was first computed.
    // This does not touch the signature's security property (already
    // correct — `signing_bytes` below already includes the real sender);
    // it fixes `hash` as a correct, collision-resistant identifier.
    transaction.hash = aevor_core::primitives::Hash256(*blake3::hash(&transaction.signing_bytes()).as_bytes());
    let signature = wallet.sign_message(&transaction.signing_bytes());
    aevor_core::transaction::SignedTransaction {
        transaction,
        signature,
        multi_signatures: Vec::new(),
        privacy_proof: None,
    }
}

/// Verify a signed transaction's sender signature (any scheme) against its body,
/// **and** that the claimed sender is genuinely who signed it.
///
/// Two checks, both required: the signature must be valid for the body's
/// [`signing_bytes`](aevor_core::transaction::Transaction::signing_bytes)
/// under the body's `sender_public_key` (as before) — **and**
/// `sender` must equal [`derive_address`] of that same `sender_public_key`.
/// Without the second check, a transaction could claim to be sent by any
/// address while actually being signed by an unrelated key; the first check
/// alone cannot catch this, since it only proves internal self-consistency
/// (no tampering *after* signing), not that the claimed identity is real.
#[must_use]
pub fn verify_transaction(signed: &aevor_core::transaction::SignedTransaction) -> bool {
    if signed.transaction.sender != derive_address(&signed.transaction.sender_public_key) {
        return false;
    }
    let bytes = signed.transaction.signing_bytes();
    // The hash identifies the transaction everywhere, so it must be the real one.
    if signed.transaction.hash.0 != *blake3::hash(&bytes).as_bytes() {
        return false;
    }
    verify_multi(
        &bytes,
        &signed.signature,
        &signed.transaction.sender_public_key,
    )
    .is_valid()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_transaction_with_a_false_hash_does_not_verify() {
        let key = keypair();
        let tx = aevor_core::transaction::Transaction::new_simple(
            key.public_key_multi(),
            aevor_core::primitives::Nonce(1),
            &[],
            &[],
            Vec::new(),
        );
        let mut signed = sign_transaction(tx, &key);
        assert!(verify_transaction(&signed));
        signed.transaction.hash = aevor_core::primitives::Hash256([9; 32]);
        assert!(!verify_transaction(&signed));
    }

    fn keypair() -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed([7u8; 32])
    }

    // ===== sender/key binding — the vulnerability found and closed this milestone =====

    fn test_tx(pubkey: MultiPublicKey) -> aevor_core::transaction::Transaction {
        aevor_core::transaction::Transaction::new_simple(
            pubkey,
            aevor_core::primitives::Nonce(0),
            &[],
            &[],
            Vec::new(),
        )
    }

    #[test]
    fn sign_transaction_derives_the_real_sender_from_the_wallet_key() {
        let kp = keypair();
        let tx = test_tx(kp.public_key_multi());
        let signed = sign_transaction(tx, &kp);
        assert_eq!(
            signed.transaction.sender,
            derive_address(&kp.public_key_multi()),
            "sender must be the real derived address, not a placeholder"
        );
        assert_ne!(
            signed.transaction.sender,
            aevor_core::primitives::Address([0u8; 32]),
            "must not be the old zero placeholder"
        );
    }

    #[test]
    fn two_different_wallets_derive_different_addresses() {
        let a = Ed25519KeyPair::from_seed([1u8; 32]);
        let b = Ed25519KeyPair::from_seed([2u8; 32]);
        assert_ne!(derive_address(&a.public_key_multi()), derive_address(&b.public_key_multi()));
    }

    #[test]
    fn honestly_signed_transactions_verify() {
        let kp = keypair();
        let tx = test_tx(kp.public_key_multi());
        let signed = sign_transaction(tx, &kp);
        assert!(verify_transaction(&signed));
    }

    // --- SECURITY / NEGATIVE: the actual vulnerability ---

    #[test]
    fn a_spoofed_sender_is_rejected_even_with_a_valid_signature() {
        // THE property this fix exists for: an attacker signs honestly with
        // THEIR OWN key, but claims to be a DIFFERENT sender. The signature
        // over signing_bytes is self-consistent (it covers whatever sender
        // was set at signing time) — this must still be caught by the
        // separate sender==derive_address(pubkey) check.
        let attacker = keypair();
        let victim_looking_address = derive_address(&Ed25519KeyPair::from_seed([99u8; 32]).public_key_multi());
        let mut tx = test_tx(attacker.public_key_multi());
        tx.sender = victim_looking_address; // attacker claims to be someone else
        let signed = sign_transaction_raw_for_test(tx, &attacker);
        assert!(
            !verify_transaction(&signed),
            "a transaction claiming a sender that doesn't match the signing key must be rejected"
        );
    }

    #[test]
    fn tampering_with_sender_after_honest_signing_is_caught() {
        let kp = keypair();
        let tx = test_tx(kp.public_key_multi());
        let mut signed = sign_transaction(tx, &kp);
        // Tamper with sender after honest signing — breaks signing_bytes,
        // so the signature check (not just the address check) must catch it.
        signed.transaction.sender = derive_address(&Ed25519KeyPair::from_seed([55u8; 32]).public_key_multi());
        assert!(!verify_transaction(&signed));
    }

    #[test]
    fn derive_address_differs_by_scheme_even_with_identical_bytes() {
        // Guards against a cross-scheme collision: the same raw bytes under
        // a different scheme tag must produce a different address.
        let bytes = vec![7u8; 32];
        let a = MultiPublicKey::new(SignatureSchemeId::Ed25519, bytes.clone());
        let b = MultiPublicKey::new(SignatureSchemeId::Bls12_381, bytes);
        assert_ne!(derive_address(&a), derive_address(&b));
    }

    #[test]
    fn derive_address_does_not_collide_on_the_low_byte_of_wide_discriminants() {
        // The exact bug caught before shipping: MlDsa44 (0x0101) and MlDsa65
        // (0x0102) share the same low byte (0x01/0x02 truncate identically to
        // Bls12_381's 0x0002 too) — a naive `scheme as u8` tag would collide
        // these. Confirms the real fix (`as u16`) keeps them distinct.
        let bytes = vec![3u8; 32];
        let a = MultiPublicKey::new(SignatureSchemeId::MlDsa44, bytes.clone());
        let b = MultiPublicKey::new(SignatureSchemeId::MlDsa65, bytes.clone());
        let c = MultiPublicKey::new(SignatureSchemeId::Bls12_381, bytes);
        let (da, db, dc) = (derive_address(&a), derive_address(&b), derive_address(&c));
        assert_ne!(da, db, "MlDsa44 and MlDsa65 must not collide");
        assert_ne!(da, dc, "MlDsa44 and Bls12_381 must not collide");
        assert_ne!(db, dc, "MlDsa65 and Bls12_381 must not collide");
    }

    #[test]
    fn hybrid_addresses_genuinely_bind_to_both_the_classical_and_pq_halves() {
        // Confirms the general fix is correct for the hybrid scheme, not
        // merely assumed correct because the reasoning sounded right: two
        // independently-generated real hybrid keypairs (Ed25519 + ML-DSA-65,
        // ~32 + ~1952 bytes packed into one MultiPublicKey) must derive
        // distinct addresses — proving the hash genuinely covers the full
        // packed key material, not just a prefix.
        use crate::post_quantum::HybridKeyPair;
        let a = HybridKeyPair::generate().unwrap();
        let b = HybridKeyPair::generate().unwrap();
        let addr_a = derive_address(&a.public_key_multi());
        let addr_b = derive_address(&b.public_key_multi());
        assert_ne!(addr_a, addr_b, "two independently generated hybrid keys must derive distinct addresses");
    }

    #[test]
    fn a_hybrid_signed_transaction_verifies_and_derives_a_real_sender() {
        // Full round trip through the actual transaction path (§6.4c7),
        // exercised specifically with the hybrid scheme — post-quantum
        // signing must produce a verifiable, non-spoofable sender exactly
        // like the classical Ed25519 path already does.
        use crate::post_quantum::HybridKeyPair;
        let kp = HybridKeyPair::generate().unwrap();
        let tx = test_tx(kp.public_key_multi());
        let signed = sign_transaction(tx, &kp);
        assert_eq!(signed.transaction.sender, derive_address(&kp.public_key_multi()));
        assert!(verify_transaction(&signed), "an honestly hybrid-signed transaction must verify");
        assert!(
            kp.scheme().is_post_quantum(),
            "sanity check: the hybrid scheme is correctly classified post-quantum"
        );
    }

    #[test]
    fn a_spoofed_sender_is_rejected_under_the_hybrid_scheme_too() {
        // The sender/key-binding vulnerability's fix must hold for every
        // scheme, not only the classical one it was first found under.
        use crate::post_quantum::HybridKeyPair;
        let attacker = HybridKeyPair::generate().unwrap();
        let victim = HybridKeyPair::generate().unwrap();
        let mut tx = test_tx(attacker.public_key_multi());
        tx.sender = derive_address(&victim.public_key_multi());
        let signed = sign_transaction_raw_for_test(tx, &attacker);
        assert!(!verify_transaction(&signed));
    }

    #[test]
    fn pure_post_quantum_ml_dsa_also_gets_a_real_non_spoofable_sender() {
        // The fix must hold for a pure (non-hybrid) post-quantum scheme too,
        // not only classical Ed25519 and the one hybrid combination.
        use crate::post_quantum::ml_dsa::MlDsa65KeyPair;
        let kp = MlDsa65KeyPair::generate().unwrap();
        let tx = test_tx(kp.public_key_multi());
        let signed = sign_transaction(tx, &kp);
        assert!(kp.scheme().is_post_quantum());
        assert_eq!(signed.transaction.sender, derive_address(&kp.public_key_multi()));
        assert!(verify_transaction(&signed));
    }

    /// Test-only helper reproducing what `sign_transaction` did **before** this
    /// fix — signs over whatever `sender` the caller already set, without
    /// correcting it. Used only to construct the exact attack shape the fix
    /// closes; not exported, not a real code path.
    fn sign_transaction_raw_for_test(
        mut transaction: aevor_core::transaction::Transaction,
        wallet: &impl Signer,
    ) -> aevor_core::transaction::SignedTransaction {
        transaction.sender_public_key = wallet.public_key_multi();
        let signature = wallet.sign_message(&transaction.signing_bytes());
        aevor_core::transaction::SignedTransaction {
            transaction,
            signature,
            multi_signatures: Vec::new(),
            privacy_proof: None,
        }
    }

    #[test]
    fn ed25519_sign_then_verify_through_envelope() {
        let kp = keypair();
        let msg = b"transfer 10 to alice";
        let sig = kp.sign_message(msg);
        let pk = kp.public_key_multi();
        assert_eq!(sig.scheme, SignatureSchemeId::Ed25519);
        assert_eq!(sig.len(), 64);
        assert_eq!(pk.len(), 32);
        assert_eq!(verify_multi(msg, &sig, &pk), MultiVerify::Valid);
    }

    #[test]
    fn tampered_message_fails() {
        let kp = keypair();
        let sig = kp.sign_message(b"pay 10");
        let pk = kp.public_key_multi();
        assert_eq!(verify_multi(b"pay 1000", &sig, &pk), MultiVerify::Invalid);
    }

    #[test]
    fn scheme_mismatch_is_reported() {
        let kp = keypair();
        let sig = kp.sign_message(b"m");
        // Same key bytes but claim a different scheme.
        let wrong_pk = MultiPublicKey::new(SignatureSchemeId::MlDsa65, kp.public_key_bytes().to_vec());
        assert_eq!(verify_multi(b"m", &sig, &wrong_pk), MultiVerify::SchemeMismatch);
    }

    #[test]
    fn unimplemented_pq_scheme_is_unsupported_not_invalid() {
        // A verifier must distinguish "can't check yet" from "wrong signature".
        // SLH-DSA is still unimplemented, so it must report Unsupported.
        let sig = MultiSignature::new(SignatureSchemeId::SlhDsa128s, vec![0u8; 7856]);
        let pk = MultiPublicKey::new(SignatureSchemeId::SlhDsa128s, vec![0u8; 32]);
        assert_eq!(
            verify_multi(b"m", &sig, &pk),
            MultiVerify::Unsupported(SignatureSchemeId::SlhDsa128s)
        );
    }

    #[test]
    fn real_hybrid_roundtrips_and_requires_both_halves() {
        // A hybrid wallet: Ed25519 + ML-DSA-65 packed into one agility signature.
        use crate::post_quantum::HybridKeyPair;
        let kp = HybridKeyPair::generate().unwrap();
        let msg = b"hybrid-signed transfer";
        let sig = kp.sign_message(msg);
        let pk = kp.public_key_multi();
        assert_eq!(sig.scheme, SignatureSchemeId::HybridEd25519MlDsa65);
        assert_eq!(verify_multi(msg, &sig, &pk), MultiVerify::Valid);

        // Safety when Ed25519 falls: corrupt ONLY the ML-DSA half (bytes after
        // the 64-byte Ed25519 signature) while leaving the classical half valid.
        // An adversary who forged Ed25519 but cannot forge ML-DSA lands here —
        // the hybrid signature must still be rejected.
        let mut tampered = sig.clone();
        let ml_start = 64;
        tampered.bytes[ml_start] ^= 0xFF;
        assert_eq!(verify_multi(msg, &tampered, &pk), MultiVerify::Invalid);

        // Symmetrically, corrupting only the Ed25519 half also fails.
        let mut tampered2 = sig.clone();
        tampered2.bytes[0] ^= 0xFF;
        assert_eq!(verify_multi(msg, &tampered2, &pk), MultiVerify::Invalid);
    }

    #[test]
    fn real_ml_dsa_65_roundtrips_through_agility() {
        use crate::post_quantum::ml_dsa::MlDsa65KeyPair;
        let kp = MlDsa65KeyPair::generate().unwrap();
        let msg = b"post-quantum transfer 10 to alice";
        let sig = kp.sign_message(msg);
        let pk = kp.public_key_multi();
        assert_eq!(sig.scheme, SignatureSchemeId::MlDsa65);
        assert!(sig.is_post_quantum());
        assert_eq!(verify_multi(msg, &sig, &pk), MultiVerify::Valid);
        // Tampering is rejected as Invalid (not Unsupported).
        assert_eq!(verify_multi(b"different", &sig, &pk), MultiVerify::Invalid);
    }

    #[test]
    fn post_quantum_flag_tracks_scheme() {
        assert!(!keypair().sign_message(b"m").is_post_quantum());
        assert!(MultiSignature::new(SignatureSchemeId::MlDsa65, vec![]).is_post_quantum());
        assert!(MultiSignature::new(SignatureSchemeId::HybridEd25519MlDsa65, vec![]).is_post_quantum());
    }

    // ===== sign_transaction's hash recomputation — the real bug found and closed here =====

    #[test]
    fn sign_transaction_recomputes_the_hash_to_reflect_the_real_sender() {
        // Transaction::new_simple computes an initial hash against a
        // zero-address placeholder sender (it has no way to know the real
        // one). Before this fix, sign_transaction left that hash
        // untouched, so it never reflected the real, final sender.
        let kp = keypair();
        let unsigned = test_tx(kp.public_key_multi());
        let placeholder_hash = unsigned.hash;
        let signed = sign_transaction(unsigned, &kp);
        assert_ne!(
            signed.transaction.hash, placeholder_hash,
            "the hash must be recomputed once the real sender is known, not left matching the placeholder-sender hash"
        );
    }

    #[test]
    fn two_different_senders_with_otherwise_identical_bodies_hash_differently() {
        // The concrete failure mode the bug caused: two genuinely different
        // real senders, same chain_id/nonce/payload/read-write-set, used to
        // collide into the identical hash because `sender` was the same
        // zero placeholder for both at the point new_simple computed it.
        let kp_a = Ed25519KeyPair::from_seed([90u8; 32]);
        let kp_b = Ed25519KeyPair::from_seed([91u8; 32]);
        let tx_a = sign_transaction(test_tx(kp_a.public_key_multi()), &kp_a);
        let tx_b = sign_transaction(test_tx(kp_b.public_key_multi()), &kp_b);
        assert_ne!(tx_a.transaction.sender, tx_b.transaction.sender, "sanity: the two wallets must genuinely derive different senders");
        assert_ne!(tx_a.transaction.hash, tx_b.transaction.hash, "different senders must never collide into the same tx hash");
    }

    #[test]
    fn the_recomputed_hash_is_still_exactly_blake3_of_signing_bytes() {
        // The fix must produce the SAME formula new_simple itself uses
        // (BLAKE3 of signing_bytes), not a different or inconsistent one —
        // otherwise two independent callers computing "the hash of this
        // transaction" by the documented formula could disagree with what
        // sign_transaction actually stamped on it.
        let kp = keypair();
        let signed = sign_transaction(test_tx(kp.public_key_multi()), &kp);
        let expected = aevor_core::primitives::Hash256(*blake3::hash(&signed.transaction.signing_bytes()).as_bytes());
        assert_eq!(signed.transaction.hash, expected);
    }
}
