//! Real Intel SGX DCAP (ECDSA) quote verification — pure Rust, no SGX SDK.
//!
//! A DCAP v3 quote is a fixed binary layout:
//!
//! | offset | size | field |
//! |--------|------|-------|
//! | 0      | 48   | quote header (version, attestation key type, QE SVN/vendor) |
//! | 48     | 384  | ISV enclave report body |
//! | 432    | 4    | signature data length |
//! | 436    | …    | signature data |
//!
//! Inside the report body (relative offsets): `MRENCLAVE` at 64, `MRSIGNER` at 128,
//! `ISVPRODID` at 256, `ISVSVN` at 258, `REPORT_DATA` (64 bytes) at 320. The
//! signature data begins with the ECDSA-P256 signature over `header ‖ report_body`,
//! then the 64-byte attestation public key, then the Quoting Enclave's own report
//! and signature.
//!
//! Verification performed here, from the pinned root down to the quote:
//! 1. the PCK certificate chain carried in the quote ends in the pinned Intel SGX
//!    root, and every link is signed by a certificate authority above it;
//! 2. the PCK key signs the Quoting Enclave's report. Without this step a genuine
//!    chain, which anyone can copy, could be attached to a made-up quote;
//! 3. that report names Intel's own Quoting Enclave;
//! 4. it binds the attestation key: `SHA-256(att_pub_key ‖ qe_auth_data)` equals
//!    the first 32 bytes of its `REPORT_DATA`;
//! 5. the attestation key signs `quote[0..432]`;
//! 6. the enclave is not a debug enclave, whose memory its host can read.
//!
//! Not checked: certificate expiry and Intel's revocation and TCB lists. They
//! depend on the time and on outside data, so validators could disagree.

use sha2::{Digest, Sha256};

use crate::registry::VerifiedEnclave;
use crate::{TeeError, TeeResult};
use aevor_core::tee::TeePlatform;

const HEADER_LEN: usize = 48;
const REPORT_BODY_LEN: usize = 384;
const SIGNED_LEN: usize = HEADER_LEN + REPORT_BODY_LEN; // 432
const MRENCLAVE_OFF: usize = HEADER_LEN + 64;
const MRSIGNER_OFF: usize = HEADER_LEN + 128;
const ISV_PROD_ID_OFF: usize = HEADER_LEN + 256;
const ISV_SVN_OFF: usize = HEADER_LEN + 258;
const REPORT_DATA_OFF: usize = HEADER_LEN + 320;
const QE_REPORT_DATA_REL: usize = 320;
const QE_MRSIGNER_REL: usize = 128;
const ATTRIBUTES_OFF: usize = HEADER_LEN + 48;
/// `SGX_FLAGS_DEBUG`, in the first byte of the enclave attributes.
const FLAG_DEBUG: u8 = 0x02;
/// Certification data holding the PCK certificate chain in PEM.
const CERT_TYPE_PCK_CHAIN: u16 = 5;
/// `MRSIGNER` of Intel's Quoting Enclave.
const INTEL_QE_SIGNER: [u8; 32] = [
    0x8c, 0x4f, 0x57, 0x75, 0xd7, 0x96, 0x50, 0x3e, 0x96, 0x13, 0x7f, 0x77, 0xc6, 0x8a, 0x82, 0x9a,
    0x00, 0x56, 0xac, 0x8d, 0xed, 0x70, 0x14, 0x0b, 0x08, 0x1b, 0x09, 0x44, 0x90, 0xc5, 0x7b, 0xff,
];

fn fail(reason: impl Into<String>) -> TeeError {
    TeeError::AttestationFailed { reason: reason.into() }
}

fn slice(q: &[u8], off: usize, len: usize) -> TeeResult<&[u8]> {
    q.get(off..off + len).ok_or_else(|| fail("SGX quote truncated"))
}

/// Structural details extracted from a quote, before policy is applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SgxQuote {
    /// Enclave code measurement.
    pub mr_enclave: Vec<u8>,
    /// Enclave signer measurement.
    pub mr_signer: Vec<u8>,
    /// ISV product id.
    pub isv_prod_id: u16,
    /// ISV security version number.
    pub isv_svn: u16,
    /// The 64-byte `REPORT_DATA` the enclave bound into the quote.
    pub report_data: Vec<u8>,
}

/// Verify a DCAP v3 quote down from the pinned Intel SGX root.
///
/// Returns the normalized [`VerifiedEnclave`] with measurements
/// `[MRENCLAVE, MRSIGNER]` and `user_data` set to the bound `REPORT_DATA`.
///
/// # Errors
/// Returns [`TeeError::AttestationFailed`] if any step in the module description
/// fails.
pub fn verify_quote(quote: &[u8], trusted_root_sha256: &[u8; 32]) -> TeeResult<VerifiedEnclave> {
    verify_quote_from(quote, trusted_root_sha256, &INTEL_QE_SIGNER)
}

/// The certificate chain in the quote's certification data, leaf first.
fn pck_chain(certification: &[u8]) -> TeeResult<Vec<Vec<u8>>> {
    let kind = u16::from_le_bytes(slice(certification, 0, 2)?.try_into().map_err(|_| fail("bad certification type"))?);
    if kind != CERT_TYPE_PCK_CHAIN {
        return Err(fail(format!("SGX quote carries certification type {kind}, not a PCK certificate chain")));
    }
    let len = u32::from_le_bytes(slice(certification, 2, 4)?.try_into().map_err(|_| fail("bad certification length"))?);
    let pem = slice(certification, 6, len as usize)?;
    x509_parser::pem::Pem::iter_from_buffer(pem)
        .map(|p| p.map(|p| p.contents).map_err(|e| fail(format!("PCK chain PEM: {e}"))))
        .collect()
}

/// Check an ECDSA P-256 signature given as raw `r ‖ s`, by a raw or SEC1 key.
fn verify_p256(key: &[u8], message: &[u8], signature: &[u8], what: &str) -> TeeResult<()> {
    use p256::ecdsa::signature::Verifier as _;

    let mut sec1 = Vec::with_capacity(65);
    if key.len() == 64 {
        sec1.push(0x04); // the quote stores x ‖ y without the point prefix
    }
    sec1.extend_from_slice(key);
    let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).map_err(|e| fail(format!("{what}: invalid key: {e}")))?;
    let signature =
        p256::ecdsa::Signature::from_slice(signature).map_err(|e| fail(format!("{what}: bad signature encoding: {e}")))?;
    key.verify(message, &signature).map_err(|e| fail(format!("{what}: signature invalid: {e}")))
}

fn verify_quote_from(quote: &[u8], trusted_root_sha256: &[u8; 32], qe_signer: &[u8; 32]) -> TeeResult<VerifiedEnclave> {
    use x509_parser::prelude::*;

    if quote.len() < SIGNED_LEN + 4 {
        return Err(fail("SGX quote shorter than header + report body"));
    }
    let sig_len = u32::from_le_bytes(
        slice(quote, SIGNED_LEN, 4)?.try_into().map_err(|_| fail("bad signature length"))?,
    ) as usize;
    let sig_data = quote
        .get(SIGNED_LEN + 4..SIGNED_LEN + 4 + sig_len)
        .ok_or_else(|| fail("signature data truncated"))?;
    // signature(64) ‖ att_pub_key(64) ‖ qe_report(384) ‖ qe_report_sig(64) ‖ auth…
    if sig_data.len() < 64 + 64 + REPORT_BODY_LEN + 64 + 2 {
        return Err(fail("SGX signature data too short"));
    }
    let signature = &sig_data[0..64];
    let att_pub_key = &sig_data[64..128];
    let qe_report = &sig_data[128..128 + REPORT_BODY_LEN];
    let auth_off = 128 + REPORT_BODY_LEN + 64;
    let auth_len = u16::from_le_bytes(
        sig_data
            .get(auth_off..auth_off + 2)
            .ok_or_else(|| fail("auth data length truncated"))?
            .try_into()
            .map_err(|_| fail("bad auth length"))?,
    ) as usize;
    let qe_auth_data = sig_data
        .get(auth_off + 2..auth_off + 2 + auth_len)
        .ok_or_else(|| fail("QE auth data truncated"))?;

    // From the root down: chain, Quoting Enclave report, attestation key, quote.
    let qe_report_signature = &sig_data[128 + REPORT_BODY_LEN..auth_off];
    let chain = pck_chain(sig_data.get(auth_off + 2 + auth_len..).ok_or_else(|| fail("certification data truncated"))?)?;
    verify_pck_chain(&chain, trusted_root_sha256)?;
    let (_, pck) = X509Certificate::from_der(&chain[0]).map_err(|e| fail(format!("parse PCK certificate: {e}")))?;
    verify_p256(
        pck.public_key().subject_public_key.data.as_ref(),
        qe_report,
        qe_report_signature,
        "SGX Quoting Enclave report",
    )?;
    if slice(qe_report, QE_MRSIGNER_REL, 32)? != qe_signer {
        return Err(fail("the quote does not come from Intel's Quoting Enclave"));
    }
    verify_p256(att_pub_key, &quote[0..SIGNED_LEN], signature, "SGX quote")?;
    if quote[ATTRIBUTES_OFF] & FLAG_DEBUG != 0 {
        return Err(fail("SGX debug enclave"));
    }

    // The QE report must bind the attestation key.
    let mut h = Sha256::new();
    h.update(att_pub_key);
    h.update(qe_auth_data);
    let expected: [u8; 32] = h.finalize().into();
    let qe_report_data = qe_report
        .get(QE_REPORT_DATA_REL..QE_REPORT_DATA_REL + 32)
        .ok_or_else(|| fail("QE report truncated"))?;
    if qe_report_data != expected {
        return Err(fail("QE report does not bind the attestation key"));
    }

    let parsed = SgxQuote {
        mr_enclave: slice(quote, MRENCLAVE_OFF, 32)?.to_vec(),
        mr_signer: slice(quote, MRSIGNER_OFF, 32)?.to_vec(),
        isv_prod_id: u16::from_le_bytes(
            slice(quote, ISV_PROD_ID_OFF, 2)?.try_into().map_err(|_| fail("bad prod id"))?,
        ),
        isv_svn: u16::from_le_bytes(
            slice(quote, ISV_SVN_OFF, 2)?.try_into().map_err(|_| fail("bad svn"))?,
        ),
        report_data: slice(quote, REPORT_DATA_OFF, 64)?.to_vec(),
    };

    Ok(VerifiedEnclave {
        platform: TeePlatform::IntelSgx,
        measurements: vec![parsed.mr_enclave.clone(), parsed.mr_signer.clone()],
        user_data: parsed.report_data,
        nonce: Vec::new(),
        timestamp_ms: None,
        security_version: Some(u64::from(parsed.isv_svn)),
    })
}

/// Validate a PCK certificate chain (leaf → … → root), checking each link's
/// signature and that the root matches `trusted_root_sha256` — the Intel SGX Root
/// CA fingerprint the network pins by configuration.
///
/// # Errors
/// Returns [`TeeError::AttestationFailed`] if the chain is empty, a link fails to
/// parse or verify, or the root does not match the pinned fingerprint.
pub fn verify_pck_chain(chain_der: &[Vec<u8>], trusted_root_sha256: &[u8; 32]) -> TeeResult<()> {
    use x509_parser::prelude::*;

    if chain_der.is_empty() {
        return Err(fail("empty PCK certificate chain"));
    }
    let root = chain_der.last().ok_or_else(|| fail("empty PCK chain"))?;
    let root_fp: [u8; 32] = Sha256::digest(root).into();
    if root_fp != *trusted_root_sha256 {
        return Err(fail("PCK chain root does not match the pinned Intel SGX root"));
    }
    // Each certificate must be signed by the next one up (leaf first).
    for i in 0..chain_der.len().saturating_sub(1) {
        let (_, cert) = X509Certificate::from_der(&chain_der[i])
            .map_err(|e| fail(format!("parse PCK cert {i}: {e}")))?;
        let (_, issuer) = X509Certificate::from_der(&chain_der[i + 1])
            .map_err(|e| fail(format!("parse PCK issuer {i}: {e}")))?;
        if !issuer.is_ca() {
            return Err(fail(format!("PCK chain link {i} is not issued by a certificate authority")));
        }
        cert.verify_signature(Some(issuer.public_key()))
            .map_err(|e| fail(format!("PCK chain link {i} invalid: {e}")))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::Signer as _, Signature, SigningKey};
    use p256::pkcs8::DecodePrivateKey as _;

    const TEST_QE: [u8; 32] = [0x51; 32];
    const BOUND: [u8; 64] = [0xAB; 64];

    struct Machine {
        pck: SigningKey,
        chain_pem: String,
        root: [u8; 32],
    }

    /// A root, a leaf issued by it, and the leaf's key: Intel's hierarchy in small.
    fn machine() -> Machine {
        let root_key = rcgen::KeyPair::generate().unwrap();
        let mut root = rcgen::CertificateParams::new(vec![]).unwrap();
        root.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let root = root.self_signed(&root_key).unwrap();
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec![]).unwrap().signed_by(&leaf_key, &root, &root_key).unwrap();
        Machine {
            pck: SigningKey::from_pkcs8_der(&leaf_key.serialize_der()).unwrap(),
            chain_pem: leaf.pem() + &root.pem(),
            root: Sha256::digest(root.der()).into(),
        }
    }

    /// A quote whose Quoting Enclave report is signed by `qe_key`.
    fn quote(qe_key: &SigningKey, chain_pem: &str, qe_signer: [u8; 32], attributes: u8) -> Vec<u8> {
        let attestation = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let point = attestation.verifying_key().to_encoded_point(false);
        let raw_key = &point.as_bytes()[1..];
        let mut q = vec![0u8; SIGNED_LEN];
        q[MRENCLAVE_OFF..MRENCLAVE_OFF + 32].copy_from_slice(&[0x11; 32]);
        q[MRSIGNER_OFF..MRSIGNER_OFF + 32].copy_from_slice(&[0x22; 32]);
        q[ATTRIBUTES_OFF] = attributes;
        q[REPORT_DATA_OFF..REPORT_DATA_OFF + 64].copy_from_slice(&BOUND);
        let signature: Signature = attestation.sign(&q);

        let mut qe_report = vec![0u8; REPORT_BODY_LEN];
        qe_report[QE_MRSIGNER_REL..QE_MRSIGNER_REL + 32].copy_from_slice(&qe_signer);
        qe_report[QE_REPORT_DATA_REL..QE_REPORT_DATA_REL + 32].copy_from_slice(&Sha256::digest(raw_key));
        let qe_signature: Signature = qe_key.sign(&qe_report);

        let mut data = signature.to_bytes().to_vec();
        data.extend_from_slice(raw_key);
        data.extend_from_slice(&qe_report);
        data.extend_from_slice(&qe_signature.to_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&CERT_TYPE_PCK_CHAIN.to_le_bytes());
        data.extend_from_slice(&u32::try_from(chain_pem.len()).unwrap().to_le_bytes());
        data.extend_from_slice(chain_pem.as_bytes());
        q.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
        q.extend_from_slice(&data);
        q
    }

    #[test]
    fn a_genuine_quote_verifies_from_the_root_down() {
        let m = machine();
        let q = quote(&m.pck, &m.chain_pem, TEST_QE, 0);
        let v = verify_quote_from(&q, &m.root, &TEST_QE).expect("genuine quote");
        assert_eq!(v.measurements, vec![vec![0x11; 32], vec![0x22; 32]]);
        assert_eq!(v.user_data, BOUND.to_vec());

        let mut changed = q;
        changed[REPORT_DATA_OFF] ^= 1;
        assert!(verify_quote_from(&changed, &m.root, &TEST_QE).is_err());
    }

    /// Certificate chains are public. Copying one onto a quote made with one's
    /// own key must not make it genuine.
    #[test]
    fn a_copied_certificate_chain_does_not_make_a_quote_genuine() {
        let m = machine();
        let attacker = SigningKey::from_slice(&[9u8; 32]).unwrap();
        let q = quote(&attacker, &m.chain_pem, TEST_QE, 0);
        let refused = verify_quote_from(&q, &m.root, &TEST_QE).unwrap_err().to_string();
        assert!(refused.contains("Quoting Enclave report"), "{refused}");
    }

    #[test]
    fn another_root_another_quoting_enclave_and_debug_enclaves_are_refused() {
        let m = machine();
        let good = quote(&m.pck, &m.chain_pem, TEST_QE, 0);
        assert!(verify_quote_from(&good, &[0; 32], &TEST_QE).is_err(), "another root");
        assert!(verify_quote(&good, &m.root).is_err(), "not Intel's Quoting Enclave");
        let debug = quote(&m.pck, &m.chain_pem, TEST_QE, FLAG_DEBUG);
        assert!(verify_quote_from(&debug, &m.root, &TEST_QE).is_err(), "debug enclave");
    }

    #[test]
    fn truncated_quotes_are_rejected() {
        let m = machine();
        let q = quote(&m.pck, &m.chain_pem, TEST_QE, 0);
        for len in [0, 100, SIGNED_LEN, SIGNED_LEN + 4, SIGNED_LEN + 200, q.len() - m.chain_pem.len(), q.len() - 1] {
            assert!(verify_quote_from(&q[..len], &m.root, &TEST_QE).is_err(), "{len} bytes");
        }
    }

    #[test]
    fn the_pck_chain_needs_the_pinned_root_and_real_authorities() {
        assert!(verify_pck_chain(&[], &[0u8; 32]).is_err());
        assert!(verify_pck_chain(&[vec![1u8; 64]], &[0u8; 32]).is_err());
        // An ordinary certificate, even one issued under the root, may not issue others.
        let key = rcgen::KeyPair::generate().unwrap();
        let plain = rcgen::CertificateParams::new(vec![]).unwrap().self_signed(&key).unwrap();
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec![]).unwrap().signed_by(&leaf_key, &plain, &key).unwrap();
        let root: [u8; 32] = Sha256::digest(plain.der()).into();
        assert!(verify_pck_chain(&[leaf.der().to_vec(), plain.der().to_vec()], &root).is_err());
    }
}
