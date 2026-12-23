//! Real AMD SEV-SNP attestation report verification — pure Rust.
//!
//! An SNP attestation report is a fixed 1184-byte structure. The fields this
//! verifier depends on (absolute offsets, little-endian):
//!
//! | offset | size | field |
//! |--------|------|-------|
//! | 0      | 4    | version |
//! | 4      | 4    | guest SVN |
//! | 8      | 8    | policy |
//! | 48     | 4    | VMPL |
//! | 80     | 64   | `REPORT_DATA` (guest-supplied binding) |
//! | 144    | 48   | `MEASUREMENT` (launch measurement of the guest image) |
//! | 192    | 32   | host data |
//! | 384    | 8    | reported TCB |
//! | 416    | 64   | chip id |
//! | 672    | 512  | signature (ECDSA P-384, r ‖ s little-endian, zero-padded) |
//!
//! The signature covers bytes `[0, 672)` and is made by the VCEK — the
//! chip-and-TCB-specific key whose certificate is issued by AMD's Key Distribution
//! Service. [`verify_vcek`] checks that certificate against AMD's signing
//! certificate for the processor line, and [`verify_report`] the report against it.
//!
//! Not checked: certificate expiry, revocation and minimum firmware versions. They
//! depend on the time and on outside data, so validators could disagree.

use crate::registry::VerifiedEnclave;
use crate::{TeeError, TeeResult};
use aevor_core::tee::TeePlatform;

/// Total size of an SEV-SNP attestation report.
pub const REPORT_LEN: usize = 1184;
/// The report region covered by the signature.
pub const SIGNED_LEN: usize = 672;
const REPORT_DATA_OFF: usize = 80;
const MEASUREMENT_OFF: usize = 144;
const HOST_DATA_OFF: usize = 192;
const CHIP_ID_OFF: usize = 416;
const SIG_OFF: usize = 672;
/// P-384 component width inside the 512-byte signature field.
const SIG_COMPONENT_LEN: usize = 72;
/// Guest policy bit that lets the host read the guest's memory.
const POLICY_DEBUG: u64 = 1 << 19;
/// `63da758d-e664-4564-adc5-f4b93be8accd`, the VCEK entry in a certificate table.
const VCEK_GUID: [u8; 16] =
    [0x63, 0xda, 0x75, 0x8d, 0xe6, 0x64, 0x45, 0x64, 0xad, 0xc5, 0xf4, 0xb9, 0x3b, 0xe8, 0xac, 0xcd];

fn fail(reason: impl Into<String>) -> TeeError {
    TeeError::AttestationFailed { reason: reason.into() }
}

/// Fields parsed out of an SNP report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnpReport {
    /// Report format version.
    pub version: u32,
    /// Guest security version number.
    pub guest_svn: u32,
    /// Guest policy bits.
    pub policy: u64,
    /// Launch measurement of the guest image (48 bytes).
    pub measurement: Vec<u8>,
    /// Guest-supplied 64-byte binding data.
    pub report_data: Vec<u8>,
    /// Host-supplied data (32 bytes).
    pub host_data: Vec<u8>,
    /// Chip identifier (64 bytes).
    pub chip_id: Vec<u8>,
}

/// Parse an SNP report without verifying its signature. Useful for inspection;
/// consensus paths must use [`verify_report`].
///
/// # Errors
/// Returns [`TeeError::AttestationFailed`] if the report is not [`REPORT_LEN`] bytes.
pub fn parse_report(report: &[u8]) -> TeeResult<SnpReport> {
    if report.len() < REPORT_LEN {
        return Err(fail("SEV-SNP report shorter than 1184 bytes"));
    }
    let u32_at = |o: usize| -> u32 {
        u32::from_le_bytes([report[o], report[o + 1], report[o + 2], report[o + 3]])
    };
    let u64_at = |o: usize| -> u64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&report[o..o + 8]);
        u64::from_le_bytes(b)
    };
    Ok(SnpReport {
        version: u32_at(0),
        guest_svn: u32_at(4),
        policy: u64_at(8),
        measurement: report[MEASUREMENT_OFF..MEASUREMENT_OFF + 48].to_vec(),
        report_data: report[REPORT_DATA_OFF..REPORT_DATA_OFF + 64].to_vec(),
        host_data: report[HOST_DATA_OFF..HOST_DATA_OFF + 32].to_vec(),
        chip_id: report[CHIP_ID_OFF..CHIP_ID_OFF + 64].to_vec(),
    })
}

/// The VCEK certificate (DER) in the certificate table a host hands its guest:
/// entries of GUID, offset and length, ended by an all-zero one.
#[must_use]
pub fn vcek_from_table(table: &[u8]) -> Option<Vec<u8>> {
    // The same GUID with its first three fields in little-endian order, which
    // is how some hosts write it.
    let g = VCEK_GUID;
    let swapped = [g[3], g[2], g[1], g[0], g[5], g[4], g[7], g[6], g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]];
    let number = |b: &[u8]| Some(u32::from_le_bytes(b.try_into().ok()?) as usize);
    (0..table.len() / 24)
        .map(|i| &table[i * 24..(i + 1) * 24])
        .take_while(|entry| entry[..16] != [0; 16])
        .find(|entry| entry[..16] == VCEK_GUID || entry[..16] == swapped)
        .and_then(|entry| {
            let (offset, len) = (number(&entry[16..20])?, number(&entry[20..24])?);
            table.get(offset..offset.checked_add(len)?).map(<[u8]>::to_vec)
        })
}

/// Check that `vcek_der` was issued by AMD's signing certificate `issuer_der`.
/// AMD signs with RSA-PSS and SHA-384, which `x509-parser` does not support.
///
/// # Errors
/// Returns [`TeeError::AttestationFailed`] if either certificate is malformed or
/// the signature does not verify.
pub fn verify_vcek(vcek_der: &[u8], issuer_der: &[u8]) -> TeeResult<()> {
    use x509_parser::prelude::*;

    let (_, cert) = X509Certificate::from_der(vcek_der).map_err(|e| fail(format!("parse VCEK: {e}")))?;
    let (_, issuer) = X509Certificate::from_der(issuer_der).map_err(|e| fail(format!("parse AMD certificate: {e}")))?;
    ring::signature::UnparsedPublicKey::new(
        &ring::signature::RSA_PSS_2048_8192_SHA384,
        issuer.public_key().subject_public_key.data.as_ref(),
    )
    .verify(cert.tbs_certificate.as_ref(), cert.signature_value.data.as_ref())
    .map_err(|_| fail("VCEK not issued by the configured AMD certificate"))
}

/// Verify an SNP report's signature against the VCEK certificate (DER) issued by
/// AMD's Key Distribution Service, and return the normalized enclave identity with
/// measurement `[MEASUREMENT]` and `user_data` set to `REPORT_DATA`.
///
/// # Errors
/// Returns [`TeeError::AttestationFailed`] if the report is malformed, the VCEK
/// certificate cannot be parsed as P-384, or the signature does not verify.
pub fn verify_report(report: &[u8], vcek_der: &[u8]) -> TeeResult<VerifiedEnclave> {
    use p384::ecdsa::signature::Verifier as _;
    use x509_parser::prelude::*;

    let parsed = parse_report(report)?;
    if parsed.policy & POLICY_DEBUG != 0 {
        return Err(fail("SEV-SNP guest allows debugging"));
    }

    // The signature field stores r and s as little-endian, zero-padded to 72 bytes.
    let sig_field = report
        .get(SIG_OFF..SIG_OFF + 2 * SIG_COMPONENT_LEN)
        .ok_or_else(|| fail("SNP signature field truncated"))?;
    let mut r = sig_field[0..SIG_COMPONENT_LEN].to_vec();
    let mut s = sig_field[SIG_COMPONENT_LEN..2 * SIG_COMPONENT_LEN].to_vec();
    r.reverse(); // → big-endian
    s.reverse();
    // P-384 components are 48 bytes; the field is zero-padded above that.
    if r[..SIG_COMPONENT_LEN - 48].iter().any(|b| *b != 0)
        || s[..SIG_COMPONENT_LEN - 48].iter().any(|b| *b != 0)
    {
        return Err(fail("SNP signature components exceed P-384 width"));
    }
    let mut raw = Vec::with_capacity(96);
    raw.extend_from_slice(&r[SIG_COMPONENT_LEN - 48..]);
    raw.extend_from_slice(&s[SIG_COMPONENT_LEN - 48..]);
    let sig = p384::ecdsa::Signature::from_slice(&raw)
        .map_err(|e| fail(format!("bad SNP signature encoding: {e}")))?;

    let (_, cert) =
        X509Certificate::from_der(vcek_der).map_err(|e| fail(format!("parse VCEK: {e}")))?;
    let point = cert.public_key().subject_public_key.data.as_ref();
    let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(point)
        .map_err(|e| fail(format!("VCEK key is not P-384: {e}")))?;

    key.verify(&report[0..SIGNED_LEN], &sig)
        .map_err(|e| fail(format!("SNP report signature invalid: {e}")))?;

    Ok(VerifiedEnclave {
        platform: TeePlatform::AmdSev,
        measurements: vec![parsed.measurement],
        user_data: parsed.report_data,
        nonce: Vec::new(),
        timestamp_ms: None,
        security_version: Some(u64::from(parsed.guest_svn)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_reports_are_rejected() {
        assert!(parse_report(&[]).is_err());
        assert!(parse_report(&[0u8; 100]).is_err());
        assert!(verify_report(&[0u8; 100], &[0u8; 10]).is_err());
    }

    #[test]
    fn parses_measurement_and_report_data_at_the_right_offsets() {
        let mut r = vec![0u8; REPORT_LEN];
        r[0..4].copy_from_slice(&2u32.to_le_bytes()); // version
        r[REPORT_DATA_OFF..REPORT_DATA_OFF + 64].copy_from_slice(&[0xAB; 64]);
        r[MEASUREMENT_OFF..MEASUREMENT_OFF + 48].copy_from_slice(&[0xCD; 48]);
        let p = parse_report(&r).unwrap();
        assert_eq!(p.version, 2);
        assert_eq!(p.report_data, vec![0xAB; 64]);
        assert_eq!(p.measurement, vec![0xCD; 48]);
        assert_eq!(p.measurement.len(), 48, "SNP measurement is 48 bytes");
    }

    // Made with OpenSSL: an RSA-4096 certificate standing in for AMD's, a P-384
    // certificate it issued with RSA-PSS, and a report signed by that key. The
    // private keys were not kept.
    const ISSUER: &[u8] = include_bytes!("../../tests/fixtures/snp_issuer_cert.bin");
    const VCEK: &[u8] = include_bytes!("../../tests/fixtures/snp_vcek_cert.bin");
    const REPORT: &[u8] = include_bytes!("../../tests/fixtures/snp_report.bin");
    const DEBUG_REPORT: &[u8] = include_bytes!("../../tests/fixtures/snp_report_debug.bin");

    #[test]
    fn a_genuine_report_verifies_through_amds_certificate() {
        verify_vcek(VCEK, ISSUER).expect("issued with RSA-PSS");
        let v = verify_report(REPORT, VCEK).expect("genuine report");
        assert_eq!(v.measurements, vec![vec![0xCD; 48]]);
        assert_eq!(v.user_data, vec![0xAB; 64]);

        let mut changed = REPORT.to_vec();
        changed[REPORT_DATA_OFF] ^= 1;
        assert!(verify_report(&changed, VCEK).is_err());
        assert!(verify_vcek(VCEK, VCEK).is_err(), "another issuer");
        let refused = verify_report(DEBUG_REPORT, VCEK).unwrap_err().to_string();
        assert!(refused.contains("debugging"), "{refused}");
    }

    #[test]
    fn the_vcek_is_found_in_the_certificate_table() {
        let mut table = vec![0u8; 72];
        table[..16].copy_from_slice(&[9; 16]);
        table[24..40].copy_from_slice(&VCEK_GUID);
        table[40..44].copy_from_slice(&72u32.to_le_bytes());
        table[44..48].copy_from_slice(&3u32.to_le_bytes());
        table.extend_from_slice(b"der");
        assert_eq!(vcek_from_table(&table), Some(b"der".to_vec()));
        table[44..48].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(vcek_from_table(&table), None, "a length past the end");
        assert_eq!(vcek_from_table(&[]), None);
    }

    #[test]
    fn unsigned_report_never_verifies() {
        let r = vec![0u8; REPORT_LEN];
        // No valid VCEK, and an all-zero signature: must fail.
        assert!(verify_report(&r, &[0u8; 64]).is_err());
    }

    #[test]
    fn oversized_signature_components_are_rejected() {
        let mut r = vec![0u8; REPORT_LEN];
        // Set a byte in the zero-padding region of r (little-endian high bytes).
        r[SIG_OFF + 71] = 0x01;
        assert!(verify_report(&r, &[0u8; 64]).is_err());
    }
}
