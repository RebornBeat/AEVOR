//! AEVOR's software TEE, for machines without TEE hardware.
//!
//! It is made like the real ones, so that everything after it takes the same path: a
//! device with a key of its own, which the maker certifies; a report that the device signs, with the
//! measurement of the code, its security version and the data it binds; and a check that
//! goes from the maker's root to the device to the report.
//!
//! **What it cannot give:** the maker's root is public ([`aevor_crypto::attestation`]), and the
//! device's key lies in memory the operator can read. Whoever runs the machine can make it say
//! anything. So it shows that everything works, never that a result is right, and mainnet does
//! not accept it.

use aevor_crypto::attestation::{sim_sign, sim_verify};
use aevor_crypto::signatures::Ed25519KeyPair;
use serde::{Deserialize, Serialize};

use crate::registry::VerifiedEnclave;
use crate::{TeeError, TeeResult};

/// Raised when an older release must no longer be trusted, as makers do with theirs.
pub const SECURITY_VERSION: u64 = 1;

/// What the device says about the code it runs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftwareReport {
    pub measurement: Vec<u8>,
    pub security_version: u64,
    /// What the code asked it to bind, at most 64 bytes.
    pub user_data: Vec<u8>,
    device: [u8; 32],
    /// The maker's signature under the device's key.
    certificate: Vec<u8>,
    signature: Vec<u8>,
}

/// One device for each running node; a restart is another one.
fn device() -> TeeResult<&'static Ed25519KeyPair> {
    static DEVICE: std::sync::OnceLock<Ed25519KeyPair> = std::sync::OnceLock::new();
    if let Some(device) = DEVICE.get() {
        return Ok(device);
    }
    let mut seed = [0; 32];
    getrandom::getrandom(&mut seed).map_err(|e| TeeError::AttestationFailed { reason: format!("no randomness: {e}") })?;
    Ok(DEVICE.get_or_init(|| Ed25519KeyPair::from_seed(seed)))
}

fn certified(device: &[u8; 32]) -> Vec<u8> {
    [b"aevor-software-tee-device".as_slice(), device].concat()
}

impl SoftwareReport {
    fn body(&self) -> Vec<u8> {
        let mut body = b"aevor-software-tee-report".to_vec();
        for part in [&self.measurement, &self.user_data] {
            body.extend_from_slice(&(part.len() as u64).to_le_bytes());
            body.extend_from_slice(part);
        }
        body.extend_from_slice(&self.security_version.to_le_bytes());
        body
    }

    /// Check it from the maker's root down.
    ///
    /// # Errors
    /// The device is not certified, or did not sign this.
    pub fn verify(&self) -> TeeResult<VerifiedEnclave> {
        let refused = |reason: &str| TeeError::AttestationFailed { reason: format!("software TEE: {reason}") };
        let certificate = self.certificate.as_slice().try_into().map_err(|_| refused("no certificate"))?;
        if !sim_verify(&certified(&self.device), certificate) {
            return Err(refused("the device is not certified"));
        }
        let signature = self.signature.as_slice().try_into().map_err(|_| refused("no signature"))?;
        if !Ed25519KeyPair::verify_raw(&self.device, &self.body(), signature) {
            return Err(refused("the device did not sign this report"));
        }
        Ok(VerifiedEnclave {
            platform: aevor_core::tee::TeePlatform::Simulation,
            measurements: vec![self.measurement.clone()],
            user_data: self.user_data.clone(),
            nonce: Vec::new(),
            timestamp_ms: None,
            security_version: Some(self.security_version),
        })
    }
}

/// Have this node's device report that code with `measurement` binds `user_data`.
///
/// # Errors
/// More than 64 bytes, or the system gives no randomness for the device's key.
pub fn attest(measurement: &[u8], user_data: &[u8]) -> TeeResult<SoftwareReport> {
    if user_data.len() > 64 {
        return Err(TeeError::AttestationFailed { reason: "a TEE report binds at most 64 bytes".to_string() });
    }
    let device = device()?;
    let mut report = SoftwareReport {
        measurement: measurement.to_vec(),
        security_version: SECURITY_VERSION,
        user_data: user_data.to_vec(),
        device: device.public_key_bytes(),
        certificate: sim_sign(&certified(&device.public_key_bytes())).to_vec(),
        signature: Vec::new(),
    };
    report.signature = device.sign(&report.body()).0 .0.to_vec();
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_report_says_what_the_device_signed_and_nothing_else() {
        let good = attest(&[7; 32], b"a result").unwrap();
        let read = good.verify().unwrap();
        assert_eq!((&read.measurements[..], &read.user_data[..]), (&[vec![7; 32]][..], &b"a result"[..]));
        assert_eq!(read.security_version, Some(SECURITY_VERSION));
        let changes: [fn(&mut SoftwareReport); 7] = [
            |r| r.measurement[0] ^= 1,
            |r| r.user_data[0] ^= 1,
            |r| r.security_version += 1,
            |r| r.device = Ed25519KeyPair::from_seed([1; 32]).public_key_bytes(),
            |r| r.certificate[0] ^= 1,
            |r| r.signature[0] ^= 1,
            // The same bytes, divided differently.
            |r| r.user_data.insert(0, r.measurement.pop().unwrap()),
        ];
        for (n, change) in changes.into_iter().enumerate() {
            let mut forged = good.clone();
            change(&mut forged);
            assert!(forged.verify().is_err(), "change {n}");
        }
        assert!(attest(&[7; 32], &[0; 65]).is_err());
    }

    #[test]
    fn a_device_nobody_certified_is_refused() {
        let own = Ed25519KeyPair::from_seed([3; 32]);
        let mut report = attest(&[7; 32], b"a result").unwrap();
        report.device = own.public_key_bytes();
        report.certificate = own.sign(&certified(&report.device)).0 .0.to_vec();
        report.signature = own.sign(&report.body()).0 .0.to_vec();
        assert!(report.verify().unwrap_err().to_string().contains("not certified"));
    }
}
