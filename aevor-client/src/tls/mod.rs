//! Real, opt-in TLS for connecting to a node.
//!
//! Lives here, not in `node`: `node` depends on `aevor-client` (for
//! `TcpNodeConnection`, `NodeRequest`, etc.), so `aevor-client` cannot
//! depend back on `node`, and the client-side pieces belong with
//! `TcpNodeConnection` regardless of where the server-side identity
//! generation (`node::tls::SelfSignedIdentity`) happens to live.
//!
//! # The trust model
//! Fingerprint pinning — the same trust-on-first-use model SSH's
//! `known_hosts` uses, not a certificate authority. A client with no prior
//! fingerprint for a validator cannot detect a first-connection
//! man-in-the-middle; every subsequent connection to an address whose
//! fingerprint has changed is rejected here.

use std::sync::Arc;

fn sha256_fingerprint(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

/// Verifies a server's certificate by comparing its SHA-256 fingerprint
/// against a pinned value, instead of validating a certificate chain
/// against a trust root. This is the entire point: AEVOR nodes are
/// self-signed, so there is no chain to validate.
#[derive(Debug)]
struct PinnedCertVerifier {
    expected_fingerprint: [u8; 32],
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl PinnedCertVerifier {
    fn new(expected_fingerprint: [u8; 32]) -> Self {
        Self { expected_fingerprint, provider: Arc::new(rustls::crypto::ring::default_provider()) }
    }
}

impl rustls::client::danger::ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let actual = sha256_fingerprint(end_entity.as_ref());
        if actual == self.expected_fingerprint {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "server certificate does not match the pinned fingerprint".to_string(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// Build a `rustls::ClientConfig` that trusts exactly one server
/// certificate — the one whose SHA-256 fingerprint matches
/// `expected_fingerprint` — and rejects every other.
///
/// # Errors
/// Currently always succeeds; returns `Result` so future validation
/// (e.g. rejecting an all-zero fingerprint) can be added without changing
/// the signature.
pub fn pinned_client_config(expected_fingerprint: [u8; 32]) -> Result<Arc<rustls::ClientConfig>, String> {
    // See node::tls::SelfSignedIdentity::server_config's identical comment:
    // rustls needs an explicit default crypto provider once more than one
    // is linked into the final binary, which happens whenever anything
    // downstream also links aevor-api's axum-server (aws-lc-rs) alongside
    // this crate's own ring-only usage. Fixed at the point of use so every
    // caller is protected automatically.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedCertVerifier::new(expected_fingerprint)))
        .with_no_client_auth();
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_client_config_builds_successfully() {
        let result = pinned_client_config([0u8; 32]);
        assert!(result.is_ok());
    }
}
