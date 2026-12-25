//! Real, opt-in server-side TLS for the raw node RPC protocol.
//!
//! Certificate *generation* only lives here — a node is what needs to
//! present a certificate. The client-side counterpart (fingerprint-pinned
//! verification) lives in `aevor_client::tls` instead: `node` already
//! depends on `aevor-client` (for `TcpNodeConnection`, `NodeRequest`, etc.),
//! so `aevor-client` cannot depend back on `node`, and the client-side
//! pieces belong with `TcpNodeConnection` regardless.
//!
//! # The trust model
//! Fingerprint pinning (trust-on-first-use), the same model SSH's
//! `known_hosts` uses — not a certificate authority. A client with no prior
//! fingerprint for a validator cannot detect a first-connection
//! man-in-the-middle; it can detect every subsequent one. Standing up a real
//! CA is a bigger operational and centralization commitment than this
//! protocol's threat model calls for, and mTLS would be redundant here — the
//! application layer (`SignedTransaction`/`SignedStakeRequest`) already
//! authenticates the caller cryptographically; TLS's job is confidentiality
//! and server-identity pinning, not caller authentication.
//!
//! # What this does not attempt
//! No certificate revocation, no expiry-driven rotation, no mTLS.

use std::sync::Arc;

/// A self-signed certificate and private key, generated fresh at startup —
/// real cryptographic material, not a placeholder.
pub struct SelfSignedIdentity {
    /// The DER-encoded certificate, presented to every connecting client.
    pub cert_der: rustls::pki_types::CertificateDer<'static>,
    key_der: rustls::pki_types::PrivateKeyDer<'static>,
    /// SHA-256 digest of `cert_der`'s bytes — what a client pins against
    /// (out of band, e.g. from the operator publishing it alongside the
    /// node's address) via `aevor_client::tls::pinned_client_config`.
    pub fingerprint: [u8; 32],
}

impl SelfSignedIdentity {
    /// Generate a fresh self-signed identity.
    ///
    /// # Errors
    /// Returns an error string if certificate generation fails.
    pub fn generate() -> Result<Self, String> {
        let cert = rcgen::generate_simple_self_signed(vec!["aevor-node".to_string()])
            .map_err(|e| format!("certificate generation failed: {e}"))?;
        let cert_der = rustls::pki_types::CertificateDer::from(cert.cert.der().to_vec());
        let key_der = rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der())
            .map_err(|e| format!("private key encoding failed: {e}"))?;
        let fingerprint = sha256_fingerprint(cert_der.as_ref());
        Ok(Self { cert_der, key_der, fingerprint })
    }

    /// Load a persisted identity from `cert_path`/`key_path` if both exist;
    /// otherwise generate a fresh one and persist it there — the same
    /// load-or-generate-and-persist pattern the operator's own wallet
    /// keystore already uses. Without this, a restarted node would present
    /// a genuinely NEW fingerprint every time, silently breaking every
    /// client that had pinned the old one — the whole point of
    /// fingerprint pinning depends on the fingerprint being stable.
    ///
    /// # Errors
    /// Returns an error string if generation fails, or if reading/writing
    /// either file fails.
    pub fn load_or_generate(cert_path: &std::path::Path, key_path: &std::path::Path) -> Result<Self, String> {
        if cert_path.exists() && key_path.exists() {
            let cert_bytes = std::fs::read(cert_path)
                .map_err(|e| format!("failed to read TLS certificate '{}': {e}", cert_path.display()))?;
            let key_bytes = std::fs::read(key_path)
                .map_err(|e| format!("failed to read TLS private key '{}': {e}", key_path.display()))?;
            let cert_der = rustls::pki_types::CertificateDer::from(cert_bytes);
            let key_der = rustls::pki_types::PrivateKeyDer::try_from(key_bytes)
                .map_err(|e| format!("failed to decode persisted TLS private key: {e}"))?;
            let fingerprint = sha256_fingerprint(cert_der.as_ref());
            Ok(Self { cert_der, key_der, fingerprint })
        } else {
            let identity = Self::generate()?;
            if let Some(parent) = cert_path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create directory for TLS identity '{}': {e}", parent.display()))?;
            }
            std::fs::write(cert_path, identity.cert_der.as_ref())
                .map_err(|e| format!("failed to persist TLS certificate '{}': {e}", cert_path.display()))?;
            aevor_wallet::write_private(key_path, identity.key_der.secret_der())
                .map_err(|e| format!("failed to persist TLS private key '{}': {e}", key_path.display()))?;
            Ok(identity)
        }
    }

    /// Build the `rustls::ServerConfig` this identity presents to
    /// connecting clients. No client certificate is requested — the
    /// application layer already authenticates the caller.
    ///
    /// # Errors
    /// Returns an error string if `rustls` rejects the certificate/key pair.
    pub fn server_config(&self) -> Result<Arc<rustls::ServerConfig>, String> {
        // rustls needs an explicit default crypto provider once more than
        // one is linked into the process. `node` itself only links `ring`
        // (the workspace's `rustls` feature set), but `aevor-api` (a `node`
        // dependency, for the WebSocket event bus) also links `axum-server`,
        // whose own dependency tree pulls in `aws-lc-rs` too — so any
        // binary or test that links `node` now has both providers present
        // and needs one selected explicitly, even though `node`'s own code
        // never asked for `aws-lc-rs`. Fixed here, at the point of use,
        // rather than requiring every caller (production startup, every
        // test) to remember to do it — the same reasoning `aevor-api::main`
        // uses for the identical real panic on its own TLS paths. Ignored
        // if already installed by something else in the same process.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![self.cert_der.clone()], self.key_der.clone_key())
            .map_err(|e| format!("invalid certificate/key pair: {e}"))?;
        Ok(Arc::new(config))
    }
}

fn sha256_fingerprint(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_produces_a_real_certificate_and_key_pair() {
        let identity = SelfSignedIdentity::generate().unwrap();
        assert!(!identity.cert_der.as_ref().is_empty(), "the certificate must contain real DER bytes");
    }

    #[test]
    fn two_independently_generated_identities_have_different_fingerprints() {
        let a = SelfSignedIdentity::generate().unwrap();
        let b = SelfSignedIdentity::generate().unwrap();
        assert_ne!(a.fingerprint, b.fingerprint, "each fresh identity must be genuinely distinct, not a fixed placeholder");
    }

    #[test]
    fn the_fingerprint_is_genuinely_sha256_of_the_certificate_der() {
        let identity = SelfSignedIdentity::generate().unwrap();
        let expected = sha256_fingerprint(identity.cert_der.as_ref());
        assert_eq!(identity.fingerprint, expected);
    }

    #[test]
    fn server_config_builds_successfully_from_a_real_identity() {
        let identity = SelfSignedIdentity::generate().unwrap();
        let result = identity.server_config();
        assert!(result.is_ok(), "a freshly generated identity must produce a valid rustls ServerConfig: {result:?}");
    }

    fn temp_paths(tag: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("aevor-tls-identity-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        (dir.join("tls-cert.der"), dir.join("tls-key.der"))
    }

    #[test]
    fn load_or_generate_creates_and_persists_a_real_identity_when_absent() {
        let (cert_path, key_path) = temp_paths("fresh");
        assert!(!cert_path.exists());
        let identity = SelfSignedIdentity::load_or_generate(&cert_path, &key_path).unwrap();
        assert!(cert_path.exists(), "the certificate must have been genuinely written to disk");
        assert!(key_path.exists(), "the private key must have been genuinely written to disk");
        assert!(!identity.fingerprint.iter().all(|&b| b == 0), "the fingerprint must be a real value, not an all-zero placeholder");
    }

    #[test]
    fn load_or_generate_recovers_the_identical_fingerprint_across_restarts() {
        // The actual property this design exists for: a restarted node
        // must present the SAME identity, or every client that pinned the
        // old fingerprint would be silently locked out.
        let (cert_path, key_path) = temp_paths("roundtrip");
        let original_fingerprint = SelfSignedIdentity::load_or_generate(&cert_path, &key_path).unwrap().fingerprint;
        let reloaded_fingerprint = SelfSignedIdentity::load_or_generate(&cert_path, &key_path).unwrap().fingerprint;
        assert_eq!(reloaded_fingerprint, original_fingerprint, "reloading a persisted identity must recover the exact same fingerprint, not generate a new one");
    }

    #[test]
    fn a_reloaded_identity_produces_a_valid_server_config_too() {
        let (cert_path, key_path) = temp_paths("reload-server-config");
        SelfSignedIdentity::load_or_generate(&cert_path, &key_path).unwrap();
        let reloaded = SelfSignedIdentity::load_or_generate(&cert_path, &key_path).unwrap();
        assert!(reloaded.server_config().is_ok(), "a reloaded identity's persisted key must still be usable to build a real ServerConfig");
    }
}
