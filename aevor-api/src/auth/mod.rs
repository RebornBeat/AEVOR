//! API authentication.
//!
//! # Why this replaced the prior version
//!
//! The previous `ApiAuth::validate_key` was `!key.key.is_empty()` — any
//! non-empty string "validated." That is not authentication; it is a check
//! that the caller typed *something*. This version validates against a real
//! registry, with three properties an API-key scheme must have to mean
//! anything:
//!
//! 1. **Keys are never stored or compared in plaintext.** The registry holds
//!    `BLAKE3(key)`, not `key` — so a leaked registry (a log line, a debug
//!    dump, a backup) does not hand out working credentials.
//! 2. **Comparison is constant-time.** A naive `==` on the hash bytes leaks
//!    timing information about how many leading bytes matched, which is a
//!    real side channel for guessing valid keys byte-by-byte. The comparison
//!    here does not short-circuit.
//! 3. **Presenting an invalid key fails closed, not silently downgrades.** A
//!    caller who sends a malformed or unknown key is rejected outright — it
//!    is never treated as equivalent to "no key was sent" (unauthenticated),
//!    which would let an attacker probe candidate keys at the unauthenticated
//!    rate limit with no penalty for getting it wrong.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApiKey { pub key: String, pub scopes: Vec<String> }

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JwtToken { pub token: String, pub expires_at: u64 }

pub struct TeeBackedAuth;
pub struct AuthMiddleware;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PermissionScope { Read, Write, Admin, Validator }

impl PermissionScope {
    /// Parse from the string form stored in a registry entry's `scopes`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "read" => Some(Self::Read),
            "write" => Some(Self::Write),
            "admin" => Some(Self::Admin),
            "validator" => Some(Self::Validator),
            _ => None,
        }
    }
}

/// The result of validating a presented key: which scopes it actually grants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizedCaller {
    pub scopes: Vec<PermissionScope>,
}

impl AuthorizedCaller {
    #[must_use]
    pub fn has_scope(&self, scope: PermissionScope) -> bool {
        self.scopes.contains(&scope)
    }
}

/// Registry of valid API keys, stored as `BLAKE3(key) -> scopes`.
///
/// Fails closed by construction: an empty registry authenticates nothing, and
/// there is no bypass — every lookup goes through [`Self::validate`].
#[derive(Default)]
pub struct ApiKeyRegistry {
    hashed_keys: HashMap<[u8; 32], Vec<PermissionScope>>,
}

impl ApiKeyRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a key with the scopes it should grant.
    ///
    /// The plaintext `key` is hashed immediately and not retained — only the
    /// hash is stored, per this module's documented design.
    pub fn register(&mut self, key: &str, scopes: Vec<PermissionScope>) {
        self.hashed_keys.insert(*blake3::hash(key.as_bytes()).as_bytes(), scopes);
    }

    /// Read a key file: one key per line, `<scopes> <BLAKE3 of the key, hex>`,
    /// scopes separated by commas; `#` starts a comment.
    ///
    /// # Errors
    /// The first line that is not in that form.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut registry = Self::new();
        for (number, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or_default().trim();
            if line.is_empty() {
                continue;
            }
            let bad = || format!("line {}: expected '<scope>[,<scope>] <64 hex characters>'", number + 1);
            let (scopes, hash) = line.split_once(char::is_whitespace).ok_or_else(bad)?;
            let scopes = scopes.split(',').map(PermissionScope::parse).collect::<Option<Vec<_>>>().ok_or_else(bad)?;
            let hash = crate::rest::hex_decode_32(hash.trim()).ok_or_else(bad)?;
            registry.hashed_keys.insert(hash, scopes);
        }
        Ok(registry)
    }

    /// Validate a presented key, returning its granted scopes if it's real.
    ///
    /// The comparison against every registered hash is constant-time (see the
    /// module docs); this method does not return early on the first match, so
    /// timing does not reveal how close a guess was.
    #[must_use]
    pub fn validate(&self, presented_key: &str) -> Option<AuthorizedCaller> {
        let presented_hash = blake3::hash(presented_key.as_bytes());
        let mut matched: Option<Vec<PermissionScope>> = None;
        for (stored_hash, scopes) in &self.hashed_keys {
            if constant_time_eq(presented_hash.as_bytes(), stored_hash) {
                matched = Some(scopes.clone());
            }
        }
        matched.map(|scopes| AuthorizedCaller { scopes })
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.hashed_keys.is_empty()
    }
}

/// Make a random key. Returns the key for the client, and the hash that goes
/// into the server's key file.
///
/// # Errors
/// The system has no randomness to give.
pub fn new_key() -> aevor_crypto::CryptoResult<(String, String)> {
    let secret = aevor_crypto::signatures::Ed25519KeyPair::generate()?.seed();
    let key = format!("aevor_{}", hex::encode(secret));
    let hash = blake3::hash(key.as_bytes()).to_hex().to_string();
    Ok((key, hash))
}

/// Why a request was turned away before reaching any handler.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    InvalidKey,
    KeyRequired,
    RateLimited { retry_after_ms: u64 },
}

/// The gate every transport puts in front of its handlers. A key that is not
/// registered is refused, never treated as absent. Callers without a key share
/// one allowance per network address.
///
/// # Errors
/// Why the request may not proceed.
pub fn admit(
    stack: &crate::middleware::MiddlewareStack,
    key: Option<&str>,
    peer: Option<std::net::IpAddr>,
) -> Result<Option<AuthorizedCaller>, Refusal> {
    let caller = match key {
        Some(key) => {
            let known = stack.auth_registry.as_ref().and_then(|r| r.validate(key));
            Some(known.ok_or(Refusal::InvalidKey)?)
        }
        None if stack.require_key => return Err(Refusal::KeyRequired),
        None => None,
    };
    if let Some(limiter) = &stack.rate_limiter {
        let bucket = key.map_or_else(|| peer.map_or_else(|| "unknown address".to_string(), |ip| ip.to_string()), str::to_string);
        if let crate::rate_limiting::RateLimitResult::Limited { retry_after_ms } = limiter.check(&bucket, caller.is_some()) {
            return Err(Refusal::RateLimited { retry_after_ms });
        }
    }
    Ok(caller)
}

/// Whether `caller` may do something that needs `scope`. Callers without a key
/// were let in by [`admit`] and are not limited to scopes.
#[must_use]
pub fn may(caller: Option<&AuthorizedCaller>, scope: PermissionScope) -> bool {
    caller.is_none_or(|c| c.has_scope(scope))
}

/// Byte-for-byte comparison that does not short-circuit on the first
/// mismatch, so its running time does not depend on where two byte strings
/// first differ.
fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

pub struct ApiAuth;
impl ApiAuth {
    /// Validate a key against a registry.
    ///
    /// Superseded by [`ApiKeyRegistry::validate`] for real use — kept as a
    /// thin, explicit wrapper so call sites read `ApiAuth::validate(...)`
    /// rather than reaching into the registry type directly, and so a future
    /// swap to a different backing store (e.g. a database-backed registry)
    /// only changes this one function.
    #[must_use]
    pub fn validate(registry: &ApiKeyRegistry, presented_key: &str) -> Option<AuthorizedCaller> {
        registry.validate(presented_key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_key_works_through_a_key_file_with_only_its_scopes() {
        let (key, hash) = new_key().unwrap();
        assert_ne!(key, new_key().unwrap().0);
        let registry = ApiKeyRegistry::parse(&format!("# clients\n\nread,write {hash}  # alice\n")).unwrap();
        let caller = registry.validate(&key).unwrap();
        assert!(caller.has_scope(PermissionScope::Write) && !caller.has_scope(PermissionScope::Admin));
        assert!(registry.validate(&hash).is_none(), "the stored hash is not a key");
        for bad in ["read", "owner 00", &format!("root {hash}"), "read zz"] {
            assert!(ApiKeyRegistry::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_gate_requires_keys_only_when_told_to_and_limits_by_address() {
        use crate::middleware::MiddlewareStack;
        use crate::rate_limiting::{FairRateLimiter, RateLimitPolicy};
        let (key, hash) = new_key().unwrap();
        let stack = |required| {
            MiddlewareStack::builder()
                .with_auth_registry(ApiKeyRegistry::parse(&format!("read {hash}")).unwrap())
                .with_required_key(required)
                .with_rate_limiter(FairRateLimiter::new(RateLimitPolicy { unauthenticated_rpm: 2, authenticated_rpm: 9 }))
                .build()
        };
        let (a, b) = ("10.0.0.1".parse().ok(), "10.0.0.2".parse().ok());
        assert_eq!(admit(&stack(true), None, a), Err(Refusal::KeyRequired));
        assert!(admit(&stack(true), Some(&key), a).unwrap().is_some());
        assert_eq!(admit(&stack(false), Some("made up"), a), Err(Refusal::InvalidKey));
        let open = stack(false);
        assert_eq!(admit(&open, None, a), Ok(None));
        assert_eq!(admit(&open, None, a), Ok(None));
        assert!(matches!(admit(&open, None, a), Err(Refusal::RateLimited { .. })));
        assert_eq!(admit(&open, None, b), Ok(None), "another address has its own allowance");
    }

    fn registry_with_one_key() -> (ApiKeyRegistry, &'static str) {
        let mut r = ApiKeyRegistry::new();
        r.register("sk_live_real_key_12345", vec![PermissionScope::Read, PermissionScope::Write]);
        (r, "sk_live_real_key_12345")
    }

    // --- CAPABILITY ---

    #[test]
    fn a_registered_key_validates_with_its_scopes() {
        let (r, key) = registry_with_one_key();
        let caller = ApiAuth::validate(&r, key).expect("registered key must validate");
        assert!(caller.has_scope(PermissionScope::Read));
        assert!(caller.has_scope(PermissionScope::Write));
        assert!(!caller.has_scope(PermissionScope::Admin));
    }

    #[test]
    fn permission_scope_parses_known_strings() {
        assert_eq!(PermissionScope::parse("read"), Some(PermissionScope::Read));
        assert_eq!(PermissionScope::parse("admin"), Some(PermissionScope::Admin));
        assert_eq!(PermissionScope::parse("validator"), Some(PermissionScope::Validator));
    }

    #[test]
    fn multiple_keys_coexist_with_independent_scopes() {
        let mut r = ApiKeyRegistry::new();
        r.register("key-reader", vec![PermissionScope::Read]);
        r.register("key-admin", vec![PermissionScope::Admin]);
        let reader = ApiAuth::validate(&r, "key-reader").unwrap();
        let admin = ApiAuth::validate(&r, "key-admin").unwrap();
        assert!(reader.has_scope(PermissionScope::Read) && !reader.has_scope(PermissionScope::Admin));
        assert!(admin.has_scope(PermissionScope::Admin) && !admin.has_scope(PermissionScope::Read));
    }

    // --- SECURITY / NEGATIVE ---

    #[test]
    fn an_unregistered_key_is_rejected() {
        let (r, _) = registry_with_one_key();
        assert!(ApiAuth::validate(&r, "sk_live_totally_made_up").is_none());
    }

    #[test]
    fn empty_string_is_never_a_valid_key() {
        // The OLD implementation (`!key.key.is_empty()`) would have REJECTED
        // empty strings correctly by coincidence, but ACCEPTED any other
        // non-empty garbage. Confirm the new registry rejects empty too, for
        // the right reason (it's simply not registered), not as a special case.
        let (r, _) = registry_with_one_key();
        assert!(ApiAuth::validate(&r, "").is_none());
    }

    #[test]
    fn any_nonempty_garbage_string_is_rejected() {
        // This is the exact case the OLD stub got wrong: `!key.is_empty()`
        // would have accepted this.
        let (r, _) = registry_with_one_key();
        assert!(ApiAuth::validate(&r, "literally anything, not a real key").is_none());
    }

    #[test]
    fn a_key_that_is_a_prefix_of_a_real_key_does_not_validate() {
        // Guards against an implementation that accidentally does prefix
        // matching instead of full-key comparison.
        let (r, key) = registry_with_one_key();
        let prefix = &key[..key.len() - 1];
        assert!(ApiAuth::validate(&r, prefix).is_none());
    }

    #[test]
    fn an_empty_registry_authenticates_nothing() {
        let r = ApiKeyRegistry::new();
        assert!(r.is_empty());
        assert!(ApiAuth::validate(&r, "anything").is_none());
        assert!(ApiAuth::validate(&r, "").is_none());
    }

    #[test]
    fn plaintext_keys_are_never_retained_in_the_registry() {
        // The registry must store only hashes. This is checked structurally:
        // ApiKeyRegistry has no field capable of holding a String at all, so
        // this is enforced at compile time by the struct's own shape -- this
        // test documents that guarantee rather than proving it dynamically
        // (there is nothing dynamic to probe: the type has no String field).
        let (r, _) = registry_with_one_key();
        assert_eq!(r.hashed_keys.len(), 1);
        // Every stored key is exactly 32 bytes (a BLAKE3 hash), never a
        // variable-length plaintext string.
        for k in r.hashed_keys.keys() {
            assert_eq!(k.len(), 32);
        }
    }

    #[test]
    fn constant_time_eq_is_correct_for_equal_and_unequal_inputs() {
        let a = [7u8; 32];
        let b = [7u8; 32];
        let mut c = [7u8; 32];
        c[31] = 8; // differs only in the LAST byte -- the case a short-circuit would mishandle first
        let mut d = [7u8; 32];
        d[0] = 8; // differs in the FIRST byte
        assert!(constant_time_eq(&a, &b));
        assert!(!constant_time_eq(&a, &c));
        assert!(!constant_time_eq(&a, &d));
    }
}
