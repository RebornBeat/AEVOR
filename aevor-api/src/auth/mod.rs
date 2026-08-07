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
