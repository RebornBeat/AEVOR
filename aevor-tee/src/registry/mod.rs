//! Platform-agnostic code identity: **which** code the network permits to produce.
//!
//! Every TEE proves the same thing in its own format — *"this measured code ran in
//! a genuine enclave and produced exactly this output"*. What differs is the shape
//! of the measurement (Nitro PCRs, SGX MRENCLAVE/MRSIGNER, SEV-SNP MEASUREMENT,
//! PSA software components, Keystone enclave/SM hashes). This module is the one
//! place that answers the *network's* half of the question — *"and is that measured
//! code the code we all agreed to run?"* — for every platform.
//!
//! Each platform verifier returns a [`VerifiedEnclave`]: the cryptographically
//! verified measurements plus the bound application data. [`check_policy`] then
//! enforces the network's rules — the measurements are in the [`CodeRegistry`], the
//! bound data is what we expected, and the evidence is fresh. That is corruption
//! detection: instant, O(1) per block, no re-execution (doc 22).

use aevor_core::tee::TeePlatform;
use serde::{Deserialize, Serialize};

use crate::{TeeError, TeeResult};

/// A cryptographically verified enclave, normalized across platforms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedEnclave {
    /// Which TEE produced the evidence.
    pub platform: TeePlatform,
    /// Ordered, platform-defined code measurements. The order is fixed per
    /// platform so registry comparison is unambiguous:
    /// - Nitro: `[PCR0, PCR1, PCR2, PCR8]`; PCR8 is the signer of the image
    /// - SGX: `[MRENCLAVE, MRSIGNER]`
    /// - SEV-SNP: `[MEASUREMENT]`
    /// - `TrustZone` (PSA): one entry per software component measurement
    /// - Keystone: `[enclave_hash, sm_hash]`
    pub measurements: Vec<Vec<u8>>,
    /// Application data bound into the evidence (AEVOR: the `ExecutionAttestation`
    /// body), proving the enclave produced exactly this transition.
    pub user_data: Vec<u8>,
    /// Freshness nonce echoed from the attestation request, when the platform
    /// carries one.
    pub nonce: Vec<u8>,
    /// Evidence creation time in ms since the UNIX epoch, when the platform
    /// carries one (`None` for formats without a timestamp — freshness then rests
    /// on the nonce).
    pub timestamp_ms: Option<u64>,
    /// The enclave's security version, on platforms that report one: ISVSVN on
    /// SGX, the guest SVN on SEV-SNP.
    pub security_version: Option<u64>,
}

/// What an enclave runs in and what it runs: the TEE, the code and its security version (`29` §1.7b, E1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Environment {
    /// Which TEE it is.
    pub platform: TeePlatform,
    /// The code, as [`VerifiedEnclave::measurements`] has it.
    pub measurements: Vec<Vec<u8>>,
    /// Its security version, where the platform reports one.
    pub security_version: Option<u64>,
}

impl VerifiedEnclave {
    /// What it runs in and what it runs.
    #[must_use]
    pub fn runs(&self) -> Environment {
        Environment { platform: self.platform, measurements: self.measurements.clone(), security_version: self.security_version }
    }

    /// Stands for that; see [`Environment::id`].
    #[must_use]
    pub fn environment(&self) -> [u8; 32] {
        self.runs().id()
    }
}

impl Environment {
    /// Stands for everything that makes two enclaves the same. Validators with the same one can check each other's
    /// lanes, because what ran there would run the same with them.
    #[must_use]
    pub fn id(&self) -> [u8; 32] {
        let mut hasher = aevor_crypto::hash::Blake3Hasher::new();
        hasher.update(b"aevor-environment");
        hasher.update(self.platform.name().as_bytes());
        for measurement in &self.measurements {
            hasher.update(&(measurement.len() as u64).to_le_bytes());
            hasher.update(measurement);
        }
        hasher.update(&[u8::from(self.security_version.is_some())]);
        hasher.update(&self.security_version.unwrap_or(0).to_le_bytes());
        hasher.finalize().0 .0
    }
}

/// One accepted enclave build: the measurements permitted to produce blocks on a
/// given platform.
/// Derives `Serialize`/`Deserialize` (§17.208) so a [`CodeRegistry`] built
/// from these can be persisted as a whole-blob across a node restart —
/// safe to add: both fields are plain data (`TeePlatform` already derives
/// both).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeIdentity {
    /// Platform this identity applies to.
    pub platform: TeePlatform,
    /// The accepted measurements, in the platform's fixed order.
    pub measurements: Vec<Vec<u8>>,
}


impl CodeIdentity {
    /// An accepted identity for `platform` with the given ordered measurements.
    #[must_use]
    pub fn new(platform: TeePlatform, measurements: Vec<Vec<u8>>) -> Self {
        Self { platform, measurements }
    }
}

/// The network-agreed set of enclave builds permitted to produce blocks, across
/// every supported TEE platform. Updating it is a governance action (a protocol
/// upgrade): the measurement uniquely pins the exact code, including its economic
/// rules, so this subsumes a coarse protocol-version pin.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeRegistry {
    accepted: Vec<CodeIdentity>,
    /// Lowest accepted security version by platform.
    minimum_versions: Vec<(TeePlatform, u64)>,
}

impl CodeRegistry {
    /// An empty registry (accepts nothing until identities are added).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Permit an enclave build.
    pub fn allow(&mut self, identity: CodeIdentity) {
        self.accepted.push(identity);
    }

    /// Refuse enclaves of `platform` below this security version, or that do
    /// not report one (guide 06.09).
    pub fn require_version(&mut self, platform: TeePlatform, minimum: u64) {
        self.minimum_versions.push((platform, minimum));
    }

    /// Whether `version` meets the minimum set for `platform`.
    #[must_use]
    pub fn accepts_version(&self, platform: TeePlatform, version: Option<u64>) -> bool {
        self.minimum_versions
            .iter()
            .filter(|(p, _)| *p == platform)
            .all(|(_, minimum)| version.is_some_and(|v| v >= *minimum))
    }

    /// Whether what runs there is permitted now: the code, and its security version.
    #[must_use]
    pub fn approves(&self, environment: &Environment) -> bool {
        self.accepts_version(environment.platform, environment.security_version) && self.accepts(environment.platform, &environment.measurements)
    }

    /// Whether any build is permitted on `platform`.
    #[must_use]
    pub fn lists(&self, platform: TeePlatform) -> bool {
        self.accepted.iter().any(|id| id.platform == platform)
    }

    /// The builds permitted on `platform`.
    pub fn builds(&self, platform: TeePlatform) -> impl Iterator<Item = &CodeIdentity> {
        self.accepted.iter().filter(move |id| id.platform == platform)
    }

    /// Number of accepted identities.
    #[must_use]
    pub fn len(&self) -> usize {
        self.accepted.len()
    }

    /// Whether nothing is permitted yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.accepted.is_empty()
    }

    /// Whether `measurements` on `platform` match a permitted build.
    ///
    /// A registered identity may list *fewer* measurements than the evidence
    /// carries: the registered ones must match position-for-position, so a network
    /// can pin (say) only `MRENCLAVE` and leave the rest unconstrained. An empty
    /// registered list matches nothing (fail closed).
    #[must_use]
    pub fn accepts(&self, platform: TeePlatform, measurements: &[Vec<u8>]) -> bool {
        self.accepted.iter().any(|id| {
            id.platform == platform
                && !id.measurements.is_empty()
                && id.measurements.len() <= measurements.len()
                && id.measurements.iter().zip(measurements).all(|(a, b)| a == b)
        })
    }
}

/// Enforce the network's policy on cryptographically verified evidence: the code
/// is permitted, the evidence binds the expected data, and it is fresh.
///
/// `now_ms` / `max_age_ms` are only applied when the platform's evidence carries a
/// timestamp; otherwise freshness rests on the caller's nonce, which is bound into
/// `user_data` for AEVOR (the attestation body commits to the transition).
///
/// # Errors
/// Returns [`TeeError::AttestationFailed`] if the bound data differs, the evidence
/// is stale, or the measurements are not in `registry`.
pub fn check_policy(
    enclave: &VerifiedEnclave,
    registry: &CodeRegistry,
    expected_user_data: &[u8],
    now_ms: u64,
    max_age_ms: u64,
) -> TeeResult<()> {
    if enclave.user_data != expected_user_data {
        return Err(TeeError::AttestationFailed {
            reason: "attestation does not bind the expected payload".to_string(),
        });
    }
    if let Some(ts) = enclave.timestamp_ms {
        if now_ms.saturating_sub(ts) > max_age_ms {
            return Err(TeeError::AttestationFailed {
                reason: "attestation evidence is stale".to_string(),
            });
        }
    }
    if !registry.accepts_version(enclave.platform, enclave.security_version) {
        return Err(TeeError::AttestationFailed {
            reason: "the enclave's security version is below the network's minimum".to_string(),
        });
    }
    if registry.accepts(enclave.platform, &enclave.measurements) {
        Ok(())
    } else {
        Err(TeeError::AttestationFailed {
            reason: "enclave measurements are not in the accepted registry".to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_environment_is_the_tee_the_code_and_its_version() {
        let one = |platform, code: &[u8], signer: &[u8], version| VerifiedEnclave {
            platform,
            measurements: vec![code.to_vec(), signer.to_vec()],
            user_data: vec![1],
            nonce: Vec::new(),
            timestamp_ms: None,
            security_version: version,
        };
        let same = one(TeePlatform::IntelSgx, b"code", b"signer", Some(3));
        assert_eq!(same.environment(), VerifiedEnclave { user_data: vec![2], timestamp_ms: Some(9), nonce: vec![7], ..same.clone() }.environment());
        let others = [
            one(TeePlatform::AwsNitro, b"code", b"signer", Some(3)),
            one(TeePlatform::IntelSgx, b"other", b"signer", Some(3)),
            one(TeePlatform::IntelSgx, b"codes", b"igner", Some(3)),
            one(TeePlatform::IntelSgx, b"code", b"signer", Some(4)),
            one(TeePlatform::IntelSgx, b"code", b"signer", Some(0)),
            one(TeePlatform::IntelSgx, b"code", b"signer", None),
        ];
        let all: std::collections::BTreeSet<_> = others.iter().chain([&same]).map(VerifiedEnclave::environment).collect();
        assert_eq!(all.len(), 7);
    }

    fn enclave(platform: TeePlatform, m: Vec<Vec<u8>>) -> VerifiedEnclave {
        VerifiedEnclave {
            platform,
            measurements: m,
            user_data: b"body".to_vec(),
            nonce: vec![1; 32],
            timestamp_ms: Some(1_000),
            security_version: Some(5),
        }
    }

    #[test]
    fn a_minimum_version_shuts_out_older_enclaves_of_that_platform_only() {
        let e = enclave(TeePlatform::IntelSgx, vec![vec![7; 32]]);
        let mut r = CodeRegistry::new();
        r.allow(CodeIdentity::new(TeePlatform::IntelSgx, vec![vec![7; 32]]));
        r.require_version(TeePlatform::AmdSev, 9);
        assert!(check_policy(&e, &r, b"body", 1_500, 1_000).is_ok(), "another platform's minimum");
        r.require_version(TeePlatform::IntelSgx, 5);
        assert!(check_policy(&e, &r, b"body", 1_500, 1_000).is_ok());
        let mut unknown = e.clone();
        unknown.security_version = None;
        assert!(check_policy(&unknown, &r, b"body", 1_500, 1_000).is_err());
        r.require_version(TeePlatform::IntelSgx, 6);
        assert!(check_policy(&e, &r, b"body", 1_500, 1_000).is_err());
    }

    /// `29` §1.7b E3 and E4: several versions of one platform may be approved at once, and
    /// raising the lowest one ends the older.
    #[test]
    fn several_versions_of_a_platform_are_approved_at_once_and_one_can_stop() {
        let mut r = CodeRegistry::new();
        let [old, new] = [(1, 5), (2, 6)].map(|(code, version)| {
            r.allow(CodeIdentity::new(TeePlatform::IntelSgx, vec![vec![code; 32]]));
            VerifiedEnclave { security_version: Some(version), ..enclave(TeePlatform::IntelSgx, vec![vec![code; 32]]) }
        });
        let holds = |e: &VerifiedEnclave, r: &CodeRegistry| check_policy(e, r, b"body", 1_500, 1_000).is_ok();
        assert!(holds(&old, &r) && holds(&new, &r));
        assert_ne!(old.environment(), new.environment());
        r.require_version(TeePlatform::IntelSgx, 6);
        assert!(!holds(&old, &r) && holds(&new, &r));
    }

    #[test]
    fn registry_is_platform_scoped() {
        let mut r = CodeRegistry::new();
        assert!(r.is_empty());
        r.allow(CodeIdentity::new(TeePlatform::IntelSgx, vec![vec![1; 32], vec![2; 32]]));
        assert_eq!(r.len(), 1);
        assert!(r.accepts(TeePlatform::IntelSgx, &[vec![1; 32], vec![2; 32]]));
        // Same measurements on a DIFFERENT platform are not accepted.
        assert!(!r.accepts(TeePlatform::AmdSev, &[vec![1; 32], vec![2; 32]]));
        // Wrong measurement rejected.
        assert!(!r.accepts(TeePlatform::IntelSgx, &[vec![9; 32], vec![2; 32]]));
    }

    #[test]
    fn registry_allows_pinning_a_prefix_but_fails_closed_when_empty() {
        let mut r = CodeRegistry::new();
        // Pin only MRENCLAVE; MRSIGNER unconstrained.
        r.allow(CodeIdentity::new(TeePlatform::IntelSgx, vec![vec![1; 32]]));
        assert!(r.accepts(TeePlatform::IntelSgx, &[vec![1; 32], vec![0xAB; 32]]));
        assert!(!r.accepts(TeePlatform::IntelSgx, &[vec![2; 32], vec![0xAB; 32]]));
        // An empty registered identity matches nothing.
        let mut empty = CodeRegistry::new();
        empty.allow(CodeIdentity::new(TeePlatform::IntelSgx, vec![]));
        assert!(!empty.accepts(TeePlatform::IntelSgx, &[vec![1; 32]]));
        // An empty registry accepts nothing.
        assert!(!CodeRegistry::new().accepts(TeePlatform::IntelSgx, &[vec![1; 32]]));
    }

    #[test]
    fn policy_enforces_binding_freshness_and_registry() {
        let mut r = CodeRegistry::new();
        r.allow(CodeIdentity::new(TeePlatform::AmdSev, vec![vec![7; 48]]));
        let e = enclave(TeePlatform::AmdSev, vec![vec![7; 48]]);
        assert!(check_policy(&e, &r, b"body", 1_500, 1_000).is_ok());
        // Wrong bound data.
        assert!(check_policy(&e, &r, b"other", 1_500, 1_000).is_err());
        // Stale.
        assert!(check_policy(&e, &r, b"body", 99_000, 1_000).is_err());
        // Unregistered measurement.
        let bad = enclave(TeePlatform::AmdSev, vec![vec![9; 48]]);
        assert!(check_policy(&bad, &r, b"body", 1_500, 1_000).is_err());
    }

    #[test]
    fn platforms_without_timestamps_skip_the_staleness_check() {
        let mut r = CodeRegistry::new();
        r.allow(CodeIdentity::new(TeePlatform::RiscvKeystone, vec![vec![3; 64]]));
        let mut e = enclave(TeePlatform::RiscvKeystone, vec![vec![3; 64]]);
        e.timestamp_ms = None;
        // Even with a huge "now", no timestamp means no staleness rejection.
        assert!(check_policy(&e, &r, b"body", u64::MAX, 1).is_ok());
    }
}
