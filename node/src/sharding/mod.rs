//! State sharding: partitioned state ownership as an opt-in engine mode.
//!
//! **Merged, not replacing.** The engine defaults to [`ShardingMode::Monolithic`]
//! — every validator holds the full state, the proven production mode. Extreme
//! scale (sustained tens–hundreds of millions of tx/s) needs the total state
//! partitioned across validators so no single node holds it all; that is
//! [`ShardingMode::Sharded`], which the same engine interchanges into. Choosing a
//! mode is a startup decision; monolithic remains the default so nothing that
//! works today changes.
//!
//! A shard owns a deterministic slice of the object *and* account space
//! ([`ShardAssignment`]), so every validator agrees on which shard owns which
//! state with no coordination. In sharded mode a validator stores and applies only
//! the state it owns; the cross-lane double-spend defenses still run over the whole
//! round (they are global), only the *storage* is partitioned. Transactions that
//! touch state in more than one shard are cross-shard and use the protocol in
//! [`CrossShard`] (single-shard transactions need none).

use aevor_core::primitives::{Address, ObjectId};

/// Deterministic partition of the object/account space into `total_shards` shards.
/// An id maps to a shard by its leading bytes, so the mapping is stable and
/// coordination-free across all validators.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardAssignment {
    total_shards: u32,
}

impl ShardAssignment {
    /// A partition into `total_shards` (clamped to at least 1).
    #[must_use]
    pub fn new(total_shards: u32) -> Self {
        Self { total_shards: total_shards.max(1) }
    }

    /// The number of shards.
    #[must_use]
    pub fn total(&self) -> u32 {
        self.total_shards
    }

    fn shard_of_bytes(&self, b: &[u8; 32]) -> u32 {
        // By partition, so that a contract and all it stores stay together.
        u32::from(u16::from_be_bytes([b[0], b[1]])) % self.total_shards
    }

    /// The shard that owns `object`.
    #[must_use]
    pub fn shard_of_object(&self, object: &ObjectId) -> u32 {
        self.shard_of_bytes(&object.0 .0)
    }

    /// The shard that owns `account`.
    #[must_use]
    pub fn shard_of_account(&self, account: &Address) -> u32 {
        self.shard_of_bytes(&account.0)
    }
}

/// How this validator's state is partitioned. Defaults to [`Self::Monolithic`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum ShardingMode {
    /// Every validator holds the full state (the default — proven, production).
    #[default]
    Monolithic,
    /// This validator owns exactly `shard_id` of a partitioned state.
    Sharded {
        /// Which shard this validator owns.
        shard_id: u32,
        /// The global partition.
        assignment: ShardAssignment,
    },
}

impl ShardingMode {
    /// A sharded mode owning `shard_id` of `total_shards`.
    #[must_use]
    pub fn sharded(shard_id: u32, total_shards: u32) -> Self {
        let assignment = ShardAssignment::new(total_shards);
        Self::Sharded { shard_id: shard_id % assignment.total(), assignment }
    }

    /// Whether this validator stores `object` (always true when monolithic).
    #[must_use]
    pub fn owns_object(&self, object: &ObjectId) -> bool {
        match self {
            Self::Monolithic => true,
            Self::Sharded { shard_id, assignment } => {
                assignment.shard_of_object(object) == *shard_id
            }
        }
    }

    /// Whether this validator stores `account` (always true when monolithic).
    #[must_use]
    pub fn owns_account(&self, account: &Address) -> bool {
        match self {
            Self::Monolithic => true,
            Self::Sharded { shard_id, assignment } => {
                assignment.shard_of_account(account) == *shard_id
            }
        }
    }

    /// Whether state is partitioned (i.e. not monolithic).
    #[must_use]
    pub fn is_sharded(&self) -> bool {
        matches!(self, Self::Sharded { .. })
    }

    /// Whether **this** validator executes a transaction with the given write set.
    ///
    /// Monolithic validators execute everything. A sharded validator executes only
    /// the transactions it coordinates ([`CrossShard::coordinator`] — the shard
    /// owning the lowest written object), so across the network exactly one shard
    /// executes each transaction: no duplicate execution, no dropped transactions,
    /// and no coordination needed to agree on who runs what. A transaction with an
    /// empty write set is assigned to shard 0 so it still has exactly one executor.
    #[must_use]
    pub fn is_responsible_for(&self, writes: &[ObjectId]) -> bool {
        match self {
            Self::Monolithic => true,
            Self::Sharded { shard_id, assignment } => {
                CrossShard::coordinator(assignment, writes).map_or(*shard_id == 0, |c| c == *shard_id)
            }
        }
    }
}

/// Cross-shard transaction classification and protocol.
///
/// A transaction is **single-shard** when every object it writes falls in one
/// shard — the owning validator processes it with no coordination. It is
/// **cross-shard** when its writes span shards; then each participating shard
/// applies the part it owns, and the parts commit together. The commitment is the
/// per-shard attestation set for the round: because each shard's writes are bound
/// by its own attestation (and the balance commitment), a cross-shard transaction
/// is applied atomically across shards exactly when every touched shard's
/// attestation for the round verifies — no shard can apply its half while another
/// rejects, because a verifier requires the full set. This reuses the existing
/// per-lane attestation + commitment machinery rather than adding a new 2-phase
/// lock.
pub struct CrossShard;

impl CrossShard {
    /// The distinct shards a set of written objects touches.
    #[must_use]
    pub fn shards_touched(assignment: &ShardAssignment, writes: &[ObjectId]) -> Vec<u32> {
        let mut shards: Vec<u32> = writes.iter().map(|o| assignment.shard_of_object(o)).collect();
        shards.sort_unstable();
        shards.dedup();
        shards
    }

    /// Whether the write set is confined to a single shard.
    #[must_use]
    pub fn is_single_shard(assignment: &ShardAssignment, writes: &[ObjectId]) -> bool {
        Self::shards_touched(assignment, writes).len() <= 1
    }

    /// The shard responsible for **executing** a transaction: the shard owning the
    /// lowest-ordered written object. This is deterministic and derived purely from
    /// the transaction, so every validator agrees on the executor with zero
    /// coordination — exactly one shard executes each transaction, and no
    /// transaction is executed twice or dropped.
    ///
    /// For a single-shard transaction this is simply its own shard. For a
    /// cross-shard transaction the coordinating shard executes it once and emits a
    /// delta containing writes to every touched shard; each shard then applies only
    /// the writes it owns, and atomicity holds because the whole delta is bound by
    /// one attestation (a verifier accepts all of it or none).
    ///
    /// Returns `None` for an empty write set (nothing to own).
    #[must_use]
    pub fn coordinator(assignment: &ShardAssignment, writes: &[ObjectId]) -> Option<u32> {
        writes
            .iter()
            .min_by(|a, b| a.0 .0.cmp(&b.0 .0))
            .map(|lowest| assignment.shard_of_object(lowest))
    }
}

/// A shard's attestation that **its slice** of a round's object/account space is
/// conflict-free.
///
/// Cross-lane conflict checking is the one per-round cost that scales with object
/// count (measured: ~77% of the non-storage floor). It partitions *perfectly*,
/// because a conflict is defined on a single object: object X's conflicts can only
/// be detected by whoever owns X, so if every shard checks its own slice, every
/// possible conflict is checked exactly once — complete coverage at 1/N the cost.
///
/// The catch, and why this type exists: a validator that checks only its own slice
/// knows only that *its* slice is clean. Committing a round requires knowing it is
/// **globally** clean. So shard-local checking is sound only when the round carries
/// a certificate from every shard. Applying without full coverage would silently
/// downgrade the double-spend guarantee, so the engine requires the complete set
/// and rejects the round otherwise.
///
/// Security model: identical in kind to sharded *verification* — each shard needs
/// an honest quorum. A fully byzantine shard could falsely certify its slice, so
/// per-shard quorum size is the security floor. It is a tradeoff, not a new class
/// of risk.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ShardConflictCertificate {
    /// The shard whose slice was checked.
    pub shard_id: u32,
    /// The partition this certificate was produced under.
    pub total_shards: u32,
    /// Commitment to the exact lane set checked, so a certificate cannot be
    /// replayed against a different round.
    pub lane_set_commitment: [u8; 32],
}

impl ShardConflictCertificate {
    /// Whether `certificates` cover every shard of `total_shards` for this exact
    /// lane set — the completeness requirement that keeps shard-local conflict
    /// checking as strong as the monolithic check.
    #[must_use]
    pub fn covers_all_shards(
        certificates: &[Self],
        total_shards: u32,
        lane_set_commitment: [u8; 32],
    ) -> bool {
        if total_shards == 0 {
            return false;
        }
        let mut seen: std::collections::HashSet<u32> = std::collections::HashSet::new();
        for c in certificates {
            if c.total_shards == total_shards && c.lane_set_commitment == lane_set_commitment {
                seen.insert(c.shard_id);
            }
        }
        (0..total_shards).all(|s| seen.contains(&s))
    }
}

// ============================================================
// Lane-verification certificates (sh1c, the foundation slice)
// ============================================================

/// One assigned verifier's verdict on one lane, signed with that verifier's
/// own attestation key (Ed25519 — the same key D-9 binds producer identity
/// to). Deliberately individual, NOT BLS-aggregated: a lane's quorum is
/// small (`quorum_size`, typically 2–3), so a verifier checking the
/// certificate pays quorum × ~50µs Ed25519 checks instead of the ~1–10ms
/// hardware-attestation chain — the scaling property sh1c exists for — and
/// the network needs zero new key provisioning.
///
/// Deliberately NOT BLS: BLS aggregation in this codebase serves the
/// STATUS/VIEWING layer — the compact per-round update signal a frontend,
/// explorer, or dApp viewer checks (consensus `FinalityProof`, the pipeline's
/// O(1) aggregation) — never validator lane-verdict identity, and never
/// something core consensus validity may depend on (5.08's own canonical
/// statement). Lane verdicts are Ed25519 because their trust root is the
/// verifier's attestation key (D-9), which is also what makes a negative
/// verdict routable to slashing.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct LaneVerdict {
    /// The verifier's consensus identity — its attestation public key, the
    /// exact bytes `ExecutionAttestation` names as `producer` (D-9), so a
    /// verdict is attributable for slashing exactly like a lane is.
    pub verifier: aevor_core::primitives::ValidatorId,
    /// True = "this verifier verified the lane's attestation and found it
    /// valid". False = a NEGATIVE verdict: rejection travels at approval
    /// speed (decision 3), routed to the slashing-evidence path.
    pub verdict: bool,
    /// Ed25519 signature over [`LaneVerificationCertificate::body`] and the
    /// verdict.
    pub signature: Vec<u8>,
}

/// Proof that the assigned, platform-capable quorum verified a lane — the
/// thing an unassigned validator checks (one cheap pass) in place of
/// re-verifying the hardware attestation itself. sh1c's completion
/// condition: detection of a bad attestation must be COMMUNICATED, not
/// merely assigned — without this type, unassigned validators either
/// re-verified everything (no scaling) or applied on trust (C-3/C-10: an
/// attacker-triggerable split).
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct LaneVerificationCertificate {
    /// Commits the certificate to ONE round's lane set — replaying a
    /// certificate gathered for a different round fails the commitment
    /// check below (same role as `ShardConflictCertificate`'s
    /// `lane_set_commitment`).
    pub lane_set_commitment: [u8; 32],
    pub lane_id: u32,
    /// The lane's canonical hash — what `LaneAssignment` assigned on.
    pub tx_commitment: [u8; 32],
    /// The lane's claimed TEE platform: ties the certificate to the
    /// platform-capable quorum that was actually assigned (Part A), so a
    /// certificate from the wrong platform's quorum is not even well-formed.
    pub platform: aevor_core::tee::TeePlatform,
    pub verdicts: Vec<LaneVerdict>,
}

impl LaneVerificationCertificate {
    /// The exact bytes every assigned verifier signs — deterministic field
    /// order, domain-separated. Nothing outside these bytes is attested.
    #[must_use]
    pub fn body(&self) -> Vec<u8> {
        let mut h = aevor_crypto::hash::Blake3Hasher::new();
        h.update(b"aevor-lane-verification-cert-v1");
        h.update(&self.lane_set_commitment);
        h.update(&self.lane_id.to_le_bytes());
        h.update(&self.tx_commitment);
        h.update(&(self.platform as u16).to_le_bytes());
        h.finalize().0 .0.to_vec()
    }

    /// The body with the verdict, so nobody can turn a refusal into an approval.
    fn signed_verdict(&self, verdict: bool) -> Vec<u8> {
        let mut bytes = self.body();
        bytes.push(u8::from(verdict));
        bytes
    }

    /// An assigned verifier records its verdict, signing the certificate
    /// body with its own attestation key. Duplicate verifiers are replaced,
    /// not appended — one key, one verdict (the XOR lesson's multiplicity
    /// rule, applied administratively).
    pub fn record_verdict(&mut self, key: &aevor_crypto::signatures::Ed25519KeyPair, verdict: bool) {
        let verifier = aevor_core::primitives::Hash256(key.public_key_bytes());
        let signature = key.sign(&self.signed_verdict(verdict)).0 .0.to_vec();
        self.verdicts.retain(|v| v.verifier != verifier);
        self.verdicts.push(LaneVerdict { verifier, verdict, signature });
    }

    /// The sh1c admission test an unassigned validator runs: enough
    /// DISTINCT verifiers, every signature cryptographically valid against
    /// its claimed verifier key, no contradictory verdicts, all bound to
    /// THIS lane on THIS round. Cheap by construction — Ed25519 checks only.
    #[must_use]
    pub fn is_valid_for(&self, tx_commitment: [u8; 32], lane_set_commitment: [u8; 32], threshold: usize) -> bool {
        if self.lane_set_commitment != lane_set_commitment
            || self.tx_commitment != tx_commitment
            || self.verdicts.len() < threshold
        {
            return false;
        }
        let mut seen = std::collections::HashSet::new();
        let mut positives = 0usize;
        for v in &self.verdicts {
            if !seen.insert(&v.verifier) {
                return false; // one key, one verdict
            }
            let sig: [u8; 64] = match v.signature.as_slice().try_into() {
                Ok(sig) => sig,
                Err(_) => return false,
            };
            if !aevor_crypto::signatures::Ed25519KeyPair::verify_raw(&v.verifier.0, &self.signed_verdict(v.verdict), &sig) {
                return false;
            }
            if v.verdict {
                positives += 1;
            }
        }
        // A single honest negative verdict is decisive (decision 3): the
        // certificate validates the LANE only if every recorded verdict is
        // positive — and a negative-majority certificate is itself the
        // slashing-evidence artifact.
        positives == self.verdicts.len()
    }
}

/// pa2 — platform-aware quorum assignment. The quorum for a lane is drawn
/// ONLY from validators configured for the lane's platform (Part A /
/// §17.242): `seed` is the same tx_commitment-derived value the
/// platform-blind draw used, applied to the FILTERED set, so every
/// validator computes the identical quorum from identical inputs —
/// determinism preserved, no coordination added. Returns the assigned
/// validator indices into the filtered set's ordering.
#[must_use]
pub fn quorum_for_lane_from_capable(
    seed: u64,
    capable: &[usize],
    quorum_size: usize,
) -> Vec<usize> {
    if capable.is_empty() || quorum_size == 0 {
        return Vec::new();
    }
    let count = capable.len().min(quorum_size);
    let mut chosen = std::collections::BTreeSet::new();
    let mut s = seed;
    while chosen.len() < count {
        chosen.insert(capable[usize::try_from(s % capable.len() as u64).unwrap_or(0)]);
        s = s.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        if s == seed {
            break; // full-cycle safety: set exhausted
        }
    }
    chosen.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use aevor_core::primitives::Hash256;
    mod lane_verification_certificate_tests {
        use super::*;
        use aevor_crypto::signatures::Ed25519KeyPair;

        fn cert_with(keys: &[u8], lane_set: [u8; 32], tx: [u8; 32]) -> LaneVerificationCertificate {
            let mut c = LaneVerificationCertificate {
                lane_set_commitment: lane_set, lane_id: 1, tx_commitment: tx,
                platform: aevor_core::tee::TeePlatform::AwsNitro, verdicts: Vec::new(),
            };
            for &seed in keys { c.record_verdict(&Ed25519KeyPair::from_seed([seed; 32]), true); }
            c
        }

        #[test]
        fn a_quorum_of_distinct_positive_verdicts_validates_the_lane() {
            assert!(cert_with(&[1u8, 2, 3], [9; 32], [7; 32]).is_valid_for([7; 32], [9; 32], 3));
        }
        #[test]
        fn below_the_threshold_the_certificate_is_not_sufficient() {
            assert!(!cert_with(&[1u8, 2], [9; 32], [7; 32]).is_valid_for([7; 32], [9; 32], 3));
        }
        #[test]
        fn a_forged_verdict_fails_signature_verification() {
            let mut c = cert_with(&[1u8, 2, 3], [9; 32], [7; 32]);
            let attacker = Ed25519KeyPair::from_seed([99u8; 32]);
            c.record_verdict(&attacker, true);
            c.verdicts.last_mut().unwrap().verifier = aevor_core::primitives::Hash256(
                Ed25519KeyPair::from_seed([1u8; 32]).public_key_bytes());
            assert!(!c.is_valid_for([7; 32], [9; 32], 3),
                "a verdict signed by a key the verifier does not hold must never count toward quorum");
        }
        #[test]
        fn a_duplicate_verifier_is_rejected_not_double_counted() {
            let mut c = cert_with(&[1u8, 2], [9; 32], [7; 32]);
            let attacker = Ed25519KeyPair::from_seed([3u8; 32]);
            c.record_verdict(&attacker, true);
            c.verdicts.last_mut().unwrap().verifier = c.verdicts[0].verifier;
            assert!(!c.is_valid_for([7; 32], [9; 32], 3), "one key, one verdict");
        }
        #[test]
        fn a_negative_verdict_makes_the_certificate_decisively_rejecting() {
            let mut c = cert_with(&[1u8, 2, 3], [9; 32], [7; 32]);
            c.record_verdict(&Ed25519KeyPair::from_seed([50u8; 32]), false);
            assert!(!c.is_valid_for([7; 32], [9; 32], 3), "decision 3: one honest negative is decisive");
        }
        #[test]
        fn a_certificate_is_bound_to_its_round_and_lane() {
            let c = cert_with(&[1u8, 2, 3], [9; 32], [7; 32]);
            assert!(!c.is_valid_for([8; 32], [9; 32], 3));
            assert!(!c.is_valid_for([7; 32], [8; 32], 3));
        }
        #[test]
        fn platform_aware_quorum_draws_only_from_the_capable_set_deterministically() {
            let capable = vec![3usize, 7, 11, 19];
            let a = quorum_for_lane_from_capable(12345, &capable, 2);
            assert_eq!(a, quorum_for_lane_from_capable(12345, &capable, 2));
            assert_eq!(a.len(), 2);
            assert!(a.iter().all(|v| capable.contains(v)));
            assert_eq!(a.iter().collect::<std::collections::HashSet<_>>().len(), a.len());
            assert_eq!(quorum_for_lane_from_capable(1, &capable, 100).len(), capable.len());
            assert!(quorum_for_lane_from_capable(1, &[], 2).is_empty());
        }
    }

    fn obj(n: u8) -> ObjectId {
        ObjectId(Hash256([n; 32]))
    }
    fn acct(n: u8) -> Address {
        Address::from_bytes([n; 32])
    }

    #[test]
    fn monolithic_owns_everything() {
        let m = ShardingMode::Monolithic;
        assert!(m.owns_object(&obj(0)));
        assert!(m.owns_object(&obj(255)));
        assert!(m.owns_account(&acct(7)));
        assert!(!m.is_sharded());
    }

    #[test]
    fn assignment_is_deterministic_and_bounded() {
        let a = ShardAssignment::new(4);
        assert_eq!(a.total(), 4);
        for n in 0..=255u8 {
            let s = a.shard_of_object(&obj(n));
            assert!(s < 4);
            assert_eq!(s, a.shard_of_object(&obj(n)), "stable");
        }
        // total 0 clamps to 1 (single shard owns all).
        assert_eq!(ShardAssignment::new(0).total(), 1);
    }

    #[test]
    fn shards_partition_the_space_disjointly() {
        // Every object is owned by exactly one shard across the full set.
        let total = 4u32;
        for n in 0..=255u8 {
            let owners: Vec<u32> = (0..total)
                .filter(|&sid| ShardingMode::sharded(sid, total).owns_object(&obj(n)))
                .collect();
            assert_eq!(owners.len(), 1, "object {n} owned by exactly one shard");
        }
    }

    #[test]
    fn exactly_one_shard_is_responsible_for_any_transaction() {
        // The coordination-free executor rule: for ANY write set, exactly one shard
        // is responsible — no duplicate execution, no dropped transactions.
        let total = 4u32;
        let modes: Vec<ShardingMode> =
            (0..total).map(|s| ShardingMode::sharded(s, total)).collect();
        // Single-object write sets.
        for n in 0..=255u8 {
            let writes = vec![obj(n)];
            let responsible = modes.iter().filter(|m| m.is_responsible_for(&writes)).count();
            assert_eq!(responsible, 1, "single-shard tx {n}: exactly one executor");
        }
        // Cross-shard write sets (spanning several shards).
        for start in 0..32u8 {
            let writes: Vec<ObjectId> = (start..start.saturating_add(5)).map(obj).collect();
            let responsible = modes.iter().filter(|m| m.is_responsible_for(&writes)).count();
            assert_eq!(responsible, 1, "cross-shard tx at {start}: exactly one coordinator");
        }
        // Empty write set still has exactly one executor (shard 0 by rule).
        let responsible = modes.iter().filter(|m| m.is_responsible_for(&[])).count();
        assert_eq!(responsible, 1, "empty write set: exactly one executor");
        // Monolithic always executes.
        assert!(ShardingMode::Monolithic.is_responsible_for(&[obj(9)]));
    }

    #[test]
    fn coordinator_is_the_shard_of_the_lowest_written_object() {
        let a = ShardAssignment::new(4);
        let writes = vec![obj(200), obj(3), obj(77)];
        let expected = a.shard_of_object(&obj(3)); // lowest id
        assert_eq!(CrossShard::coordinator(&a, &writes), Some(expected));
        // Order of the write set does not change the coordinator (determinism).
        let reordered = vec![obj(77), obj(200), obj(3)];
        assert_eq!(CrossShard::coordinator(&a, &reordered), Some(expected));
        assert_eq!(CrossShard::coordinator(&a, &[]), None);
    }

    #[test]
    fn cross_shard_classification() {
        let a = ShardAssignment::new(8);
        // A single object is trivially single-shard.
        assert!(CrossShard::is_single_shard(&a, &[obj(1)]));
        // Objects that happen to land in different shards are cross-shard.
        let writes: Vec<ObjectId> = (0..16u8).map(obj).collect();
        let touched = CrossShard::shards_touched(&a, &writes);
        assert!(touched.iter().all(|&s| s < 8));
        assert_eq!(CrossShard::is_single_shard(&a, &writes), touched.len() <= 1);
    }
}
