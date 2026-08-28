//! In-enclave execution and execution attestation — the foundation of Proof of
//! Uncorruption.
//!
//! # Why this module exists
//!
//! AEVOR's central claim is that a result is correct because *hardware attested
//! that the computation ran unmodified inside a genuine enclave* — not because
//! enough validators voted for it. That claim only means something if the
//! execution path actually runs inside a TEE and **emits an attestation that
//! commits to the result it produced**.
//!
//! [`ComposedExecutor`] is the wired execution path (pre-execution conflict
//! rejection → parallel execution → commit). This module wraps it in a
//! [`TeeRuntime`] so that every batch it executes yields an
//! [`AttestationReport`] whose `user_data` is a digest **binding that specific
//! outcome**. Consensus then verifies the attestation before the result may
//! contribute to finality (see [`verify_attested_outcome`]).
//!
//! # The binding property (why an attestation cannot be re-used)
//!
//! The attestation commits to `H(accepted ‖ rejected ‖ gas ‖ programs ‖ written
//! object ids ‖ per-tx gas)`. Changing *any* part of the outcome changes the
//! digest, so an attestation produced for one batch cannot be presented for a
//! different one. Combined with the nonce (freshness) and the platform
//! signature (authenticity), this is what makes "Proof of Uncorruption" attest
//! something concrete rather than merely asserting that an enclave exists.
//!
//! # Fails closed
//!
//! - A non-compliant runtime environment refuses to execute at all.
//! - A zero nonce is refused: an attestation that cannot prove freshness is
//!   never produced.
//! - Verification requires the platform to be supported, the signature to be
//!   valid, the report to be fresh, and the bound digest to equal the digest of
//!   the outcome actually being verified.

use aevor_core::primitives::{Address, Hash256};
use aevor_core::privacy::PrivacyLevel;
use aevor_core::tee::{AttestationReport, TeePlatform};
use aevor_dag::execution_dag::ExecutionDag;
use aevor_vm::context::BlockContext;
use aevor_crypto::hash::Blake3Hasher;
use aevor_dag::dependency::ReadWriteSet;
use aevor_tee::attestation::{seal, AttestationVerifier};
use aevor_tee::runtime::TeeRuntime;

use aevor_core::primitives::GasAmount;

use crate::composed::{ComposedExecutor, ProgramOutcome};
use crate::{ExecutionError, ExecutionResult};

/// Domain-separation tag for execution-outcome digests, so an outcome digest
/// can never collide with a hash computed for another purpose.
const OUTCOME_DOMAIN: &[u8] = b"aevor.execution.outcome.v1";

/// A [`ProgramOutcome`] together with the attestation proving it was produced
/// by an unmodified enclave.
///
/// The pair travels together: a consumer that has the outcome but not the
/// attestation has no proof of uncorruption, and an attestation whose bound
/// digest does not match the outcome is rejected.
#[derive(Clone, Debug)]
pub struct AttestedOutcome {
    /// What the execution produced.
    pub outcome: ProgramOutcome,
    /// Hardware attestation binding that outcome to an enclave measurement.
    pub attestation: AttestationReport,
    /// The Execution-DAG flow commitment for this batch (§6.4u6/v7/c5),
    /// bound into `digest()` alongside the outcome — see [`outcome_digest`].
    ///
    /// `None` when the batch contained no cross-contract calls to trace: an
    /// empty flow is a real, honest state (it is *not* the same as the flow
    /// never having been checked), and is bound the same as any other value
    /// rather than being treated as absent.
    pub flow_commitment: Hash256,
}

impl AttestedOutcome {
    /// The digest this outcome hashes to (what the attestation must commit to).
    ///
    /// Binds the flow commitment as well as the outcome fields, so an
    /// attestation cannot be presented for the right final state reached by a
    /// *different* causal path — the distinction the Execution DAG exists to
    /// make (see the Execution-DAG guide for why a state root alone cannot).
    #[must_use]
    pub fn digest(&self) -> Hash256 {
        let outcome_part = outcome_digest(&self.outcome);
        let mut bytes = Vec::with_capacity(64);
        bytes.extend_from_slice(outcome_part.as_bytes());
        bytes.extend_from_slice(self.flow_commitment.as_bytes());
        let mut hasher = Blake3Hasher::new();
        hasher.update(&bytes);
        hasher.finalize().0
    }
}

/// Computes the canonical digest of an execution outcome.
///
/// This is the value bound into the attestation's `user_data`. It covers every
/// field of the outcome, so any divergence in what was executed, accepted,
/// rejected, written, or charged produces a different digest.
#[must_use]
pub fn outcome_digest(outcome: &ProgramOutcome) -> Hash256 {
    let mut bytes: Vec<u8> = Vec::new();
    bytes.extend_from_slice(OUTCOME_DOMAIN);
    bytes.extend_from_slice(&(outcome.accepted as u64).to_le_bytes());
    bytes.extend_from_slice(&(outcome.rejected as u64).to_le_bytes());
    bytes.extend_from_slice(&(outcome.objects_written as u64).to_le_bytes());
    bytes.extend_from_slice(&outcome.total_gas_used.to_le_bytes());
    bytes.extend_from_slice(&(outcome.programs_executed as u64).to_le_bytes());
    for id in &outcome.written_object_ids {
        bytes.extend_from_slice(id.as_bytes());
    }
    for (tx, gas) in &outcome.accepted_tx_gas {
        bytes.extend_from_slice(tx.as_bytes());
        bytes.extend_from_slice(&gas.to_le_bytes());
    }
    let mut hasher = Blake3Hasher::new();
    hasher.update(&bytes);
    hasher.finalize().0
}

/// Executes batches inside a TEE runtime and attests to what they produced.
///
/// This is the seam between [`crate::composed::ComposedExecutor`] (the wired
/// execution path) and `aevor-tee` (the hardware trust root). Wrapping rather
/// than replacing the composed executor keeps a single execution path: the
/// conflict-rejection and parallel-execution semantics are exactly those the
/// end-to-end suite already exercises, now carried out inside an enclave and
/// witnessed by an attestation.
pub struct EnclaveExecutor {
    inner: ComposedExecutor,
    runtime: TeeRuntime,
    signer_measurement: Hash256,
    is_production: bool,
    svn: u32,
}

impl EnclaveExecutor {
    /// Create an enclave-backed executor over in-memory storage.
    ///
    /// `platform` and `code_measurement` identify the enclave the execution
    /// runs in; `owner` and `privacy` are applied to objects written, exactly
    /// as for [`ComposedExecutor::new`].
    #[must_use]
    pub fn new(
        platform: TeePlatform,
        code_measurement: Hash256,
        owner: Address,
        privacy: PrivacyLevel,
    ) -> Self {
        Self {
            inner: ComposedExecutor::new(owner, privacy),
            runtime: TeeRuntime::new(platform, code_measurement),
            signer_measurement: code_measurement,
            is_production: true,
            svn: 1,
        }
    }

    /// Create an enclave-backed executor over a caller-supplied storage backend
    /// (a durable `LogBackend` in a running node).
    #[must_use]
    pub fn with_backend(
        backend: Box<dyn aevor_storage::backend::StorageBackend>,
        platform: TeePlatform,
        code_measurement: Hash256,
        owner: Address,
        privacy: PrivacyLevel,
    ) -> Self {
        Self {
            inner: ComposedExecutor::with_backend(backend, owner, privacy),
            runtime: TeeRuntime::new(platform, code_measurement),
            signer_measurement: code_measurement,
            is_production: true,
            svn: 1,
        }
    }

    /// Build an enclave executor from the node's TEE configuration.
    ///
    /// The configured [`PlatformPreference`](aevor_config::tee::PlatformPreference)
    /// selects which platform this node attests as, and the attestation section's
    /// `min_svn` is carried into every report produced — so an operator's
    /// configuration governs execution rather than sitting inert beside it.
    ///
    /// `Auto` and `Any` resolve to the platform the node actually detects
    /// (supplied as `detected`); `Prefer` uses the requested platform when it is
    /// the detected one and otherwise falls back to `detected`; `Require` uses
    /// the requested platform unconditionally, so a mismatch surfaces as a
    /// failed attestation rather than a silent downgrade.
    #[must_use]
    pub fn from_config(
        config: &aevor_config::tee::TeeConfig,
        detected: TeePlatform,
        code_measurement: Hash256,
        owner: Address,
        privacy: PrivacyLevel,
    ) -> Self {
        use aevor_config::tee::PlatformPreference;
        let platform = match config.platform_preference {
            PlatformPreference::Auto | PlatformPreference::Any => detected,
            PlatformPreference::Prefer(p) => {
                if p == detected {
                    p
                } else {
                    detected
                }
            }
            PlatformPreference::Require(p) => p,
        };
        let mut ex = Self::new(platform, code_measurement, owner, privacy);
        ex.svn = config.attestation.min_svn.max(1);
        ex
    }

    /// Mark this enclave as a debug (non-production) enclave.
    ///
    /// A verifier operating under a production-required policy rejects reports
    /// from debug enclaves; this exists so that policy can be exercised rather
    /// than assumed.
    #[must_use]
    pub fn debug_enclave(mut self) -> Self {
        self.is_production = false;
        self
    }

    /// The platform this executor attests as.
    #[must_use]
    pub fn platform(&self) -> TeePlatform {
        self.runtime.platform()
    }

    /// The enclave code measurement bound into every attestation produced.
    #[must_use]
    pub fn measurement(&self) -> Hash256 {
        self.runtime.measurement()
    }

    /// Whether the enclave environment meets the required standards.
    #[must_use]
    pub fn is_compliant(&self) -> bool {
        self.runtime.is_compliant()
    }

    /// Borrow the underlying executor (state queries, rejection log).
    #[must_use]
    pub fn executor(&self) -> &ComposedExecutor {
        &self.inner
    }

    /// Mutably borrow the underlying executor.
    pub fn executor_mut(&mut self) -> &mut ComposedExecutor {
        &mut self.inner
    }

    /// Execute a program batch **inside the enclave** and produce an attestation
    /// bound to the resulting outcome, with a genuinely, automatically computed
    /// flow commitment (Subject 6 / WU-23, closing §17.109 A1–A5 for real).
    ///
    /// Prior to WU-23, this always used the empty-DAG value regardless of what
    /// the batch actually did, because nothing instrumented the interpreter's
    /// own call sites. Now it calls
    /// [`crate::composed::ComposedExecutor::process_program_batch_and_trace`]
    /// directly, so a batch whose transactions never call another contract —
    /// every batch before this unit, and the overwhelming majority after it —
    /// gets the *identical* well-defined empty commitment as before (lazy
    /// registration; see `CrossContractTracer::begin_transaction`'s own doc),
    /// while a batch that genuinely makes cross-contract calls now gets a real
    /// one automatically, with no caller needing to trace anything itself. See
    /// [`execute_attested_with_flow`](Self::execute_attested_with_flow) for a
    /// caller that wants to supply (or add to) the flow explicitly instead.
    ///
    /// # Errors
    /// Returns [`ExecutionError`] if the enclave environment is not compliant,
    /// if the nonce is zero (an attestation must be able to prove freshness), or
    /// if the underlying execution fails.
    pub fn execute_attested(
        &mut self,
        txs: &[(ReadWriteSet, Vec<u8>, Address, aevor_core::primitives::Amount, aevor_core::primitives::Amount)],
        gas_limit_per_tx: GasAmount,
        nonce: [u8; 32],
        block_context: &BlockContext,
    ) -> ExecutionResult<AttestedOutcome> {
        if nonce == [0u8; 32] {
            return Err(ExecutionError::TeeAllocationFailed {
                reason: "attestation nonce must be non-zero for freshness".to_string(),
            });
        }
        let determinism = self.runtime.determinism_for(nonce);
        let inner = &mut self.inner;
        let (outcome, tracer) = self
            .runtime
            .execute(&determinism, move |_ctx| {
                // `nonce` is already this execution's real deterministic
                // seed (see `determinism_for(nonce)` just above) — reused
                // directly as `Instruction::Entropy`'s source (§17.214/
                // WU-26 `ea9`) rather than threading a second, separate
                // seed value through this already-public API.
                inner.process_program_batch_and_trace(txs, gas_limit_per_tx, block_context, nonce)
            })
            .map_err(|e| ExecutionError::TeeAllocationFailed {
                reason: format!("enclave refused execution: {e}"),
            })??;
        Ok(self.seal_attested_outcome(outcome, tracer.commitment(), nonce))
    }

    /// Execute a program batch **inside the enclave**, and attest **both** the
    /// resulting outcome **and** the causal flow of cross-contract calls that
    /// produced it (§6.4u6 / v7 / c5).
    ///
    /// # Why the flow is bound into the same digest as the outcome
    ///
    /// A state root alone proves *where* execution ended; it says nothing about
    /// *how* it got there. Binding `flow.commitment()` into
    /// [`AttestedOutcome::digest`] closes that gap: an attestation for the right
    /// final state, reached by a *different* causal path than the one attested,
    /// fails to verify — exactly as an attestation for a different outcome
    /// already fails today.
    ///
    /// `flow` is caller-supplied here rather than automatically derived, unlike
    /// [`execute_attested`](Self::execute_attested) — for a caller that wants to
    /// assert a *specific* flow (testing an attacker-supplied commitment
    /// mismatch, for instance) or supply causal facts beyond what this batch's
    /// own execution captures, rather than the batch's own genuine, traced
    /// behavior.
    ///
    /// # Errors
    /// Same conditions as [`execute_attested`](Self::execute_attested).
    pub fn execute_attested_with_flow(
        &mut self,
        txs: &[(ReadWriteSet, Vec<u8>, Address, aevor_core::primitives::Amount, aevor_core::primitives::Amount)],
        gas_limit_per_tx: GasAmount,
        nonce: [u8; 32],
        flow: &ExecutionDag,
        block_context: &BlockContext,
    ) -> ExecutionResult<AttestedOutcome> {
        if nonce == [0u8; 32] {
            return Err(ExecutionError::TeeAllocationFailed {
                reason: "attestation nonce must be non-zero for freshness".to_string(),
            });
        }

        // Execute THROUGH the runtime, not merely alongside it. `TeeRuntime::execute`
        // refuses a non-compliant environment before the workload runs and hands the
        // deterministic context (seed + timing-variance policy) to the batch, so the
        // bytecode executes under the enclave's determinism guarantees. The seed is
        // derived from the freshness nonce, so two nodes executing the same batch in
        // the same round derive the same context.
        let determinism = self.runtime.determinism_for(nonce);
        let inner = &mut self.inner;
        let outcome = self
            .runtime
            .execute(&determinism, move |_ctx| {
                inner.process_program_batch(txs, gas_limit_per_tx, block_context, nonce)
            })
            .map_err(|e| ExecutionError::TeeAllocationFailed {
                reason: format!("enclave refused execution: {e}"),
            })??;

        Ok(self.seal_attested_outcome(outcome, flow.commitment(), nonce))
    }

    /// Shared by [`Self::execute_attested`]/[`Self::execute_attested_with_flow`]:
    /// build the placeholder attestation, compute the real digest binding
    /// `flow_commitment` alongside the outcome, then seal the final report —
    /// the only difference between the two callers is *how* `flow_commitment`
    /// was obtained (traced automatically vs. supplied by the caller), not
    /// anything about how it gets bound in.
    fn seal_attested_outcome(&self, outcome: ProgramOutcome, flow_commitment: Hash256, nonce: [u8; 32]) -> AttestedOutcome {
        let attested = AttestedOutcome {
            outcome,
            // Placeholder attestation replaced below once digest() can see both
            // fields; sealed with the real digest as user_data.
            attestation: AttestationReport {
                platform: self.runtime.platform(),
                raw_report: Vec::new(),
                code_measurement: self.runtime.measurement(),
                signer_measurement: self.signer_measurement,
                nonce,
                is_production: self.is_production,
                svn: self.svn,
                user_data: Vec::new(),
            },
            flow_commitment,
        };
        let digest = attested.digest();

        let report = seal(AttestationReport {
            user_data: digest.as_bytes().to_vec(),
            ..attested.attestation
        });

        AttestedOutcome {
            attestation: report,
            ..attested
        }
    }
}

/// Verifies that an attested outcome is genuine — the check consensus performs
/// before a result may contribute to finality.
///
/// All four conditions must hold:
/// 1. the platform is supported and the report's signature verifies against the
///    trust root (delegated to [`AttestationVerifier`], the canonical
///    five-platform verifier);
/// 2. the report is **fresh** (non-zero nonce);
/// 3. the report commits to a **non-degenerate** code measurement; and
/// 4. the bound `user_data` digest equals the digest of the outcome presented.
///
/// Condition 4 is what stops an otherwise-valid attestation from being replayed
/// against a different result.
///
/// # Errors
/// Returns an error if the underlying platform verification step fails.
pub fn verify_attested_outcome(attested: &AttestedOutcome) -> ExecutionResult<bool> {
    let report = &attested.attestation;

    if report.nonce == [0u8; 32] {
        return Ok(false);
    }
    if report.code_measurement.is_zero() {
        return Ok(false);
    }

    let signature_ok = AttestationVerifier::verify(report)
        .map_err(|e| ExecutionError::TeeAllocationFailed {
            reason: format!("attestation verification: {e}"),
        })?;
    if !signature_ok {
        return Ok(false);
    }

    // Must match what the producer seals: AttestedOutcome::digest() binds the
    // OUTCOME *and* the flow_commitment together (§6.4u6) — checking only
    // outcome_digest() here would silently stop verifying the causal-flow half
    // of what was attested.
    let expected = attested.digest();
    Ok(report.user_data.as_slice() == expected.as_bytes())
}

/// Verifies an attested outcome under a policy that requires a production
/// (non-debug) enclave.
///
/// # Errors
/// Returns an error if the underlying platform verification step fails.
pub fn verify_attested_outcome_production(attested: &AttestedOutcome) -> ExecutionResult<bool> {
    if !attested.attestation.is_production {
        return Ok(false);
    }
    verify_attested_outcome(attested)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aevor_core::primitives::ObjectId;

    fn oid(n: u8) -> ObjectId {
        ObjectId(Hash256([n; 32]))
    }

    fn rw(writes: &[u8]) -> ReadWriteSet {
        let tag = writes.first().copied().unwrap_or(1);
        ReadWriteSet {
            transaction: Hash256([tag; 32]),
            reads: Default::default(),
            writes: writes.iter().map(|&n| oid(n)).collect(),
        }
    }

    fn gas() -> GasAmount {
        GasAmount::from_u64(100_000)
    }

    fn executor() -> EnclaveExecutor {
        EnclaveExecutor::new(
            TeePlatform::IntelSgx,
            Hash256([7u8; 32]),
            Address::from_bytes([1u8; 32]),
            PrivacyLevel::Public,
        )
    }

    fn batch() -> Vec<(ReadWriteSet, Vec<u8>, Address, aevor_core::primitives::Amount, aevor_core::primitives::Amount)> {
        vec![
            (rw(&[1]), Vec::new(), Address([0xA1; 32]), aevor_core::primitives::Amount::ZERO, aevor_core::primitives::Amount::ZERO),
            (rw(&[2]), Vec::new(), Address([0xA2; 32]), aevor_core::primitives::Amount::ZERO, aevor_core::primitives::Amount::ZERO),
        ]
    }

    fn block_context() -> BlockContext {
        BlockContext {
            height: aevor_core::primitives::BlockHeight(1),
            timestamp: aevor_core::consensus::ConsensusTimestamp { round: 1, sequence: 0, block_height: 1 },
            chain_id: aevor_core::primitives::ChainId::MAINNET,
        }
    }

    // --- CAPABILITY: the flow-attested seam (§6.4u6 / v7 / c5) ---

    fn tx(n: u8) -> Hash256 {
        Hash256([n; 32])
    }

    #[test]
    fn execute_attested_defaults_to_the_empty_flow() {
        // The plain entry point must not silently claim a flow it never
        // examined — it commits to the well-defined EMPTY flow, not to nothing.
        let mut ex = executor();
        let out = ex
            .execute_attested(&batch(), gas(), [9u8; 32], &block_context())
            .expect("attested execution");
        assert_eq!(out.flow_commitment, ExecutionDag::new().commitment());
    }

    #[test]
    fn a_supplied_flow_is_bound_into_the_attested_digest() {
        let mut dag = ExecutionDag::new();
        dag.add_node(tx(1));
        dag.add_causal_edge(tx(1), tx(2));

        let mut ex = executor();
        let out = ex
            .execute_attested_with_flow(&batch(), gas(), [9u8; 32], &dag, &block_context())
            .expect("attested execution");
        assert_eq!(out.flow_commitment, dag.commitment());
        assert!(verify_attested_outcome(&out).expect("verify"));
    }

    #[test]
    fn identical_outcome_and_flow_reattest_to_the_same_digest() {
        let dag = {
            let mut d = ExecutionDag::new();
            d.add_causal_edge(tx(1), tx(2));
            d
        };
        let mut a = executor();
        let out_a = a
            .execute_attested_with_flow(&batch(), gas(), [1u8; 32], &dag, &block_context())
            .expect("attested");
        let mut b = executor();
        let out_b = b
            .execute_attested_with_flow(&batch(), gas(), [2u8; 32], &dag, &block_context())
            .expect("attested");
        assert_eq!(
            out_a.digest(),
            out_b.digest(),
            "same outcome + same flow must reattest identically regardless of nonce"
        );
    }

    // --- SECURITY / NEGATIVE: a different causal path must not verify ---

    #[test]
    fn a_different_flow_for_the_same_outcome_changes_the_digest() {
        // THE property this seam exists for: the same final state reached by a
        // different causal path must be distinguishable.
        let mut dag_a = ExecutionDag::new();
        dag_a.add_causal_edge(tx(1), tx(2));
        let mut dag_b = ExecutionDag::new();
        dag_b.add_causal_edge(tx(2), tx(1)); // reversed causality, same "outcome"

        let mut ex = executor();
        let out_a = ex
            .execute_attested_with_flow(&batch(), gas(), [9u8; 32], &dag_a, &block_context())
            .expect("attested");
        let mut ex2 = executor();
        let out_b = ex2
            .execute_attested_with_flow(&batch(), gas(), [9u8; 32], &dag_b, &block_context())
            .expect("attested");

        assert_ne!(
            out_a.digest(),
            out_b.digest(),
            "a different causal path for the same outcome fields must not collide"
        );
    }

    #[test]
    fn an_attestation_does_not_verify_against_a_substituted_flow() {
        // An attacker who reached the right final state via a DIFFERENT causal
        // path must not be able to present that path's attestation as if it
        // were for a legitimate flow: the report's user_data was sealed to the
        // original flow_commitment, so substituting flow_commitment on the
        // returned struct (without re-sealing) must be caught by the digest
        // check any consensus-side verifier performs.
        let mut honest = ExecutionDag::new();
        honest.add_causal_edge(tx(1), tx(2));

        let mut ex = executor();
        let mut out = ex
            .execute_attested_with_flow(&batch(), gas(), [9u8; 32], &honest, &block_context())
            .expect("attested");

        let mut substituted = ExecutionDag::new();
        substituted.add_causal_edge(tx(9), tx(1)); // a different, unattested path
        out.flow_commitment = substituted.commitment();

        assert_ne!(
            out.digest(),
            Hash256(out.attestation.user_data.clone().try_into().unwrap()),
            "the sealed attestation must no longer match the (tampered) digest"
        );
    }

    // --- CAPABILITY: the core PoU flow ---

    #[test]
    fn in_enclave_execution_produces_an_attestation() {
        let mut ex = executor();
        let out = ex
            .execute_attested(&batch(), gas(), [9u8; 32], &block_context())
            .expect("attested execution");
        assert_eq!(out.outcome.accepted, 2);
        assert_eq!(out.attestation.platform, TeePlatform::IntelSgx);
        assert!(!out.attestation.raw_report.is_empty(), "report must be sealed");
    }

    #[test]
    fn the_attestation_verifies() {
        let mut ex = executor();
        let out = ex
            .execute_attested(&batch(), gas(), [9u8; 32], &block_context())
            .expect("attested execution");
        assert!(verify_attested_outcome(&out).expect("verify"));
    }

    #[test]
    fn the_attestation_binds_the_enclave_measurement() {
        let mut ex = executor();
        let out = ex
            .execute_attested(&batch(), gas(), [9u8; 32], &block_context())
            .expect("attested execution");
        assert_eq!(out.attestation.code_measurement, ex.measurement());
    }

    #[test]
    fn every_platform_can_produce_a_verifiable_execution_attestation() {
        for platform in [
            TeePlatform::IntelSgx,
            TeePlatform::AmdSev,
            TeePlatform::ArmTrustZone,
            TeePlatform::RiscvKeystone,
            TeePlatform::AwsNitro,
        ] {
            let mut ex = EnclaveExecutor::new(
                platform,
                Hash256([7u8; 32]),
                Address::from_bytes([1u8; 32]),
                PrivacyLevel::Public,
            );
            let out = ex
                .execute_attested(&batch(), gas(), [9u8; 32], &block_context())
                .expect("attested execution");
            assert!(
                verify_attested_outcome(&out).expect("verify"),
                "{platform:?} must produce a verifiable attestation"
            );
        }
    }

    #[test]
    fn conflict_rejection_still_applies_inside_the_enclave() {
        let mut ex = executor();
        // Both transactions write object 1 — the second must be rejected
        // before execution, exactly as on the non-attested path.
        let txs = vec![
            (rw(&[1]), Vec::new(), Address([0xB1; 32]), aevor_core::primitives::Amount::ZERO, aevor_core::primitives::Amount::ZERO),
            (rw(&[1]), Vec::new(), Address([0xB2; 32]), aevor_core::primitives::Amount::ZERO, aevor_core::primitives::Amount::ZERO),
        ];
        let out = ex
            .execute_attested(&txs, gas(), [9u8; 32], &block_context())
            .expect("attested execution");
        assert_eq!(out.outcome.accepted, 1);
        assert_eq!(out.outcome.rejected, 1);
    }

    #[test]
    fn the_outcome_digest_is_deterministic() {
        let mut a = executor();
        let mut b = executor();
        let oa = a
            .execute_attested(&batch(), gas(), [9u8; 32], &block_context())
            .expect("a");
        let ob = b
            .execute_attested(&batch(), gas(), [9u8; 32], &block_context())
            .expect("b");
        assert_eq!(oa.digest(), ob.digest(), "same inputs must digest identically");
    }

    // --- SECURITY / NEGATIVE: attestation soundness, freshness, fails-closed ---

    #[test]
    fn an_attestation_cannot_be_replayed_against_a_different_outcome() {
        let mut ex = executor();
        let mut out = ex
            .execute_attested(&batch(), gas(), [9u8; 32], &block_context())
            .expect("attested execution");
        // Take the genuine attestation and present it for a different result.
        out.outcome.accepted += 1;
        assert!(
            !verify_attested_outcome(&out).expect("verify"),
            "an attestation must not verify against an outcome it did not attest"
        );
    }

    #[test]
    fn tampering_with_the_bound_digest_is_rejected() {
        let mut ex = executor();
        let mut out = ex
            .execute_attested(&batch(), gas(), [9u8; 32], &block_context())
            .expect("attested execution");
        out.attestation.user_data = vec![0xAA; 32];
        assert!(!verify_attested_outcome(&out).expect("verify"));
    }

    #[test]
    fn tampering_with_the_measurement_after_sealing_is_rejected() {
        let mut ex = executor();
        let mut out = ex
            .execute_attested(&batch(), gas(), [9u8; 32], &block_context())
            .expect("attested execution");
        out.attestation.code_measurement = Hash256([0xBB; 32]);
        assert!(!verify_attested_outcome(&out).expect("verify"));
    }

    #[test]
    fn tampering_with_the_nonce_after_sealing_is_rejected() {
        let mut ex = executor();
        let mut out = ex
            .execute_attested(&batch(), gas(), [9u8; 32], &block_context())
            .expect("attested execution");
        out.attestation.nonce = [4u8; 32];
        assert!(!verify_attested_outcome(&out).expect("verify"));
    }

    #[test]
    fn a_garbage_quote_is_rejected() {
        let mut ex = executor();
        let mut out = ex
            .execute_attested(&batch(), gas(), [9u8; 32], &block_context())
            .expect("attested execution");
        out.attestation.raw_report = vec![0xFF; 64];
        assert!(!verify_attested_outcome(&out).expect("verify"));
    }

    #[test]
    fn an_unsealed_report_is_rejected() {
        let mut ex = executor();
        let mut out = ex
            .execute_attested(&batch(), gas(), [9u8; 32], &block_context())
            .expect("attested execution");
        out.attestation.raw_report.clear();
        assert!(!verify_attested_outcome(&out).expect("verify"));
    }

    #[test]
    fn a_zero_nonce_attestation_is_never_produced() {
        let mut ex = executor();
        let err = ex.execute_attested(&batch(), gas(), [0u8; 32], &block_context());
        assert!(err.is_err(), "freshness must be enforced at production time");
    }

    #[test]
    fn a_stale_zero_nonce_report_fails_verification() {
        let mut ex = executor();
        let mut out = ex
            .execute_attested(&batch(), gas(), [9u8; 32], &block_context())
            .expect("attested execution");
        out.attestation.nonce = [0u8; 32];
        assert!(!verify_attested_outcome(&out).expect("verify"));
    }

    #[test]
    fn a_zero_measurement_is_rejected_even_if_sealed() {
        let mut ex = EnclaveExecutor::new(
            TeePlatform::IntelSgx,
            Hash256::ZERO,
            Address::from_bytes([1u8; 32]),
            PrivacyLevel::Public,
        );
        let out = ex
            .execute_attested(&batch(), gas(), [9u8; 32], &block_context())
            .expect("attested execution");
        assert!(
            !verify_attested_outcome(&out).expect("verify"),
            "a degenerate measurement must never be trusted (fails closed)"
        );
    }

    #[test]
    fn a_debug_enclave_is_rejected_under_a_production_required_policy() {
        let mut ex = executor().debug_enclave();
        let out = ex
            .execute_attested(&batch(), gas(), [9u8; 32], &block_context())
            .expect("attested execution");
        // It is a structurally valid attestation...
        assert!(verify_attested_outcome(&out).expect("verify"));
        // ...but the production policy refuses it.
        assert!(!verify_attested_outcome_production(&out).expect("verify"));
    }

    #[test]
    fn a_production_enclave_passes_the_production_policy() {
        let mut ex = executor();
        let out = ex
            .execute_attested(&batch(), gas(), [9u8; 32], &block_context())
            .expect("attested execution");
        assert!(verify_attested_outcome_production(&out).expect("verify"));
    }

    // --- CONFIG-DRIVEN CONSTRUCTION (interconnection #5) ---

    #[test]
    fn config_require_pins_the_platform() {
        let mut cfg = aevor_config::tee::TeeConfig::default();
        cfg.platform_preference =
            aevor_config::tee::PlatformPreference::Require(TeePlatform::AwsNitro);
        let ex = EnclaveExecutor::from_config(
            &cfg,
            TeePlatform::IntelSgx, // detected differs
            Hash256([7u8; 32]),
            Address::from_bytes([1u8; 32]),
            PrivacyLevel::Public,
        );
        assert_eq!(
            ex.platform(),
            TeePlatform::AwsNitro,
            "Require must pin the platform, not silently downgrade to detected"
        );
    }

    #[test]
    fn config_auto_uses_the_detected_platform() {
        let cfg = aevor_config::tee::TeeConfig::default();
        let ex = EnclaveExecutor::from_config(
            &cfg,
            TeePlatform::RiscvKeystone,
            Hash256([7u8; 32]),
            Address::from_bytes([1u8; 32]),
            PrivacyLevel::Public,
        );
        assert_eq!(ex.platform(), TeePlatform::RiscvKeystone);
    }

    #[test]
    fn config_min_svn_is_carried_into_produced_reports() {
        let mut cfg = aevor_config::tee::TeeConfig::default();
        cfg.attestation.min_svn = 7;
        let mut ex = EnclaveExecutor::from_config(
            &cfg,
            TeePlatform::IntelSgx,
            Hash256([7u8; 32]),
            Address::from_bytes([1u8; 32]),
            PrivacyLevel::Public,
        );
        let out = ex
            .execute_attested(&batch(), gas(), [9u8; 32], &block_context())
            .expect("attested execution");
        assert_eq!(out.attestation.svn, 7);
        assert!(verify_attested_outcome(&out).expect("verify"));
    }

    #[test]
    fn different_outcomes_produce_different_digests() {
        let mut a = executor();
        let mut b = executor();
        let oa = a
            .execute_attested(&batch(), gas(), [9u8; 32], &block_context())
            .expect("a");
        let ob = b
            .execute_attested(
                &[(rw(&[1]), Vec::new(), Address([0xC1; 32]), aevor_core::primitives::Amount::ZERO, aevor_core::primitives::Amount::ZERO)],
                gas(),
                [9u8; 32],
                &block_context(),
            )
            .expect("b");
        assert_ne!(oa.digest(), ob.digest());
    }
}
