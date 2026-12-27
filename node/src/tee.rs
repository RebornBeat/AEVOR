//! The node's Trusted-Execution seam — where a *running node* attests the blocks
//! it produces and refuses to finalize on attestation it cannot verify.
//!
//! # Why this module exists
//!
//! `aevor-execution::enclave` can execute inside an enclave and emit an
//! attestation bound to the outcome, and `aevor-consensus::pou` can admit
//! finality weight only from verified, outcome-bound attestation. Both are real
//! and tested — but until the **node** constructs them, a running node still
//! produces blocks without attesting them and finalizes without verifying
//! anything. This module is that construction point.
//!
//! It does three things:
//!
//! 1. **Derives the enclave identity from configuration** — platform preference
//!    and code measurement come from the operator's [`TeeConfig`], not from
//!    hard-coded constants, so a node is configurable rather than fixed.
//! 2. **Attests a produced block** — the block's outcome is digested and sealed
//!    into an attestation that commits to *that* block, so the attestation
//!    cannot be presented for a different one.
//! 3. **Builds the finality gate** — a [`PouAttestationGate`] carrying the
//!    operator's production and SVN policy.
//!
//! # Fails closed
//!
//! The seam is explicit: a node either has a TEE context or it does not. A node
//! without one cannot produce an attested block — [`attest_block`] returns
//! `None` rather than a placeholder attestation, so an unattested block can
//! never be mistaken for an attested one.

use aevor_config::tee::{PlatformPreference, TeeConfig};
use aevor_consensus::pou::PouAttestationGate;
use aevor_core::consensus::SecurityLevel;
use aevor_core::primitives::{BlockHash, Hash256, ValidatorWeight};
use aevor_core::tee::{AttestationReport, TeePlatform};
use aevor_crypto::hash::Blake3Hasher;
use aevor_tee::attestation::seal;

use crate::engine::BlockOutcome;

/// Domain-separation tag for block-outcome digests, so a block digest can never
/// collide with a hash computed elsewhere for another purpose.
const BLOCK_OUTCOME_DOMAIN: &[u8] = b"aevor.node.block.outcome.v1";

/// Computes the canonical digest of a produced block's outcome.
///
/// This is the value an attestation commits to. It covers the block's identity
/// (height, block hash, state root) *and* what execution actually did (accepted,
/// rejected, dropped-for-bad-signature, gas). Changing any of them changes the
/// digest, so an attestation for one block cannot be replayed onto another.
#[must_use]
pub fn block_outcome_digest(outcome: &BlockOutcome) -> Hash256 {
    let mut bytes: Vec<u8> = Vec::new();
    bytes.extend_from_slice(BLOCK_OUTCOME_DOMAIN);
    bytes.extend_from_slice(&outcome.height.to_le_bytes());
    bytes.extend_from_slice(outcome.block_hash.as_bytes());
    bytes.extend_from_slice(&outcome.state_root.0 .0);
    bytes.extend_from_slice(&(outcome.accepted as u64).to_le_bytes());
    bytes.extend_from_slice(&(outcome.rejected as u64).to_le_bytes());
    bytes.extend_from_slice(&(outcome.bad_signature as u64).to_le_bytes());
    bytes.extend_from_slice(&outcome.gas_used.to_le_bytes());
    let mut hasher = Blake3Hasher::new();
    hasher.update(&bytes);
    hasher.finalize().0
}

/// A node's Trusted-Execution context: the enclave identity it attests as, plus
/// the operator's verification policy.
///
/// Constructed from [`TeeConfig`] so the running node is governed by
/// configuration rather than by constants compiled into the binary.
///
/// **Real, tested, but not wired into the path that actually runs —
/// traced fully rather than assumed, after an earlier pass here wrongly
/// concluded there was nothing left to reconcile.** `NodeTeeContext::from_config`
/// has exactly one real call site anywhere in this workspace: its own test
/// module. `NodeEngine`'s real block production and verification
/// (`produce_attested_batch`, `check_evidence`) never constructs one —
/// it uses `ExecutionAttestation::seal`/`verify` instead, a genuinely
/// different, already-live mechanism: `seal` calls
/// `aevor_tee::evidence::produce()` for real hardware evidence when this
/// machine provides it, and falls back to a simulation signature
/// (`sim_sign`) when it doesn't — "one code path in every environment,"
/// by that function's own honest doc comment. That live path has **no
/// policy check anywhere** for whether a given network should refuse the
/// simulation fallback. This struct's own `require_production` field, and
/// the real `PouAttestationGate::submit` check that reads it, would be
/// exactly the right mechanism for that policy — but neither is reachable
/// from the code that actually produces or verifies a real block today.
///
/// **What a genuine simulation-to-production switch needs, stated
/// plainly rather than left implied:** either (a) `ExecutionAttestation`'s
/// own seal/verify path gains a real enforcement check — refusing to
/// treat a batch as validly attested when `tee_evidence` is `None` and
/// the network's `require_production` is `true` — or (b) this struct's
/// mechanism is what gets wired into that live path instead of the
/// current inline construction. Either way, this is real, unstarted
/// design and implementation work, not a config toggle away from done —
/// the same class of gap as hardware-attested execution itself, which
/// the project's own README already names as the top-priority open item.
#[derive(Clone, Debug)]
pub struct NodeTeeContext {
    platform: TeePlatform,
    code_measurement: Hash256,
    require_production: bool,
    min_svn: u32,
    is_production: bool,
}

impl NodeTeeContext {
    /// Build the context from the operator's configuration and the platform the
    /// node actually detected.
    ///
    /// `PlatformPreference::Require` pins the requested platform even when it
    /// differs from `detected`, so a misconfigured node fails loudly at
    /// verification rather than silently attesting as something else.
    #[must_use]
    pub fn from_config(
        config: &TeeConfig,
        detected: TeePlatform,
        code_measurement: Hash256,
    ) -> Self {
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
        Self {
            platform,
            code_measurement,
            require_production: config.attestation.require_production,
            min_svn: config.attestation.min_svn,
            is_production: true,
        }
    }

    /// Mark this node's enclave as a debug (non-production) enclave.
    #[must_use]
    pub fn debug_enclave(mut self) -> Self {
        self.is_production = false;
        self
    }

    /// The platform this node attests as.
    #[must_use]
    pub fn platform(&self) -> TeePlatform {
        self.platform
    }

    /// The enclave code measurement bound into every attestation produced.
    #[must_use]
    pub fn measurement(&self) -> Hash256 {
        self.code_measurement
    }

    /// The minimum enclave SVN this node's gate admits.
    #[must_use]
    pub fn min_svn(&self) -> u32 {
        self.min_svn
    }

    /// Whether this node's gate requires production enclaves.
    #[must_use]
    pub fn requires_production(&self) -> bool {
        self.require_production
    }

    /// Attest a produced block: seal an attestation binding this block's outcome
    /// digest, the enclave measurement, and a freshness nonce.
    ///
    /// Returns `None` for a zero nonce — an attestation that cannot prove
    /// freshness is never produced, so a replayable report cannot originate here.
    #[must_use]
    pub fn attest_block(&self, outcome: &BlockOutcome, nonce: [u8; 32]) -> Option<AttestationReport> {
        if nonce == [0u8; 32] {
            return None;
        }
        let digest = block_outcome_digest(outcome);
        Some(seal(AttestationReport {
            platform: self.platform,
            raw_report: Vec::new(),
            code_measurement: self.code_measurement,
            signer_measurement: self.code_measurement,
            nonce,
            is_production: self.is_production,
            svn: self.min_svn.max(1),
            user_data: digest.as_bytes().to_vec(),
        }))
    }

    /// Build the finality gate for a block at a fixed security level, carrying
    /// this node's production and SVN policy.
    #[must_use]
    pub fn gate_for_block(
        &self,
        outcome: &BlockOutcome,
        required: SecurityLevel,
        total_weight: ValidatorWeight,
    ) -> PouAttestationGate {
        let mut gate = PouAttestationGate::new(
            outcome.block_hash,
            required,
            total_weight,
            block_outcome_digest(outcome),
        )
        .requiring_min_svn(self.min_svn);
        if self.require_production {
            gate = gate.requiring_production();
        }
        gate
    }

    /// The block hash this context would gate — exposed for callers that build
    /// their own collection.
    #[must_use]
    pub fn block_hash_of(outcome: &BlockOutcome) -> BlockHash {
        outcome.block_hash
    }
}
