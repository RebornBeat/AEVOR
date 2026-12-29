//! A lane as its validator signed it, with the evidence of its TEE (`29` §1.13).
//!
//! The evidence proves that accepted code ran on exactly these inputs with exactly
//! this result. Checking it takes the vendor's public keys and the list of
//! accepted code, so anyone can do it, at once, without a vote and without a
//! checkpoint.

use aevor_core::primitives::Hash256;
use aevor_core::transaction::FailureReason;
use aevor_crypto::hash::Blake3Hasher;

/// What stands for one exact lane: number, evidence and changes.
#[must_use]
pub fn lane_digest(lane_id: u32, attestation: &ExecutionAttestation, delta_hash: &[u8; 32]) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.update(b"aevor-lane");
    h.update(&lane_id.to_le_bytes());
    h.update(&bincode::serialize(attestation).unwrap_or_default());
    h.update(delta_hash);
    h.finalize().0 .0
}

/// What the software TEE measures: all source code this program was built from (`build.rs`).
/// Everybody who builds the same version gets the same on any machine; a changed line gives
/// another. As on a chip, a network accepts only the measurements it lists.
#[must_use]
pub fn software_measurement() -> Vec<u8> {
    let mut h = Blake3Hasher::new();
    h.update(b"aevor-software-tee-v2");
    h.update(env!("AEVOR_SOURCE").as_bytes());
    h.update(&PROTOCOL_RULES_VERSION.to_le_bytes());
    h.finalize().0 .0.to_vec()
}

/// What a lane signs about its transactions: those that took effect, those that
/// failed and the events, in order.
#[must_use]
pub fn transactions_commitment(included: &[Hash256], failed: &[(Hash256, FailureReason)], events: &[(Hash256, u64, u64)]) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    for hash in included {
        h.update(&hash.0);
    }
    if !failed.is_empty() {
        let mut f = Blake3Hasher::new();
        f.update(b"aevor-lane-failed");
        f.update(&bincode::serialize(failed).unwrap_or_default());
        h.update(&f.finalize().0 .0);
    }
    if let Some(digest) = events_digest(events) {
        h.update(&digest);
    }
    h.finalize().0 .0
}

/// What a lane's transaction commitment ends with when its contracts emitted
/// events, so nodes that do not execute the lane can record them.
fn events_digest(events: &[(Hash256, u64, u64)]) -> Option<[u8; 32]> {
    if events.is_empty() {
        return None;
    }
    let mut h = Blake3Hasher::new();
    h.update(b"aevor-lane-events");
    for (tx, topic, data) in events {
        h.update(&tx.0);
        h.update(&topic.to_le_bytes());
        h.update(&data.to_le_bytes());
    }
    Some(h.finalize().0 .0)
}

/// What a TEE's report binds: a digest of the transition, because SGX and SEV-SNP
/// reports have room for 64 bytes.
#[must_use]
pub fn report_data(body: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    let (first, second) = out.split_at_mut(32);
    for (half, tag) in [(first, b"aevor-lane-0"), (second, b"aevor-lane-1")] {
        let mut h = Blake3Hasher::new();
        h.update(tag);
        h.update(body);
        half.copy_from_slice(&h.finalize().0 .0);
    }
    out
}

/// What a producer signs: the transition and the evidence it came with, so that nobody
/// can put other evidence in its place.
#[must_use]
pub fn signed_message(mut body: Vec<u8>, evidence: Option<&aevor_tee::evidence::AttestationEvidence>) -> Vec<u8> {
    let mut h = Blake3Hasher::new();
    h.update(b"aevor-evidence");
    h.update(&bincode::serialize(&evidence).unwrap_or_default());
    body.extend_from_slice(&h.finalize().0 .0);
    body
}

/// Version of the protocol rules. Every lane signs it, so nodes of different
/// versions refuse each other's. Raise it whenever economics or execution change.
pub const PROTOCOL_RULES_VERSION: u32 = 36; // 36: everything is locked in a lane, which is an environment that governance has approved, and its user unlocks it by signing lane, version and time limit; any validator of the lane enters it, a lane names what it has taken in of the others, and one order for all decides where two do not go together. 35: between homes everything crosses at the checkpoint, and a lane names that checkpoint by its block; whoever follows calculates a lane itself. 34: enclave keys are in the state root from the first on; the price moves once for every second that has passed. 33: the price of gas goes by time, no fixed wait between checkpoints. 32: the chain has a time of its own, measured in the enclaves; what lasts goes by it and not by heights. 31: a lane states the version of every object it saw and every node checks it; a contract can be declared as a whole; programs can look at objects elsewhere. 30: the state names the environment behind each enclave key; only validators with the same one check a lane. 29: lanes that wait for nobody, checkpoints instead of a vote on every height. 28: lanes state what they add to and take from stakes. 27: calls run at the home of what they change. 26: the software TEE measures the source code; it is for testnet only. 25: lanes state what they add to and take from balances, not totals. 24: contract code and storage have ids in their contract's partition. 23: the software TEE makes a report of its own, and producers sign the evidence too. 22: validators that vanish leave the list, and more than half of it decides. 21: the rules of a network stand in the state in versions, changed by its validators. 20: the state names the accepted TEE code, the flow is hashed once, PCR8. 19: validators join by transaction, the state names them and the blocks, blocks cover notes and events. 18: objects have a maker, a kind and a lock, are created, handed over and deleted; the state root covers them whole

/// What a lane's validator signs: the change from one state to the next, and
/// commitments to everything in it, with the evidence of its TEE.
#[derive(Default, Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ExecutionAttestation {
    /// The validator that produced this transition. Bound into the signed body,
    /// so it cannot be altered without invalidating the attestation — this is what
    /// prevents an attacker from attributing a bad lane to a victim validator and
    /// having the victim slashed.
    pub producer: aevor_core::primitives::ValidatorId,
    /// State root before the batch.
    pub prior_root: [u8; 32],
    /// State root after the batch.
    pub new_root: [u8; 32],
    /// BLAKE3 commitment over the accepted transaction hashes.
    pub tx_commitment: [u8; 32],
    /// BLAKE3 commitment over the per-account balance changes (see
    /// `StateDelta::balance_commitment`). Binds the settlement result into the
    /// attested body without paying the Merkle cost of state-root commitment: a
    /// verifier rejects balance deltas that do not hash to this, and a
    /// re-executing validator that recomputes a different value has caught a
    /// corrupt producer.
    pub balance_commitment: [u8; 32],
    /// BLAKE3 commitment over the per-account stake changes (see
    /// `StateDelta::stake_commitment`) — the same real security property
    /// `balance_commitment` provides, applied to stake (§17.159, closing the
    /// gap §17.158 found: staking was a direct RPC mutation with no
    /// consensus-level verification at all). `#[serde(default)]` so an
    /// attestation sealed before this field existed still deserializes.
    #[serde(default)]
    pub stake_commitment: [u8; 32],
    /// BLAKE3 commitment over delegation changes (see
    /// `StateDelta::delegation_commitment`) — the same real security
    /// property `balance_commitment`/`stake_commitment` provide, applied to
    /// delegation (§17.164). `#[serde(default)]` so an attestation sealed
    /// before this field existed still deserializes.
    #[serde(default)]
    pub delegation_commitment: [u8; 32],
    /// BLAKE3 commitment over nonce changes (see `StateDelta::nonce_commitment`)
    /// — closes the real gap that nonce enforcement previously only happened
    /// at mempool admission (§17.172); a verifier both checks this
    /// commitment matches *and* independently re-derives the
    /// strictly-increasing rule against its own prior state, so a
    /// malicious producer cannot get a replay accepted merely by computing
    /// the hash correctly. `#[serde(default)]` so an attestation sealed
    /// before this field existed still deserializes.
    #[serde(default)]
    pub nonce_commitment: [u8; 32],
    /// BLAKE3 commitment over deployed-contract-code changes (see
    /// `StateDelta::contract_code_commitment`) — closes a real,
    /// confirmed bug (§17.182): without this, a validator that did not
    /// itself process a `Deploy` transaction could never locally execute
    /// `CallContract` into that contract, since `apply_owned_delta` had no
    /// path into the executing engine's own object store at all, in any
    /// sharding mode. `#[serde(default)]` so an attestation sealed before
    /// this field existed still deserializes.
    #[serde(default)]
    pub contract_code_commitment: [u8; 32],
    /// TEE seal over the canonical body (64 bytes) — the simulation signature,
    /// used off-hardware (tests, non-enclave nodes).
    pub signature: Vec<u8>,
    /// **Real** hardware attestation evidence, in whichever TEE format this
    /// validator's platform produces (Nitro document, SGX quote, SEV-SNP report,
    /// PSA token, or Keystone report). It binds the canonical body, so verifying
    /// it proves the correct code ran in a genuine enclave and produced exactly
    /// this transition. `None` off-hardware (the `signature` field is used).
    #[serde(default)]
    pub tee_evidence: Option<aevor_tee::evidence::AttestationEvidence>,
    /// The Execution-DAG flow commitment (§6.4u6/v7/c5) — bound into the same
    /// attested body as the state transition, closing the gap where
    /// `aevor-execution::enclave::AttestedOutcome` already bound a flow
    /// commitment (m66/m67) but that mechanism was never reachable from this,
    /// the real node's actual attestation path (confirmed by exhaustive grep,
    /// `CHECKLIST.md` §17.136). An attestation for the right final state,
    /// reached by a *different* causal path than the one attested, must fail
    /// to verify here exactly as it already did in the (unreachable) other
    /// mechanism. Currently always the well-defined **empty**-DAG commitment
    /// — not because the property is unimportant, but honestly: the current
    /// minimal bytecode ISA has no cross-contract-call instruction yet
    /// (confirmed §17.109), so there is no real causal flow to bind until
    /// that capability exists. Wiring the binding now means the day
    /// cross-contract calling lands, no further change to this attestation
    /// type is needed.
    #[serde(default)]
    pub flow_commitment: [u8; 32],
    /// BLAKE3 commitment over declared reads (rc10, see
    /// `StateDelta::read_commitment`) — closes a real asymmetry: intra-lane
    /// conflict detection (`aevor-dag::dependency`) is complete (WAW/RAW/WAR),
    /// but inter-lane checking compared writes against writes only, sound
    /// *only* because every lane forked from the same `prior_root` (snapshot
    /// isolation over that common point). `#[serde(default)]` so an
    /// attestation sealed before this field existed still deserializes.
    #[serde(default)]
    pub read_commitment: [u8; 32],
    /// BLAKE3 commitment over unbonding entries (C-21, see
    /// `StateDelta::unbonding_commitment`) — closes the state-sync gap
    /// where a verifier had no path to learn that another producer's
    /// unstake moved value `stakes → unbonding`: only that stake decreased,
    /// with nothing accounting for where it went, making a genuine unstake
    /// indistinguishable from value destruction under rc4's conservation
    /// check. `#[serde(default)]` for the same reason as every field added
    /// after this type's first version.
    #[serde(default)]
    pub unbonding_commitment: [u8; 32],
    /// Total fees this batch settled (rc4) — bound into the attested body
    /// so a verifier can check the conservation invariant
    /// (`Σ(Δbalances) + Σ(Δstakes) + settled_fees - issuance == 0`,
    /// `StateDelta::conservation_holds`) without re-executing: every other
    /// term is computable from the delta and the verifier's own prior
    /// state, but fees settled are not otherwise part of the attested body.
    /// `#[serde(default)]` for the same reason as every other field added
    /// after this type's first version.
    #[serde(default)]
    pub settled_fees: u128,
    /// Total new value issued this batch (rc4) — carried for completeness
    /// alongside `settled_fees` in the same conservation check. Always `0`
    /// on a running chain: `fund()` already returns `false` at any
    /// `height != 0`, so there is no minting primitive past genesis: this
    /// field exists so the invariant is stated completely, not because
    /// anything today produces a nonzero value for it.
    #[serde(default)]
    pub issuance: u128,
    /// Where on the chain this lane belongs: a digest of the network, the
    /// height and the ledger it builds on ([`NodeEngine::lane_position`]).
    /// `prior_root` cannot say so, because balances are not part of it. Zero
    /// outside rounds.
    #[serde(default)]
    pub position: [u8; 32],
}

impl ExecutionAttestation {
    #[allow(clippy::too_many_arguments)]
    fn body(
        producer: &aevor_core::primitives::ValidatorId,
        prior: &[u8; 32],
        new: &[u8; 32],
        txc: &[u8; 32],
        balc: &[u8; 32],
        stkc: &[u8; 32],
        delc: &[u8; 32],
        noc: &[u8; 32],
        ccc: &[u8; 32],
        flow: &[u8; 32],
        readc: &[u8; 32],
        settled_fees: u128,
        issuance: u128,
        unbc: &[u8; 32],
        position: &[u8; 32],
    ) -> Vec<u8> {
        let mut b = Vec::with_capacity(388);
        // Bind WHO produced this transition. Without it, lane attribution is
        // attacker-mutable metadata: a forged lane could name a victim as its
        // producer and the victim would be slashed for it.
        b.extend_from_slice(&producer.0);
        b.extend_from_slice(prior);
        b.extend_from_slice(new);
        b.extend_from_slice(txc);
        b.extend_from_slice(balc);
        b.extend_from_slice(stkc);
        b.extend_from_slice(delc);
        b.extend_from_slice(noc);
        b.extend_from_slice(ccc);
        b.extend_from_slice(flow);
        // rc10/rc4: read commitment, settled fees, issuance — all part of
        // the finalized rule set this PROTOCOL_RULES_VERSION bump covers.
        b.extend_from_slice(readc);
        b.extend_from_slice(&settled_fees.to_le_bytes());
        b.extend_from_slice(&issuance.to_le_bytes());
        // C-21: unbonding commitment — added within the same unreleased v6
        // body as the fields above, not a further version bump.
        b.extend_from_slice(unbc);
        b.extend_from_slice(position);
        // Pin the finalized protocol rules (fee formula, gas schedule, settlement,
        // abuse guard) into the attested body. A validator running a different
        // rule version signs a different body, so verifiers on another version
        // reject its blocks — this is what forces every node onto the same
        // finalized economics, not just the same state.
        b.extend_from_slice(&PROTOCOL_RULES_VERSION.to_le_bytes());
        b
    }

    /// Seal an attestation over a transition (producing validator's TEE).
    ///
    /// **Production-first:** when running inside a Nitro Enclave this binds the
    /// canonical body into a *real* hardware attestation document (via the NSM
    /// device). Off-hardware (tests, non-enclave nodes) there is no device, so it
    /// falls back to the simulation signature — the same call, correct in both
    /// environments.
    ///
    /// # Producer authenticity (D-9)
    ///
    /// Takes the signer's real keypair, never a bare `ValidatorId`. `producer`
    /// is derived here, from `signer.public_key_bytes()` — it is not accepted
    /// from the caller, so an attestation naming a producer whose key the
    /// caller does not hold cannot be constructed at all. This closes a real
    /// forgery hole: off-hardware, the previous signature signed every body
    /// with `sim_sign`'s fixed, publicly-known key regardless of which
    /// `producer` value was passed in, so any observer could mint an
    /// attestation naming any validator as producer, and `detect_lane_corruption`'s
    /// own "attribute to the ATTESTED producer, never the claimed field" defense
    /// was hollow off-hardware — attested and claimed were the same forgeable
    /// value. Signing with the producer's own key makes that structurally
    /// impossible rather than merely checked.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn seal(
        signer: &aevor_crypto::signatures::Ed25519KeyPair,
        prior_root: [u8; 32],
        new_root: [u8; 32],
        tx_commitment: [u8; 32],
        balance_commitment: [u8; 32],
        stake_commitment: [u8; 32],
        delegation_commitment: [u8; 32],
        nonce_commitment: [u8; 32],
        contract_code_commitment: [u8; 32],
        flow_commitment: [u8; 32],
        read_commitment: [u8; 32],
        settled_fees: u128,
        issuance: u128,
        unbonding_commitment: [u8; 32],
    ) -> Self {
        Self::seal_with(
            signer, false, [0; 32], prior_root, new_root, tx_commitment, balance_commitment, stake_commitment,
            delegation_commitment, nonce_commitment, contract_code_commitment, flow_commitment, read_commitment,
            settled_fees, issuance, unbonding_commitment,
        )
    }

    /// Attested by this machine's TEE hardware, or without `hardware` by the software TEE,
    /// as the validator registered.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn seal_with(
        signer: &aevor_crypto::signatures::Ed25519KeyPair,
        hardware: bool,
        position: [u8; 32],
        prior_root: [u8; 32],
        new_root: [u8; 32],
        tx_commitment: [u8; 32],
        balance_commitment: [u8; 32],
        stake_commitment: [u8; 32],
        delegation_commitment: [u8; 32],
        nonce_commitment: [u8; 32],
        contract_code_commitment: [u8; 32],
        flow_commitment: [u8; 32],
        read_commitment: [u8; 32],
        settled_fees: u128,
        issuance: u128,
        unbonding_commitment: [u8; 32],
    ) -> Self {
        let producer = aevor_core::primitives::Hash256(signer.public_key_bytes());
        let body = Self::body(&producer, &prior_root, &new_root, &tx_commitment, &balance_commitment, &stake_commitment, &delegation_commitment, &nonce_commitment, &contract_code_commitment, &flow_commitment, &read_commitment, settled_fees, issuance, &unbonding_commitment, &position);
        // Evidence of the platform the validator registered, never of another.
        let data = report_data(&body);
        let tee_evidence = if hardware {
            aevor_tee::evidence::produce(&data).ok().flatten()
        } else {
            let report = aevor_tee::software::attest(&software_measurement(), &data).ok();
            report.map(|report| aevor_tee::evidence::AttestationEvidence::Simulation { report })
        };
        // The producer's own key signs every lane, whatever the platform.
        let signature = signer.sign(&signed_message(body, tee_evidence.as_ref())).0 .0.to_vec();
        Self {
            producer,
            prior_root,
            new_root,
            tx_commitment,
            balance_commitment,
            stake_commitment,
            delegation_commitment,
            nonce_commitment,
            contract_code_commitment,
            signature,
            tee_evidence,
            flow_commitment,
            read_commitment,
            unbonding_commitment,
            settled_fees,
            issuance,
            position,
        }
    }

    /// Verify the attestation (verifying validator).
    ///
    /// When a real hardware attestation document is present it is verified
    /// cryptographically — certificate chain to the pinned AWS Nitro root and the
    /// `COSE_Sign1` ES384 signature — and checked to bind exactly this transition's
    /// body. Otherwise **the producer's own signature is checked against the
    /// producer id, which IS its Ed25519 public key** (D-9) — there is
    /// deliberately no fallback to a shared simulation key: that fallback is
    /// exactly what made off-hardware attestations forgeable and slashing
    /// attribution reversible. This is the
    /// per-attestation self-check; a production deployment additionally calls
    /// [`Self::check_measurement`] to enforce *which* enclave image is allowed.
    ///
    /// # `roots` — fixed after a real bug this signature change closes
    ///
    /// Previously defaulted to `TeeTrustRoots::default()` internally. Since
    /// `TrustZone` and Keystone strictly require their root configured (unlike
    /// SGX/SEV-SNP's graceful degradation), and since the engine
    /// called this method *before* `check_measurement`, the old internal
    /// default meant those two platforms could never be accepted — rejected
    /// here, before a validator's configured roots (previously used only by
    /// `check_measurement`) ever got a chance to matter. Callers now pass
    /// the same configured roots to both.
    #[must_use]
    pub fn verify(&self, roots: &aevor_tee::evidence::TeeTrustRoots) -> bool {
        let body = self.own_body();
        self.evidence_binds(&body, roots) && self.signed_over(body)
    }

    /// Whether the producer signed this attestation. Says nothing about the
    /// TEE evidence, which the validators of that platform check.
    #[must_use]
    pub fn signed_by_producer(&self) -> bool {
        self.signed_over(self.own_body())
    }

    fn signed_over(&self, body: Vec<u8>) -> bool {
        let message = signed_message(body, self.tee_evidence.as_ref());
        <[u8; 64]>::try_from(self.signature.as_slice())
            .is_ok_and(|s| aevor_crypto::signatures::Ed25519KeyPair::verify_raw(&self.producer.0, &message, &s))
    }

    /// Everything it states, as its validator and its TEE sign it.
    #[must_use]
    pub fn own_body(&self) -> Vec<u8> {
        Self::body(
            &self.producer,
            &self.prior_root,
            &self.new_root,
            &self.tx_commitment,
            &self.balance_commitment,
            &self.stake_commitment,
            &self.delegation_commitment,
            &self.nonce_commitment,
            &self.contract_code_commitment,
            &self.flow_commitment,
            &self.read_commitment,
            self.settled_fees,
            self.issuance,
            &self.unbonding_commitment,
            &self.position,
        )
    }

    /// The verified evidence, if it is genuine and attests exactly `body`.
    fn verified_evidence(
        &self,
        body: &[u8],
        roots: &aevor_tee::evidence::TeeTrustRoots,
    ) -> Option<aevor_tee::registry::VerifiedEnclave> {
        let enclave = self.tee_evidence.as_ref()?.verify(roots).ok()?;
        (enclave.user_data == report_data(body)).then_some(enclave)
    }

    fn evidence_binds(&self, body: &[u8], roots: &aevor_tee::evidence::TeeTrustRoots) -> bool {
        self.verified_evidence(body, roots).is_some()
    }

    /// The platform this lane was attested on.
    #[must_use]
    pub fn platform(&self) -> aevor_core::tee::TeePlatform {
        self.tee_evidence
            .as_ref()
            .map_or(aevor_core::tee::TeePlatform::Simulation, aevor_tee::evidence::AttestationEvidence::platform)
    }

    /// Enforce that the producing enclave runs a network-accepted image (the
    /// code-identity / corruption-detection step): verifies the hardware
    /// attestation, that it binds this body, that it is fresh, and that its PCR
    /// measurements are in `registry`. The check is the same for the software
    /// TEE and for hardware: a validator running unapproved code produces an
    /// attestation every verifier rejects — instant, O(1), no re-execution.
    #[must_use]
    pub fn check_measurement(
        &self,
        registry: &aevor_tee::registry::CodeRegistry,
        roots: &aevor_tee::evidence::TeeTrustRoots,
        now_ms: u64,
        max_age_ms: u64,
    ) -> bool {
        let body = self.own_body();
        self.verified_evidence(&body, roots)
            .is_some_and(|v| aevor_tee::registry::check_policy(&v, registry, &report_data(&body), now_ms, max_age_ms).is_ok())
    }
}
