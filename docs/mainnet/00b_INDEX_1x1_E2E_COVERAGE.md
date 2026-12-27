# AEVOR — Index 1×1 Review & E2E Coverage Map

> **An older document, kept as it was.** The design has moved on since. What holds is [`29`](../review/29_CANONICAL_DESIGN_RECORD.md): AEVOR on one page in §0.2, all terms and the words no longer used (final, vote on a result, leader, round, rotation) in §1.0m. Open work: [`CHECKLIST`](../review/CHECKLIST.md). Where this text says otherwise, `29` wins.

**Purpose.** This is the companion to `00_MAINNET_DOCUMENTATION_INDEX.md`. The crate-by-crate body review (CHECKLIST.md §5.3b) identified *what exists and what must be wired*. This document does the **index 1×1 pass**: for every capability the documentation index covers, it names the **end-to-end tests that must exist** so the feature is proven to (a) work fully and (b) have **no security loopholes or gaps**. The single most important function of this pass is to guarantee that *nothing security-relevant is missed* before the build phase.

**Method (per feature).** Each feature area below records:
- **Index docs backed** — which `00_INDEX` items this feature underpins (so docs and tests stay in lockstep).
- **Wired today?** — from the review (☑ wired / ◐ partial / ☐ built-unwired), with the CHECKLIST §6.4 build item.
- **Capability e2e** — the positive tests proving the feature does what it claims, end-to-end.
- **Security e2e (no loopholes)** — the negative / boundary / attack / abuse tests. *This is the core of the pass.* Every capability must be paired with the adversarial tests that prove it cannot be bypassed, forged, replayed, escalated, starved, or leaked.
- **Scaling alignment** — that the feature matches (or extends) the e2e-established scaling and that scaling itself is tested.
- **Gate** — these e2e land in `test_aevor.sh` gate 3 (extended to all 23 crates) as their subject is built.

**Legend:** ☑ wired · ◐ partial · ☐ built-unwired (to wire in build phase). "neg" = negative/adversarial test.

---

## Feature Area 1 — User On-Ramp, Wallet & Transaction Submission

**Index docs backed:** 1.02–1.06, 1.10–1.14 (wallet, account, first tx, finality, key rotation, PQ migration); 3.06 (tx structure & signing); 4.03 (submit tx). **Subjects:** 1 (wallet, done) + 2 (submission path).
**Wired today?** Wallet ☑ (aevor-wallet, Subject 1 complete). Submission path ◐→☐ (CLI/API→node unwired — Subject 2; CHECKLIST §6.4 Subject-2 + aevor-api/aevor-client/aevor-cli entries).

**Capability e2e**
- Wallet: generate account per scheme (Ed25519 / ML-DSA-65 / Hybrid); address is deterministic from seed; distinct wallets distinct; sign → verify roundtrip. *(exists as unit tests in aevor-wallet; promote a keys-generate happy path to the e2e gate.)*
- Keystore: encrypted round-trip; correct passphrase opens; seed never in plaintext on disk.
- Submission (Subject 2): wallet signs a tx → submit via API/CLI → node accepts → object state changes → query returns new state + finality. The **full external round trip** (today the e2e signs via crypto directly and drives the engine in-process; Subject 2 adds the real client→server→engine path).
- Nonce: signing advances nonce and commits to sender; nonce resync with chain.
- PQ migration: account migrates classical→hybrid keeping identity, no new wallet.

**Security e2e (no loopholes)**
- **Signature forgery/tamper:** tampered message fails verification; tampered signature fails; **scheme-mismatch is reported, not silently accepted**; a Hybrid signature missing either half is rejected (both halves required). *(the "real_hybrid_roundtrips_and_requires_both_halves" property must be an e2e, not only a unit test.)*
- **Replay:** re-submitting a signed tx (same nonce) is rejected; a tx replayed on a different subnet/chain-id is rejected (domain separation). **neg**
- **Nonce abuse:** out-of-order / gapped / reused nonce rejected; nonce cannot be rewound. **neg**
- **Keystore:** wrong passphrase rejected; **tampering with the keystore is detected** (not silently loaded); seed never recoverable from the on-disk blob or from Debug output. **neg**
- **Migration abuse:** migration by the wrong revealed key is rejected; quantum-safe migration activates even if the classical key is broken, but **rotation by a wrong key is rejected**. **neg**
- **Fee bound:** a submitted tx is never charged above its stated max gas price (Subject 2 must enforce end-to-end, not just in the fee unit tests). **neg**
- **Malformed input:** garbage/oversized/truncated tx bytes are rejected at the RPC boundary before touching the engine (no panic, no partial state). **neg**

**Scaling alignment.** Submission path must not serialize independent txs — many wallets submitting non-conflicting txs must fan into the parallel executor (Feature Area 3), tested with a concurrent-submit e2e.
**Gate.** aevor-wallet keys e2e now; the full submit/replay/nonce/fee-bound suite lands with Subject 2.

---

## Feature Area 2 — Proof of Uncorruption: Attestation, Finality & Security Levels

**Index docs backed:** 2.01–2.05, 2.08, 2.10–2.11 (PoU, TEE-replaces-re-execution, deterministic finality, Security Level Acceleration, frontier, BLS no-degradation, hybrid trust); 4.05, 4.11 (finality + attestation/security-level queries); 10.05–10.07 (finality/BLS, attestation format, security-level state machine). **Depends on Feature Area 5 (TEE).**
**Wired today?** ◐ engine + slashing wired (single-node e2e); **⚠⚠ the PoU↔TEE link is the biggest gap** — aevor-consensus has 0 aevor_tee refs, execution runs outside any enclave, so *no real attestation is verified yet* (CHECKLIST §6.4z + the whitepaper PoU gap). Multi-validator PoU ☐ (CHECKLIST §6.4w).

**Capability e2e**
- **In-enclave execution → attestation → verification → finality (THE PoU flow, currently absent):** a tx executes inside `aevor-tee::runtime`, produces an attestation, `aevor-tee::attestation` verifies it per-platform, `aevor-consensus` collects attestation to the required weight, and finality proof is produced. This is the flagship e2e that makes "Proof of Uncorruption" real (CHECKLIST §6.4z interconnection #1–#2).
- Finality: a finalized round produces a real finality proof; an unfinalized round has none; **BLS aggregate finality verifies against the committee key** and does **not degrade as validators join** (distills review §5.4 — promote to a scaling e2e).
- Security levels are information for dapps: a client sees how many validators have confirmed a transaction, and the level shown never exceeds the real count. They do not affect consensus (`29` §1.9 D3).
- Frontier: the Uncorrupted Frontier advances only with attested blocks; corruption detector flags an empty/invalid frontier.

**Security e2e (no loopholes) — the core of PoU**
- **Forged attestation:** a garbage / unsigned / structurally-valid-but-wrong attestation is rejected on every platform; **zero-measurement is rejected even if sealed**; a tx whose attestation fails verification never finalizes and never commits state. **neg**
- **Cross-platform inconsistency:** if two platforms report divergent measurements for the same computation, the result is rejected (not accepted on majority-of-one). **neg**
- **Freshness / replay:** a stale attestation (zero/old nonce) is rejected; a replayed attestation from a prior round cannot finalize a new round. **neg**
- **Tamper-after-seal:** tampering with the measurement or nonce after sealing is rejected. **neg**
- **Misreported level:** a node cannot show a client more confirmations than there are valid signatures for. **neg**
- **Insufficient weight:** finality is not declared until attestation weight meets the level; a round with insufficient attestations yields no finality proof. **neg**
- **Corruption path:** injected corruption on the frontier is detected → triggers the corruption→slash path (Feature Area 9). **neg**
- **Byzantine validators (multi-validator):** finality holds with up to the tolerated fraction of equivocating/withholding validators; equivocation is detected and slashed. **neg**

**Scaling alignment.** PoU's whole point is finality by attestation-verification (cheap, O(1)-ish) rather than accumulating confirmations — the "no-degradation-as-validators-join" e2e is the proof that security does not cost throughput. Must be a measured scaling test on multi-core/multi-validator (see Feature Area 12 benchmarks).
**Gate.** The in-enclave→attestation→finality e2e is the highest-priority new gate test (Subject with §6.4z). Multi-validator finality + byzantine tests land with the multi-validator devnet (§6.4w).

---

## Feature Area 3 — Dual-DAG: Parallel Execution & Conflict Rejection

**Index docs backed:** 2.03, 2.09 (dual-DAG, scaling without a ceiling); 3.03, 3.11, 3.15 (object model, parallelism-friendly design, multi-object tx); 10.03–10.04 (micro/macro-DAG spec). 
**Wired today?** ☑ the wired scaling engine (aevor-dag + aevor-execution ComposedExecutor run the e2e). Build items: move Execution-DAG in (§6.4u), wire the full execution framework (§6.4v).

**Capability e2e** *(much of this already exists in end_to_end.rs — this pass confirms coverage and names the gaps)*
- **Pre-execution conflict rejection:** two txs writing the same object → the second is **rejected before execution** (`conflicting_transactions_are_rejected`), no state from the rejected tx. ☑ exists.
- **Independent parallelism:** disjoint txs all execute and persist; parallel result equals sequential. ☑ exists (multi-lane).
- **Parallel conflict detection at scale:** above the threshold (4,096 objects) the bucketed parallel pass catches a double-spend as reliably as the sequential pass (`parallel_conflict_detection_matches_sequential_above_threshold`). ☑ exists — **keep as the scaling-equivalence guard**.
- **Macro-DAG:** concurrent producers form multiple tips; deterministic fork resolution (lexicographically-smallest) is input-order-independent; all honest nodes pick the same canonical order. ☑ exists.
- **Execution-DAG (to add, §6.4u):** the attested causal chain of contract invocations produces a commitment; a cross-contract call is captured in the Execution-DAG. **New e2e** when the capability moves from aevor-vm into aevor-dag.
- **Cross-object / multi-TEE / privacy-boundary execution (to add, §6.4v):** the fuller framework (multi_tee, privacy_boundaries, scheduler, cross_contract) each gets an e2e as it is wired.

**Security e2e (no loopholes)**
- **Double-spend:** cross-lane double-spend of the same object is rejected (`cross_lane_object_double_spend_is_rejected`). ☑ exists — **keep**; extend to the sharded case (Feature Area 8).
- **No speculative leakage:** a rejected tx leaves **zero** state and cannot influence a concurrent tx's result (determinism under parallelism). **neg**
- **Ordering determinism:** two nodes given the same txs in different arrival order produce byte-identical state and the same canonical block order. **neg** (this is the anti-nondeterminism guard).
- **Conflict-detection completeness:** the parallel pass must never *miss* a conflict the sequential pass would catch (the equivalence test is the guard — run it across randomized large batches). **neg**
- **Resource abuse:** a tx cannot force unbounded work in conflict analysis (the threshold + bucketing bound it); a flood of conflicting txs is rejected cheaply, not executed. **neg**
- **Cross-contract re-entrancy (Execution-DAG):** a re-entrant/cyclic invocation is detected and handled deterministically, not left to corrupt state. **neg** (add with §6.4u).

**Scaling alignment.** This *is* the e2e-established scaling path (pre-execution reject → parallel independent execution, detection parallelizes above threshold). The threshold must be benchmark-tuned on multi-core (CHECKLIST §6.4x) and the equivalence test is the correctness guard that lets tuning be safe.
**Gate.** Existing conflict/parallel/macro-DAG e2e already gated; add Execution-DAG + cross-contract + full-framework e2e as §6.4u/v land.

---

## Feature Area 4 — Privacy: The Five Levels, Mixed Privacy & MPC

**Index docs backed:** 2.06 (⚠ says "four" — **correct to FIVE**), 2.16 (object model); 3.08–3.10 (privacy-aware programming, confidential compute, confidential amounts); 10.15 (privacy object model spec); 11.22–11.23 (object-level privacy for devs, MPC patterns); 5.x privacy baselines; 7.10 (privacy per subnet).
**⚠ Index correction (from review):** privacy is **object-level (core/Rust)** with **FIVE** levels — Public, Protected, Private, Confidential, **Secret-Shared** (the 5th, native object-level MPC). Docs 2.06 and any "four privacy levels" wording must be updated. Object privacy is a property in `aevor-core::privacy`, NOT a bytecode primitive; the **two MPC modes** (native object-level = the SecretShared level, in core Rust; application-level = arbitrary compute via `aevor-zk::mpc`, invoked through the VM) must be documented distinctly (CHECKLIST §6.4g/h, §6.4r 5th level).
**Wired today?** ☐ the levels + MixedPrivacy exist in aevor-core (canonical); Confidential enforcement depends on TEE (Feature Area 5, unwired); the 5th SecretShared level + MPC to add (§6.4r/g/h). Privacy-boundary execution ☐ (aevor-execution privacy_boundaries, §6.4v).

**Capability e2e**
- **Per-object level:** an object created at each of the five levels carries and preserves its level through execution and storage.
- **Mixed-privacy tx:** a single tx touches a Public and a Confidential object; the public part is visible/verifiable, the confidential part is computed in-enclave and never exposed. (privacy_boundaries: public→private allowed, private→public blocked under strict enforcement.)
- **Confidential compute:** a Confidential object is computed on inside a TEE and re-sealed; plaintext never leaves the enclave (ties to Feature Area 5).
- **Confidential amounts:** a value is committed with a Pedersen commitment and proven in range with a Bulletproof; the amount is hidden but validity is verifiable (3.10).
- **Secret-Shared (native MPC):** an object's state is split across N parties; a computation runs across shares without reconstructing plaintext anywhere; result is correct.
- **Application-level MPC:** a dApp-defined joint computation (e.g., private aggregation) runs via aevor-zk::mpc and returns the correct result without revealing inputs.
- **Encrypted storage:** Private/Confidential object state persists via the encrypted store; commitment changes with version.

**Security e2e (no loopholes) — privacy is a leakage-and-bypass surface**
- **No plaintext leakage:** a Confidential object's plaintext never appears in: RPC responses, logs, the Merkle tree contents, gossip payloads, or metrics. **neg** (grep-style assertion in the e2e that the plaintext bytes are absent everywhere observable).
- **Boundary enforcement:** under strict enforcement, a private→public flow is **blocked**; an unauthorized read of a Private/Confidential object is denied; selective disclosure reveals only the authorized fields (Protected). **neg**
- **Range-proof soundness:** an out-of-range amount fails to produce a valid proof; a forged/replayed range proof is rejected; a commitment cannot be opened to a different value. **neg**
- **Secret-Shared threshold:** fewer than the threshold of shares cannot reconstruct the secret; a single compromised party learns nothing; a malformed share is detected. **neg**
- **MPC input privacy:** no party (or observer) can recover another party's input from the protocol transcript. **neg**
- **Privacy baseline (subnet):** an object below the subnet's minimum privacy level is rejected at admission (Feature Area 8). **neg**
- **Side-channel:** anti-snooping padding/timing masks message size/timing for confidential ops (ties to Feature Area 5 anti_snooping); a timing/size observer cannot distinguish confidential payloads. **neg**
- **Downgrade:** an object's privacy level cannot be silently downgraded by a tx that doesn't own it. **neg**

**Scaling alignment.** Mixed privacy must not force serialization — Confidential txs on disjoint objects still parallelize; TEE instances scale confidential throughput (Feature Area 5). Secret-Shared/MPC adds latency and must be scoped to objects that need it (documented trade-off).
**Gate.** Land per-level + mixed-privacy + boundary e2e with §6.4v (privacy_boundaries) and §6.4r (5th level); confidential-amount e2e exists partly (Bulletproofs) — promote to gate; MPC e2e with §6.4g/h.

---

## Feature Area 5 — Trusted Execution: Multi-Platform TEE & TEE-as-a-Service

**Index docs backed:** 2.02, 2.07 (TEE replaces re-execution, five platforms + cross-attestation); Part 6 entirely (6.01–6.22, per-platform setup/attestation/troubleshooting/hardening); 6.18/11.02–11.07 (TEE-as-a-Service + modules); 9.07 (TEE compromise threat model). **This is the foundation of Feature Area 2.**
**Wired today?** ☐ — the largest crate (aevor-tee, 144 tests) is a **near-total island**: only node refs it (registry+evidence); consensus/execution/vm/move/zk/bridge/security/config/metrics/crypto all 0 refs. The full 14-point interconnection map + the in-enclave execution flow are the highest-priority build work (CHECKLIST §6.4z). TEE-aaS `service` exists (24 tests) but unwired.

**Capability e2e**
- **Per-platform attestation (×5):** for SGX, SEV, TrustZone, Keystone, Nitro — generate a report and verify it against that platform's root of trust (SGX PCK chain + pinned root; Nitro AWS root fingerprint + PCR registry + PCR8 + user_data/freshness; Keystone signature chain; SEV; TrustZone token). Each platform's happy-path verify is an e2e.
- **Cross-platform consistency:** the same computation on two platforms yields consistent measurements; `all_agree` over a set of platforms holds for identical results.
- **In-enclave execution:** deterministic execution inside the runtime preserves platform + measurement; same seed → same result; different seed → different (ties to Feature Area 2 flagship flow).
- **TEE-as-a-Service:** allocate a TEE by provider match; six service types requestable; QoS satisfied when quality meets thresholds; service-mesh failover excludes unreachable providers; enterprise audit + data-residency + federated-analytics sessions.
- **Isolation & sealing:** hardware isolation established on all platforms; sealed secrets round-trip inside the enclave; secret never leaves.

**Security e2e (no loopholes) — the trust root of the whole system**
- **Rejection of bad evidence (×5 platforms):** malformed / empty / unsigned / truncated / oversized-signature reports are rejected on every platform; **platforms needing a trust root refuse without one**; wrong device key (Keystone) rejected; wrong root fingerprint (Nitro) rejected. **neg**
- **Registry fails closed:** the trusted-measurement registry **fails closed when empty** (no measurement trusted by default); only pinned prefixes are accepted; staleness check enforced where timestamps exist. **neg**
- **Production vs debug:** under a production-required policy, non-production/debug enclaves are rejected; policy cannot be downgraded by the requester. **neg**
- **Freshness/replay:** stale/zero-nonce attestation rejected; a replayed attestation cannot be reused (ties to Feature Area 2). **neg**
- **Cross-platform forgery:** a set claiming agreement with a divergent or empty secondary report is rejected. **neg**
- **TEE-aaS abuse:** a request exceeding QoS/allocation is not silently degraded below policy; a compromised mesh node is excluded on failover; cross-network coordination only where permitted; data-residency constraints enforced. **neg**
- **Anti-snooping:** side-channel/traffic-obfuscation config actually masks (short messages padded; large left intact by policy); a snooping observer gains no plaintext/timing signal. **neg**
- **Platform revocation:** a revoked platform/measurement is rejected going forward (6.11 handling TEE vulnerabilities). **neg**

**Scaling alignment.** TEE instances per node are "configurable, not a ceiling"; throughput_rps is "measurement, not ceiling" — more enclaves = more parallel confidential execution. Multi-TEE consistency must not serialize disjoint work. Benchmark per-platform overhead (6.20) on real hardware.
**Gate.** Per-platform verify + registry-fails-closed + reject-bad-evidence e2e are top-priority new gate tests with §6.4z; TEE-aaS allocation/QoS/failover e2e with the service wiring; the in-enclave→attestation flow is shared with Feature Area 2.

---

## Feature Area 6 — RPC / API Interface & Client SDKs

**Index docs backed:** Part 4 entirely (4.01–4.28: overview, auth & rate limits, submit/query/finality/block/frontier, Merkle-proof retrieval, subscriptions, attestation/security-level queries, NS RPC, validator RPC, error codes, pagination/batching, SDKs, gRPC, versioning); 3.12–3.14 (events, SDKs, tx lifecycle). **Subject 2.**
**Wired today?** ☐ interface layer unwired end-to-end — aevor-api is a surface shell, aevor-client is an unwired RPC client, aevor-cli has 0 client/api refs (CHECKLIST aevor-api/aevor-client/aevor-cli entries; Subject 2). The node's own NodeServer (real TCP) is the wired transport the engine uses.

**Capability e2e**
- **Submit** (4.03): signed tx over the real transport → engine → state change → success response. (shared with Feature Area 1.)
- **Query** (4.04–4.06): object/account/state, tx + finality status, block/frontier — each returns correct, current data over the real socket.
- **Merkle proof** (4.07): request an inclusion proof for a key → verify it against the state root client-side; an exclusion proof for an absent key verifies.
- **Subscriptions** (4.08–4.10): subscribe to new blocks/finality/object-changes/events → receive the right notifications in order.
- **Attestation/security-level query** (4.11): query a tx's attestation + finality level.
- **Validator/NS RPC** (4.12–4.13): committee/staking + name-service queries.
- **SDKs** (4.16–4.18): each client library performs the above round-trips.

**Security e2e (no loopholes) — the public attack surface**
- **Auth** (4.02): unauthenticated/invalid-key requests to protected methods are rejected; an API key cannot exceed its scope. **neg**
- **Rate limits** (4.02): a client exceeding the rate limit is throttled, not able to DoS the node; limits are per-key/per-IP; burst handling bounded. **neg**
- **Input validation:** malformed JSON, oversized payloads, wrong types, injection-style strings are rejected at the boundary with clean error codes — never panic, never reach the engine, never partial-execute. **neg**
- **Proof integrity:** a tampered Merkle proof fails client verification; a proof from one root cannot validate against another; the server cannot return a "valid-looking" proof for state it doesn't have. **neg**
- **Query isolation:** a query for a Confidential object returns only what the caller is authorized to see (no plaintext leak — ties to Feature Area 4). **neg**
- **Pagination/batching abuse** (4.15): a batch/pagination request cannot be used to exhaust memory/CPU; limits enforced. **neg**
- **Replay/idempotency:** duplicate submit is idempotent or cleanly rejected (ties to Feature Area 1 replay). **neg**
- **Subscription abuse:** a client cannot open unbounded subscriptions to exhaust the node; back-pressure applied. **neg**
- **Versioning** (4.21): a deprecated/incompatible client version is handled per policy, not silently misinterpreted. **neg**

**Scaling alignment.** The RPC layer must expose the parallel path (concurrent submits fan into the executor) and must not become the bottleneck; benchmark RPC throughput separately from execution.
**Gate.** The entire Part-4 e2e suite lands with Subject 2 (the interface wiring). Each method gets a capability + auth + input-validation + rate-limit test.

---

## Feature Area 7 — Node Operation, Validator Lifecycle & Slashing

**Index docs backed:** Part 5 entirely (5.01–5.26: node types, hardware/OS + per-TEE matrix, install, full-node run, validator overview/provision-TEE/keys/stake-register-join, config, monitoring, light node, upgrades, slashing-avoidance, key rotation, HA/failover, firewall, tuning, archive, permissioned subnet, DR, decommission); 8.03–8.05 (staking, rewards, slashing); 9.02–9.04 (key mgmt, incident response, upgrade/fork). **Subjects 3 (node lifecycle) + 4 (validator).**
**Wired today?** ◐ node integration wired (engine, NodeServer, modes full/light/archive, subnet, sharding, lifecycle exist and unit-tested); validator **join/stake/register** flow ☐ (Subject 4); multi-validator consensus ☐ (§6.4w). Genesis/lifecycle CLI ☐ (Subject 3).

**Capability e2e**
- **Node lifecycle** (Subject 3): `node start` from genesis → syncs → serves RPC → graceful shutdown preserves state → restart resumes (durability). Full/light/archive modes each start and behave per mode (light verifies via checkpoint/trusted root; archive retains history).
- **Validator join** (Subject 4): provision keys (BLS consensus + Ed25519 signing) → stake → register → join the validator set → participate in attestation/finality → rewards accrue.
- **Multi-validator** (§6.4w): a set of validators reach finality together; validator rotation updates the set; committee selection is weighted correctly.
- **Monitoring** (5.10): health/readiness probes; attestation + finality-participation metrics exposed.
- **Light node** (5.11): verifies finality proofs against the trusted root without full state.

**Security e2e (no loopholes) — validators are the trust set**
- **Slashing** (5.13, 8.05): double-signing → **severe** slash; invalid attestation → moderate; liveness fault → minor (no slash at the low end); worst offenses → tombstone + longest jail. A tombstoned validator cannot rejoin. **neg** (the graduated policy is canonical — CHECKLIST §6.4w; promote to multi-validator e2e).
- **Stake integrity:** cannot register/vote without sufficient stake; cannot double-spend stake; unbonding respects the lock; a jailed validator cannot vote. **neg**
- **Key compromise:** validator key rotation (5.14) works without losing identity; a stolen old key cannot sign after rotation. **neg**
- **Sync integrity:** a light/full node rejects a chain/checkpoint that fails proof verification; cannot be fed a forged frontier. **neg**
- **Upgrade safety** (5.12, 9.04): an incompatible upgrade is rejected; a fork policy resolves deterministically; state is preserved across upgrade. **neg**
- **Eclipse/isolation:** a node maintains peer diversity and cannot be surrounded to be fed a false view (ties to Feature Area 10). **neg**
- **Resource DoS:** a validator cannot be crashed by malformed p2p/RPC input; graceful shutdown never corrupts state (state-preservation test). **neg**

**Scaling alignment.** Multi-validator finality must not degrade with set size (Feature Area 2 no-degradation e2e). Sharded/subnet operation adds horizontal scale (Feature Area 8). Node must exploit compute parallelism_degree.
**Gate.** Node-lifecycle e2e with Subject 3; validator join/stake/slash + multi-validator finality with Subject 4 + §6.4w; light-node verification e2e with Subject 3.

---

## Feature Area 8 — Deployment Models & Subnets

**Index docs backed:** Part 7 entirely (7.01–7.18: models overview, the three axes permission×fee×privacy, permissioned/feeless/with-fees/hybrid subnets, subnet governance/membership, cross-subnet + frontier, resource quotas, privacy-per-subnet, bridging-to-mainnet, enterprise onboarding, compliance/data-residency, monitoring/SLA, mode migration, reference configs); 5.19 (run in a permissioned subnet); 10.19 (subnet protocol).
**Wired today?** ◐ subnet fee/permission/privacy models exist and are unit-tested in node/src/subnet (mainnet/feeless/flat/public fee models; permissioned membership; privacy baseline). Sharding ☐ (monolithic today; §6.4aa). Cross-subnet interop ☐.

**Capability e2e**
- **Fee models:** a subnet configured mainnet-priced charges the canonical fee; a feeless subnet charges nothing; a flat-fee subnet pins price and disables adjustment; a public subnet pins a published price. (from_config maps feeless/permissioned/privacy correctly.)
- **Permissioned membership:** a permissioned subnet admits only permitted participants; a non-permitted participant is refused.
- **Privacy baseline:** a subnet with a minimum privacy level enforces it on all objects.
- **Hybrid / cross-subnet:** an asset/message moves between a public and a private subnet; the frontier tracks both (7.08).
- **Sharded mode** (§6.4aa): deterministic object→shard assignment; disjoint partitions; exactly one shard responsible per tx; cross-shard coordinator = shard of lowest-written object.

**Security e2e (no loopholes)**
- **Membership bypass:** a non-permitted party cannot transact/join a permissioned subnet by any path; admission is enforced at the boundary. **neg**
- **Fee bypass:** per-tx fee is capped by the tx's max gas price; a feeless subnet cannot be abused for unbounded free resource consumption (resource-allocation limits/quotas enforced, 7.09). **neg**
- **Privacy-baseline bypass:** an object below the subnet minimum is rejected (ties to Feature Area 4). **neg**
- **Unknown-config rejection:** from_config rejects an unknown privacy level / malformed subnet config (fails closed). **neg**
- **Cross-shard double-spend:** an object cannot be double-spent across shards; cross-shard classification is correct and cannot be gamed to skip conflict detection. **neg**
- **Cross-subnet integrity:** a bridged asset cannot be duplicated across subnets; the frontier reconciles correctly. **neg**
- **Isolation:** a permissioned/enterprise subnet's private state is not readable from a public subnet. **neg**

**Scaling alignment.** Sharding is horizontal scale **beyond** intra-block parallelism (§6.4aa) — the cross-shard e2e must show throughput scaling with shard count while preserving the double-spend guard; benchmark cross-shard cost.
**Gate.** Subnet fee/permission/privacy e2e (largely unit-tested → promote to gate); sharded-mode + cross-shard e2e with §6.4aa; cross-subnet with the interop subject.

---

## Feature Area 9 — Economics: Gas, Fees, Rewards & Slashing

**Index docs backed:** Part 8 entirely (8.01–8.16: token/utility, fees-vs-feeless, staking, rewards/inflation, slashing, governance, voting/parameters, treasury, feeless economics, fee markets, validator economics, distribution/vesting, governance security/timelocks, emergency governance, cross-subnet economics, parameters reference); 1.09, 3.16 (fees for users/devs); 9.x; 10.18 (economic protocol).
**Wired today?** ◐ gas model wired (intrinsic 100 + 1/byte; the 480/5645 sweet-spot; node engine computes intrinsic gas via aevor-core::economics). Fee models wired (Feature Area 8). Validator rewards (consensus + TEE-service + performance multiplier) + graduated slashing built in aevor-consensus (§6.4w). Governance ☐ (aevor-governance unwired).

**Capability e2e**
- **Byte-fair gas:** an Ed25519 tx (~380 bytes) is charged ~480 intrinsic gas; an ML-DSA tx (~5,545 bytes) ~5,645 — larger signatures priced exactly by bytes. (the economic sweet-spot; promote the intrinsic_gas assertion to an e2e.)
- **Fee accounting:** a fee is debited from the sender and credited per policy; balance settlement is exact (no rounding leak); double-entry balances.
- **Rewards:** a validator's reward = consensus + TEE-service + performance multiplier; higher performance → higher reward; no TEE service → consensus-only.
- **Slashing:** offenses map to the graduated penalties (Feature Area 7).
- **Governance:** a proposal's lifecycle (submit → vote → enact) changes an on-chain parameter (when aevor-governance is wired).

**Security e2e (no loopholes) — value is the primary target**
- **Conservation:** total supply/balance is conserved across every tx (mint/burn only via sanctioned paths); a tx cannot create value from nothing; fees + rewards balance exactly. **neg** (the invariant test).
- **Fee-cap:** never charged above the tx's stated max (ties to Feature Area 1). **neg**
- **Feeless abuse:** a feeless subnet cannot be drained via free compute (quotas). **neg**
- **Reward gaming:** a validator cannot claim TEE-service rewards without providing real (attested) TEE capacity; cannot inflate the performance multiplier without real performance. **neg**
- **Slashing evasion:** an equivocating validator cannot avoid slashing; penalties are consistent (single canonical policy). **neg**
- **Governance capture** (8.13): timelocks enforced; a malicious parameter change cannot bypass the timelock/quorum; emergency governance is bounded. **neg**
- **Integer safety:** gas/fee/reward arithmetic saturates/checks — no overflow/underflow exploit. **neg**

**Scaling alignment.** The gas model is byte-fair and needs no special cases as cryptography (PQ) scales; fee markets (8.10) must not centralize under load. Reward computation must not become a per-block bottleneck.
**Gate.** Byte-fair gas + conservation + fee-cap e2e (promote from unit); reward + slashing e2e with §6.4w (multi-validator); governance e2e when aevor-governance is wired.

---

## Feature Area 10 — Security, Network Defense & Operations

**Index docs backed:** Part 9 entirely (9.01–9.14: security model, key mgmt, incident response/corruption-detection, upgrade/fork, bug bounty, auditing/formal methods, TEE-compromise threat model, network attacks & defenses, data-privacy guarantees, PQ transition, monitoring/alerting, backup/recovery, compliance, security FAQ); Part 8 networking security; 10.13 (networking/gossip protocol); 2.14–2.15 (crypto/PQ).
**Wired today?** ◐ gossip wired (real TCP); full network stack ☐ (§6.4y); network security (DDoS/sybil/eclipse detection in aevor-security) + rate-limit primitive (aevor-network::bandwidth) to wire together (§6.4y); byzantine detection in aevor-consensus + aevor-security (complementary, §6.4w).

**Capability e2e**
- **Gossip/propagation:** a block/tx broadcast reaches every peer but not the sender; propagation completes across a multi-node set. ☑ partially (tcp_transport_delivers_across_real_sockets).
- **Data availability:** erasure-coded (Reed-Solomon/GF256) data recovers from losing up to parity shards; fails cleanly when too many lost.
- **Incident response** (9.03): the corruption-detection path fires on injected corruption → isolates → slashes (ties to Feature Areas 2, 9).
- **PQ transition** (9.10, 2.15): an account/network operates with hybrid keys and migrates to PQ without downtime.

**Security e2e (no loopholes) — the adversarial network**
- **DDoS:** a flood of requests/connections is rate-limited (bandwidth primitive) and detected (aevor-security), not able to take the node down; the node stays live for honest peers. **neg** (§6.4y wire-together).
- **Sybil:** mass fake identities cannot gain disproportionate influence on peer selection/consensus; identity/stake requirements bound it. **neg**
- **Eclipse:** a node cannot be surrounded and fed a false view — peer **diversity** constraints (not closest-only) prevent isolation; "nodes popping up to steal first connections" is resisted (Feature Area, review §6.4y geographic decision). **neg**
- **Measured-latency integrity:** peer scoring uses measured RTT (a node cannot appear *closer* than physics) not claimed location; a node faking a far location cannot degrade others; latency-routing benefit is measured, not assumed. **neg**
- **Message forgery/replay on the wire:** a forged/replayed gossip message is rejected (signatures + freshness); wire-format fuzzing never panics. **neg**
- **Man-in-the-middle:** production transport (TLS/QUIC) resists MITM; plain-TCP is only for local/fallback, never trusted for production peers. **neg**
- **Data-availability withholding:** a validator withholding data is detected; erasure coding lets honest nodes recover. **neg**
- **TEE-compromise scenario** (9.07): a single compromised TEE cannot corrupt consensus (cross-platform + attestation verification catch it); the threat model's mitigations are each tested. **neg**
- **Crypto agility:** compromise of a classical scheme does not break accounts that migrated to PQ; hybrid requires both halves. **neg**

**Scaling alignment.** Network defense must not throttle honest throughput; erasure coding trades storage for availability at scale; the full network stack (RDMA/routing) must keep up with parallel execution (Feature Area 3). Benchmark network throughput vs execution.
**Gate.** DDoS/sybil/eclipse + measured-latency + data-availability + wire-fuzz e2e with §6.4y (full network stack); corruption/incident + TEE-compromise with §6.4z/w.

---

## Feature Area 11 — Interoperability & Cross-Chain

**Index docs backed:** 3.20 (bridges & cross-network calls); 10.16 (bridge protocol); 11.10, 11.12–11.16 (OpenAccord, Cross-Chain TEE Access Layer + Adapter Kit, swap funnel/relayers, native-bridge-vs-OpenAccord). **Highest-leverage pre-mainnet story.**
**Wired today?** ☐ — aevor-bridge unwired; the "TEE-secured / ZK" cross-chain claim is scaffolded (CHECKLIST whitepaper gap + §6.4l/n); chains to add: Solana, Cosmos/IBC, Polkadot/Substrate, NEAR (adapters) alongside EVM/Bitcoin/Move (§6.4n). Cross-Chain TEE Access Layer absent (build).

**Capability e2e**
- **Native adapter (per chain):** verify another chain's proof (e.g., EVM state proof, Bitcoin SPV, Cosmos/IBC light client, Polkadot GRANDPA, NEAR light client, Solana state proof) → accept a validated cross-chain message → mint/unlock the corresponding asset on AEVOR.
- **Two modes:** native adapter (chain-specific verification) and OpenAccord (intents/outcomes, general connectivity) each complete a cross-chain transfer.
- **TEE-secured cross-chain:** the bridging/verification logic runs inside a TEE with attestation (ties to Feature Area 5); Private/Confidential intents supported.
- **Swap funnel / relayers** (11.15): a cross-chain swap completes with **no bridge custody** (fulfillment relayers, not a custodial lock).

**Security e2e (no loopholes) — bridges are the #1 industry loss vector**
- **Proof forgery:** a forged/invalid source-chain proof is rejected — no mint without a valid proof; a light-client cannot be fed a false header chain. **neg**
- **Double-spend / replay:** a cross-chain message cannot be replayed to mint twice; a burn on one side is matched exactly once on the other. **neg**
- **Conservation across chains:** locked/burned amount on the source equals minted/unlocked on the destination — no inflation via the bridge. **neg** (the bridge conservation invariant — the single most important bridge test).
- **No custody honeypot:** the swap-funnel path holds no pooled custody an attacker could drain (relayer model); a malicious relayer cannot steal funds (atomicity). **neg**
- **TEE-secured integrity:** the in-enclave bridge logic's attestation is verified (ties to Feature Area 5 negative tests); a compromised bridge node cannot forge a validated message. **neg**
- **Reorg safety:** a source-chain reorg does not finalize a reverted transfer (finality/confirmation depth respected per chain). **neg**
- **Adapter isolation:** a bug/compromise in one chain adapter cannot corrupt others or the core ledger. **neg**

**Scaling alignment.** Adapters are independent and parallelizable; cross-chain verification runs in TEE (scales with enclaves). No global bottleneck across chains.
**Gate.** Per-adapter proof-verify + conservation + replay e2e with §6.4n (each chain adapter); OpenAccord + swap-funnel with the cross-chain subject; TEE-secured path shares Feature Area 5 gates.

---

## Feature Area 12 — Ecosystem, TEE-aaS Modules & dApps

**Index docs backed:** Part 11 (11.01–11.09 internal infra + TEE-aaS modules Compute/Edge/Index/Deploy/Storage + Oracle + Agentic; 11.14 specialized engines; 11.17–11.21 the dApp suite phases; 11.24–11.26 multi-TEE app coordination, marketplaces, launch guide). **Gated on Subjects 2–7 and the dApps themselves.**
**Wired today?** ☐ — these are applications/services built ON the platform; none can be tested ahead of its build subject. The **internal/external boundary** (11.01) is orientation. TEE-aaS modules build on Feature Area 5's `service`. Oracle Network + Agentic Transaction Layer + Cross-Chain TEE Access Layer are genuinely absent (build).

**Capability e2e** *(per module/dApp, as each is built — the pattern, not 200 individual tests)*
- **TEE-aaS module (Compute/Edge/Index/Deploy/Storage):** submit a job → attested execution → verifiable result; QoS/health/failover (shares Feature Area 5).
- **Oracle Network:** a TEE-attested feed publishes data → a contract consumes it → the feed's attestation is verified.
- **Agentic Transaction Layer:** an AI agent operates via a TEE-secured session with bounded, attested authority.
- **dApp (per phase, e.g., Confidential DEX):** the app's core flow completes using the platform primitives (object model, privacy levels, TEE, MPC) it depends on.

**Security e2e (no loopholes) — apps inherit the platform's guarantees but add their own surface**
- **Boundary integrity** (11.01): a deployed dApp cannot access internal-infrastructure privileges reserved for validators; the hard line is enforced. **neg**
- **TEE-aaS isolation:** one tenant's confidential job cannot read another's; a malicious job cannot escape the enclave or exhaust the mesh. **neg**
- **Oracle integrity:** a forged/unattested feed is rejected; a stale feed is detected; a single compromised oracle cannot move a consuming contract (aggregation/attestation). **neg**
- **Agent authority:** an agent cannot exceed its granted, attested authority; a compromised session is bounded and revocable. **neg**
- **Per-dApp:** each dApp's flow gets its own capability + abuse tests (e.g., Confidential DEX: order privacy preserved, no front-running via leaked state, settlement conserves value). **neg**

**Scaling alignment.** Apps ride the platform's parallelism/TEE scaling; multi-TEE app coordination (11.24) distributes load with fault tolerance. Each app documents its own scaling.
**Gate.** Per-subject as each dApp/module is built (Subjects 2–7); the boundary + TEE-aaS isolation tests are shared infrastructure tests landing with Feature Area 5.

---

## Feature Area 13 — Cross-Cutting Protocol & Infrastructure

Covers the remaining protocol-reference and infrastructure items that underpin every feature above. **Index docs backed:** 10.01–10.02, 10.08–10.14, 10.20–10.24 (tx/block format, state/Merkle, consensus messages, crypto primitives spec, VM instruction set, NS/DNSSEC, networking/gossip, wire formats, error/status codes, genesis, versioning, **test vectors**, **formal properties & invariants**); 2.14, 2.17 (crypto, consensus time); 3.07, 3.22 (Merkle proofs, NS integration); 4.14 (error codes); 3.21 (indexing at scale).

**13a — Storage & authenticated state (aevor-storage ☑ core; higher stores ◐, §6.4t)**
- *Capability:* durable log persists across reopen; atomic batch commit; **torn-tail recovery**; compaction preserves live state; MerkleProver inclusion/exclusion proofs verify; **selective Sorted-vs-Sparse Merkle** used where each wins (PRESERVE — §6.4t).
- *Security (neg):* a tampered value breaks proof verification; a proof from one root fails another; recovery from a corrupted/torn log never yields wrong state; versioned optimistic-lock = **rejection-not-retry** (matches conflict architecture). **neg**
- *Scaling:* selective sparse Merkle (O(depth) single-key) for large/sparse keyspace — the throughput design; snapshots (fast sync) + pruning (state growth) e2e when wired.

**13b — Naming Service (aevor-ns — DNS-scope)**
- *Capability:* register a name → resolve it → ownership transfer; DNSSEC-validated resolution.
- *Security (neg):* name squatting/hijack prevented (ownership required to update); a forged DNSSEC chain is rejected; resolution cannot be poisoned. **neg**

**13c — VM & bytecode (aevor-vm; the canonical ISA — §6.4m)**
- *Capability:* the instruction set executes deterministically; gas metered per opcode; **same bytecode → identical result across all 5 TEE platforms** (the determinism requirement).
- *Security (neg):* out-of-gas halts cleanly (no partial state); a malformed/hostile bytecode program cannot escape the VM, read other objects, or exhaust the node beyond its gas; deterministic across platforms (no divergence exploit). **neg**
- *Note:* multi-frontend (Move/Rust/WASM/EVM) all lower to this bytecode — each frontend gets a compile→run e2e as it lands (§6.4m); the bytecode conformance/test-vectors (10.23) are the shared guard.

**13d — Wire formats, serialization & error codes (10.14, 10.20, 4.14)**
- *Capability:* every wire type round-trips (serde); canonical error/status codes returned consistently.
- *Security (neg):* malformed/oversized/adversarial serialized input is rejected without panic (fuzz the wire formats); no deserialization-based memory blowup; error codes never leak confidential detail. **neg**

**13e — Genesis, versioning & upgrade (10.21–10.22)**
- *Capability:* genesis produces the correct initial state/params; a version upgrade migrates state and is announced.
- *Security (neg):* a tampered genesis is rejected; an unauthorized/incompatible upgrade is rejected; chain-id/domain separation prevents cross-chain replay. **neg**

**13f — Formal properties & invariants (10.24) — the master safety net**
The invariants every e2e batch asserts, no matter the feature under test:
- **Value conservation** (no value created/destroyed except via sanctioned mint/burn).
- **Determinism** (same inputs → byte-identical state across nodes and across TEE platforms).
- **No-state-on-failure** (a rejected/failed tx leaves zero state).
- **Finality safety** (a finalized result is never reverted; only attested state advances the frontier).
- **Privacy non-leakage** (confidential plaintext never observable outside the enclave).
- **Conflict soundness** (the parallel path never misses a conflict the sequential path catches).
- **Attestation soundness** (no finality without valid, fresh, per-platform-verified attestation).
- **Fails-closed** (unknown/empty trust roots, configs, and measurements deny by default).
*These are the invariants that, if violated, are security incidents. Every gate run asserts them.*

**13g — Metrics & observability (aevor-metrics; emit→collect, remove over-engineering)**
- *Capability:* execution/consensus/network emit metrics; metrics collected and queryable.
- *Security/clean-code:* metrics **never touch user data / object plaintext** (differential-privacy/privacy modules were over-engineering → removed, §ungated review); execution `metrics` emits, aevor-metrics collects (dedupe).

**13h — Indexing at scale (3.21; aevor-storage::indexing ◐)**
- *Capability:* index objects by owner/type/**privacy level** → query returns correct, current results at scale.
- *Security (neg):* the index never exposes Confidential object contents; a query cannot enumerate objects the caller can't see. **neg**

---

## Summary of the Index 1×1 Pass

**Coverage.** All 11 index parts (~230 docs) map to **13 feature areas**, each with capability e2e + **security/negative e2e** + scaling alignment + gate placement. No index item is left without a validating-test outline.

**Corrections found and applied to the index (this pass):**
1. **2.06 "four privacy levels" → FIVE** (add Secret-Shared, the native object-level MPC 5th level; object privacy is core/Rust, not bytecode — §6.4r/g/h).
2. **PoU↔TEE is the flagship gap** — Feature Area 2's in-enclave→attestation→finality flow is the single most important new e2e (§6.4z); until it exists, PoU attests nothing. Reflected in 2.01–2.04 / 6.01 / 10.06.
3. **TEE-as-a-Service is NOT absent** — it exists in `aevor-tee::service` (11.02–11.07 have a real implementation behind them, unwired).
4. Interface layer (Part 4 / Subject 2), validator path (Part 5 / Subject 4), program deployment (3.05 / Subject 6) are the co-creation gates — doc + code + e2e land together.

**Security-first outcome (the point of the pass):** every capability now has explicit adversarial coverage — forgery, replay, tamper, starvation/DoS, leakage, double-spend, conservation, fails-closed. The **master invariants (13f)** are asserted on every gate run so a regression that opens a security hole fails the build. The extended gate (all 23 crates, not 11) plus these e2e are the guarantee that **no capability ships without proof that it works and cannot be bypassed**.

**Next in the review sequence:** with the index 1×1 pass complete, the remaining review items are the `docs/review/00`–`28` merge into the canonical set and the WHITEPAPER figure/gap reconciliation — after which the build phase executes the §6.4 items (a–aa), each landing code + its e2e (from this map) + its doc together.
