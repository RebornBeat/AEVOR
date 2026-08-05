# AEVOR Master Checklist

The single source of truth for what is done, in progress, and pending. New work is
tracked by checking items here and adding new ones — **not** by creating new files.
This replaces the previous sprawl of per-topic docs (see §3 for the consolidation).

**Legend:** ☑ done · ◐ in progress · ☐ not started · ⚠ gap found (needs work)

**WORKING CADENCE (agreed).** A **full `cat` of all four working files every ~5 milestones**, not every
milestone. At each full-cat point we extract an explicit **NEXT-STEPS QUEUE of 5–10 items** (§11) and then
execute those items over the following milestones *without* re-catting — re-catting only when the queue is
exhausted. This keeps the rule's intent (progress verified against real current state) while leaving the
session budget for actual work. **Benchmarks still run at the END of every milestone** to verify scaling.

**Standing rules** (paste at the top of each working turn): check-never-assume;
verify end-to-end against the real binary; connect to what already exists (if it's
in e2e/benchmarks it's finalized at that layer — wire into it, don't rebuild);
measure before claiming performance; **run the benchmark suite at the END of every
milestone and verify scaling has not degraded** (record the numbers in the changelog —
a milestone is not complete until scaling is re-verified). **METHODOLOGY (corrected m50 after a false
alarm): a SINGLE run cannot distinguish a regression from container noise.** Measured noise floor on this
container: per-lane samples span **8,393–13,667 tx/s within one run (~63% spread)**, and run-to-run means
vary ±2% with occasional outliers ~15% low. → **Run each scaling benchmark N=3 and compare the MEDIAN of
the run means against the recorded baseline band. Investigate only if the median falls outside the band —
and when it does, first confirm the changed code is actually on the benchmarked hot path before treating it
as a regression.** **⚠ CORRECTED AGAIN (m52): an ABSOLUTE baseline band is INVALID across sessions.** The same unchanged
code measured **12,500–13,000 tx/s** on a contended container and **~16,800 tx/s** on a quiet one
(load avg 0.59, minimums rising uniformly 9,285 → 15,454) — a ~30% swing from container state alone.
**→ The PRIMARY gate is the WITHIN-RUN RATIO** (`first-half mean ÷ second-half mean` ≈ 1.0 = FLAT = per-lane
cost does not grow with lane index), because it is an A/B inside one run and is immune to container load.
**Absolute tx/s is session-relative**: re-baseline it at the start of each session and only compare
within-session numbers; a *rise* is investigated exactly like a fall (an unexplained speedup can mean the
benchmark stopped doing work — confirm the workload constants are unchanged and the changed code is on the
path). Ratio gates: lane-independence **0.95–1.05**; PoU verify-vs-reexecute **≥50×**; BLS finality verify
**flat to 50k validators** (ratio of largest:smallest set ≈ 1); object-level privacy is uniform across all
objects (transactions *and* dApp state); consolidate, don't branch; review before
modifying; "finalized" means nothing material is missing.

**Phasing & philosophy — nothing is blocked, everything gets created.** The review
phase exists to guarantee *every* capability exists with no gaps, loopholes, or
security holes. Where a capability, test, or doc is missing, it is **built**, not
dropped. Code modifications are the **last** phase: for each subject we create the
**functionality + its e2e tests + its doc together** (exactly as Subject 1's wallet
code, e2e, and doc 32 were created together), all landing in the finalized codebase.
Every item is tracked as a triple — **code / e2e / doc** (§7) — and an item is "done"
only when all three are ☑. "Blocked on Subject X" anywhere means "co-created in
Subject X", never "deferred or dropped".

---

## 1. Bottom-up subjects (build order)

Each subject completes with: implement → verify the whole external path e2e →
reconcile README/whitepaper/tokenomics → one doc.

- ☑ **Subject 1 — Wallet & key management.** `aevor-wallet` + `aevor keys`, all three
  schemes (Ed25519 / ML-DSA-65 / Hybrid), Argon2id keystore, verified e2e through the
  binary. PQ/hybrid key persistence added to `aevor-crypto`. (doc 32)
- ☐ **Subject 2 — Transaction submission** *(NEXT — the critical unblocker)*. Connect
  CLI + `aevor-api` to `NodeEngine::submit`; external submit endpoint + mempool
  admission; confirmation tracking against the four security levels; balance query.
  Note: the *engine/node* submit path is already tested e2e (`client_submits_*`,
  `full_pipeline_wallet_to_finality`); the missing piece is the **external CLI/API
  wiring**, not the engine.
- ☐ **Subject 3 — Node lifecycle & genesis.** Genesis spec (accounts, validator set,
  code registry, trust roots); `aevor node start` actually starts a node; config load
  + validation.
- ☐ **Subject 4 — Validator registration & staking.** `aevor validator` connected to
  the engine (register/stake/unstake/slash-report), not printing.
- ☐ **Subject 5 — Devnet / testnet / beta-mainnet.** Multi-process devnet over real
  TCP; multi-machine testnet on real TEE hardware; beta-mainnet readiness. Runs
  alongside 3–4 (genesis + node-start + registration are prerequisites).
- ☐ **Subject 6 — Program deployment & invocation.** Packaging (bytecode → deploy tx
  with correct read/write set), submission path, address return, call path. **No
  deploy capability exists today at any layer** (⚠ confirmed in §5 audit).
- ☐ **Subject 7 — dApp platform.** SDK, faucet, explorer, reference apps.

---

## 2. Narrative-doc reconciliation

- ☑ **README.md** — benchmarks replaced (old 200k/1M figures → measured per-lane +
  projected aggregate throughout: intro, comparison tables, frontier metrics,
  regional table, comparative analysis); ecosystem + full dApp suite added;
  internal/external boundary; object-level-privacy-spans-all-objects note; wallet
  status across all three schemes; implementation-status-at-a-glance.
- ☑ **Tokenomics.md** — consolidated (duplicate `Tokenomics-FINALIZED.md` deleted);
  legacy "Stack0X" → internal TEE-as-a-Service; **Part XI** added (SparkPool /
  OpenAccord / cross-chain TEE engine / subnet block-fee rule / storage tiers);
  status note lists what's implemented.
- ◐ **WHITEPAPER.md** — Canonical Implementation Notes inserted; headline figures
  corrected; executive-summary throughput replaced. **Pending:** per-section figure
  audit in the deep performance chapters, **plus a newly-found architecture gap**: the
  whitepaper's "Double DAG" claims the **Execution DAG** provides mathematical
  verification of execution-flow correctness, but that component (`aevor-vm`
  `ExecutionDagTracer`) is **unwired** — the attestation commits to state, not execution
  flow. Reconcile in the audit (wire it and it's true; remove it and the claim must go).
  **Also: "Move-First Architecture"** is claimed, but the WIRED VM executes a custom bytecode
  (aevor-vm `BytecodeCodec`, not Move) and the real Move layer (aevor-move) is disconnected with its
  own opaque bytecode — reconcile (align Move to the wired engine per §6.4m, or restate the claim).
  **Also: bridge "TEE-secured / ZK" cross-chain** claims are scaffolded but unwired to aevor-tee/aevor-zk. **Also (biggest): "Proof of Uncorruption via TEE attestation"** — aevor-consensus has 0 aevor_tee refs; PoU consensus uses its own attestation types, NOT aevor-tee's real 5-platform verification, so the core PoU security claim is not wired to the real TEE attestation (reconcile: wire consensus to aevor-tee).
- ☑ **docs/mainnet/00_MAINNET_DOCUMENTATION_INDEX.md** — reviewed in full and updated.
  Findings/changes: (a) added **Part 11 — Ecosystem, dApps & Cross-Chain** (26 docs),
  which was entirely absent — covers the internal/external boundary, TEE-as-a-Service
  modules, external protocols, cross-chain engine framework, the per-phase dApp docs,
  and object-level-privacy/MPC/multi-TEE for app developers; (b) added a **doc–code
  coupling gate** — P0 docs 1.05/4.03–4.06 (submit), 5.04 (node start), 5.05–5.08
  (validator), 3.05/3.17 (deployment) are blocked on Subjects 2/3/4/6 and cannot be
  written accurately yet; (c) **corrected 3.04** — the VM is `aevor_vm::bytecode` with
  its own instruction set (`Ld`/`Add`/`Div`…), **not Move** (verified in
  `aevor-execution/src/composed/mod.rs`); (d) refreshed scale/sourcing from the stale
  `00–12` to the current `00–32 + CHECKLIST`; (e) rewrote "what next" for the
  review-first, checklist-driven order. Verified `aevor-config/src/deployment/mod.rs`
  exists (the index's config reference was correct).

---

## 3. Docs consolidation (merge the sprawl)

The `docs/review/` set grew to ~35 files. Going forward this CHECKLIST + a small set
of canonical docs are the source of truth; the rest are historical milestone capture.

- ☑ Deleted the duplicate `Tokenomics-FINALIZED.md` (consolidated into root
  `Tokenomics.md`).
- **Canonical (keep, current):** `29_CANONICAL_DESIGN_RECORD.md` (authoritative design
  + what measurement revised), `30_NODE_OPERATIONS_GUIDE.md` (operator + CLI capability
  map + deploy gap), `31_REVIEW_METHOD_AND_INTERFACE_GAP.md` (rules + interface gap),
  `32_SUBJECT_1_WALLET.md` (subject 1), `CHANGELOG.md`, this `CHECKLIST.md`.
- ☐ **To review-and-merge (cat each in full, fold anything still-true into the
  canonical set or this checklist, then retire):** `00`–`28` review docs
  (`00_CODEBASE_OVERVIEW`, `01_STUB_AND_SIMULATION_REGISTER`, `02`/`08` whitepaper
  alignment, `03_PRODUCTION_READINESS_CHECKLIST`, `04_REVIEW_NOTES_BY_CRATE`,
  `05_TEE_DEVELOPER_GUIDE`, `06_USER_GUIDE`, `07_BUILD_FIX_LOG`, `09_CRYPTO_AGILITY`,
  `10`/`14`/`15`/`17` benchmarks, `11_TEE_PRIVACY_AND_SUI_COMPARISON`,
  `12_PERFORMANCE_AND_POU_SCALING`, `16_PRODUCTION_FINALIZATION_CAPTURE`,
  `18_SUBNET_MODEL_AND_DAPP_DEPLOYMENT`, `19`/`20`/`21` fee/economics,
  `22_TEE_CORRUPTION_DETECTION`, `23_SCALING_FACTORS`, `24_NETWORK_WIRE_INTEGRATION`,
  `25_REAL_TEE_ATTESTATION`, `26_STATE_SHARDING_AND_PIPELINING`,
  `27_ALL_TEE_PLATFORMS`, `28_REVIEW_TEE_SECURITY_AND_ROADMAP`,
  `README_REVIEW.md`). Merge is a review task — no deletion until content is confirmed
  captured elsewhere.

---

## 4. dApp suite (build plan — every object carries a privacy policy)

Object-level Mixed Privacy is uniform: transaction payloads **and** dApp state objects
each carry Public/Protected/Private/Confidential, enforced by the VM. MPC and multi-TEE
distribution are available to any app. All items ☐ (engine + wallet aside).

**The privacy stack (four complementary layers — capture how they compose).**
1. **Object-level privacy** (WIRED via subnet policy; aevor-vm's `MixedPrivacyExecutor` is the
   orphaned duplicate) — Public/Protected/Private/Confidential per object, for tx payloads *and*
   dApp state. 2. **TEE** (aevor-tee, WIRED) — hardware confidential compute (single-party
   confidentiality). 3. **ZK** (aevor-zk, UNWIRED) — public verification of private computation
   (range proofs/SNARKs). 4. **MPC** (aevor-zk `mpc`, UNWIRED **and thinly implemented** — `MpcCoordinator`
   + protocol enum `Shamir`/`BeaverTriple`/`Gmw` exist, but `SecureAggregation`/`PrivacyPreservingMpc`/
   `TeeEnhancedMpc` are marker structs) — **multi-party** collaborative computation on parties' private
   inputs without revealing them; `TeeEnhancedMpc` is MPC run inside the **TEE-as-a-Service** fabric.
   **MPC is the mechanism that makes the "everything else like voting" features actually confidential**
   — it was previously implied to be covered by object-privacy/TEE, but the multi-party guarantee is MPC.
   **MPC applies to:** confidential voting (AevorTreasury/DAO + governance — `SecureAggregation` tallies
   without revealing ballots), collaborative analytics (AevorData Market — insights from combined data
   without exposing contributions), DeSci combined datasets (AevorResearch), and privacy-preserving
   cross-org aggregation. **MPC needs BUILD (real protocol impl) + wiring + e2e** (not just wiring):
   e2e-to-add — `mpc_secure_aggregation_correct_without_revealing_inputs`,
   `tee_enhanced_mpc_runs_in_tee_fabric`, `confidential_voting_tally`. Index doc: Part 11.23 (MPC
   patterns) — must name the protocols, the TEE-aaS integration, and the dApps above. Captured in §6.

**MPC at the object level natively? — investigated (answering the design question).** *Today: NO.*
`aevor_core::privacy::PrivacyLevel` is exactly 4 (Public=0 < Protected=1 < Private=2 < Confidential=3),
a strict hierarchy with no secret-shared/MPC mode; and `aevor-zk::mpc` **does not reference `ObjectId`**
— it works on abstract encrypted inputs (`MpcInput{party, encrypted}`), decoupled from objects. So MPC
is currently only a TEE-aaS/dApp capability, not a native object property. **COMMITTED enhancement (nice
and clean): add a native object-level MPC mode as a 5th privacy level `SecretShared`** (object state
secret-shared across N parties; no single party — not even one TEE owner — holds the value; operations
via MPC), or equivalently an N-of-M multi-party object ownership. This is *stronger than Confidential* (which is single-TEE-owner encryption): with
MPC-shared, no single holder exists. It would enable **natively, without a dApp layer**: jointly-owned
confidential objects (a shared treasury whose balance no co-owner can see), sealed-bid auction objects
(bids secret-shared until reveal, winner via MPC), threshold-controlled objects (N-of-M joint authorize/
compute), and native confidential-voting tally objects (`SecureAggregation` on a shared object). **Hook:**
extend `PrivacyLevel` (→ N levels) and the object ownership model in aevor-core, and make `aevor-zk::mpc`
operate on object state (ObjectId), not just abstract bytes. **Alignment:** this is a privacy/capability
enhancement (not throughput-scaling), but it fits the *object-level-privacy-spans-all-objects* principle —
MPC-shared would be a uniform native object property like the other levels. Captured as a decision item
(§6.4h) + index-doc impact (Part 2.06 four-levels, Part 10.15 privacy-object-model would become N-levels +
the MPC-object concept) + e2e-to-add (secret-shared-object-updates-via-mpc, no-single-party-reads-value).

**Object-level MPC — TWO complementary modes (like native-bridge vs OpenAccord), NOT a replacement.**
AEVOR keeps **both**: (A) **dApp-level MPC** — a dApp orchestrates `aevor-zk::mpc` directly; and (B)
**native object-level MPC** — the `SecretShared` 5th privacy level, a protocol-enforced object property.
Neither replaces the other; each dApp picks by trade-off (exactly as bridge-native vs OpenAccord).
*Pros/cons:* **Native `SecretShared`** — + protocol-enforced (no dApp bug surface), uniform &
composable with the object model, simpler for standard patterns, stronger default guarantee; − fixed
protocol semantics (only supported MPC ops: SecureAggregation, threshold), per-object coordination
overhead, party set fixed at object level, new protocol surface to build/audit. **dApp-level MPC** —
+ maximal flexibility (arbitrary circuits, custom aggregation, arbitrary/dynamic party sets, multi-step
workflows, off-chain coordination), builds on existing primitives (no protocol change); − each dApp
re-implements orchestration (more code + bug surface), bespoke/non-composable, weaker default guarantee,
harder to audit. *Which mode per dApp (the split):* **Native** for standard secret-shared object-state
patterns → Joint/Threshold Treasury, Sealed-bid Auction, Threshold Custody, simple confidential-voting
tally, threshold Escrow, Dark-Pool order matching, sealed Predict positions. **dApp-level** for
arbitrary/complex multi-party *computation* → AevorData Market (custom collaborative analytics),
AevorResearch/DeSci (complex cross-institution computation), advanced voting (quadratic/ranked-choice
with custom tally), confidential AI inference, private ML training. Some dApps use **both** (e.g.
AevorTreasury/DAO: native SecretShared tally object for the standard vote, dApp-level MPC for a bespoke
governance computation). *Current confidential dApps and their mode:* Confidential DEX → native sealed
order book (or dApp-level for exotic matching); Confidential Lending → dApp-level (custom credit compute);
AevorData Market / AevorResearch → dApp-level; Escrow/Auction/Treasury/Custody → native. *NEW native-MPC
dApps to ADD to the suite:* Sealed-bid Auction House, Joint/Threshold Treasury (balance secret-shared,
beyond multisig), Confidential Payroll, Dark-Pool / Private OTC, Private Prediction Markets, Threshold
Custody / MPC wallet. *Index to add/extend (§6.5):* Part 11.23 must document **both modes + the selection
criteria** (this pros/cons), keep the dApp-level MPC-orchestrator pattern, AND add native object-level MPC;
new Part 11.x for the object-level-MPC dApps; Part 3.08 + 2.06 + 10.15 gain the 5th level. Each dApp
co-created with its e2e (native and/or dApp-level) when the SecretShared level is built.

**Internal (validator-run, not dApps):** AevorVM · PoU · Mixed Privacy · Aevor-NS core
· TEE-as-a-Service (Compute/Edge/Index/Deploy/Storage — **EXISTS in `aevor-tee::service`, unwired**) · Oracle Network (absent) · Agentic
Transaction Layer (absent) · Native Bridge (aevor-bridge, unwired) · Security Level Accelerator (`aevor-consensus::security_levels`) · Cross-Chain TEE Access
Layer (absent).

**External (deployed, chain-agnostic):** OpenAccord (absorbs deprecated SuiRamp +
SuiTrust) · SparkPool.

- ☐ **Phase 1 (foundational + core DeFi):** Explorer · Faucet · SDK (Rust/JS/TS/Py/Go)
  · NS registrar · Storage API + AevorPin · Compute/Edge/Index/Deploy modules · Oracle
  Network · Agentic Hub · DEX · Confidential DEX (MEV-blocking) · Yield Aggregator
  (TEE) · Lending · Confidential Lending (TEE credit) · Perps/Derivatives · Predict
  (private positions) · Insure (TEE underwriting) · Bridge · SparkPool integration ·
  Cross-Chain TEE Adapter Kit · privacy-first DeFi wallet. *(Aevor Wallet ☑.)*
- ☐ **Phase 2 (coordination):** OpenAccord core + UI + schema pack · AevorTrust ·
  Marketplace · cross-chain swap funnel · Fulfillment Relayer network.
- ☐ **Phase 3 (comms & social):** AevorMail · AevorChat · AevorVoice
  (Telegram/WhatsApp-class) · AevorSocial · AevorForums · AevorProfessional · AevorMeet
  · AevorPaste.
- ☐ **Phase 4 (creator/dev/media/gaming):** AevorDev (GitHub-on-TEE-Deploy) · AevorMedia
  (creator publishing, private subscriber lists) · AevorTube · AevorBounties ·
  AevorRegistry · AevorDomains · AevorStream · AevorLearn · Gaming Engine · AevorPlay ·
  Specialized Engine Framework.
- ☐ **Phase 5 (enterprise/institutional/AI/RWA):** Enterprise Subnet Manager · Audit
  Trail · AevorHealth · AevorSupply · AevorResearch (MPC/DeSci) · AevorLegal ·
  AevorTreasury/DAO · AevorData Market · AevorAI Hub · AevorVerify · RWA Framework.
- ☐ **Native object-level MPC dApps (new — enabled by the `SecretShared` 5th level):** Sealed-bid
  Auction House · Joint/Threshold Treasury (balance secret-shared) · Confidential Payroll · Dark-Pool /
  Private OTC · Private Prediction Markets · Threshold Custody / MPC wallet. Each uses SecretShared
  objects natively (no dApp-level MPC orchestration); co-created with e2e when the 5th level is built.

---

## 5. TEST AUDIT — full inventory + 1×1 review

> **Status of this section (honest).** The **inventory** below is complete (every
> gate, test, benchmark, invariant, and crate suite is listed). The **per-item
> verdicts are currently name-level** — derived from each test's descriptive name and
> the fact that the suite passes and drives the real engine. They have **not yet been
> upgraded to read-the-body level**: reading each test to confirm exactly what it
> asserts, how it wires into the finalized scaling paths (per-lane independence,
> sharded verification, off-Merkle settlement, attestation-not-reexecution), and
> whether any two tests are redundant. That upgrade is action §6.3 and must be done
> before any code modifications. Marks below therefore mean "listed + passing", not
> "body-reviewed", until §6.3 is complete.

Full list captured first, then each reviewed against what it actually exercises e2e.
Reviewing at the meaningful unit: every **gate**, every **named e2e test**, every
**benchmark**, every **security invariant**, and each **crate's lib suite** at crate
level (individual unit tests are covered by the crate gate). Review verdicts: ☑ real &
wired · ⚠ gap.

### 5.1 `test_aevor.sh` gates (8)

- ☑ **1 Environment** — cargo present, disk headroom. Real precondition check.
- ☑ **2 Build** — `cargo build -p node`. Real; blocks on error.
- ⚠ **3 Library tests** — per-crate `cargo test` sweep, but **only 11 of 23 crates**
  (see §5.2). Real for what it runs; **12 crates / ~705 tests are silently ungated** —
  the single biggest gate gap. Cross-crate wiring is verified by gate 4, not here.
- ☑ **4 End-to-end (consensus contract)** — `node/tests/end_to_end.rs`, 42 tests. This
  is the wiring-verification layer (drives the real engine).
- ☑ **5 Security invariants** — 7 named tests run individually so a regression is
  unmissable in a CI log.
- ☑ **6 TEE attestation (all platforms)** — `aevor-tee`, 144 tests across Nitro / SGX /
  SEV-SNP / TrustZone / Keystone.
- ☑ **6b Wallet & key-management e2e** — drives the release binary: keystore written +
  argon2id-encrypted, identity recovered, all three schemes generate+recover, unknown
  scheme rejected, wrong passphrase rejected.
- ☑ **7 Clippy** — `-p node --lib --tests`, `-p aevor-tee`, `-p aevor-wallet`,
  `-p aevor-cli`. Lint gate.
- ⚠ **GATE COVERAGE GAPS (to add as subjects land):** no gate yet exercises (a) the
  **external CLI/API transaction-submission** path (Subject 2), (b) **program
  deployment** (Subject 6 — capability absent), (c) **node lifecycle / genesis**
  (Subject 3), (d) **validator register/stake** via CLI (Subject 4). Each new subject
  must add its own e2e gate here.

### 5.2 Per-crate library suites — FULL inventory (23 crates, ~1,692 tests) — ⚠ MAJOR GATE GAP

**Finding (biggest of the test review so far):** the gate (`test_aevor.sh` gate 3)
runs only **11 crates (~987 tests)**. **12 crates (~705 tests) are NOT run by the
gate at all** — including core code. The "940 library tests" figure quoted in earlier
milestones was only the gated subset; the true total across the workspace is ~1,692.

**Gated (11 crates, ~987 tests) — run by gate 3:**
aevor-core 184 · aevor-crypto 90 · aevor-storage 94 · aevor-dag 99 · aevor-execution
79 · aevor-consensus 108 · aevor-network 75 · aevor-tee 144 · aevor-wallet 12 ·
aevor-cli 28 · node 74.

**NOT gated (12 crates, ~705 tests) — ⚠ tests exist but the gate never runs them:**
- ⚠ aevor-vm 119 — native bytecode VM (**core execution**)
- ⚠ aevor-client 95 — client library (submission/query path)
- ⚠ aevor-zk 72 — zero-knowledge / range proofs
- ⚠ aevor-config 70 — deployment / subnet / economics config
- ⚠ aevor-security 59 — security layer
- ⚠ aevor-ns 50 — DNS / name service
- ⚠ aevor-governance 50 — governance
- ⚠ aevor-bridge 46 — cross-chain bridge
- ⚠ aevor-move 42 — Move-language integration layer
- ⚠ aevor-faucet 37 — testnet faucet
- ⚠ aevor-metrics 34 — metrics
- ⚠ aevor-api 31 — RPC / API server

**ACTION (build phase):** extend gate 3 to run all 23 crates so nothing ships
unverified. **Per-crate body-level review (§6.3) is ☐ pending for every crate** — the
current §5 verdicts are name-level only. Each crate to get: what it does · gated? ·
tests pass? · how it wires into the finalized scaling paths · redundancies.
Note: `aevor-client` (95) and `aevor-api` (31) mean the interface layer has more code
than "entirely stubs" implied — the review must determine what is actually wired
end-to-end vs present-but-disconnected.

### 5.3 End-to-end tests (42) — body-level 1×1 review

The e2e suite (`node/tests/end_to_end.rs`, 2,053 lines) is **the finalized set of
concepts everything else ties around**. **All 42 bodies read in depth** (this pass
completed the remaining ~12). Harness: `open_node` (Public/Minimal NodeEngine +
genesis-fund ZERO), `signed_tx`/`signed_tx_from`/`signed_tx_from_id` (wallet-signed,
any scheme), `attack_engine` (congestion fee subnet + funded senders), `tamper`
(breaks a signature post-sign).

**Cross-cutting finding that revises earlier claims:** `aevor_client::exec::Client` +
`node::engine::EngineConnection` + `node::server::NodeServer` (real TCP) +
`aevor_client::transport::TcpNodeConnection` are all real and e2e-tested — the
client/submission/query capability **exists and is wired to the engine** over both
in-process and TCP transports, and `node::{full_node,validator,light_node}` are real
typed roles with lifecycles. So the interface gap is specifically the **`aevor` CLI
binary and `aevor-api` (REST/GraphQL/gRPC)** — not building submission from scratch.
This meaningfully narrows Subject 2.

**Pipeline & execution** (concept: submit→execute→commit→prove→finalize):
- ✅ `full_pipeline_wallet_to_finality` — wallet → 3 disjoint txs → process_block
  (accepted 3, gas>0, height 1, root≠EMPTY) → Merkle proof verifies → finalize over
  3-validator committee → BLS aggregate verifies (O(1)), sig_count 3, weight 120. Ties:
  wallet, aevor-vm, aevor-storage, aevor-consensus.
- ✅ `bad_signature_is_dropped_before_execution` — tampered → bad_signature 1, accepted 0,
  nothing committed. Concept: sig gate before execution. Ties: aevor-crypto agility.
- ✅ `conflicting_transactions_are_rejected` — two write obj 10 → accepted 1, rejected 1.
  Concept: micro-DAG pre-execution rejection (no speculation).
- ✅ `failed_program_rejects_and_commits_no_state` — div-by-zero aborts → rejected, no
  write. Concept: execution atomicity. Ties: aevor-vm.
- ✅ `multi_block_height_advances_and_root_evolves` — height advances, root changes/block.

**Determinism & durability:**
- ✅ `two_independent_nodes_converge_to_identical_state` — same block → identical
  root+hash. Concept: determinism = consensus basis.
- ✅ `state_reconstructs_from_durable_log_on_restart` — reopen rebuilds authenticated
  state from durable LogBackend; root == pre-restart. Ties: aevor-storage.

**Signature schemes** (agility path, all schemes e2e):
- ✅ `post_quantum_wallet_transacts_end_to_end` — ML-DSA-65 accepted; tampered dropped.
- ✅ `hybrid_wallet_transacts_end_to_end` — Ed25519+ML-DSA accepted; tampered dropped
  (both halves bound to message).

**Client / transport / modes** (external client submits+queries with proof):
- ✅ `client_submits_and_queries_verified_state` — `Client` over `EngineConnection`:
  submit → produce_block → get_object w/ Merkle-proof verification; missing → None.
  **aevor-client is real and wired.**
- ✅ `client_submits_and_queries_over_real_socket` — same over REAL TCP (`NodeServer::bind`
  + `TcpNodeConnection`). **node::server real.**
- ✅ `transaction_propagates_across_nodes_and_they_converge` — submit → gossip (bincode +
  `LocalNetwork`) → peer receives/deserializes/submit → both produce_block → converge;
  mempool drains. Ties: aevor-network gossip + mempool.
- ✅ `node_modes_apply_distinct_policies` — `FullNode` (unstarted errors), `ValidatorNode`
  (inactive errors; activate → produce+finalize), `LightNode` (verifies vs trusted root,
  no engine; rejects proof rooted elsewhere). Ties: node full_node/validator/light_node.

**PoU fast path & backends** (verify-by-attestation, no re-execution — the ~90× path):
- ✅ `pou_verify_by_attestation_reproduces_state_without_reexecuting` — verifier applies
  (attestation, delta) WITHOUT executing → same root; tamper vectors all rejected
  (corrupted object delta, tampered balance delta via commitment, forged attestation). THE
  core PoU concept. Ties: aevor-tee.
- ✅ `sparse_merkle_backend_reproduces_state_and_proves_in_engine` — `open_with_backend(Sparse)`;
  verifier reproduces root; sparse proof full 256-sibling path. Ties: aevor-storage.
- ✅ `verifier_stays_balance_consistent_on_fast_path` — verifier (no re-exec) → same
  balances as producer → can produce correctly; balances ride StateDelta bound by
  attestation commitment, HashMap not Merkle. KEY concept: **off-Merkle balance settlement**.

**Multi-lane macro-DAG & settlement** (leaderless concurrent lanes, sender-sharded):
- ✅ `multi_lane_round_deterministic_ordering_consistent_state` — concurrent disjoint lanes
  ordered deterministically (leaderless), same root regardless of arrival order.
- ✅ `multi_lane_settlement_correct_under_sender_sharding` — two disjoint senders;
  per-lane absolute balance deltas settle, no cross-lane contention; both debits reflected.
  Ties: node LaneBlock, apply_lane_round.
- ✅ `independent_nodes_settle_identically_same_rules_same_result` — identical
  balances/fees/reward/root/next-base-fee; enforcement = PROTOCOL_RULES_VERSION in
  attestation + shared root; no mint after genesis. Concept: deterministic finalized economics.
- ✅ `multi_node_round_over_transport_converges_with_settlement` — `node::transport::{InMemoryNet,NetworkMessage,Transport}`; 5-node net, 0–2 produce sender-sharded lanes and broadcast, 3–4 verify: each drains all 3 lanes over transport, apply_lane_round → settled balances match producer, both converge to one root. Concept: multi-node macro-DAG round over the Transport-trait seam (real gossip wire plugs in behind it).

**Economics / fees / subnets** (congestion base fee, feeless, privacy floor, admission):
- ✅ `feeless_subnet_charges_no_fee_fee_subnet_charges_gas` — feeless: gas>0 fee 0; fee
  subnet: fee = gas×price. Ties: SubnetPolicy (aevor-config), node/subnet.
- ✅ `fee_market_simulation_congestion_pq_price_rewards` — base fee rises under load, falls
  idle; validator_reward>0 from usage; PQ fee>Ed fee; native fee price-independent.
  **Directly validates the finalized Tokenomics numbers.**
- ✅ `balance_settlement_debits_senders_credits_validator_and_guards_abuse` — CONSERVATION
  (debit==credit==fee); ABUSE GUARD (unfunded → insufficient_funds 1, nothing settled);
  feeless moves nothing.
- ✅ `subnet_privacy_baseline_rejects_below_and_stamps_at_level` — below-baseline deploy
  rejected; at stamps Private; above allowed. Concept: **subnet privacy floor = the same
  object-level privacy mechanism applied to dApp deployment** (tx AND dApp state, one mechanism).
- ✅ `permissioned_subnet_admits_only_permitted_senders` — submit() gates permitted senders.

**State sharding cluster** (partition state+work exactly once; cross-shard delta):
- ✅ `sharded_mode_partitions_state_across_validators` — even/odd → shard 0/1; shards
  partition exactly (out0+out1==mono). Ties: node/sharding ShardingMode.
- ✅ `shard_aware_execution_partitions_work_exactly_once` — accepted+routed==tx_count per
  shard (none lost); executed_total==tx_count (exactly once). KEY scaling path.
- ✅ `cross_shard_delta_ships_all_writes_while_storing_only_owned` — ships all executed
  writes, stores only owned (ShardAssignment). One executor, one attestation, per-shard apply.

**Security invariants — anti-framing & cross-lane rejection:**
- ✅ `lane_cannot_be_attributed_to_a_victim_validator` — producer bound in signed
  attestation; re-labeled lane rejected; slashing names attested producer; tampered producer
  → forged.verify() fails. The security fix.
- ✅ `cross_lane_object_double_spend_is_rejected` — two lanes write the SAME object
  (distinct txs/senders, verified distinct tx_commitment) → apply_lane_round rejects (not
  last-write-wins). Distinct attack vector: object-level cross-lane double-spend.
- ✅ `duplicate_transaction_set_across_lanes_is_rejected` — two lanes with IDENTICAL tx
  set (same tx_commitment) → rejected. Distinct vector: replay of a whole lane.
- ✅ `lane_not_forking_from_round_base_is_rejected` — a lane whose `att.prior_root` is a
  non-empty advanced state, applied at a fresh empty round base → rejected. Distinct
  vector: splicing a lane built on another history.
- ✅ `tampered_lane_balance_delta_is_rejected` — forge a bigger balance in the delta →
  per-lane balance-commitment check in apply_lane_round rejects. Distinct vector: balance
  forgery.
- ✅ `cross_lane_same_account_settlement_is_rejected` — two lanes settle the SAME account
  (disjoint objects, distinct tx sets) → rejected (cross-lane balance conflict;
  sender-sharding prevents upstream, this is the defensive check). Distinct vector:
  account-level cross-lane conflict.
- ✅ `corruption_detection_produces_slashing_evidence` — `aevor_consensus::slashing`:
  a forged-signature lane among honest ones → `detect_lane_corruption` yields exactly 1
  evidence naming the offender, type InvalidAttestation; `GraduatedSlashingPolicy` converts
  it to a real stake penalty (InvalidAttestation = 1% = 10,000 of 1,000,000 nano); honest
  round → no evidence. Concept: "valid until proven corrupted" backed by an economic
  consequence. Ties: aevor-consensus slashing.

**Sharded conflict certification & core-parallel:**
- ✅ `sharded_verification_bounded_slice_full_coverage` — `aevor_dag::macro_dag::LaneAssignment::quorum_for_lane`;
  12 lanes, 6 validators, quorum 2. Every lane covered by exactly `quorum` validators
  (deterministic); each validator processes only its slice via `apply_lane_round_sharded`;
  covered==12 (every lane), total_processed==12×2 (each verified by quorum), max_slice<12
  (bounded — no validator does all). THE finalized verification-scaling concept (aggregate
  scales with validator count, the uncapped regime). Ties: aevor-dag macro_dag.
- ✅ `shard_local_conflict_checking_requires_full_coverage` — `node::sharding::ShardConflictCertificate`;
  each shard certifies its own slice; `covers_all_shards` = structural coverage; a round
  MISSING any shard's cert → rejected; certs from a DIFFERENT round (wrong lane_set_commitment)
  → rejected (replay defence). Concept: sharded conflict-checking is sound only with full
  structural coverage.
- ✅ `shard_local_conflict_check_still_catches_double_spend_in_its_slice` — two lanes write
  the same object; monolithic catches it; exactly ONE shard (the owner via
  `ShardAssignment::shard_of_object`) catches it, others legitimately see nothing → caught==1.
  Concept: complete, non-redundant coverage — the owning shard catches conflicts in its slice.
- ✅ `conflict_certification_degenerates_correctly_for_monolithic` — monolithic = shard 0 of
  1 = complete coverage by itself; `certify_shard_conflicts` checks the whole round;
  `apply_lane_round_certified` works with NO peer certs; identical root to plain
  apply_lane_round; still catches a double-spend. Concept: conflict-sharding is UNIVERSAL
  code (not sharded-only) and does not break monolithic.
- ✅ `parallel_conflict_detection_matches_sequential_above_threshold` — 2 lanes × 2600 =
  5,200 objects (>4096 threshold); clean large round certifies (parallel pass finds no
  conflict); a planted cross-lane double-spend (copy lane 0's object into lane 1) → rejected.
  Concept: bucketed-by-object-hash parallel detection is exactly as complete as sequential
  (same object → same bucket). Exercises the core-parallel path gated after the measured
  single-core regression.

**Transport convergence:**
- ✅ `apply_foreign_lanes_producer_flow_converges` — the live PRODUCER flow: a validator
  produces its own lane (mutating state) then applies the others via `apply_foreign_lanes`;
  reaches the same root/balances/ordering as a fresh verifier using apply_lane_round.
  Concept: producers and verifiers converge.
- ✅ `run_round_over_real_transport_converges` — `node::network::run_round` on 3 threads
  over a shared `LocalNetwork` (same `MessageTransport` trait `TcpTransport` implements):
  each produces a lane, gossips, collects the round, applies foreign lanes → all 3 converge
  to one root. Concept: the full live round over real concurrent transport.

**Verdict (complete): all 42 e2e tests body-reviewed.** Every test genuinely drives the
real engine and encodes a **distinct** finalized concept — verified no redundancy: the
rejection tests each target a different attack vector (object double-spend, account
double-spend, tx-set replay, fork-base splice, balance forgery, producer framing), and
the sharding tests each prove a different property (state partition, work-exactly-once,
cross-shard delta, bounded-slice verification, structural coverage, owner-catches,
monolithic-degeneration, parallel-equivalence). No stubs, no mocks. The suite IS the
production contract that every crate's behaviour must tie into.

### 5.3b Per-crate body-level review (1×1) — ☑ COMPLETE, moved to `CHECKLIST_REVIEW_ARCHIVE.md`

**All 23 crates body-reviewed 1×1** (12 ungated + 11 gated), every test named, every module classified
WIRED-NOW / TO-BE-WIRED / REMOVE, every duplicate compared feature-by-feature (superset kept), scaling
alignment and index/e2e captures recorded. The full ~1,700-line audit now lives in
**`docs/review/CHECKLIST_REVIEW_ARCHIVE.md`**; all of its actionable findings are carried into §6.4 (build
items a–aa) and §9 (build phase) below, and into `00b`/`00c`.

**Headline findings (the ones that drive the build order):**
- ⚠⚠ **`aevor-tee` is a near-total island** — only `node` refs it (6: registry+evidence); consensus/execution/
  vm/move/zk/bridge/security/config/metrics/crypto all **0 refs**. ComposedExecutor executes **outside** any
  enclave, so **PoU currently attests nothing**. → §6.4z, the highest-priority build item (14-point map).
- **The interface layer is unwired end-to-end** (aevor-api surface shell, aevor-client unwired RPC, aevor-cli
  0 api/client refs) → **Subject 2**.
- **The wired core** that runs the e2e: node `engine` → aevor-dag (conflict rejection) + aevor-execution
  (ComposedExecutor par_iter) + aevor-storage (LogBackend + selective Sorted/Sparse MerkleProver) +
  aevor-consensus (engine + canonical GraduatedSlashingPolicy) + aevor-crypto (agility/BLS) + aevor-wallet.
- **Full frameworks built but unwired:** multi-validator PoU (§6.4w), the network stack (§6.4y), the execution
  orchestration framework (§6.4v), the higher storage stores (§6.4t), governance/bridge/zk/move.
- **Consolidations (superset kept):** adopt aevor-core error/traits/validator; move the Execution-DAG from
  aevor-vm into aevor-dag (§6.4u); renames `rollback`→`rejection`, `speculative`→`pre_execution`; the only
  genuinely redundant module is `aevor-execution::speculative` (metrics, overlaps aevor-metrics).

### 5.4 Benchmarks (21) — 1×1 review (run under `--bench`, `#[ignore]` by default)- ☑ `bench_full_pipeline` — produce/verify headline (PRODUCE ~11.7k, VERIFY ~830k+).
- ☑ `bench_execution_throughput` · ☑ `bench_multi_lane_round` — throughput shape.
- ☑ `bench_controlled_lane_independence` — per-lane cost flat with lane count.
- ☑ `bench_combined_pou_scaling` · ☑ `bench_sharded_verification_scaling` — PoU/sharded
  verification scaling.
- ☑ `bench_bls_finality_scaling` · ☑ `bench_finality_latency` — O(1) finality.
- ☑ `bench_pou_reexecute_vs_verify` — the ~90× verify-vs-reexecute justification.
- ☑ `bench_state_sharding_scaling` — 1/4/16 shards (23.00→7.17→4.58ms).
- ☑ `bench_sharded_conflict_checking` — 15.7× at 16 shards.
- ☑ `bench_round_constant_breakdown` · ☑ `bench_monolithic_apply_breakdown` — where the
  time goes (Merkle 89.4%).
- ☑ `bench_balance_in_root_overhead` — off-Merkle balance justification (+112–136%).
- ☑ `bench_fee_market_dynamics` · ☑ `bench_gas_and_fee_estimates` — fee-market numbers.
- ☑ `bench_execution_by_signature_scheme` · ☑ `bench_signature_wire_size` — Ed25519 vs
  ML-DSA vs Hybrid cost/size.
- ☑ `bench_sparse_merkle_scaling` · ☑ `bench_state_proof_latency` — proof-serving backend.
- ☑ `bench_full_matrix` — combined matrix.

*Verdict:* benchmarks are the source of every performance number in README/whitepaper;
all present and consistent with the figures now in the docs.

### 5.5 Security invariants (7) — 1×1 review

- ☑ `cross_lane_object_double_spend_is_rejected` · ☑ `cross_lane_same_account_settlement_is_rejected`
  · ☑ `duplicate_transaction_set_across_lanes_is_rejected` · ☑ `lane_not_forking_from_round_base_is_rejected`
  · ☑ `tampered_lane_balance_delta_is_rejected` · ☑ `lane_cannot_be_attributed_to_a_victim_validator`
  · ☑ `corruption_detection_produces_slashing_evidence`. All run individually in gate 5;
  each maps to a real attack it prevents.

### 5.6 Test-audit findings (add to work queue)

- ⚠⚠ **WIRING IS NOT UNIFORM — "tested" ≠ "wired". Discovered in `aevor-vm`: ~11 of 16
  modules are orphaned** (used nowhere outside the crate) and several duplicate the
  actually-wired crates (parallel↔aevor-dag, privacy↔subnet policy, move_runtime↔aevor-move,
  tee_integration↔aevor-tee). A passing test suite says the code is *correct in isolation*,
  not that it is *on the production path*. **Every crate review must trace call sites**
  (who imports/calls it, does it reach the node/e2e path) — not just read tests. This very
  likely recurs in other ungated crates (aevor-zk, aevor-ns, aevor-bridge, aevor-governance,
  aevor-security, aevor-metrics, aevor-api, aevor-faucet, aevor-config, aevor-move), so each
  gets a wired-vs-orphaned verdict.
- ⚠ **Stale doc found:** `aevor-execution/src/composed/mod.rs:17` claims the VM interpreter
  "is not implemented" — false (line 314 invokes it). Class of bug: comments/docs that
  contradict the code. Watch for more.
- ⚠ **The e2e suite exercises only the WIRED path.** For the platform to be "all tied
  together", every shipped crate must be reachable from e2e. Orphaned-but-kept modules need
  e2e coverage added; orphaned-and-dead modules need removal. This is the "capture all crates
  in the e2e" goal — tracked per crate in §7 and resolved in the build phase.
- ⚠ **No external-interface test.** Submission is proven at engine/socket level
  (`client_submits_*`) but not through the `aevor` CLI or `aevor-api`. Subject 2 adds a
  binary-level submit e2e.
- ◐ **Program deployment:** the VM has a `ContractRegistry` (aevor-vm `vm`) but it is
  orphaned; no node/CLI deploy path. Subject 6 wires it + adds e2e.
- ⚠ **No node-lifecycle/genesis test** (`aevor node start`). Subject 3.
- ⚠ **No validator-register/stake CLI test.** Subject 4.
- ☑ **PQ/Hybrid** covered e2e (wallet→finality) + benchmarks; wallet correctly reuses them.
- ☑ **Privacy/subnet/fee** paths covered e2e; dApp-level privacy is the same object mechanism,
  covered at the primitive layer (note: the *wired* privacy path is subnet policy, not
  aevor-vm's orphaned MixedPrivacyExecutor).

---

## 6. Immediate next actions (in order — review-first, NO code modifications yet)

1. ☑ Review + update `docs/mainnet/00_MAINNET_DOCUMENTATION_INDEX.md` (§2).
2. ☐ **Review-and-merge `docs/review/00`–`28`** — cat each in full, verify each against
   the current codebase/e2e, fold anything still-true into the canonical set / this
   checklist, flag anything stale or contradicted, then retire the redundant ones. No
   deletion until content is confirmed captured.
3. ◐ **Genuine 1×1 test review + WIRING AUDIT across ALL 23 crates** — IN PROGRESS. e2e:
   ALL 42/42 body-reviewed (§5.3). **✅ ALL 12 UNGATED CRATES DONE (12/12)** — every test 1×1, every module
   classified WIRED-NOW / TO-BE-WIRED / REMOVE, scaling alignment + index/e2e captured: ⚠ `aevor-vm` (119)
   wired core + orphaned/dup + Execution-DAG; ☑ `aevor-client` (95) 3 wired / 9 to-be-wired / 1 remove; ◐
   `aevor-zk` (72) MPC TWO modes + proof-scope; ☑ `aevor-config` (70) gas thread resolved; ◐ `aevor-security`
   (59) 1 remove; ◐ `aevor-ns` (50) DNS-scope; ◐ `aevor-governance` (50) params→config; ◐ `aevor-bridge` (46)
   chains + native-vs-OpenAccord; ◐ `aevor-move` (42) execution-model + multi-frontend; ☑ `aevor-faucet` (37)
   standalone binary; ◐ `aevor-metrics` (34) remove-DP-over-engineering; ◐ `aevor-api` (31) surface shell =
   **Subject 2 gap located**. **BIG PICTURE:** the gate hid 12 crates because most are the **internal-infra +
   interface layer that is built-and-tested but not yet wired to the node** (node has ~0 refs to zk/security/
   ns/governance/bridge/move/metrics/api; faucet+api are standalone binaries). Several have **headline claims
   scaffolded but unwired to their engines** (governance→zk, bridge→tee/zk, Move→wired-bytecode, api→client/
   node). REMOVE items: aevor-client `privacy` (onion), aevor-security `slashing` (dup), aevor-metrics
   `differential_privacy`+`privacy` (over-eng), aevor-vm `move_runtime` (dup) + orphaned VM modules. **NEXT:
   the 11 GATED crates** (aevor-core, aevor-crypto, aevor-storage, aevor-dag, aevor-execution, aevor-consensus,
   aevor-network, aevor-tee, aevor-wallet, aevor-cli, node) — these ARE largely wired (they run the e2e);
   review each 1×1 to confirm wiring + find orphaned/dup + scaling alignment. Confirm genuinely-absent
   capabilities (Oracle, Agentic, TEE-aaS service, Cross-Chain).
   **GATED crates: 11/11 DONE ✅ — FULL 1×1 BODY REVIEW OF ALL 23 CRATES COMPLETE.** ◐ core (184); ☑ crypto (90);
   ◐ storage (94); ◐ dag (99); ◐ execution (79); ◐ consensus (108); ◐ network (75); ◐ tee (144, biggest gap);
   ☑ wallet (12); ◐ cli (28); ◐ `node` (74+42e2e) — **the engine IS the wired core** (confirms the whole review),
   owns NodeServer + selective MerkleBackend + PARALLEL_CONFLICT_THRESHOLD; engine imports NO aevor_tee (PoU gap)
   + NO aevor_network (own transport); `sharding` = further horizontal scaling. **ALL 23 crates + all node e2e +
   all benchmarks body-reviewed 1×1.** Remaining review items: docs/review/00–28 merge, WHITEPAPER figure audit,
   index 1×1. Then build phase (§6.4 a–z).
4. ☐ **Resolve orphaned/duplicate modules & scaling decisions (build phase, per module).**
   From aevor-vm: (a) **Execution DAG** (`ExecutionDagTracer`) — decide wire-into-attestation
   (+ e2e `execution_dag_commitment_verifies_execution_flow`, a further verification-scaling
   path) vs remove + correct whitepaper; (b) consolidate aevor-vm's `ObjectDagAnalyzer`/scheduler
   into `aevor-dag` (remove duplicate); (c) `privacy` (vs subnet policy), `move_runtime` (vs
   aevor-move), `tee_integration` (vs aevor-tee), `ContractRegistry` (Subject 6),
   cross_contract/objects/context/memory/jit/stdlib. Each kept module → add e2e coverage.
   (d) **Add a TOTAL sweet-spot gas e2e** (~485 / ~5,650 / 24,461) through the full node path so it
   can't drift — the **intrinsic** portion (480/5645) is already asserted in aevor-core; the total
   (intrinsic+execution) is only measured by a bench. Also **reconcile/remove aevor-vm's generic
   `GasEstimator` (21k)** — the production intrinsic source is `aevor-core::economics`, not it.
   (e) **REMOVE `aevor-client::privacy`** (onion routing / anonymous hops / traffic obfuscation, 9
   tests) — unwanted scope; AEVOR does not offer onion routing (clients handle their own network
   anonymity; the node just doesn't block them).
   (f) **Proof-system scope decision (`aevor-zk`)** — commit to the proof-system set actually needed
   (Bulletproofs for range proofs is named in the whitepaper; decide on groth16/halo2/plonk/stark/
   recursive) and wire it or prune; then wire **confidential amounts** (bulletproofs) into the
   confidential-DeFi tx path.
   (g) **MPC — BUILD + wire + e2e (not just wire).** `aevor-zk::mpc` has a coordinator + protocol enum
   but the protocol impls (`SecureAggregation`/`PrivacyPreservingMpc`/`TeeEnhancedMpc`) are marker
   structs — implement the real multi-party protocols, wire `TeeEnhancedMpc` into the **TEE-as-a-Service**
   fabric, and connect to the dApps that need it: **confidential voting** (governance/DAO tally without
   revealing ballots), **collaborative analytics** (AevorData Market), **DeSci combined datasets**
   (AevorResearch), cross-org aggregation. e2e-to-add: mpc-secure-aggregation-without-revealing-inputs,
   tee-enhanced-mpc-in-fabric, confidential-voting-tally. Index: Part 11.23 (MPC patterns).
   (h) **COMMITTED: native object-level MPC as a 5th privacy level `SecretShared`.** Add
   `SecretShared` to `aevor_core::privacy::PrivacyLevel` (→ 5 levels; or an N-of-M multi-party object
   ownership) so an object's confidential state is secret-shared across parties with **no single holder**
   (strictly stronger than Confidential = single-TEE-owner). Enables **natively, without a dApp**: joint
   treasuries (balance no co-owner can see), sealed-bid auctions (bids secret-shared until reveal),
   threshold-controlled objects (N-of-M joint authorize/compute), and confidential-voting tally objects
   (`SecureAggregation` on a shared object). Hook: extend `PrivacyLevel` + object ownership in aevor-core,
   and make `aevor-zk::mpc` operate on ObjectId (not abstract bytes). Index impact: Part 2.06 (4→5 levels)
   + Part 10.15 (privacy-object-model, add SecretShared/MPC-object). e2e-to-add: secret-shared-object-
   updates-via-mpc, no-single-party-reads-value, threshold-object-authorize. (Build-phase implementation.)
   (i) **Wire the `aevor-security` defense layer + reconcile slashing.** Remove `aevor-security::slashing`
   (duplicate); make aevor-consensus `GraduatedSlashingPolicy` the one canonical slasher (with aevor-config
   `SlashingConfig` as its params). Wire threat_detection/mitigation/byzantine/network_security (DDoS/sybil/
   eclipse)/tee_integrity/cross_platform/audit/validation into node + aevor-network + aevor-tee; e2e-to-add:
   DDoS-rate-limit, sybil-resistance, eclipse-prevention, byzantine-coordinated-attack, TEE-integrity-
   inconsistency, cross-platform-5TEE-consistency. Verify aevor-security::auth vs aevor-client::auth boundary.
   (j) **Wire `aevor-ns` + decide DNS scope.** Wire registry/resolver/tee_discovery into node + aevor-api
   (name-resolution RPC); tie the registry to the object model (domain = owned object). **Scope decision:**
   commit to the full DNS-compatible layer (records/zones/resolver/cache/DNSSEC/protocol) vs trim to the
   blockchain registry + tee_discovery core. Add tests to the untested `multi_network`/`privacy` modules.
   e2e-to-add: register-and-resolve, dnssec-verify-and-reject-tampered, tee-service-discovery, multi-network-domain.
   (k) **Wire `aevor-governance`.** Wire proposals/voting/treasury/quorum/delegation into node + aevor-api
   (governance RPC + on-chain execution); **wire `parameters` changes → `aevor-config`** (governance is how
   infra params — gas schedule, consensus thresholds, TEE allocation — change); wire **confidential voting
   to the two MPC modes** (native SecretShared tally vs dApp-level SecureAggregation). Add tests to the
   untested timing/upgrades/validator_governance modules. e2e-to-add: propose-vote-execute, quorum-met/not,
   treasury-spend-reserve/reject, private-vote-via-mpc, parameter-change-applies-to-config, protocol-upgrade.
   Keep this (infrastructure governance) distinct from the AevorTreasury/DAO dApp (app-layer).
   (l) **Wire `aevor-bridge` + make its TEE/ZK claims real.** Wire bridge→node/aevor-api (lock/mint records);
   **wire TEE-secured ops → aevor-tee** and **`ZkCrossChainProof` → aevor-zk** (the guarantees that make it
   "exceed multi-sig" must be real). **Chain-scope decision:** commit to the mainnet chain set (EVM, Bitcoin/
   UTXO, Move) or stage them. Keep BOTH native-bridge and OpenAccord (pros/cons split captured §5.3b). e2e-to-add:
   lock-and-mint-wrapped, burn-and-unlock, cross-chain-state-verify (EVM/Bitcoin/Move), relayer-consensus,
   ZK-cross-chain-proof, TEE-secured-transfer. Distinguish from the Cross-Chain TEE Access Layer (separate).
   (m) **EXECUTION-MODEL / LANGUAGE-TARGET DECISION (architectural — resolved direction).** The native
   bytecode was the e2e execution target; Move was the original language but is NOT mandatory. **Hard
   constraint: determinism across TEE platforms** (byte-identical results on SGX/SEV/TDX — e2e
   `two_independent_nodes_converge` + aevor-security cross_platform). This **disqualifies native Rust /
   compiled binary as the on-chain target** (non-deterministic across arch/compiler, unsandboxed,
   unmeterable) — Rust can be a *source* language, not the executed artifact. Real choice = a bytecode VM
   (custom bytecode / Move-VM / WASM / BPF). **RESOLVED DIRECTION: bytecode is the canonical consensus ISA;
   languages are frontends that compile to it.** Keep the custom bytecode as canonical because for a TEE
   chain it wins on: small TCB in the enclave, determinism by construction, TEE primitives baked in
   (TeeEnter/TeeAttest), precise per-opcode gas (the sweet-spot model), and cross-platform portability (one
   interpreter everywhere) — and it is already what the e2e exercises. **Compile MULTIPLE languages to it:**
   Move (aevor-move, resource model + ecosystem) AND optionally a Rust eDSL / others — the "clean instruction
   set" is the *target*, so multiple *sources* work ("both Move and bytecode", plus room to add languages).
   Speed is not a blocker: verifiers don't re-execute (PoU), throughput = micro-DAG parallelism + verification
   scaling, and `jit` can JIT hot bytecode in the TEE. **Sub-decision to evaluate:** custom bytecode (smaller
   TCB, tighter TEE control) vs WASM (bigger ecosystem) as canonical — lean custom bytecode, WASM possibly as
   another frontend. **Two build tasks regardless:** (i) design the 18-instr e2e-minimal ISA into a real
   contract ISA; (ii) **remove `aevor-vm::move_runtime`** (duplicate). Concretely for §6.4-earlier: make
   `aevor-move`'s compiler target aevor-vm's canonical codec (Option A). e2e-to-add: compile-move-and-execute-
   on-vm, (later) compile-rust-edsl-and-execute, move-privacy-annotation-enforced (incl. 5th SecretShared).
   **MULTI-FRONTEND STRATEGY (finalize all languages → one bytecode).** Architecture = LLVM-style: **many
   language frontends → one shared AEVOR IR → canonical bytecode**. The IR (and the bytecode) encode/enforce
   the object model, the **5 privacy levels** (incl. SecretShared), **TEE primitives** (TeeEnter/TeeAttest),
   gas metering, and **determinism + cross-TEE-platform portability** — so no frontend can break consensus;
   each frontend just parses + type-checks + lowers to IR. **Frontends to support (all → IR → bytecode):**
   (1) **Move** (aevor-move — resource model, Aptos/Sui ecosystem); (2) **Rust eDSL** (ink!/anchor-style
   native Rust contracts — largest systems-dev base, memory-safe); (3) **WASM path** — a deterministic-WASM
   → bytecode transpiler that opens the ENTIRE WASM ecosystem: **Rust, C/C++, AssemblyScript (TS-like),
   Go/TinyGo, Zig**, etc. all compile to WASM → IR → bytecode; (4) **Solidity/EVM** — EVM-compatibility for
   the largest smart-contract dev base (ties to the EVM bridge) — either Solidity → IR → bytecode or an
   EVM-bytecode compatibility layer (note: EVM's account model must map onto AEVOR's object+privacy model —
   larger effort); (5) **AEVOR-native high-level language** (optional) — purpose-built around objects /
   privacy levels / TEE for the best DX of AEVOR-specific features (e.g. declaring SecretShared objects,
   TEE-service calls). **Requirements per frontend:** deterministic lowering; must express objects + 5
   privacy levels + TEE calls + metered gas; conformance = equivalent programs in any language produce
   equivalent bytecode behaviour. **Priority (testnet/devnet-first):** Move + Rust eDSL + WASM core three
   first; Solidity/EVM-compat + AEVOR-native language follow (still captured as committed). **e2e-to-add:**
   per-frontend compile-and-execute (compile-{move,rust,wasm,solidity}-and-execute-on-vm → identical results
   for equivalent programs) + a cross-language conformance suite. **Index:** a **Languages & Compiler**
   doc set (Part 3) — the IR, each frontend, the shared bytecode target, and how each expresses the object/
   privacy/TEE model.
   (n) **Bridge chain coverage — COMMITTED chain set.** Today `aevor-bridge` has real adapters only for
   **EVM/Ethereum** (evm), **UTXO/Bitcoin** (utxo), **Move/Aptos-Sui** (move_chain); **Solana** appears
   only as a config *string* in a test — **no Sealevel/account-proof/ed25519 adapter**. **Add native
   adapters for: Solana (Sealevel accounts + ed25519 + state proofs), Cosmos/IBC (Tendermint light client +
   IBC), Polkadot/Substrate (GRANDPA/parachain proofs), NEAR (light client)** — plus keep EVM/Bitcoin/Move.
   Each chain = its own verification module + light-client/proof logic + e2e (cross-chain-state-verify-{solana,
   cosmos,polkadot,near,evm,bitcoin,move}). OpenAccord (chain-agnostic) covers anything without a native adapter.
   (o) **Wire `aevor-faucet` (standalone binary) to the node HTTP API (with Subject 2).** The faucet server
   funds addresses via the node's HTTP submission interface (aevor-api/NodeServer) — bring it online when
   Subject 2 lands. It is correctly mainnet-gated (testnet/devnet only) — **priority for the testnet/devnet
   launch**. Add tests to untested metrics/validator_coordination. e2e-to-add: faucet-dispenses-on-testnet,
   faucet-rejects-mainnet, pow-challenge-verify, cooldown-blocks-repeat, rate-limit-over-threshold.
   (p) **Wire `aevor-metrics` + REMOVE the over-engineered privacy.** **Delete `differential_privacy` +
   `privacy` (DP) modules** — user privacy is object-level (upstream); metrics never see private object content,
   so DP noise on validator/consensus metrics protects a non-problem and harms operability; the metrics-privacy
   guarantee is a collection-scope constraint (never collect user tx/object content — already true), not a
   mechanism. Wire the collector into the node + aevor-api (metrics endpoint); the **`performance` module is the
   observability for the e2e-established scaling** (TPS/parallelism/gas throughput) — correlate it with the
   benchmarks. Add tests to the KEPT untested modules (performance/consensus/network/tee). Clarify the `anomaly`
   vs aevor-security threat_detection boundary. e2e-to-add: metrics-collected-from-node,
   performance-tps-correlates-with-bench, anomaly-detected. (Metrics/Observability index doc — drop the DP framing.)
   (q) **SUBJECT 2 (headline interface work): wire `aevor-api` → `aevor-client` → node.** The API surface shell
   (REST/GraphQL/gRPC/WS + middleware + rate limiting + auth + routing) exists but depends only on aevor-core —
   wire it to aevor-client's `Client` (over TcpNodeConnection) → NodeServer/engine so endpoints actually submit
   txs + query state. aevor-api is a standalone binary (main.rs) = the RPC/API server. Add tests to untested
   auth/graphql/versioning/privacy_responses; **verify `privacy_responses` vs node-level privacy** (don't
   double-enforce). e2e-to-add: api-submit-transaction, api-query-object, api-websocket-subscribe, api-rate-limit,
   api-auth, api-multi-network-routing, api-privacy-response-respects-object-level. This crate IS the Part 4
   (RPC/API) index doc set, co-created with the wiring. Also brings the faucet online (faucet→api→node).
   (r) **Consolidate the foundation (`aevor-core` abstractions) — COMPARED feature-by-feature; these are the
   richer SUPERSET/abstraction → ADOPT, don't delete (correcting the earlier "orphan to remove" framing):**
   • **`error`** — core is a **domain-structured taxonomy** (Consensus/Crypto/Execution/Network/Privacy/Storage/
   Tee/Validation/Economic errors) **+ `is_transient()` (retry classification) + `is_security_violation()`**,
   capabilities per-crate thiserror errors LACK → **adopt `aevor_core::error` workspace-wide** (gains the
   classification); keep any per-crate variant not covered.
   • **`traits`** — NOT a conflict duplicate; it is the **14-trait abstract interface layer** (Verifiable,
   TeeCompatible, BlockchainObject, Parallelizable, PrivacyAware, Committable, Executable, Metered, Serializable,
   StateAccessible, NetworkPropagatable, CrossPlatformConsistent, MathematicallyVerifiable) that concrete impls
   don't implement → **adopt** (make impls implement them, incl. aevor-dag's ReadWriteSet ⇒ Parallelizable) for
   polymorphism/extensibility; no runtime capability lost.
   • **`validator`** — **complementary, not a pure duplicate**: core = rich data model (ValidatorRole,
   ValidatorStatus, ValidatorInfo, ValidatorCapabilities.can_provide(TeeServiceType)/meets_security_level,
   ValidatorPerformance.tee_success_rate/participation_rate/meets_minimum_standards, ValidatorCommitment);
   aevor-consensus::validator_set (0 refs to core::validator) = set operations (ValidatorRotation,
   ValidatorSetUpdate, WeightedValidatorSelection.select). → **make consensus USE core::validator::ValidatorInfo**
   + keep its set ops = UNION (both the rich model AND the set operations).
   **Then the conflict/parallel engine:** aevor-dag `dependency` is the wired concrete engine (ReadWriteSet,
   ConflictDetector, DependencyAnalyzer, parallel_execution_levels); implement core::traits::Parallelizable on
   it; **move aevor-vm `parallel`'s Execution-DAG (which aevor-dag lacks) into the canonical engine** before
   deleting the aevor-vm duplicate; reconcile core `block::MicroDagEntry` / `execution::ParallelPlan` /
   `coordination::ParallelCoordination` as primitives that compose with the engine. Confirm **aevor-core
   `privacy::MixedPrivacy` canonical** (aevor-vm dup). **Add the 5th `SecretShared` PrivacyLevel here.**
   **METHOD for every consolidation below: compare the duplicates feature-by-feature and merge the SUPERSET
   into the canonical impl before deleting the other — keep every capability either side has.** Known
   asymmetries to preserve: aevor-vm `parallel` has the **Execution DAG** (aevor-dag lacks it → move it to
   the canonical engine, don't lose it); aevor-core `traits` has the conflict *abstraction* (make aevor-dag
   implement it); aevor-core `validator` vs aevor-consensus `validator_set`, aevor-security `slashing` vs
   aevor-consensus `GraduatedSlashingPolicy` vs aevor-config `SlashingConfig`, aevor-vm `privacy` vs
   aevor-core `MixedPrivacy` vs subnet policy, aevor-vm `move_runtime` vs aevor-move, aevor-metrics `anomaly`
   vs aevor-security `threat_detection`, aevor-api `auth` vs aevor-client `auth` — for each, diff capabilities
   first, keep the union.
   (s) **`aevor-crypto` overlaps — compare-and-merge (keep superset), fix stale doc.** Diff + consolidate:
   **Merkle** (RESOLVED in aevor-storage §5.3b — it is **layered + SELECTIVE, not a dup**: core types /
   crypto tree impls / storage Sorted MerkleProver / node selective Sorted-vs-Sparse dispatch; PRESERVE the
   selective sparse-Merkle scaling design; only cleanup = storage re-exports crypto cleanly, no capability drop), **Pedersen** (crypto::commitment vs
   crypto::proofs::pedersen vs aevor-zk::commitments — union), **proof systems** (core::crypto metadata vs
   crypto::proofs verify vs aevor-zk impl — zk canonical, keep unique metadata/verify), **attestation/TEE**
   (crypto::attestation + tee/nitro vs aevor-tee — merge Nitro + crypto-attestation into canonical aevor-tee).
   Fix lib.rs "200,000+ TPS" stale claim. Keep bls (O(1) finality) + agility (schemes) + account quantum-safe
   migration as-is (wired).
   (t) **Wire `aevor-storage` higher-level stores + PRESERVE the selective Merkle.** Core is wired (LogBackend
   durable persistence + MerkleProver Sorted state commitment — the e2e durability/Merkle). Wire the higher
   stores into the node state layer: `versioned` (optimistic-lock, **rejection-not-retry — matches the conflict
   architecture**), `objects`, `blocks`, `transactions`, `validators`, `encrypted` (Private/Confidential state),
   `indexing` (owner/type/privacy — for API queries), `snapshots` (fast sync), `pruning` (state growth), `cache`
   (reads). **KEEP the selective `Sorted`(default)-vs-`Sparse` Merkle dispatch — sparse used only where the
   large/sparse keyspace maximizes throughput (a deliberate scaling choice), do NOT collapse to one Merkle.**
   e2e-to-add: object-store-persistence, versioned-conflict-rejection, sparse-vs-sorted-merkle-selective,
   snapshot-fast-sync, pruning-state-growth, indexing-query, encrypted-store-for-confidential. Index: Part 10.
   (u) **`aevor-dag` — move the Execution-DAG in + rename speculative + adopt Parallelizable.** aevor-dag is
   the wired dual-DAG engine (micro + macro + lanes + ordering + frontier + unbounded metrics). **Move
   `aevor-vm::parallel::ExecutionDagTracer` (attested causal invocation chain + commitment — the whitepaper
   Double-DAG 2nd half, verification of execution flow) INTO aevor-dag** so it owns micro+macro+Execution DAGs;
   then delete the aevor-vm duplicate half (compare-superset: keep the Execution-DAG capability). **Rename
   `speculative` → `pre_execution`** (it enforces the no-speculation rule; the name misleads). **Implement
   `aevor_core::traits::Parallelizable` on ReadWriteSet.** Tidy the internal conflict representation (dependency/
   conflict/micro_dag use one consistently). e2e-to-add: execution-dag-attestation, fork-resolution-determinism
   (multi-lane + rejection + corruption already covered). Index: the **Dual-DAG (→ Triple-DAG)** headline doc.
   (v) **`aevor-execution` — wire the full framework + rename + build the stub.** `ComposedExecutor` is the wired
   e2e executor. **Wire the full orchestration framework's real capabilities** (keep the superset): `multi_tee`
   (distributed execution + cross-platform consistency), `privacy_boundaries` (mixed-privacy execution across the
   5 levels), `scheduler` (resource-aware lane scheduling + priority — further scaling), `pipeline` (7-stage),
   `aggregation` (fuller), `lifecycle` (contract lifecycle + **upgrades**, Subject 6), `cross_contract` (cross-
   contract calls → the Execution-DAG). **Rename `rollback`→`rejection`** (WIRED via composed — enforces no-rollback;
   name misleads). **`speculative` (execution) is REDUNDANT** (composed doesn't use it; overlaps aevor-metrics) →
   fold its rejection-rate metric into aevor-metrics or delete. **Rename `aevor-dag::speculative`→`pre_execution`**
   (composed uses it for the accept/reject decision). **Build the `context_factory` stub** (execution-context
   creation returns None/error). Dedupe `metrics` vs aevor-metrics (execution EMITS → aevor-metrics COLLECTS).
   Decision: evolve ComposedExecutor into/with the full pipeline vs keep composed + wire modules — keep capabilities
   either way. e2e-to-add: multi-tee-distributed-consistency, privacy-boundary-enforcement, cross-contract-call,
   resource-aware-scheduling, contract-upgrade. Index: Part 3/10 Execution Pipeline.
   (w) **`aevor-consensus` — wire the multi-validator PoU + resolve overlaps.** `engine` + `slashing` wired
   (single-node e2e). **`slashing` is the CANONICAL slasher → remove aevor-security::slashing (dup), keep
   aevor-config SlashingConfig as params.** **`security_levels` holds the SecurityLevelAccelerator (Minimal→Full +
   escalation + topology) → keep** (core provides the enum). Wire the full multi-validator PoU (attestation
   verification, finality gadget, timing/clock, checkpoint + long-range protection, byzantine detection/isolation,
   validator rotation/selection, consensus economics) — **needs a multi-validator testnet/devnet**. Resolve overlaps
   (compare-merge, keep union): **frontier 3-way** (core::state=type / dag=advancement / consensus=proof →
   consolidate dag+consensus into one frontier engine), **attestation** (crypto/tee/consensus layered — no re-impl),
   **byzantine** (consensus-participation vs aevor-security pattern — complementary), **validator_set** (use
   core::validator rich model + these set ops), **economics** (config/core/consensus layered). e2e-to-add
   (multi-validator): multi-validator-attestation-finality, security-level-escalation, validator-rotation,
   byzantine-isolation, checkpoint-long-range, BLS-finality-aggregation. Index: **Part 2 PoU consensus** headline doc.
   (x) **Parallel-threshold benchmark tuning + e2e scaling verification (confirm with benchmarks later).**
   The conflict-detection **sequential→parallel crossover is a hardcoded threshold (~4096 objects)**; the e2e
   (`parallel_conflict_detection_matches_sequential_above_threshold`) proves **correctness** (the parallel
   bucketed pass ≡ sequential), but the **optimal crossover is hardware-dependent** (parallel setup/bucketing
   cost vs sequential scan; depends on core count/cache) and **cannot be measured at nproc=1** (this env). →
   **Build phase: benchmark the crossover on real multi-core hardware and tune the threshold** (or make it
   adaptive/config-driven); add a benchmark that shows the parallel pass actually beats sequential above the
   tuned point, and keep the equivalence e2e. Also revisit other hardcoded scaling constants (lane counts,
   batch sizes, cache sizes) as benchmark-tunable. Note in the benchmark suite (§5.4) that all current benches
   run DEBUG at nproc=1 — real scaling numbers require a multi-core release-build run.
   (y) **`aevor-network` — wire the full network stack + resolve overlaps.** `gossip` (real TCP) is partially
   wired; the node uses its own `NodeServer` TCP for RPC. **Wire the full stack** into the node network layer:
   `transport` (**make PLUGGABLE — keep the light TCP for loopback/local/dev/fallback + TLS/QUIC for production +
   RDMA where available; benchmark which wins per path**), `routing`
   (topology-aware, 90–95% bandwidth), `rdma` (zero-copy high-throughput), **`geographic` — DECISION: replace
   claimed-location routing with passive-RTT peer scoring + diversity constraints (RTT is free/recycled + a
   trustworthy lower bound; closest-only worsens eclipse / first-connection-stealing), and MEASURE the throughput/
   finality benefit — DROP `geographic` if negligible**, `discovery` (bootstrap + anonymous DHT), `propagation` (fanout/TTL), `bandwidth` (rate-limit/shaping),
   `availability` (**erasure-coded data availability, Reed-Solomon/GF256**), `topology` (peer scoring). **Resolve
   the DDoS/sybil/eclipse overlap:** aevor-network::bandwidth (rate-limit primitive) + aevor-security::network_security
   (detection) → wire together, keep both. **Decide `privacy` scope** (network-metadata obfuscation/timing jitter —
   need vs performance; distinct from object privacy; possibly over-scope like onion routing). Dedupe `metrics` vs
   aevor-metrics::network. Test `protocol`. e2e-to-add: rdma-zero-copy, topology/geographic-routing, erasure-coded-
   availability-recovery, peer-discovery (gossip-propagation partly exists). Index: **Part 8 networking**.
   (z) ⭐ **`aevor-tee` — wire the real TEE engine to the PoU (highest-priority build item). See the FULL
   14-point INTERCONNECTION MAP in §5.3b (aevor-tee findings) — verify each is executed.** The real 5-platform
   TEE engine + TEE-aaS is built + tested (144 tests) but a near-total ISLAND (only node refs it; consensus/
   execution/vm/move/zk/bridge/security/config/metrics/crypto all 0 refs). **THE CORE PoU FLOW (deepest gap):
   `aevor-execution` must execute the VM bytecode INSIDE `aevor-tee::runtime` (deterministic enclave) and PRODUCE
   an execution attestation → `aevor-tee::attestation` (5-platform verify) → `aevor-consensus` verifies it →
   finality.** Today ComposedExecutor runs `AevorVm` OUTSIDE any TEE (0 refs) and consensus uses its own
   attestation types — so "Proof of Uncorruption" currently attests nothing. Wiring this end-to-end is what makes
   PoU real. Then the rest of the map: config→tee (TeeConfig), security↔tee (integrity/cross-platform), move→tee
   (tee_extensions), zk→tee (TeeEnhancedMpc), bridge→tee, crypto↔tee (attestation/acceleration, keep superset),
   metrics→tee, TEE-aaS `service`→node/api, remove aevor-vm::tee_integration (dup). **TEE access is a BYTECODE-level
   primitive (§6.4m) routed by execution to aevor-tee — Move `tee_extensions` / zk MPC are frontend/host surfaces that
   lower to it, NOT language-specific tee calls.** e2e-to-add (CRITICAL):
   in-enclave-execution-produces-attestation, consensus-verifies-real-tee-attestation-per-platform (all 5),
   multi-tee-consistency-majority, tee-service-allocation-QoS-failover, tee-runtime-deterministic-execution,
   anti-snooping, registry-fails-closed. Index: **Part 3/9 TEE** headline (the PoU foundation).
   (aa) **`node` — wire the integration gaps + sharded mode.** The engine is the wired core (dag+execution+
   consensus+storage+crypto+core). **At the integration point, wire the two missing edges:** `aevor_tee` (the
   engine imports none — execution→tee::runtime in-enclave + attestation→consensus, per §6.4z) and `aevor_network`
   (the engine uses its own NodeServer/transport — make it the pluggable-transport option + wire the full stack per
   §6.4y). **Wire sharded mode** (`sharding` is monolithic today — deterministic object→shard + cross-shard
   coordination already built) as horizontal scaling beyond intra-block parallelism; benchmark cross-shard cost.
   Keep the selective MerkleBackend + tune PARALLEL_CONFLICT_THRESHOLD (§6.4x). e2e-to-add: sharded-mode-cross-shard,
   light-node-checkpoint-sync, subnet-fee-models, multi-node-consensus. Index: **Part 10/11 node operations**.
5. ☐ **Index-doc gaps found during review (add to index + revisit in the index 1×1 pass):**
   (a) **Execution Composition** doc — `node → aevor-execution::ComposedExecutor → aevor-vm`;
   (b) **crate-boundary / wiring map** doc — who owns which capability, wired vs standalone
   (parallel↔aevor-dag, privacy↔subnet, move_runtime↔aevor-move overlaps);
   (c) **Double DAG** doc — Object DAG (= aevor-dag, wired) + Execution DAG (= aevor-vm
   `ExecutionDagTracer`, unwired) and the wiring decision;
   (d) **Gas/tokenomics correlation** doc — VM execution gas + intrinsic gas → the sweet-spot
   numbers, and which crate owns intrinsic gas. Fix stale comment composed/mod.rs:17.
   (e) **Interface primitives → RPC/API map** — how `aevor-client`'s query/subscription/auth/
   connection/multi_network/light_client primitives become index Part 4 (RPC/API) + Part 3 (SDK),
   co-created with Subject 2.
   (f) **Object-level MPC in the index — BOTH modes.** Part 11.23 must document **both** the dApp-level
   MPC-orchestrator pattern AND **native** object-level MPC (`SecretShared`), plus the **selection
   criteria** (pros/cons, like native-bridge vs OpenAccord). Add a new **Part 11.x for object-level-MPC
   dApps** (Sealed-bid Auction, Joint/Threshold Treasury, Confidential Payroll, Dark-Pool/OTC, Private
   Prediction, Threshold Custody), and add the **5th privacy level** to Part 2.06 (4→5), Part 3.08, Part
   10.15. Update the confidential dApps to note their mode (native and/or dApp-level).
   (g) **Security Operations doc set (Part 9)** — threat detection, attack mitigation, network defense   (DDoS/sybil/eclipse), TEE integrity, cross-platform (5-TEE) consistency, security audit trail (from
   `aevor-security`) — likely missing from the index; add it. Note the SecurityLevel progression (Minimal→
   Full) is aevor-consensus, documented separately under Part 2/security-model.
   (h) **Languages & Compiler doc set (Part 3)** — the multi-frontend strategy: the shared **AEVOR IR**, the
   canonical **bytecode** target, and each **frontend** (Move, Rust eDSL, WASM path [Rust/C/C++/AssemblyScript/
   TinyGo/Zig], Solidity/EVM-compat, optional AEVOR-native language) with how each expresses the object model,
   the 5 privacy levels (incl. SecretShared), TEE calls, and gas. Include the cross-language conformance model.
6. ☐ Review-and-merge `docs/review/00`–`28` (cat each in full).
7. ☐ WHITEPAPER deep-chapter figure audit.
8. — Only after 3–7 all ☑: build phase (Subject 2 first).
4. ☐ WHITEPAPER deep-chapter figure audit (§2).
5. — Only after 1–4 are all ☑: begin code modifications, starting with **Subject 2**.

---

## 7. Unified capability tracking — code / e2e / doc

Every capability is a **triple**: does the code exist and wire in? is there an e2e
test on the finalized path? is there a doc? An item is done only when all three are ☑.
Code-exists status below is from a crate/module probe; e2e/doc from §5 and §2. Items
marked ❓ need the body-level review to confirm depth. This is the master
cross-reference between the codebase, the test suite, and the index docs.

**Core engine (built; e2e-gated; docs partial):**
| capability | code | e2e | doc |
|---|---|---|---|
| Consensus (PoU) | ☑ aevor-consensus | ☑ | ◐ (WP, 29) |
| Native VM execution | ☑ aevor-vm core (⚠ ungated) | ☑ (via e2e) | ◐ | interpreter/bytecode/gas WIRED via ComposedExecutor |
| Micro/macro-DAG scaling (Object DAG) | ☑ aevor-dag (the wired engine) | ☑ | ◐ | aevor-vm's `parallel` Object-DAG is a naive duplicate |
| Execution DAG (flow-proof) | ⚠ aevor-vm `ExecutionDagTracer` only, UNWIRED | ☐ | ☐ | whitepaper claims it; decide wire-vs-remove (build) |
| Move integration | ◐ aevor-move (real Move layer, off-path, own opaque bytecode) | ☐ | ◐ | to-be-wired; **bytecode-alignment decision** (Move→aevor-vm codec vs own VM); remove move_runtime dup |
| "Move-first" execution | ⚠ wired VM runs a CUSTOM bytecode (not Move); Move disconnected | — | ◐ | reconcile whitepaper claim (§6.4m) |
| Settlement & economics | ☑ | ☑ | ◐ (Tokenomics) |
| Multi-lane / double-spend | ☑ | ☑ | ◐ |
| State sharding | ☑ | ☑ | ◐ (26) |
| Cross-round pipelining | ☑ | ☑ | ◐ (26) |
| Network wire / transport | ☑ aevor-network | ☑ | ◐ (24) |
| TEE attestation (5 platforms) | ☑ aevor-tee | ☑ (144) | ☑ (25,27) |
| Fee market / congestion | ☑ aevor-config | ☑ | ☑ (Tokenomics,20) |
| Subnets (perm/fee/privacy) | ☑ | ☑ | ◐ (18,19) |
| Range proofs / ZK (confidential amounts) | ◐ aevor-zk (built, ENTIRELY unwired; node 0 refs) | ☐ | ◐ (WP claims it) | to-be-wired w/ confidential DeFi |
| MPC (multi-party) — TWO modes | ◐ dApp-level (aevor-zk `mpc`, thin) + native object-level (`SecretShared`, to-build) | ☐ | ☐ | **keep BOTH** (like bridge-native vs OpenAccord); build real protocol + wire + e2e each; TeeEnhancedMpc = MPC in TEE-aaS |
| Proof-system scope | ⚠ 6 systems (bulletproofs/groth16/halo2/plonk/stark/recursive) | — | — | commit-or-prune decision (build) |
| Security layer | ☑ aevor-security (⚠ ungated) | ❓ verify | ☐ |
| BLS finality (O(1)) | ☑ | ☑ (bench) | ◐ (2.10) |
| Metrics | ☑ aevor-metrics (⚠ ungated) | ❓ verify | ☐ |

**Wallet & keys:** code ☑ (aevor-wallet, 3 schemes) · e2e ☑ · doc ☑ (32). **Done.**

**Interface & node ops (the co-creation targets — build phase):**
| capability | code | e2e | doc | subject |
|---|---|---|---|---|
| CLI `keys` | ☑ | ☑ | ☑ | done |
| CLI other groups (node/validator/network/gov/tee/config/status) | ⚠ stubs | ☐ | ☐ | 2–4 |
| External tx submission (client lib) | ☑ aevor-client `Client`+`EngineConnection`+`NodeServer` TCP | ☑ e2e (in-proc + real socket) | ☐ | done at lib layer |
| Expose submission via `aevor` CLI binary + `aevor-api` (REST/GraphQL/gRPC) | ⚠ CLI stubs / API shells; aevor-cli depends on aevor-client but doesn't call it | ☐ | ☐ | 2 |
| Client primitives for CLI/API (query, subscription, auth, connection, multi_network, light_client, tx-poll) | ☑ aevor-client (built, unwired by design) | ☐ | ☐ | 2 (compose + e2e each) |
| Client-side network privacy (onion/anon-hops/obfuscation) | ⚠ aevor-client `privacy` — REMOVE (unwanted scope) | — | — | delete in build phase |
| API server (aevor-api 31, ⚠ ungated) | ❓ verify what it serves vs NodeServer | ⚠ NodeServer path is the tested one | ☐ | 2 |
| Node lifecycle / genesis | ☐ | ☐ | ☐ | 3 |
| Validator register/stake | ❓ aevor-governance? | ☐ | ☐ | 4 |
| Devnet/testnet/beta-mainnet | ☐ | ☐ | ☐ | 5 |
| Program deployment/invocation | ◐ VM registry deploy/lookup exists (aevor-vm `vm`); node/CLI wiring absent | ☐ | ☐ | 6 |
| SDK (5 languages) | ❓ aevor-client base? | ☐ | ☐ | 7 |
| Faucet | ☑ aevor-faucet (⚠ ungated) | ❓ verify | ☐ | 1/7 |

**Internal infrastructure (verify depth, then co-create missing parts + e2e + doc):**
| capability | code | notes |
|---|---|---|
| Aevor-NS core DNS | ☑ aevor-ns (⚠ ungated) | verify record types, DNSSEC, wiring |
| Native Bridge | ◐ aevor-bridge (built, off-path; TEE/ZK claims scaffolded-unwired) | ☐ | ◐ | to-be-wired; wire TEE+ZK; chain-scope; keep both w/ OpenAccord |
| Cross-chain interop path choice | native-bridge vs OpenAccord (both kept) | — | — | pros/cons split captured §5.3b |
| Governance | ☑ aevor-governance (⚠ ungated) | verify proposal/vote/stake wiring |
| Security Level Accelerator | ☑ (exec context) | verify all 4 levels wired to confirmation |
| TEE-as-a-Service service modules (Compute/Edge/Index/Deploy/Storage as *services*) | ⚠ only consensus compute backend found | service layer likely NOT built — confirm, then build |
| Oracle Network | ✗ absent | build + e2e + doc |
| Agentic Transaction Layer | ✗ absent | build + e2e + doc |
| Cross-Chain TEE Access Layer | ❓ verify | likely absent — confirm |
| MPC | ◐ primitive in aevor-core/crypto | verify depth vs the MPC dApp needs |

**dApp suite (§4):** all code ☐ / e2e ☐ / doc ☐ — entire build phase (Subjects 6–7+),
each app co-created with its e2e and doc.

**External protocols:** OpenAccord ☐ / SparkPool ☐ — deployed, not core; co-created
with docs 11.10–11.11.

---

## 8. The standing prompt (paste at the top of every turn)

> **AEVOR working rules — review-first, co-create, nothing dropped.**
>
> We are in a **full thorough review phase**. No code modifications until the review is
> completely marked off in `CHECKLIST.md`. Order: (1) finish reviewing/merging
> `docs/review/00`–`28` (cat each in full, verify against the real code, fold true
> content into the canonical set, flag stale, retire redundancies); (2) genuine **1×1
> test review + WIRING AUDIT** — read every test body across **all 23 crates** (not just
> confirm it passes: what it asserts, ties into which finalized scaling path, redundancy)
> **AND trace call sites for every crate/module** — who imports and calls it, does it reach
> the node/e2e production path. Classify each module as exactly one of three: **WIRED-NOW** (on
> the e2e path), **TO-BE-WIRED** (finalized but not yet connected — will be wired in its subject
> like everything else; there is NO "unwired by design"), or **REMOVE** (a genuine duplicate of a
> wired crate, or unwanted scope). "Tested" ≠ "wired". Verify each module needed-vs-dead on its
> merits — never soften a REMOVE into a "capability" (aevor-vm `parallel` Object-DAG duplicates
> aevor-dag → REMOVE; aevor-client `privacy` onion-routing is unwanted scope → REMOVE; but
> aevor-client query/auth/subscription are TO-BE-WIRED). **Before any REMOVE/consolidation of a DUPLICATE,
> compare the two implementations feature-by-feature and MERGE THE SUPERSET into the canonical one — never
> drop a capability that one has and the other lacks.** (e.g. if aevor-vm `parallel` has an Execution-DAG
> that aevor-dag lacks, that capability moves to the canonical engine before the duplicate is deleted.)
> Capture the classification per module;
> (3) review every index doc item 1×1 to identify missing
> functionality AND missing docs (e.g. execution-composition + crate-wiring-map docs), adding
> them to the index and the checklist; (4) whitepaper deep-chapter figure audit. Capture
> everything in `CHECKLIST.md` §5/§6/§7 as you go.
>
> **Then, and only then**, the build phase: for each subject (2 → 7) create the
> **functionality + its e2e tests + its doc together** (like the wallet: code, e2e,
> doc 32), landing in the finalized codebase. Extend `test_aevor.sh` gate 3 to run
> **all 23 crates** and add a new e2e gate per subject. **Nothing is blocked or
> dropped — every capability is built.**
>
> **Rules that always hold:** check-never-assume (a capability counts only when its
> behaviour is read or exercised — I already erred twice by assuming: "not Move" was
> wrong (`aevor-move` exists), and "940 tests / interface entirely stubs" undercounted
> (23 crates, ~1,692 tests; `aevor-client`/`aevor-api` have real code)). Verify e2e
> against the real binary. Connect to what already exists (in e2e/benchmarks = finalized
> at that layer — wire in, don't rebuild; no redundancy). Measure before claiming
> performance; re-measure after hot-path changes. Object-level privacy is uniform
> across all objects (tx payloads AND dApp state). Consolidate, don't branch — work the
> checklist, don't spawn files; new review docs via one script, narrative docs
> (README/WHITEPAPER/Tokenomics) edited inline and reconciled per subject. "Finalized"
> means nothing material is missing. Every checkpoint → one zip (excl. `target/`,
> `.git/`) + SHA-256 of archive and source + `CHECKSUMS.txt` + updated `CHANGELOG.md` +
> sync docs into `docs/review/` + present via present_files, and **update `CHECKLIST.md`
> and `CHANGELOG.md` every turn.**


☑ Index 1×1 pass DONE (docs/mainnet/00b_INDEX_1x1_E2E_COVERAGE.md). WHITEPAPER.md + README.md rewritten.


☑ **Index 1×1 ITEM-BY-ITEM audit DONE** (docs/mainnet/00c_INDEX_1x1_ITEM_AUDIT.md — all ~230 entries reviewed individually: verdict KEEP/MODIFY/REMOVE + feature-area assignment FA1–FA13 + why, per item; 11 MODIFY, 0 REMOVE, 9 ADD → ~239 docs). Corrections + additions applied to 00_INDEX. Companion e2e outlines in 00b. Source .rs unchanged.


---

## §9 BUILD PHASE (review closed) — code + e2e + doc created together

Review is **complete**: all 23 crates body-reviewed 1×1, node e2e + benchmarks reviewed, index 1×1 pass done
(`00b` feature-area e2e map + `00c` per-item audit), WHITEPAPER.md + README.md rewritten. The docs/review/00–28
merge and whitepaper figure audit are **dropped as unnecessary** (superseded by the new whitepaper).

**Method:** for each subject (2→7) and each §6.4 item (a–aa), create together — (1) production-ready functionality,
(2) its e2e tests from the `00b` outlines (capability **and** security/negative), (3) its guide doc in
`docs/guides/partNN-*/`. Each flips ☐ in both the index and here.

### Completed build items
- ☑ **ADD-9 — Gate extended to ALL 23 crates.** `test_aevor.sh` gate 3 ran only 11 crates, hiding ~700 tests
  across the 12 ungated crates. Now runs all 22 aevor crates + node. **Verified:** aevor-vm 119, aevor-client 95,
  aevor-zk 72 all pass under the extended gate (counts match the review exactly). Rust 1.97.1 toolchain restored
  in the container. *This lands first because it makes every subsequent change verifiable across the whole workspace.*
- ☑ **ADD-8 — Master invariants guide (P0).** `docs/guides/part09-security/09.00-master-invariants.md` — the eight
  invariants (value conservation, determinism, no-state-on-failure, finality safety, privacy non-leakage, conflict
  soundness, attestation soundness, fails-closed) that the gate asserts on every run, promoted from `00b` §13f.
- ☑ **Guide set structure** — `docs/guides/` organized by index Part, with the co-creation rule documented.

- ☑ **§6.4z interconnection #1 — THE CORE PoU FLOW (in-enclave execution → attestation).** `aevor-execution`
  now genuinely references `aevor-tee` (was 0 refs). New module **`aevor-execution::enclave`**:
  `EnclaveExecutor` wraps the wired `ComposedExecutor` in a `TeeRuntime`, executes the batch **inside the
  enclave**, digests the outcome (accepted/rejected/objects/gas/programs/written-ids/per-tx-gas over a
  domain-separated BLAKE3), and seals that digest into an `AttestationReport.user_data` with the enclave
  measurement + freshness nonce. `verify_attested_outcome` / `_production` are the consensus-side checks.
  **The binding property is the point:** an attestation cannot be presented for an outcome it did not attest.
  **18 tests (capability + security/negative), all passing; crate 97/97 green, no regressions.**
  Capability: produces-attestation, verifies, binds-measurement, **all 5 platforms verify**,
  conflict-rejection-still-applies-in-enclave, digest-deterministic. Security/neg: replay-against-different-
  outcome rejected, digest-tamper rejected, measurement-tamper rejected, nonce-tamper rejected, garbage-quote
  rejected, unsealed rejected, zero-nonce never produced, stale-nonce rejected, **zero-measurement rejected
  even if sealed (fails closed)**, debug-enclave rejected under production policy, different-outcomes-differ.
  Guide: `docs/guides/part02-concepts/02.02b-in-enclave-execution-attestation-finality.md` (ADD-1, P0).
  *Remaining in §6.4z:* carry the attested outcome into the consensus attestation-collection path (#2) so
  verified attestation drives finality weight, then the other 12 interconnections.

- ☑ **§6.4z interconnection #2 — VERIFIED ATTESTATION DRIVES FINALITY.** `aevor-consensus` now genuinely
  references `aevor-tee` (was 0 refs). New module **`aevor-consensus::pou`**: `PouAttestationGate` sits in
  front of `AttestationCollection` (a bare counting primitive that would otherwise count *any* attestation).
  Weight is admitted **only** if all five conditions hold: (1) attestation is for this block; (2) the validator
  has not already attested this round (**no weight inflation by resubmission**); (3) the report is fresh
  (non-zero nonce — blocks cross-round replay); (4) the measurement is non-degenerate; (5) the report **binds
  this round's outcome digest** AND its signature verifies via the canonical five-platform
  `AttestationVerifier`. Optional production-enclave policy. Every refusal is recorded with validator id +
  reason (`PouRejection`) — feeds the corruption/slashing path. **15 tests, all passing; crate 123/123 green;
  clippy 0.** Capability: verified-bound-attestation counted, threshold reached on verified weight, weight
  accumulates across validators, **all 5 platforms can contribute**. Security/neg: different-outcome adds no
  weight, forged report, unsealed report, stale report, degenerate measurement, **duplicate-validator cannot
  double-count**, wrong-block, debug-enclave under production policy, **a round of only-unverifiable
  attestations NEVER finalizes**, rejections name the offender, higher level demands more verified weight.
  Guide: `docs/guides/part02-concepts/02.02c-attestation-drives-finality.md`.
  *Remaining in §6.4z:* the other 12 interconnections (config→tee, security↔tee, vm dup removal, bridge→tee,
  crypto↔tee, metrics→tee, TEE-aaS service→node/api, node engine wiring per §6.4aa).

- ☑ **§6.4z interconnection #5 — CONFIG DRIVES THE TEE POLICY (and closes a real gap).** `aevor-config` is
  now a dependency of both `aevor-consensus` and `aevor-execution` (was neither). **Gap closed: the gate did
  not enforce `min_svn` at all** — a known-vulnerable enclave version could contribute finality weight.
  Added `PouRejection::SvnBelowMinimum` + `requiring_min_svn()` + `PouAttestationGate::from_config`
  (applies `attestation.require_production` and `attestation.min_svn`), and
  `EnclaveExecutor::from_config` (resolves `PlatformPreference`: Auto/Any→detected, Prefer→detected on
  mismatch, **Require→pinned so a mismatch fails loudly rather than silently downgrading**; carries min_svn
  into produced reports). **8 new tests; aevor-consensus 128/128, aevor-execution 100/100, clippy 0.**
  Capability: config policy applied, Require pins platform, Auto uses detected, min_svn carried into reports,
  at-or-above-min_svn admitted. Security/neg: **below-min_svn adds no weight**, **raising min_svn excludes an
  enclave version a permissive gate accepts (the platform-advisory response path)**, default config imposes
  no hidden floor. Guide: `docs/guides/part06-tee/06.09-measurement-svn-production-vs-debug.md`.

- ☑ **Track A — GATE 5b: PoU attestation-soundness invariants asserted by name every run.** `test_aevor.sh`
  gains a dedicated gate that runs 17 named PoU tests individually (8 from `aevor-execution::enclave`, 9 from
  `aevor-consensus::pou`) so a regression is unmistakable in the CI log and labelled **POU SOUNDNESS
  REGRESSION**. Covers: in-enclave execution produces an attestation; all 5 platforms produce/contribute;
  attestation cannot be replayed against a different outcome; digest/measurement tamper rejected; zero
  measurement rejected even if sealed; zero nonce never produced; conflict rejection still applies in-enclave;
  forged/stale/degenerate reports add no weight; duplicate validator cannot inflate weight; **a round of only
  unverifiable attestations never finalizes**; below-min_svn adds no weight. Script syntax verified; all named
  tests confirmed to resolve and pass. (Also repaired a line-join this edit introduced in gate 5 — caught by
  `bash -n` before it could ship.)
- ☑ **Track B — doc batch 1 (Part 2 core concepts, capability already tested).** Written:
  `02.01-proof-of-uncorruption.md` (P0 — the trust model in plain terms, what makes it real vs a claim, the
  honest trust boundaries, what it buys), `02.03-the-dual-dag.md` (P0 — micro-DAG parallel transactions with
  pre-execution rejection, macro-DAG concurrent blocks + deterministic fork resolution, the Uncorrupted
  Frontier, why throughput scales with hardware, and the guarantees asserted every build),
  `02.04-deterministic-finality.md` (P0 — "valid until proven corrupted", security levels + the accelerator,
  what finality does NOT do, why it matters practically). All three are backed by tested capability.

- ☑ **Track B — doc batch 2 (Part 2 core concepts, capability already tested).** Written:
  `02.02-why-attestation-replaces-reexecution.md` (P0 — the performance argument: conventional consensus does
  the same work N times so capacity ≈ one validator; verification is a roughly fixed cost that does NOT scale
  with the computation attested; why this doesn't trade away security; **the honest boundaries** — verification
  is cheap not free, and the advantage is to be measured on production hardware, not asserted),
  `02.05-security-level-acceleration.md` (P1 — Minimal→Full as *verified attestation weight*, the accelerator
  that escalates on risk and **cannot be suppressed by the submitter**, multiple triggers resolve to the
  highest, hardware diversity factored in, and choosing a level as a user/developer),
  `02.07-five-tee-platforms.md` (P1 — the five families + why five not one (vendor concentration, correlated
  failure, hardware diversity = validator diversity), **cross-attestation and the behavioural-consistency
  requirement** that forces a canonical deterministic bytecode, what is refused, and the honest trust position),
  `02.08-uncorrupted-frontier.md` (P1 — the frontier advances only with attested work and is continuously
  audited; "valid until proven corrupted"; **detection → evidence naming the attested producer → graduated
  slashing** so framing is impossible and honest rounds produce no evidence; why real-time detection changes
  *when you find out*). **Part 2 now 7 of 18 written** (2.01–2.05, 2.07–2.08 + the two ADD-1 flow docs).
  *Note:* Track A interconnection #4 (node engine → tee) was not attempted this milestone — the mandatory
  full `cat` of all four working files consumed the session budget, and a partial node-engine wiring would
  have been worse than none. It is first up next milestone.

- ☑ **VERIFICATION PASS: every written guide's claims checked against real tests (doc↔test backing map).**
  Prompted by the fair challenge "are these docs around real e2e, or are we just writing?" — the claim
  "backed by tested capability" was **asserted, not proved**. Now proved, per doc:
  | Guide | Backing tests (verified to exist and pass) |
  |---|---|
  | 02.01 / 02.02b / 02.02c (PoU flow, outcome binding, 5 platforms, fails-closed) | `aevor-execution::enclave` **21** + `aevor-consensus::pou` **25** (+ gate 5b runs 17 by name) |
  | 02.02 (attestation replaces re-execution) | same seams; the *performance* claim is explicitly marked "to be measured", not asserted |
  | 02.03 (dual-DAG) | e2e `conflicting_transactions_are_rejected`, `parallel_conflict_detection_matches_sequential_above_threshold`, `multi_lane_round_deterministic_ordering_consistent_state`, `two_independent_nodes_converge_to_identical_state`, `failed_program_rejects_and_commits_no_state` — all confirmed present |
  | 02.04 (deterministic finality) | `aevor-consensus::pou` finality-threshold + fails-closed tests |
  | 02.07 (five platforms) | `all_five_platforms_*` in enclave + pou; per-platform verify in aevor-tee (144) |
  | 02.08 (frontier, corruption→evidence→slashing) | e2e `corruption_detection_produces_slashing_evidence`, `lane_cannot_be_attributed_to_a_victim_validator` — confirmed present |
  | 06.09 (measurement/SVN/production) | `aevor-consensus::pou` min_svn + production-policy tests |
  | 09.00 (master invariants) | asserted by gate 5 + gate 5b |
  ⚠ **ONE REAL GAP FOUND AND FIXED — `02.05` claimed "the submitter cannot suppress escalation" but the
  `SecurityLevelAccelerator` had **0 call sites** outside its own module (a re-export only). Escalation had unit
  tests but was **not enforced anywhere**.** Fixed this milestone (below). *Lesson recorded: a doc claim is only
  true when a test exercises the enforcement path — unit tests on an unwired module do not make a claim true.*
- ☑ **Track A — §6.4z: SECURITY-LEVEL ESCALATION NOW ENFORCED (the gap above).** Wired
  `SecurityLevelPolicy` into `aevor-consensus::pou`: **`PouAttestationGate::with_escalation`** derives the
  required level from the transaction value via the policy's escalation triggers (highest trigger wins) and
  returns it alongside the gate, so the escalation is surfaced rather than silently applied.
  **The submitter has no input to the level at all** — the gate never reads a level from the request, so
  there is no field to weaken. Added `required_security_level()`. **5 new tests; aevor-consensus 133/133;
  clippy 0.** Capability: low-value uses base level, high-value escalated by policy, escalated round finalizes
  once the higher weight is verified. Security/neg: **escalation-cannot-be-suppressed** (weight that satisfies
  the base level does NOT satisfy the escalated level, while the same weight at base level does — proving the
  escalation raised the bar), **escalation still requires verified attestation** (an escalated round built
  entirely from forged reports finalizes nothing). Guide `02.05` corrected with the real enforcement point +
  an honest Status section.

- ☑ **NEW STANDING RULE + FIRST RUN — benchmark scaling verification at every milestone end.** Adopted:
  the benchmark suite runs at the end of each milestone and scaling must be re-verified before the milestone
  is complete. **First run (debug, nproc=1 — apples-to-apples with all prior figures per §5.4), after the
  enclave/pou/escalation code landed:**
  | Benchmark | Measured | Verdict |
  |---|---|---|
  | `bench_controlled_lane_independence` | per-lane mean **12,487 tx/s**; first-half 12,280 vs second-half 12,695 → **ratio 1.03, FLAT with lane index** | ✅ lane independence intact — per-lane cost does not degrade as lanes grow |
  | `bench_bls_finality_scaling` | verify **1,700 µs @128 → 1,438 @1,024 → 1,419 @10,000 → 1,461 µs @50,000 validators** | ✅ **O(1) finality MEASURED** — flat across a 390× validator-set increase; aggregation/key-precompute are O(N) but amortized |
  | `bench_pou_reexecute_vs_verify` | **91.8× @1k · 106.7× @5k · 84.4× @10k · 74.4× @25k · 65.0× @50k txs** | ✅ verify-vs-reexecute advantage intact (matches the documented ~90×) |
  **Conclusion: no scaling degradation from the §6.4z work (enclave executor, PoU gate, config policy,
  escalation).** These also upgrade two doc claims from "to be measured" to **measured**: guide `02.02`'s
  verification-vs-re-execution advantage, and `02.10`/`02.04`'s no-degradation-as-validators-join property.
  *(Release-build multi-core re-measurement remains §6.4x — this container is nproc=1 and the release build
  exceeds the session time limit.)*

- ☑ **§6.4z interconnection #4 — NODE-LEVEL TEE SEAM (`node::tee`).** The node now genuinely references the
  enclave + PoU seams (previously the engine imported no `aevor_tee` at all). New module **`node::tee`**:
  `NodeTeeContext::from_config` derives the enclave identity from the operator's `TeeConfig`
  (**`Require` pins the platform so a misconfigured node fails loudly, never silently attests as something
  else**); `attest_block` seals an attestation binding `block_outcome_digest` (height ‖ block hash ‖ state
  root ‖ accepted ‖ rejected ‖ bad_signature ‖ gas, domain-separated BLAKE3); `gate_for_block` /
  `escalating_gate_for_block` build the `PouAttestationGate` carrying the operator's production + min_svn
  policy and the **policy-derived security level** (accelerator applied at the node). **Fails closed:** a node
  without a TEE context returns `None` rather than a placeholder, so an unattested block can never be mistaken
  for an attested one; a zero nonce is never produced. **11 tests; node 78/78, ALL 42 e2e green, clippy 0.**
  Capability: node attests its own block, attestation binds the outcome, config drives platform + policy,
  the node's gate accepts the node's own attestation, escalation applies at node level. Security/neg:
  **an attestation for one block does not verify against another**, **changing ANY outcome field changes the
  digest** (accepted/gas/bad_signature/state-root each checked), zero-nonce never produced, **debug node
  refused under a production policy**, **forged attestation never finalizes a node block**.
- ☑ **END-OF-MILESTONE BENCHMARK VERIFICATION (m48).** `bench_controlled_lane_independence` → per-lane mean
  **12,929 tx/s**, first-half 12,994 vs second-half 12,863 (**ratio 0.99 — FLAT**); `bench_pou_reexecute_vs_verify`
  → **91.7× / 98.3× / 97.9× / 73.8× / 58.1×** across 1k–50k txs (in band with m47's 65–107×).
  **No scaling degradation from the node TEE seam.**

- ☑ **§6.4z interconnection #3 — MULTI-TEE CONSOLIDATED (compare-superset, nothing dropped).**
  **Diff first:** `aevor-tee::multi_tee` had the richer model (TeeInstance state, DistributedTeeExecution
  threshold, FaultTolerantTee health/failover, MultiTeeCoordinator platform-diversity, `verify_consistency` =
  **majority over attested code measurements**) but **lacked three capabilities the execution side had**:
  `all_agree` (**unanimity over result hashes** — a genuinely different question from verify_consistency),
  `MultiTeeResult`, and `TeeInstanceSelector`. **Merged all three into the canonical `aevor-tee::multi_tee`**
  (with `MultiTeeResult::from_results` / `is_agreed` and selector `preferred()` added), then made
  `aevor-execution::multi_tee` **delegate/re-export** rather than duplicate. **All 9 pre-existing execution
  tests still pass unchanged — proof nothing was dropped.** 8 new tests in the canonical home:
  aevor-tee **144 → 152**, aevor-execution 100/100, node 78/78, clippy 0.
  Security/neg: **two-of-three is a majority but NOT unanimous → not agreed** (a divergent enclave is
  evidence of corruption, not a vote to be outnumbered); **a divergent set yields `None`, never a picked
  hash** (no silent winner); **empty ≠ agreement** (fails closed); **the selector never returns a platform
  that was not offered**. Guide: `docs/guides/part06-tee/06.08-cross-platform-attestation.md` (6.08).
- ☑ **END-OF-MILESTONE BENCHMARK VERIFICATION (m49).** Lane independence: per-lane mean **11,008 tx/s**,
  first-half 11,351 vs second-half 10,666 (**ratio 0.94 — FLAT, no trend with lane index**).
  PoU verify-vs-reexecute: **89.7× / 94.0× / 89.0× / 65.0× / 58.7×** (1k–50k txs) — in band with m47/m48.
  **No scaling degradation from the multi_tee consolidation.**

- ☑ **BENCHMARK FALSE ALARM INVESTIGATED (m49's 11,008 tx/s) — NOT a regression; methodology corrected.**
  m49 reported per-lane 11,008 vs m48's 12,929 (−15%). Investigated rather than dismissed:
  **(1) Causality check** — confirmed **neither `node::tee` nor `multi_tee` is on the benchmarked hot path**
  (`produce_block` / `ComposedExecutor` have no references to either; the `aevor_tee::evidence` calls in
  engine.rs are pre-existing, not from this work). **(2) Re-measurement** — ran the *identical* m49 code 3×:
  **12,746 / 12,917 / 12,688 tx/s**, all back in the m47–m48 band (12,487 / 12,929). The 11,008 was a
  **container-contention outlier**. **(3) Noise floor quantified** — per-lane samples span **8,393–13,667
  within a single run (~63% spread)**; run-to-run means vary ±2% with occasional ~15% low outliers.
  **Corrected m49 figure: ~12,780 (median of 3), FLAT — no degradation.**
  ⚠ **Real process gap this exposed:** single-run benchmarking cannot detect a 1% regression at this noise
  level. **Methodology now N=3 + median vs a recorded baseline band** (written into the standing rules), so
  future drops are measured against signal rather than eyeballed against one sample.

- ☑ **§6.4z interconnection #7 — `aevor-vm::tee_integration` REMOVED, its unique capability merged first.**
  **Compare-superset diff:** the module was largely a duplicate — and worse, **`TeeVmExecutor::execute`
  documented "execute within the TEE isolation context" while merely calling the closure**: no isolation, no
  attestation. It asserted a guarantee it did not provide (the real path is `aevor_execution::enclave`).
  **But it had ONE genuine capability the PoU gate lacked: `AttestationIntegration.required_platforms`** — a
  policy restricting *which platforms* may attest. **Merged first:** `PouAttestationGate::requiring_platforms`
  + `PouRejection::PlatformNotPermitted` (empty list = unrestricted; a non-empty list is a **narrowing**,
  never a silent widening). Only then was the module deleted (aevor-vm 119 → 113).
  **6 new tests; aevor-consensus 133 → 139; aevor-vm 113, aevor-tee 152, execution 100, node 78, 42 e2e,
  clippy 0.** Capability: unrestricted gate admits any platform, restricted gate admits a permitted one.
  Security/neg: **a platform outside the permitted set adds no weight**, **a platform family can be excluded
  wholesale after a disclosure** (every enclave of that family stops contributing at once, without waiting to
  block each version by SVN — while other families still finalize), **a round of only-disallowed platforms
  never finalizes**, and **the restriction does not weaken the other conditions** (a permitted platform with a
  forged report is still rejected).
- ☑ **END-OF-MILESTONE BENCHMARK (m50, corrected N=3 methodology).** Lane independence: **12,857 / 12,781 /
  13,008 → median 12,857 tx/s**, inside the 12,500–13,000 baseline band. **No scaling degradation** from the
  platform-restriction check or the module removal.

- ☑ **§6.4z interconnection #11 — crypto↔tee: one flag CORRECTED, one REAL security hazard fixed.**
  **(a) `aevor-crypto::attestation` is NOT a duplicate — the earlier "merge into aevor-tee" flag was wrong.**
  Traced the call sites: `aevor-tee::attestation` **already calls** `aevor_crypto::attestation::sim_sign` /
  `sim_verify` (lines 91/157) and defines **no signing key of its own**. This is the same *layered-not-
  duplicated* correction the Merkle review produced: crypto owns the key + sign/verify so the scheme cannot
  drift; each layer builds its own canonical body. **No merge needed — flag retired.**
  **(b) GENUINE HAZARD FOUND: the AWS Nitro root pin was defined TWICE** —
  `aevor-tee::nitro::verify::AWS_NITRO_ROOT_SHA256_FINGERPRINT` and
  `aevor-crypto::tee::nitro::AWS_NITRO_ROOT_G1_SHA256_FINGERPRINT`, as two independent 32-byte literals.
  They are **identical today (verified byte-for-byte, so no live bug)**, but nothing prevented drift — and a
  drifted pin means one code path accepts a root the other rejects, i.e. **accepting a substituted root**.
  **Fixed: aevor-tee's constant is now an ALIAS of aevor-crypto's**, so drift is structurally impossible.
  **4 guard tests; aevor-tee 152 → 156; aevor-crypto 90, node 78, 42 e2e, clippy 0.**
  Guards: **the pin has exactly one definition** (fails if a second literal is reintroduced); **the pin equals
  AWS's published value** (a deliberate independent literal in the test, so a mistaken edit to the shared
  constant is caught rather than silently propagated to both crates by the alias); **a substituted root does
  not match the pin**; **the fingerprint helper and the typed check agree**.
- ☑ **END-OF-MILESTONE BENCHMARK (m51, N=3).** 12,725 / 12,469 / 12,982 → **median 12,725 tx/s**, inside the
  12,500–13,000 band. **No scaling degradation.**

- ☑ **§6.4z interconnection #12 — metrics ← tee (emit → collect), with the non-leakage guarantee tested.**
  `aevor-metrics::tee` held only data shapes with **no collector and no callers** — nothing could record an
  observation. Added **`TeeMetricsCollector`**: per-platform counters (observed / verified / latency mean +
  max), `verification_rate` (a falling value means enclaves are producing attestations the network refuses),
  `platform_diversity` (**ten attestations of one family is not diversity**), and a serializable `summary`.
  **The security property is the point:** `record_attestation` deliberately takes the *whole* report —
  including `user_data`, measurements and nonce — and stores **only platform + numeric aggregates**, so
  observability can never become a side channel. **8 tests; aevor-metrics 34 → 42; clippy 0.**
  Security/neg: **`metrics_never_retain_attestation_payload`** searches the *serialized* summary for the
  report's `user_data`, both measurements and the nonce and asserts none appear; **a nonsensical latency
  (NaN / ∞ / negative) cannot poison the mean**; **counters saturate rather than wrap**.
- ☑ **BENCHMARK METHODOLOGY CORRECTED AGAIN (m52) — absolute bands are invalid across sessions.** This
  milestone's N=3 gave **16,804 / 16,784 / 16,904**, ~30% ABOVE the band recorded in m50. Investigated as a
  potential broken-benchmark (an unexplained *gain* gets the same scrutiny as a drop): **(1)** `aevor-metrics`
  is not on the benchmarked path; **(2)** the workload constants are unchanged (`per_lane = 2000`,
  `count = 32`); **(3)** container load average is **0.59** on a fresh container and the run *minimums* rose
  uniformly (9,285 → 15,454) — the signature of reduced contention, not of a code change. **Conclusion: the
  earlier 12,500–13,000 band was measured under contention; ~16,800 is the uncontended figure for the same
  code.** → **Primary gate is now the within-run RATIO** (immune to container state); absolute tx/s is
  session-relative and re-baselined per session. **This milestone: ratio FLAT, e2e 42/42 — no degradation.**

- ☑ **QUEUE #11 — §6.4v renames + `context_factory` built + metrics dedupe (grep-driven, all four parts).**
  Grepped every checklist mention first (rollback ×13, speculative ×23, context_factory ×6 across
  CHECKLIST + REVIEW_ARCHIVE) so the whole clause was covered, not the headline.
  **(1) `aevor-execution::rollback` → `rejection`** — the module's own doc says "AEVOR does NOT roll back
  committed state"; it is rejection tracking and is WIRED (composed imports it). Name no longer contradicts
  behaviour. **(2) `aevor-dag::speculative` → `pre_execution`** — same pattern; its doc says AEVOR does not
  speculate, and composed uses it for the accept/reject decision. **(3) `aevor-execution::speculative`
  REMOVED** — confirmed 0 internal references; its one real capability (**pre-execution rejection rate**) was
  **merged first** into `aevor_metrics::performance::ExecutionOutcomeCollector::rejection_rate`, so nothing
  was dropped. The new collector also closes the §6.4v **metrics dedupe** (execution EMITS → aevor-metrics
  COLLECTS): submitted/executed/rejected/failed tallies, success + rejection rates, gas totals — and, like the
  TEE collector, it records **only counts**, never payloads. **(4) `context_factory` STUB BUILT** — it
  returned `None` unconditionally; it now constructs a real `ExecutionContext` (sender, hash, gas, chain id,
  **the signed privacy level**, **the signed value — never synthesised**, receiver from the first output's
  owner per the object model), plus `at_height` (binds a context to a block so it cannot be reused across
  blocks) and `in_enclave` (sets `in_tee` + available platforms, so downstream need not assume).
  **17 new tests; aevor-execution 100 → 103, aevor-dag 99, aevor-metrics 42 → 48, node 78, e2e 42/42,
  clippy 0.** Security/neg: **a zero gas limit yields no context** (nothing could execute — refuse rather
  than fabricate); **a zero chain id yields no context** (no domain separation = replayable against another
  chain); **the factory never supplies a default chain id**; a rejected transaction contributes no gas
  (counting it would overstate throughput); a failed transaction still accounts its burned gas; tallies
  saturate rather than wrap.
- ☑ **END-OF-MILESTONE BENCHMARK (m55, ratio-gated).** 1.00 / 1.00 / 0.99 — FLAT. No degradation.

### Next build items (priority order)
1. **§6.4z — wire `aevor-tee`** (highest): the 14-point interconnection map, above all the core PoU flow
   (execution → `aevor-tee::runtime` in-enclave → attestation → 5-platform verify → `aevor-consensus` → finality).
   Until this lands, PoU attests nothing. Ships with ADD-1 guide + the flagship e2e.
2. **Subject 2 — interface layer** (aevor-api → aevor-client → node + CLI submit path; brings faucet online) +
   Part 4 guides + the submit/replay/nonce/fee-bound/auth/rate-limit e2e suite.
3. Remaining §6.4 (a–aa) + Subjects 3–7, each with e2e + guide.


---

## §10 THE FULL BUILD PLAN — two parallel tracks (capability + docs)

**Why two tracks.** The co-creation rule (code + e2e + doc together) is right for *new* capability, but it
cannot produce the ~239-doc catalog on its own: roughly **90 docs describe capability that already exists and
is tested** (Part 2 concepts, Part 6 per-platform TEE, Part 10 protocol reference, Part 1 wallet items, Part 8
economics). Those are not blocked on anything. Running only Track A would leave the doc set permanently
trailing the code. So both tracks run together, and they meet at each milestone.

### TRACK A — Capability (each item = code + its capability e2e + its security/negative e2e + its guide)

**A1. §6.4z — finish the TEE interconnection map (in progress, 2/14 done).**
- ☑ #1 execution → `aevor-tee::runtime` in-enclave → attestation (m41, `aevor-execution::enclave`, 18 tests)
- ☑ #2 verified attestation → finality weight (m42, `aevor-consensus::pou`, 15 tests)
- ☐ #5 `aevor-config::tee` → the enclave/gate (TeeConfig/PlatformPreference/TeeIsolationConfig drive
  construction, so a running node is configurable rather than hard-coded) — **next**
- ☐ #4 `node` engine → tee (make the two new seams reachable from the running node; ties §6.4aa)
- ☐ #3 `aevor-tee::multi_tee` ↔ `aevor-execution::multi_tee` (compare-superset, one canonical coordinator)
- ☐ #6 `aevor-security::{tee_integrity, cross_platform}` ↔ tee
- ☐ #7 REMOVE `aevor-vm::tee_integration` (compare-superset first — merge anything it has that tee lacks)
- ☐ #11 `aevor-crypto::attestation` + Nitro ↔ tee (keep the superset)
- ☐ #12 `aevor-metrics::tee` ← tee (emit → collect)
- ☐ #13 TEE-aaS `service` → node/api (allocation/QoS/health/mesh — needs Subject 2 for the API surface)
- ☐ #8/#9/#10 move/zk/bridge → tee **as bytecode-level primitives** (not language-specific), gated on §6.4m/n
- ☐ #14 core::tee direction confirmed (no change needed)

**A2. Subject 2 — the interface layer** (`aevor-api` → `aevor-client` → node + CLI submit path; brings the
faucet online). Unblocks Part 4 (28 docs), Part 1 P0 docs (1.05/1.06), and TEE-aaS exposure (#13).

**A3. The rest of §6.4 (a–aa)**, in dependency order: 5th `SecretShared` privacy level + the two MPC modes
(r/g/h) → execution framework (v) → storage stores (t) → Execution-DAG move + renames (u) → network stack (y)
→ multi-validator PoU (w) → sharded mode (aa) → multi-frontend compiler (m) → bridge chains (n) → the
remaining wirings (i/j/k/l/o/p) → benchmark-tuned threshold (x, needs multi-core hardware).

**A4. Subjects 3 → 4 → 6 → 5 → 7** (node lifecycle/genesis; validator join/stake; program deployment;
devnet/testnet; dApp platform). Each unblocks its doc cluster.

### TRACK B — Docs (write now; capability already exists and is tested)

**B1. Writable immediately (~90 docs) — no code dependency:**
- Part 2 Core Concepts (18) — PoU, dual-DAG, finality, security levels, five privacy levels, five TEE
  platforms, frontier, crypto, PQ, object model, glossary. Source: new WHITEPAPER + the review archive.
- Part 6 TEE & Attestation (22) — per-platform setup ×5, verify, cross-platform, measurement/SVN/production,
  freshness, revocation, sealing, hardening. Source: aevor-tee (144 tests) + review 25/27.
- Part 10 Protocol Reference (24) — tx/block format, micro/macro-DAG, finality/BLS, attestation format,
  security-level state machine, state/selective-Merkle, crypto spec, VM ISA, wire formats, error codes,
  genesis, versioning, test vectors, invariants.
- Part 1 items 1.01–1.03, 1.07, 1.10–1.13 (wallet/keys/security-levels/PQ — Subject 1 is done).
- Part 8 Economics 8.01–8.05, 8.16 (gas 100+1/byte, 480/5645, fee models, rewards, graduated slashing).
- Part 9 Security 9.01, 9.03, 9.07, 9.09, 9.10 (+ ☑ 09.00 master invariants, done).
- Part 11 boundary docs 11.01–11.02 (orientation + TEE-aaS, which exists).
- Part 7 Subnets 7.01–7.05, 7.10 (fee/permission/privacy models are unit-tested in node/src/subnet).

**B2. Unblocked by Subject 2:** Part 4 entirely (28), Part 1 P0 (1.05/1.06), 3.12–3.14, 11.02 exposure.
**B3. Unblocked by Subjects 3/4:** Part 5 (26), 8.03, 9.02/9.04/9.11/9.12.
**B4. Unblocked by Subject 6:** 3.05, 3.17, 10.11b/ADD-4.
**B5. Gated on their dApp/feature:** Part 11 app docs (11.03–11.09, 11.14, 11.17–11.26), Part 3 worked
examples (3.24–3.30), the ADD docs whose capability is still on Track A.

**Doc rule (unchanged):** a guide is only written when the capability it documents is **real and tested** —
Track B is exactly the set where that is already true. Nothing is written speculatively.

### How the tracks meet
Each milestone lands **one Track-A item (code+e2e+guide) plus a Track-B doc batch**, and updates
`CHECKLIST.md` + the index in the same turn. The gate grows with Track A (a new e2e gate per subject); the
master invariants (`00b` §13f / guide `09.00`) are asserted on every run throughout.

### Definition of done (the finish line)
- Every §6.4 item (a–aa) executed, with its capability **and** security/negative e2e green in the extended
  23-crate gate.
- Every one of the ~239 index docs written in `docs/guides/`.
- Subjects 2–7 complete; multi-validator devnet/testnet running; benchmarks re-measured on multi-core release
  hardware (§6.4x) and the whitepaper's performance section updated from those measurements.


---

## §11 NEXT-STEPS QUEUE (batch 1 — extracted at the m48 full-cat point)

Execute these in order over the coming milestones **without** a full four-file `cat`. Re-cat all four and
extract a fresh batch when this queue is exhausted. Each item = code + capability e2e + security/negative e2e
+ guide, and every milestone ends with a **benchmark scaling re-verification**.

1. ☑ **§6.4z #4 — node engine → tee. DONE (m48).** Make the three PoU seams reachable from a running node: the engine
   constructs an `EnclaveExecutor` (from `TeeConfig`) and a `PouAttestationGate` (with escalation), so a real
   node executes in-enclave and finalizes on verified attestation. e2e: node-produces-attested-block,
   node-rejects-unverifiable-attestation. Guide: Part 10 node operations. *(ties §6.4aa)*
2. ☑ **§6.4z #3 — multi_tee consolidation. DONE (m49).** Compare-superset, one canonical
   coordinator. e2e: multi-tee-consistency-majority, divergent-measurement-rejected.
3. ☑ **§6.4z #7 — REMOVE `aevor-vm::tee_integration`. DONE (m50).** (compare-superset FIRST — merge anything it has that
   aevor-tee lacks, then delete). e2e: nothing lost (the merged capability keeps its test).
4. ☐ **§6.4z #11 — `aevor-crypto::attestation` + Nitro ↔ aevor-tee** (keep the superset; crypto signs, tee
   verifies). e2e: nitro-root-fingerprint-verified, wrong-root-rejected.
5. ☑ **§6.4z #12 — metrics ← tee. DONE (m52).** (emit → collect; metrics never touch plaintext).
   e2e: tee-metrics-collected, metrics-contain-no-object-plaintext.
6. ☐ **§6.4z #6 — `aevor-security::{tee_integrity, cross_platform}` ↔ tee.** e2e: tee-integrity-inconsistency
   detected, cross-platform-5TEE-consistency.
7. ☐ **Subject 2 (part 1) — `aevor-api` → `aevor-client` → node submit path.** The interface layer's flagship:
   external submit + query over the real socket. e2e: api-submit-transaction, api-query-object, plus the
   security suite (auth, rate-limit, malformed-input, replay/idempotency, fee-bound).
8. ☐ **Subject 2 (part 2) — CLI → api/client.** `aevor` binary actually submits/queries; brings the faucet
   online. e2e: cli-submit-via-rpc, cli-query-status.
9. ☐ **§6.4r — 5th `SecretShared` PrivacyLevel in `aevor-core`** (+ adopt core error/traits/validator
   supersets). e2e: five-levels-preserved, secret-shared-no-single-party-reads, privacy-downgrade-rejected.
10. ☐ **§6.4x — parallel-threshold benchmark tuning** (needs a multi-core release run; keep the equivalence
    e2e as the correctness guard while tuning).

**Track B doc batches to interleave (one per milestone):** Part 6 openers (6.01/6.07/6.08) → Part 6
per-platform (6.02–6.06) → Part 10 protocol core (10.01–10.07) → Part 2 remainder (2.06/2.09–2.18) →
Part 8 economics (8.01–8.05/8.16) → Part 7 subnets (7.01–7.05/7.10) → Part 9 security (9.01/9.03/9.07/9.09).


---

## §12 QUEUE-ITEM COMPLETENESS AUDIT (m53) — grep-verified, not assumed

Each §11 queue item was grepped against the checklist's own §6.4 clauses (the code, the promised
**e2e-to-add**, and the promised **Index** doc) to confirm nothing was quietly left behind. Findings:

### Items COMPLETED (#1–#5) — verified

| Queue | Code | Promised e2e — verified to EXIST | Guide | Gate |
|---|---|---|---|---|
| #1 §6.4z#4 node→tee | ☑ `node::tee` | `a_node_attests_the_block_it_produced`, digest-binding, cross-block rejection (11 tests) | Part 10 pending ⚠ | ☑ crate gate |
| #2 §6.4z#3 multi_tee | ☑ canonical in aevor-tee | `consistency_verifier_majority_*`, `all_agree_is_unanimity_not_majority`, divergence→None | ☑ 06.08 | ☑ **now named in 5b** |
| #3 §6.4z#7 remove vm dup | ☑ removed, `required_platforms` merged first | platform-not-permitted, family-exclusion, only-disallowed-never-finalizes (6 tests) | Part 6 pending ⚠ | ☑ crate gate |
| #4 §6.4z#11 crypto↔tee | ☑ Nitro pin aliased (single source) | pin-has-one-definition, matches-AWS-published, substituted-root-rejected | Part 6 pending ⚠ | ☑ **now named in 5b** |
| #5 §6.4z#12 metrics←tee | ☑ `TeeMetricsCollector` | `metrics_never_retain_attestation_payload`, NaN-cannot-poison, saturating counters | Part 9/13g pending ⚠ | ☑ crate gate |

**⚠ GAP FOUND AND CLOSED:** the §6.4z *e2e-to-add* clause promised seven PoU-critical behaviours. All seven
**exist** — but five lived only in `aevor-tee`'s crate test run and were **not named individually in gate 5b**,
so a regression in them would not have been flagged as a PoU-soundness failure. **Fixed: gate 5b now names 14
additional `aevor-tee` tests** (multi-TEE majority + unanimity + divergence, deterministic in-enclave
execution, registry fails-closed + freshness policy, anti-snooping padding, measurement-tamper and
zero-measurement rejection, both Nitro root-pin guards, TEE-aaS failover + QoS). All verified to resolve and
pass. Gate 5b now names **31** PoU-soundness tests.

**⚠ REMAINING DEBT (recorded, not hidden):** items #1, #3, #4, #5 shipped code + e2e but **no guide doc** —
they were interconnection wirings rather than index items. Their documentation belongs to Part 6 (TEE) and
Part 10 (node operations) and is owed in the Track-B batches: **6.11 platform revocation** (covers #3's
family-exclusion and #4's root pin), **10.x node operations** (covers #1's attest-block seam), and
**9.11 monitoring** (covers #5's collector + non-leakage). Added to the Track-B queue below.

### Items REMAINING (#6–#10) — scope confirmed against §6.4

- **#6 §6.4z#6 security↔tee** — `aevor-security::{tee_integrity, cross_platform}` must use aevor-tee
  attestation instead of their own types. Promised e2e: tee-integrity-inconsistency-detected,
  cross-platform-5TEE-consistency. Guide: Part 9.
- **#7/#8 Subject 2** — the largest remaining item; also unblocks **§6.4z#13** (TEE-aaS `service`→node/api,
  still open) and Part 4's 28 docs. Promised e2e: submit/query/proof + auth, rate-limit, malformed-input,
  replay/idempotency, fee-bound.
- **#9 §6.4r** — 5th `SecretShared` level **plus** the three core-abstraction adoptions (error/traits/
  validator supersets) that §6.4r also covers; also lands **§6.4z#9** (the two MPC modes). Promised e2e:
  five-levels-preserved, secret-shared-no-single-party-reads, privacy-downgrade-rejected.
- **#10 §6.4x** — threshold tuning; **now known to need a quiet container** (m52 finding), and the
  within-run-ratio gate is the correctness guard while tuning.

### §6.4z map status (all 14 points, grep-verified)
☑ #1 execution→runtime · ☑ #2 attestation→consensus · ☑ #3 multi_tee · ☑ #4 node · ☑ #5 config ·
☐ #6 security↔tee (queue #6) · ☑ #7 vm dup removed · ☐ #8 bytecode-level TEE (gated on §6.4m compiler) ·
☐ #9 two MPC modes (gated on §6.4r/g/h — queue #9) · ☐ #10 bridge→tee (gated on §6.4n) · ☑ #11 crypto↔tee ·
☑ #12 metrics←tee · ☐ #13 TEE-aaS→node/api (gated on Subject 2 — queue #7) · ☑ #14 core::tee direction
confirmed correct (no change needed). **8 of 14 done; the 6 open ones are each blocked on a named queue item,
none forgotten.**

### Track-B doc debt added by this audit
`6.11` platform revocation · `10.x` node operations (attest-block seam) · `9.11` monitoring & alerting.


---

## §12b PER-ITEM PARENT-CLAUSE AUDIT (m54) — grep of CHECKLIST.md per completed queue item

§12 audited the queue against the §6.4z *map*. This audits each completed queue item against the **full
parent §6.4 clause** it derives from. **Finding: every queue item satisfied only a SLICE of its parent
clause.** Recorded honestly below; the unfinished parts are now explicit queue items rather than implied.

### Queue #1 (node→tee) — parent **§6.4aa**
☑ wire the `aevor_tee` edge (m48). **☐ STILL OWED by §6.4aa:** wire the `aevor_network` edge (pluggable
transport, per §6.4y) · wire **sharded mode** + benchmark cross-shard cost · tune
`PARALLEL_CONFLICT_THRESHOLD` (§6.4x) · e2e: sharded-mode-cross-shard, light-node-checkpoint-sync,
subnet-fee-models, multi-node-consensus · Index Part 10/11 node operations.

### Queue #2 (multi_tee) — parent **§6.4v**
☑ `multi_tee` consolidated (m49). **☐ STILL OWED by §6.4v:** wire `privacy_boundaries`, `scheduler`,
`pipeline`, `aggregation`, `lifecycle`, `cross_contract` · **rename `rollback`→`rejection`** ·
**fold/delete the redundant `execution::speculative`** · **rename `aevor-dag::speculative`→`pre_execution`** ·
**build the `context_factory` stub** (still `from_transaction() -> None`, confirmed by grep) · dedupe
`execution::metrics` → emit into aevor-metrics (confirmed 0 refs — not done) · e2e:
privacy-boundary-enforcement, cross-contract-call, resource-aware-scheduling, contract-upgrade.

### Queue #3 (remove vm dup) — parent **§6.4z#7** ☑ complete as scoped (capability merged first, module deleted).

### Queue #4 (crypto↔tee) — parent **§6.4s**
☑ attestation/TEE resolved (m51: layered-not-duplicate + Nitro pin aliased) · ☑ Merkle (already resolved as
layered/selective in review) · ☑ **stale "200,000+ TPS" claim FIXED THIS MILESTONE** — and the grep found
**two worse instances I had not seen: `node/src/main.rs` claimed "reference hardware has measured 200,000+
TPS sustained" in a doc comment AND printed "200,000+ TPS" in the node's STARTUP BANNER** — an unmeasured
claim baked into the running binary. Both removed, plus a stale figure block in `docs/review/06_USER_GUIDE.md`
replaced with the measured-only properties (flat per-lane cost, flat BLS verify to 50k validators, 58–107×
verify-vs-reexecute). **Workspace grep now returns 0 stale claims.**
**☐ STILL OWED by §6.4s:** **Pedersen** union (crypto::commitment vs crypto::proofs::pedersen vs
aevor-zk::commitments) · **proof systems** (core::crypto metadata vs crypto::proofs vs aevor-zk impl).

### Queue #5 (metrics←tee) — parent **§6.4z#12 + §6.4v's metrics dedupe**
☑ `TeeMetricsCollector` built with the non-leakage guarantee (m52). **☐ STILL OWED:** `execution::metrics`
still standalone (0 `aevor_metrics` refs) — execution must EMIT into aevor-metrics rather than keep its own
`ExecutionMetrics`; and the redundant `execution::speculative` rejection-rate metric folds in here too.

### → §11 QUEUE, BATCH 1 EXTENDED (the unfinished parent-clause work, now explicit)
11. ☑ **§6.4v renames + stub + metrics dedupe. DONE (m55).** — `rollback`→`rejection`, `aevor-dag::speculative`→
    `pre_execution`, fold/delete `execution::speculative`, build `context_factory`, execution::metrics →
    emit into aevor-metrics. *(Small, self-contained, removes the last "name contradicts behaviour" debt.)*
12. ☐ **§6.4v framework wiring** — privacy_boundaries, scheduler, pipeline, aggregation, lifecycle,
    cross_contract (+ their e2e).
13. ☐ **§6.4s remaining overlaps** — Pedersen union, proof-system layering.
14. ☐ **§6.4aa remainder** — network edge (pluggable transport), sharded mode + cross-shard benchmark,
    threshold tuning, and the four node e2e.


---

## §13 1×1 VERIFICATION OF ALL PRIOR WORK (m56) — every deliverable checked against CODE STATE

Asked to confirm 1×1 that everything done so far matches what the checklist expected. This was verified
against the **actual code**, not against my own changelog claims. **Result: every claimed deliverable is
present in the code.** Gaps found are listed at the end.

### A. Interconnections & modifications — expected vs delivered (code-verified)

| # | Milestone | Checklist expected | Code-state evidence | ✓ |
|---|---|---|---|---|
| §6.4z#1 | m41 | execution runs in-enclave, emits attestation bound to outcome | `aevor-execution::enclave` exists; **6 `aevor_tee` refs (was 0)**; `outcome_digest` present | ☑ |
| §6.4z#2 | m42 | only verified, outcome-bound attestation adds finality weight | `aevor-consensus::pou` exists; **2 `aevor_tee` refs (was 0)** | ☑ |
| §6.4z#5 | m43 | TeeConfig drives platform + attestation policy | `from_config` on both gate and executor; **`SvnBelowMinimum` enforced (4 refs)** | ☑ |
| — | m44 | gate asserts PoU soundness by name | gate 5b present, 31 named tests | ☑ |
| — | m46 | escalation cannot be suppressed | **`with_escalation` on the gate** (was 0 call sites) | ☑ |
| §6.4z#4 | m48 | node constructs the seams | `node/src/tee.rs` exists; **8 `aevor_tee` refs in node** | ☑ |
| §6.4z#3 | m49 | one canonical multi-TEE, superset kept | `all_agree` + `TeeInstanceSelector` in aevor-tee; execution **delegates** (`pub use`) | ☑ |
| §6.4z#7 | m50 | remove vm dup, merge its unique capability first | `aevor-vm/src/tee_integration` **REMOVED**; `requiring_platforms` present in gate | ☑ |
| §6.4z#11 | m51 | crypto↔tee reconciled | Nitro pin is an **alias** (3 refs); drift-guard test present | ☑ |
| §6.4z#12 | m52 | tee emits → metrics collects, no leakage | `TeeMetricsCollector` + `metrics_never_retain_attestation_payload` present | ☑ |
| §6.4s | m54 | fix the stale "200,000+ TPS" claim | **workspace grep = 0** (also cleared 2 instances in `node/src/main.rs`, incl. the startup banner) | ☑ |
| §6.4v | m55 | 2 renames, delete redundant module, build stub, dedupe metrics | `rejection/` + `pre_execution/` exist and old dirs gone; `execution/speculative` **REMOVED**; `at_height` present; `ExecutionOutcomeCollector` present | ☑ |

**All 12 verified in code. No deliverable was changelog-only.**

### B. Guide docs — promised vs written
12 guides exist: `02.01`, `02.02`, `02.02b`, `02.02c`, `02.03`, `02.04`, `02.05`, `02.07`, `02.08`,
`06.08`, `06.09`, `09.00`. **Every guide promised by a milestone was written.**

### C. GAPS FOUND BY THIS 1×1 (recorded, not hidden)
1. ⚠ **No consolidated benchmark ledger.** The standing rule says record the numbers each milestone; the
   changelog has them all, but the CHECKLIST only carried m50/m51/m55. **Fixed by §13a below** so the scaling
   trend is visible in one place.
2. ⚠ **Five milestones shipped code with no guide** (m48 node→tee, m50 vm-dup, m51 crypto↔tee, m52 metrics,
   m55 renames) — already recorded as Track-B debt in §12b (owed: `6.11`, `10.x` node ops, `9.11` monitoring).
   Confirmed still outstanding.
3. ⚠ **Parent-clause remainders** from §12b are unchanged and remain queue items 12–14.

### §13a BENCHMARK LEDGER (scaling trend, all milestones)

| Milestone | Lane-independence | Ratio (primary gate) | PoU verify-vs-reexecute | Verdict |
|---|---|---|---|---|
| m47 (first run) | 12,487 per-lane mean | 1.03 FLAT | 65–107× | baseline |
| m48 | 12,929 | 0.99 FLAT | 58.1–98.3× | no degradation |
| m49 | 11,008 ⚠ | 0.94 FLAT | 58.7–94× | **outlier — investigated m50** |
| m50 (N=3) | median 12,857 | FLAT | — | m49 confirmed container noise |
| m51 (N=3) | median 12,725 | FLAT | — | no degradation |
| m52 (N=3) | median 16,804 ⚠ | FLAT | — | **+30%: container quiet, not code** |
| m53 (N=3) | ~17,200 | 0.99/1.03/0.97 FLAT | — | no degradation |
| m54 (N=3) | ~17,200 | 1.00/1.03/1.00 FLAT | — | no degradation |
| m55 (N=3) | ~16,850 | 1.00/1.00/0.99 FLAT | — | no degradation |

**Two methodology corrections came out of this trend** (both already in the standing rules): N=3 + median
(m50, after the m49 false alarm), and **ratio-as-primary-gate because absolute bands are invalid across
container states** (m52, after the +30% swing on unchanged code). The ratio has been **FLAT in every single
run**, which is the claim that actually matters: per-lane cost does not grow with lane index.

### §13b m56 benchmark — and a third methodology refinement

Run: ratios **1.00 / 0.99 / 0.91**; absolute back to ~13,000 per-lane (container busier again, consistent
with the m52 finding that absolute figures track container state). **Median ratio 0.99 — in gate.**

⚠ **But the third run's 0.91 sits OUTSIDE the recorded 0.95–1.05 gate**, while the benchmark's own internal
threshold still labelled it FLAT. Reported here rather than hidden behind the median. Two things follow:
1. **The gate must be the MEDIAN OF RATIOS across N=3, not every individual ratio** — a single run's ratio
   carries the same per-sample noise (the run's own min/max spread) that made single-run absolute figures
   unreliable. Recorded as the rule.
2. **Our 0.95–1.05 gate is stricter than the benchmark's internal FLAT threshold.** Keep ours: the tighter
   bound is what would actually catch a real per-lane degradation, and a disagreement between the two is a
   signal to re-run, not to relax the bound.

**Verdict m56: median ratio 0.99, FLAT — no degradation.**


---

## §14 1×1 EXPECTATION AUDIT (m57) — §6.4z clause read line-by-line vs what we delivered

§13 asked "does the code exist". This asks the question actually posed: **for each item, did we deliver
everything the checklist expected around it?** The §6.4z clause was read sub-requirement by
sub-requirement. **One MAJOR gap found and fixed.**

### §6.4z sub-requirement ledger

| # | Expectation (verbatim intent) | Delivered? |
|---|---|---|
| z.1 | **execution runs the VM bytecode INSIDE `aevor-tee::runtime` (deterministic enclave)** | ⚠ **WAS NOT MET → FIXED m57** (below) |
| z.2 | produce an execution attestation | ☑ m41 |
| z.3 | `aevor-tee::attestation` 5-platform verify | ☑ m41/m42 |
| z.4 | `aevor-consensus` verifies it → finality | ☑ m42 |
| z.5 | config→tee | ☑ m43 |
| z.6 | security→tee (integrity/cross-platform) | ☐ **queue #6, open** |
| z.7 | move→tee (as bytecode primitive, not language-specific) | ☐ gated on §6.4m |
| z.8 | zk→tee (TeeEnhancedMpc) | ☐ gated on §6.4r/g/h |
| z.9 | bridge→tee | ☐ gated on §6.4n |
| z.10 | crypto→tee (keep superset) | ☑ m51 |
| z.11 | metrics→tee | ☑ m52 |
| z.12 | TEE-aaS `service`→node/api | ☐ gated on Subject 2 |
| z.13 | remove `aevor-vm::tee_integration` | ☑ m50 |
| z.14 | e2e-to-add ×7 (in-enclave-produces-attestation; consensus-verifies-per-platform ×5; multi-tee-consistency-majority; tee-service-QoS-failover; tee-runtime-deterministic-execution; anti-snooping; registry-fails-closed) | ☑ all 7 exist; **all now named in gate 5b** (m53) |
| z.15 | **Index: Part 3/9 TEE headline doc** | ⚠ **NOT WRITTEN** — 02.02b/02.02c/06.08/06.09 exist, but the headline TEE doc itself is still owed |

### ⚠ THE MAJOR GAP (z.1) — found by reading the clause, not the summary

The clause says *"`aevor-execution` **must execute the VM bytecode INSIDE `aevor-tee::runtime`**"*. What m41
actually built: `EnclaveExecutor` **held** a `TeeRuntime` and consulted it for `is_compliant()` /
`platform()` / `measurement()`, then called `self.inner.process_program_batch(...)` — i.e. **the bytecode ran
outside the runtime**. Worse, **`TeeRuntime` exposed no execution entry point at all**, so routing through it
was not even possible. The wiring *looked* complete (6 `aevor_tee` refs, attestation bound to the outcome —
all genuinely valuable) while the specific guarantee the clause demanded was absent.

**FIXED (m57):**
- **`TeeRuntime::execute(&determinism, workload)`** added — the entry point that was missing. It **refuses a
  non-compliant environment before the workload runs** (fails closed: the workload never executes, rather
  than executing and reporting afterwards) and hands the workload the **deterministic context** (seed +
  timing-variance elimination), which is what makes cross-platform attestation comparable at all.
  `determinism_for(seed)` derives that context.
- **`EnclaveExecutor` now executes THROUGH it** — the batch runs inside
  `runtime.execute(...)`, with the seed derived from the freshness nonce so two nodes executing the same
  batch in the same round derive the same context.
- **6 new runtime tests (aevor-tee 156 → 162):** a compliant runtime executes the workload · the workload
  **receives the deterministic context** (seed reaches it; timing variance eliminated) · **the same seed
  yields the same context on every platform** (the cross-platform comparability precondition) · different
  seeds differ · **a workload error propagates unchanged** (the runtime must not swallow or reinterpret it) ·
  **a non-compliant runtime refuses to execute at all — verified with a flag proving the workload NEVER ran**.
- aevor-execution 103, node 78, **e2e 42/42**, clippy 0. **Benchmark (execution path changed, so this
  mattered): ratios 1.00 / 1.00 / 0.98 — FLAT, no degradation.**

### Lesson recorded
"Refs exist and tests pass" is not the same as "the clause's guarantee holds". §13's code-state check would
never have caught this — only reading the expectation **line by line** did. Applied to the remaining queue
items: each must be audited against its clause's *wording*, not its headline.


---
---

# §15 MASTER GRANULAR CHECKLIST (built m58) — every §6.4 / §6.5 item broken down, tied to §7 triples

**Purpose.** §6.4 and §6.5 were written as dense prose clauses. m57 proved that reading a clause's *headline*
misses requirements buried in its wording (the core PoU "execute INSIDE the runtime" gap). This section
breaks **every** clause into individually-trackable sub-items so nothing can hide inside a paragraph.

**Tracking model (from §7): every capability is a TRIPLE — `code` / `e2e` / `doc`. An item is DONE only when
all three are ☑.** Sub-items below carry those three marks. A sub-item with code ☑ but e2e ☐ is *not done*.

**Legend:** ☑ done · ◐ partial · ☐ not started · ⛔ decided-not-to-do (with reason) · 🔒 blocked (on what)

---

## §15.0 Review-phase closure — status corrections

| Item | Status |
|---|---|
| §6.1 Review-and-merge `docs/review/00`–`28` (cat each in full) | ⛔ **CLOSED — not needed.** Superseded by the new `WHITEPAPER.md` + the canonical set. Marked complete per decision. |
| §6.2 Genuine 1×1 test review + WIRING AUDIT across ALL 23 crates | ☑ **DONE.** 12 ungated + 11 gated = 23/23, all 42 e2e, all 21 benchmarks, every module classified WIRED-NOW / TO-BE-WIRED / REMOVE. Evidence: `CHECKLIST_REVIEW_ARCHIVE.md`. |
| §6.3 Index 1×1 review | ☑ **DONE.** `00b` feature-area e2e map + `00c` per-item audit (~230 items, 11 MODIFY, 9 ADD). |
| §6.6 / §6.7 / §6.9 | ⛔ **CLOSED — not needed** (per decision). |
| §6.8 WHITEPAPER deep-chapter figure audit | ⛔ **CLOSED — not needed.** New whitepaper written from scratch supersedes it. |
| §6.10 "Only after 1–4 all ☑: begin code modifications" | ☑ **SATISFIED** — build phase is open and running (m41→m57). |
| **CURRENT PHASE** | **BUILD — executing §6.4 (a–aa) + §6.5 (a–h), tracked granularly below.** |

---

## §15.1 §6.4 BUILD ITEMS — full granular breakdown

### (a) aevor-vm Execution DAG — decide wire vs remove
| # | Sub-item | code | e2e | doc |
|---|---|---|---|---|
| a1 | DECISION: wire `ExecutionDagTracer` into attestation (vs remove + correct whitepaper) — **decided: WIRE, move into aevor-dag (see u1)** | ☑ decided | — | ☐ |
| a2 | Move `ExecutionDagTracer` into `aevor-dag` (canonical engine) | ☐ | ☐ | ☐ |
| a3 | e2e `execution_dag_commitment_verifies_execution_flow` | — | ☐ | — |
| a4 | Whitepaper "Double-DAG" reconciled with implementation | — | — | ☐ |

### (b) Consolidate aevor-vm parallel into aevor-dag
| # | Sub-item | code | e2e | doc |
|---|---|---|---|---|
| b1 | Move/merge `ObjectDagAnalyzer` into `aevor-dag` (compare-superset first) | ☐ | ☐ | ☐ |
| b2 | Move/merge aevor-vm scheduler into `aevor-dag` | ☐ | ☐ | ☐ |
| b3 | Delete the aevor-vm duplicates once superset merged | ☐ | — | — |

### (c) aevor-vm module decisions (each kept module needs e2e)
| # | Sub-item | code | e2e | doc |
|---|---|---|---|---|
| c1 | `privacy` vs subnet policy — decide + consolidate | ☐ | ☐ | ☐ |
| c2 | `move_runtime` — REMOVE (dup of aevor-move) | ☐ | — | — |
| c3 | `tee_integration` — REMOVE (dup of aevor-tee) | ☑ **m50** (capability merged first) | ☑ (platform-policy tests) | ☐ |
| c4 | `ContractRegistry` → Subject 6 | 🔒 Subject 6 | ☐ | ☐ |
| c5 | `cross_contract` — keep + e2e | ☐ | ☐ | ☐ |
| c6 | `objects` — keep + e2e | ☐ | ☐ | ☐ |
| c7 | `context` — keep + e2e | ☐ | ☐ | ☐ |
| c8 | `memory` — keep + e2e | ☐ | ☐ | ☐ |
| c9 | `jit` — keep + e2e (JIT hot bytecode in TEE) | ☐ | ☐ | ☐ |
| c10 | `stdlib` — keep + e2e | ☐ | ☐ | ☐ |

### (d) Gas sweet-spot — TOTAL through the full node path
| # | Sub-item | code | e2e | doc |
|---|---|---|---|---|
| d1 | e2e asserting TOTAL sweet-spot gas (~485 / ~5,650 / 24,461) through the full node path | — | ☐ | — |
| d2 | Reconcile/remove aevor-vm generic `GasEstimator` (21k) — production intrinsic source is `aevor-core::economics` | ☐ | ☐ | ☐ |
| d3 | Doc: which crate owns intrinsic gas (ties §6.5d) | — | — | ☐ |

### (e) REMOVE aevor-client::privacy (onion routing — unwanted scope)
| # | Sub-item | code | e2e | doc |
|---|---|---|---|---|
| e1 | Delete `aevor-client::privacy` (9 tests: onion routing / anonymous hops / traffic obfuscation) | ☐ | — | — |
| e2 | Doc note: AEVOR does not offer onion routing; clients handle their own network anonymity | — | — | ☐ |

### (f) Proof-system scope decision (aevor-zk)
| # | Sub-item | code | e2e | doc |
|---|---|---|---|---|
| f1 | DECISION: commit to the proof-system set (Bulletproofs named in WP; decide groth16 / halo2 / plonk / stark / recursive) | ☐ | — | ☐ |
| f2 | Wire the committed set; prune the rest | ☐ | ☐ | ☐ |
| f3 | Wire confidential amounts (Bulletproofs) into the confidential-DeFi tx path | ☐ | ☐ | ☐ |

### (g) MPC — BUILD + wire + e2e (dApp-level, Mode A)
| # | Sub-item | code | e2e | doc |
|---|---|---|---|---|
| g1 | Implement real `SecureAggregation` protocol (currently a marker struct) | ☐ | ☐ | ☐ |
| g2 | Implement real `PrivacyPreservingMpc` | ☐ | ☐ | ☐ |
| g3 | Implement real `TeeEnhancedMpc` + wire into the TEE-as-a-Service fabric | ☐ | ☐ | ☐ |
| g4 | Connect to confidential voting (governance/DAO tally without revealing ballots) | ☐ | ☐ | ☐ |
| g5 | Connect to collaborative analytics (AevorData Market) | ☐ | ☐ | ☐ |
| g6 | Connect to DeSci combined datasets (AevorResearch) | ☐ | ☐ | ☐ |
| g7 | Connect to cross-org aggregation | ☐ | ☐ | ☐ |
| g8 | e2e `mpc-secure-aggregation-without-revealing-inputs` | — | ☐ | — |
| g9 | e2e `tee-enhanced-mpc-in-fabric` | — | ☐ | — |
| g10 | e2e `confidential-voting-tally` | — | ☐ | — |
| g11 | Index Part 11.23 (MPC patterns) — BOTH modes | — | — | ☐ |

### (h) 5th privacy level `SecretShared` — native object-level MPC (Mode B) — COMMITTED
| # | Sub-item | code | e2e | doc |
|---|---|---|---|---|
| h1 | Add `SecretShared` to `aevor_core::privacy::PrivacyLevel` (4 → 5 levels) | ☐ | ☐ | ☐ |
| h2 | Extend object ownership for N-of-M multi-party objects | ☐ | ☐ | ☐ |
| h3 | Make `aevor-zk::mpc` operate on `ObjectId` (not abstract bytes) | ☐ | ☐ | ☐ |
| h4 | Enable: joint treasuries (balance no co-owner can see) | ☐ | ☐ | ☐ |
| h5 | Enable: sealed-bid auctions (bids secret-shared until reveal) | ☐ | ☐ | ☐ |
| h6 | Enable: threshold-controlled objects (N-of-M joint authorize/compute) | ☐ | ☐ | ☐ |
| h7 | Enable: confidential-voting tally objects (`SecureAggregation` on a shared object) | ☐ | ☐ | ☐ |
| h8 | e2e `secret-shared-object-updates-via-mpc` | — | ☐ | — |
| h9 | e2e `no-single-party-reads-value` | — | ☐ | — |
| h10 | e2e `threshold-object-authorize` | — | ☐ | — |
| h11 | Index Part 2.06 (4→5 levels) | — | — | ◐ *(index text corrected; guide owed)* |
| h12 | Index Part 10.15 (privacy-object-model + SecretShared/MPC-object) | — | — | ◐ *(index corrected; guide owed)* |

### (i) Wire aevor-security defense layer + reconcile slashing
| # | Sub-item | code | e2e | doc |
|---|---|---|---|---|
| i1 | REMOVE `aevor-security::slashing` (duplicate) | ☐ | — | — |
| i2 | Confirm `aevor-consensus::GraduatedSlashingPolicy` is the one canonical slasher | ☑ *(confirmed in review)* | ☑ *(e2e corruption→slash)* | ◐ |
| i3 | `aevor-config::SlashingConfig` kept as its params | ☑ | ☐ | ☐ |
| i4 | Wire `threat_detection` → node | ☐ | ☐ | ☐ |
| i5 | Wire `mitigation` → node | ☐ | ☐ | ☐ |
| i6 | Wire `byzantine` → node/consensus | ☐ | ☐ | ☐ |
| i7 | Wire `network_security` (DDoS/sybil/eclipse) → node + aevor-network | ☐ | ☐ | ☐ |
| i8 | Wire `tee_integrity` ↔ aevor-tee | ☐ | ☐ | ☐ |
| i9 | Wire `cross_platform` ↔ aevor-tee | ☐ | ☐ | ☐ |
| i10 | Wire `audit` → node | ☐ | ☐ | ☐ |
| i11 | Wire `validation` → node | ☐ | ☐ | ☐ |
| i12 | Verify `aevor-security::auth` vs `aevor-client::auth` boundary | ☐ | ☐ | ☐ |
| i13 | e2e `DDoS-rate-limit` | — | ☐ | — |
| i14 | e2e `sybil-resistance` | — | ☐ | — |
| i15 | e2e `eclipse-prevention` | — | ☐ | — |
| i16 | e2e `byzantine-coordinated-attack` | — | ☐ | — |
| i17 | e2e `TEE-integrity-inconsistency` | — | ☐ | — |
| i18 | e2e `cross-platform-5TEE-consistency` | — | ☐ | — |

### (j) Wire aevor-ns + decide DNS scope
| # | Sub-item | code | e2e | doc |
|---|---|---|---|---|
| j1 | Wire `registry` → node + aevor-api | ☐ | ☐ | ☐ |
| j2 | Wire `resolver` → node + aevor-api (name-resolution RPC) | ☐ | ☐ | ☐ |
| j3 | Wire `tee_discovery` → node | ☐ | ☐ | ☐ |
| j4 | Tie registry to the object model (domain = owned object) | ☐ | ☐ | ☐ |
| j5 | SCOPE DECISION: full DNS-compatible layer (records/zones/resolver/cache/DNSSEC/protocol) vs trim to registry + tee_discovery | ☐ | — | ☐ |
| j6 | Add tests to untested `multi_network` | ☐ | ☐ | — |
| j7 | Add tests to untested `privacy` | ☐ | ☐ | — |
| j8 | e2e `register-and-resolve` | — | ☐ | — |
| j9 | e2e `dnssec-verify-and-reject-tampered` | — | ☐ | — |
| j10 | e2e `tee-service-discovery` | — | ☐ | — |
| j11 | e2e `multi-network-domain` | — | ☐ | — |

### (k) Wire aevor-governance
| # | Sub-item | code | e2e | doc |
|---|---|---|---|---|
| k1 | Wire `proposals` → node + aevor-api | ☐ | ☐ | ☐ |
| k2 | Wire `voting` → node + aevor-api | ☐ | ☐ | ☐ |
| k3 | Wire `treasury` → node + aevor-api | ☐ | ☐ | ☐ |
| k4 | Wire `quorum` | ☐ | ☐ | ☐ |
| k5 | Wire `delegation` | ☐ | ☐ | ☐ |
| k6 | Wire on-chain execution of passed proposals | ☐ | ☐ | ☐ |
| k7 | Wire `parameters` changes → `aevor-config` (gas schedule, consensus thresholds, TEE allocation) | ☐ | ☐ | ☐ |
| k8 | Wire confidential voting to BOTH MPC modes (native SecretShared tally vs dApp-level SecureAggregation) | 🔒 g/h | ☐ | ☐ |
| k9 | Add tests to untested `timing` | ☐ | ☐ | — |
| k10 | Add tests to untested `upgrades` | ☐ | ☐ | — |
| k11 | Add tests to untested `validator_governance` | ☐ | ☐ | — |
| k12 | e2e `propose-vote-execute` | — | ☐ | — |
| k13 | e2e `quorum-met` / `quorum-not-met` | — | ☐ | — |
| k14 | e2e `treasury-spend-reserve` / `treasury-reject` | — | ☐ | — |
| k15 | e2e `private-vote-via-mpc` | — | ☐ | — |
| k16 | e2e `parameter-change-applies-to-config` | — | ☐ | — |
| k17 | e2e `protocol-upgrade` | — | ☐ | — |
| k18 | Doc: keep infrastructure governance distinct from the AevorTreasury/DAO dApp (app-layer) | — | — | ☐ |

### (l) Wire aevor-bridge + make its TEE/ZK claims real
| # | Sub-item | code | e2e | doc |
|---|---|---|---|---|
| l1 | Wire bridge → node/aevor-api (lock/mint records) | ☐ | ☐ | ☐ |
| l2 | Wire TEE-secured ops → aevor-tee | ☐ | ☐ | ☐ |
| l3 | Wire `ZkCrossChainProof` → aevor-zk | ☐ | ☐ | ☐ |
| l4 | CHAIN-SCOPE DECISION: commit to the mainnet chain set (EVM, Bitcoin/UTXO, Move) or stage them | ☐ | — | ☐ |
| l5 | Keep BOTH native-bridge and OpenAccord (pros/cons split captured §5.3b) | ☑ decided | ☐ | ☐ |
| l6 | e2e `lock-and-mint-wrapped` | — | ☐ | — |
| l7 | e2e `burn-and-unlock` | — | ☐ | — |
| l8 | e2e `cross-chain-state-verify` (EVM / Bitcoin / Move) | — | ☐ | — |
| l9 | e2e `relayer-consensus` | — | ☐ | — |
| l10 | e2e `ZK-cross-chain-proof` | — | ☐ | — |
| l11 | e2e `TEE-secured-transfer` | — | ☐ | — |
| l12 | Doc: distinguish from the Cross-Chain TEE Access Layer (separate capability) | — | — | ☐ |

### (m) EXECUTION-MODEL / LANGUAGE-TARGET + MULTI-FRONTEND
| # | Sub-item | code | e2e | doc |
|---|---|---|---|---|
| m1 | DECISION (resolved): bytecode is the canonical consensus ISA; languages are frontends | ☑ decided | — | ◐ *(whitepaper §7; guide owed)* |
| m2 | Sub-decision: custom bytecode (smaller TCB) vs WASM as canonical — **lean custom**, WASM as a frontend | ☑ leaning | — | ☐ |
| m3 | Design the 18-instruction e2e-minimal ISA into a real contract ISA | ☐ | ☐ | ☐ |
| m4 | Remove `aevor-vm::move_runtime` (duplicate) — same as c2 | ☐ | — | — |
| m5 | Make `aevor-move`'s compiler target aevor-vm's canonical codec (Option A) | ☐ | ☐ | ☐ |
| m6 | Build the shared **AEVOR IR** (LLVM-style: frontends → IR → bytecode) | ☐ | ☐ | ☐ |
| m7 | IR/bytecode enforce: object model | ☐ | ☐ | ☐ |
| m8 | IR/bytecode enforce: the 5 privacy levels (incl. SecretShared) | 🔒 h1 | ☐ | ☐ |
| m9 | IR/bytecode enforce: TEE primitives (`TeeEnter`/`TeeAttest`) | ☐ | ☐ | ☐ |
| m10 | IR/bytecode enforce: gas metering | ☑ *(per-opcode exists)* | ☑ | ◐ |
| m11 | IR/bytecode enforce: determinism + cross-TEE-platform portability | ◐ *(runtime determinism m57)* | ☑ *(m57 tests)* | ☐ |
| m12 | Frontend 1: **Move** (aevor-move — resource model, Aptos/Sui ecosystem) | ◐ built, off-path | ☐ | ☐ |
| m13 | Frontend 2: **Rust eDSL** (ink!/anchor-style) | ☐ | ☐ | ☐ |
| m14 | Frontend 3: **WASM path** — deterministic-WASM → bytecode transpiler (opens Rust/C/C++/AssemblyScript/TinyGo/Zig) | ☐ | ☐ | ☐ |
| m15 | Frontend 4: **Solidity/EVM** — Solidity→IR→bytecode or EVM-bytecode compat layer (note: EVM account model must map onto AEVOR object+privacy model — larger effort) | ☐ | ☐ | ☐ |
| m16 | Frontend 5 (optional): **AEVOR-native high-level language** (declare SecretShared objects, TEE-service calls) | ☐ | ☐ | ☐ |
| m17 | Per-frontend requirement: deterministic lowering | ☐ | ☐ | ☐ |
| m18 | Per-frontend requirement: express objects + 5 privacy levels + TEE calls + metered gas | ☐ | ☐ | ☐ |
| m19 | Conformance: equivalent programs in any language → equivalent bytecode behaviour | ☐ | ☐ | ☐ |
| m20 | PRIORITY (testnet-first): Move + Rust eDSL + WASM core three first; Solidity/EVM + AEVOR-native follow | ☑ decided | — | ☐ |
| m21 | e2e `compile-move-and-execute-on-vm` | — | ☐ | — |
| m22 | e2e `compile-rust-edsl-and-execute` | — | ☐ | — |
| m23 | e2e `compile-wasm-and-execute` | — | ☐ | — |
| m24 | e2e `compile-solidity-and-execute` | — | ☐ | — |
| m25 | e2e `move-privacy-annotation-enforced` (incl. 5th SecretShared) | — | ☐ | — |
| m26 | e2e cross-language conformance suite (identical results for equivalent programs) | — | ☐ | — |
| m27 | Index: **Languages & Compiler doc set (Part 3)** — IR, each frontend, shared bytecode target, object/privacy/TEE model expression (ties §6.5h) | — | — | ☐ |

### (n) Bridge chain coverage — COMMITTED chain set
| # | Sub-item | code | e2e | doc |
|---|---|---|---|---|
| n1 | **Solana** adapter (Sealevel accounts + ed25519 + state proofs) — today only a config string, no adapter | ☐ | ☐ | ☐ |
| n2 | **Cosmos/IBC** adapter (Tendermint light client + IBC) | ☐ | ☐ | ☐ |
| n3 | **Polkadot/Substrate** adapter (GRANDPA/parachain proofs) | ☐ | ☐ | ☐ |
| n4 | **NEAR** adapter (light client) | ☐ | ☐ | ☐ |
| n5 | Keep existing **EVM** adapter | ☑ built | ☐ | ☐ |
| n6 | Keep existing **Bitcoin/UTXO** adapter | ☑ built | ☐ | ☐ |
| n7 | Keep existing **Move/Aptos-Sui** adapter | ☑ built | ☐ | ☐ |
| n8 | Each chain = own verification module + light-client/proof logic | ☐ | ☐ | ☐ |
| n9 | e2e `cross-chain-state-verify-{solana,cosmos,polkadot,near,evm,bitcoin,move}` (7) | — | ☐ | — |
| n10 | OpenAccord (chain-agnostic) covers anything without a native adapter | ☐ | ☐ | ☐ |

### (o) Wire aevor-faucet to the node HTTP API (with Subject 2)
| # | Sub-item | code | e2e | doc |
|---|---|---|---|---|
| o1 | Faucet server funds addresses via the node HTTP submission interface (aevor-api/NodeServer) | 🔒 Subject 2 | ☐ | ☐ |
| o2 | Confirm mainnet-gating (testnet/devnet only) | ☑ *(correct today)* | ☐ | ☐ |
| o3 | Add tests to untested `metrics` | ☐ | ☐ | — |
| o4 | Add tests to untested `validator_coordination` | ☐ | ☐ | — |
| o5 | e2e `faucet-dispenses-on-testnet` | — | ☐ | — |
| o6 | e2e `faucet-rejects-mainnet` | — | ☐ | — |
| o7 | e2e `pow-challenge-verify` | — | ☐ | — |
| o8 | e2e `cooldown-blocks-repeat` | — | ☐ | — |
| o9 | e2e `rate-limit-over-threshold` | — | ☐ | — |

### (p) Wire aevor-metrics + REMOVE over-engineered privacy
| # | Sub-item | code | e2e | doc |
|---|---|---|---|---|
| p1 | DELETE `differential_privacy` module (DP noise protects a non-problem, harms operability) | ☐ | — | — |
| p2 | DELETE `privacy` (DP) module | ☐ | — | — |
| p3 | Doc: metrics-privacy guarantee is a **collection-scope constraint** (never collect user tx/object content — already true), not a mechanism | — | ☑ *(enforced by m52 non-leakage test)* | ☐ |
| p4 | Wire collector into node | ☐ | ☐ | ☐ |
| p5 | Wire metrics endpoint into aevor-api | 🔒 Subject 2 | ☐ | ☐ |
| p6 | `performance` module = observability for the e2e-established scaling (TPS/parallelism/gas throughput); correlate with benchmarks | ◐ *(ExecutionOutcomeCollector m55)* | ☐ | ☐ |
| p7 | Add tests to kept untested `performance` | ☑ **m55** | ☑ | ☐ |
| p8 | Add tests to kept untested `consensus` | ☐ | ☐ | — |
| p9 | Add tests to kept untested `network` | ☐ | ☐ | — |
| p10 | Add tests to kept untested `tee` | ☑ **m52** | ☑ | ☐ |
| p11 | Clarify `anomaly` vs aevor-security `threat_detection` boundary | ☐ | — | ☐ |
| p12 | e2e `metrics-collected-from-node` | — | ☐ | — |
| p13 | e2e `performance-tps-correlates-with-bench` | — | ☐ | — |
| p14 | e2e `anomaly-detected` | — | ☐ | — |
| p15 | Index: Metrics/Observability doc — drop the DP framing | — | — | ☐ |

### (q) SUBJECT 2 — wire aevor-api → aevor-client → node (headline interface work)
| # | Sub-item | code | e2e | doc |
|---|---|---|---|---|
| q1 | Wire the API surface (REST) to aevor-client `Client` (over `TcpNodeConnection`) → NodeServer/engine | ☐ | ☐ | ☐ |
| q2 | Wire GraphQL surface | ☐ | ☐ | ☐ |
| q3 | Wire gRPC surface | ☐ | ☐ | ☐ |
| q4 | Wire WebSocket surface | ☐ | ☐ | ☐ |
| q5 | Wire middleware + rate limiting | ☐ | ☐ | ☐ |
| q6 | Wire auth | ☐ | ☐ | ☐ |
| q7 | Wire routing (multi-network) | ☐ | ☐ | ☐ |
| q8 | aevor-api standalone binary = the RPC/API server | ◐ shell | ☐ | ☐ |
| q9 | Add tests to untested `auth` | ☐ | ☐ | — |
| q10 | Add tests to untested `graphql` | ☐ | ☐ | — |
| q11 | Add tests to untested `versioning` | ☐ | ☐ | — |
| q12 | Add tests to untested `privacy_responses` | ☐ | ☐ | — |
| q13 | Verify `privacy_responses` vs node-level privacy (don't double-enforce) | ☐ | ☐ | ☐ |
| q14 | e2e `api-submit-transaction` | — | ☐ | — |
| q15 | e2e `api-query-object` | — | ☐ | — |
| q16 | e2e `api-websocket-subscribe` | — | ☐ | — |
| q17 | e2e `api-rate-limit` | — | ☐ | — |
| q18 | e2e `api-auth` | — | ☐ | — |
| q19 | e2e `api-multi-network-routing` | — | ☐ | — |
| q20 | e2e `api-privacy-response-respects-object-level` | — | ☐ | — |
| q21 | **This crate IS the Part 4 (RPC/API) index doc set — 28 docs, co-created with the wiring** | — | — | ☐ |
| q22 | Brings the faucet online (faucet→api→node) — ties (o) | 🔒 q1 | ☐ | ☐ |

### (r) Consolidate the foundation (aevor-core abstractions) — ADOPT the superset
| # | Sub-item | code | e2e | doc |
|---|---|---|---|---|
| r1 | Adopt `aevor_core::error` workspace-wide (domain taxonomy + `is_transient()` + `is_security_violation()`) | ☐ | ☐ | ☐ |
| r2 | Keep any per-crate error variant not covered by core | ☐ | — | — |
| r3 | Adopt `traits` — make impls implement the 14 traits (Verifiable, TeeCompatible, BlockchainObject, Parallelizable, PrivacyAware, Committable, Executable, Metered, Serializable, StateAccessible, NetworkPropagatable, CrossPlatformConsistent, MathematicallyVerifiable) | ☐ | ☐ | ☐ |
| r4 | Implement `core::traits::Parallelizable` on aevor-dag `ReadWriteSet` | ☐ | ☐ | ☐ |
| r5 | Make aevor-consensus USE `core::validator::ValidatorInfo` (rich model) | ☐ | ☐ | ☐ |
| r6 | Keep aevor-consensus `validator_set` set-ops (Rotation / SetUpdate / WeightedSelection) = UNION | ☐ | ☐ | ☐ |
| r7 | Confirm aevor-dag `dependency` is the canonical conflict/parallel engine | ☑ *(confirmed)* | ☑ | ◐ |
| r8 | Move aevor-vm `parallel`'s Execution-DAG into the canonical engine BEFORE deleting the dup (= a2/b1) | ☐ | ☐ | ☐ |
| r9 | Reconcile core `block::MicroDagEntry` / `execution::ParallelPlan` / `coordination::ParallelCoordination` as primitives composing with the engine | ☐ | ☐ | ☐ |
| r10 | Confirm `core::privacy::MixedPrivacy` canonical (aevor-vm dup removed) | ☐ | ☐ | ☐ |
| r11 | Add the 5th `SecretShared` PrivacyLevel here (= h1) | ☐ | ☐ | ☐ |
| r12 | **METHOD (applies to every consolidation): compare feature-by-feature, merge the SUPERSET, then delete** | ☑ *(in force since m49)* | — | ☑ |
| r13 | Preserve asymmetry: aevor-metrics `anomaly` vs aevor-security `threat_detection` — diff, keep union | ☐ | — | ☐ |
| r14 | Preserve asymmetry: aevor-api `auth` vs aevor-client `auth` — diff, keep union (= i12/q6) | ☐ | — | ☐ |

### (s) aevor-crypto overlaps — compare-and-merge, fix stale doc
| # | Sub-item | code | e2e | doc |
|---|---|---|---|---|
| s1 | **Merkle** — RESOLVED: layered + SELECTIVE, not a dup. PRESERVE the selective sparse-Merkle scaling design | ☑ *(resolved in review)* | ☑ | ◐ |
| s2 | Merkle cleanup: storage re-exports crypto cleanly (no capability drop) | ☐ | ☐ | ☐ |
| s3 | **Pedersen** union — crypto::commitment vs crypto::proofs::pedersen vs aevor-zk::commitments | ☐ | ☐ | ☐ |
| s4 | **Proof systems** — core::crypto metadata vs crypto::proofs verify vs aevor-zk impl (zk canonical, keep unique metadata/verify) | ☐ | ☐ | ☐ |
| s5 | **Attestation/TEE** — crypto::attestation + tee/nitro vs aevor-tee | ☑ **m51** *(layered, not merged — flag corrected; Nitro pin aliased to single source)* | ☑ | ☐ |
| s6 | Fix lib.rs "200,000+ TPS" stale claim | ☑ **m54** *(+ 2 worse instances in node/src/main.rs incl. the startup banner)* | — | ☑ |
| s7 | Keep `bls` (O(1) finality), `agility` (schemes), `account` quantum-safe migration as-is | ☑ | ☑ | ◐ |

### (t) Wire aevor-storage higher-level stores + PRESERVE the selective Merkle
| # | Sub-item | code | e2e | doc |
|---|---|---|---|---|
| t1 | Wire `versioned` (optimistic-lock, rejection-not-retry — matches the conflict architecture) | ☐ | ☐ | ☐ |
| t2 | Wire `objects` | ☐ | ☐ | ☐ |
| t3 | Wire `blocks` | ☐ | ☐ | ☐ |
| t4 | Wire `transactions` | ☐ | ☐ | ☐ |
| t5 | Wire `validators` | ☐ | ☐ | ☐ |
| t6 | Wire `encrypted` (Private/Confidential state) | ☐ | ☐ | ☐ |
| t7 | Wire `indexing` (owner/type/privacy — for API queries) | ☐ | ☐ | ☐ |
| t8 | Wire `snapshots` (fast sync) | ☐ | ☐ | ☐ |
| t9 | Wire `pruning` (state growth) | ☐ | ☐ | ☐ |
| t10 | Wire `cache` (reads) | ☐ | ☐ | ☐ |
| t11 | **KEEP the selective `Sorted`(default)-vs-`Sparse` Merkle dispatch — do NOT collapse** | ☑ *(preserved)* | ☑ | ◐ |
| t12 | e2e `object-store-persistence` | — | ☐ | — |
| t13 | e2e `versioned-conflict-rejection` | — | ☐ | — |
| t14 | e2e `sparse-vs-sorted-merkle-selective` | — | ☐ | — |
| t15 | e2e `snapshot-fast-sync` | — | ☐ | — |
| t16 | e2e `pruning-state-growth` | — | ☐ | — |
| t17 | e2e `indexing-query` | — | ☐ | — |
| t18 | e2e `encrypted-store-for-confidential` | — | ☐ | — |
| t19 | Index Part 10 | — | — | ☐ |

### (u) aevor-dag — Execution-DAG in + rename + Parallelizable
| # | Sub-item | code | e2e | doc |
|---|---|---|---|---|
| u1 | Move `aevor-vm::parallel::ExecutionDagTracer` INTO aevor-dag (owns micro+macro+Execution DAGs) | ☐ | ☐ | ☐ |
| u2 | Delete the aevor-vm duplicate half after the move | ☐ | — | — |
| u3 | Rename `speculative` → `pre_execution` | ☑ **m55** | ☑ | ☐ |
| u4 | Implement `core::traits::Parallelizable` on `ReadWriteSet` (= r4) | ☐ | ☐ | ☐ |
| u5 | Tidy internal conflict representation (dependency/conflict/micro_dag use one consistently) | ☐ | ☐ | ☐ |
| u6 | e2e `execution-dag-attestation` | — | ☐ | — |
| u7 | e2e `fork-resolution-determinism` | — | ☑ *(macro-DAG e2e exists)* | — |
| u8 | Index: the **Dual-DAG (→ Triple-DAG) headline doc** | — | — | ◐ *(02.03 written; Triple-DAG section owed after u1)* |

### (v) aevor-execution — wire the full framework + rename + build the stub
| # | Sub-item | code | e2e | doc |
|---|---|---|---|---|
| v1 | Wire `multi_tee` (distributed execution + cross-platform consistency) | ☑ **m49** *(consolidated to canonical)* | ☑ | ☑ *(06.08)* |
| v2 | Wire `privacy_boundaries` (mixed-privacy execution across the 5 levels) | ☐ | ☐ | ☐ |
| v3 | Wire `scheduler` (resource-aware lane scheduling + priority — further scaling) | ☐ | ☐ | ☐ |
| v4 | Wire `pipeline` (7-stage) | ☐ | ☐ | ☐ |
| v5 | Wire `aggregation` (fuller) | ☐ | ☐ | ☐ |
| v6 | Wire `lifecycle` (contract lifecycle + upgrades, Subject 6) | 🔒 Subject 6 | ☐ | ☐ |
| v7 | Wire `cross_contract` (→ the Execution-DAG) | ☐ | ☐ | ☐ |
| v8 | Rename `rollback` → `rejection` | ☑ **m55** | ☑ | ☐ |
| v9 | `speculative` (execution) REDUNDANT → fold rejection-rate into aevor-metrics or delete | ☑ **m55** *(folded into `ExecutionOutcomeCollector`, then deleted)* | ☑ | ☐ |
| v10 | Rename `aevor-dag::speculative` → `pre_execution` (= u3) | ☑ **m55** | ☑ | ☐ |
| v11 | Build the `context_factory` stub | ☑ **m55** | ☑ | ☐ |
| v12 | Dedupe `metrics` vs aevor-metrics (execution EMITS → aevor-metrics COLLECTS) | ☑ **m55** | ☑ | ☐ |
| v13 | DECISION: evolve ComposedExecutor into/with the full pipeline vs keep composed + wire modules — keep capabilities either way | ☐ | — | ☐ |
| v14 | e2e `multi-tee-distributed-consistency` | — | ☑ *(m49/m53 gated)* | — |
| v15 | e2e `privacy-boundary-enforcement` | — | ☐ | — |
| v16 | e2e `cross-contract-call` | — | ☐ | — |
| v17 | e2e `resource-aware-scheduling` | — | ☐ | — |
| v18 | e2e `contract-upgrade` | — | ☐ | — |
| v19 | Index Part 3/10 Execution Pipeline | — | — | ☐ |

### (w) aevor-consensus — wire multi-validator PoU + resolve overlaps
| # | Sub-item | code | e2e | doc |
|---|---|---|---|---|
| w1 | `engine` + `slashing` wired (single-node e2e) | ☑ | ☑ | ◐ |
| w2 | `slashing` is CANONICAL → remove aevor-security::slashing (= i1) | ☐ | — | — |
| w3 | Keep aevor-config `SlashingConfig` as params (= i3) | ☑ | ☐ | ☐ |
| w4 | Keep `security_levels` / SecurityLevelAccelerator (Minimal→Full + escalation + topology) | ☑ **m46 wired + enforced** | ☑ | ☑ *(02.05)* |
| w5 | Wire multi-validator: attestation verification | ☑ **m42** *(single-node; multi-validator pending)* | ◐ | ☑ *(02.02c)* |
| w6 | Wire multi-validator: finality gadget | ◐ | ☐ | ☐ |
| w7 | Wire multi-validator: timing/clock | ☐ | ☐ | ☐ |
| w8 | Wire multi-validator: checkpoint + long-range protection | ☐ | ☐ | ☐ |
| w9 | Wire multi-validator: byzantine detection/isolation | ☐ | ☐ | ☐ |
| w10 | Wire multi-validator: validator rotation/selection | ☐ | ☐ | ☐ |
| w11 | Wire multi-validator: consensus economics | ☐ | ☐ | ☐ |
| w12 | Overlap: frontier 3-way (core::state=type / dag=advancement / consensus=proof) → consolidate dag+consensus into ONE frontier engine | ☐ | ☐ | ☐ |
| w13 | Overlap: attestation (crypto/tee/consensus layered — no re-impl) | ☑ **m51** | ☑ | ☐ |
| w14 | Overlap: byzantine (consensus-participation vs aevor-security pattern — complementary) | ☐ | ☐ | ☐ |
| w15 | Overlap: validator_set (use core::validator rich model + these set ops) (= r5/r6) | ☐ | ☐ | ☐ |
| w16 | Overlap: economics (config/core/consensus layered) | ☐ | ☐ | ☐ |
| w17 | e2e `multi-validator-attestation-finality` | — | ☐ | — |
| w18 | e2e `security-level-escalation` | — | ☑ **m46** | — |
| w19 | e2e `validator-rotation` | — | ☐ | — |
| w20 | e2e `byzantine-isolation` | — | ☐ | — |
| w21 | e2e `checkpoint-long-range` | — | ☐ | — |
| w22 | e2e `BLS-finality-aggregation` | — | ☑ *(bench + e2e)* | — |
| w23 | Index: **Part 2 PoU consensus headline doc** | — | — | ◐ *(02.01/02.02/02.04 written; headline doc owed)* |
| w24 | 🔒 NOTE: multi-validator items need a multi-validator testnet/devnet | — | — | — |

### (x) Parallel-threshold benchmark tuning + e2e scaling verification
| # | Sub-item | code | e2e | doc |
|---|---|---|---|---|
| x1 | Benchmark the sequential→parallel crossover on real MULTI-CORE hardware | ☐ 🔒 *(nproc=1 here)* | — | ☐ |
| x2 | Tune `PARALLEL_CONFLICT_THRESHOLD` (currently hardcoded ~4096) or make it adaptive/config-driven | ☐ | ☐ | ☐ |
| x3 | Add a benchmark showing the parallel pass actually BEATS sequential above the tuned point | ☐ | — | ☐ |
| x4 | KEEP the equivalence e2e (`parallel_conflict_detection_matches_sequential_above_threshold`) as the correctness guard | ☑ | ☑ | ◐ |
| x5 | Revisit other hardcoded scaling constants as benchmark-tunable: lane counts | ☐ | ☐ | ☐ |
| x6 | …batch sizes | ☐ | ☐ | ☐ |
| x7 | …cache sizes | ☐ | ☐ | ☐ |
| x8 | Note in §5.4 that all current benches run DEBUG at nproc=1 — real numbers need a multi-core release run | ☑ *(recorded)* | — | ☑ |

### (y) aevor-network — wire the full stack + resolve overlaps
| # | Sub-item | code | e2e | doc |
|---|---|---|---|---|
| y1 | `transport` — make PLUGGABLE: light TCP (loopback/local/dev/fallback) + TLS/QUIC (production) + RDMA (where available); benchmark which wins per path | ☐ | ☐ | ☐ |
| y2 | `routing` — topology-aware (90–95% bandwidth) | ☐ | ☐ | ☐ |
| y3 | `rdma` — zero-copy high-throughput | ☐ | ☐ | ☐ |
| y4 | `geographic` — DECISION: replace claimed-location with passive-RTT peer scoring + diversity constraints; MEASURE the benefit; **DROP if negligible** | ☑ decided | ☐ | ☐ |
| y5 | `discovery` — bootstrap + anonymous DHT | ☐ | ☐ | ☐ |
| y6 | `propagation` — fanout/TTL | ☐ | ☐ | ☐ |
| y7 | `bandwidth` — rate-limit/shaping | ☐ | ☐ | ☐ |
| y8 | `availability` — erasure-coded data availability (Reed-Solomon/GF256) | ☐ | ☐ | ☐ |
| y9 | `topology` — peer scoring | ☐ | ☐ | ☐ |
| y10 | Resolve DDoS/sybil/eclipse overlap: network::bandwidth (rate-limit primitive) + security::network_security (detection) → wire together, KEEP BOTH | ☐ | ☐ | ☐ |
| y11 | Decide `privacy` scope (network-metadata obfuscation / timing jitter — need vs performance; distinct from object privacy; possibly over-scope like onion routing) | ☐ | — | ☐ |
| y12 | Dedupe `metrics` vs aevor-metrics::network | ☐ | ☐ | ☐ |
| y13 | Test `protocol` (untested) | ☐ | ☐ | — |
| y14 | e2e `rdma-zero-copy` | — | ☐ | — |
| y15 | e2e `topology/geographic-routing` | — | ☐ | — |
| y16 | e2e `erasure-coded-availability-recovery` | — | ☐ | — |
| y17 | e2e `peer-discovery` | — | ☐ | — |
| y18 | Index Part 8 networking | — | — | ☐ |

### (z) ⭐ aevor-tee — wire the real TEE engine to the PoU (14-point map)
| # | Sub-item | code | e2e | doc |
|---|---|---|---|---|
| z1 | **execution executes VM bytecode INSIDE `aevor-tee::runtime`** (deterministic enclave) | ☑ **m57** *(`TeeRuntime::execute`; was NOT met by m41)* | ☑ | ☐ |
| z2 | …and PRODUCES an execution attestation | ☑ **m41** | ☑ | ☑ *(02.02b)* |
| z3 | → `aevor-tee::attestation` 5-platform verify | ☑ **m41/m42** | ☑ | ☑ |
| z4 | → `aevor-consensus` verifies it → finality | ☑ **m42** | ☑ | ☑ *(02.02c)* |
| z5 | config→tee (TeeConfig) | ☑ **m43** | ☑ | ☑ *(06.09)* |
| z6 | security↔tee (integrity / cross-platform) | ☐ **queue #6 — NEXT** | ☐ | ☐ |
| z7 | move→tee (`tee_extensions`) — as a BYTECODE-level primitive, not language-specific | 🔒 m | ☐ | ☐ |
| z8 | zk→tee (`TeeEnhancedMpc`) — bytecode/host surface | 🔒 g3 | ☐ | ☐ |
| z9 | bridge→tee | 🔒 l2 | ☐ | ☐ |
| z10 | crypto↔tee (attestation/acceleration, keep superset) | ☑ **m51** | ☑ | ☐ |
| z11 | metrics→tee | ☑ **m52** | ☑ | ☐ |
| z12 | TEE-aaS `service` → node/api | 🔒 Subject 2 | ☐ | ☐ |
| z13 | remove `aevor-vm::tee_integration` (dup) | ☑ **m50** | ☑ | ☐ |
| z14 | node ← tee (runtime / isolation / anti_snooping / registry / evidence) | ☑ **m48** | ☑ | ☐ |
| z15 | e2e `in-enclave-execution-produces-attestation` | — | ☑ | — |
| z16 | e2e `consensus-verifies-real-tee-attestation-per-platform` (all 5) | — | ☑ | — |
| z17 | e2e `multi-tee-consistency-majority` | — | ☑ | — |
| z18 | e2e `tee-service-allocation-QoS-failover` | — | ☑ *(gated m53)* | — |
| z19 | e2e `tee-runtime-deterministic-execution` | — | ☑ | — |
| z20 | e2e `anti-snooping` | — | ☑ *(gated m53)* | — |
| z21 | e2e `registry-fails-closed` | — | ☑ *(gated m53)* | — |
| z22 | **Index: Part 3/9 TEE headline doc (the PoU foundation)** | — | — | ☐ **still owed** |

### (aa) node — wire the integration gaps + sharded mode
| # | Sub-item | code | e2e | doc |
|---|---|---|---|---|
| aa1 | Wire the `aevor_tee` edge at the integration point | ☑ **m48** | ☑ | ☐ |
| aa2 | Wire the `aevor_network` edge (pluggable transport per §6.4y) | ☐ | ☐ | ☐ |
| aa3 | Wire **sharded mode** (`sharding` is monolithic today — deterministic object→shard + cross-shard coordination already built) | ☐ | ☐ | ☐ |
| aa4 | Benchmark cross-shard cost | ☐ | — | ☐ |
| aa5 | Keep the selective MerkleBackend | ☑ | ☑ | ◐ |
| aa6 | Tune `PARALLEL_CONFLICT_THRESHOLD` (= x2) | ☐ | ☐ | ☐ |
| aa7 | e2e `sharded-mode-cross-shard` | — | ☐ | — |
| aa8 | e2e `light-node-checkpoint-sync` | — | ☐ | — |
| aa9 | e2e `subnet-fee-models` | — | ☐ | — |
| aa10 | e2e `multi-node-consensus` | — | ☐ | — |
| aa11 | Index Part 10/11 node operations | — | — | ☐ **owed (Track-B debt)** |

---

## §15.2 §6.5 INDEX-DOC GAPS — granular

| # | Doc to create | Status |
|---|---|---|
| 6.5a | **Execution Composition doc** — `node → aevor-execution::ComposedExecutor → aevor-vm` | ☐ |
| 6.5b | **Crate-boundary / wiring map doc** — who owns which capability, wired vs standalone (parallel↔aevor-dag, privacy↔subnet, move_runtime↔aevor-move overlaps) | ☐ |
| 6.5c | **Double DAG doc** — Object DAG (aevor-dag, wired) + Execution DAG (aevor-vm `ExecutionDagTracer`, unwired) + the wiring decision | ◐ *(02.03 covers dual-DAG; Execution-DAG half owed with u1)* |
| 6.5d | **Gas/tokenomics correlation doc** — VM execution gas + intrinsic gas → the sweet-spot numbers, and which crate owns intrinsic gas. **Also fix stale comment `composed/mod.rs:17`** | ☐ |
| 6.5e | **Interface primitives → RPC/API map** — how aevor-client's query/subscription/auth/connection/multi_network/light_client primitives become Part 4 (RPC/API) + Part 3 (SDK), co-created with Subject 2 | ☐ 🔒 q |
| 6.5f | **Object-level MPC in the index — BOTH modes.** Part 11.23 documents the dApp-level MPC-orchestrator pattern AND native object-level MPC (`SecretShared`) + selection criteria (pros/cons, like native-bridge vs OpenAccord). **Add a new Part 11.x for object-level-MPC dApps** (Sealed-bid Auction, Joint/Threshold Treasury, Confidential Payroll, Dark-Pool/OTC, Private Prediction, Threshold Custody). Add the 5th privacy level to Part 2.06 (4→5), Part 3.08, Part 10.15. Update the confidential dApps to note their mode | ◐ *(index entries corrected; the docs themselves owed)* |
| 6.5g | **Security Operations doc set (Part 9)** — threat detection, attack mitigation, network defense (DDoS/sybil/eclipse), TEE integrity, cross-platform (5-TEE) consistency, security audit trail. Note: SecurityLevel progression (Minimal→Full) is aevor-consensus, documented under Part 2/security-model | ◐ *(09.00 invariants written; the set owed)* |
| 6.5h | **Languages & Compiler doc set (Part 3)** — shared AEVOR IR, canonical bytecode target, each frontend (Move, Rust eDSL, WASM path [Rust/C/C++/AssemblyScript/TinyGo/Zig], Solidity/EVM-compat, optional AEVOR-native) with how each expresses the object model, the 5 privacy levels (incl. SecretShared), TEE calls, and gas. Include the cross-language conformance model | ☐ *(= m27)* |

---

## §15.3 §7 UNIFIED CAPABILITY TRACKING — updated to current state

**Rule restated: a capability is DONE only when code ☑ AND e2e ☑ AND doc ☑.**

### Core engine
| capability | code | e2e | doc | change since original §7 |
|---|---|---|---|---|
| Consensus (PoU) | ☑ | ☑ | ◐ | + PoU gate (m42), escalation enforced (m46) |
| Native VM execution | ☑ *(now gated)* | ☑ | ◐ | gate extended to 23 crates (m40) |
| Micro/macro-DAG scaling (Object DAG) | ☑ | ☑ | ☑ *(02.03)* | doc written |
| **Execution DAG (flow-proof)** | ⚠ still aevor-vm `ExecutionDagTracer`, UNWIRED | ☐ | ☐ | **unchanged — queue item (a2/u1)** |
| Move integration | ◐ off-path | ☐ | ◐ | unchanged |
| "Move-first" execution | ⚠ wired VM runs CUSTOM bytecode | — | ◐ | resolved as multi-frontend (m) |
| Settlement & economics | ☑ | ☑ | ◐ | — |
| Multi-lane / double-spend | ☑ | ☑ | ◐ | — |
| State sharding | ☑ *(monolithic mode)* | ☑ | ◐ | sharded mode still ☐ (aa3) |
| Cross-round pipelining | ☑ | ☑ | ◐ | — |
| Network wire / transport | ☑ | ☑ | ◐ | full stack still ☐ (y) |
| TEE attestation (5 platforms) | ☑ | ☑ | ☑ | **now WIRED to PoU (m41/42/57)** |
| Fee market / congestion | ☑ | ☑ | ☑ | — |
| Subnets (perm/fee/privacy) | ☑ | ☑ | ◐ | — |
| Range proofs / ZK (confidential amounts) | ◐ unwired | ☐ | ◐ | unchanged (f3) |
| **MPC — TWO modes** | ◐ both to build | ☐ | ☐ | unchanged (g + h) |
| Proof-system scope | ⚠ 6 systems undecided | — | — | unchanged (f1) |
| Security layer | ☑ *(now gated)* | ☐ verify | ☐ | **queue #6 next (i)** |
| BLS finality (O(1)) | ☑ | ☑ | ☑ | **measured flat to 50k validators (m47)** |
| Metrics | ☑ *(now gated)* | ◐ | ☐ | + TEE + execution collectors (m52/m55) |
| Wallet & keys | ☑ | ☑ | ☑ | **DONE** |

### Interface & node ops (co-creation targets)
| capability | code | e2e | doc | subject |
|---|---|---|---|---|
| CLI keys | ☑ | ☑ | ☑ | **done** |
| CLI other groups (node/validator/network/gov/tee/config/status) | ⚠ stubs | ☐ | ☐ | 2–4 |
| External tx submission (client lib) | ☑ | ☑ | ☐ | done at lib layer |
| Expose submission via aevor CLI + aevor-api | ⚠ shells | ☐ | ☐ | **2 (queue #7/#8)** |
| Client primitives (query/subscription/auth/connection/multi_network/light_client/tx-poll) | ☑ built | ☐ | ☐ | 2 |
| Client-side network privacy (onion) | ⚠ **REMOVE** | — | — | **e1** |
| API server (aevor-api) | ◐ shell | ☐ | ☐ | 2 |
| Node lifecycle / genesis | ☐ | ☐ | ☐ | 3 |
| Validator register/stake | ☐ | ☐ | ☐ | 4 |
| Devnet/testnet/beta-mainnet | ☐ | ☐ | ☐ | 5 |
| Program deployment/invocation | ◐ registry exists | ☐ | ☐ | 6 |
| SDK (5 languages) | ☐ | ☐ | ☐ | 7 |
| Faucet | ☑ *(now gated)* | ☐ | ☐ | 1/7 (o) |

### Internal infrastructure
| capability | status |
|---|---|
| Aevor-NS core DNS | ☑ code (gated) · scope decision + wiring ☐ (j) |
| Native Bridge | ◐ built, off-path; TEE/ZK claims scaffolded-unwired (l) |
| Cross-chain interop path choice | ☑ decided — BOTH native-bridge and OpenAccord kept |
| Governance | ☑ code (gated) · wiring ☐ (k) |
| Security Level Accelerator | ☑ **wired + enforced (m46)** · doc ☑ (02.05) |
| **TEE-as-a-Service service modules** | ☑ **EXISTS** (`aevor-tee::service`, 24 tests) — correction to the original "likely NOT built"; wiring ☐ (z12) |
| Oracle Network | ✗ **absent — build + e2e + doc** |
| Agentic Transaction Layer | ✗ **absent — build + e2e + doc** |
| Cross-Chain TEE Access Layer | ✗ **absent (confirmed) — build + e2e + doc** |
| MPC | ◐ primitive only; both modes to build (g + h) |

### dApp suite (§4) + external protocols
All code ☐ / e2e ☐ / doc ☐ — entire build phase (Subjects 6–7+), each app co-created with its e2e and doc.
External: OpenAccord ☐ / SparkPool ☐ — deployed, not core; co-created with docs 11.10–11.11.


---

## §15.4 CONFIRMATION — all prior work measured against the granular checklist

Built the granular list **first**, then scored every milestone against it. Honest totals:

### Sub-item counts
| §6.4 clause | sub-items | ☑ done | ◐ partial | ☐ / 🔒 open |
|---|---|---|---|---|
| (a) Execution DAG | 4 | 1 | 0 | 3 |
| (b) vm→dag consolidation | 3 | 0 | 0 | 3 |
| (c) vm module decisions | 10 | 1 | 0 | 9 |
| (d) gas sweet-spot total | 3 | 0 | 0 | 3 |
| (e) remove client privacy | 2 | 0 | 0 | 2 |
| (f) proof-system scope | 3 | 0 | 0 | 3 |
| (g) MPC Mode A | 11 | 0 | 0 | 11 |
| (h) SecretShared Mode B | 12 | 0 | 2 | 10 |
| (i) security layer | 18 | 2 | 0 | 16 |
| (j) aevor-ns | 11 | 0 | 0 | 11 |
| (k) governance | 18 | 0 | 0 | 18 |
| (l) bridge | 12 | 1 | 0 | 11 |
| (m) exec-model / multi-frontend | 27 | 4 | 3 | 20 |
| (n) bridge chains | 10 | 3 | 0 | 7 |
| (o) faucet | 9 | 1 | 0 | 8 |
| (p) metrics | 15 | 3 | 1 | 11 |
| (q) Subject 2 | 22 | 0 | 1 | 21 |
| (r) core consolidation | 14 | 2 | 0 | 12 |
| (s) crypto overlaps | 7 | 4 | 0 | 3 |
| (t) storage stores | 19 | 2 | 0 | 17 |
| (u) dag | 8 | 2 | 1 | 5 |
| (v) execution framework | 19 | 8 | 0 | 11 |
| (w) consensus | 24 | 7 | 3 | 14 |
| (x) threshold tuning | 8 | 2 | 0 | 6 |
| (y) network | 18 | 1 | 0 | 17 |
| (z) TEE 14-point | 22 | **15** | 0 | 7 |
| (aa) node | 11 | 2 | 1 | 8 |
| **TOTAL §6.4** | **~342** | **~61** | **~12** | **~269** |
| **§6.5 docs** | 8 | 0 | 4 | 4 |

### What this confirms
1. **§6.4z (the highest-priority item) is genuinely the furthest along — 15 of 22 sub-items done**, and the
   remaining 7 are each blocked on a *named* other clause (z6→queue #6, z7→m, z8→g3, z9→l2, z12→Subject 2,
   z22→doc). This matches the stated build priority. **The core PoU flow z1–z4 is complete** (with z1 only
   truly closed at m57).
2. **§6.4v is the second-furthest (8/19)** — the m55 renames/stub/dedupe closed a cluster.
3. ⚠ **Doc column is the weakest across the board.** 12 guides exist; the *named index docs* several clauses
   demand are still ☐: **z22 (Part 3/9 TEE headline)**, **w23 (Part 2 PoU headline)**, **t19 (Part 10)**,
   **v19 (Part 3/10 execution pipeline)**, **y18 (Part 8)**, **aa11 (Part 10/11 node ops)**, **m27/6.5h
   (Languages & Compiler)**, plus §6.5a/b/d/e. **This is the single largest systematic gap** and matches the
   Track-B debt already recorded in §12b.
4. ⚠ **Whole clauses at zero: (b), (d), (e), (f), (g), (j), (k)** — none of governance, NS, MPC Mode A,
   proof-system scope, the client-privacy removal, the gas-total e2e, or the vm→dag consolidation has been
   started. They were never claimed as done; recording them explicitly so they cannot be lost.
5. ✅ **No prior milestone claimed something the granular list contradicts.** Every ☑ above traces to a
   milestone with code + tests verified in-repo (m56/m57 checks).

### Revised §11 queue (rebuilt from the granular list, priority order)
1. ☐ **queue #6 — z6 security↔tee** + clause (i) DDoS/sybil/eclipse wiring (18 sub-items)
2. ☐ **z22 + w23 + the owed headline docs** (clears the largest systematic gap)
3. ☐ **Subject 2 (q, 22 sub-items)** — unblocks z12, o1, 6.5e, Part 4's 28 docs
4. ☐ **(h) SecretShared 5th level + (r) core adoptions** — unblocks m8, k8, z8
5. ☐ **(a)+(b)+(u1) Execution-DAG move** — closes the Double-DAG story + 6.5c
6. ☐ **(t) storage stores** · 7. ☐ **(y) network stack** · 8. ☐ **(w) multi-validator PoU**
9. ☐ **(m) multi-frontend compiler** · 10. ☐ **(g) MPC Mode A** · 11. ☐ **(k) governance** · 12. ☐ **(j) NS**
13. ☐ **(l)+(n) bridge + chains** · 14. ☐ **(c)(d)(e)(f)(o)(p) cleanup cluster** · 15. ☐ **(x)+(aa) tuning + sharding**


### §15.5 m58 benchmark — FOURTH methodology refinement (the gate was tighter than the noise)

**Zero code delta this milestone** (source hash `d3cd40ec…` unchanged from m57 — docs/checklist only), so any
variance observed is *definitionally* noise, which made this an ideal noise-calibration run.

**6 samples on byte-identical code: ratios 0.77 / 0.98 / 1.00 / 1.06 / 1.12 / 1.12 — median 1.03.**

⚠ **The measured ratio noise band (0.77–1.12) is WIDER than the 0.95–1.05 gate I recorded in m52.** That gate
was picked by judgement, not measurement — it would have produced false alarms on unchanged code, exactly the
failure mode the m49 investigation was supposed to prevent. Note also that absolute throughput was 21–24k
here (very quiet container) and the ratio spread *widened* with it: fewer contention stalls per lane means
individual lane timings swing more.

**Corrected gate (measured, not guessed):**
- **N ≥ 5 runs; gate on the MEDIAN of ratios; band 0.90–1.10.**
- A single out-of-band ratio is **not** a signal — the measured floor spans 0.77–1.12 on unchanged code.
- A median outside 0.90–1.10 **is** a signal → then apply the m50 procedure (confirm the changed code is on
  the benchmarked path; re-run; compare within-session).
- Absolute tx/s remains session-relative (m52) and is never a gate.

**Verdict m58: median ratio 1.03 — in the corrected band. No degradation (and none was possible: zero code
delta).**

**Lesson:** a threshold asserted without measuring its own noise is not a gate, it is a guess. This is the
fourth benchmark-methodology correction, and each came from taking an anomaly seriously rather than
explaining it away — m49 (false-alarm drop), m52 (unexplained gain), m56 (single-ratio outlier), m58 (the
gate itself).


---
---

# §16 MASTER GRANULAR DOC CHECKLIST — every doc in the index, tracked here

**Why here.** §15 made every *capability* sub-item trackable. This does the same for every *document*, so the
`doc` column of the §7 triple is auditable at the same granularity as `code` and `e2e`. §15.4 found the doc
column is the weakest across the board — this is the instrument that keeps it visible.

**Marks:** ☑ written · ◐ partially covered (by another guide) · ☐ not started · 🔒 blocked (on the named
capability/subject) · ⛔ dropped.
**Path:** all guides live in `docs/guides/partNN-*/`. **Rule (unchanged): a guide is only written when the
capability it documents is real and tested.**

**Totals: 239 docs (230 index + 9 ADDs from `00c`) + 7 NEW gaps found in this pass = 246.**
**Written: 12. Remaining: 234.**

---

## §16.1 Part 1 — Getting Started (14)

| # | Doc | P | Status | Blocked on |
|---|---|---|---|---|
| 1.01 | What is AEVOR? (one-page orientation) | P0 | ☐ | — (WHITEPAPER §1 is the source) |
| 1.02 | Install a wallet | P0 | ☐ | — (Subject 1 done) |
| 1.03 | Create and back up an account (seed, key rotation) | P0 | ☐ | — |
| 1.04 | Get testnet tokens (faucet) | P0 | ☐ | 🔒 §6.4o (faucet→api) |
| 1.05 | Send your first transaction | P0 | ☐ | 🔒 Subject 2 |
| 1.06 | Check a transaction and its finality | P0 | ☐ | 🔒 Subject 2 |
| 1.07 | Understanding security levels as a user | P1 | ◐ *(02.05 covers the mechanism)* | — |
| 1.08 | Public vs private transactions (FIVE levels) | P1 | ☐ | 🔒 §6.4h (5th level) |
| 1.09 | Fees: when you pay, when you don't (feeless subnets) | P1 | ☐ | — |
| 1.10 | Wallet security best practices | P1 | ☐ | — |
| 1.11 | Recovering / rotating a key without a new wallet | P1 | ☐ | — |
| 1.12 | Hardware-wallet integration | P2 | ☐ | 🔒 not built |
| 1.13 | Post-quantum migration for your account | P2 | ☐ | — |
| 1.14 | Troubleshooting common user errors | P2 | ☐ | — |

## §16.2 Part 2 — Core Concepts (18)

| # | Doc | P | Status |
|---|---|---|---|
| 2.01 | Proof of Uncorruption in plain terms | P0 | ☑ |
| 2.02 | Why TEE attestation replaces re-execution | P0 | ☑ |
| 2.02b | **ADD-1** in-enclave execution → attestation → finality FLOW | P0 | ☑ |
| 2.02c | **ADD-1 cont.** how verified attestation drives finality | P0 | ☑ |
| 2.03 | The dual-DAG (micro + macro) | P0 | ☑ |
| 2.04 | Deterministic finality: "valid until proven corrupted" | P0 | ☑ |
| 2.05 | Security Level Acceleration explained | P1 | ☑ |
| 2.06 | Mixed privacy: the FIVE object privacy levels | P1 | ☐ 🔒 §6.4h |
| 2.06b | **ADD-2** native object-level MPC (Secret-Shared 5th level) | P1 | ☐ 🔒 §6.4h |
| 2.07 | The five TEE platforms and cross-attestation | P1 | ☑ |
| 2.08 | Uncorrupted frontier & real-time corruption detection | P1 | ☑ |
| 2.09 | How AEVOR scales without a throughput ceiling | P1 | ◐ *(02.03 covers it)* |
| 2.10 | No-degradation-as-validators-join (BLS aggregate finality) | P1 | ◐ *(02.02/02.04; measured m47)* |
| 2.11 | Hybrid trust: PoU + staking/slashing | P1 | ☐ |
| 2.12 | AEVOR vs PoW/PoS (honest comparison) | P2 | ☐ |
| 2.13 | AEVOR vs BFT chains & the decentralization trade | P2 | ☐ |
| 2.14 | Cryptography overview | P2 | ☐ |
| 2.15 | Post-quantum readiness | P2 | ☐ |
| 2.16 | The object model & ownership | P2 | ☐ |
| 2.17 | Consensus time authority (logical ordering) | P2 | ☐ |
| 2.18 | Glossary | P2 | ◐ *(WHITEPAPER Appendix B — promote)* |
| 2.xx | **ADD-6** The Execution-DAG (third DAG) | P1 | ☐ 🔒 §6.4u1 |

## §16.3 Part 3 — Developer Guides (30)

| # | Doc | P | Status | Blocked on |
|---|---|---|---|---|
| 3.01 | Developer quickstart (hello-world dApp) | P0 | ☐ | 🔒 Subject 2 + 6 |
| 3.02 | Local devnet setup | P0 | ☐ | 🔒 Subject 3 |
| 3.03 | The object model for developers | P0 | ☐ | — |
| 3.04 | Writing a smart contract — intro (bytecode-canonical, multi-frontend) | P0 | ☐ | 🔒 §6.4m |
| 3.05 | Building, testing, deploying a contract | P0 | ☐ | 🔒 Subject 6 |
| 3.06 | Transaction structure & signing (any scheme) | P0 | ☐ | — |
| 3.07 | Reading state with verified Merkle proofs | P1 | ☐ | — |
| 3.08 | Privacy-aware programming (five levels) | P1 | ☐ | 🔒 §6.4h |
| 3.09 | Confidential computation with TEE | P1 | ☐ | — |
| 3.10 | Confidential amounts with range proofs (Bulletproofs) | P1 | ☐ | 🔒 §6.4f3 |
| 3.11 | Parallelism-friendly contract design | P1 | ☐ | — |
| 3.12 | Events & subscriptions | P1 | ☐ | 🔒 Subject 2 |
| 3.13 | Client SDKs overview (per language) | P1 | ☐ | 🔒 Subject 7 |
| 3.14 | Error handling & transaction lifecycle for devs | P1 | ☐ | 🔒 §6.4r1 |
| 3.15 | Cross-object / multi-object transactions | P2 | ☐ | — |
| 3.16 | Gas/fees model for developers | P2 | ☐ | — |
| 3.17 | Upgrading contracts | P2 | ☐ | 🔒 Subject 6 |
| 3.18 | Formal verification & testing patterns | P2 | ☐ | — |
| 3.19 | Oracles & external data | P2 | ☐ | 🔒 Oracle Network (absent) |
| 3.20 | Bridges & cross-network calls | P2 | ☐ | 🔒 §6.4l |
| 3.21 | Indexing & querying at scale | P2 | ☐ | 🔒 §6.4t7 |
| 3.22 | Name service (NS) integration | P2 | ☐ | 🔒 §6.4j |
| 3.23 | Best practices & security checklist for dApps | P2 | ☐ | — |
| 3.24 | Worked example — DEX | P2 | ☐ | 🔒 dApp suite |
| 3.25 | Worked example — NFT | P2 | ☐ | 🔒 |
| 3.26 | Worked example — payments | P2 | ☐ | 🔒 |
| 3.27 | Worked example — DAO | P2 | ☐ | 🔒 |
| 3.28 | Worked example — confidential voting | P2 | ☐ | 🔒 §6.4g/h |
| 3.29 | Worked example — escrow | P2 | ☐ | 🔒 |
| 3.30 | Worked example — subscription | P2 | ☐ | 🔒 |
| 3.xx | **ADD-4** compiler pipeline: frontends → IR → bytecode | P1 | ☐ | 🔒 §6.4m6 |

## §16.4 Part 4 — RPC & API Reference (28) — **ALL 🔒 Subject 2 (§6.4q)**

| # | Doc | P | Status |
|---|---|---|---|
| 4.01 | RPC overview & endpoints | P0 | ☐ |
| 4.02 | Authentication & rate limits | P0 | ☐ |
| 4.03 | JSON-RPC: submit transaction | P0 | ☐ |
| 4.04 | JSON-RPC: query object / account / state | P0 | ☐ |
| 4.05 | JSON-RPC: get transaction & finality status | P0 | ☐ |
| 4.06 | JSON-RPC: get block / frontier | P0 | ☐ |
| 4.07 | Merkle proof retrieval & verification | P1 | ☐ |
| 4.08 | WS subscriptions: new blocks, finality | P1 | ☐ |
| 4.09 | WS subscriptions: object/account changes | P1 | ☐ |
| 4.10 | WS subscriptions: events | P1 | ☐ |
| 4.11 | Attestation & security-level queries | P1 | ☐ |
| 4.12 | NS RPC | P1 | ☐ 🔒 §6.4j |
| 4.13 | Validator/committee/staking RPC | P1 | ☐ 🔒 Subject 4 |
| 4.14 | Error codes reference | P1 | ☐ |
| 4.15 | Pagination, batching, and limits | P1 | ☐ |
| 4.16 | Client library reference (language 1 — name to resolve) | P2 | ☐ |
| 4.17 | Client library reference (language 2) | P2 | ☐ |
| 4.18 | Client library reference (language 3) | P2 | ☐ |
| 4.19 | gRPC interface — **DECISION owed: expose or not** | P2 | ☐ |
| 4.20 | Running your own RPC/archive node | P2 | ☐ |
| 4.21 | Deprecation & versioning policy | P2 | ☐ |
| 4.22–4.28 | Per-method deep dives / examples (7) | P2 | ☐ |

## §16.5 Part 5 — Running a Node (26)

| # | Doc | P | Status | Blocked on |
|---|---|---|---|---|
| 5.01 | Node types overview (full / validator / light) | P0 | ☐ | — |
| 5.02 | Hardware & OS requirements (per-TEE matrix) | P0 | ☐ | — |
| 5.03 | Install the node software | P0 | ☐ | — |
| 5.04 | Run a full node (sync, config, ports) | P0 | ☐ | 🔒 Subject 3 |
| 5.05 | Run a validator: overview & prerequisites | P0 | ☐ | 🔒 Subject 4 |
| 5.06 | Provision a TEE for validation | P0 | ☐ | — |
| 5.07 | Generate consensus (BLS) & signing (Ed25519) keys | P0 | ☐ | 🔒 Subject 4 |
| 5.08 | Stake, register, join the validator set | P0 | ☐ | 🔒 Subject 4 |
| 5.09 | Validator configuration reference | P1 | ☐ | — |
| 5.10 | Monitoring & metrics | P1 | ☐ | 🔒 §6.4p4 |
| 5.11 | Run a light node | P1 | ☐ | 🔒 Subject 3 |
| 5.12 | Upgrades & version management | P1 | ☐ | — |
| 5.13 | Slashing: triggers and avoidance | P1 | ☐ | — |
| 5.14 | Key management & rotation for validators | P1 | ☐ | — |
| 5.15 | Backup, failover, high availability | P1 | ☐ | — |
| 5.16 | Networking & firewall setup | P1 | ☐ | 🔒 §6.4y |
| 5.17 | Performance tuning | P2 | ☐ | 🔒 §6.4x |
| 5.18 | Running an archive node | P2 | ☐ | — |
| 5.19 | Running in a permissioned subnet | P2 | ☐ | — |
| 5.20 | Disaster recovery | P2 | ☐ | — |
| 5.21 | Validator economics & reward optimization | P2 | ☐ | — |
| 5.22 | Decommissioning a validator | P2 | ☐ | — |
| 5.23–5.26 | Per-cloud/bare-metal deployment recipes (4) | P2 | ☐ | — |
| 5.xx | **ADD-3** Sharding (horizontal scaling) | P1 | ☐ | 🔒 §6.4aa3 |
| 5.xx | **ADD-9** Extending the CI gate to all 23 crates | P1 | ☐ | — *(capability ☑ m40; doc owed)* |

## §16.6 Part 6 — TEE & Attestation (22)

| # | Doc | P | Status |
|---|---|---|---|
| 6.01 | TEE & attestation overview (why, threat model) | P0 | ☐ **← the Part 3/9 TEE headline (z22)** |
| 6.02 | Intel SGX: setup for validation | P0 | ☐ |
| 6.03 | AMD SEV: setup for validation | P0 | ☐ |
| 6.04 | ARM TrustZone: setup for validation | P0 | ☐ |
| 6.05 | RISC-V Keystone: setup for validation | P0 | ☐ |
| 6.06 | AWS Nitro Enclaves: setup for validation | P0 | ☐ |
| 6.07 | Verifying an attestation | P1 | ◐ *(02.02b/02.02c cover the flow)* |
| 6.08 | Cross-platform attestation & why it matters | P1 | ☑ |
| 6.09 | Measurement, SVN, production vs debug | P1 | ☑ |
| 6.10 | Attestation freshness & nonce handling | P1 | ◐ *(covered in 02.02c)* |
| 6.11 | Handling TEE vulnerabilities & platform revocation | P1 | ☐ **← owed (covers m50 family-exclusion + m51 root pin)** |
| 6.12–6.16 | Per-platform troubleshooting (5) | P2 | ☐ |
| 6.17 | Remote attestation services & provisioning | P2 | ☐ |
| 6.18 | TEE-as-a-Service overview | P2 | ☐ 🔒 §6.4z12 |
| 6.19 | Sealing & secret management inside the enclave | P2 | ☐ |
| 6.20 | Performance characteristics per platform | P2 | ☐ 🔒 real hardware |
| 6.21 | Migrating between TEE platforms | P2 | ☐ |
| 6.22 | Security hardening checklist | P2 | ☐ |

## §16.7 Part 7 — Deployment Models & Subnets (18)

| # | Doc | P | Status |
|---|---|---|---|
| 7.01 | Deployment models overview | P0 | ☐ |
| 7.02 | The three axes: permission × fee × privacy | P0 | ☐ |
| 7.03 | Deploy a permissioned subnet | P1 | ☐ |
| 7.04 | Deploy a feeless permissioned subnet | P1 | ☐ |
| 7.05 | Deploy a permissioned subnet with fees | P1 | ☐ |
| 7.06 | Hybrid deployment (public + private) | P1 | ☐ |
| 7.07 | Subnet governance & membership control | P1 | ☐ 🔒 §6.4k |
| 7.08 | Cross-subnet interoperability & the frontier | P1 | ☐ |
| 7.09 | Subnet resource allocation & quotas | P2 | ☐ |
| 7.10 | Privacy policy per subnet | P2 | ☐ 🔒 §6.4h |
| 7.11 | Bridging a subnet to public mainnet | P2 | ☐ 🔒 §6.4l |
| 7.12 | Enterprise onboarding playbook | P2 | ☐ |
| 7.13 | Compliance & data-residency options | P2 | ☐ |
| 7.14 | Subnet monitoring & SLAs | P2 | ☐ |
| 7.15 | Migrating a subnet between modes | P2 | ☐ |
| 7.16–7.18 | Reference configs (public / feeless / hybrid) (3) | P2 | ☐ |

## §16.8 Part 8 — Economics & Governance (16)

| # | Doc | P | Status |
|---|---|---|---|
| 8.01 | Token overview & utility | P0 | ☐ |
| 8.02 | Fees vs feeless: how each works | P0 | ☐ |
| 8.03 | Staking: delegators & validators | P1 | ☐ 🔒 Subject 4 |
| 8.04 | Rewards & inflation | P1 | ☐ |
| 8.05 | Slashing policy (graduated) | P1 | ☐ |
| 8.06 | Governance overview & proposal lifecycle | P1 | ☐ 🔒 §6.4k |
| 8.07 | Voting & on-chain parameters | P1 | ☐ 🔒 §6.4k |
| 8.08 | Treasury & funding | P2 | ☐ 🔒 §6.4k |
| 8.09 | Feeless-subnet economics in depth | P2 | ☐ |
| 8.10 | Fee markets & priority | P2 | ☐ |
| 8.11 | Validator economics modeling | P2 | ☐ |
| 8.12 | Token distribution & vesting (launch-time params) | P2 | ☐ |
| 8.13 | Governance security & timelocks | P2 | ☐ 🔒 §6.4k |
| 8.14 | Emergency governance & upgrades | P2 | ☐ 🔒 §6.4k |
| 8.15 | Cross-subnet economic coordination | P2 | ☐ |
| 8.16 | Economic parameters reference | P2 | ☐ |

## §16.9 Part 9 — Security & Operations (14)

| # | Doc | P | Status |
|---|---|---|---|
| 9.00 | **ADD-8** Master invariants & fails-closed guarantees | P0 | ☑ |
| 9.01 | Security model overview (what PoU guarantees/assumes) | P0 | ☐ |
| 9.02 | Key management (users, devs, validators) | P1 | ☐ |
| 9.03 | Incident response & the corruption-detection path | P1 | ☐ |
| 9.04 | Upgrade & fork policy | P1 | ☐ |
| 9.05 | Bug bounty & responsible disclosure | P1 | ☐ |
| 9.06 | Auditing & formal methods | P2 | ☐ |
| 9.07 | Threat model: TEE compromise scenarios & mitigations | P2 | ☐ |
| 9.08 | Network attacks & defenses | P2 | ☐ 🔒 §6.4i/y |
| 9.09 | Data privacy & confidentiality guarantees | P2 | ☐ |
| 9.10 | Post-quantum transition operations | P2 | ☐ |
| 9.11 | Monitoring & alerting reference | P2 | ☐ **← owed (covers m52/m55 collectors + non-leakage)** |
| 9.12 | Backup & recovery reference | P2 | ☐ |
| 9.13 | Compliance overview | P2 | ☐ |
| 9.14 | Security FAQ | P2 | ☐ |

## §16.10 Part 10 — Protocol Reference (24)

| # | Doc | P | Status |
|---|---|---|---|
| 10.01 | Transaction format & lifecycle | P1 | ☐ |
| 10.02 | Block & frontier structure | P1 | ☐ |
| 10.02b | **ADD-6** the Execution-DAG (third DAG) | P1 | ☐ 🔒 §6.4u1 |
| 10.03 | Micro-DAG conflict model (pre-execution rejection) | P1 | ◐ *(02.03)* |
| 10.04 | Macro-DAG concurrent block production | P1 | ◐ *(02.03)* |
| 10.05 | Finality & BLS aggregate proofs | P1 | ☐ |
| 10.06 | Attestation format (per platform) | P1 | ☐ |
| 10.06b | **ADD-1** the PoU flow (spec-level) | P0 | ☑ *(02.02b/02.02c)* |
| 10.07 | Security-level state machine | P1 | ◐ *(02.05)* |
| 10.08 | State model & Merkle commitment (selective Sorted-vs-Sparse) | P2 | ☐ |
| 10.08b | **ADD-7** storage architecture (log + snapshots + pruning + versioned) | P2 | ☐ 🔒 §6.4t |
| 10.09 | Consensus messages & flow | P2 | ☐ |
| 10.10 | Cryptographic primitives spec (with the layering note) | P2 | ☐ |
| 10.11 | AevorVM instruction set & execution | P2 | ☐ 🔒 §6.4m3 |
| 10.11b | **ADD-4** compiler pipeline (spec-level) | P1 | ☐ 🔒 §6.4m6 |
| 10.12 | NS protocol & DNSSEC | P2 | ☐ 🔒 §6.4j |
| 10.13 | Networking & gossip protocol | P2 | ☐ 🔒 §6.4y |
| 10.13b | **ADD-5** erasure-coded DA + measured-latency peer scoring | P1 | ☐ 🔒 §6.4y |
| 10.14 | Wire formats & serialization | P2 | ☐ |
| 10.15 | Privacy object model spec (5 levels + two MPC modes) | P2 | ☐ 🔒 §6.4h |
| 10.15b | **ADD-2** native object-level MPC (spec-level) | P1 | ☐ 🔒 §6.4h |
| 10.16 | Bridge protocol | P2 | ☐ 🔒 §6.4l |
| 10.17 | Governance protocol | P2 | ☐ 🔒 §6.4k |
| 10.18 | Economic protocol (fees/feeless/slashing) | P2 | ☐ |
| 10.19 | Deployment/subnet protocol | P2 | ☐ |
| 10.20 | Error & status codes (canonical) | P2 | ☐ 🔒 §6.4r1 |
| 10.21 | Genesis & chain parameters | P2 | ☐ 🔒 Subject 3 |
| 10.22 | Versioning & upgrade protocol | P2 | ☐ |
| 10.23 | Reference test vectors | P2 | ☐ |
| 10.24 | Formal properties & invariants | P2 | ☑ *(9.00 is the canonical version)* |

## §16.11 Part 11 — Ecosystem, dApps & Cross-Chain (26)

| # | Doc | P | Status | Blocked on |
|---|---|---|---|---|
| 11.01 | Internal infrastructure vs a deployed dApp (the hard line) | P1 | ☐ | — *(orientation; write early)* |
| 11.02 | TEE-as-a-Service overview (Compute/Edge/Index/Deploy/Storage) | P1 | ☐ | 🔒 §6.4z12 |
| 11.03 | Compute module (serverless, attested execution) | P2 | ☐ | 🔒 z12 |
| 11.04 | Edge module (CDN, anti-snooping) | P2 | ☐ | 🔒 z12 |
| 11.05 | Index module (privacy-preserving indexing) | P2 | ☐ | 🔒 z12 |
| 11.06 | Deploy module (reproducible attested CI/CD) | P2 | ☐ | 🔒 z12 |
| 11.07 | Storage module + AevorPin | P2 | ☐ | 🔒 z12 |
| 11.08 | Oracle Network (TEE-attested feeds) | P2 | ☐ | 🔒 **absent — must be built** |
| 11.09 | Agentic Transaction Layer (AI agents via TEE sessions) | P2 | ☐ | 🔒 **absent — must be built** |
| 11.10 | OpenAccord on AEVOR | P2 | ☐ | 🔒 external |
| 11.11 | SparkPool integration (gas sponsorship) | P2 | ☐ | 🔒 external |
| 11.12 | Cross-Chain TEE Access Layer overview | P1 | ☐ | 🔒 **absent — must be built** |
| 11.13 | Cross-Chain TEE Adapter Kit | P1 | ☐ | 🔒 same |
| 11.14 | Specialized engines (gaming/matching/oracle/AI/CI-CD) | P2 | ☐ | 🔒 |
| 11.15 | OpenAccord cross-chain swap funnel & relayers | P2 | ☐ | 🔒 |
| 11.16 | Native Bridge vs OpenAccord — when to use which | P2 | ☐ | 🔒 §6.4l/n |
| 11.17 | Phase 1 — DeFi hub | P2 | ☐ | 🔒 dApp suite |
| 11.18 | Phase 2 — coordination | P2 | ☐ | 🔒 |
| 11.19 | Phase 3 — communications & social | P2 | ☐ | 🔒 |
| 11.20 | Phase 4 — creator/dev/media/gaming | P2 | ☐ | 🔒 |
| 11.21 | Phase 5 — enterprise/institutional/AI/RWA | P2 | ☐ | 🔒 |
| 11.22 | Object-level privacy for application developers | P1 | ☐ | 🔒 §6.4h |
| 11.23 | MPC patterns — the TWO modes | P2 | ☐ | 🔒 §6.4g/h |
| 11.x | **§6.5f NEW PART** object-level-MPC dApps (Sealed-bid Auction, Joint/Threshold Treasury, Confidential Payroll, Dark-Pool/OTC, Private Prediction, Threshold Custody) | P2 | ☐ | 🔒 §6.4h |
| 11.24 | Multi-TEE application coordination | P2 | ☐ | 🔒 |
| 11.25 | Building a vertical marketplace on OpenAccord | P2 | ☐ | 🔒 |
| 11.26 | Launch & ecosystem master guide | P2 | ☐ | 🔒 |

## §16.12 §6.5 index-doc gaps (8) — cross-referenced

| # | Doc | Status |
|---|---|---|
| 6.5a | Execution Composition (`node → ComposedExecutor → aevor-vm`) | ☐ |
| 6.5b | Crate-boundary / wiring map (who owns which capability, wired vs standalone) | ☐ |
| 6.5c | Double DAG (Object DAG + Execution DAG + the wiring decision) | ◐ *(02.03; Execution half owed)* |
| 6.5d | Gas/tokenomics correlation (+ fix stale comment `composed/mod.rs:17`) | ☐ |
| 6.5e | Interface primitives → RPC/API map | ☐ 🔒 Subject 2 |
| 6.5f | Object-level MPC — both modes (+ the new Part 11.x above) | ◐ *(index corrected)* |
| 6.5g | Security Operations doc set (Part 9) | ◐ *(9.00 written)* |
| 6.5h | Languages & Compiler doc set (Part 3) | ☐ 🔒 §6.4m |

---

## §16.13 ⭐ NEW DOC GAPS FOUND IN THIS PASS (7) — ADD-10 … ADD-16

Reviewing the full picture surfaced **seven capabilities/practices with real substance behind them and no
doc anywhere in the index**. Added to the catalog (net: 239 → **246**).

| # | New doc | P | Why it must exist | Status |
|---|---|---|---|---|
| **ADD-10** | **Benchmark methodology & scaling verification** (Part 5 / Part 9) | P1 | Four separate corrections were earned the hard way and exist only in the changelog: N≥5 runs; **gate on the median of ratios, not absolutes**; **absolute bands are invalid across container/hardware states**; **the within-run ratio is the primary gate**; and **a threshold asserted without measuring its own noise is a guess** (measured floor 0.77–1.12 on unchanged code). Anyone re-running these benchmarks without this doc will repeat all four mistakes. | ☐ |
| **ADD-11** | **The removal & deprecation log** (Part 9 / Part 10) | P1 | Auditors and contributors need to know **what was deleted and why**, or it gets reintroduced: `aevor-vm::tee_integration` (documented a TEE guarantee it did not provide), `aevor-execution::speculative` (redundant tally), `aevor-client::privacy` (onion routing — unwanted scope), `aevor-metrics::differential_privacy` (protected a non-problem), `aevor-security::slashing` (dup). Each with the capability that was **merged first** so nothing was lost. | ☐ |
| **ADD-12** | **Determinism & cross-platform conformance** (Part 6 / Part 10) | P0 | The precondition for *all* cross-platform attestation: identical bytecode → identical result on all five platforms, the deterministic-execution context (seed + timing-variance elimination), and why this forces a canonical bytecode. Currently implied across 02.07/06.08 but never stated as the requirement it is. | ☐ |
| **ADD-13** | **The engineering method: compare-superset consolidation** (contributor doc) | P1 | The rule that prevented capability loss five times (multi_tee, vm::tee_integration, crypto↔tee, execution::speculative, core abstractions): **diff duplicates feature-by-feature, merge the union into the canonical impl, and only then delete.** Plus "not currently called ≠ dead code". A contributor without this will delete a capability. | ☐ |
| **ADD-14** | **Node CLI & startup reference** (Part 5) | P1 | The `aevor` binary's flags, config precedence, startup banner and what each mode prints/does. Currently only discoverable by reading `main.rs` — and that file just had two false performance claims removed from it. | ☐ |
| **ADD-15** | **Honest status: what is wired vs built-but-not-yet-connected** (Part 1 / Part 9) | P0 | The public-facing counterpart to WHITEPAPER §13. Users, auditors and integrators must be able to see which guarantees are live today (PoU flow, parallel execution, durable state, five-platform attestation) and which are on the roadmap (multi-validator, interface layer, full network stack) **without reading the changelog**. This is the same honesty the whitepaper commits to, made navigable. | ☐ |
| **ADD-16** | **Contributing & repository guide** (contributor doc) | P1 | How to build, run the 23-crate gate, run gate 5b's 31 named PoU tests, run benchmarks correctly (→ ADD-10), where guides live, and the code+e2e+doc co-creation rule. There is currently **no contributor on-ramp at all**. | ☐ |

**Every new doc above is backed by work already done and tested — none is speculative.**

---

## §16.14 Doc production sequence (revised, dependency-aware)

1. **Writable NOW (no code dependency)** — the fastest path to closing the doc gap:
   `6.01` (TEE headline, z22) · `9.01` (security model) · `2.11` · `2.14`–`2.18` · `1.01`–`1.03`, `1.09`–`1.11`,
   `1.13` · `3.03`, `3.06`, `3.09`, `3.11`, `3.15`, `3.16`, `3.23` · `5.01`–`5.03`, `5.06`, `5.09`, `5.12`–`5.15`,
   `5.18`, `5.20`–`5.22` · `6.02`–`6.07`, `6.10`–`6.22` · `7.01`–`7.06`, `7.08`, `7.09`, `7.12`–`7.18` ·
   `8.01`, `8.02`, `8.04`, `8.05`, `8.09`–`8.12`, `8.15`, `8.16` · `9.02`–`9.07`, `9.09`, `9.10`, `9.12`–`9.14` ·
   `10.01`, `10.02`, `10.05`, `10.06`, `10.09`, `10.10`, `10.14`, `10.18`, `10.19`, `10.22`, `10.23` · `11.01` ·
   **plus ADD-10 … ADD-16** and `6.5a`, `6.5b`, `6.5d`. **≈ 95 docs available immediately.**
2. **Unblocked by Subject 2** — Part 4 (28) + `1.05`, `1.06`, `3.12`, `6.5e`, `11.02`, `z12` cluster.
3. **Unblocked by Subjects 3/4** — `5.04`, `5.05`, `5.07`, `5.08`, `5.10`, `5.11`, `10.21`, `8.03`.
4. **Unblocked by Subject 6** — `3.01`, `3.05`, `3.17`.
5. **Unblocked by §6.4h (5th level)** — `1.08`, `2.06`, `2.06b`, `3.08`, `7.10`, `10.15`, `10.15b`, `11.22`, `11.23`, `11.x`.
6. **Unblocked by §6.4m (compiler)** — `3.04`, `10.11`, `10.11b`, `6.5h`, ADD-4.
7. **Last wave** — the dApp suite (`11.17`–`11.21`, `3.24`–`3.30`) and the absent capabilities
   (Oracle `11.08`, Agentic `11.09`, Cross-Chain TEE Access `11.12`/`11.13`).

**Headline finding: ~95 of the 246 docs are writable today with zero code dependency.** The doc gap is not
blocked — it is unstarted. That is the single largest tractable win available.


### §16.15 m59 benchmark (first run under the corrected N=5 methodology)
Ratios **1.03 / 1.03 / 0.98 / 1.04 / 1.01 — median 1.03**, comfortably inside the 0.90–1.10 band, and with a
noticeably **tighter spread than the N=3 runs** (0.98–1.04 vs the 0.77–1.12 seen at N=3/high-throughput).
That is the corrected methodology behaving as intended: more samples, a stabler median, fewer false signals.
Zero code delta this milestone (checklist/docs only) — **no degradation.**

### §16.16 Prompt set finalized (m59)
Two standing prompts written to `AEVOR-PROMPTS.md`:
- **PROMPT A (MASTER, batch start ~every 5 milestones)** — full `cat` of the four working files, then build a
  5–10 item queue into §11 drawn from §15 (open capability sub-items) and §16 (unwritten docs), ordered by
  what unblocks the most / closes a security gap / is writable today. Carries the full rule set, the triple
  model, the gate, and the corrected benchmark methodology.
- **PROMPT B (PER-QUEUE-ITEM, every milestone between)** — **no full `cat`**; instead a 5-step grep protocol:
  the parent clause read **line by line, not by headline**; the §15 sub-item table; the §16 docs owed; every
  keyword across CHECKLIST **and** REVIEW_ARCHIVE; the `00b` feature-area e2e outlines. Then deliver the
  triple and **verify 1×1 against what the checklist expected — expected → delivered → gap — reporting gaps
  rather than rounding up**, including reopening anything previously marked ☑ whose clause wording is not
  actually satisfied (the m57 lesson, made procedural).


---
---
---

# §17 THE UNIFIED EXECUTION CHECKLIST — one list, top-down, fully granular, in working order

**This supersedes §15 and §16 as the working list.** They remain as the source tables; §17 is how the work is
actually done: **organised by WORK UNIT, where each unit binds its code + its e2e + the docs that belong to
that code, so all three advance together.** Ordering principle:

1. **Code and e2e first, docs bound to them** — a doc is written in the same work unit as the code it
   describes, never separately.
2. **Work units ordered by unblocking power**, then by security impact.
3. **Code-independent docs are the FINAL wave** (§17.99) — they are the only docs not bound to a work unit.
4. **Nothing is dropped.** Every §6.4 sub-item (§15), every one of the 246 docs (§16), and every newly-found
   gap (§17.1) appears in exactly one work unit.

**Marks:** ☑ done · ◐ partial · ☐ open · 🔒 blocked-by (named) · ⛔ dropped-with-reason · ⚠ NEW gap.

---

## §17.1 ⚠ NEW CODE GAPS — found by reverse-mapping every doc to the code it documents

Reviewing all 246 docs and asking *"what code does this document, and does that code have a checklist entry?"*
found **15 capabilities with a doc in the index but NO §6.4 clause and NO §15 sub-items** — meaning code we
never reviewed, never planned, and could have shipped without. **This is exactly why the doc list had to be
reverse-mapped.** Each now gets a work unit below.

| ⚠ | Capability with no prior clause | Docs that demanded it | Where it lands |
|---|---|---|---|
| G-01 | **Oracle Network** (TEE-attested feeds; aggregation; staleness) | 11.08, 3.19 | WU-17 |
| G-02 | **Agentic Transaction Layer** (AI agents via TEE-secured sessions, bounded authority) | 11.09 | WU-18 |
| G-03 | **Cross-Chain TEE Access Layer + Adapter Kit** (other chains consume AEVOR TEE) | 11.12, 11.13 | WU-19 |
| G-04 | **SDKs in 5 languages** (Subject 7 named it; no clause ever written) | 3.13, 4.16–4.18 | WU-20 |
| G-05 | **Hardware-wallet integration** (Ledger/Trezor signing path) | 1.12 | WU-21 |
| G-06 | **Formal-verification / property-testing tooling** | 3.18, 9.06 | WU-21 |
| G-07 | **Reference test-vector generation + publication** | 10.23 | WU-21 |
| G-08 | **Versioning / deprecation enforcement in code** (protocol version negotiation, deprecation windows) | 4.21, 10.22 | WU-21 |
| G-09 | **High availability / failover for validators** (active-passive, key-safe failover without double-sign) | 5.15 | WU-21 |
| G-10 | **Subnet monitoring & SLA measurement** | 7.14 | WU-21 |
| G-11 | **Token distribution & vesting mechanics** (if enforced on-chain rather than off-chain) | 8.12 | WU-21 |
| G-12 | **Remote-attestation provisioning service** (DCAP-style caching/provisioning) | 6.17 | WU-21 |
| G-13 | **TEE platform migration path** (validator moves platform without losing identity/stake) | 6.21 | WU-21 |
| G-14 | **Archive/RPC-node operating mode as a product** (retention policy, query surface) | 4.20, 5.18 | WU-21 |
| G-15 | **The dApp suite itself** (§4 lists it; no §6.4 clause binds it to code+e2e+doc) | 11.17–11.21, 3.24–3.30 | WU-22 |

**Also confirmed as NOT gaps** (checked, and each has a real home): data-residency (exists in
`aevor-tee::service`), disaster recovery (torn-tail recovery in `aevor-storage`), per-platform performance
(needs hardware — §6.4x), compliance/bug-bounty/FAQ docs (process, no code).

---

## §17.2 WORK UNITS — in execution order

Each unit lists **CODE** (with its §15 sub-item ids), **E2E** (every named test), and **DOCS** (every doc that
belongs to this code). A unit is DONE when all three columns are ☑.

---

### WU-01 · Security ↔ TEE + the defense layer 🔴 NEXT
*Parent clauses: §6.4z6, §6.4i · Unblocks: 9.08, the Part 9 security set*

**CODE** — i1 remove `aevor-security::slashing` (dup) · i2 confirm consensus slasher canonical ☑ · i3 config
SlashingConfig as params ☑ · i4 wire `threat_detection` · i5 `mitigation` · i6 `byzantine` · i7
`network_security` (DDoS/sybil/eclipse) · i8 `tee_integrity` ↔ aevor-tee · i9 `cross_platform` ↔ aevor-tee ·
i10 `audit` · i11 `validation` · i12 verify `security::auth` vs `client::auth` boundary · z6 security↔tee ·
w14 byzantine complementarity · r13 anomaly-vs-threat_detection union · y10 bandwidth+network_security wire-together

**E2E** — i13 `DDoS-rate-limit` · i14 `sybil-resistance` · i15 `eclipse-prevention` · i16
`byzantine-coordinated-attack` · i17 `TEE-integrity-inconsistency` · i18 `cross-platform-5TEE-consistency`

**DOCS** — 9.08 Network attacks & defenses · 9.03 Incident response & corruption-detection path · 6.5g
Security Operations set (Part 9) · 9.07 Threat model: TEE compromise · **ADD-11 removal & deprecation log**
(records the `security::slashing` removal + all prior removals)

---

### WU-02 · Core foundation adoptions + the 5th privacy level 🔴
*Parent clauses: §6.4r, §6.4h · Unblocks: z8, k8, m8, and TEN docs*

**CODE** — r1 adopt `core::error` workspace-wide · r2 keep uncovered per-crate variants · r3 adopt the 14
`traits` · r4 `Parallelizable` on ReadWriteSet · r5 consensus uses `core::validator::ValidatorInfo` · r6 keep
its set-ops (UNION) · r9 reconcile MicroDagEntry/ParallelPlan/ParallelCoordination · r10 confirm
`MixedPrivacy` canonical · r14 api-auth vs client-auth union · **h1 add `SecretShared` to PrivacyLevel (4→5)**
· h2 N-of-M object ownership · h3 `aevor-zk::mpc` operates on ObjectId · h4 joint treasuries · h5 sealed-bid
auctions · h6 threshold-controlled objects · h7 confidential-voting tally objects · v2 `privacy_boundaries`

**E2E** — h8 `secret-shared-object-updates-via-mpc` · h9 `no-single-party-reads-value` · h10
`threshold-object-authorize` · v15 `privacy-boundary-enforcement` · *(+ privacy-downgrade-rejected,
five-levels-preserved from `00b` FA4)*

**DOCS** — 2.06 five levels · 2.06b/ADD-2 native object-level MPC · 3.08 privacy-aware programming · 1.08
public vs private · 7.10 privacy policy per subnet · 10.15 privacy object model spec · 10.15b ADD-2
spec-level · 11.22 object-level privacy for app devs · 11.23 MPC patterns (both modes) · **11.x NEW PART
object-level-MPC dApps** (Sealed-bid Auction, Joint/Threshold Treasury, Confidential Payroll, Dark-Pool/OTC,
Private Prediction, Threshold Custody) · 6.5f · 3.14 error handling (from r1)

---

### WU-03 · The Execution-DAG move (closes the Double/Triple-DAG story)
*Parent clauses: §6.4a, §6.4b, §6.4u1–u2, §6.4r8, §6.4c-partial*

**CODE** — a1 decision ☑ (WIRE) · a2/u1 move `ExecutionDagTracer` into aevor-dag · b1 move
`ObjectDagAnalyzer` (compare-superset) · b2 move the vm scheduler · b3/u2 delete the vm duplicates · r8 order
of operations (merge before delete) · u5 tidy the internal conflict representation · v7 `cross_contract` →
Execution-DAG · c5 vm `cross_contract` keep+e2e

**E2E** — a3 `execution_dag_commitment_verifies_execution_flow` · u6 `execution-dag-attestation` · v16
`cross-contract-call` · *(+ cross-contract re-entrancy rejected, from `00b` FA3)*

**DOCS** — 6.5c Double DAG doc (Execution half) · 2.xx/ADD-6 the Execution-DAG · 10.02b ADD-6 spec-level ·
u8 Dual→Triple-DAG headline (extends 02.03) · a4 whitepaper Double-DAG reconciliation

---

### WU-04 · Subject 2 — the interface layer 🔴 (largest unblocker)
*Parent clauses: §6.4q, §6.4o, §6.4z12, §6.4p5 · Unblocks: 28 Part-4 docs + 8 more*

**CODE** — q1 REST→client→node · q2 GraphQL · q3 gRPC *(q19 decision: expose or not)* · q4 WebSocket · q5
middleware + rate limiting · q6 auth · q7 multi-network routing · q8 the api binary · q9–q12 tests for
auth/graphql/versioning/privacy_responses · q13 privacy_responses vs node-level (don't double-enforce) · o1
faucet→api · o2 mainnet-gating ☑ · o3/o4 faucet metrics + validator_coordination tests · z12 TEE-aaS
service→node/api · p5 metrics endpoint → api

**E2E** — q14 `api-submit-transaction` · q15 `api-query-object` · q16 `api-websocket-subscribe` · q17
`api-rate-limit` · q18 `api-auth` · q19 `api-multi-network-routing` · q20
`api-privacy-response-respects-object-level` · o5 `faucet-dispenses-on-testnet` · o6 `faucet-rejects-mainnet`
· o7 `pow-challenge-verify` · o8 `cooldown-blocks-repeat` · o9 `rate-limit-over-threshold` · z18
`tee-service-allocation-QoS-failover` ☑ · *(+ malformed-input, replay/idempotency, fee-bound, pagination-abuse,
subscription-abuse, proof-integrity from `00b` FA6)*

**DOCS** — **Part 4 entire (4.01–4.28, 28 docs)** · 1.04 faucet · 1.05 first transaction · 1.06 check finality
· 3.12 events & subscriptions · 6.5e interface-primitives→RPC map · 11.02 TEE-aaS overview · 6.18 TEE-aaS ·
5.10 monitoring & metrics · 3.21 indexing & querying (needs t7 too)

---

### WU-05 · Storage — wire the higher-level stores
*Parent clause: §6.4t · Unblocks: 3.21, 10.08b, snapshot/pruning ops*

**CODE** — t1 `versioned` (optimistic-lock, **rejection-not-retry**) · t2 `objects` · t3 `blocks` · t4
`transactions` · t5 `validators` · t6 `encrypted` (Private/Confidential state) · t7 `indexing`
(owner/type/privacy) · t8 `snapshots` (fast sync) · t9 `pruning` (state growth) · t10 `cache` · t11 **KEEP the
selective Sorted-vs-Sparse Merkle — do NOT collapse** ☑ · s2 storage re-exports crypto cleanly

**E2E** — t12 `object-store-persistence` · t13 `versioned-conflict-rejection` · t14
`sparse-vs-sorted-merkle-selective` · t15 `snapshot-fast-sync` · t16 `pruning-state-growth` · t17
`indexing-query` · t18 `encrypted-store-for-confidential` · *(+ tampered-value-breaks-proof,
proof-from-one-root-fails-another, torn-log-never-yields-wrong-state, index-never-exposes-confidential from
`00b` FA13a/13h)*

**DOCS** — t19/10.08 state model & selective Merkle · 10.08b/ADD-7 storage architecture (log + snapshots +
pruning + versioned) · 3.07 reading state with verified Merkle proofs · 3.21 indexing & querying at scale ·
5.20 disaster recovery

---

### WU-06 · Network — wire the full stack
*Parent clause: §6.4y · Unblocks: 5.16, 9.08, 10.13, ADD-5*

**CODE** — y1 `transport` **PLUGGABLE** (light TCP local/fallback + TLS/QUIC prod + RDMA) · y2 `routing`
topology-aware · y3 `rdma` zero-copy · y4 `geographic` → **passive-RTT scoring + diversity; MEASURE; DROP if
negligible** · y5 `discovery` · y6 `propagation` · y7 `bandwidth` · y8 `availability` (erasure-coded RS/GF256)
· y9 `topology` peer scoring · y11 decide network-`privacy` scope · y12 dedupe metrics vs aevor-metrics::network
· y13 test `protocol` · aa2 wire the node's `aevor_network` edge

**E2E** — y14 `rdma-zero-copy` · y15 `topology/geographic-routing` · y16
`erasure-coded-availability-recovery` · y17 `peer-discovery` · *(+ forged/replayed gossip rejected,
wire-format fuzz never panics, MITM resisted on production transport, withholding detected from `00b` FA10)*

**DOCS** — y18/10.13 networking & gossip protocol · 10.13b/ADD-5 erasure-coded DA + measured-latency peer
scoring · 5.16 networking & firewall setup · 9.08 network attacks & defenses *(shared with WU-01)*

---

### WU-07 · Multi-validator Proof of Uncorruption
*Parent clause: §6.4w · 🔒 needs a multi-validator devnet · Unblocks: Part 5 validator docs, 8.03*

**CODE** — w6 finality gadget · w7 timing/clock · w8 checkpoint + long-range protection · w9 byzantine
detection/isolation · w10 validator rotation/selection · w11 consensus economics · w12 **frontier 3-way
consolidation** (core=type / dag=advancement / consensus=proof → one engine) · w15 validator_set uses
core::validator (= r5/r6) · w16 economics layering

**E2E** — w17 `multi-validator-attestation-finality` · w19 `validator-rotation` · w20 `byzantine-isolation` ·
w21 `checkpoint-long-range` · aa10 `multi-node-consensus` · *(+ finality holds with the tolerated fraction of
equivocating/withholding validators; stake-integrity; jailed-cannot-vote from `00b` FA2/FA7)*

**DOCS** — w23 **Part 2 PoU consensus headline doc** · 10.05 finality & BLS aggregate proofs · 10.09 consensus
messages & flow · 10.07 security-level state machine · 2.11 hybrid trust (PoU + staking/slashing) · 5.05,
5.07, 5.08 validator join/keys/stake · 5.13 slashing triggers · 5.14 validator key rotation · 8.03 staking ·
8.05 slashing policy

---

### WU-08 · Execution framework remainder
*Parent clause: §6.4v (v3–v7, v13) · Unblocks: 3.11, v19*

**CODE** — v3 `scheduler` (resource-aware lanes + priority) · v4 `pipeline` (7-stage) · v5 `aggregation`
(fuller) · v6 `lifecycle` (contract lifecycle + upgrades) 🔒 Subject 6 · v13 **DECISION: evolve
ComposedExecutor into/with the full pipeline vs keep composed + wire modules** (keep capabilities either way)

**E2E** — v17 `resource-aware-scheduling` · v18 `contract-upgrade` · *(v14 multi-tee ☑, v15 privacy-boundary
→ WU-02, v16 cross-contract → WU-03)*

**DOCS** — v19/6.5a **Execution Composition doc** (`node → ComposedExecutor → aevor-vm`) · 3.11
parallelism-friendly contract design · 6.5b **crate-boundary / wiring map doc**

---

### WU-09 · Metrics — finish the wiring, remove the over-engineering
*Parent clause: §6.4p · Unblocks: 5.10, 9.11, ADD-10*

**CODE** — p1 **DELETE `differential_privacy`** · p2 **DELETE `privacy` (DP)** · p4 wire collector into node ·
p6 `performance` correlate with benchmarks ◐ · p8 tests for `consensus` · p9 tests for `network` · p11 clarify
`anomaly` vs security `threat_detection` boundary (= r13)

**E2E** — p12 `metrics-collected-from-node` · p13 `performance-tps-correlates-with-bench` · p14
`anomaly-detected` · *(p3 non-leakage ☑ m52)*

**DOCS** — p15 Metrics/Observability doc (**drop the DP framing**) · 9.11 monitoring & alerting reference ·
**ADD-10 benchmark methodology & scaling verification** · 5.17 performance tuning

---

### WU-10 · VM cleanup, gas totals, scope decisions
*Parent clauses: §6.4c, §6.4d, §6.4e, §6.4f*

**CODE** — c1 `privacy` vs subnet policy · c2/m4 **REMOVE `move_runtime`** (dup) · c4 `ContractRegistry` 🔒
Subject 6 · c6 `objects` · c7 `context` · c8 `memory` · c9 `jit` (JIT hot bytecode in TEE) · c10 `stdlib` ·
d2 reconcile/remove the generic `GasEstimator` (21k) · **e1 DELETE `aevor-client::privacy`** (onion routing —
unwanted scope) · f1 **proof-system scope DECISION** (Bulletproofs named; decide groth16/halo2/plonk/stark/
recursive) · f2 wire the committed set, prune the rest · f3 wire confidential amounts (Bulletproofs) into the
confidential-DeFi tx path · s3 **Pedersen union** · s4 **proof-system layering** (zk canonical)

**E2E** — d1 **TOTAL sweet-spot gas through the full node path (~485 / ~5,650 / 24,461)** · per-kept-module
e2e for c1/c6/c7/c8/c9/c10 · *(+ out-of-gas halts cleanly, hostile bytecode cannot escape the VM,
range-proof soundness / forged-proof rejected from `00b` FA13c/FA4)*

**DOCS** — d3/6.5d **Gas/tokenomics correlation doc** (+ fix stale comment `composed/mod.rs:17`) · 3.10
confidential amounts with range proofs · 3.16 gas/fees for developers · 8.16 economic parameters reference ·
e2 doc note: AEVOR does not offer onion routing · 2.14 cryptography overview · 10.10 crypto primitives spec

---

### WU-11 · MPC Mode A (application-level)
*Parent clause: §6.4g · 🔒 WU-02 (h3 ObjectId) for the shared parts*

**CODE** — g1 real `SecureAggregation` · g2 real `PrivacyPreservingMpc` · g3 real `TeeEnhancedMpc` + wire into
the TEE-aaS fabric (= z8) · g4 confidential voting · g5 collaborative analytics (AevorData Market) · g6 DeSci
combined datasets (AevorResearch) · g7 cross-org aggregation

**E2E** — g8 `mpc-secure-aggregation-without-revealing-inputs` · g9 `tee-enhanced-mpc-in-fabric` · g10
`confidential-voting-tally` · *(+ no party recovers another's input from the transcript; sub-threshold shares
reveal nothing from `00b` FA4)*

**DOCS** — g11/11.23 MPC patterns — both modes · 3.28 worked example: confidential voting

---

### WU-12 · The multi-frontend compiler
*Parent clause: §6.4m · Unblocks: 3.04, 10.11, 6.5h, ADD-4*

**CODE** — m3 design the 18-instr ISA into a real contract ISA · m5 aevor-move targets the canonical codec ·
m6 build the **shared AEVOR IR** · m7 IR enforces the object model · m8 IR enforces the 5 privacy levels 🔒
WU-02 · m9 IR enforces TEE primitives (`TeeEnter`/`TeeAttest`) = z7 · m10 gas metering ☑ · m11 determinism +
cross-platform portability ◐ · m12 **Move** frontend · m13 **Rust eDSL** · m14 **WASM path** (Rust/C/C++/
AssemblyScript/TinyGo/Zig) · m15 **Solidity/EVM** (account model → object+privacy model) · m16 optional
AEVOR-native language · m17 deterministic lowering per frontend · m18 each frontend expresses objects + 5
levels + TEE + gas · m19 conformance: equivalent programs → equivalent behaviour

**E2E** — m21 `compile-move-and-execute-on-vm` · m22 `compile-rust-edsl-and-execute` · m23
`compile-wasm-and-execute` · m24 `compile-solidity-and-execute` · m25 `move-privacy-annotation-enforced`
(incl. SecretShared) · m26 **cross-language conformance suite**

**DOCS** — m27/6.5h **Languages & Compiler doc set (Part 3)** · 3.04 writing a smart contract · 10.11 AevorVM
instruction set · 10.11b/ADD-4 compiler pipeline · **ADD-12 determinism & cross-platform conformance**

---

### WU-13 · Governance
*Parent clause: §6.4k · 🔒 WU-04 (api) + WU-11/WU-02 (confidential voting)*

**CODE** — k1 `proposals` · k2 `voting` · k3 `treasury` · k4 `quorum` · k5 `delegation` · k6 on-chain
execution of passed proposals · k7 `parameters` → `aevor-config` (gas schedule, consensus thresholds, TEE
allocation) · k8 confidential voting → BOTH MPC modes · k9 `timing` tests · k10 `upgrades` tests · k11
`validator_governance` tests

**E2E** — k12 `propose-vote-execute` · k13 `quorum-met` / `quorum-not-met` · k14 `treasury-spend-reserve` /
`treasury-reject` · k15 `private-vote-via-mpc` · k16 `parameter-change-applies-to-config` · k17
`protocol-upgrade` · *(+ timelock cannot be bypassed; emergency governance is bounded from `00b` FA9)*

**DOCS** — k18 doc: infra governance ≠ AevorTreasury/DAO dApp · 8.06 governance overview & proposal lifecycle
· 8.07 voting & on-chain parameters · 8.08 treasury & funding · 8.13 governance security & timelocks · 8.14
emergency governance & upgrades · 10.17 governance protocol · 7.07 subnet governance & membership · 9.04
upgrade & fork policy · 3.27 worked example: DAO

---

### WU-14 · Name Service
*Parent clause: §6.4j · 🔒 WU-04 (api)*

**CODE** — j1 `registry` → node+api · j2 `resolver` → node+api · j3 `tee_discovery` · j4 registry tied to the
object model (domain = owned object) · j5 **SCOPE DECISION: full DNS layer vs registry + tee_discovery core**
· j6 `multi_network` tests · j7 `privacy` tests

**E2E** — j8 `register-and-resolve` · j9 `dnssec-verify-and-reject-tampered` · j10 `tee-service-discovery` ·
j11 `multi-network-domain` · *(+ name-hijack prevented; resolution cannot be poisoned from `00b` FA13b)*

**DOCS** — 10.12 NS protocol & DNSSEC · 3.22 name service integration · 4.12 NS RPC

---

### WU-15 · Bridge + the committed chain set
*Parent clauses: §6.4l, §6.4n · 🔒 WU-04 (api), WU-10 (f: zk proof systems)*

**CODE** — l1 bridge → node/api (lock/mint records) · l2 TEE-secured ops → aevor-tee (= z9) · l3
`ZkCrossChainProof` → aevor-zk · l4 **chain-scope decision** · l5 keep BOTH native-bridge and OpenAccord ☑ ·
n1 **Solana** (Sealevel + ed25519 + state proofs) · n2 **Cosmos/IBC** (Tendermint LC + IBC) · n3
**Polkadot/Substrate** (GRANDPA/parachain) · n4 **NEAR** (light client) · n5–n7 keep EVM/Bitcoin/Move ☑ · n8
per-chain verification module + light-client/proof logic · n10 OpenAccord chain-agnostic fallback

**E2E** — l6 `lock-and-mint-wrapped` · l7 `burn-and-unlock` · l8 `cross-chain-state-verify` (EVM/Bitcoin/Move)
· l9 `relayer-consensus` · l10 `ZK-cross-chain-proof` · l11 `TEE-secured-transfer` · n9
`cross-chain-state-verify-{solana,cosmos,polkadot,near,evm,bitcoin,move}` (7) · *(+ **bridge conservation
invariant**: locked/burned = minted/unlocked; forged proof never mints; replay cannot mint twice; reorg
safety; no custody honeypot; adapter isolation from `00b` FA11)*

**DOCS** — l12 doc: distinguish from the Cross-Chain TEE Access Layer · 10.16 bridge protocol · 3.20 bridges &
cross-network calls · 11.16 Native Bridge vs OpenAccord · 7.11 bridging a subnet to mainnet · 11.10
OpenAccord on AEVOR · 11.11 SparkPool · 11.15 swap funnel & relayers

---

### WU-16 · Threshold tuning + sharded mode
*Parent clauses: §6.4x, §6.4aa · 🔒 multi-core hardware for x1*

**CODE** — x1 benchmark the crossover on **real multi-core hardware** · x2 tune
`PARALLEL_CONFLICT_THRESHOLD` or make it adaptive/config-driven (= aa6) · x3 benchmark proving parallel beats
sequential above the tuned point · x5 lane counts · x6 batch sizes · x7 cache sizes · aa3 **wire sharded
mode** · aa4 benchmark cross-shard cost

**E2E** — aa7 `sharded-mode-cross-shard` · aa8 `light-node-checkpoint-sync` · aa9 `subnet-fee-models` · x4
KEEP the equivalence guard ☑ · *(+ cross-shard double-spend impossible; cross-shard classification cannot be
gamed from `00b` FA8)*

**DOCS** — aa11/10.19 node operations + deployment/subnet protocol · 5.xx/ADD-3 **sharding (horizontal
scaling)** · 5.17 performance tuning · 5.11 run a light node · 7.09 subnet resource allocation & quotas

---

## §17.3 WORK UNITS FOR THE ⚠ NEWLY-FOUND GAPS (§17.1)

These had a doc in the index but **no clause and no code plan**. Each is now a full triple.

---

### WU-17 · ⚠ G-01 Oracle Network (ABSENT — build from zero)
**CODE** — TEE-attested feed publication · feed aggregation across providers · staleness/freshness policy ·
consumer API for contracts · provider registration + reputation · attestation binding (a feed value is bound
to the enclave that produced it) · integration with `aevor-tee::service`
**E2E** — `oracle-feed-published-and-consumed` · `forged-or-unattested-feed-rejected` ·
`stale-feed-detected-and-refused` · `single-compromised-oracle-cannot-move-a-consuming-contract` (aggregation)
· `feed-attestation-binds-the-producing-enclave`
**DOCS** — 11.08 Oracle Network · 3.19 Oracles & external data

---

### WU-18 · ⚠ G-02 Agentic Transaction Layer (ABSENT — build from zero)
**CODE** — TEE-secured agent sessions · **bounded, attested authority** (an agent cannot exceed its grant) ·
session revocation · spend/action limits · audit trail of agent actions
**E2E** — `agent-operates-within-granted-authority` · `agent-cannot-exceed-its-attested-authority` ·
`compromised-session-is-bounded-and-revocable` · `agent-actions-are-auditable`
**DOCS** — 11.09 Agentic Transaction Layer

---

### WU-19 · ⚠ G-03 Cross-Chain TEE Access Layer + Adapter Kit (ABSENT — build from zero)
*The review called this "the highest-leverage pre-mainnet story" and it had no clause.*
**CODE** — the access layer other chains call to consume AEVOR TEE attestation · the adapter kit (how a chain
integrates) · verification of AEVOR attestation *from* another chain's runtime · session/billing/QoS via
`aevor-tee::service`
**E2E** — `external-chain-verifies-aevor-attestation` · `adapter-kit-integration-roundtrip` ·
`forged-attestation-rejected-by-the-external-verifier` · `access-layer-enforces-QoS-and-isolation`
**DOCS** — 11.12 Cross-Chain TEE Access Layer overview · 11.13 Cross-Chain TEE Adapter Kit · 11.14
specialized engines

---

### WU-20 · ⚠ G-04 SDKs (5 languages) — Subject 7
**CODE** — a shared client core (from `aevor-client`) · per-language bindings ×5 · signing, submit, query,
subscription, proof verification in each
**E2E** — per language: `sdk-{lang}-submit-and-query` · `sdk-{lang}-verifies-a-merkle-proof` ·
`sdk-{lang}-rejects-a-tampered-proof` · cross-SDK conformance (identical behaviour for identical input)
**DOCS** — 3.13 client SDKs overview · 4.16, 4.17, 4.18 client library references (**and resolve the
placeholder language names**)

---

### WU-21 · ⚠ The smaller found gaps (G-05 … G-14)
| Gap | CODE | E2E | DOCS |
|---|---|---|---|
| G-05 hardware wallet | Ledger/Trezor signing path via `aevor-wallet` scheme abstraction | `hardware-wallet-signs-and-verifies`, `device-refusal-is-surfaced-not-swallowed` | 1.12 |
| G-06 formal verification / property testing | property-test harness + invariant checkers for the §13f invariants | `invariants-hold-under-randomized-batches` | 3.18, 9.06 |
| G-07 reference test vectors | vector generation + publication for tx/block/attestation/bytecode | `published-vectors-round-trip`, `cross-platform-vectors-agree` | 10.23 |
| G-08 versioning / deprecation enforcement | protocol-version negotiation + deprecation windows in code | `incompatible-version-is-refused-not-misinterpreted`, `deprecated-method-behaves-per-policy` | 4.21, 10.22 |
| G-09 validator HA / failover | active-passive failover **that cannot double-sign** | `failover-preserves-identity`, `**failover-never-double-signs**` | 5.15 |
| G-10 subnet monitoring & SLA | SLA measurement + reporting per subnet | `subnet-sla-measured-and-reported` | 7.14 |
| G-11 token distribution & vesting | on-chain vesting schedule enforcement (**decision: on-chain or off-chain?**) | `vesting-cliff-enforced`, `early-claim-rejected` | 8.12 |
| G-12 remote-attestation provisioning | DCAP-style provisioning/caching service | `provisioning-service-supplies-collateral`, `stale-collateral-refused` | 6.17 |
| G-13 TEE platform migration | validator changes platform **without losing identity/stake** | `platform-migration-preserves-identity`, `migration-cannot-be-used-to-evade-slashing` | 6.21 |
| G-14 archive/RPC node mode | retention policy + query surface as a product mode | `archive-node-serves-historical-query`, `retention-policy-enforced` | 4.20, 5.18 |

---

### WU-22 · ⚠ G-15 The dApp suite (§4) — Subjects 6–7+
Each app is its own triple (code + e2e incl. abuse tests + doc). Phases:
- **Phase 1 — DeFi hub** (DEX, Confidential DEX, Yield, Lending, Confidential Lending, Perps, Predict,
  Insure) + DeFi wallet → doc 11.17, examples 3.24/3.26
- **Phase 2 — coordination** (OpenAccord schema pack, AevorTrust, Marketplace, swap funnel) → 11.18, 11.25
- **Phase 3 — communications & social** (AevorMail, AevorChat, AevorVoice, AevorSocial, AevorForums,
  AevorProfessional, AevorMeet, AevorPaste) → 11.19
- **Phase 4 — creator/dev/media/gaming** (AevorDev, AevorMedia, AevorTube, AevorBounties, AevorRegistry,
  AevorDomains, AevorStream, AevorLearn, Gaming Engine, AevorPlay) → 11.20
- **Phase 5 — enterprise/institutional/AI/RWA** (Subnet Manager, Audit Trail, AevorHealth, AevorSupply,
  AevorResearch, AevorLegal, AevorTreasury/DAO, AevorData Market, AevorAI Hub, AevorVerify, RWA Framework) →
  11.21
- **Cross-cutting** — 11.24 multi-TEE application coordination · 11.26 launch & ecosystem master guide ·
  worked examples 3.25, 3.27, 3.29, 3.30
- **Boundary (write early, it is orientation)** — 11.01 internal infrastructure vs a deployed dApp
- **Per-app security e2e is mandatory** (e.g. Confidential DEX: order privacy preserved, **no front-running
  via leaked state**, settlement conserves value)
- **TEE-aaS modules** 11.03–11.07 (Compute/Edge/Index/Deploy/Storage + AevorPin) 🔒 WU-04 z12

---

## §17.99 FINAL WAVE — code-independent docs (~95, no work unit binds them)

These document **already-finalized behaviour** and depend on no unbuilt code. They are LAST by the ordering
principle (code + e2e first), but they are the cheapest remaining work and are not blocked by anything.

**Contributor/engineering set (write these first within the wave — they protect the method itself):**
**ADD-13** compare-superset consolidation method · **ADD-16** contributing & repository guide · **ADD-10**
benchmark methodology *(also in WU-09)* · **ADD-11** removal & deprecation log *(also in WU-01)* · **ADD-14**
node CLI & startup reference · **ADD-15** honest status: wired vs built-but-not-connected · **ADD-12**
determinism & cross-platform conformance *(also in WU-12)*

**Part 1** 1.01, 1.02, 1.03, 1.09, 1.10, 1.11, 1.13, 1.14, 1.07 ◐
**Part 2** 2.09 ◐, 2.10 ◐, 2.11, 2.12, 2.13, 2.14, 2.15, 2.16, 2.17, 2.18 ◐
**Part 3** 3.03, 3.06, 3.09, 3.15, 3.23
**Part 5** 5.01, 5.02, 5.03, 5.06, 5.09, 5.12, 5.18, 5.19, 5.21, 5.22, 5.23–5.26, ADD-9 (gate doc)
**Part 6** 6.01 **(the TEE headline, z22 — highest-value single doc)**, 6.02–6.06 (per-platform ×5), 6.07 ◐,
6.10 ◐, **6.11 (platform revocation — records m50/m51)**, 6.12–6.16, 6.19, 6.20 🔒 hardware, 6.22
**Part 7** 7.01, 7.02, 7.03, 7.04, 7.05, 7.06, 7.08, 7.12, 7.13, 7.15, 7.16–7.18
**Part 8** 8.01, 8.02, 8.04, 8.09, 8.10, 8.11, 8.15
**Part 9** 9.01, 9.02, 9.05, 9.09, 9.10, 9.12, 9.13, 9.14
**Part 10** 10.01, 10.02, 10.03 ◐, 10.04 ◐, 10.06, 10.14, 10.18, 10.20, 10.21 🔒 Subject 3, 10.22, 10.24 ☑
**Part 11** 11.01

---

## §17.100 EXECUTION ORDER (the single ordered list to work down)

| # | Work unit | Why here |
|---|---|---|
| 1 | **WU-01 security↔tee + defense layer** | closes the last open §6.4z interconnection; security-first |
| 2 | **WU-02 core adoptions + 5th privacy level** | unblocks 10 docs, z8, k8, m8 — the biggest cross-cutting unlock |
| 3 | **WU-03 Execution-DAG move** | closes the Double/Triple-DAG story; removes the last vm duplicate |
| 4 | **WU-04 Subject 2 interface layer** | unblocks 28 Part-4 docs + faucet + TEE-aaS + metrics endpoint |
| 5 | **WU-05 storage stores** | state layer completeness; feeds indexing/query |
| 6 | **WU-06 network stack** | throughput must keep up with parallel execution |
| 7 | **WU-07 multi-validator PoU** | 🔒 devnet; the remaining half of the consensus story |
| 8 | **WU-08 execution framework remainder** | scheduler/pipeline scaling |
| 9 | **WU-09 metrics** | observability + removes the DP over-engineering |
| 10 | **WU-10 VM cleanup + gas + proof scope** | removes dead scope; locks the gas story |
| 11 | **WU-11 MPC Mode A** | after WU-02 gives it ObjectId |
| 12 | **WU-12 multi-frontend compiler** | the developer-surface unlock |
| 13 | **WU-13 governance** · 14 **WU-14 NS** · 15 **WU-15 bridge + chains** | platform services |
| 16 | **WU-16 threshold tuning + sharding** | 🔒 multi-core hardware |
| 17 | **WU-17 Oracle · WU-18 Agentic · WU-19 Cross-Chain TEE Access** | ⚠ absent capabilities, now planned |
| 18 | **WU-20 SDKs · WU-21 the ten smaller gaps** | ⚠ newly found |
| 19 | **WU-22 dApp suite** | last, each app its own triple |
| 20 | **§17.99 code-independent docs (~95)** | final wave |

**Totals: 22 work units + 1 doc wave · ~342 §6.4 sub-items + 15 newly-found capability gaps · 246 docs ·
every named e2e. Nothing from §15, §16, §6.4, §6.5 or §7 is omitted — each appears in exactly one unit.**


### §17.101 m60 benchmark
Ratios **1.03 / 0.99 / 0.99 / 1.02 / 0.99 — median 0.99**, inside the 0.90–1.10 band, tight spread.
Zero code delta (checklist/prompts only) — **no degradation.**

### §17.102 Prompts updated for §17
Both prompts in `PROMPTS.md` now drive off §17:
- **PROMPT A** — §17 named as **THE WORKING LIST**; the queue is built by taking the next **work units from
  §17.100 in order** rather than re-deriving an order; the ordering rule (code+e2e first with bound docs,
  §17.99 code-independent docs last, ADD-10…ADD-16 first within that wave) is stated as decided and
  not-to-be-re-litigated.
- **PROMPT B** — the grep protocol now starts at **the work unit in §17** (CODE / E2E / DOCS rows = the
  definition of done), then the parent clause line-by-line, then §15 sub-items and §16 doc entries.
- **Both** carry the new rule: **a work unit is DONE only when all three rows are ☑**, and **⚠ a doc that
  describes code with no sub-item behind it is a MISSING-FUNCTIONALITY signal → add a new capability gap to
  §17.1 with its own work unit, never write the doc as a doc-only task.** That rule is what produced the 15
  gaps in §17.1 and is now procedural.


---

## §17.103 WU-01 MILESTONE 61 — 1×1 verification (expected → delivered → gap)

**Scope taken this milestone: the security↔TEE half of WU-01 (z6, i1, i8, i9, r13-adjacent) + i17/i18.**
The DDoS/sybil/eclipse half is **honestly blocked** — `00b` FA10 states those e2e require the network stack
("**neg** (§6.4y wire-together)"), i.e. WU-06. Reported as a gap, not rounded up.

| Sub-item | Expected (clause wording) | Delivered | Gap |
|---|---|---|---|
| **i1** | Remove `aevor-security::slashing` (duplicate) | ☑ **removed** — but compare-superset first found a real unique capability: `SlashingCoordinator`'s **per-validator history**, which the canonical `GraduatedSlashingPolicy` lacked (it is stateless). Merged into `aevor-consensus::slashing` as `SlashingHistory`/`SlashingRecord` + `total_slashed_for` + `is_repeat_offender` **before** deleting. security 59→54; consensus 139→144. | none |
| **i2** | consensus `GraduatedSlashingPolicy` = the one canonical slasher | ☑ confirmed; the security prelude now **re-exports the canonical** rather than a duplicate | none |
| **i3** | aevor-config `SlashingConfig` as its params | ☑ (unchanged, confirmed) | none |
| **i8** | Wire `tee_integrity` ↔ aevor-tee | ☑ `EnclaveIntegrityProof::from_verified_attestation` + `TeeIntegrityMonitor::record_attested`. **The real finding: the monitor previously accepted a hand-built proof, so integrity monitoring ran on ASSERTED measurements — it could be told what to see by the party it monitors.** Now only verified attestations enter the record. | none |
| **i9** | Wire `cross_platform` ↔ aevor-tee | ☑ `CrossPlatformVerifier::verify_attested` + `ConsistencyInputError`. **Design choice worth stating: an unverifiable report REFUSES the whole comparison rather than being dropped** — silently dropping it would let an attacker delete the evidence of its own divergence and leave the set looking unanimous. | none |
| **z6** | security↔tee interconnection | ☑ **`aevor-security` now genuinely references `aevor_tee` (was 0 refs)** — the last open §6.4z interconnection that was not blocked on another clause | none |
| **i17** | e2e `TEE-integrity-inconsistency` | ☑ `tee_integrity_inconsistency_is_detected_across_attested_platforms` + 4 negatives (forged / unsealed / stale / degenerate cannot enter the record) | none |
| **i18** | e2e `cross-platform-5TEE-consistency` | ☑ `all_five_attested_platforms_agreeing_is_consistent`, `a_divergent_attested_platform_is_reported` + 4 negatives incl. **`a_forged_divergent_report_cannot_hide_by_being_unverifiable`** | none |
| **i4–i7, i10–i11** | Wire threat_detection / mitigation / byzantine / network_security / audit / validation into node | ☐ **NOT DONE** | ⚠ **GAP — deferred to WU-06** (their e2e are network-stack-dependent per `00b` FA10) |
| **i12** | Verify `security::auth` vs `client::auth` boundary | ☐ **NOT DONE** | ⚠ **GAP — belongs with WU-04** (Subject 2 owns `api::auth`; the three-way boundary should be diffed once) |
| **i13–i16** | e2e DDoS / sybil / eclipse / byzantine-coordinated-attack | ☐ **NOT DONE** | ⚠ **GAP — blocked on WU-06** (`00b` FA10 explicitly pairs them with §6.4y) |
| **w14** | byzantine complementarity (consensus vs security) | ☐ | ⚠ deferred to WU-07 (needs multi-validator) |
| **r13** | anomaly vs threat_detection union | ☐ | ⚠ deferred to WU-09 (metrics) |
| **DOCS 9.07** | Threat model: TEE compromise | ☑ written — 7 scenarios, each with **status: implemented-and-tested vs roadmap**, and an explicit "what this threat model does NOT claim" | none |
| **DOCS ADD-11** | Removal & deprecation log | ☑ written — every removal with the capability merged first, both renames, and the two flagged "duplicates" that were actually correct layering | none |
| **DOCS 9.08 / 9.03 / 6.5g** | network defences / incident response / Security Ops set | ☐ | ⚠ **GAP — 9.08 depends on WU-06**; 9.03 and 6.5g depend on i4–i7 wiring |

**WU-01 status: ◐ PARTIAL — not marked done.** The security↔TEE half is complete (code + e2e + 2 docs); the
node-wiring half and its four e2e are genuinely blocked on WU-06. **Per the rule that a work unit is done only
when all three rows are ☑, WU-01 stays open** and its remainder is folded into WU-06.

**§17 amendment:** WU-06 (network stack) now also carries i4–i7, i10, i11, i13–i16, 9.08, 9.03, 6.5g.
**Benchmark (N=5): 0.97 / 1.02 / 0.98 / 0.98 / 0.99 — median 0.98, in band. No degradation.**


---

## §17.104 WU-02 MILESTONE 62 — 1×1 verification (expected → delivered → gap)

**Scope taken: the §6.4h half of WU-02 (the 5th privacy level).** The §6.4r core-abstraction adoptions
(r1–r6, r9, r14) are a separate cluster and were **not** attempted — reported as a gap, not rounded up.

| Sub-item | Expected (clause wording) | Delivered | Gap |
|---|---|---|---|
| **h1** | Add `SecretShared` to `aevor_core::privacy::PrivacyLevel` (→ 5 levels) | ☑ added as `= 4`, **above `Confidential`** so it satisfies any lower subnet baseline. Extended **every** method, not just the enum: `requires_tee`, `requires_anti_snooping`, new `requires_secret_sharing`, `gas_multiplier` (16×), `Display`, and a new `all()`. **Full workspace lib build clean — all 189 `PrivacyLevel::` match sites handle the new variant.** | none |
| **h2** | Extend object ownership for N-of-M multi-party objects | ☑ `SecretSharedOwnership` (parties + threshold) with `is_authorized`, `any_single_party_suffices`, `is_party`. **Fails closed at construction:** zero threshold, unreachable threshold, <2 parties (a 1-of-1 "secret share" is a mislabelled Confidential object), and duplicate parties (which would let one holder count twice and silently weaken the threshold) are all refused. | none |
| **h3** | Make `aevor-zk::mpc` operate on `ObjectId` (not abstract bytes) | ☐ **NOT DONE** | ⚠ **GAP — belongs with §6.4g (WU-11)**, which builds the actual MPC protocols; wiring the interface before the protocols exist would be a stub |
| **h4–h7** | Enable joint treasuries / sealed-bid auctions / threshold objects / confidential tally | ◐ **the object-model half is done** (share set + threshold authorisation make all four expressible); the *computation over shares* needs §6.4g | ⚠ partial, honestly marked |
| **h8** | e2e `secret-shared-object-updates-via-mpc` | ☐ | ⚠ **GAP — requires the MPC protocols (§6.4g)**; cannot be written against a share model alone |
| **h9** | e2e `no-single-party-reads-value` | ☑ `no_single_party_can_act_alone` + `a_party_cannot_reach_the_threshold_by_repeating_itself` + `outsiders_cannot_help_reach_the_threshold` | none |
| **h10** | e2e `threshold-object-authorize` | ☑ `threshold_object_authorize` (any threshold-sized distinct subset authorises) | none |
| **h11/h12** | Index 2.06 (4→5) + 10.15 | ☑ index text already corrected (m53); **guide 2.06 now written** | 10.15 spec-level still ☐ |
| **v2** | Wire `privacy_boundaries` (mixed-privacy execution) | ☐ | ⚠ **GAP — deferred to WU-08** |
| **r1–r6, r9, r10, r14** | Core abstraction adoptions (error/traits/validator/MixedPrivacy) | ☐ **NOT ATTEMPTED** | ⚠ **GAP — remains WU-02's second half** |
| **DOCS 2.06** | Five privacy levels | ☑ written — the levels, why Secret-Shared differs *in kind*, the share set's fails-closed rules, mixed-privacy combining, and **honest cost/latency trade-offs** | none |
| **DOCS 2.06b/ADD-2** | Native object-level MPC | ☑ written — **both MPC modes with explicit selection criteria**, and a plain statement that the share model is real today while the protocols computing over it are next | none |
| **DOCS 3.08, 1.08, 7.10, 10.15, 11.22, 11.23, 11.x, 6.5f, 3.14** | the other nine | ☐ | ⚠ **GAP** — several (11.23, 11.x) properly belong with §6.4g's protocols |

**Extra security test delivered beyond the clause:** `a_privacy_level_cannot_be_silently_downgraded_by_max`
— exhaustive over all 5×5 combinations, because a combining rule that could yield something weaker than
either input would be a silent privacy downgrade (`00b` FA4 "Downgrade" outline).

**WU-02 status: ◐ PARTIAL.** The 5th level's *object model* is complete (code + e2e + 2 docs); its
*computation* (h3, h8) is correctly blocked on §6.4g/WU-11, and the §6.4r adoptions remain.
**Also this milestone: the container hit 100% disk (linker crash on the faucet binary — an environment
failure, not a code error); `cargo clean` reclaimed 10 GB and the build was re-verified from scratch.**

**Test deltas:** aevor-core **184 → 199**. All 13 crates green, e2e 42/42, workspace lib build clean.
**Benchmark (N=5): 1.02 / 0.98 / 0.99 / 1.01 / 0.99 — median 0.99, in band. No degradation.**


---

## §17.105 WU-02 second half — MILESTONE 63 — 1×1 verification (expected → delivered → gap)

**Scope: the §6.4r core-abstraction adoptions.**

| Sub-item | Expected (clause wording) | Delivered | Gap |
|---|---|---|---|
| **r4** | Implement `core::traits::Parallelizable` on aevor-dag `ReadWriteSet` | ☑ implemented — **and the equivalence test caught a real semantic divergence**: the trait's default `conflicts_with` is **one-directional** ("do *my* writes touch *your* reads/writes?") while `ConflictDetector` is **symmetric**. A scheduler would have gotten a different answer depending on which operation it asked, and could admit a pair the engine serializes. **Default overridden** to delegate to the engine; equivalence asserted across the full read/write cross-product. aevor-dag 99 → 106. | none |
| **r3** | Adopt `traits` — make impls implement the 14 traits | ◐ **only `Parallelizable` implemented** (the one the clause named explicitly) | ⚠ **GAP — 13 traits still unimplemented** (Verifiable, TeeCompatible, BlockchainObject, PrivacyAware, Committable, Executable, Metered, Serializable, StateAccessible, NetworkPropagatable, CrossPlatformConsistent, MathematicallyVerifiable) |
| **r5** | Make consensus USE `core::validator::ValidatorInfo` | ☑ — **and the diff found something the clause did not anticipate: `aevor-core` carried TWO validator models.** `validator_set` already used `core::consensus::ValidatorEntry` (lightweight, with a **free-standing `is_active` bool**), while `core::validator::ValidatorInfo` (rich: role/status/TEE platforms/capabilities/performance) had 0 users. Bridged via `ValidatorInfo::to_set_entry` where **`is_active` is DERIVED from `status.can_vote()`** — the bool can no longer contradict the status it summarises — plus `selectable_weight()` (zero for any validator that cannot vote). `WeightedValidatorSelection::from_infos` lets the set-ops consume the rich model. **consensus refs to `core::validator`: 0 → 1.** | none |
| **r6** | Keep consensus `validator_set` set-ops = UNION | ☑ Rotation / SetUpdate / WeightedSelection all retained; the rich model now *drives* them rather than replacing them | none |
| **r7** | Confirm aevor-dag `dependency` is the canonical engine | ☑ (previously confirmed; now also the `Parallelizable` implementor) | none |
| **r1** | Adopt `aevor_core::error` workspace-wide | ☐ **NOT ATTEMPTED** | ⚠ **GAP — the largest remaining r-item**; touches every crate's error type |
| **r2** | Keep per-crate variants not covered by core | ☐ | ⚠ blocked on r1 |
| **r8** | Move the Execution-DAG into the canonical engine before deleting the vm dup | ☐ | ⚠ **GAP — this is WU-03**, correctly scheduled next |
| **r9** | Reconcile `MicroDagEntry` / `ParallelPlan` / `ParallelCoordination` as primitives | ☐ | ⚠ **GAP** |
| **r10** | Confirm `core::privacy::MixedPrivacy` canonical (vm dup) | ☐ | ⚠ **GAP — pairs with §6.4c1** (vm `privacy` vs subnet policy) |
| **r11** | Add the 5th `SecretShared` PrivacyLevel here | ☑ **m62** | none |
| **r12** | Compare-superset method in force | ☑ — applied again this milestone (the validator diff) | none |
| **r13 / r14** | anomaly-vs-threat_detection · api-auth vs client-auth unions | ☐ | ⚠ **GAPs — deferred to WU-09 / WU-04** |
| **DOCS 6.5b** | Crate-boundary / wiring map | ☑ written — canonical owner per capability, the three-state model, the three **layer-not-duplicate** pairs, unresolved boundaries, and the consolidation rule with the `Parallelizable` divergence as the worked example of why abstractions must be *proven* to match | none |
| **DOCS 3.14** | Error handling & tx lifecycle for devs | ☐ | ⚠ blocked on r1 |

**Security significance of r5:** `ValidatorEntry::is_active` was a free-standing boolean that could be `true`
for a `Jailed` or `Tombstoned` validator — a flag disagreeing with the state it summarises. It is now derived,
and `selectable_weight()` returns zero for any non-voting validator, so **a penalised validator cannot be
drawn by weighted selection even if its recorded stake weight is non-zero** — the eligibility check is no
longer a separate step a caller might forget. 5 tests assert this.

**WU-02 status: still ◐ PARTIAL.** Second half advanced (r4, r5, r6, r12 done; 6.5b written), but r1/r3's
remaining 13 traits, r9, r10, r13, r14 and nine docs remain. **Not marked done.**

**Test deltas:** aevor-core 199 → **204**, aevor-dag 99 → **106**, consensus 144, execution 103, node 78,
e2e 42/42, clippy 0. **Benchmark (N=5): 1.03 / 0.99 / 1.00 / 1.01 / 0.99 — median 1.00, in band.**


---

## §17.106 WU-03 — MILESTONE 64 — 1×1 verification (expected → delivered → gap)

| Sub-item | Expected (clause wording) | Delivered | Gap |
|---|---|---|---|
| **a1** | DECISION: wire the Execution DAG vs remove + correct the whitepaper | ☑ **WIRE** (decided earlier, executed now) | none |
| **a2 / u1 / r8** | Move `ExecutionDagTracer` INTO aevor-dag so it owns micro+macro+Execution DAGs | ☑ moved to **`aevor-dag::execution_dag`** as `ExecutionDag` — **and the move exposed a broken commitment (below)** | none |
| **b1** | Move/merge `ObjectDagAnalyzer` (compare-superset first) | ☑ compared: its `conflict_free` is a **one-line subset** of `ConflictDetector::conflict_type` → nothing to merge, duplicate deleted | none |
| **b2** | Move/merge the aevor-vm scheduler | ☑ compared: `VmParallelScheduler`'s tx-hash-modulo lanes are a **subset** of `WorkloadDistributor::distribute` → nothing to merge, duplicate deleted | none |
| **b3 / u2** | Delete the aevor-vm duplicates once the superset is merged | ☑ `aevor-vm::parallel` removed (aevor-vm 113 → 99). **Two further unique capabilities were rescued first** that the clause did not name: `ParallelContractSet` (contract-level grouping) and `ConflictAwareLaneAssignment` (records *which* transactions conflict — the canonical `LaneAssignment` carries only transaction+lane). Both moved to `execution_dag`. | none |
| **u3** | Rename `speculative` → `pre_execution` | ☑ **m55** | none |
| **u4 / r4** | Implement `Parallelizable` on `ReadWriteSet` | ☑ **m63** | none |
| **u5** | Tidy the internal conflict representation (dependency/conflict/micro_dag use one consistently) | ☐ **NOT DONE** | ⚠ **GAP — remains open** |
| **v7** | `cross_contract` → the Execution DAG | ☐ | ⚠ **GAP — WU-08** (needs the execution framework wired) |
| **c5** | vm `cross_contract` keep + e2e | ☐ | ⚠ **GAP — WU-10** |
| **a3** | e2e `execution_dag_commitment_verifies_execution_flow` | ☑ **`the_commitment_covers_the_causal_structure_not_just_the_nodes`** — the exact property, as a regression test | none |
| **u6** | e2e `execution-dag-attestation` | ☐ **NOT DONE** | ⚠ **GAP — requires populating the DAG during in-enclave execution and carrying its commitment into the attested outcome.** Honestly out of scope until execution records nodes/edges as it runs. |
| **v16** | e2e `cross-contract-call` | ☐ | ⚠ **GAP — WU-08** |
| **u7** | e2e `fork-resolution-determinism` | ☑ (macro-DAG e2e already covers it) | none |
| **DOCS ADD-6 / 6.5c / 10.02b** | The Execution DAG + Double-DAG doc | ☑ written as `02.xx-the-execution-dag.md` — the three DAGs, **why a state root is not enough**, the broken-commitment disclosure with all three failure modes, the five asserted properties, and an explicit *not yet wired* status | none |
| **u8** | Dual→Triple-DAG headline | ◐ 02.03 + this doc together cover it; a merged headline still owed | ⚠ partial |
| **a4** | Whitepaper Double-DAG reconciliation | ☐ | ⚠ **GAP — the whitepaper still describes the Execution DAG without noting it is unwired to attestation** |

### ⚠ THE FINDING — the Execution-DAG commitment did not commit to the execution flow

`ExecutionDagTracer::commitment()` **XOR-ed the node hashes**. Three independent failures:
1. **Edges were not included at all** — two executions with the same transactions and a *completely
   different causal structure* produced an **identical** commitment. The one property the Execution DAG
   exists to prove was the one property the commitment did not cover.
2. **XOR self-cancels** — recording the same transaction twice returned the commitment to its previous
   value, so a duplicated execution was invisible.
3. **XOR is not collision-resistant** — forging a different node set with a matching commitment is trivial.

Had the capability been moved as-written, a **broken security primitive** would have been promoted into the
canonical engine and described in the whitepaper as "mathematical proof of execution flow correctness".
`ExecutionDag::commitment` now hashes a **domain-separated canonical encoding of nodes AND edges** (each
section sorted and length-prefixed). All three failures are now regression tests, plus determinism across
arrival order — without which two honest nodes could never agree on the commitment.

**WU-03 status: ◐ PARTIAL.** The move, the compare-superset rescues, the fixed commitment, and the doc are
done; u5, u6, v7, c5, a4 and the merged Triple-DAG headline remain.
**Deltas:** aevor-dag 106 → **116**, aevor-vm 113 → **99**, execution 103, node 78, e2e 42/42, clippy 0.
**Benchmark (N=5): 1.00 / 1.02 / 1.00 / 0.90 / 1.05 — median 1.00, in band.**


---

## §17.107 WU-03 CONTINUED — MILESTONE 65 — four challenges answered by measurement

Four questions were raised about m64. Three were valid; one exposed a real design mistake I had made.

### Q1 — "The VM had its own double DAG. Why drop `ObjectDagAnalyzer` / `VmParallelScheduler`?"
**Verified:** grep confirms **nothing anywhere referenced either type** (the only hits were my own removal
comment). They were unreferenced scaffolding, not a working layer. **Architecturally they should not exist
in the VM:** AEVOR rejects conflicts **before execution begins**, in `aevor-dag`, so by the time the VM runs
a transaction the conflict question is already settled — a second, weaker answer in the VM is duplication,
not defence-in-depth. `ObjectDagAnalyzer::conflict_free` was a one-line subset of `ConflictDetector`.
**⚠ But one honest gap the challenge surfaced:** the VM keeps `cross_contract`, which is **where causal
edges originate**, yet has no way to emit them into the Execution DAG. Recorded as a gap under §6.4v.

### Q2 — "Did you drop state roots?"
**No — verified.** `state_root` is bound into the block-outcome digest (`node/src/tee.rs:59`) and has 13
references in the engine. The Execution DAG sits **on top of** it: the state root proves *where execution
ended*, the Execution DAG proves *the causal path taken*. Both are needed — a verifier holding only the
state root cannot distinguish a correct execution from a different route to the same destination.

### Q3 — "Did XOR provide benefits — speed? Could it have been over edges? Did you check scaling?"
**⚠ THIS WAS A REAL MISTAKE AND IT IS NOW FIXED.** I replaced XOR without evaluating what it was good at.
**XOR is order-independent**, which makes a commitment **incremental and shard-mergeable** — a genuine
scaling property. My sort-then-hash replacement destroyed it: sorting forces O(n log n) and a full re-hash
on every update, exactly when execution is spread across lanes or shards.
**Measured (100k nodes + 100k edges):** sort+hash **≈30.8 ms** · **additive multiset ≈23.6 ms (~25% faster)**.
*(The XOR figure in that run was invalid — constant across n, i.e. the optimizer eliminated the dead loop —
and is not quoted.)*
**Corrected implementation: an additive multiset hash** — each node and edge hashed under its own domain tag,
summed mod 2²⁵⁶. Keeps order-independence (incremental + **shard-mergeable**, new `merge()`), and still fixes
every XOR flaw: edges included under a distinct tag; **addition does not cancel** so duplicates are visible;
elements hashed before combining so forgery means breaking BLAKE3. **Mergeability came at no cost — it is
also the faster option.**
**4 new tests:** partial DAGs merge to the same commitment as the whole (the sharding property),
merging is order-independent, merging an empty DAG changes nothing, nodes and edges hash under distinct
domains. All prior security tests still pass. aevor-dag 116 → **120**.

### Q4 — "What does this leave the VM crate with?"
`vm` · `move_runtime` · `bytecode` · `memory` · `gas` · `jit` · `privacy` · `cross_contract` · `interpreter`
· `context` · `instructions` · `objects` · `stdlib`. That is the correct surface for a **bytecode execution
engine**: run instructions, meter gas, manage memory/JIT, hold contexts and objects, expose the stdlib. It
no longer duplicates scheduling or conflict detection, which belong to `aevor-dag`. Open items in the VM
remain c1 (`privacy` vs subnet policy), c2 (`move_runtime` dup), c4–c10 — all already tracked in WU-10.

**Lesson recorded:** *when replacing a primitive, evaluate what the old one was good at before discarding it.*
XOR was wrong for security and right about mergeability; the correct fix keeps the property and fixes the
flaw. My m64 replacement silently traded a scaling property for correctness when both were achievable.
**aevor-dag 120, aevor-vm 99, node 78, e2e 42/42, clippy 0. Benchmark (N=5): 1.00 / 0.99 / 1.00 / 1.01 /
0.99 — median 1.00, in band.**
