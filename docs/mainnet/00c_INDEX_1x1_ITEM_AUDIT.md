# AEVOR — Index 1×1 Item-by-Item Audit

> **An older document, kept as it was.** The design has moved on since. What holds is [`29`](../review/29_CANONICAL_DESIGN_RECORD.md): AEVOR on one page in §0.2, all terms and the words no longer used (final, vote on a result, leader, round, rotation) in §1.0m. Open work: [`CHECKLIST`](../review/CHECKLIST.md). Where this text says otherwise, `29` wins.

**What this is.** A genuine 1×1 pass over **every** entry in `00_MAINNET_DOCUMENTATION_INDEX.md`. For each item: a **verdict** (KEEP / MODIFY / REMOVE), the **feature area** it belongs to (FA1–FA13, from `00b_INDEX_1x1_E2E_COVERAGE.md`), and a one-line **why / what it captures**. Items needing a change are called out; **additions** (things missing from the ~230 that the crate review shows we need) are listed at the end. This is the item-level companion to the feature-area e2e map.

**Feature areas:** FA1 On-Ramp/Wallet/Submission · FA2 PoU/Attestation/Finality/Security-Levels · FA3 Dual-DAG/Parallel-Execution · FA4 Privacy/5-Levels/MPC · FA5 TEE/Multi-Platform/TEE-aaS · FA6 RPC/API/SDK · FA7 Node/Validator/Slashing · FA8 Deployment/Subnets · FA9 Economics · FA10 Security/Network-Defense · FA11 Interop/Cross-Chain · FA12 Ecosystem/dApps · FA13 Cross-Cutting-Protocol (storage, NS, VM, wire, genesis, invariants, metrics, indexing).

**Verdict tally:** 230 reviewed → mostly KEEP, 11 MODIFY (corrections), 0 hard-REMOVE, **9 ADD** (see end). Details below.

---

## Part 1 — Getting Started (14 items)

- **1.01 What is AEVOR?** — KEEP · FA1 (orientation) · one-page on-ramp; source: new WHITEPAPER §1.
- **1.02 Install a wallet** — KEEP · FA1 · aevor-wallet is Subject 1 (done); straightforward.
- **1.03 Create & back up an account (seed, key rotation)** — KEEP · FA1 · wallet keystore + rotation exist (tested).
- **1.04 Get testnet tokens (faucet)** — KEEP · FA1 · aevor-faucet is a standalone binary (built); note it's a separate service, wire for testnet.
- **1.05 Send your first transaction** — KEEP · FA1 · **gated on Subject 2** (external submit path unwired) — co-create doc+code+e2e.
- **1.06 Check a transaction & its finality** — KEEP · FA1/FA2 · needs the query RPC (Subject 2) + finality (FA2).
- **1.07 Security levels (Minimal→Full) as a user** — KEEP · FA2 · information for dapps and wallets only (`29` §1.9 D3); reporting them is CHECKLIST P-2.
- **1.08 Public vs private transactions (what others see)** — MODIFY · FA4 · update to the **five** privacy levels (was implicitly four); the user-facing view of object privacy.
- **1.09 Fees: when you pay / feeless subnets** — KEEP · FA9/FA8 · fee models wired (mainnet/feeless/flat/public).
- **1.10 Wallet security best practices** — KEEP · FA1 · keystore tamper-detection, seed protection.
- **1.11 Recovering / rotating a key without a new wallet** — KEEP · FA1 · exactly the account key-migration capability (tested).
- **1.12 Hardware-wallet integration** — KEEP · FA1 · P2; integration surface (not yet built — note as future).
- **1.13 Post-quantum migration for your account** — KEEP · FA1/FA10 · quantum-safe migration exists (ML-DSA/hybrid).
- **1.14 Troubleshooting common user errors** — KEEP · FA1 · P2 support doc.

## Part 2 — Core Concepts (18 items)

- **2.01 Proof of Uncorruption in plain terms** — KEEP · FA2 · source: WHITEPAPER §3.
- **2.02 Why TEE attestation replaces re-execution (speed story)** — KEEP · FA2 · the PoU thesis.
- **2.03 The dual-DAG: micro-DAG + macro-DAG** — KEEP · FA3 · already says "pre-execution rejection" (correct — no speculation).
- **2.04 Deterministic finality: "valid until proven corrupted"** — KEEP · FA2 · the Uncorrupted Frontier model.
- **2.05 Security levels explained** — KEEP · FA2 · information only, never a consensus rule.
- **2.06 Mixed privacy: the FIVE object privacy levels** — MODIFY ✅(applied) · FA4 · corrected four→five (+Secret-Shared); note object privacy is core/Rust.
- **2.07 The five TEE platforms & cross-attestation** — KEEP · FA5 · SGX/SEV/TrustZone/Keystone/Nitro, all real.
- **2.08 Uncorrupted frontier & real-time corruption detection** — KEEP · FA2/FA3 · aevor-dag::frontier + consensus.
- **2.09 How AEVOR scales without a throughput ceiling** — KEEP · FA3 · unbounded parallelism; **note sharding as further scale (ADD-3)**.
- **2.10 No-degradation-as-validators-join (BLS aggregate finality)** — KEEP · FA2 · the key scaling e2e (§5.4); promote to measured test.
- **2.11 Hybrid trust: PoU + staking/slashing** — KEEP · FA2/FA9 · PoU + graduated slashing.
- **2.12 AEVOR vs PoW/PoS (honest comparison)** — KEEP · FA2 · P2; keep honest per whitepaper tone.
- **2.13 AEVOR vs BFT chains & decentralization trade** — KEEP · FA2 · P2 honest framing.
- **2.14 Cryptography overview (BLAKE3, Ed25519, BLS12-381, ML-DSA, Bulletproofs)** — MODIFY · FA13/FA4 · add the Pedersen/proof-system **layering** note (crypto commitment vs zk range-proof) so it matches the resolved overlap.
- **2.15 Post-quantum readiness** — KEEP · FA10 · ML-DSA + hybrid + migration.
- **2.16 The object model & ownership** — KEEP · FA4/FA13 · objects carry privacy level; core data model.
- **2.17 Consensus time authority (logical ordering)** — KEEP · FA2 · aevor-consensus::timing (total order for dependency chains).
- **2.18 Glossary** — KEEP · FA-all · reuse WHITEPAPER Appendix B.

## Part 3 — Developer Guides (30 items)

- **3.01 Developer quickstart (hello-world dApp)** — KEEP · FA6/FA3 · needs devnet + submit path.
- **3.02 Local devnet setup** — KEEP · FA7 · node run (Subject 3).
- **3.03 The object model for developers** — KEEP · FA4/FA13 · object + privacy + ownership.
- **3.04 Writing a smart contract — intro** — MODIFY · FA13/FA4 · **reframe to the bytecode-canonical multi-frontend model** (§6.4m): bytecode is the consensus ISA; Move/Rust/WASM/EVM are front-ends that compile to it; TEE-access + the 5 privacy levels are **bytecode/core-level primitives**, not Move-specific. The current text over-attributes TEE/privacy to `aevor-move` — correct it.
- **3.05 Building, testing, deploying a contract** — KEEP · FA13 · **gated on Subject 6** (program deployment) — co-create.
- **3.06 Transaction structure & signing (any scheme)** — KEEP · FA1 · 3 schemes (Ed25519/ML-DSA/Hybrid).
- **3.07 Reading state with verified Merkle proofs** — KEEP · FA13/FA6 · MerkleProver inclusion/exclusion.
- **3.08 Privacy-aware programming (five levels)** — MODIFY ✅(applied) · FA4 · corrected to five levels.
- **3.09 Confidential computation with TEE** — KEEP · FA4/FA5 · Confidential level via enclave.
- **3.10 Confidential amounts with range proofs (Bulletproofs)** — KEEP · FA4 · Pedersen commit + Bulletproof (aevor-zk); a whitepaper-claimed feature to wire.
- **3.11 Parallelism-friendly contract design (avoiding conflicts)** — KEEP · FA3 · read/write-set discipline.
- **3.12 Events & subscriptions** — KEEP · FA6 · WebSocket subs (Subject 2 interface).
- **3.13 Client SDKs overview (per language)** — KEEP · FA6 · aevor-client (unwired — Subject 2).
- **3.14 Error handling & transaction lifecycle for devs** — KEEP · FA6/FA13 · adopt aevor-core::error taxonomy (§6.4r).
- **3.15 Cross-object / multi-object transactions** — KEEP · FA3 · multi-object atomicity; ties to Execution-DAG.
- **3.16 Gas/fees model for developers (feeless)** — KEEP · FA9 · byte-fair gas + fee models.
- **3.17 Upgrading contracts** — KEEP · FA13 · **gated on Subject 6** (lifecycle upgrades exist in aevor-execution::lifecycle).
- **3.18 Formal verification & testing patterns** — KEEP · FA13 · P2; ties to invariants (13f).
- **3.19 Oracles & external data** — KEEP · FA12 · Oracle Network is **absent** (build) — note it.
- **3.20 Bridges & cross-network calls** — KEEP · FA11 · aevor-bridge (unwired).
- **3.21 Indexing & querying at scale** — KEEP · FA13 · aevor-storage::indexing (owner/type/privacy).
- **3.22 Name service (NS) integration** — KEEP · FA13 · aevor-ns (DNS-scope).
- **3.23 Best practices & security checklist for dApps** — KEEP · FA12/FA10 · ties to the security e2e per dApp.
- **3.24–3.30 Worked examples (DEX, NFT, payments, DAO, confidential voting, escrow, subscription)** — KEEP (7 items) · FA12 · P2; each gated on its primitives; **confidential voting/escrow exercise privacy+MPC** (FA4).

## Part 4 — RPC & API Reference (28 items)

*All of Part 4 → **FA6**, all **gated on Subject 2** (interface layer unwired). Each KEEP unless noted.*
- **4.01 RPC overview & endpoints** — KEEP · the interface contract.
- **4.02 Authentication & rate limits** — KEEP · **security-critical** (auth + DoS bound — FA6 neg tests).
- **4.03 Submit transaction** — KEEP · the external submit path (Subject 2 flagship).
- **4.04 Query object / account / state** — KEEP.
- **4.05 Get transaction & finality status** — KEEP · ties FA2 finality.
- **4.06 Get block / frontier** — KEEP.
- **4.07 Merkle proof retrieval & verification** — KEEP · FA13 proof integrity.
- **4.08 WS subscriptions: new blocks, finality** — KEEP.
- **4.09 WS subscriptions: object/account changes** — KEEP.
- **4.10 WS subscriptions: events** — KEEP.
- **4.11 Attestation & security-level queries** — KEEP · ties FA2.
- **4.12 NS RPC** — KEEP · FA13.
- **4.13 Validator/committee/staking RPC** — KEEP · ties FA7.
- **4.14 Error codes reference** — KEEP · FA13 canonical codes.
- **4.15 Pagination, batching, limits** — KEEP · **security** (resource-exhaustion bound).
- **4.16–4.18 Client library refs (lang A/B/C)** — KEEP (3) · **MODIFY**: name the actual languages once SDKs exist (placeholder A/B/C → concrete).
- **4.19 gRPC interface (if exposed)** — KEEP · MODIFY: resolve the "if exposed" — decide gRPC yes/no in build; note as a decision.
- **4.20 Running your own RPC/archive node** — KEEP · ties FA7 archive node.
- **4.21 Deprecation & versioning policy** — KEEP · FA13 versioning.
- **4.22–4.28 Per-method deep dives / examples** — KEEP (7) · P2 expansion of the above.

## Part 5 — Running a Node (26 items)

*Node/validator → **FA7**; TEE-provision items also **FA5**. Subjects 3 (node) + 4 (validator).*
- **5.01 Node types overview (full/validator/light)** — KEEP · FA7 · modes exist in node/src.
- **5.02 Hardware & OS requirements (per-TEE matrix)** — KEEP · FA7/FA5 · per-platform matrix.
- **5.03 Install the node software** — KEEP · FA7.
- **5.04 Run a full node** — KEEP · FA7 · **gated on Subject 3** (genesis/lifecycle).
- **5.05 Run a validator: overview & prerequisites** — KEEP · FA7 · **Subject 4**.
- **5.06 Provision a TEE for validation** — KEEP · FA5/FA7 · ties the TEE wiring (§6.4z).
- **5.07 Generate consensus (BLS) & signing (Ed25519) keys** — KEEP · FA7 · both key types.
- **5.08 Stake, register, join the validator set** — KEEP · FA7 · **Subject 4** (validator join unwired).
- **5.09 Validator configuration reference** — KEEP · FA7 · aevor-config.
- **5.10 Monitoring & metrics** — KEEP · FA7/FA13 · health/attestation/finality participation.
- **5.11 Run a light node** — KEEP · FA7 · light_node (checkpoint sync) exists.
- **5.12 Upgrades & version management** — KEEP · FA7/FA13.
- **5.13 Slashing: triggers & avoidance** — KEEP · FA7/FA9 · graduated slashing.
- **5.14 Key management & rotation for validators** — KEEP · FA7/FA10.
- **5.15 Backup, failover, HA** — KEEP · FA7 · shutdown/state-preservation exist.
- **5.16 Networking & firewall setup** — KEEP · FA10 · ports/transport.
- **5.17 Performance tuning** — KEEP · FA7 · **note the 4,096 threshold + benchmark tuning (§6.4x)**.
- **5.18 Running an archive node** — KEEP · FA7 · archive mode exists.
- **5.19 Running in a permissioned subnet** — KEEP · FA8.
- **5.20 Disaster recovery** — KEEP · FA7 · torn-tail recovery (aevor-storage).
- **5.21 Validator economics & reward optimization** — KEEP · FA9.
- **5.22 Decommissioning a validator** — KEEP · FA7.
- **5.23–5.26 Per-cloud/bare-metal recipes** — KEEP (4) · P2.

## Part 6 — TEE & Attestation (22 items)

*All → **FA5**. The foundation of FA2. Subject with §6.4z.*
- **6.01 TEE & attestation overview (threat model)** — KEEP · sources: review 25/27 (done).
- **6.02–6.06 Per-platform setup (SGX/SEV/TrustZone/Keystone/Nitro)** — KEEP (5) · each platform real.
- **6.07 Verifying an attestation** — KEEP · the verify path.
- **6.08 Cross-platform attestation** — KEEP · cross-platform consistency.
- **6.09 Measurement, SVN, production vs debug** — KEEP · **security** (production-required policy).
- **6.10 Attestation freshness & nonce** — KEEP · **security** (replay/freshness).
- **6.11 Handling TEE vulnerabilities & platform revocation** — KEEP · **security** (revocation).
- **6.12–6.16 Per-platform troubleshooting (×5)** — KEEP (5) · P2.
- **6.17 Remote attestation services & provisioning** — KEEP · provisioning.
- **6.18 TEE-as-a-Service overview** — MODIFY ✅(applied) · **exists in aevor-tee::service** (not absent).
- **6.19 Sealing & secret management inside the enclave** — KEEP · sealing (tested).
- **6.20 Performance characteristics per platform** — KEEP · benchmark on real hardware.
- **6.21 Migrating between TEE platforms** — KEEP · cross-platform.
- **6.22 Security hardening checklist** — KEEP · ties FA5 neg tests.

---

## Part 7 — Deployment Models & Subnets (18 items)

*All → **FA8**. Subnet models exist in node/src/subnet (unit-tested).*
- **7.01 Deployment models overview (public/enterprise/hybrid)** — KEEP.
- **7.02 The three axes: permission × fee × privacy** — KEEP · the core subnet model.
- **7.03 Deploy a permissioned subnet** — KEEP · permissioned membership (tested).
- **7.04 Deploy a feeless permissioned subnet** — KEEP · feeless fee model + **resource quotas (security)**.
- **7.05 Deploy a permissioned subnet with fees** — KEEP · fee model on permissioned.
- **7.06 Hybrid deployment (public + private)** — KEEP · cross-subnet.
- **7.07 Subnet governance & membership control** — KEEP · ties FA9 governance.
- **7.08 Cross-subnet interoperability & the frontier** — KEEP · frontier reconciliation (security: no cross-subnet dup).
- **7.09 Subnet resource allocation & quotas** — KEEP · **security** (feeless-abuse bound).
- **7.10 Privacy policy per subnet** — KEEP · FA4 · privacy baseline enforcement.
- **7.11 Bridging a subnet to public mainnet** — KEEP · FA11 · bridge conservation.
- **7.12 Enterprise onboarding playbook** — KEEP · P2.
- **7.13 Compliance & data-residency options** — KEEP · ties TEE-aaS data-residency (FA5).
- **7.14 Subnet monitoring & SLAs** — KEEP · P2.
- **7.15 Migrating a subnet between modes** — KEEP · P2.
- **7.16–7.18 Reference configs (public/feeless/hybrid)** — KEEP (3) · P2.

## Part 8 — Economics & Governance (16 items)

*→ **FA9**. Gas/fees/rewards/slashing wired; governance (aevor-governance) unwired.*
- **8.01 Token overview & utility** — KEEP · source Tokenomics.md.
- **8.02 Fees vs feeless: how each works** — KEEP · fee models.
- **8.03 Staking: delegators & validators** — KEEP · ties FA7.
- **8.04 Rewards & inflation** — KEEP · consensus + TEE-service + performance multiplier.
- **8.05 Slashing policy (graduated)** — KEEP · canonical GraduatedSlashingPolicy.
- **8.06 Governance overview & proposal lifecycle** — KEEP · aevor-governance (unwired — note).
- **8.07 Voting & on-chain parameters** — KEEP · params→config (§6.4).
- **8.08 Treasury & funding** — KEEP · P2.
- **8.09 Feeless-subnet economics in depth** — KEEP · resource-allocation model.
- **8.10 Fee markets & priority** — KEEP · **security** (no centralization under load).
- **8.11 Validator economics modeling** — KEEP · P2.
- **8.12 Token distribution & vesting** — KEEP · MODIFY note: launch-time parameters (not fixed in code) — align with WHITEPAPER §9.6.
- **8.13 Governance security & timelocks** — KEEP · **security** (governance capture / timelock).
- **8.14 Emergency governance & upgrades** — KEEP · **security** (bounded emergency path).
- **8.15 Cross-subnet economic coordination** — KEEP · ties FA8.
- **8.16 Economic parameters reference** — KEEP · the 100+1/byte, 480/5645, reward/slash params.

## Part 9 — Security & Operations (14 items)

*→ **FA10** (+ cross-refs). The security spine.*
- **9.01 Security model overview (what PoU guarantees/assumes)** — KEEP · sources WHITEPAPER §11.
- **9.02 Key management (users/devs/validators)** — KEEP · FA1/FA7.
- **9.03 Incident response & corruption-detection path** — KEEP · FA2 corruption→slash.
- **9.04 Upgrade & fork policy** — KEEP · FA7/FA13 deterministic fork resolution.
- **9.05 Bug bounty & responsible disclosure** — KEEP · process doc.
- **9.06 Auditing & formal methods** — KEEP · ties invariants (13f).
- **9.07 Threat model: TEE compromise scenarios** — KEEP · **security** · single-TEE-compromise-can't-corrupt-consensus.
- **9.08 Network attacks & defenses** — KEEP · **security** · DDoS/sybil/eclipse (§6.4y).
- **9.09 Data privacy & confidentiality guarantees** — KEEP · FA4 non-leakage.
- **9.10 Post-quantum transition operations** — KEEP · FA10 migration.
- **9.11 Monitoring & alerting reference** — KEEP · FA13 metrics.
- **9.12 Backup & recovery reference** — KEEP · FA7 torn-tail recovery.
- **9.13 Compliance overview** — KEEP · P2.
- **9.14 Security FAQ** — KEEP · P2.

## Part 10 — Protocol Reference (24 items)

*Spec-level → mostly **FA13**, with FA2/FA3/FA4/FA11 cross-refs.*
- **10.01 Transaction format & lifecycle** — KEEP · FA1/FA13.
- **10.02 Block & frontier structure** — KEEP · FA3/FA13.
- **10.03 Micro-DAG conflict model (pre-execution rejection)** — KEEP · FA3 · correct (no speculation).
- **10.04 Macro-DAG concurrent block production** — KEEP · FA3.
- **10.05 Finality & BLS aggregate proofs** — KEEP · FA2.
- **10.06 Attestation format (per platform)** — KEEP · FA2/FA5 · **ties the flagship PoU flow (ADD-1)**.
- **10.07 Security-level state machine** — KEEP · FA2.
- **10.08 State model & Merkle commitment (sparse Merkle)** — MODIFY · FA13 · correct to **selective Sorted-vs-Sparse Merkle** (both, chosen per keyspace — §6.4t), not sparse-only.
- **10.09 Consensus messages & flow** — KEEP · FA2.
- **10.10 Cryptographic primitives spec** — MODIFY · FA13 · note the Pedersen/proof-system **layering** (crypto vs zk) resolved in review.
- **10.11 AevorVM instruction set & execution** — KEEP · FA13 · the canonical bytecode ISA (§6.4m); **ties compiler (ADD-4)**.
- **10.12 NS protocol & DNSSEC** — KEEP · FA13.
- **10.13 Networking & gossip protocol** — MODIFY · FA10 · add **erasure-coded data availability + measured-latency peer scoring** (the review's network decisions — ADD-5 folds here).
- **10.14 Wire formats & serialization** — KEEP · FA13 · fuzz-resistant.
- **10.15 Privacy object model spec (five levels + two MPC modes)** — MODIFY ✅(applied) · FA4.
- **10.16 Bridge protocol** — KEEP · FA11 · **conservation invariant**.
- **10.17 Governance protocol** — KEEP · FA9.
- **10.18 Economic protocol (fees/feeless/slashing)** — KEEP · FA9.
- **10.19 Deployment/subnet protocol** — KEEP · FA8.
- **10.20 Error & status codes (canonical)** — KEEP · FA13.
- **10.21 Genesis & chain parameters** — KEEP · FA13 · genesis integrity.
- **10.22 Versioning & upgrade protocol** — KEEP · FA13.
- **10.23 Reference test vectors** — KEEP · FA13 · the cross-platform/bytecode conformance guard.
- **10.24 Formal properties & invariants** — KEEP · FA13 · **the master safety net (13f)** — most important spec doc.

## Part 11 — Ecosystem, dApps & Cross-Chain (26 items)

*Applications/services → **FA12**; cross-chain → **FA11**. Gated on Subjects 2–7 + the dApps.*
- **11.01 Internal infra vs deployed dApp (the hard line)** — KEEP · FA12 · **security boundary** (write early).
- **11.02 TEE-as-a-Service overview** — MODIFY ✅ · FA5/FA12 · exists in aevor-tee::service.
- **11.03 Compute module** — KEEP · FA12 · builds on tee::service.
- **11.04 Edge module (CDN, anti-snooping)** — KEEP · FA12/FA5.
- **11.05 Index module (privacy-preserving indexing)** — KEEP · FA12/FA13.
- **11.06 Deploy module (attested CI/CD)** — KEEP · FA12.
- **11.07 Storage module + AevorPin** — KEEP · FA12/FA13.
- **11.08 Oracle Network (TEE-attested feeds)** — KEEP · FA12 · **absent (build)**; security: feed integrity.
- **11.09 Agentic Transaction Layer (AI agents via TEE sessions)** — KEEP · FA12 · **absent (build)**; security: bounded authority.
- **11.10 OpenAccord on AEVOR** — KEEP · FA11 · external protocol (AEVOR benefits, doesn't own).
- **11.11 SparkPool integration (gas-sponsorship)** — KEEP · FA9/FA11 · external; note optional.
- **11.12 Cross-Chain TEE Access Layer overview** — KEEP · FA11 · **absent (build)** — highest-leverage.
- **11.13 Cross-Chain TEE Adapter Kit** — KEEP · FA11 · how another chain integrates.
- **11.14 Specialized engines (gaming/matching/oracle/AI/CI-CD)** — KEEP · FA12 · P2.
- **11.15 OpenAccord cross-chain swap funnel & relayers (no custody)** — KEEP · FA11 · **security: no custody honeypot**.
- **11.16 Native Bridge vs OpenAccord — when to use which** — KEEP · FA11 · the two modes (§6.4n).
- **11.17 Phase 1 — DeFi hub** — KEEP · FA12 · gated; Confidential DEX/Lending exercise FA4.
- **11.18 Phase 2 — coordination** — KEEP · FA12 · gated.
- **11.19 Phase 3 — communications & social** — KEEP · FA12 · gated.
- **11.20 Phase 4 — creator/dev/media/gaming** — KEEP · FA12 · gated.
- **11.21 Phase 5 — enterprise/institutional/AI/RWA** — KEEP · FA12 · gated.
- **11.22 Object-level privacy for application developers** — KEEP · FA4 · every object carries a policy (core/Rust).
- **11.23 Multi-party computation patterns** — MODIFY · FA4 · split into the **two MPC modes** (native object-level Secret-Shared vs application-level) per §6.4g/h.
- **11.24 Multi-TEE application coordination** — KEEP · FA5/FA12 · distribution + fault tolerance.
- **11.25 Building a vertical marketplace on OpenAccord** — KEEP · FA11/FA12 · P2.
- **11.26 Launch & ecosystem master guide** — KEEP · FA12 · go-to-market.

---

## Items to ADD (missing from the ~230 — surfaced by the crate review)

These capabilities are real (built or on §6.4) but had **no dedicated index entry**. Add them:

- **ADD-1 · 2.02b / 10.06b — The in-enclave execution → attestation → finality flow (the PoU wiring).** FA2. The single flagship mechanism (§6.4z interconnection #1–#2): how execution inside `aevor-tee::runtime` produces an attestation that `aevor-consensus` verifies. Today's docs describe attestation *format* (10.06) but not the *end-to-end flow* — and it's the thing that makes PoU real. **Highest-priority new doc + e2e.**
- **ADD-2 · 2.06b / 10.15b — Native object-level MPC (the Secret-Shared 5th level), distinct from application-level MPC.** FA4. The 5th privacy level as a first-class capability (§6.4r/g/h), separate from the general MPC-patterns doc (11.23).
- **ADD-3 · 5.xx / 10.xx — Sharding (horizontal scaling).** FA8. Deterministic object→shard, cross-shard coordination (node/src/sharding; §6.4aa) — horizontal scale beyond intra-block parallelism. No current entry; 2.09 only alludes to it.
- **ADD-4 · 3.xx / 10.11b — The compiler pipeline: front-ends → shared IR → canonical bytecode.** FA13. The multi-frontend model (§6.4m): Move/Rust/WASM/EVM → IR → bytecode; why bytecode is the consensus target. 3.04/10.11 touch pieces but not the pipeline.
- **ADD-5 · 10.13b — Erasure-coded data availability + measured-latency peer scoring.** FA10. Reed-Solomon DA recovery + the RTT-not-claimed-location peer model + eclipse-diversity (§6.4y). (Can fold into 10.13, but call it out.)
- **ADD-6 · 2.xx / 10.02b — The Execution-DAG (the attested causal invocation chain / "third DAG").** FA3. The attested cross-contract invocation graph (moving from aevor-vm into aevor-dag, §6.4u) — the "Double/Triple-DAG" completeness; not currently distinct from micro/macro-DAG.
- **ADD-7 · 10.08b — Storage architecture: durable log + snapshots + pruning + versioned (rejection-not-retry).** FA13. Beyond the Merkle spec (10.08): the LogBackend durability, snapshots (fast sync), pruning (state growth), and versioned optimistic-lock model (§6.4t).
- **ADD-8 · 9.xx — The master invariants & fails-closed guarantees as a security doc.** FA13/FA10. Promote 13f (conservation, determinism, no-state-on-failure, finality safety, non-leakage, conflict soundness, attestation soundness, fails-closed) to an explicit security-invariants doc — the checklist that every gate run asserts.
- **ADD-9 · 5.xx — Extending the test gate to all 23 crates.** FA13 (ops). Document (and enforce) that the CI gate runs all 23 crates, not 11 — the review's ⚠ gate-gap finding. Operator/CI-facing.

**Net:** 230 KEEP/MODIFY (11 MODIFY, 0 REMOVE) + **9 ADD = ~239 documents.** Every item is now assigned to a feature area (FA1–FA13), each feature area has its capability + security e2e outline in `00b`, and the corrections + additions are recorded here and reflected in `00_INDEX`.
