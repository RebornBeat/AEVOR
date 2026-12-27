# AEVOR Mainnet Documentation — Master Index & Production Plan

> **An older document, kept as it was.** The design has moved on since. What holds is [`29`](../review/29_CANONICAL_DESIGN_RECORD.md): AEVOR on one page in §0.2, all terms and the words no longer used (final, vote on a result, leader, round, rotation) in §1.0m. Open work: [`CHECKLIST`](../review/CHECKLIST.md). Where this text says otherwise, `29` wins.

This is the catalog of the documentation set AEVOR needs for a mainnet launch, organized by audience and **prioritized** so it can be produced systematically rather than all at once. It is the roadmap for the "200+ docs" effort.

**Priorities**
- **P0 — Launch-blocking.** Without these a user/dev/validator literally cannot start. Produce first.
- **P1 — Launch-week.** Needed for a credible launch; can trail P0 by days.
- **P2 — Post-launch.** Depth, edge cases, advanced topics.

**Scale.** The parts below enumerate ~230 documents (Parts 1–11). That is the "200+" — and it is why this index exists: to make the set tractable and to avoid duplicating the *engineering-review* docs already written, which are the source of truth these user-facing docs distill. That review set has grown since this index was first drafted: it is now `aevor-review/00`–`32` plus `CHANGELOG.md` and, most importantly, `CHECKLIST.md` (the single source of truth for build/review status). The current **canonical** docs to distill from are `29_CANONICAL_DESIGN_RECORD.md` (authoritative design + what measurement revised), `30_NODE_OPERATIONS_GUIDE.md` (operator + CLI capability map + the program-deployment gap), `31_REVIEW_METHOD_AND_INTERFACE_GAP.md` (working rules + the interface-layer gap), `32_SUBJECT_1_WALLET.md`, `27_ALL_TEE_PLATFORMS.md`, `25_REAL_TEE_ATTESTATION.md`, and the fee/economics docs `19`–`21` — alongside `WHITEPAPER.md` and `Tokenomics.md`.

**Status legend:** ☐ not started · ◐ drafted · ☑ done. Everything is ☐ today except where noted.

> **E2E coverage (index 1×1 pass done).** `00b_INDEX_1x1_E2E_COVERAGE.md` maps all 11 parts to 13 feature areas, each with **capability + security/negative e2e outlines**, scaling alignment, and gate placement — the guarantee that no capability ships without proof it works and cannot be bypassed. Flagship gap: the **in-enclave→attestation→finality** flow (Feature Area 2 / CHECKLIST §6.4z) is the top new e2e — until it lands, Proof of Uncorruption attests nothing.

> **Doc–code co-creation (nothing here is dropped or permanently blocked).** The whole
> point of the review is to guarantee every capability *exists* — so where a P0 doc
> describes something not yet wired into the interface layer, the doc, its
> functionality, and its e2e tests are **created together in the build phase**, exactly
> as the wallet's code + e2e + doc (`32`) were created together. This is a co-creation
> **order**, not a blocker: the feature will be built, its e2e added to the gate, and
> the doc written — in the same subject, all landing in the finalized codebase.
>
> | doc | capability | created together in |
> |---|---|---|
> | 1.05 Send your first transaction · 4.03–4.06 RPC submit/query | external submit path | **Subject 2** (CLI/API → engine + e2e + doc) |
> | 5.04 Run a full node | `aevor node start` | **Subject 3** (node lifecycle/genesis + e2e + doc) |
> | 5.05–5.08 Validator join/stake | validator CLI | **Subject 4** (validator register/stake + e2e + doc) |
> | 3.05 Deploying a contract · 3.17 Upgrading contracts | program deployment | **Subject 6** (build the capability + e2e + doc) |
>
> Some docs already have a finalized implementation behind them and can be written the
> moment the review phase closes, without waiting on new code: most of Part 2 (Core
> Concepts), Part 6 (TEE/attestation — `25`/`27` done), 1.02–1.03 (wallet/keys — Subject
> 1 done), 8.01–8.02 (economics — finalized), the boundary docs (11.01–11.02), and the
> Part 10 protocol reference. **The index is cross-referenced with `CHECKLIST.md`: an
> item's code, e2e, and doc are tracked together and flip in lockstep.**

---

## Part 1 — Getting Started (end users) · ~14 docs
The absolute on-ramp. A newcomer goes from zero to a verified transaction.

- P0 · 1.01 What is AEVOR? (one-page orientation)
- P0 · 1.02 Install a wallet
- P0 · 1.03 Create and back up an account (seed, key rotation basics)
- P0 · 1.04 Get testnet tokens (faucet)
- P0 · 1.05 Send your first transaction
- P0 · 1.06 Check a transaction and its finality
- P1 · 1.07 Understanding security levels (Minimal→Full) as a user
- P1 · 1.08 Public vs private transactions (the FIVE object privacy levels — what others can see)
- P1 · 1.09 Fees: when you pay, when you don't (feeless subnets)
- P1 · 1.10 Wallet security best practices
- P1 · 1.11 Recovering / rotating a key without a new wallet
- P2 · 1.12 Hardware-wallet integration
- P2 · 1.13 Post-quantum migration for your account (what/when)
- P2 · 1.14 Troubleshooting common user errors

## Part 2 — Core Concepts (understanding AEVOR) · ~18 docs
The mental model. Distilled from `aevor-review/00`, `08`, `12`.

- P0 · 2.01 Proof of Uncorruption in plain terms
- P0 · 2.02 Why TEE attestation replaces re-execution (the speed story)
- P0 · 2.03 The dual-DAG: micro-DAG (conflicts) + macro-DAG (blocks)
- P0 · 2.04 Deterministic finality: "valid until proven corrupted"
- P1 · 2.05 Security levels explained (information for dapps)
- P1 · 2.06 Mixed privacy: the FIVE object privacy levels (Public/Protected/Private/Confidential/Secret-Shared — the 5th is native object-level MPC; object privacy is core/Rust, not a bytecode primitive)
- P1 · 2.07 The five TEE platforms and cross-attestation
- P1 · 2.08 Uncorrupted frontier & real-time corruption detection
- P1 · 2.09 How AEVOR scales without a throughput ceiling
- P1 · 2.10 No-degradation-as-validators-join (BLS aggregate finality) — *distills review §5.4*
- P1 · 2.11 Hybrid trust: PoU + staking/slashing
- P2 · 2.12 AEVOR vs PoW/PoS (honest comparison)
- P2 · 2.13 AEVOR vs BFT chains and the decentralization trade (honest Sui framing)
- P2 · 2.14 Cryptography overview (BLAKE3, Ed25519, BLS12-381, ML-DSA, Bulletproofs)
- P2 · 2.15 Post-quantum readiness
- P2 · 2.16 The object model & ownership
- P2 · 2.17 Consensus time authority (logical ordering)
- P2 · 2.18 Glossary

## Part 3 — Developer Guides (building on AEVOR) · ~30 docs
Everything a dApp developer needs.

- P0 · 3.01 Developer quickstart (hello-world dApp)
- P0 · 3.02 Local devnet setup
- P0 · 3.03 The object model for developers
- P0 · 3.04 Writing a smart contract — intro *(BYTECODE-CANONICAL, MULTI-FRONTEND model per the execution-model decision: the network executes a single canonical bytecode ISA (`aevor-vm`, e.g. `Ld`/`Add`/`Div`), and languages are FRONT-ENDS that compile to it — `aevor-move` (42 tests, the Move front-end), a Rust dialect, WASM, and EVM-compat. TEE-access and the five privacy levels are enforced at the bytecode/core level and exposed by every front-end in its own syntax — they are NOT Move-specific. A prior edit over-attributed TEE/privacy to `aevor-move`; corrected here.)*

- P0 · 3.05 Building, testing, deploying a contract
- P0 · 3.06 Transaction structure & signing (any scheme)
- P1 · 3.07 Reading state with verified Merkle proofs
- P1 · 3.08 Privacy-aware programming (Public/Protected/Private/Confidential/Secret-Shared objects — five levels)
- P1 · 3.09 Confidential computation with TEE
- P1 · 3.10 Confidential amounts with range proofs (Bulletproofs)
- P1 · 3.11 Parallelism-friendly contract design (avoiding conflicts)
- P1 · 3.12 Events & subscriptions
- P1 · 3.13 Client SDKs overview (per language)
- P1 · 3.14 Error handling & transaction lifecycle for devs
- P2 · 3.15 Cross-object / multi-object transactions
- P2 · 3.16 Gas/fees model for developers (and feeless subnets)
- P2 · 3.17 Upgrading contracts
- P2 · 3.18 Formal verification & testing patterns
- P2 · 3.19 Oracles & external data
- P2 · 3.20 Bridges & cross-network calls
- P2 · 3.21 Indexing & querying at scale
- P2 · 3.22 Name service (NS) integration
- P2 · 3.23 Best practices & security checklist for dApps
- P2 · 3.24–3.30 Worked examples (DEX, NFT, payments, DAO, confidential voting, escrow, subscription)

## Part 4 — RPC & API Reference · ~28 docs
The interface contract. One doc per method family + transport.

- P0 · 4.01 RPC overview & endpoints
- P0 · 4.02 Authentication & rate limits
- P0 · 4.03 JSON-RPC: submit transaction
- P0 · 4.04 JSON-RPC: query object / account / state
- P0 · 4.05 JSON-RPC: get transaction & finality status
- P0 · 4.06 JSON-RPC: get block / frontier
- P1 · 4.07 JSON-RPC: Merkle proof retrieval & verification
- P1 · 4.08 WebSocket subscriptions: new blocks, finality
- P1 · 4.09 WebSocket subscriptions: object/account changes
- P1 · 4.10 WebSocket subscriptions: events
- P1 · 4.11 Attestation & security-level queries
- P1 · 4.12 NS (name service) RPC
- P1 · 4.13 Validator/committee/staking RPC
- P1 · 4.14 Error codes reference
- P1 · 4.15 Pagination, batching, and limits
- P2 · 4.16 Client library: reference (name the concrete language once the SDK exists — placeholder A/B/C to resolve)
- P2 · 4.17 Client library: (language B) reference
- P2 · 4.18 Client library: (language C) reference
- P2 · 4.19 gRPC interface — DECISION: resolve whether gRPC is exposed (build-phase decision)
- P2 · 4.20 Running your own RPC/archive node
- P2 · 4.21 Deprecation & versioning policy
- P2 · 4.22–4.28 Per-method deep dives / examples

## Part 5 — Running a Node · ~26 docs
Full node, light node, and **validator on TEE**. Distilled from `aevor-review/05` (TEE dev guide).

- P0 · 5.01 Node types overview (full / validator / light)
- P0 · 5.02 Hardware & OS requirements (incl. per-TEE-platform matrix)
- P0 · 5.03 Install the node software
- P0 · 5.04 Run a full node (sync, config, ports)
- P0 · 5.05 **Run a validator: overview & prerequisites**
- P0 · 5.06 **Provision a TEE for validation (platform-agnostic steps)**
- P0 · 5.07 **Generate consensus (BLS) & signing (Ed25519) keys**
- P0 · 5.08 **Stake, register, and join the validator set**
- P1 · 5.09 Validator configuration reference
- P1 · 5.10 Monitoring & metrics (health, attestation, finality participation)
- P1 · 5.11 Run a light node (proof verification, trusted root)
- P1 · 5.12 Upgrades & version management
- P1 · 5.13 Slashing: what triggers it and how to avoid it
- P1 · 5.14 Key management & rotation for validators
- P1 · 5.15 Backup, failover, and high availability
- P1 · 5.16 Networking & firewall setup
- P2 · 5.17 Performance tuning (distills review `Performance Tuning`)
- P2 · 5.18 Running an archive node
- P2 · 5.19 Running in a permissioned subnet
- P2 · 5.20 Disaster recovery
- P2 · 5.21 Validator economics & reward optimization
- P2 · 5.22 Decommissioning a validator
- P2 · 5.23–5.26 Per-cloud/bare-metal deployment recipes

## Part 6 — TEE & Attestation (per platform) · ~22 docs
The hardware-trust core. One setup + attestation guide per platform ×5, plus cross-cutting.

- P0 · 6.01 TEE & attestation overview (why, threat model)
- P0 · 6.02 Intel SGX: setup for validation
- P0 · 6.03 AMD SEV: setup for validation
- P0 · 6.04 ARM TrustZone: setup for validation
- P0 · 6.05 RISC-V Keystone: setup for validation
- P0 · 6.06 AWS Nitro Enclaves: setup for validation
- P1 · 6.07 Verifying an attestation (developer/operator)
- P1 · 6.08 Cross-platform attestation & why it matters
- P1 · 6.09 Measurement, SVN, and production vs debug enclaves
- P1 · 6.10 Attestation freshness & nonce handling
- P1 · 6.11 Handling TEE vulnerabilities & platform revocation
- P2 · 6.12–6.16 Per-platform troubleshooting (×5)
- P2 · 6.17 Remote attestation services & provisioning
- P2 · 6.18 TEE-as-a-Service overview (implementation exists in aevor-tee::service — allocation/QoS/health/mesh/enterprise/federated — unwired; not absent)
- P2 · 6.19 Sealing & secret management inside the enclave
- P2 · 6.20 Performance characteristics per platform
- P2 · 6.21 Migrating between TEE platforms
- P2 · 6.22 Security hardening checklist

## Part 7 — Deployment Models & Subnets · ~18 docs
Permissionless / permissioned / feeless / hybrid. Grounded in `aevor-config/src/deployment` + review §6.

- P0 · 7.01 Deployment models overview (public / enterprise subnet / hybrid)
- P0 · 7.02 The three independent axes: permission × fee × privacy
- P1 · 7.03 Deploy a permissioned subnet
- P1 · 7.04 Deploy a **feeless** permissioned subnet (resource-allocation economics)
- P1 · 7.05 Deploy a permissioned subnet **with fees**
- P1 · 7.06 Hybrid deployment (public + private)
- P1 · 7.07 Subnet governance & membership control
- P1 · 7.08 Cross-subnet interoperability & the frontier
- P2 · 7.09 Subnet resource allocation & quotas
- P2 · 7.10 Privacy policy per subnet
- P2 · 7.11 Bridging a subnet to public mainnet
- P2 · 7.12 Enterprise onboarding playbook
- P2 · 7.13 Compliance & data-residency options
- P2 · 7.14 Subnet monitoring & SLAs
- P2 · 7.15 Migrating a subnet between modes
- P2 · 7.16–7.18 Reference configs (public / feeless-subnet / hybrid)

## Part 8 — Economics & Governance · ~16 docs
Distilled from `Tokenomics.md`.

- P0 · 8.01 Token overview & utility
- P0 · 8.02 Fees vs feeless: how each works
- P1 · 8.03 Staking: delegators & validators
- P1 · 8.04 Rewards & inflation
- P1 · 8.05 Slashing policy (graduated)
- P1 · 8.06 Governance overview & proposal lifecycle
- P1 · 8.07 Voting & on-chain parameters
- P2 · 8.08 Treasury & funding
- P2 · 8.09 Feeless-subnet economics in depth
- P2 · 8.10 Fee markets & priority
- P2 · 8.11 Validator economics modeling
- P2 · 8.12 Token distribution & vesting (launch-time parameters, not fixed in code — align with WHITEPAPER §9.6)
- P2 · 8.13 Governance security & timelocks
- P2 · 8.14 Emergency governance & upgrades
- P2 · 8.15 Cross-subnet economic coordination
- P2 · 8.16 Economic parameters reference

## Part 9 — Security & Operations · ~14 docs
- P0 · 9.01 Security model overview (what PoU guarantees, what it assumes)
- P1 · 9.02 Key management (users, devs, validators)
- P1 · 9.03 Incident response & the corruption-detection path
- P1 · 9.04 Upgrade & fork policy
- P1 · 9.05 Bug bounty & responsible disclosure
- P2 · 9.06 Auditing & formal methods
- P2 · 9.07 Threat model: TEE compromise scenarios & mitigations
- P2 · 9.08 Network attacks & defenses
- P2 · 9.09 Data privacy & confidentiality guarantees
- P2 · 9.10 Post-quantum transition operations
- P2 · 9.11 Monitoring & alerting reference
- P2 · 9.12 Backup & recovery reference
- P2 · 9.13 Compliance overview
- P2 · 9.14 Security FAQ

## Part 10 — Protocol Reference (spec-level) · ~24 docs
The authoritative reference; distills `WHITEPAPER.md` + `aevor-review/04`, `08`.

- P1 · 10.01 Transaction format & lifecycle
- P1 · 10.02 Block & frontier structure
- P1 · 10.03 Micro-DAG conflict model (pre-execution rejection)
- P1 · 10.04 Macro-DAG concurrent block production
- P1 · 10.05 Finality & BLS aggregate proofs
- P1 · 10.06 Attestation format (per platform)
- P1 · 10.07 Security-level state machine
- P2 · 10.08 State model & Merkle commitment (SELECTIVE Sorted-vs-Sparse Merkle — both, chosen per keyspace for throughput)
- P2 · 10.09 Consensus messages & flow
- P2 · 10.10 Cryptographic primitives spec (note the layering: crypto commitment vs zk range-proof/proof-systems)
- P2 · 10.11 AevorVM instruction set & execution
- P2 · 10.11c Program deployment & cross-contract invocation architecture (Subject 6 / WU-23 — `Instruction::CallContract`, contract code as a gated object, `Deploy` transaction dispatch)
- P2 · 10.12 NS protocol & DNSSEC
- P2 · 10.13 Networking & gossip protocol (incl. erasure-coded data availability + measured-latency peer scoring with eclipse-diversity)
- P2 · 10.14 Wire formats & serialization
- P2 · 10.15 Privacy object model spec (FIVE levels incl. Secret-Shared; the two MPC modes: native object-level vs application-level)
- P2 · 10.16 Bridge protocol
- P2 · 10.17 Governance protocol
- P2 · 10.18 Economic protocol (fees/feeless/slashing)
- P2 · 10.19 Deployment/subnet protocol
- P2 · 10.20 Error & status codes (canonical)
- P2 · 10.21 Genesis & chain parameters
- P2 · 10.22 Versioning & upgrade protocol
- P2 · 10.23 Reference test vectors
- P2 · 10.24 Formal properties & invariants

## Part 11 — Ecosystem, dApps & Cross-Chain · ~26 docs
The application layer and the internal/external boundary. This part was absent from
the original index; it is the documentation for everything in `CHECKLIST.md` §4.
None of these can be produced ahead of the dApps themselves — they are the last
wave, gated on Subjects 2–7.

*Internal/external boundary (write early — it is orientation, not app-specific):*
- P1 · 11.01 What is internal infrastructure vs a deployed dApp (the hard line)
- P1 · 11.02 TEE-as-a-Service overview (Compute / Edge / Index / Deploy / Storage — the internal "decentralized AWS", formerly SuiStack0X)
- P2 · 11.03 Compute module (serverless, attested execution)
- P2 · 11.04 Edge module (CDN, anti-snooping)
- P2 · 11.05 Index module (privacy-preserving indexing)
- P2 · 11.06 Deploy module (reproducible attested CI/CD)
- P2 · 11.07 Storage module + AevorPin (IPFS mirror + TEE-encrypted durable tier)
- P2 · 11.08 Oracle Network (TEE-attested feeds)
- P2 · 11.09 Agentic Transaction Layer (AI agents via TEE-secured sessions)

*External protocols (neutral, chain-agnostic — AEVOR benefits but does not own):*
- P2 · 11.10 OpenAccord on AEVOR (Intents/Outcomes; Private/Confidential intents via TEE; absorbs deprecated SuiRamp + SuiTrust)
- P2 · 11.11 SparkPool integration (gas-sponsorship market; gasless onboarding)

*Cross-chain (the highest-leverage pre-mainnet story):*
- P1 · 11.12 Cross-Chain TEE Access Layer overview
- P1 · 11.13 Cross-Chain TEE Adapter Kit (how another chain integrates)
- P2 · 11.14 Specialized engines (gaming/anti-cheat, confidential matching, oracle, confidential AI inference, secure CI/CD)
- P2 · 11.15 OpenAccord cross-chain swap funnel & Fulfillment Relayers (no bridge custody)
- P2 · 11.16 Native Bridge vs OpenAccord — when to use which

*dApp suite (one doc per phase cluster; each gated on its build subject):*
- P2 · 11.17 Phase 1 — DeFi hub (DEX, Confidential DEX, Yield, Lending, Confidential Lending, Perps, Predict, Insure) + DeFi wallet
- P2 · 11.18 Phase 2 — coordination (OpenAccord schema pack, AevorTrust, Marketplace, swap funnel)
- P2 · 11.19 Phase 3 — communications & social (AevorMail, AevorChat, AevorVoice, AevorSocial, AevorForums, AevorProfessional, AevorMeet, AevorPaste)
- P2 · 11.20 Phase 4 — creator/dev/media/gaming (AevorDev, AevorMedia, AevorTube, AevorBounties, AevorRegistry, AevorDomains, AevorStream, AevorLearn, Gaming Engine, AevorPlay)
- P2 · 11.21 Phase 5 — enterprise/institutional/AI/RWA (Subnet Manager, Audit Trail, AevorHealth, AevorSupply, AevorResearch, AevorLegal, AevorTreasury/DAO, AevorData Market, AevorAI Hub, AevorVerify, RWA Framework)

*Cross-cutting for the whole suite:*
- P1 · 11.22 Object-level privacy for application developers (every object — tx payload AND dApp state — carries a policy)
- P2 · 11.23 Multi-party computation patterns — the TWO modes: native object-level (Secret-Shared 5th level, core/Rust) vs application-level (arbitrary compute via aevor-zk::mpc)
- P2 · 11.24 Multi-TEE application coordination (distribution, fault tolerance)
- P2 · 11.25 Building a vertical marketplace on OpenAccord
- P2 · 11.26 Launch & ecosystem master guide (the go-to-market narrative; source: the launch guide)

---

## Additions from the Index 1×1 Audit (`00c`) — capabilities that lacked an entry

The item-by-item audit (`00c_INDEX_1x1_ITEM_AUDIT.md`) confirmed all ~230 items (11 MODIFY, 0 REMOVE) and surfaced **9 additions** — real capabilities (built or on CHECKLIST §6.4) with no dedicated doc:

- P0 · **ADD-1 · 2.02b/10.06b — The in-enclave execution → attestation → finality FLOW** (the PoU wiring; §6.4z). *Flagship; highest-priority new doc + e2e.*
- P1 · **ADD-2 · 2.06b/10.15b — Native object-level MPC (the Secret-Shared 5th level)**, distinct from application-level MPC (§6.4g/h/r).
- P1 · **ADD-3 · 5.xx/10.xx — Sharding (horizontal scaling)** — deterministic object→shard + cross-shard coordination (§6.4aa).
- P1 · **ADD-4 · 3.xx/10.11b — The compiler pipeline: front-ends → shared IR → canonical bytecode** (§6.4m).
- P1 · **ADD-5 · 10.13b — Erasure-coded data availability + measured-latency peer scoring** (§6.4y).
- P1 · **ADD-6 · 2.xx/10.02b — The Execution-DAG** (attested causal invocation chain / third DAG; §6.4u).
- P2 · **ADD-7 · 10.08b — Storage architecture: durable log + snapshots + pruning + versioned (rejection-not-retry)** (§6.4t).
- P0 · **ADD-8 · 9.xx — The master invariants & fails-closed guarantees** (promote `00b` §13f to a security-invariants doc; asserted every gate run).
- P1 · **ADD-9 · 5.xx — Extending the CI gate to all 23 crates** (the ⚠ gate-gap finding; operator/CI-facing).

**Net doc count: ~239** (230 + 9). Every item is assigned to a feature area (FA1–FA13) in `00c`, and each feature area's capability + security e2e outline lives in `00b`.

## Production sequence (recommended)
1. **P0 wave (~40 docs):** Parts 1 (1.01–1.06), 2 (2.01–2.04), 3 (3.01–3.06), 4 (4.01–4.06), 5 (5.01–5.08), 6 (6.01–6.06), 7 (7.01–7.02), 8 (8.01–8.02), 9 (9.01), 10 (—). This is a launchable set: a user can transact, a dev can build, a validator can join on TEE, and the deployment axes are documented.
2. **P1 wave (~80 docs):** credible-launch depth across all parts.
3. **P2 wave (~90 docs):** advanced/reference/edge.

## Sourcing (avoid duplication)
Each user-facing doc **distills** an existing engineering-review doc rather than re-deriving it — the review set (`aevor-review/00`–`32`, with `29`–`32` the current canonical docs) plus `WHITEPAPER.md` and `Tokenomics.md` are the source of truth, and `CHECKLIST.md` is the source of truth for *status*. Single-source-of-truth discipline applies to docs too: concepts live in one canonical place (Part 2 / Part 10) and other docs link to them.

## Current phase: BUILD (review phase closed)

The review phase is **complete and closed** — all 23 crates body-reviewed 1×1, all node e2e + benchmarks reviewed, the index 1×1 pass done (`00b` feature-area e2e map + `00c` item-by-item audit), and `WHITEPAPER.md` + `README.md` rewritten. The `docs/review/00`–`28` merge and the whitepaper figure audit were **dropped as unnecessary** (superseded by the new whitepaper).

**We are now building.** For each subject (2→7) and each `CHECKLIST.md` §6.4 item, three things are created **together**: the functionality, its **e2e tests** (capability *and* security/negative, from `00b`), and its **guide doc** in `docs/guides/` — organized by the Part it belongs to. Each landing flips its ☐ here and in `CHECKLIST.md`.

**Build priority:** (1) §6.4z wire `aevor-tee` — the core PoU flow (execution → in-enclave runtime → attestation → 5-platform verify → consensus → finality); (2) Subject 2, the interface layer (api/client → node + CLI submit path); (3) the rest of §6.4 (a–aa) and Subjects 3–7.

**Gate:** ☑ **extended to all 23 crates** (was 11 — ADD-9), plus a new e2e gate per subject, with the master invariants (`00b` §13f / guide `09.00`) asserted on every run.

### Guides produced so far
- ☑ `docs/guides/README.md` — the guide set's organization + co-creation rule.
- ☑ `docs/guides/part02-concepts/02.02b-in-enclave-execution-attestation-finality.md` — **ADD-1 (P0)**: the core PoU flow (in-enclave execution → outcome digest → sealed attestation → five-platform verify → finality), the binding property, and the full rejection table. Ships with `aevor-execution::enclave` + 18 tests.
- ☑ `docs/guides/part02-concepts/02.02c-attestation-drives-finality.md` — **ADD-1 continued (P0)**: the five conditions an attestation must meet to contribute finality weight, why a round of unverifiable attestations never finalizes, and the rejection-as-evidence table. Ships with `aevor-consensus::pou` + 15 tests.
- ☑ `docs/guides/part02-concepts/02.01-proof-of-uncorruption.md` — **2.01 (P0)**: PoU in plain terms.
- ☑ `docs/guides/part02-concepts/02.02-why-attestation-replaces-reexecution.md` — **2.02 (P0)**: the performance argument + honest boundaries.
- ☑ `docs/guides/part02-concepts/02.05-security-level-acceleration.md` — **2.05 (P1)**: Minimal→Full tell a dapp how many validators have confirmed; never a consensus rule.
- ☑ `docs/guides/part02-concepts/02.07-five-tee-platforms.md` — **2.07 (P1)**: five families, why five not one, cross-attestation + behavioural consistency.
- ☑ `docs/guides/part02-concepts/02.08-uncorrupted-frontier.md` — **2.08 (P1)**: the frontier, "valid until proven corrupted", detection → evidence → slashing.
- ☑ `docs/guides/part02-concepts/02.03-the-dual-dag.md` — **2.03 (P0)**: micro-DAG + macro-DAG, pre-execution rejection, deterministic fork resolution, why throughput scales.
- ☑ `docs/guides/part02-concepts/02.04-deterministic-finality.md` — **2.04 (P0)**: "valid until proven corrupted", what finality does not do.
- ☑ `docs/guides/part06-tee/06.08-cross-platform-attestation.md` — **6.08 (P1)**: the two distinct consistency questions (majority over measurements vs **unanimity over results**), why divergence yields no agreed hash, selector honesty, threshold/health/diversity.
- ☑ `docs/guides/part06-tee/06.09-measurement-svn-production-vs-debug.md` — **6.09 (P1)**: measurement/SVN/production-vs-debug as *enforced* admission rules, platform-preference resolution, and the platform-advisory response (raise `min_svn` → vulnerable enclaves stop contributing finality). Ships with the config wiring + 8 tests.
- ☑ `docs/guides/part09-security/09.00-master-invariants.md` — **ADD-8 (P0)**: the eight invariants (value conservation, determinism, no-state-on-failure, finality safety, privacy non-leakage, conflict soundness, attestation soundness, fails-closed) asserted every gate run.
