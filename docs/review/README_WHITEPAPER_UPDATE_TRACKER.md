> **An older document, kept as it was.** What holds is [`29`](29_CANONICAL_DESIGN_RECORD.md): AEVOR on one page in §0.2, all terms in §1.0m. Open work: [`CHECKLIST`](CHECKLIST.md).

# README / WHITEPAPER Update Tracker

**Purpose.** A single running list of every correction, addition, and honest-status note the build phase has produced that belongs in the public-facing `README.md` / `WHITEPAPER.md` — so nothing found mid-milestone gets lost before the docs are updated. Updated every milestone that touches something user-facing. **Do not edit the README/WHITEPAPER from this doc directly** — apply these in one pass once a work unit (or the whole build phase) closes, so the narrative docs are edited deliberately, not piecemeal.

**Status legend:** ☐ owed · ✅ already applied (with the milestone that applied it)

---

## 1. Corrections (things the docs said that were wrong or are now wrong)

| # | What the docs claimed | What's actually true | Status |
|---|---|---|---|
| C1 | `aevor-crypto` doc comment: "200,000+ TPS throughput target" | No throughput figure is asserted; representative numbers require multi-core hardware measurement | ✅ m54 |
| C2 | Node startup banner + doc comment: "reference hardware has measured 200,000+ TPS sustained" | Same as C1 — unmeasured claim baked into the running binary | ✅ m54 |
| C3 | `docs/review/06_USER_GUIDE.md`: "200,000+ TPS sustained, 1,000,000+ burst, ~20ms–1s confirmation" as measured baselines | Replaced with only what's actually measured: flat per-lane cost, flat BLS verify 128→50,000 validators, 58–107× verify-vs-reexecute | ✅ m54 |
| C4 | (Prior removed README section) "AevorVM: Hyper-Performant Double DAG Execution" implied VM-level hardware acceleration was active | `aevor-tee::acceleration` (AES-NI/ARM Crypto/SIMD detection) is real but has **zero external references** — built, never wired (G-16) | ☐ owed |
| C5 | (Same removed section) implied the Execution DAG's "mathematical proof of execution flow correctness" was sound | The original commitment (XOR over node hashes) did not commit to edges at all — fixed to an additive multiset hash in m65; the fixed version should be what any restored description describes | ☐ owed if this section is restored |
| C6 | (Internal — no public doc affected, but recorded for completeness) Three benchmarks (`bench_multi_lane_round`, `bench_sharded_verification_scaling`, `bench_state_sharding_scaling`) had a fixture bug — every lane's engine shared one default validator identity while claiming distinct producers, correctly rejected by the anti-framing check | Fixed m70 by setting `validator_id` per lane; confirmed no engine/macro-DAG defect — the numbers in any prior doc referencing multi-lane/sharded throughput remain valid, now re-verified | ✅ m70 |

## 2. Additions (real, tested capability with no public-facing description yet)

| # | Addition | Source | Status |
|---|---|---|---|
| A1 | **The Execution DAG is a third structure**, not part of the Dual-DAG — proves *causal path*, not just final state; commitment is an additive multiset hash (mergeable, ~25% faster than sort-then-hash at 100k elements); bound into the attestation digest alongside the outcome | m64–m67 | ✅ WHITEPAPER §4.6 added m67 — **README still owed** |
| A2 | **5th privacy level `SecretShared`** — native object-level MPC, no single party (or enclave) ever holds the plaintext; share-set model with fails-closed construction (zero/unreachable threshold, <2 parties, duplicate parties all refused) | m62 | ☐ owed — README + WHITEPAPER §5 |
| A3 | **The two MPC modes** and how to choose between them (native object-level vs application-level `aevor-zk::mpc`), deliberately shaped like the native-bridge-vs-OpenAccord choice | m62 | ☐ owed |
| A4 | **Config-driven TEE policy**: `min_svn` and platform restriction as *enforced* admission rules, not descriptive metadata — the mechanism for responding to a platform vulnerability disclosure (exclude a version or a whole platform family without a protocol change) | m43, m50 | ☐ owed — belongs in the security/TEE section |
| A5 | **The PoU gate's five admission conditions** stated plainly for a general audience: verified, fresh, non-degenerate, outcome-bound, per-platform — and that a round of only-unverifiable attestations never finalizes (not degraded, not delayed — never) | m41–m44 | ☐ owed |
| A6 | **Security-level escalation cannot be suppressed by the submitter** — the required level is computed from the transaction's value by policy, never read from the request | m46 | ☐ owed |
| A7 | **Graduated slashing with history** — repeat-offender tracking distinct from a single fault, feeding from the same canonical policy | m61 | ☐ owed (minor, operator-facing) |
| A8 | **Proven, not asserted: unified conflict detection is provably optimal.** An exact cost model shows splitting into separate plain-vs-contract conflict structures either costs identically (if kept sound) or becomes unsound (if made cheaper) — the single Micro-DAG is the only design that is both correct and non-duplicative | m71 (§17.116) | ☐ owed — a good "why we didn't do the obvious-looking optimization" note for a technical audience |
| A9 | **Fast-path/slow-path classification** exists for read/write-set construction cost (not for conflict detection): a static, cheap check of whether a transaction's bytecode contains a cross-contract call, deciding whether the (future) transitive-closure analysis is needed at all | m71 | ☐ owed once the transitive-closure half lands — don't describe alone, it's half a story |
| A10 | **The standalone `aevor-api` server now genuinely works** — REST submit/query routed to a real node over real HTTP, the binary builds and links | m71 | ☐ owed as WU-04 progresses; finalize wording once more transports land |
| A11 | **A concrete lesson worth citing if the whitepaper discusses methodology at all**: absolute benchmark throughput on shared/virtualized hardware varies ~20–50% run-to-run with zero code change — any performance claim must state it's a median of multiple runs, never a single sample | m72 | ☐ owed only if WHITEPAPER §13/methodology section expands; not urgent for the current honest "no TPS figure" stance, which this finding reinforces rather than changes |

## 2b. CRITICAL — found this session, affects any public statement about payments/economics

| # | Note | Status |
|---|---|---|
| A12 | **No peer-to-peer value transfer exists in settlement today** (G-18, §17.123/§17.127 Finding 1) — only genesis funding and fee-to-validator crediting are wired. If the README/WHITEPAPER states or implies wallet-to-wallet payment works today, **that is currently false** and must be corrected to roadmap framing until G-18 is resolved. This is the single highest-priority item in this whole tracker. | ☐ owed — **do not publish payment-capability claims until verified against G-18's actual status at publish time** |

## 3. Honest-status notes (things that should be stated as roadmap, not implied as done)

| # | Note | Status |
|---|---|---|
| S1 | The Execution DAG's structure/commitment/attestation-binding are real and tested; **automatic population from real VM execution during a batch is not yet wired** (the tracer exists, nothing calls it in the live pipeline yet — §17.109 A1–A5) | ✅ WHITEPAPER §4.6 states this m67 — carry into README when restored |
| S2 | Multi-validator PoU (cross-platform corroboration at network scale, byzantine isolation across a real validator set) requires a multi-validator devnet and is not yet demonstrated — single-node guarantees are what's live today | ☐ owed — ties to WHITEPAPER §13 |
| S3 | `aevor-tee::acceleration` exists and is tested but is not wired to any consumer (G-16) — if mentioned at all, must be described as available infrastructure, not an active speedup | ☐ owed if C4 is restored |
| S4 | The interface layer (REST/GraphQL/gRPC/WebSocket API, CLI submit path) is mid-build — `aevor-api`'s REST submit/query bridge is real as of WU-04 (in progress); other transports are not yet wired | ☐ owed — update as WU-04 progresses, finalize when WU-04 closes |

## 4. Architecture clarifications (things that are correct today but easy to state ambiguously)

| # | Clarification | Why it matters | Status |
|---|---|---|---|
| Z1 | There is **one** Micro-DAG and **one** Macro-DAG for the whole system — not a separate VM-specific pair. Every transaction (Transfer/Deploy/Call/Move/Stake/etc.) is bytecode executed the same way; there is no "non-VM transaction" at the execution level | verified §17.112 | ☐ owed — prevents readers assuming a VM-only parallel system exists |
| Z2 | The Execution DAG (third structure) exists specifically because *cross-contract calls* are a bytecode concept the other two DAGs have no notion of — it is not withheld from the other two; the VM fully participates in Micro/Macro DAG like everything else, and *additionally* is the origin of the third | verified §17.112 | ☐ owed |
| Z3 | Parallelism is identical for simple and complex transactions: every accepted transaction gets its own VM instance and runs concurrently with every other independent one, keyed by the Micro-DAG's conflict analysis. There is no intra-transaction parallelism (a transaction's own cross-contract calls run sequentially, by causal necessity) | verified §17.112 | ☐ owed — prevents readers assuming per-call parallelism exists |
| Z5 | **CORRECTED (§17.114):** a transaction that makes no cross-contract calls contributes **nothing at all** to the Execution DAG — not an empty node. Registering it would add cost for zero distinguishing information and make node presence/absence ambiguous. Only transactions that make at least one call ever appear | ✅ fixed in code m70; supersedes the earlier Z4 | ☐ owed |
| Z6 | **The original "Object DAG" concept included a *scheduling*-side "Cross-Contract Coordination"** (computing the transitive closure of objects a transaction's nested calls will touch, so parallelism decisions account for them) — **this is distinct from and in addition to** the Execution DAG's attestation-side call recording, and is **not yet built** (v20 in §17.114) | found via user challenge, §17.114 | ☐ owed — must not be described as done until v20/v21 land |
| Z7 | **Blocking constraint recorded for future work:** the VM interpreter currently has *no* storage/object backend at all (confirmed: `AevorVm::execute` takes only bytecode + gas limit) — so cross-contract calls **cannot yet touch any object**, declared or not. When object access is wired, it **must** be gated by the transaction's declared read/write set (extended by Z6's coordination layer) from day one, or the pre-execution conflict-rejection guarantee becomes unsound for any transaction that calls | verified §17.114 | ☐ owed — do not describe cross-contract *state* access as available yet |

---

## How this doc is used

- **Updated every milestone** that produces a correction, addition, honest-status item, or clarification — added to the relevant section above, never edited into the README/WHITEPAPER directly from mid-milestone work.
- **Applied in one deliberate pass** once a work unit closes (or at full build-phase close), so narrative docs get a coherent edit rather than accumulating patchwork changes.
- **Nothing here is optional** — every row traces to a specific milestone's verified finding, not a suggestion.
