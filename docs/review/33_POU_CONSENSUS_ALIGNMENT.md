# 33 — Proof of Uncorruption alignment review (2026-12-24)

Read this before changing consensus, networking or lane code. It compares the finalized design with what the
running node does. Where they differ, the design wins and the difference is a task.

**Method and limits.** Read in full: `docs/review/00`–`32`, the README, the documentation index and its test map,
the core concept guides, the whitepaper except its opening, and `CHECKLIST.md` to line 7,310. Of its last 1,500
lines (§17.171–§17.224) only headings, flagged findings and excerpts were read. Not read in full:
`CHECKLIST_REVIEW_ARCHIVE.md`, `Tokenomics.md`, `LAUNCH_GUIDE.md`, the modification guides, `00c`, and the
developer, interface, operations and protocol guides. Every itemised row has a verdict and its basis in
[`34_ITEM_REGISTER.md`](34_ITEM_REGISTER.md). "Live" means reachable from a started program.

## 1. The finalized design

| # | Principle | Source |
|---|---|---|
| D1 | Correctness comes from verifying the producer's TEE attestation and code measurement, not from re-execution. Sampled re-execution is an optional backstop. | `29` §1.1; `22` §2–5, §8; guide 02.02 |
| D2 | A validator's weight counts only if its attestation is for this block, not a repeat, fresh, with a real measurement, and binds the outcome. No verified weight, no finality. | guide 02.02c; `aevor-consensus::pou` |
| D3 | Finality is chosen per transaction: Minimal 2%, Basic 10% (default), Strong 33%, Full 67% of weight. Higher costs latency, not throughput. | `WHITEPAPER` §3.3, §4.5; guide 02.04 |
| D4 | The level is raised automatically with value and risk; a submitter cannot lower it. | guide 02.05 |
| D5 | "Valid until proven corrupted": the frontier advances only with attested work, is audited, corruption names its producer and is slashed, finalized results are not reverted. | guides 02.04, 02.08 |
| D6 | No leader. Validators produce concurrently on their own lanes; throughput ≈ lanes × per-lane rate. | `WHITEPAPER` §4.3, §4.5; `29` §2.1; `15` §2 |
| D7 | Each sender belongs to one lane; conflicts are rejected before execution. | `29` §1.4; `22` §7 |
| D8 | Verification is spread: a quorum per lane drawn from validators capable of its platform, a certificate of 2f+1 of that set, withhold until certified, drop and continue on timeout — never halt. | CHECKLIST §17.230, §17.242, §17.245; `29` §2.3 |
| D9 | Pipelining; `prior_root` stops gating admission once reads carry versions. | `29` §2.5; §17.232 |
| D10 | Where several enclaves run the same work, their results must be unanimous; divergence is evidence. | guide 06.08 |
| D11 | A network is as strong as the weakest platform it accepts. | `29` §3.4 |

## 2. Alignment of the running node

| # | Status | Detail |
|---|---|---|
| D1 | **Aligned** (since this review) | Lanes with real TEE evidence are accepted on evidence and measurement. Simulation lanes are re-executed, having no hardware proof; so are lanes with staking or slashing. Never run on real hardware. |
| D2 | **Built, not live** | `PouAttestationGate` is wrapped in `node/src/tee.rs` and called only by tests. It works on `aevor-tee` reports, while lanes carry `node::engine::ExecutionAttestation` (two mechanisms, G-20), so wiring needs an adapter. |
| D3 | **Not aligned** | `network/rounds.rs` is Tendermint voting: every round needs more than two thirds, so every transaction pays Full. |
| D4 | **Built, not live** | `SecurityLevelPolicy` escalation has no caller on the node's paths. |
| D5 | **Not live** | No frontier or corruption audit runs. A refused lane is logged, not turned into slashing evidence. |
| D6 | **Not aligned — the largest speed gap** | Lockstep rounds, one proposer, at most one round per second, waiting up to the collection window for slower validators. |
| D7 | Aligned | Enforced. |
| D8 | **Built, not live** | `apply_lane_round_sharded`, certificates and `lane_assigned_to_self` have no live caller (R-06). Every validator verifies every lane, and the chain halts below two thirds. |
| D9 | Not built | One round at a time. |
| D10 | Built, not live | `MultiTeeCoordinator` has no caller. |
| D11 | Partly | Platforms declared at genesis, `permitted_platforms` enforced; declarations are not checked against evidence. |

**Overall:** 2 of 11 aligned (D1, D7), 1 partly (D11), the rest built but unused, contrary, or absent. The
building blocks for most of D2–D5 and D8 exist with tests; the live network path was written without them.

## 3. Checklist marks that read stronger than the running node

| Item | Marked | Actually |
|---|---|---|
| w4 security levels "wired + enforced" | ☑ | Enforced in the gate library; the networked node never consults a level. |
| w5 / z4 "consensus verifies it → finality" | ☑ | `finalize_block` takes the whole committee's **private keys** and signs in one process: a single-process model, not network finality. |
| z1 "executes bytecode inside `aevor-tee::runtime`" | ☑ | `TeeRuntime::execute` checks compliance and calls the closure in the normal process. Execution is inside hardware only if the whole node runs in a confidential VM or enclave. |
| aa3 sharded mode | ☑ | The sharded round is not on the live path. |

## 4. Gaps in the design itself (not yet specified)

1. **Faster hardware earns no more work.** Senders are assigned by a uniform hash, so each validator receives
   the same share. Proportional throughput needs capacity-weighted assignment, with capacity measured or
   declared and agreed. No document specifies this.
2. **What stops a producer signing two lanes for one position** at low levels. It needs an in-enclave sequence
   guard with rollback protection. Without it Minimal and Basic are not safe against a dishonest producer.
3. **Network splits.** Below 67%, two separated groups can each confirm. D7 prevents conflicts only while the
   sender-to-lane assignment and validator set are agreed; how they are agreed (and changed) needs a rule.
4. **Grouping validators by TEE type.** Six documents agree a validator can check any platform's evidence with
   public keys, even without a TEE of its own (`12` §4, `25`, `27`, `28` §2.1, `29` §3.2, `30` §1.2), and the
   code does exactly that. Only §17.235 and §17.242 restrict a lane's verifying quorum to validators on the
   same platform. That restriction shrinks each quorum and is not needed for the check itself. **Recommended:
   do not group for verification;** keep platform diversity as a requirement for the higher levels (`06.08`).
   The owner decides, because §17.242 records the opposite.

### Where agreement by vote belongs

The design never needs a vote to decide whether work is **correct**; evidence does that. It does expect
something above the lane exchange: `24` lists round numbers, "a quorum certificate rather than a fixed
`expected_lanes`", and handling a silent producer. So a vote has a place, but a small one: agreeing the
validator set, sender assignment and checkpoints. What contradicts the design is putting it in front of
every transaction.

### Where the speed comes from

Throughput ≈ lanes × per-lane production × cores (`17` §3–4, `23` §3–4). Production is the bottleneck;
verifying a lane by evidence measured about 90 times cheaper than executing it (`15` §1, `12` §5.3).

| Lever | Today |
|---|---|
| Many lanes at once | Lost to lockstep rounds: every validator waits for the slowest, once a second at most |
| More cores per validator | Live: independent transactions and signature checks run in parallel |
| Checking evidence instead of executing | Live for hardware lanes; simulation networks execute everything again |
| Lanes of about 2,000–10,000 transactions | Not tuned; a lane is limited by size (4 MiB) |
| Each validator checks only some lanes (needed past about 95) | Built, not live |
| Next round starts before the last is final | Built (`node/src/pipeline`), not live |
| Faster machine gets more senders | Not designed (gap 1) |
| GPU | Interface only |

The large projected figures in `15` and `21` are models from single-core measurements, not results.

## 5. Order of work

1. Per-validator lane chains, produced without waiting (D6).
2. Verified-weight confirmations through `PouAttestationGate`, with levels and escalation (D2–D4).
3. Enclave sequence guard and equivocation slashing (§4.2); simulation networks keep two thirds.
4. Frontier and corruption audit on the live path (D5).
5. Platform quorum and certificates on the live path, never halting (D8).
6. Checkpoint agreement for validator set, assignment and state root; then pipelining and rc1′ (D9).
7. Capacity-weighted assignment (§4.1).

## 6. The rest of the checklist

See [`34_ITEM_REGISTER.md`](34_ITEM_REGISTER.md) for the verdict, basis and reading list of each item. The
older tables (§7, §15, §16) were not updated as later milestones landed, so they err in both directions.

## 7. Audit of completed (☑) entries

All 497 checklist lines carrying ☑ were read (long rows truncated to their first 330 characters). Names in
them were checked for existence and for reachability from `aevor-node`, `aevor`, `aevor-faucet` and
`aevor-api` (name-based, so it can miss indirect calls; the cases below were confirmed by search). About two
thirds name nothing a script can check and rest on the read and the test suite; their behaviour was **not**
re-demonstrated one by one.

**Cited tests.** Where a planned test name does not exist, the row names the real test beside it, and those
exist.

**Built and tested, but no started program reaches it:** PoU gate and escalation; `finalize_block`
(`produce_and_finalize` has no caller); `EnclaveExecutor` (so §17.212's "two real production sites" is
wrong — there is one); `RoundPipeline`; `open_on_subnet` (subnets cannot be selected); sharded and
certified rounds and platform quorum; `PathClassifier`; `SecretSharedOwnership` (the fifth privacy level has
no multi-party enforcement on any path); TEE and execution metrics collectors; `aevor-security`;
`MultiTeeCoordinator`.

**Claims that were wrong about behaviour:**
- API authentication: `aevor-api` configures no key registry, so any presented key is rejected, while a
  request with no key passes `require_scope` and can submit transactions (they must still be signed).
- `z1` in-enclave execution is a compliance check followed by an ordinary function call.
- A regression from re-execution (2026-12-24): a producer was no longer credited its own fees. Fixed, tested.
- Congestion pricing: the base fee does not adjust on a networked node.

**Stale the other way:** `§7`/`§15.3` still call the CLI, faucet, transport and multi-node consensus
unwired; `§0` is current. Many `doc` columns show ☐ for guides written since.
