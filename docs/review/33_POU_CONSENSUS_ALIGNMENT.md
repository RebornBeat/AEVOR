# 33 — Proof of Uncorruption alignment review (2026-12-23)

Read this before changing consensus, networking or lane code. It compares the finalized design with what the
running node does. Where they differ, the design wins and the difference is a task.

**Method and limits.** Read in full: `docs/review/00`–`32`, `CHECKLIST.md` and its archive, the README, the
documentation index with its map and audit, `Tokenomics.md`, `MODIFICATION_GUIDE.md` and `ISSUE_TRACKER.md` (which
describes old builds). The whitepaper and the guides were read across several sittings, not re-read together. Read in part:
`LAUNCH_GUIDE.md` (first half; the rest, on naming and service modules, was searched) and
`MODIFICATION_GUIDE_PART2.md` (findings and plans; its code listings were not re-read). Every itemised row has a verdict and its basis in
[`34_ITEM_REGISTER.md`](34_ITEM_REGISTER.md). "Live" means reachable from a started program.

## 1. The finalized design

| # | Principle | Source |
|---|---|---|
| D1 | Correctness comes from verifying the producer's TEE attestation and code measurement, not from re-execution. Sampled re-execution is an optional backstop. | `29` §1.1; `22` §2–5, §8; guide 02.02 |
| D2 | A validator's weight counts only if its attestation is for this block, not a repeat, fresh, with a real measurement, and binds the outcome. No verified weight, no finality. | guide 02.02c; `aevor-consensus::pou` |
| D3 | Security levels (Minimal 2%, Basic 10%, Strong 33%, Full 67%) are **information for dapps and wallets**: how many validators have confirmed a transaction, so a client can decide how long to wait. They never decide what is valid, produced or final. | Owner's decision, 2026-12-23; `LAUNCH_GUIDE.md` line 91; `15` §4 |
| D4 | No level is raised, lowered or enforced by consensus. The whitepaper and guides 02.04, 02.05 and 02.02c said otherwise; this supersedes them. | Owner's decision, 2026-12-23 |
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
| D1 | **Aligned** (since this review) | One path for every platform, the software TEE included: evidence, accepted code, declared platform, attested transactions. Lanes with staking or slashing are also executed, because the attestation does not carry the registries they change. `[tee] execute_again` adds execution everywhere. Never run on real hardware. |
| D2 | **Built, not live** | `PouAttestationGate` is wrapped in `node/src/tee.rs` and called only by tests. It works on `aevor-tee` reports, while lanes carry `node::engine::ExecutionAttestation` (two mechanisms, G-20), so wiring needs an adapter. |
| D3 | **Not built** | Nothing reports to a client how many validators have confirmed a transaction. |
| D4 | Aligned | The running network never consults a level. The unused escalation code is removed. |
| D5 | **Partly** | A validator that signs two lanes for one height is reported and slashed automatically. No frontier or corruption audit runs, and a lane with bad evidence is refused and logged, not slashed. |
| D6 | **Not aligned — the largest speed gap** | Tendermint voting in front of every transaction: lockstep rounds, one proposer, at most one round per second, waiting for slower validators. No design document asks for it (§8.1). |
| D7 | Aligned | Enforced. |
| D8 | **Mostly aligned** (milestone 120) | Live: a lane's evidence is checked only by validators on its platform, two thirds of them certify it, everyone else accepts the certificate, and an uncertified or conflicting lane is left out. Open: the round itself still needs more than two thirds of all validators (P-3), and the certifying group can split in two (R-43, §8.3). |
| D9 | Not built | One round at a time. |
| D10 | Built, not live | `MultiTeeCoordinator` has no caller. |
| D11 | Partly | Platforms declared at genesis, `permitted_platforms` enforced; a lane must carry evidence from its producer's declared platform. Validators on mainnet need a hardware TEE; the software TEE is refused there. Testnet and devnet accept it for now, and are to require hardware later (`MODIFICATION_GUIDE_PART2.md` §10.2). |

**Overall:** 2 of 11 aligned (D1, D7), 2 mostly or partly (D8, D11), the rest built but unused, contrary, or absent. The
building blocks for most of D2–D5 exist with tests; the live network path was written without them.

## 3. Checklist marks that read stronger than the running node

| Item | Marked | Actually |
|---|---|---|
| w4 security levels "wired + enforced" | ☑ | Enforced in the gate library; the networked node never consults a level. |
| w5 / z4 "consensus verifies it → finality" | ☑ | `finalize_block` takes the whole committee's **private keys** and signs in one process: a single-process model, not network finality. |
| z1 "executes bytecode inside `aevor-tee::runtime`" | ☑ | `TeeRuntime::execute` checks compliance and calls the closure in the normal process. Execution is inside hardware only if the whole node runs in a confidential VM or enclave. |
| aa3 sharded mode | ☑ | Lane verification is spread on the live path; state sharding (each validator holding part of the state) is not. |

## 4. Gaps in the design itself (rules now set in §8)

1. **Faster hardware earns no more work.** Senders are assigned by a uniform hash, so each validator receives
   the same share. Proportional throughput needs capacity-weighted assignment, with capacity measured or
   declared and agreed. Rule in §8.5.
2. **What stops a producer signing two lanes for one position.** Today a verifier certifies only one
   lane per producer and height, every lane signs its position, and a double signer is slashed. An in-enclave
   sequence guard with rollback protection is still needed (P-4, §8.3).
3. **Network splits.** Decided in §8.2: validator set and assignments change only at a checkpoint agreed by more than two thirds,
   so a smaller separated group can never reassign senders to itself.
4. **Grouping validators by TEE type: decided in the documents, not a gap.** An earlier version of this file
   recommended against grouping and asked the owner to choose. That was wrong; the design already answers it.

### How one TEE type accepts another's work

A validator never has to understand a different vendor's TEE.

1. **Same platform checks same platform.** A lane is checked only by validators declared on the lane's own
   platform (§17.242), against that vendor's root keys and that platform's accepted code.
2. **They sign the verdict.** Enough matching signatures from that group form a certificate: ⌈2f+1⌉ of those
   assigned (§17.230).
3. **Everyone else checks the certificate.** It is ordinary signatures, the same for every platform. This is the
   bridge between platforms (§17.235).

**Versions need not align.** Measurements of different platforms are never compared. Each platform has its own
list of accepted code, which may hold several versions during an upgrade (§17.138 part 4), and a minimum
security version shuts out vulnerable ones (guide 06.09). What must match everywhere is the *result*, and it
does because every platform runs the same canonical bytecode (guide 02.07).

`12`, `27`, `28` §2.1 and `29` §3.2 say anyone *can* check any platform's evidence with public keys. That is
true of the mathematics. §17.242 decides who *is assigned* to: otherwise every validator would have to carry
and update every vendor's roots, code lists and version rules.

**The cost:** the certificate is only as strong as the platform's group, so a platform needs at least two
validators (§17.245), and more are safer.

### Where agreement by vote belongs

Only at checkpoints: the validator set, who is assigned to whom, and closing the lane of a validator that went
away. Never in front of a transaction, and not for contract calls either (§8.2).

### Where the speed comes from

Throughput ≈ lanes × per-lane production × cores (`17` §3–4, `23` §3–4). Production is the bottleneck;
verifying a lane by evidence measured about 90 times cheaper than executing it (`15` §1, `12` §5.3).

| Lever | Today |
|---|---|
| Many lanes at once | Lost to lockstep rounds: every validator waits for the slowest, once a second at most |
| More cores per validator | Partly: contract programs run in parallel, but a producer first checks every signature one at a time (R-42) |
| Checking evidence instead of executing | Live on every platform, except lanes with staking or slashing |
| Lanes of about 2,000–10,000 transactions | Not tuned; a lane is limited by size (4 MiB) |
| Each validator checks only some lanes (needed past about 95) | Built, not live |
| Next round starts before the last is final | Built (`node/src/pipeline`), not live |
| Faster machine gets more senders | Not designed (gap 1) |
| GPU | Interface only |

The large projected figures in `15` and `21` are models from single-core measurements, not results.

## 5. Order of work

Nothing here is started. The order matters: each step removes something the next one relies on.

| Step | Work | Item |
|---|---|---|
| 1 | One certifying rule, so two separate groups cannot approve two lanes | R-43 |
| 2 | Reads carry the version they saw (§17.232) | P-3a |
| 3 | Each validator has its own chain of lanes; a lane names the lanes it depends on | P-3b |
| 4 | A contract's calls go to the contract's home lane | P-3c |
| 5 | Checkpoints: validator set, assignment, state root, closing an absent validator's lane | P-3d |
| 6 | Delete the Tendermint voting, its tests and its wording | P-3e |
| 7 | Remove what slows a producer: signatures one at a time; whole account tables copied and saved each round | R-42, R-44 |
| 8 | Restart guard, frontier audit, slashing for bad evidence | P-4, P-9 |
| 9 | Next lane starts before the last is certified; faster hardware gets more senders | P-6, P-10 |
| 10 | Tell dapps how many validators have confirmed a transaction | P-2 |
| 11 | Repair the benchmarks, then measure | R-41 |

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
- API authentication: `aevor-api` configured no key registry, gRPC had no checks at all, `--enable-graphql`
  only logged a line, and a backend given by host name was silently replaced by 127.0.0.1. All fixed (P-11).
- `z1` in-enclave execution is a compliance check followed by an ordinary function call.
- Hardware attestation (found and fixed in this review): (1) no started node could be given accepted code or
  trust roots, so any hardware lane would have been refused; `[tee]` now sets them. (2) SGX, SEV-SNP and
  TrustZone evidence could never match, because the whole attested body was compared with a 64-byte field;
  every platform now binds a 64-byte digest. (3) The SGX check never verified that Intel's certificate had
  signed the quote's Quoting Enclave report, so a copied public certificate chain would have made a made-up
  quote pass. (4) Genuine SGX and SEV-SNP evidence was packaged wrongly, and AMD's RSA-PSS certificates could
  not be checked at all. (5) Debug enclaves were accepted. The tests had only covered refusals. What remains
  open: certificate expiry, revocation and firmware versions are not checked, and the TrustZone and Keystone
  device calls are unconfirmed guesses at interfaces that vary by machine.
- A regression from re-execution: a producer was no longer credited its own fees. Fixed, tested.
- Congestion pricing: the base fee did not adjust on a networked node, and `max_gas_price` was ignored. Fixed (P-12).

- Contract events and block hashes were lost on networked nodes: they were written while building a lane and
  discarded with it. Fixed: a lane carries its events under the attested commitment, and every node records
  the same block hash for a round.
- `require_production` (mainnet) was read by nothing a started node runs, so mainnet would have accepted the
  software TEE. Now enforced for every node that takes part in rounds.
- `Tokenomics.md` lists the congestion controller, graduated slashing and four subnet fee modes as implemented.
  The controller now runs on networked nodes (P-12) and double signing is reported automatically; graduated
  slashing and subnet selection remain library features. Its Part VI says Confidential objects rest on zero-knowledge proofs; the code and
  guide 2.06 say TEE. Owner's document, not edited.
- Guide 10.30 said `Caller` returns the immediate caller and that the node lowers structured calls. The code
  returned the transaction's signer, and no lowering exists. `ImmediateCaller` and the lowering were added (P-13, P-14).
- Guide 3.06 said every object is guarded by the transaction's declared set, which only orders transactions and says
  nothing about who may write. Ownership was recorded and never checked. Fixed (R-34).
- Guides 3.02, 3.06, 5.04, 5.08, 4.13, 10.02b, 10.11c, 10.21 and 02.xx described finished features as missing
  (networking, upgrades, call tracing) or old rules. Corrected.

**Stale the other way:** `§7`/`§15.3` still call the CLI, faucet, transport and multi-node consensus
unwired; `§0` is current. Many `doc` columns show ☐ for guides written since.

## 8. Confirmed target design (2026-12-23)

This is reasoned from the documents and the code. It is **not built and not measured**.

### 8.1 Why Tendermint was there

A lane is accepted only on the exact state it was built on (`prior_root`), so every validator had to move
together and one offline validator stopped the chain (R-23). Commit `4899a65` (2026-12-22, written by a model)
answered that with a Tendermint vote on each round. It treated the symptom. The cause is that a lane does not
say what it depends on; the fix the documents had already named is read versions (§17.232) and parent links
(`WHITEPAPER` §4.3). R-23 was then marked done, which made the vote look like the design.

### 8.2 The design

| Question | Rule |
|---|---|
| Is the work correct? | The TEE evidence says so. Validators on the same platform check it. No vote. |
| Did the producer show everyone the same lane? | The certificate says so: two thirds of the lane's **own platform group** sign one lane per producer and position. |
| Do we need 2/3 of all validators for a lane? | **No.** Only for a checkpoint. |
| Who orders a sender's transactions? | The sender's one lane (`29` §1.4). |
| Who orders calls to a shared contract? | The contract's **home lane**, assigned the way senders are. The sender's lane signs the call and reserves the fee; the home lane runs it. A call that writes contracts with different homes runs in the home of the lowest object id (the existing `CrossShard::coordinator` rule) after the other homes hand their objects over. |
| When does a lane apply? | When it is certified and the lanes it names have been applied. Nobody waits for unrelated validators. |
| Why does every node reach the same state? | Each account and object has one writer lane at a time, reads carry versions, and credits only add. So lanes that do not depend on each other can be applied in any order. |
| What is agreed by vote? | Checkpoints: how far each lane has got, the state root, the validator set and the assignments. |

This **replaces** the earlier plan of a small vote for calls from different lanes to one contract. The home lane
orders them without one.

### 8.3 What the security rests on

- **TEE evidence proves the work was done by accepted code.** It does not prove that everybody was shown the same
  lane, or that its data can be fetched. The certificate covers both, so it stays even with perfect hardware.
- **The certifying rule must be fixed first (R-43).** Today a lane is certified by two thirds of the 64 validators
  drawn *or* two thirds of the whole platform group. With more than 65 validators on a platform those two can share
  no member, so a cheating producer could get two lanes certified with every verifier honest. The round vote hides
  this today. There must be one group and one threshold per position; absent verifiers are replaced at a checkpoint.
- **A restarted enclave must not sign an old position again.** It asks its group for its last certified position
  before producing (P-4).
- **If a validator goes away,** its senders and contracts wait until a checkpoint moves them. Others carry on. If more
  than a third of all validators are away, lanes continue but nothing can be moved.
- **A home lane can delay or reorder calls,** as a sender's lane can today. Moving assignments at checkpoints limits it.
- **A platform's certificate is as strong as that platform's group.** Small groups are weak (§17.245).

### 8.4 What it costs in throughput

- Certifying adds one small signature per verifier per lane, not per transaction. A producer can keep working while
  it is collected (P-6), so it adds waiting time for others, not work.
- Total speed becomes the sum of what each validator can do, instead of the pace of the slowest.
- **One limit is real:** a single busy contract cannot run faster than one validator. Splitting its storage over
  several objects spreads it. Any design that keeps calls to the same data in order has this limit.

### 8.5 What hardware does for PoU

Hardware does two separate jobs. The **TEE** replaces re-execution, which is what lets lanes add up. **Cores and
accelerators** make each lane faster. Consensus should never cap either. Today the code does:

| Hardware | Should give | Today |
|---|---|---|
| TEE | No re-execution | Live; never run on real hardware |
| More cores | Faster lanes | Held back by signatures checked one at a time (R-42) |
| Faster validator | More work and more fees | Nothing: equal shares and lockstep rounds (P-3, P-10) |
| GPU | Batches of signature checks, hashing | Interface only (R-12) |
| CPU crypto instructions | Faster encryption and hashing | The wallet picks its cipher with them; the node's own detection code is not called |

P-10 rule: a validator's share follows the work it had certified since the last checkpoint, with an upper limit so one
machine cannot take over the network. The limit is still to be chosen.

## 9. Were the benchmarks skewed?

Yes. **No figure published so far measures the finished design,** and none should be quoted as AEVOR's speed.

1. **Machine.** One core, no TEE, no accelerator, one process, no network. "Lanes × rate" was multiplied, not measured.
2. **Broken since 2026-08-07** (`187d654`, which ties a sender to its key). The benchmarks still fund other addresses, so
   transactions are dropped for lack of funds. On 2026-12-23, 2 of 21 failed, 1 ran out of time and 18 passed, most of
   them timing rejected work. They are `#[ignore]`d, so no test run noticed. Figures recorded after that date without a check
   that every transaction ran are void.
3. **The code hid the hardware.** With a trial repair on the development laptop (2 cores, 4 threads, 3 runs each, noisy), a
   producer handled about 3,600 transactions a second on one thread and no more on four. That is R-42, not a limit of PoU.

The trial repair is kept in a git stash and is not part of the code. By the owner's instruction no benchmark runs until steps 1–10
of §5 are done.

## 10. Do the tests lead toward the skewed design?

Some do. The 2,442 tests were sorted by a **pattern search, not read one by one**; reading each affected test is part of T-1 to T-4.

| Group | Roughly | What to do |
|---|---|---|
| Vote and rounds (`node/src/network/rounds.rs`) | 24 | T-1. Drop those that require the vote: `two_of_four_offline_stops_the_chain_without_splitting_it`, `a_decision_without_a_quorum_of_signatures_is_refused`, forged votes. Keep the property and rewrite the setup for the rest (one lane per position, fees, events, platform groups). |
| Lanes that must share one starting state (`engine`, `end_to_end`) | about 30 | T-2. `lane_not_forking_from_round_base_is_rejected` enforces the lockstep rule itself. It becomes "a lane with a stale read version is refused". |
| Security levels as a rule (`aevor-consensus`, `aevor-core`, `aevor-dag`) | about 55 | T-3. They test finality gates and "BFT" thresholds. Turn into display tests or remove with the code. |
| One process playing the whole network (`process_block`, `finalize_block`) | about 45 | T-4. Good tests of execution. They say nothing about consensus and must not be cited for it. |
| Everything else (VM, crypto, storage, TEE, API, CLI…) | about 2,260 | Independent of consensus as far as the search shows. |

**Missing tests (T-5), to be written before the vote is deleted:** a slow validator does not slow others; lanes applied in any order
give one state; two lanes at one position can never both be certified, with more than 65 validators; a network split and its repair;
an absent validator's senders move at a checkpoint; two callers on different lanes use one contract; more cores produce more.

## 11. Contracts: VM and languages

The VM works: its own bytecode, gas, contract storage, arguments, calls between contracts, events, upgrades. **No programming language
reaches it yet.** `aevor-ir` turns an intermediate form into bytecode, but only by hand.

| Left to build | Item |
|---|---|
| Move | L-1 (m5, m12): today's compiler accepts any text and produces nothing |
| Rust | L-2 |
| WASM, which brings C, C++, AssemblyScript, Go and Zig | L-3 |
| Solidity | L-4 |
| AEVOR's own language (optional) | L-5 |
| One test suite that every language must pass; compiler guides | L-6 (m12–m27) |
| Contracts using TEE services, billing and mesh; privacy-preserving joint computation | z23–z26; g1–g3 |
| Remove the unused `move_runtime`; use or remove the JIT cache and standard library | c2, m4, G-22 |

Order: L-1 to L-3 first.

## 12. Inconsistencies found

| Where | It said | Now |
|---|---|---|
| CHECKLIST R-23 | Voting is the finished solution | ◐, replaced by P-3 |
| `MASTER_PROMPT` | Finality level per transaction, raised with value | Corrected |
| `WHITEPAPER` §13.2c, README | Bringing security levels onto the network path is a priority | Corrected |
| `00`, `00b`, `00c` (document index) | A transaction finalizes at a level; escalation cannot be bypassed | Corrected |
| `06`, `30` | Finality is reached at the chosen level | Corrected |
| `34`, w4, w18 | Levels are an enforced gate | Corrected |
| Testing guide 3 | More than two thirds must be online | True today; now says it is temporary |
| `17` §5.2, `22` §9 | Production is parallel over all cores | Not true of signature checks (R-42); dated documents, noted here |
| `BENCHMARK_LEDGER` | Figures read as current | Warning added |
| `aevor-core`, `aevor-consensus` | Code and comments treat levels as BFT finality | **Open: P-2, T-3** |
| `aevor-dag` macro-DAG, frontier | Described as the live block structure | The node uses lane assignment and the execution DAG only. **Open: P-3b, P-9** |
| Many library modules | Read as features | Not reached by the node: security, bridge, governance, names, MPC (`34`) |

