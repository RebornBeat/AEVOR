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
| D3 | **Not built** | Nothing reports to a client how many validators have confirmed a transaction. Separately, `network/rounds.rs` still puts Tendermint voting (more than two thirds) in front of every transaction, which the design does not want (D6). |
| D4 | Aligned | The running network never consults a level. The unused escalation code is removed. |
| D5 | **Partly** | A validator that signs two lanes for one height is reported and slashed automatically. No frontier or corruption audit runs, and a lane with bad evidence is refused and logged, not slashed. |
| D6 | **Not aligned — the largest speed gap** | Lockstep rounds, one proposer, at most one round per second, waiting up to the collection window for slower validators. |
| D7 | Aligned | Enforced. |
| D8 | **Mostly aligned** (milestone 120) | Live: a lane's evidence is checked only by validators on its platform (at most 64 are drawn, the rest step in if those are away); two thirds of them certify it; everyone else accepts the certificate; an uncertified or conflicting lane is left out and the round continues. Still open: the round itself needs two thirds of all validators online (D3, D6). |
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

## 4. Gaps in the design itself (not yet specified)

1. **Faster hardware earns no more work.** Senders are assigned by a uniform hash, so each validator receives
   the same share. Proportional throughput needs capacity-weighted assignment, with capacity measured or
   declared and agreed. No document specifies this.
2. **What stops a producer signing two lanes for one position** at low levels. Today a verifier certifies only one
   lane per producer and height, every lane signs its position, and a double signer is slashed. An in-enclave
   sequence guard with rollback protection is still needed before Minimal and Basic can confirm on their own.
3. **Network splits.** Below 67%, two separated groups can each confirm. D7 prevents conflicts only while the
   sender-to-lane assignment and validator set are agreed; how they are agreed (and changed) needs a rule.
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
| Checking evidence instead of executing | Live on every platform, except lanes with staking or slashing |
| Lanes of about 2,000–10,000 transactions | Not tuned; a lane is limited by size (4 MiB) |
| Each validator checks only some lanes (needed past about 95) | Built, not live |
| Next round starts before the last is final | Built (`node/src/pipeline`), not live |
| Faster machine gets more senders | Not designed (gap 1) |
| GPU | Interface only |

The large projected figures in `15` and `21` are models from single-core measurements, not results.

## 5. Order of work

1. Remove the Tendermint voting from `network/rounds.rs`: per-validator lane chains, produced without waiting (D6).
   Three parts, in this order, because the vote currently hides two problems:
   a. **Reads carry the version they saw** (§17.232). Today a lane is only accepted on the exact state it was built on,
      which forces everyone to move together.
   b. **Lanes name the lanes they depend on.** A certified lane applies as soon as those have been applied, so nobody
      waits for unrelated validators.
   c. **Delete the vote.** Simply skipping it now would split the chain: one node could apply a certified lane that others,
      not having seen it, leave out. A small agreement remains only for validator-set changes, sender assignment and
      checkpoints (§4), and for the order of calls from different lanes that write the same contract storage.
2. Report per transaction how many validators have confirmed it, as a level dapps can show (D3). No level in consensus.
3. Enclave sequence guard and equivocation slashing (§4.2). The software TEE cannot provide the guard, so there it rests on the validator's own key and slashing.
4. Frontier and corruption audit on the live path (D5).
5. ~~Platform quorum and certificates on the live path (D8).~~ Done in milestone 120.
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
