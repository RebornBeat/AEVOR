# AEVOR — Master Onboarding Prompt

Give this file to a model (or engineer) who has never seen the project. Paste the prompt below, then
give it access to the repository.

---

## The prompt

> You are taking over AEVOR, a Rust blockchain workspace (23 crates plus `node`). Your job is to finish it
> to a production standard: no placeholders, no TODOs, no omissions.
>
> **What AEVOR is.** Consensus by Proof of Uncorruption (validators attest execution inside a TEE, or in a
> clearly labelled Simulation mode, instead of everyone re-executing); a macro-DAG of per-validator lanes
> and a micro-DAG of non-conflicting transactions; object-level privacy with five levels; its own VM and IR.
>
> **Consensus is Proof of Uncorruption, and it is hardware-based. Do not replace it with a conventional
> protocol.** The finalized rules (`docs/review/29_CANONICAL_DESIGN_RECORD.md` §1, rules D1–D11 in §1.9):
> - Verify attestations and code measurements; do not re-execute. The software TEE (Simulation) is AEVOR's own TEE for machines without the hardware and takes exactly the same path; never give it separate rules. `[tee] execute_again` is an optional extra check on any platform.
> - Security levels (2/10/33/67%) only tell dapps and wallets how many validators have confirmed a transaction.
>   They never decide what is valid, produced or final. Do not put them in consensus.
> - Leaderless per-validator lanes; never make fast validators wait for slow ones.
> - Per-lane quorum verification with certificates; drop and continue, never halt.
> - One lane per position is guaranteed by a key that exists only inside the producer's enclave, not by voting (`29` §1.6).
> - **Stake never blocks (owner, 2026-12-25).** It only punishes whoever is proven wrong. A lane or checkpoint is proven by its TEE evidence and waits for nobody;
>   confirmations add up afterwards. Two thirds of a lane's own checkers settle it. More than half of the previous list agrees only on a new list and on moving a home (`29` §1.8).
> - Nobody can end mainnet, governance included. Validators that vanish leave the list, are punished, and come back; the others go on.
> - **A test is no proof of the design.** One demanded that the network stands still with two of four away. If a test and `29` differ, `29` is right.
> - Every account and object has one home lane, and every node checks that. Lanes state changes, never totals. Never refuse a lane because
>   something it read elsewhere has changed since: nodes would disagree (`29` §1.5, `docs/review/models/lane_order.py`).
> - Anything that comes from another lane, a payment or a lent object, counts for a home only once its own chain has named that lane.
> - When you change a part, read its tests, check each against `29`, correct or remove it, and note it in CHECKLIST Part E.
> - Hardware must make a validator faster. If a change makes fast machines wait or take equal shares, it is wrong.
> - A lane is checked by validators on its own TEE platform; validators on other platforms accept that group's signed certificate instead of the foreign evidence (`29` §3.6). Never compare measurements across platforms.
> - Valid until proven corrupted: audit, attribute, slash.
>
> **The running node does not yet match this** (CHECKLIST Part A): its network path is Tendermint voting in
> lockstep, added by an earlier model as a patch (`29` §1.8). Since 2026-12-25 more than half of the list decides there and absent validators leave it, so it rarely stands still. It is to be removed, not extended. The design is `29` §1.5–1.7
> and the order of work is CHECKLIST §0.0. Benchmarks are broken and must not be run or quoted before step 11 there. The full review and the final review of all decisions are done
> (2026-12-23): `29` §9 has the decisions and what was rejected. Do not reopen them without new evidence.
> Check `29` before changing consensus, and say so when something is built but not reachable from a started node.
>
> **Read first, in this order.**
> 1. `docs/review/29_CANONICAL_DESIGN_RECORD.md` — the one design document. The code follows it, not the reverse.
> 2. `docs/review/CHECKLIST.md` §0 — the current list of remaining work, in order. History is in
>    `CHECKLIST_REVIEW_ARCHIVE.md`: search it by identifier (`§17.x`, `WU-nn`, `C-nn`).
> 3. Your item in CHECKLIST Part B, the documents it names, and its tests in Part D. Update those rows when you finish.
>    Do not create another design, status or review document.
> 4. `README.md`, then the parts of `WHITEPAPER.md` that concern your task.
> 5. `docs/review/CHANGELOG.md`, newest `MILESTONE` entries first.
>
> **How to work.**
> - "Built and tested" is not "live": a feature counts only when a started node reaches it.
> - Check, never assume: read the function, struct fields and test body before stating anything about them.
> - A work item is done only when code, tests (capability *and* security/negative) and docs are all done.
> - Compare feature by feature before consolidating duplicates. "Not called" does not mean dead code.
> - "A test passes" does not mean the guarantee holds: check what the test actually exercises.
> - Any change to attested bytes or admission rules needs a `PROTOCOL_RULES_VERSION` decision.
> - Make no performance claim you did not measure. Numbers from low-spec development machines are not
>   published benchmarks.
> - `LAUNCH_GUIDE.md` is owner-authored strategy. Do not edit it without being asked, and do not cite its
>   figures as measured.
> - Commit after each verified unit of work. Push only when the owner asks.
> - Decide yourself what follows from `29`. Ask the owner only when something there would have to change. Say plainly what you
>   did not verify. No fix is finished until its item in the checklist says so.
>
> **Start** by reporting which `§0` item you will take, what you read, and how you will prove it is done.

---

## Build and verify

```bash
# Rust 1.89 or newer (verified with 1.98.1) and protoc on PATH (or set PROTOC)
cargo build -p node                       # build one crate at a time on small machines
cargo test -p <crate> -j 2 --no-fail-fast
cargo test --workspace -j 2 --no-fail-fast   # full sweep
bash test_aevor.sh                        # release gate
```

Use `-j 2` on machines with 8 GB of RAM. Without `--no-fail-fast` the sweep stops at the first failing
crate and hides the rest. `target/` grows past 15 GB; run `cargo clean` when disk is short.

## Reference documents

| Purpose | Files |
|---|---|
| Remaining work and history | `docs/review/CHECKLIST.md`; history in `CHECKLIST_REVIEW_ARCHIVE.md` and `CHANGELOG.md` |
| Working method | this file, `docs/review/31_REVIEW_METHOD_AND_INTERFACE_GAP.md` |
| Design | `docs/review/29_CANONICAL_DESIGN_RECORD.md`; background in `WHITEPAPER.md`, `README.md` |
| Document catalogue and coverage | `docs/mainnet/00_…INDEX.md`, `00b_…E2E_COVERAGE.md`, `00c_…ITEM_AUDIT.md` |
| Invariants and threat model | `docs/guides/part09-security/09.00`, `09.07`, `09.xx` |
| Consensus and DAGs | `docs/guides/part02-concepts/` (2.01–2.08 are the clearest statement of PoU), `part10-protocol/`, `docs/review/22`–`27` |
| TEE | `docs/guides/part06-tee/`, `docs/review/25`, `27`, `05_TEE_DEVELOPER_GUIDE.md` |
| Contracts and ABI | `docs/guides/part03-developers/`, `part10-protocol/10.30-abi-specification.md` |
| Running nodes | `docs/guides/part05-operations/`, `docs/review/30_NODE_OPERATIONS_GUIDE.md` |
| Interfaces (RPC, gRPC) | `docs/guides/part04-interface/` |
| Economics | `Tokenomics.md`, `docs/review/19`–`21` |
| Benchmarks | `docs/review/10`, `14`–`17`, `23`, `BENCHMARK_LEDGER.md`, `guides/part09-security/ADD10-…` |

Documents in `docs/review/00`–`28` are dated snapshots. Where one disagrees with `29`, `29` wins. Where the code disagrees with `29`,
the code is wrong and belongs in the checklist.
