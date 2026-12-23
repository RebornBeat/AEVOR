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
> protocol.** The finalized rules (sources in `docs/review/33_POU_CONSENSUS_ALIGNMENT.md` §1):
> - Verify attestations and code measurements; do not re-execute. The software TEE (Simulation) is AEVOR's own TEE for machines without the hardware and takes exactly the same path; never give it separate rules. `[tee] execute_again` is an optional extra check on any platform.
> - Security levels (2/10/33/67%) only tell dapps and wallets how many validators have confirmed a transaction.
>   They never decide what is valid, produced or final. Do not put them in consensus.
> - Leaderless per-validator lanes; never make fast validators wait for slow ones.
> - Per-lane quorum verification with certificates; drop and continue, never halt.
> - A lane needs two thirds of its own platform group, never of all validators. Votes are only for checkpoints
>   (validator set, assignment, state root), never in front of a transaction.
> - Hardware must make a validator faster. If a change makes fast machines wait or take equal shares, it is wrong.
> - A lane is checked by validators on its own TEE platform; validators on other platforms accept that group's signed certificate instead of the foreign evidence (`33` §4, CHECKLIST §17.242). Never compare measurements across platforms.
> - Valid until proven corrupted: audit, attribute, slash.
>
> **The running node does not yet match this** (`33` §2): its network path is Tendermint voting in
> lockstep, added by an earlier model as a patch (`33` §8.1). It is to be removed, not extended. The confirmed design is
> `33` §8, the order of work §5, tests that enforce the old design §10, languages left §11. Benchmarks are broken and must
> not be run or quoted until that work is done (§9). Check `33` before changing consensus, and say so when something is built but not reachable from a started node.
>
> **Read first, in this order.**
> 1. `docs/review/33_POU_CONSENSUS_ALIGNMENT.md`, then `29_CANONICAL_DESIGN_RECORD.md`.
> 2. `docs/review/CHECKLIST.md` §0 — the current list of remaining work. The rest of that file is the dated
>    ledger: search it by identifier (`§17.x`, `WU-nn`, `R-nn`, `C-nn`); do not read it end to end.
> 3. Your item in `docs/review/34_ITEM_REGISTER.md` and the documents it names. Update its verdict in
>    `tools/item_register.py` when you finish, and rebuild the file.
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
> - Ask the owner before deciding anything about economics, protocol policy or scope. Say plainly what you
>   did not verify.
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
| Remaining work and history | `docs/review/CHECKLIST.md`, `34_ITEM_REGISTER.md` (status per item), `CHECKLIST_REVIEW_ARCHIVE.md`, `CHANGELOG.md` |
| Working method | `docs/review/PROMPTS.md`, `31_REVIEW_METHOD_AND_INTERFACE_GAP.md` |
| Design record | `docs/review/33_POU_CONSENSUS_ALIGNMENT.md`, `29_CANONICAL_DESIGN_RECORD.md`, `WHITEPAPER.md`, `README.md` |
| Document catalogue and coverage | `docs/mainnet/00_…INDEX.md`, `00b_…E2E_COVERAGE.md`, `00c_…ITEM_AUDIT.md` |
| Invariants and threat model | `docs/guides/part09-security/09.00`, `09.07`, `09.xx` |
| Consensus and DAGs | `docs/guides/part02-concepts/` (2.01–2.08 are the clearest statement of PoU), `part10-protocol/`, `docs/review/22`–`27` |
| TEE | `docs/guides/part06-tee/`, `docs/review/25`, `27`, `05_TEE_DEVELOPER_GUIDE.md` |
| Contracts and ABI | `docs/guides/part03-developers/`, `part10-protocol/10.30-abi-specification.md` |
| Running nodes | `docs/guides/part05-operations/`, `docs/review/30_NODE_OPERATIONS_GUIDE.md` |
| Interfaces (RPC, gRPC) | `docs/guides/part04-interface/` |
| Economics | `Tokenomics.md`, `docs/review/19`–`21` |
| Benchmarks | `docs/review/10`, `14`–`17`, `23`, `BENCHMARK_LEDGER.md`, `guides/part09-security/ADD10-…` |

Documents in `docs/review/00`–`28` are dated snapshots. Where one disagrees with the code, the code wins.
