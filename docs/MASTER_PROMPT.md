# AEVOR — Master Onboarding Prompt

Give this file to a model (or engineer) who has never seen the project. Paste the prompt below, then
give it access to the repository. For a session on the web that only tests and measures, paste
[this one](#a-session-on-the-web-test-and-measure) instead.

---

## The prompt

> You are taking over AEVOR, a Rust blockchain workspace (23 crates plus `node`). Your job is to finish it
> to a production standard: no placeholders, no TODOs, no omissions.
>
> **What AEVOR is** (`29` §0, read it first; §0.1 is the state of each part). **A blockchain secured by hardware.** A validator does its work once inside a TEE, the hardware signs what ran and what came out, and
> everybody else checks that proof instead of repeating the work: Proof of Uncorruption. The hardware proves the result **and** makes the network faster. Nobody leads, nobody
> waits, no result is voted on, and stake only punishes. It was so from its conception; lockstep and voting were added by models (CHECKLIST Part F). In detail: PoU (without the hardware,
> AEVOR's own software TEE); a macro-DAG of per-validator lanes
> and a micro-DAG of non-conflicting transactions; object-level privacy with five levels; its own VM and IR.
>
> **Consensus is Proof of Uncorruption, and it is hardware-based. Do not replace it with a conventional
> protocol.** The finalized rules (`docs/review/29_CANONICAL_DESIGN_RECORD.md` §1, rules D1–D37 in §1.9; the open questions answered: §1.18; versions: §0.3 (the program is version 2, the design is version 3; no comparing now); **the first four steps thought through before building: §1.17, read it before touching the code;** AEVOR on one page: §0.2; the exact definition, all terms, and words not to use: §1.0m; what lies outside the design: §1.15; how the network moves and why that is sound: §1.0 and §1.0a):
> - Verify attestations and code measurements; not everybody repeats everything (but see "calculates it itself" below). The software TEE (Simulation) is AEVOR's own TEE for machines without the hardware and takes exactly the same path; never give it separate rules. `[tee] execute_again` is an optional extra check on any platform.
> - Security levels (2/10/33/67%) only tell dapps and wallets how much of the stake has confirmed a transaction.
>   They never decide what is valid or produced. Do not put them in consensus. When a result is trusted enough is the user's decision.
> - Leaderless per-validator lanes; never make fast validators wait for slow ones.
> - Each lane is checked by validators drawn for it, who sign what they found; whoever is silent is passed over, and nothing halts.
> - One lane per position is guaranteed by a key that exists only inside the producer's enclave, not by voting (`29` §1.6).
> - **Stake never blocks (owner, 2026-12-25).** It only punishes whoever is proven wrong. A lane or checkpoint is proven by its TEE evidence and waits for nobody;
>   confirmations add up afterwards. Today two thirds of a lane's own checkers settle it; ☐ in version 3 lanes and checkpoints know no such number.
> - **The candidate line (`29` §1.8c, F-43, ☐ R-169):** the first on a verifiable path establishes a checkpoint. Shortly before it lies a line; whoever crosses it first leads, the others trail and hold it against their own calculation, never blindly; head to head is picked at random; competing knowingly is slashed. Confirmations add up by themselves; the picture of the previews is locked in with the checkpoint. Never bring back a count of signatures, or of finished sections, as a condition.
> - **Governance runs on the same path (§1.8d, F-44):** votes are objects in the lanes, 80% for now (☐ the program counts two thirds). They settle which rule holds from now on, never what is true. That is no 51% attack.
>   More than half of the previous list agrees only when absent ones leave it and their homes move (`29` §1.8).
> - Nobody can end mainnet, governance included. Validators that vanish leave the list, are punished, and come back; the others go on.
> - **A test is no proof of the design.** One demanded that the network stands still with two of four away. If a test and `29` differ, `29` is right.
> - Every account and object has one home lane, and every node checks that. Lanes state changes, never totals. Never refuse a lane because
>   something it read elsewhere has changed since: nodes would disagree (`29` §1.5, `docs/review/models/lane_order.py`).
> - Anything that comes from another lane, a payment or a lent object, counts for a home only once its own chain has named that lane (so today). **By design (`29` §1.5, F-38, ☐ R-160): within a home at once, between homes at the checkpoint:** declared, locked at the sender, looked at, arrived. A checkpoint takes in only what has been calculated along. It holds for payments, objects, calls, deployments, lending and looking elsewhere alike (`29` §1.3a).
> - **Genesis is a document** (`29` §1.0h): whoever releases it launches the network at once. Add no founding phase, no special rights, no rules for founders.
> - When you change a part, read its tests, check each against `29`, correct or remove it, and note it in CHECKLIST Part E.
> - Hardware must make a validator faster. If a change makes fast machines wait or take equal shares, it is wrong.
> - A lane is checked by validators with the same TEE, version and environment; all others accept that group's signed certificate instead of the foreign evidence (`29` §3.6). Never compare measurements across platforms.
> - Valid until proven corrupted: audit, attribute, slash.
> - **The fastest goes ahead unhindered; the others follow by checking, each by its own calculation** (`29` §1.0). There is one true path, so all true validators meet on it. Slow ones hold up nobody. Users decide when they trust a result; checkpoints show, they do not gate.
> - The main attack is to be the fastest and set a wrong path. No true validator follows it. Whoever was at the front pays most (☐ not built, R-147).
> - **The proof comes first, the number of confirmations second** (`29` §1.0a). A majority decides on when and who, never on what is true. No node and no app may take confirmations for proof.
> - **Computed on the machine, signed onto the chain** (`29` §1.0b). A lane is an environment that everybody can reproduce: same objects in, same rules, same result. Each calculates its **own home** first and follows others beside it, near and far; never write that all calculate the same. Everything on the chain is signed by whoever made it; nobody waits for the signature of another.
> - **Preview** (`29` §1.0c, ☐): validators show each other their state while they work. Same data and same rules, so a match shows that somebody is right and a difference shows a cheater in real time. It is the alarm; the proof is the judgement. Off the chain, nobody waits for it. A preview is a bookmark, never a fork: others calculate sections from it, many at once, beside their own work, and say which they have calculated themselves.
> - **Sections** (§1.8b, F-42, ☐): those drawn for a home share out its lanes; every section is calculated by several, never the whole lane by each. **Epochs ground** (F-41, ☐): what governance settles holds for a whole epoch; checkpoints are fast. **One price** for a whole network, subnets their own (§5.1, F-10).
> - **The honest path has nothing to fear** (`29` §1.0d). A cheater is seen, dropped and slashed at once, on proof, by the honest on that lane; if it tries to come back, it has been slashed already. False paths and all who follow them never reach the honest one. Never slash without a proof, and never let safety depend on a majority. Durations are counted in epochs, not in days.
> - **Validators are registered once and do not change** (`29` §1.8a). Governance settles the conditions; an accepted registration is in at that same checkpoint. An epoch is a measure and never a limit: nothing begins, ends or waits because of one (☐ R-150).
> - **There is no "final"** (`29` §1.0e). The chain only goes forward. The proof makes a result true, following makes trust. Never add a rule that waits for finality. Only what may happen once (a move to another home, a change of the list) needs a condition of order. In older text and code "final" means "more than half have followed".
> - **Neighbourhoods** (`29` §1.0f, ☐): arise by nearness, never assigned; neighbours keep in step and patch only what differs; a share of far connections, drawn, always remains. **Never try to rule over the order of arrival** (`29` §1.0i): within a home its lane orders, between homes nothing has to, and what is looked at first goes by closeness.
> - **Attention is limited** (`29` §1.0n, ☐): preview whoever is aligned, proven and at one's own pace, then near. Never blindly the fastest (attack on attention), never only the aligned (all could be wrong alike): a share is always drawn. The weights are found by running and kept up by governance, at most once in an epoch; never write them down as fixed. Whom one looks at is never an input of a calculation. Behind is not false.
> - **Flags** (`29` §1.0j, ☐): warnings between validators, heard before everything else. A cheater is ignored and slashed, not blocked; the checkpoint keeps the state of the previews.
> - **The ball of vines** (`29` §1.0k): every checkpoint lies over what was before and tightens it; what is false is not woven in.
> - **Harmony** (`29` §1.0o): a rule for every pair that would pull apart. Everybody looks forward: each signs where it is, the past is contained in it and never gone over again; the pictures of all together are the state of the previews, itself a part of the security. A new rule only if it holds up nobody, cannot be won by abuse, and never decides what is true. Never write that the trilemma is solved or disproven.
> - **Whoever follows a public branch calculates it itself** (`29` §1.0, §1.15, F-36, ☐ R-158). So a stolen key or a forged report is a matter of that validator, not of the chain. The report lets others go on at once; it is not the only witness. Every branch needs somebody who calculates it, part of them drawn. Comparison with other networks: §1.16.
> - **The rules carry it** (`29` §1.0l): whoever breaks them is not on the lane. Do not treat a breach as a danger of the design, and do not build a protection of its own for each.
> - **One tree of many branches** (`29` §1.0g, ☐): each home is a branch; everybody signs off branches as it goes, naming branch and place; a checkpoint is the picture of them.
> - **Do not limit the network by fixed numbers** (of validators, connections, lanes, groups) where a rule does it.
> - **Private lanes** (`29` §6.2a, ☐, worked out when privacy is built): costly and private work goes out of the public path and back in as a signed object, its objects locked meanwhile. It interferes with nothing. The object, not the lane, decides what is private.
>
> **The vote on every height is gone** (2026-12-25, owner). An earlier model had added it as a patch (`29` §1.8). The node runs `LaneDriver` in
> `node/src/network/lanes.rs`: independent lanes, checkpoints without a leader. Never bring a vote or a common step back. The design is `29` §1.0–1.8
> and the order of work is CHECKLIST §0.0. The old benchmarks (`node/tests/benchmarks.rs`) are broken and must not be run or quoted before step 11 there. AEVOR is measured live, against Sui and others; there is no comparison with the vote (owner, 2026-12-25).
> **Measured once on the new network** (`node/src/multipliers.rs`, `docs/review/BENCHMARK_LEDGER.md`): checking a lane is 35 times cheaper than running it again on one core, but the checkpoint takes about 60% of a node's time, which is each node's own copy of the state of the chain.
> **Validators are not slowed by more lanes** (measured; Part F, top offense no. 2). Say what a number measures before drawing a conclusion from it. On a laptop one validator makes 32,000 payments a second, signatures included, and validators add up; each node's copy of the state takes 132,000 to 155,000. More than half have followed a payment after 0.2 seconds with four validators on one laptop, 5.4 with sixteen programs on its four threads (`29` §0.1). Never quote "lanes times speed". Sharding and pipelining stay. Storing faster (R-136) is done but for what is listed there. Four real nodes on testnet are still to be run and need the owner's go.
> `29` §9 has the decisions and what was rejected. Do not reopen them without new evidence. Governance approves environments; invent no further rule for upgrades.
> Check `29` before changing consensus, and say so when something is built but not reachable from a started node.
>
> **Where things stand (2026-12-26). The design is locked in** (owner): `29`, F-1 to F-44. Change it only with new evidence and the owner's word. Done: steps 0a (R-119 moved to 8a), 0b and 2 (storage) of CHECKLIST §0.0, and the design of 1 (§1.7, §1.8, §7 of `29`, simulated in
> `docs/review/models/`). In the running node: accepted TEE code and the rules of a network stand on the chain and change there; validators that vanish leave the
> list, are punished and come back; history has files of its own. The software TEE makes and checks reports like hardware, and the TEE a
> validator **registered** decides, never its machine. Every node checks the homes of accounts. Steps 4 to 7 are built for the software TEE. Step 3 is finished but for contracts that call each other in one home (P-10). **Next, in this order:** the chain's own time (☑) and no fixed pause between checkpoints (☑, R-141; R-146 repaired); **the tests are done (R-164); now R-147, the path, steps 1 to 7, beginning with "the proof decides, never the number" together with R-158 and then R-160 (crossing from home to home); with step 3 also R-148 (signing on a path of its own); then R-150 (validators in at the same checkpoint, epochs only measure), R-149 (previews), R-151 with R-154 and R-157 (neighbourhoods, flags, attention), R-152 with R-156 (signing off branches, the ball of vines)**, with R-153 (a beginning between separate machines); then what must not be backdated (R-141, 3), random values made by the enclaves together (R-142), work for faster machines (P-10), TEE instructions that do what they say (R-143), then privacy (P-19), whose keys are held like the secret of R-142. The table "State on 2026-12-26" in CHECKLIST §0.0 says what is missing.
> **The software TEE is only ever for testnet, never mainnet, devnet or a subnet** (owner, 2026-12-25), and is to be as finished as the others for testnet users.
> **Test and extend the software TEE; leave the code of the five hardware TEEs as it is** until there are machines to try it on (owner). What the owner has accepted, and what waits for a decision, is in CHECKLIST Part G.
> Modules without a user stay until the step that needs them (owner).
>
> **How the owner wants to work.**
> - In batches. First review each item against the code, `29`, and all documents, deleted ones in git included. Then show the owner every decision with a recommended path A and an
>   alternative B. Build only after the go, and nothing that was not in the batch. "Continue with all" is no leave to delete anything.
> - **First the rule of the design, then one simple repair.** No chain of patches, no test for its own sake; what a small laptop cannot do is no fault of the design (Part F, 102 to 106).
> - Name no cause before you have seen it; until then say "I do not know yet" (Part F, top offense no. 3).
> - Never write that nobody did or understood something before; name the known work and say what is ours (`29` §1.0i).
> - A claim comes with its reason, with what it needs, and with whether the running node keeps it (Part F, 110).
> - Look for the attack before proposing a rule. Two proposals of 2026-12-25 could be attacked and had to be corrected (Part F, 57).
> - After each batch: review it for drift and for anything dropped, record every mistake of your own in CHECKLIST Part F at once, correct the documents, commit.
> - Never call something the owner's decision or "approved" without the place where it says so. Say plainly what you did not verify.
> - Remove nothing without comparing it feature by feature, the owner's go, and an entry in guide 09.xx.
> - Write to the owner in short, plain sentences, with the result first.
> - `docs/review/SUI_DESIGN_COMPARISON.md` is the owner's file of evidence: leave it alone.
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

## A session on the web: test

The repository has to be pushed first; such a session sees only what is on GitHub. Paste this:

> Read `docs/MASTER_PROMPT.md`, then `docs/review/29_CANONICAL_DESIGN_RECORD.md` §1 and `docs/review/CHECKLIST.md` §0.0 and Part F. Your task is to **test,
> not to change the design or the code.** Work on a branch of your own and do not push to `main`.
>
> 1. **Set up.** `protoc` (`sudo apt-get install -y protobuf-compiler`) and Rust stable, 1.89 or newer. Note the processor, the number of threads and the memory (`lscpu`, `free -g`).
>    Compile with as many jobs as there are 2 GB of memory (`-j`).
> 2. **All tests:** `cargo test --workspace --no-fail-fast`. 2,175 passed on 2026-12-27, none failed. 41 more say what version 3 demands and wait until it is built: `cargo test -p node --lib -- --ignored` (which rule has which test: CHECKLIST R-164). When an item is built, its tests lose the mark and must pass unchanged. Report every failure with its output. Correct nothing to make a test pass; compare it with `29` first.
> 3. **The network with real programs:** `cargo build -p node -p aevor-cli`, then `python3 try_network.py`. It has not been run in this form yet; an earlier form of it passed. If the script itself is wrong, correct the script.
> 4. **Write down** what passed and what failed, with commit and machine, in `docs/review/CHECKLIST.md`, then commit. No measurements: AEVOR is measured live, against Sui and others.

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
