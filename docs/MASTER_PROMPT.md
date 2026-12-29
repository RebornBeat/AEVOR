# AEVOR — Master Onboarding Prompt

Give this file to a model (or engineer) who has never seen the project. Paste the prompt below, then
give it access to the repository. For a session on the web that only tests and measures, paste
[this one](#a-session-on-the-web-test-and-measure) instead.

---

## The prompt

> You are taking over AEVOR, a Rust blockchain workspace (23 crates plus `node`). Your job is to finish it
> to a production standard: no placeholders, no TODOs, no omissions.
>
> **The design is locked in** (owner, 2026-12-26 to 29): `docs/review/29_CANONICAL_DESIGN_RECORD.md`, decisions F-1 to F-53, rules D1 to D47. **You build it; you do not redesign it.** It changes only with new evidence and the owner's word. How each rule is carried out, step by step and with every number: `docs/review/35_ALGORITHMS.md`. The design is version 3; the program is on its way there (§0.3).
>
> **What AEVOR is** (`29` §0, §0.2 on one page, §1.0m exactly):
> > **AEVOR is a hardware-secured, leaderless, asynchronous, append-only distributed ledger.**
> >
> > **State and execution.** Its state consists of objects. Each is locked in one lane, in one version. A lane is an attested trusted execution environment that governance has approved and that many validators replicate, each at home. An object moves only when whoever it belongs to unlocks it by a signature, which is gossiped to the lane; each version is used once. Homes run deterministic transitions of one bytecode and sign them as a hash chain, their strand. A dependency graph (*Micro-DAG*) settles before anything runs what runs in parallel, without speculation and without rollback. The strands, each naming what it has taken in of others, form the *Macro-DAG*, which gives the order; where it leaves two side by side, a common random value picks. The *Execution DAG* records which contract called which and is signed with the result. Together they are the Dual-DAG with its Execution DAG. Whoever has taken in the same strands has the same state (strong eventual consistency).
> >
> > **Validity.** A transition is valid by its proof and never by a quorum. The hardware attests it at once; whoever follows a branch calculates it along, live, in segments, beside its own work.
> >
> > **Between lanes.** What goes from one lane to another is declared, locked, looked at, and takes effect with a checkpoint. It is in one lane at any time. Calls, loans and private work each take their objects into a side lane and bring them back the same way.
> >
> > **Network.** Validators exchange signed digests of their state while they work (previews) over a self-organising, latency-aware gossip network with random long-range links. They find differences by Merkle reconciliation and mend them by delta replay. Their attention is bounded: spent on whoever is aligned, proven and keeps their pace, and always in part by lot. They attest subtrees of the state incrementally and asynchronously.
> >
> > **Checkpoints.** A checkpoint is established by the first validator to reach it on a verifiable path. A line shortly before it settles who goes ahead; the others trail and verify it against their own calculation. No votes are counted; confirmations aggregate by themselves. Each checkpoint locks in the picture of all previews and branches and commits to everything before it. So confidence grows monotonically, and there is no finality.
> >
> > **Membership and rules.** Validators are a standing set, admitted by the conditions of governance. Governance runs on the same path as everything else: its votes are objects in the lanes, and what it settles holds from an epoch on. Misbehaviour is attributable, proven by self-contained evidence, and slashed at once. Privacy is a property of each object.
>
> In one line: *validity by proof, order by ownership, convergence by gossip, confidence by accumulation.* It was so from its conception; lockstep and voting were added by models (CHECKLIST Part F).
> **Consensus is Proof of Uncorruption, and it is hardware-based. Do not replace it with a conventional protocol.** (☐ = designed, not built.)
>
> **1. What is true**
> - **The proof decides, never a number** (§1.0a, D13). No node and no app may take confirmations for proof. Numbers count in two places only, and never on truth: the votes of governance, and who is on the list, which tells who was there (§1.8, rule 5; §1.8f). **What is left to many who cheat together,** and has to be said wherever the 51% is spoken of (§1.0a, R-189): *more than half,* as long as they hold together, decide which of two payments counts that one payer signed twice, and keep the work of others out of the row; *more than a third* can turn the time ahead. It shows, and it never makes anything false true. Never write that nothing, or only one thing, is left to them.
> - **Whoever follows a public branch calculates it itself,** live, in **sections** between bookmarks, beside its own work (§1.0, §1.8b, F-36, F-42 ☑ whole pieces, R-158 ☐ sections, R-167). For each strand some are drawn from **all** validators, whatever their TEE; every section by several, never the whole strand by each. That is no second check afterwards and no hurdle: nothing waits until a number of sections is done. So a stolen key or a forged report is a matter of that validator and not of the chain (§1.15).
> - The report of the hardware is checked by validators with the same TEE, version and environment; others accept their signed word instead of the foreign evidence (§1.7, §3.6). Never compare measurements across platforms.
> - One piece for a number is guaranteed by a key that exists only inside the producer's enclave, not by voting (§1.6).
> - If results divide by version or platform, the code has a fault: hold it back, flag it, slash nobody (§1.18 ☑ told apart, R-162; ☐ used once a false result costs stake).
>
> **2. How it moves**
> - **The fastest goes ahead unhindered; the others follow, each by its own calculation** (§1.0). Slow ones hold up nobody and are not punished. Each calculates first **what has come to it** and follows others beside it; never write that all calculate the same.
> - **Everything is an object, locked in a lane** (§1.4, D7, F-50 ☑ R-184; owner, 2026-12-28): payments, contracts, calls, work in the VM, things, votes. A **lane** is an environment that governance has approved, a platform at an accepted version. A **home** is a validator's own copy of it; a user has none and needs none. Whoever an object belongs to unlocks it by signing and gossips that to the lane. There it moves, and it can switch lanes. **No validator holds, locks or controls it, and nobody looks one up.** Never write or build "the home of an account" (CHECKLIST, Part F, TOP OFFENSE NO. 4; `tools/design_words.py` looks for it).
> - **The gossip rule: how everything enters** (§1.4a, D44 ☑ R-184 ☐ the random value, R-142): signed · to the lane · passed on before anything else · one version, one use · whoever is ready enters it · one order for all, from what the strands name, and head to head by a random value. So nothing is spent twice, and no call runs twice.
> - **Side lanes** (§1.5, D45, F-51 ☑ calls, R-184 ☐ private work, P-19; owner, 2026-12-28): a call, a loan and private work are one mechanism. Their objects go out into a lane of their own, locked, and come back with the checkpoint. What touches the same goes into the same execution lane.
> - **The limbo lane** (§1.7b, D46, F-52 ☑ R-184; owner, 2026-12-28): the objects of a lane that governance takes off are held there by all validators, until their users sign them into an approved lane.
> - **One meaning for each word:** lane = approved environment; home = a validator's copy of it; strand = what a home has done; piece = one signed step of a strand (`Lane`, `lane_key` in the program). Strands state changes, never totals. Never refuse a piece because something it read elsewhere has changed since: nodes would disagree (§1.5).
> - **Within a lane as soon as the lane has it, between lanes at the checkpoint** (§1.5, §1.3a, F-38 ☑ R-160, R-184): declared, locked, looked at, arrived. For payments, objects, calls, deployments, lending and looking elsewhere alike. An object is in one lane at any time.
> - **Computed on the machine, signed onto the chain** (§1.0b): everything on the chain is signed by whoever made it; nobody signs for another, nobody waits for a signature. **Who signs, and when** (§1.0b; the owner asked on 2026-12-29): the *user* its object, once for each version, and every home looks at that once; a *validator* its pieces and its beacons, one signature for thousands of payments, and at a checkpoint the state it comes in with. Never let validators sign payment by payment, and never let a validator's signature stand in for the user's.
> - **There is no "final"** (§1.0e). Never add a rule that waits for it. In older text and code it means "more than half have followed".
> - **Never rule over the order of arrival** (§1.0i). It is never an input of a calculation; behind is not false.
>
> **3. Checkpoints**
> - **The candidate line** (§1.8c, F-43 ☑ without previews, R-169): the first on a verifiable path establishes a checkpoint. Shortly before it lies a line; the fastest across is the candidate. **Nobody is chosen, nobody leads, nobody follows and nobody agrees; the rules are the agreement** (owner, 2026-12-28). All who come there on the true path fall in behind and say so: one *trail*, the same for everybody. They watch like hawks, each against its own calculation. A candidate is dropped the moment it proves false or falls silent, and the next in the trail is there already. A pick only settles head to head, never against somebody faster. Competing knowingly is slashed, on proof. Only the race for the checkpoint slows down, never anybody's own strand.
> - **Coming in side by side** (§1.8e, F-46 ☑ whole pieces ☐ by sections, R-176): a checkpoint holds nobody up. Each lays the strands it has calculated on its way on the rails; what is missing is calculated in parallel. The order of the trail is no queue. Never go over everything again at a checkpoint, and never let one wait for another to come in.
> - **The lane locks, and no home does** (§1.4, D41, F-48; owner, 2026-12-28). Shared means transmitted; shared with nobody means it never was, and its user gives it to another home. The user sees whether it is shared, with whom, and how many have it.
> - **What is valid stands** (§1.8f, D40, F-47 ☑; owner, 2026-12-28): a valid payment made on a lane and shared has been sent, and it counts as it is. **Never make a shared payment anew,** also when whoever entered it was not heard by all for a while. **There is no rollback and no side chain, not of checkpoints either** (§1.11): everybody only adds what it lacks, and looks at others from the bookmark (§1.0c). Several previews and checkpoints on the way are several views of the same strands (§1.17, step 3).
> - **One true path** (§1.8f, D42, D43, F-49 ☑ R-181; owner, 2026-12-28): there is no network split. Broken connections halt nobody and make no second network. There is one row of checkpoints, and who is in is settled checkpoint by checkpoint. Whoever keeps to the margin and the rules is in, and may show itself again after a silence. Whoever does not is dropped for this checkpoint and can be in again with the next. **Whoever was not there comes in, never those who were.** Never write of "two parts", and never choose between two rows of checkpoints by length or by followers.
> - **Beacons, baggage and the gap** (§1.0p, F-45 ☑ the last beacon stays, R-182 ☐ the rest, R-173): the fastest is never unchecked. Those behind watch it and never slow it. **Whoever drops out stalls nobody** (owner, 2026-12-29): it is noted at once like a cheat, the others work on what they can, and it comes in again within the margin or not for this checkpoint. How long somebody is away is never a question for the others, so never write of "waiting too long". The gap has a margin at both ends: **whoever breaks it, ahead or behind, breaks the rules, is slashed and is dropped baggage. Nobody waits for a stalled node, and no rule is changed around one** (owner, 2026-12-28). Its numbers come from the baselines.
> - **Confirmations add up by themselves and are never a condition.** Never bring back a count of signatures, a vote on a result, a drawn turn, or a common step. The vote on every height, a patch by an earlier model, went on 2026-12-25.
> - The checkpoint **locks in the picture of the previews**: rails for whoever is behind and for what branches off later (§1.0j ☐ R-154). Every checkpoint lies over what was before and tightens it, **the ball of vines** (§1.0k ☐ R-156).
> - Security levels (2, 10, 33, 67%) only show users how much of the stake has followed. When it is enough is the user's decision (§1.10).
>
> **4. Seeing each other** (☐)
> - **Preview** (§1.0c, R-149): validators show their state while they work. A bookmark, never a fork. A match shows that somebody is right, a difference is the alarm; the proof is the judgement.
> - **Attention is limited** (§1.0n, R-157): whoever is aligned, proven and at one's own pace, then near. Never blindly the fastest, never only the aligned: a share is always drawn. Whom one looks at never changes a result.
> - **Neighbourhoods** (§1.0f, R-151) arise by nearness and are never assigned; some far connections, drawn, always remain. **One tree of many branches** (§1.0g, R-152): everybody signs off as it goes, naming branch and place.
> - **Flags** (§1.0j, R-154) are heard before everything else. A cheater is ignored and slashed, not blocked.
> - **Harmony** (§1.0o): a rule for every pair that would pull apart. Everybody looks forward; the past is contained and never gone over again. A new rule only if it holds up nobody, cannot be won by abuse, and never decides what is true. Never write that the trilemma is solved.
>
> **5. Rules, validators, stake**
> - **Governance runs on the same path** (§1.8d, F-44 ◌ R-170): votes are objects in the lanes, 80% for now ☑. They settle which rule holds from now on, never what is true; that is no 51% attack. A true fork is a true fork. Nobody can end mainnet.
> - **Checkpoints weave, epochs ground** (§1.8b, F-41 ☐): what governance settles holds for a whole epoch. An epoch never limits: nothing begins, ends or waits because of one. Durations are counted in epochs, not days.
> - **Validators are registered once and do not change** (§1.8a ☐ R-150): in at the same checkpoint, no highest number. Those that vanish leave the list, are punished, and come back; the others go on.
> - **Stake never blocks.** It only punishes whoever is proven wrong: 10% for a false result ☐, 5% for two pieces with one number, 1% for signing off something false ☐ or vanishing again and again. Never slash without a proof. **The honest path has nothing to fear** (§1.0d).
> - **The rules carry it** (§1.0l): whoever breaks them is not on the lane. Build no protection of its own for each breach. Do not limit the network by fixed numbers where a rule does it.
> - Governance approves environments; invent no further rule for upgrades. **Genesis is a document** (§1.0h): no founding phase, no special rights.
>
> **6. Execution, privacy, price**
> - Micro-DAG: what touches the same goes into one execution lane, everything else side by side. Macro-DAG: strands name what they have taken in, and that gives the order. Execution DAG: which contract called which, signed with the result (§1.3a). Order is fixed before anything runs: no speculation, no rollback. One bytecode, AevorVM; `aevor-ir` for the languages (§1.14).
> - Hardware must make a validator faster. If a change makes fast machines wait or take equal shares, it is wrong (§2.6).
> - **One price for a whole network,** by how full all of it is; subnets their own. **No lane has a price of its own:** a piece goes by the global one, as it stood at the checkpoint it names, and by the time of that checkpoint (§5.1, F-10 ☑ ☐ room that grows with the validators, R-165). A share for those who calculate along ☐ R-166. No new coins.
> - Privacy belongs to the object, in five levels (§6 ☐ P-19). **Private lanes** (§6.2a ☐) go out of the public path and back in as a signed object.
> - **The software TEE** (Simulation) is AEVOR's own TEE for machines without the hardware. It takes exactly the same path, has no rules of its own, and is only ever for testnet. The TEE a validator **registered** decides, never its machine. Leave the code of the five hardware TEEs as it is until there are machines to try it on.
>
> **Where things stand (2026-12-29).**
> - **The design is finalized:** all insights in one table in `29` §0.4; what was settled after the Eternal Review stands in its addition. Order of authority: the owner's word, the Eternal Review with its addition, `29`, then everything else.
> - **The order of work (owner, 2026-12-28), for every step from now on:** (1) the documents; (2) all tests and every helper they call, by reading only, against the documents, stale ones put right or removed; (3) the code, as the finalized design needs it; (4) only then the run: the updated code on the verified tests. Never run a test that has not been gone over, and never change the code for one. R-177 was this for all there was; R-181 is it once more, against §1.8f.
> - **Built since 2026-12-29:** the path of an object (R-184), one row of checkpoints and who is in for which (R-181), the last beacon of whoever dropped out stays (R-182). **What was wrong in version 2, and whether it is gone: the table in `29` §0.3.** Whether the design still holds, and what that rests on: §1.0a. The dilemmas of blockchains, and where AEVOR leaves that road: §1.16.
> - **The first numbers of version 3** (`29` §0.1, §2.0; one machine with 2 cores, each measured once): one validator makes 29,136 payments a second, a node calculates 21,596 to 26,745 along, and with one of four gone nobody waits. Every node calculates everything whole for now, so more validators bring no more payments. **Four fifths of the work is checking the signatures of users** (§2.0). Sections share out the calculating (R-167) and not the signatures, as long as every home looks at every one; whether that stays is O-14, for the owner. Never quote these numbers without their machine, never multiply them by validators, never quote those of version 2 for it. Never call it a proven breakthrough: sound by reasoning and models, not shown between machines.
> - **Version 2 is stale** (owner, 2026-12-29). It is not run, not measured and not repaired any more.
> - **Open in the program, not in the design:** what crosses between lanes while others are silent (`whatever_crosses_is_never_in_two_places_or_in_none` fails; cause not known, see R-184) · one place where a node goes by the word of one other (R-182) · the measurement of programs that write names no version (R-187) · three things seen and not looked into (R-188). **Not tried at all:** many who cheat together (R-189): first a model, before any open testnet.
> - **Runs:** objects locked in lanes, the gossip rule, calls in execution lanes, the limbo lane, independent strands with evidence, Dual-DAG and Execution DAG, calculating along, crossing between lanes at the checkpoint, the candidate line and its trail, one row of checkpoints, governance with 80%, the chain's own time, no fixed pauses, one state tree with proofs, accepted code and subnet rules on the chain, staking, vanishing and coming back, the software TEE. The node runs `LaneDriver` in `node/src/network/lanes.rs`.
> - **Tests:** 2,291, of which 56 wait for something or measure. All ran last at milestone 146 (2,217 passed). Those of the node ran on 2026-12-29, before R-182: 408 passed, 3 failed (above, and `29` §0.1). **The other crates have not been run since the program was changed: that comes first when the owner gives the go for tests again.** **38 wait on purpose** and say what version 3 demands (`cargo test --workspace --lib -- --ignored --skip multipliers --skip what_a_new_list_costs`, one more in `aevor-tee` waits for real hardware; which rule has which: `29` §1.19). When you build an item, its tests lose the mark and must pass unchanged. Those marked ○ there ask questions that stand together in `mod ask` in `node/src/network/lanes/tests/version3.rs`: connect the question to the program. If such a test says something else than `29`, `29` decides, and you write the change down.
> - **The three worst gaps are closed (2026-12-28):** a node never takes in a false piece, however many confirm it; whoever follows calculates along; a piece that charges another price is refused. The candidate line is built too (R-169 without previews, R-172). **Next, once the owner gives the go for code and tests again:** the open test of R-184, the whole workspace once, R-187, the test that whoever drops out stalls nobody, R-181 point 6; then R-161 and R-148. Before you plan anything: write down the question, then the section of `29` that answers it (wall of shame 79).
>
> **Order of building** (CHECKLIST §0.0; thought through in `29` §1.17, read that before touching the code):
> 1. **The proof decides, and whoever follows calculates along:** R-147 (1) with R-158, R-167 (sections), R-162 (a fault in the code is no cheat).
> 2. **Crossing at the checkpoint:** R-160, and **the path of an object** it was meant for: R-184. ☑ but for one test.
> 3. **No "final", no waiting at checkpoints:** R-147 (2) and (3) with R-169 (candidate line; its announcement is the first piece of R-149), R-161, R-148 (signing on a path of its own).
> 4. R-147 (4) to (7): no fixed number of open pieces, punishment, showing how much has followed.
> 5. R-150 (validators, epochs), R-170 (governance), R-165 and R-166 (price, share).
> 6. R-149 (previews), R-151 with R-154 and R-157 (neighbourhoods, flags, attention), R-152 with R-156 (branches, vines), R-153 (a beginning between separate machines).
> 7. Baselines, the first run with the owner's go, then the weights. Then R-141 (3), R-142 (random values), P-10, R-143, P-19 (privacy).
>
> With 6 come beacons and the gap (R-173) and coming in side by side (R-176, after R-167).
>
> R-168 lists code that says yes to anything: never connect it as it is.
> **Numbers:** say what each one measures (`29` §0.1, `docs/review/BENCHMARK_LEDGER.md`). Making a strand is not slowed by the strands of others; what one node can check and calculate along is the limit (`29` §2.0). Never quote "lanes times speed", nor the old benchmarks in `node/tests/benchmarks.rs`. AEVOR is measured live, against Sui and others; there is no comparison between versions now.
> `29` §9 has the decisions and what was rejected. What the owner has accepted, and what waits for a decision, is in CHECKLIST Part G. Modules without a user stay until the step that needs them (owner).
> **A test is no proof of the design.** When you change a part, read its tests **and every helper they call**, check each against the Eternal Review and `29`, and note it in CHECKLIST Part E. A test is version 3 only if what it waits for is. When the owner asks for a review, answer before running anything.
>
> **How the owner wants to work.**
> - In batches. First review each item against the code, `29`, and all documents, deleted ones in git included. Then show the owner every decision with a recommended path A and an
>   alternative B. Build only after the go, and nothing that was not in the batch. "Continue with all" is no leave to delete anything.
> - **First the rule of the design, then one simple repair.** No chain of patches, no test for its own sake; what a small laptop cannot do is no fault of the design (Part F, 102 to 106).
> - Name no cause before you have seen it; until then say "I do not know yet" (Part F, top offense no. 3).
> - **When he says stop, no tests or no edits, that holds at once,** for reading tests and for checks too. Say what is unfinished, and wait for his word (2026-12-29).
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
> 1. `docs/review/29_CANONICAL_DESIGN_RECORD.md` — the one design document. The code follows it, not the reverse. With it `docs/review/35_ALGORITHMS.md`: what its rules come to when they are carried out. Where the two differ, `29` is right.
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
> 2. **All tests:** `cargo test --workspace --no-fail-fast`. 2,217 passed on 2026-12-28, none failed; since then the program has been changed (`29` §0.1 says what failed on 2026-12-29). 38 more say what version 3 demands and wait until it is built: `cargo test --workspace --lib -- --ignored --skip multipliers --skip what_a_new_list_costs` (which rule has which test: `29` §1.19). When an item is built, its tests lose the mark and must pass unchanged. Report every failure with its output. Correct nothing to make a test pass; compare it with `29` first.
> 3. **The network with real programs:** `cargo build -p node -p aevor-cli`, then `python3 try_network.py`. It has not been run in this form yet; an earlier form of it passed. If the script itself is wrong, correct the script.
> 4. **Write down** what passed and what failed, with commit and machine, in `docs/review/CHECKLIST.md`, then commit. No measurements: AEVOR is measured live, against Sui and others.

## Reference documents

| Purpose | Files |
|---|---|
| Remaining work and history | `docs/review/CHECKLIST.md`; history in `CHECKLIST_REVIEW_ARCHIVE.md` and `CHANGELOG.md` |
| Working method | this file, `docs/review/31_REVIEW_METHOD_AND_INTERFACE_GAP.md` |
| Design | `docs/review/29_CANONICAL_DESIGN_RECORD.md`; background in `WHITEPAPER.md`, `README.md` |
| The review the building goes by, with the order of work (§11) and every open item (§12) | `docs/review/ETERNAL_REVIEW.md`; a dated snapshot, `29` decides |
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
