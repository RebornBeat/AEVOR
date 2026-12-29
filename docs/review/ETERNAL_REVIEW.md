# AEVOR — The Eternal Review

> **Kept as the owner gave it (saved 2026-12-28, at the owner's wish). A dated snapshot of commit `764dab7`:** its counts and file references are those of that moment. The words are unchanged; only headings, lists and tables were set. `29` decides what holds; what has been built since stands in [CHECKLIST.md](CHECKLIST.md).
>
> **What it asked of the documents (section 8), as of 2026-12-28:** ☑ test counts out of the whitepaper, the count stands in the README · ☑ whitepaper §13.2 says that privacy is not built · ☑ "Certificate, settled" marked as version 2's words in `29` §1.0m · ☑ one test count in one place · ◌ header comments of `node/src/network/lanes.rs`: with the code they describe · ◌ `Tokenomics.md`: the owner's file, not touched.
>
> **What has been settled since** stands in the addition at the end (2026-12-28). The text up to there is the owner's, word for word.

A review of everything, against the finalized design, with no omission.

- Reviewed at: commit 764dab7 (HEAD of main, 2026-12-27 09:27 — "the design is locked in; README, master prompt and exact definition hold all of it").
- Method: the repository was cloned and read the only correct way for this project — from the most recent commit backwards, so that every finalized decision is taken at its latest word and every superseded rule is identified as superseded, never carried forward as design. Design archaeology below (§4) is that walk, commit by commit.
- Authority order (settled in the repo itself): the owner's decisions → docs/review/29_CANONICAL_DESIGN_RECORD.md (F-1…F-44, D1–D37) → docs/review/CHECKLIST.md (what is built) → everything else. Where any text differs from 29, 29 wins; where the code differs from 29, the code is wrong and belongs in the checklist.
- What this review does NOT do: redesign anything. The design is locked. This review identifies the true design, everything superseded, every gap between the running program (version 2) and the design (version 3), every stale word, and the order of the work that remains.

## 1. The one-paragraph verdict

AEVOR, as locked at F-44 (2026-12-27), is a hardware-secured, leaderless, asynchronous, append-only distributed ledger in which validity comes from proof, order from ownership, convergence from gossip, and confidence from accumulation. The design is complete, internally consistent, and unusually honest about its own history: every earlier drift (the vote on every height, lockstep, fixed pauses, signature counts, two-thirds rules, "final") is named, dated and superseded in the record itself. The program that runs today is version 2 — real, tested (2,175 passing tests), and deliberately not yet version 3: the three worst gaps (a false lane accepted when more than half confirm it; nobody calculates along; a lane able to charge twice the price) are documented, are the first three build items, and have 41 purpose-written failing tests waiting for them. Nothing in this repository claims otherwise. The work that remains is to build the locked design in the owner's stated order, not to rethink it.

## 2. The final design, whole

This is the complete settled state, restated so that nothing in later sections can drift it. Every item names its place in 29.

### 2.1 The definition (§1.0m, verbatim)

- AEVOR is a hardware-secured, leaderless, asynchronous, append-only distributed ledger.

- State and execution. Its state is partitioned among single writers, the homes. Each home runs deterministic transitions of one bytecode inside an attested trusted execution environment, and signs them as a hash chain, its lane. Within a lane a dependency graph (Micro-DAG) settles before anything runs what runs in parallel, without speculation and without rollback. The lanes, each naming what it uses of others, form the Macro-DAG: a partial order without a total one. The Execution DAG records which contract called which and is signed with the result. Together they are the Dual-DAG with its Execution DAG. Whoever has taken in the same lanes has the same state (strong eventual consistency).

- Validity. A transition is valid by its proof and never by a quorum. The hardware attests it at once; whoever follows a branch calculates it along, live, in segments, beside its own work.

- Between homes. What goes from one writer to another is declared, locked, looked at, and takes effect with a checkpoint. One writer at a time has the word on it.

- Network. Validators exchange signed digests of their state while they work (previews) over a self-organising, latency-aware gossip network with random long-range links. They find differences by Merkle reconciliation and mend them by delta replay. Their attention is bounded: spent on whoever is aligned, proven and keeps their pace, and always in part by lot. They attest subtrees of the state incrementally and asynchronously.

- Checkpoints. A checkpoint is established by the first validator to reach it on a verifiable path. A line shortly before it settles who goes ahead; the others trail and verify it against their own calculation. No votes are counted; confirmations aggregate by themselves. Each checkpoint locks in the picture of all previews and branches and commits to everything before it. So confidence grows monotonically, and there is no finality.

- Membership and rules. Validators are a standing set, admitted by the conditions of governance. Governance runs on the same path as everything else: its votes are objects in the lanes, and what it settles holds from an epoch on. Misbehaviour is attributable, proven by self-contained evidence, and slashed at once. Privacy is a property of each object.

One line: validity by proof, order by ownership, convergence by gossip, confidence by accumulation. This was so from conception; lockstep and voting were added by models and removed again (CHECKLIST Part F).

### 2.2 The rules D1–D37 (§1.9, complete)

D1 attestation not re-execution (sampled re-execution optional backstop) · D2 weight only with valid, fresh, bound attestation · D3 security levels (2/10/33/67%) are information for users only · D4 no level enforced by consensus · D5 valid-until-proven-corrupted, true is not taken back · D6 no leader, lanes produce concurrently · D7 one home lane per thing; conflicts ordered, never refused · D8 looking is spread and live (sections by several, drawn from all validators whatever their TEE) · D9 pipelining · D10 same work in several enclaves must be unanimous · D11 a network is as strong as its weakest platform · D12 the fastest goes ahead unhindered; slow ones hold up nobody and are not punished · D13 the proof decides, never a number; numbers count only in governance votes and when absent validators leave the list and homes move · D14 computed on the machine, signed onto the chain; nobody waits for another's signature · D15 previews show state in real time; difference is the alarm, proof the judgement · D16 cheaters seen, dropped, slashed at once on proof; already slashed on return · D17 validators registered once, in at the same checkpoint, never rotated; an epoch measures, never limits · D18 when trust is enough is the user's decision · D19 private/costly work leaves the public path and returns as a signed object; the object decides privacy, not the lane · D20 there is no "final" · D21 neighbourhoods arise by themselves; arrival order never changes a result · D22 one tree of many branches; everybody signs off as it goes · D23 nobody rules over the order of arrival · D24 flags are heard first; cheaters ignored, not blocked; the checkpoint keeps the preview picture · D25 every checkpoint tightens (the ball of vines) · D26 the rules make the lane; broken hardware is out until re-approved · D27 attention is limited (aligned, proven, pace-matched, then near; a share always drawn) · D28 everybody looks forward; pictures laid together give the whole · D29 governed numbers are found by running, hold for an epoch, never decide truth · D30 whoever follows a public branch calculates it itself; some are always drawn · D31 a preview is a bookmark, never a fork; sections join where fingerprints meet · D32 within a home at once, between homes at the checkpoint — one way for everything · D33 genesis is a document, released by anybody, holding at once · D34 one home has the word at any time · D35 one price for a whole network; subnets their own · D36 a checkpoint is established by the first on a verifiable path (the candidate line); confirmations add up and are never a condition · D37 governance runs on the same path; votes are objects; 80% for now.

### 2.3 The decisions F-1…F-44 (§9, complete, with what each rejected)

F-1 no rollback (ordered within a lane; trial run fills declarations) · F-2 one lane per position by enclave lane key · F-3 64 checkers by stake on the platform, verdicts signed inside the enclave · F-4 no votes on results · F-5 shared contracts by partition; stale reads allowed and versioned · F-6 security levels are information · F-7 one state root per checkpoint; own log kept and repaired · F-8 privacy per object, five levels, refused until enforced · F-9 balances per owner and asset; plain tokens carried by the network · F-10 one price for a whole network (owner, 2026-12-27; replaces the model's price-per-lane) · F-11 no uncalled code deleted; no imitations kept · F-12 fees plus a fixed reserve; no new coins · F-13 state splitting later, by partition · F-14 order by checkpoint number; durations by the chain's own time; UTC only for display · F-15 no fixed wait between checkpoints · F-16 random values made together by enclaves, fixed in advance, shown in time · F-17 work moves to whoever has none, up to proven work · F-18 TEE instructions kept but refused until each does what it says · F-19 the path: fastest ahead, others follow by checking (owner) · F-20 a majority decides nothing about truth · F-21 computing and signing are two paths · F-22 private lanes: out of the public path and back as a signed object, objects locked meanwhile, interfering with nothing · F-23 preview: honesty visible in real time, off the chain · F-24 the honest path: seen, dropped, slashed at once; already slashed when it returns · F-25 validators registered once; epoch only measures · F-26 no finality · F-27 neighbourhoods arise by nearness · F-28 one tree, many branches · F-29 order by closeness, never by arrival · F-30 flags; cheaters ignored, not blocked · F-31 the ball of vines · F-32 the rules carry it · F-33 attention is limited · F-34 harmony: a rule for every pulling pair · F-35 weights found by running, kept by governance per epoch · F-36 calculating along, meant literally · F-37 bookmarks and sections · F-38 crossing at the checkpoint, one way for all (changes the 12-25 "nothing waits for a checkpoint" decision) · F-39 genesis is a document · F-40 withdrawn (2026-12-27; F-43 took its place — see §4.6) · F-41 checkpoints weave, epochs ground · F-42 sections: drawn validators take sections, not whole lanes; first value 12 · F-43 the candidate line (owner) · F-44 governance on the same path, 80% (owner).

### 2.4 Loans, lending and private lanes — the exact final rule (§1.5, §1.17 step 2, §6.2a)

Because this is where earlier reviews drifted, the final state, precisely:

- Ordinary lending (a call over several homes). Each home on the way, from the highest partition down, lends its objects; the lowest runs the call and gives them back. The lane key prevents two holders; what comes from another lane counts only once the home's own chain has named that lane. If one call keeps an object for more than 20 seconds of the chain's time, those who wait for it fail and are refunded. The 20 seconds is a starting value (§9.2), to be found by running and kept up by governance — not a law of nature, and not a wait or a stall: the lender's lane goes on with everything else; only the calls that need that object wait, fail and are refunded at timeout. A long queue that moves on fails nobody. Calls wait in the partition's state, not at the validator, so a new home inherits the queue. Time-out is judged by the chain's time in the checkpoint that home's lane names, so everybody who calculates along reaches the same answer (§1.17 step 2).
- Private lanes (F-22, §6.2a). Work on private (or otherwise costly) objects does not run in the public path: the home of the objects notes in its own lane, which it signs — these objects go to that lane, under these rules, until this time at the latest — that note is the agreement, visible to everybody, and from then the objects are locked. The work runs on a dedicated lane at its own pace; the home goes on with everything else; nothing stalls. The result returns as a signed object with its proof and encrypted changes; the home takes it in with its next lane; the lock ends; the next checkpoint covers it. If the time runs out, the lock ends and the objects are as they were; later results are refused. The time is named by the owner when the objects leave — estimated from what such a computation costs under its privacy mechanism — and it may set a limit; it is not the fixed 20 seconds of ordinary lending. Redemption is at the checkpoint that weaves the returning lane in; it delays nobody else.
- One home has the word at any time (D34, §1.17 step 2). Before declaration: the sender's home. Declared, not yet arrived: the sender's home, but bound. Arrived: the home it went to. Answered/sent back (done, refused, or time over): the word returns with the answer. The sender's home never takes back by itself. The user sees four words: declared · on its way · arrived · came back.

### 2.5 Checkpoints and the candidate rule (§1.8c, F-43, D36)

Nobody follows anybody. Each validator does its own work, by its own rules, and all of them expect to arrive at the same path — because same state, same code, same result (§1.0 point 4). A checkpoint is established by the first on a verifiable path; a line shortly before it settles who goes ahead; the others trail and watch the candidate like hawks, each holding it against its own calculation, all the way — never blindly, never because it is popular. Head-to-head is picked at random (from a value fixed in advance, §1.7a). Competing knowingly is slashed, on proof (its own signed preview showing it knew). Nothing is followed; everything is aggregated: confirmations add up by themselves and are never a condition — "no count of signatures or sections is a condition anywhere on the path" (commit b592d10). The checkpoint locks in the picture of all previews and branches (the state of the previews is itself part of the security, §1.0o): rails for whoever is behind and for whatever branches off later. As the work progresses toward the checkpoint, the preview states are woven in ever tighter; each preview captures the state of all at its time, the record of its voyage is kept, and as more come in the picture grows — those still working can see the later ones and confirm theirs and the future ones, alongside the live preview, so that the public can catch cheaters live in the ripple.

### 2.6 The rest of the settled design, in one line each

- Proof of Uncorruption (§1.1): correctness by attestation + code measurement (~0.5 ms vs 45–1,300 ms re-execution); sampled re-execution only a tunable backstop.
- Homes (§1.4): 65,536 partitions, one home each; new contracts created at their own home; the assignment table in the checkpoint (the hash-based "highest number wins" is not the design; P-10 replaces it).
- State (§1.2, §4.1): lanes state changes, never totals; one root per checkpoint over everything; the tree over partitions with two halves.
- Time (§1.8, F-14): the chain's own time, measured in enclaves, counted from a third of the stake; never goes back; order is the checkpoint number.
- Random values (§1.7a, F-16): made together by all enclaves, fixed in advance, shown in time; a contract asks for the value that belongs to an object, never "now".
- Fees (§5.1, F-10): gas × price; one price for the whole network by how full all of it is, per second of chain time; the price and time of a lane are those of the checkpoint it names; 10% share (first value) for those who calculate sections along, credited in the producer's next lane; no free kinds; TEE protection costs nothing extra (the two unused surcharges go).
- Money (§5.2, §5.3): balances belong to an owner and an asset; plain tokens carried by the network; no new coins ever; fees + fixed reserve.
- Privacy (§6, F-8): five levels per object; mixed in one transaction; refused until enforced (the current guard is correct and is not the design); three mechanisms only; keys per partition, split 16/2-platforms if a home is lost.
- TEE (§1.6, §1.7, §3): lane key in the enclave; two keys two jobs (lane key inside; operator key outside for confirmations, until §1.6's item moves them in as far as restarts allow); same-environment checkers; the software TEE is a real platform for testnet only, deciding nothing against its operator; five hardware platforms implemented but never run on real machines.
- Governance (§1.8d, F-44): votes are objects in the lanes, 80% for now (the program counts two thirds — a known gap, R-170); holds from an epoch on; nobody can end mainnet; a true fork is a true fork.
- Genesis (§1.0h, F-39): a document; whoever releases it launches the network; no founding phase, no special rights.
- Punishment (§1.0d, §1.18): 10% false result (going first), 5% two lanes with one number (and out until a newly approved environment), 1% signing off something false, 1% vanishing again and again; delegators never pay; never without proof; a fault in the code is no cheat (results dividing by version or platform → hold the strand, flag, slash nobody — §1.18, R-162).
- What lies outside the design (§1.15), only these: the accepted code is right; private data is only as safe as its machine; validators not all in one hand or place; operators keep their own keys. Open on purpose: O-12 (state keys out of memory), O-13 (quantum-safe private balances).

## 3. The owner's insights of this round, set exactly and mapped

The owner's corrections from this review round, verified against the locked record — none of them changes the design; all of them are already in it, and earlier reviews must not be read against them:

| The owner's insight | Where the design says it |
|---|---|
| "Lanes are environments — approved environments, replicable ones. A home is a lane means they have the same environment." | §1.0b: "A lane is the guarantee of an environment that everybody can reproduce." §1.7: same TEE, version, identical environment. The environment table (environments: BTreeMap<[u8;32],[u8;32]>) is in the state root. |
| "In private it is assigned and goes to a private lane, and it is redeemed or brought back once out, and it redeems at that checkpoint; it doesn't stall anything." | §6.2a point 1–3: the home signs the note ("these objects go to that lane, under these rules, until this time at the latest"), the objects are locked, the result returns as a signed object with the next lane, the checkpoint covers it; "the home goes on with everything else... Nobody waits." |
| "Redeem is not a set time only; it can be estimated, based on what such a computation would cost under the privacy mechanism type, but it can set a limit as well." | §6.2a: "The time is named when it leaves, in the chain's time (§1.8)" — owner-named, per-work; the 20 seconds is explicitly "the … 20 seconds that hold for ordinary calls" (§6.2a, last paragraph: "only that the owner names the time instead of the 20 seconds"). |
| "A checkpoint is a checkpoint when a certain height is reached with the rules; everyone is down their own work confirming; there is a true path; nothing is followed; everything is aggregated; no one is following anyone — they are doing their rules and they all expect to get the same path." | §1.0 points 3–4 ("its own calculation is meant literally"; "There is only one true path"), §1.8c point 3 ("they do not follow blindly... they watch it like hawks, each against its own calculation"), b592d10: "no count of signatures or sections is a condition anywhere on the path." |
| "We have the preview state, woven in tighter as it progresses to the checkpoint, and this is the rails." | §1.8c "The previews are the rails": the picture of the previews is locked in with the checkpoint, rails for those behind and for what branches off later; §1.0k the ball of vines tightens with every checkpoint. |
| "The preview state captures the state of all at its time, and the record of its voyage of preview states; others do the same; as they come in we get a bigger picture; those that haven't completed can see future ones and confirm theirs and future ones; this is alongside the live preview, and others, public, can live catch cheaters as well in the ripple." | §1.0o: "Each has a picture of its own... As more come to a checkpoint, the picture grows... Nothing waits until the picture is complete. The ripple runs on." §1.0c point 2: "A cheater is noticed while it cheats... before it is on the chain." §1.0j: the checkpoint keeps the picture (who was where, with which fingerprint). |
| "It's not something locked by the owner already on their lane... if it depends on the lock it can monitor, whatever, but it's not a stall." | §6.2a: whoever wants a locked object "is told at once that it is locked and until when, and does not wait in a queue"; the lender "may not touch it until it comes back" but its lane goes on with everything else. |
| "We removed pauses." | v1 had a fixed 1-second pause (tag aevor-v1); v2 removed it (F-15, 22cbb01); v3 removes the last pace logic at checkpoints (R-147 (3) + R-169). Any reading of take_next's pause/worth behaviour as design is v2-in-v3 drift — see §5.1. |
| "Two thirds have to sign" was added and withdrawn the same day; two-thirds governance (12-25) is superseded. | F-40 withdrawn 2026-12-27 ("everybody would wait for a number again"), F-43 took its place; governance is 80% (F-44). Verified in the git history, §4.6 below. |

## 4. Design archaeology — the supersession timeline

Read from the latest commit backwards, as the design demands. Everything below was verified in the cloned repository's git history (545 commits). Items are given newest-first; each row states what became final and what it superseded.

### 4.1 The lock (2026-12-27)

- 764dab7 (09:27) — the design is locked in. README, whitepaper, master prompt and 29 hold the same exact definition word for word. Stale text that still said "a majority decides when" is gone. Milestone 135: "From here on: building, beginning with R-147 (1), R-158, R-167, R-162."
- b592d10 (09:20) — F-43 finished; the signature model is gone. Whoever trails watches like a hawk; confirmations add up by themselves; the picture of the previews is locked in with the checkpoint as rails. models/two_versions.py is deleted — its own docstring says why: "Neither of the two ways below is the design any more: the candidate line took their place." No count of signatures or sections is a condition anywhere on the path.
- f4bfbd2 (09:10) — F-43 the candidate line; F-44 governance on the same path, 80%.
- 7685c9f (08:41) — 103 more tests removed (84 that checked nothing, 19 that demanded something false or dangerous — the R-168 register), completing R-164's sweep.
- e67c9e8 (08:22) — two weak spots closed (F-40 as then written, F-42): sections are calculated by validators of any platform (not only the producer's), and "the only one" was settled by all, not the drawn. This same commit created the F-40 "two thirds of the stake of all on the list have signed" wording — which was withdrawn later the same day with F-43 (see §4.6). The comparison with Proof of Work was added; Tokenomics.md aligned at the owner's word.
- 5a9d635, e652b92, 3e9ab37, 9d00edd, f1dc58a, 7e4d059 (12-26 23:00 – 12-27 00:36) — the test review (R-164). 292 tests removed in all (189 that demanded what the design gave up; then 143 of the old design; then 46 more that demanded the opposite); every rule D1–D37 has a row naming its test; 36–41 tests written that say what version 3 demands and wait, failing on purpose.
- 6291c29 (23:25) — §1.18: all open questions answered (which lane counts → the established checkpoint's weave-in, F-43; a fault in the code is no cheat; time and price in a lane are those of the checkpoint it names; punishments 10/5/1/1).
- 2bacf08 (23:20) — the versions named: v1 = independent lanes with a fixed 1-second pause (d495ec0, tag aevor-v1); v2 = the program of today (no fixed pause; tag aevor-v2 at a6b2ad0); v3 = the design (tag aevor-v3-design at F-39, locked at F-44). "Only the strand counts" added. The time before — when every height was voted on — deliberately has no number.
- d4862f9 (23:09) — §1.17: the first four steps thought through before building, with what must be true after each step (the tests that must fail on the present program).

### 4.2 The owner's day (2026-12-26 evening — the design finished)

- e67c705 (23:06) — F-39 genesis is a document (no founding phase, no special rights); one way across for everything, seen by each graph and by the VM.
- c7f8b74 (22:55) — F-38: from home to home — declared, locked, looked at, arrived at the checkpoint. This changed the 12-25 decision that nothing waits for a checkpoint: between homes, the checkpoint is now the crossing.
- d1e29f9 (22:49) — each calculates its own home first and follows others beside it (facts lost while rewriting put back).
- 28361a4 (22:45) — F-37: a preview is a bookmark and not a fork; branches are looked at in sections, many at once.
- a54efea (22:42) — F-36: a stolen key is a matter of that validator, not of the chain; whoever follows a branch calculates it itself. (The forged-report problem, weighed against TEE.fail 2025: a forged report says "this is right", but whoever calculates the branch has something else — seen in the preview, not woven in, slashed.)
- 991f357 (22:38) — review against published research (Kelkar 2020 on fair ordering; Guerraoui 2019 on single-owner payments; Kleppmann BFT-CRDT; Blocklace; Perigee; CougaR), with the honest conclusion: "not searched exhaustively", and the combination not found elsewhere.
- 5969538 (22:32) — F-35: weights are found by running and kept up by governance epoch by epoch.
- e1c9b9a (22:26) — milestone 129: the design locked in (earlier insights that contradicted later ones resolved; every older document marked).
- 0890405 (22:23) — everybody looks forward; the picture of the previews grows with everyone who comes and is itself part of the security.
- 6bfaa48 (22:19) — F-34 harmony: a rule for every pair that would pull apart; later signatures carry the earlier ones.
- ec115ba (22:15) — F-33 attention is limited: whom to preview and how the tree of previews is pruned; a share always drawn.
- f6e83d7 / f8d30e5 / eb41ab4 / dd3ac9f / eaef088 / ce2a500 — F-26 to F-31 and the exact terms: no finality; neighbourhoods that arise by themselves; one tree of many branches; order by nearness, never by arrival; flags, cheaters ignored but not blocked; AEVOR in exact terms (§1.0m) with the words not to use: final, vote on a result, leader, round, majority decides, rotation, days, groups, block.
- 17c6db9 (21:19) — every document checked against the finished design; rules D12–D19; last outdated sentences.
- 252fd0e (21:17) — F-25: validators are registered once and are in at that same checkpoint; an epoch measures and never limits (replaces "validators change with the epoch").
- 7651550 / 263b50b (21:11–21:14) — the honest path has nothing to fear; cheaters are seen at once and slashed at once ("after a period of time" was thought through to the end and withdrawn).
- b4e7427 (21:09) — preview: everybody sees the honest state of the others in real time.
- caf3b0d / 4dfea09 (20:57–21:05) — F-21: computing and signing are two paths; F-22: private work leaves the public path and returns as a signed object (§6.2a).
- cbcd53b / 05a2835 / 2de26e4 / d55cd99 (20:35–20:50) — F-19: the fastest goes ahead, the others follow by checking; the design record says what is really built; the 51% in full.

### 4.3 The v2 build-out (2026-12-25/26 — the program that runs today)

a6b2ad0 (v2: each validator its own share at the door, keys always in the state root) · 22cbb01 (no fixed wait between checkpoints; one bad validator cannot mislead or flood) · d495ec0 (the chain has a time of its own — the v1 tag) · 99ae895 (the Dual-DAG and Execution DAG in the design record) · ea3f1ad (the code in which everybody waits for everybody is gone) · 199adc9 / 4a2c510 (checkpoints final by their own layer; two-in-a-row) · fbb2c63 (the vote and its measuring tool are deleted; the node runs independent lanes) · 83ce1fb (independent lanes in the engine).

### 4.4 The older supersessions (still binding, from §1.9 and the record's own "Supersedes" notes)

- Tendermint voting on every height — 4899a65 (2026-12-22, written by a model) treated a symptom; §1.4–§1.6 removed the causes; the vote was deleted 2026-12-25. "No vote on results may come back."
- Re-execution as the mechanism — superseded by attestation verification (D1); the re-execution primitive was built, measured, found anti-scaling, reverted.
- Refusing the second of two conflicting transactions — superseded by ordering (R-46).
- Refusing stale reads between lanes — superseded by recording versions and never judging by the balance a node happens to see (§1.5 rule 4, models/lane_order.py: the old rule split the chain in 1,158 of 1,500 random networks).
- Lending by id order — superseded by highest-partition-down (models/lending_order.py: 2,978 of 3,000 networks deadlocked under the old rule; none under the new).
- "Two checkpoints" as the timeout for held-back work and silent checkers — superseded by 20 seconds of the chain's time (owner, 2026-12-26; without a pause, two checkpoints are less than a second — a slow validator would lose its work for being slow, against §1.0).
- Price per lane (the model's, 12-23) — superseded by one price for the whole network (F-10).
- "At least 1 second apart" — superseded by no fixed wait (F-15).
- Security levels as a rule / the accelerator — superseded by information-only (D3/D4, F-6).
- Two trees (sorted + sparse) — superseded by one tree (F-7, measured).
- redb — superseded by the own log, repaired (owner 2026-12-23, measured).
- "Final" as a state the network declares — superseded by §1.0e (F-26). Where "final" still stands in older text or code it means, and can only mean, more than half have followed it.
- Validator rotation / highest number — superseded by registered-once (F-25); max_validators is on the removal list (R-150).

### 4.5 F-40: the full life and death of a rule (the case the owner named)

- 2026-12-26 (model's): "two thirds of those drawn for a home have signed the same fingerprint at the same place" → the lane counts as the only one.
- 2026-12-27 morning (e67c9e8): corrected to "the hardware signs a number once; and before something crosses, two thirds of the stake of all on the list have signed" (the drawn-group version could be won by a fifth of the stake with broken hardware in 1 of 200 draws; models/two_versions.py was written to show it).
- Later the same day (f4bfbd2 + b592d10): withdrawn entirely. Reason: "everybody would wait for a number again." F-43 took its place: the candidate line establishes the checkpoint; which lane counts is the one the established checkpoint has woven in; confirmations add up by themselves and no count of signatures or sections is a condition anywhere. two_versions.py deleted, for good reason, its own docstring saying so.
- Governance's two thirds (2026-12-25) — a separate rule, also superseded: 80% for now (F-44, D37). The program still counts two thirds (R-170, §5.5).

### 4.6 What "superseded" means here

Exactly what the owner set out: go from the latest designs, identify all superseded state, and confirm by going back that the final text aligns — never the reverse. Every document dated before the lock that still matters carries the notice: "An older document, kept as it was... Where this text says otherwise, 29 wins" (docs 31, 32; the whole 00–28 series are dated snapshots by rule). models/two_versions.py is the one artifact deleted outright. Nothing else in this round was found still claiming a superseded rule as current — with the small exceptions catalogued in §8.

## 5. The code against the design: every gap, verified at its file and line

The program is version 2. The design is version 3. The gaps below are not design questions — each is a numbered checklist item with a section of 29 behind it. File references verified by reading the code at 764dab7.

### 5.1 The three worst gaps (the owner's own "come first" list, master prompt)

- A node takes in a false lane if more than half confirm it — R-147 (1), the first build item.
- Verified in node/src/network/lanes.rs:
  - take_next (line 1544): "Go on with a checkpoint for the present height: at once if enough have confirmed it, after a while with the one most stand by". Line 1553: confirmed = here.iter()...find(|id| on_mine(id) && self.has_enough(...)) — the more-than-half shortcut.
  - Line 1557: if a differently-based checkpoint is confirmed elsewhere and this node's open set is empty, it stops and demands a rebuild (require_resync("this node's state is not the one the validators have confirmed")) — the exact behaviour §1.0a's last row forbids ("it has to keep to its own path, whatever the number").
  - Lines 1562–1566: choice = confirmed.or_else(|| ... best.filter(|_| self.started.elapsed() >= self.pause() + patience)) — after the patience window it takes the checkpoint "most stand by" (worth), even with no confirmations of its own. This is v2 pace logic, not design: v3 replaces both the majority shortcut and the worth-with-patience choice with the candidate line (R-169) and the proof (R-147 (1), (3)). The owner's reading is confirmed: this code describes the old model; the design ("we are establishing, and all are self-verifying, and we have the preview states") is what replaces it.
  - Lines 1573–1576: let accepted = checkpoint.lanes().all(|digest| self.lanes[digest].accepted == Some(true)); if !accepted && confirmed.is_none() || ... — once confirmed is set (more than half), the "all lanes accepted here" condition is skipped. A checkpoint containing lanes this node has not accepted (or has refused) is taken anyway. This is precisely the "false lane accepted by majority" gap; the ask-test a_majority_does_not_make_a_false_lane_true (via a_node_with_another_state_than_the_confirmed_one_stops, R-164 group 4) waits for it.
- Nobody calculates along — R-158 with R-167 (sections), right after R-147 (1). judge (line 1074): "take the word of the checkers for others" — checkers look at the report and sign verdicts; they do not recompute. The execute_again switch exists and is off, and it skips lanes on an older base (known, R-158). v3 demands: whoever follows a branch calculates it itself, live, in sections between bookmarks, several per section drawn from all validators whatever their TEE (§1.8b, F-42, first value 12); report-only lanes wait for the next checkpoint (§1.17 step 1's four states: calculated by me / by others / report only / false).
- A lane may charge twice the price — R-165. advance_by_fees works gas back out from fees at the present price, which is wrong where somebody pays another price (commitments, calls accepted earlier); gas must be counted by the enclave and stated by the lane; the price in a lane must be that of the checkpoint it names; the room is one fixed 30 M gas/s today instead of growing with the validators.

### 5.2 Checkpoint machinery — R-147 (2), (3) with R-169, R-161, R-148

- The drawn turn (rank, waited_for, propose; turns computed at line 1202 as self.pause() + step * ((1 << rank) - 1)) — the fastest waits for a drawn slower validator; replaced by the candidate line. Note pause() itself returns Duration::ZERO in production (test-only field) — the fixed pause is already gone from v2; what remains is the patience/turn logic, which v3 removes.
- Two-in-a-row / "final": go_on's is_proven (line 1515: names_enough() && has_enough(...)), the header comment "Final is a checkpoint once the next one names more than half for it" (lines 12–22). By design, the two-in-a-row rule survives only for what may happen once (§1.8 rule 2); the word "final" and its machinery leave programs and answers (R-147 (2)): TransactionStatus::FinalizedMinimal/FinalizedFull, is_finalized() (aevor-core/src/transaction/mod.rs:552+, aevor-core/src/block/mod.rs:37,210,273), signed_height in the API/websocket (aevor-api/src/websocket/mod.rs:99, aevor-client/src/transport/mod.rs:149).
- The 256-lane stop — MOST_UNCOVERED: u64 = 256 (line 92): a validator stops making lanes when 256 of its own are uncovered. v3: no number; the producer keeps its own until a checkpoint covers them (R-147 (4), §1.17 step 3).
- R-161 only the strand counts — whoever needs something from another home asks about that home's lane (the strand), never "which checkpoint is right"; a strand counts once the established checkpoint has woven it in.
- R-148 signing on a path of its own — one thread does everything in turn today (tick), so a lane pauses while the node signs its own confirmation and writes it to disk.

### 5.3 Crossing — R-160

take_in (engine lanes) uses what another lane sent as soon as the lane names it; v3: declared, locked at the sender, marked on its way with a time, counted at the other home only with the checkpoint that weaves the sender's lane in; the checkpoint takes in only lanes that somebody honest has calculated along; only the receiving home (or successor) answers; a payment always arrives; a true payment out of a false lane goes into the home's next lane; LookAt/LookInfo show the last checkpoint's state (already built; the "newest accepted version" today is the gap). The user sees declared · on its way · arrived · came back.

### 5.4 Loans — the code is right for v2; v3 changes the frame

node/src/engine/calls.rs:27: LONGEST_LOAN: u64 = 20_000 (20 seconds of chain time), applied at line 138 against self.engine.chain.time — exactly the §1.5 starting value, chain-time-judged, queue-in-partition-state (all correct and aligned). What changes in v3: (a) crossing waits for the checkpoint (R-160), so the timeout is judged in the checkpoint the home's lane names (§1.17 step 2 — same principle, already chain-time based); (b) private lanes use owner-named times instead (P-19, §6.2a), not this constant; (c) 20 s itself is a governance-kept starting value, to be measured. Not a stall, by design: others go on; dependants are refused/refunded, not queued forever.

### 5.5 Governance and membership — R-170, R-150

- at_least_two_thirds in aevor-client/src/rules.rs:334 (used at :468) — v3 is 80% (F-44, D37); subnets as their rules say. The waiting test three_quarters_do_not_decide_and_four_fifths_do already encodes 80%.
- max_validators (engine ledger, signed.rs, presence.rs, orchestrator; default 256; testnet 16) — v3: no highest number (F-25, §1.8a); goes with R-87.
- Join/leave by join_notice_epochs/leave_notice_epochs and counting from the next epoch — v3: accepted registration holds with the checkpoint that takes it in (R-150).
- A lane refused for building on a checkpoint more than one epoch old — v3: what is true never becomes too old; only "nothing it touches has moved" may stay.

### 5.6 Previews, neighbourhoods, flags, attention, branches, vines — R-149, R-151, R-154, R-157, R-152, R-156, R-153

None built (all ☐ in §0.1's table, honestly). Today every validator sends to all others itself, capping the network at ~65 connected nodes. The whole §1.0c–§1.0o layer is designed and test-waiting but absent from the code. R-149's announcement arrives with R-169 (the candidate line tells the others by preview).

### 5.7 The rest of the ledger (each verified as open in CHECKLIST §0.0)

- R-162 a fault in the code is no cheat — must be built before slashing for false results (R-147 (5)).
- R-147 (5) slashing for a false result (10%) and for confirming something false (1%) — today a false proof is only refused; the front is not punished more heavily.
- R-147 (6) showing how much stake has followed (P-2) — today only proven and covered by a checkpoint.
- R-147 (7) the 20-second chain-time conversions (done for loans in v2 terms; O-1 held-back work and O-2 silent checkers still to convert).
- R-165/R-166 price and the 10% share for those who calculate along — today the producer gets all.
- R-167 sections: bookmarks, the draw of who takes which section, numbers holding for a whole epoch.
- R-142/R-43 random values: Entropy is a hash of the lane's own transactions and its producer can choose it (§1.14 flags it: good for spreading, not for lotteries); §1.7a's shared-secret beacon not built.
- R-168 code that says yes to anything (found through its tests, 2026-12-27; no running node uses it): ValidatorAuthenticator::verify, CrossChainVerifier, AevorMoveVerifier, BytecodeVerifier, the two "not strict" privacy checks, SecureChannel::establish, IsolationBoundary::establish (flag-only), MAX_PRIVACY_LEVELS = 4. Never connect as-is; build or remove with the owner's go.
- R-159 a second, independently written AevorVM — for the owner to decide, after the first run.
- P-10 the partition table (today: home by hash, highest number wins — "not the design"); P-19 privacy mechanisms (today only Public accepted, correctly refused otherwise — the guard is not the design, §6.5); P-17 send only changes; P-9 the 1% cross-platform re-run; R-104 the trial run; R-124 the one-time document rewrite (step 12); R-141 (3) no backdating of bids; R-153 a beginning between separate machines.
- R-163 comparing versions — put aside by the owner (12-26): v2's tag stays only as a mark; no comparing now.

### 5.8 What the code already does right (so nobody "fixes" what is aligned)

Independent lanes with evidence; no vote; the lane key in the (software) enclave, one lane per position; the chain's own time (signed readings, third-of-stake rule, tested against a lying clock); Micro-DAG parallel execution with declared objects, waves, no speculation, no rollback (writes buffered per transaction); Macro-DAG merge in any arrival order (in_order); Execution DAG recorded and signed (flow_commitment); calls across homes from the highest partition down, with lending, queues in partition state, refund on timeout; LookAt/LookInfo; whole-contract declarations; the version check of everything a lane saw (gate notes versions, every node compares — home: exact; looked-at: never newer); homes checked by every node; balances as additions/subtractions; one state tree with proofs of presence and absence; history in files of its own, forced to disk before sending; staking, vanishing and coming back; double-lane slashing (5%, seat gone — v3 adds "out until a newly approved environment"); the door (only known validators, each a share of its own, Noise-XX with signed identities, network-pinned); subnets; accepted code and rules by version in the state; the software TEE as a real platform (own root, device key, report with measurement and bound data); the environment behind each enclave key in the state root; genesis as a document (fingerprint-compared, single-validator start). All of this is 29-aligned at v2's scope and must not be disturbed by the v3 work.

## 6. The tests: state, method and verification

- Counted and verified at 764dab7: exactly 41 tests in node/src are marked #[ignore = "version 3, …"], one per waiting rule — 4 for R-169 (candidate line), 4 for R-150, 3 each for R-165/R-154, 2 each for R-167/R-158/R-160/R-157/R-149, 1 each for R-170, R-166, R-162, R-156, R-152, R-151, R-148, R-147 (5) — plus one more in aevor-tee (R-82, real TrustZone hardware) and 8 separate benchmark ignores. This matches the master prompt exactly ("41 fail on purpose... one more in aevor-tee").
- The design is what the tests demand, not the reverse. node/src/network/lanes/tests/version3.rs holds an ask module that is questions, not program code: preview, bookmarks, calculate, drawn_for_sections, candidate, compete, raise_flag, flags, is_ignored, previews_in_checkpoint, signed_off, woven_over, followed, attention, laid_together, word (the four words of crossing), break_the_code, approve_again, slow_disk, lend_to_private_lane, bring_back, is_locked. "Whoever builds an item connects its question to the program; the test itself is not changed to pass."
- R-164 is done and verified: 292 tests removed across the sweep (189 + 143 + 46 + 103 + 19 counted in the five commits), with reasons in Part D/E; every rule D1–D37 has a row naming its test. The removed included a_node_with_another_state_than_the_confirmed_one_stops (superseded by a_majority_does_not_make_a_false_lane_true), the wait-for-epoch join test (superseded by a_new_validator_is_in_with_the_checkpoint_that_takes_it_in), every *final*-named test, consensus_config_default_validators (256) — all replaced by their v3 counterparts.
- A numbers inconsistency to settle (small, real): README and master prompt say 2,175 pass + 41 wait (2026-12-27); CHECKLIST R-164's row says 2,236 now (292 removed, 45 new); CHANGELOG milestones 131–133 carry 2,277 / 2,278+36 / 2,175+37 along the way. These are different moments of a moving sweep, but one place should hold the final count. The whitepaper still says "more than 2,400" in three places (§8 below).

## 7. Review of the documents (all of them)

| Document | State at 764dab7 | Verdict |
|---|---|---|
| docs/review/29_CANONICAL_DESIGN_RECORD.md | 2,193 lines; F-1…F-44, D1–D37, §1.0m exact terms, §1.17 steps, §1.18 answers, §9 decisions + what was rejected | The authority. Read end to end for this review; internally consistent; every ☐ checked against CHECKLIST. Two tiny wording residues (see §8). |
| docs/MASTER_PROMPT.md | Lock, build order, working method, the web-testing session | Aligned; states the three worst gaps and "you build it, you do not redesign it". |
| README.md | One-page AEVOR, exact definition, path of a payment, candidate line, 51%, ☑/☐ per part, 2,175 tests, versions | Aligned; honest; numbers current. |
| WHITEPAPER.md | v3 in §3.3a–3.3g; "what is not true yet" notice; §13 status | Design-aligned. Three stale spots: test count (3 places: "more than 2,400"), §13.2's "privacy... substantially built" (vs 29 §6.4's verdict on the code: "Too much... None protects anything"; one implementation needed, R-127), and the pre-lock phrasing in a few §13 rows. All are step-12 (R-124) items; none misstates the design itself. |
| Tokenomics.md | Owner's file; aligned at the owner's word (M133): no TEE surcharge, price by the second, a share for those who calculate along | R-165 still lists owner-side confirmations (a step per block, all fees to the producer, punishment percentages) — flagged "for the owner", correctly not edited by the model. |
| docs/review/CHECKLIST.md | §0.0 order of work, R-147…R-170 with code references, Part D/E test ledger | Current and specific; matches the code as verified above. |
| docs/review/00–28, 31, 32 | Dated snapshots / older reviews carrying the "29 wins" notice | Correctly marked; no live claim of a superseded rule found in them that is not labelled. |
| LAUNCH_GUIDE.md | Owner-authored strategy | Untouched by rule; its figures are not cited as measured anywhere. |
| docs/guides/* | Concepts, protocol, security | Were corrected in the 12-26 pass (guides 2.01–2.08, 5.08, 5.11, 9.07 per R-147 documents row). |
| docs/mainnet/* | Documentation indexes | Catalogue only; no design claims. |
| ISSUE_TRACKER.md, CHANGELOG.md, BENCHMARK_LEDGER.md, PROMPTS.md, SUI_DESIGN_COMPARISON.md (owner's evidence file, left alone) | Consistent with the above. |  |

## 8. Stale content found — the complete list

Nothing in the design layer contradicts the finalized state. What remains:

- Whitepaper test counts (3 places: lines ~54, ~586, ~685) — "more than 2,400 automated tests" predates R-164's removal of 292. Current: 2,175 passing + 41 waiting. Fix in step 12 (R-124) or immediately, it is a one-line change ×3.
- Whitepaper §13.2 "Full privacy enforcement... designed and substantially built, to be fully wired" — softer than the record's own verdict (29 §6.4: the privacy code is ~25 duplicated types across six crates, none protects anything; R-127 to write one implementation; above-Public refused today). Recommend the §13.2 row be brought to the README's exact phrasing ("privacy is not built: only Public objects are accepted").
- 29 §1.0m glossary, row "Certificate, settled": "Two thirds of the checkers have found the proof good — Quorum certificate on evidence, not on results." The §1.7 body correctly says (☐, owner 12-27): "In version 3 no lane waits for two thirds of its checkers to count... What counts is that the lane is on the path which is calculated along, and that the established checkpoint has woven it in." The glossary row describes the v2 settling and is not labelled as such. One-line clarification ("settled: v2's word for covered by two in a row / the established checkpoint; in v3 nothing waits for a number") would close it. Not drift — a label.
- v2 header comments in node/src/network/lanes.rs (lines 1–22): "others rely on two thirds of them", "A drawn order only decides whose is taken first", "Final is a checkpoint once the next one names more than half for it." These describe v2 truthfully, and the master prompt already orders: "comments in the code that describe earlier rules (votes, rounds, epochs as a limit) are put right where the code is touched" — i.e., they go as R-147/R-169 land, not before (changing them early would leave comments describing code that does not exist).
- Test-count reporting spread (README 2,175 / CHECKLIST 2,236 / CHANGELOG by-milestone) — see §6; settle on one count in one place at the next commit.
- Tokenomics.md — the owner's file; R-165 lists the divergences for the owner to confirm. Not the model's to edit (and correctly not edited).

Already clean (verified, so that nobody re-cleans it): "final" is out of the docs (README, whitepaper, 29, master prompt) and only explained as v2 vocabulary; the vote-on-every-height is described only as history; Tokenomics' TEE surcharge is gone; docs 31/32 carry the "29 wins" notice; LAUNCH_GUIDE untouched; SUI comparison untouched; two_versions.py deleted; the exact definition is word-for-word identical in README, whitepaper, master prompt and 29 (verified side by side).

## 9. Corrections to the two earlier external reviews

Both earlier assessments (the "v3 review" and the "architectural assessment" in the conversation) were substantially right in structure but carried v2 into v3 in five places. The corrections, finally:

- "Final after two in a row" presented as the design. It is v2 code behaviour. In v3 there is no finality (F-26, D20); the two-in-a-row condition survives only for what may happen once (a new list, a moved home; §1.0e, §1.8 rule 2). Wherever "final" appears in code or older text it means, and can only mean, more than half have followed — and v3 removes even that from everything except the once-only cases.
- "After a pause it takes the checkpoint most stand by (worth) even with no confirmations of its own" read as design. It is take_next's v2 patience logic (lanes.rs:1562–1566). v3: the candidate line establishes the checkpoint; no worth, no patience, no drawn turn. The owner's correction is confirmed by the code and by R-147 (3)/R-169.
- The 20-second loan text quoted as though it governed private work. §1.5's 20 seconds is the starting value for ordinary lending (a call borrowing objects across homes). Private lanes name their own time when the objects leave (§6.2a), estimated from the work and its privacy mechanism; redemption lands with the returning lane's checkpoint; nothing stalls. The earlier review's §1.5 quote was accurate but its frame invited exactly the confusion the owner called out.
- "The others trail and verify it" read as following. In v3 nobody follows anybody: each trails while verifying against its own calculation (§1.0 point 3, §1.8c point 3); confirmations aggregate by themselves and are never a condition (F-43; "no count of signatures or sections is a condition anywhere on the path"). "Trailing" is a position in a race, not a dependency.
- The README/whitepaper discrepancy table (1,700 vs 2,400 tests; value transfer; PoU on the network path). Mostly resolved at the lock: the definition is now identical in both; value transfer is stated the same way in both (payments run, on one program, not between machines); the whitepaper carries the "not true yet" notice. What remains is the test count (§8.1) and the §13.2 privacy phrasing (§8.2). The earlier recommendation to establish one authoritative status document exists and is 29 + CHECKLIST; the remaining work is the whitepaper's three lines.

The earlier reviews' assessments (significance high-if-realized; uniqueness in the combination, not the parts; soundness conditional on three assumptions) stand, and are restated without drift in §10.

## 10. Significance, uniqueness, soundness — the eternal assessment

### Significance

If built and if the hardware holds, AEVOR removes the two costs that dominate existing designs: full re-execution by every validator and agreement on order. The useful work itself becomes the proof (checking costs ~0.5 ms vs 45–1,300 ms); ownership gives order for free; confidence accumulates without a finality cliff. That is a direct attack on the security–throughput–decentralisation binding, and it is pursued with an unusual engineering honesty: a canonical record that names every drift of its own past, 41 tests that fail on purpose until the design is real, and a standing rule never to claim a number that was not measured or a comparison that was not run.

### Uniqueness

No single element is new — Nano's per-account chains, Linera's owned microchains, FastPay's no-consensus payments, PoET's chip in the loop, Sui's owned objects, rollup-style attested execution, gossip research (Perigee, CougaR, Blocklace, BFT-CRDT). What was not found anywhere (and the record says "not searched exhaustively", correctly) is the whole: proof by hardware as the consensus instead of an accelerator for it; homes and lanes as the ordering primitive; Micro/Macro/Execution DAG; previews among self-arisen neighbourhoods; sections and bookmarks; the candidate line instead of a leader or a vote; no finality, only tightening. The record's own claim is the right size: "a design with reasons, not yet a proven network."

### Soundness

Rests on three legs (§1.0a): (a) everybody goes by the proof, never by how many agree; (b) the hardware keeps its key; (c) the accepted code is right. Under those: one true path, the fastest may run ahead, slow ones hold up nobody, a cheat is noticed by the first true validator, nothing stops the network, the user decides. The 51% analysis is complete and honest about the two places a number does count (governance votes; absent validators leaving the list). The section-model's own numbers say what they say: 12-per-section keeps a false section below 0.0035% ever at a third of the stake cheating — and the record immediately adds what the model does not say (inter-machine latency unmeasured; cost assumed equal to making the lane). The four things outside the design are named and not pretended away. What is not yet shown, in the owner's order: the proof deciding in the running program (R-147 (1)); calculating along (R-158); a model of ripple/attention/pictures; baselines; a first run between separate machines; real chips; an outside review. "Until then it is a promising design, and nobody should write more than that."

### Verdict table

| Dimension | Verdict at 764dab7 |
|---|---|
| Design completeness | Locked; F-1…F-44, D1–D37; two open questions by design (O-12, O-13) |
| Internal consistency | No contradictions found between 29, README, master prompt, CHECKLIST, tests; the supersession chain is complete and dated |
| Code vs design | v2, honestly labelled; three worst gaps first; 41 waiting tests verified |
| Tests | 2,175 pass, 41 fail on purpose; every rule has a row; tests never bent |
| Documentation | Aligned except three whitepaper spots + one glossary label (§8) |
| Significance | High if realized |
| Uniqueness | In the combination; not in the parts |
| Soundness | Sound under its three assumptions; assumptions unproven at scale; the record says so itself |

## 11. What to update, in order (the definitive work list)

Exactly the owner's order (master prompt, CHECKLIST §0.0); nothing added, nothing reordered:

- R-147 (1) — the proof decides, never the number (take_next: remove the majority shortcut and the resync-on-elsewhere; a node never takes a checkpoint containing a lane it has refused; apps check proof first, then the number) — with R-158 (whoever follows calculates along; turn execute_again into sections; solve the older-base skip) and R-167 (bookmarks, section draw from all validators, 12 per section, epoch-held numbers) and R-162 (results dividing by version/platform = a fault; hold, flag, slash nobody — before any false-result slashing).
- R-160 — crossing at the checkpoint (declared, locked, on-its-way, arrived; the four words; only the receiving home answers; payments always arrive).
- R-147 (2) and (3) with R-169 ("final" out of programs and answers: TransactionStatus, is_finalized, signed_height; the candidate line replaces the drawn turn: rank, waited_for, propose, patience) and R-161 (only the strand counts) and R-148 (signing on a path of its own; keep what-is-signed-goes-to-disk-first).
- R-147 (4)–(7) (no fixed 256 lanes; punishment 10%/5%/1%/1% with the front paying most; showing how much has followed; 20-second chain-time conversions for O-1/O-2).
- R-150 (registered once, in at the same checkpoint; max_validators and the epoch notices go) with R-170 (80%; a false count is a false lane) and R-165 / R-166 (one price by whole-network room; enclave-stated gas; the 10% share, credited in the producer's next lane).
- R-149 (previews; its announcement arrives with R-169 already) with R-151 + R-154 + R-157 (neighbourhoods, flags, attention) and R-152 + R-156 (signing off branches; the ball of vines) and R-153 (a beginning between separate machines).
- Then the baselines, the first real run (owner's go), the weights (F-35); then R-141 (3), R-142, P-10, R-143, P-19 (privacy, and with it the private-lane mechanism of §6.2a as written).

Standing orders that ride along: fix the v2 header comments where the code is touched; never bend a test; 29 decides; commit after each verified unit; the owner's go before each batch. And the two documentation touches from §8 (whitepaper counts, §13.2 privacy phrasing) plus the §1.0m glossary label, whenever the owner wants them.

## 12. Nothing dropped — the complete open-item index

Building now (order above): R-147 (1)–(7) · R-158 · R-167 · R-162 · R-160 · R-161 · R-169 · R-148 · R-150 · R-170 · R-165 · R-166 · R-149 · R-151 · R-154 · R-157 · R-152 · R-156 · R-153.
Later steps: R-104 (trial run) · R-141 (3) (no backdating) · R-142 / R-43 (random values, the draw) · P-2 (confirmation display) · P-9 (1% cross-platform) · P-10 (partition table / share of work) · P-17 (send only changes) · P-19 (privacy + private lanes) · P-18 / R-65 (services) · R-159 (second AevorVM — owner) · R-82 (real TrustZone debug check, hardware) · R-43 (draw from §1.7a) · R-124 (the one document rewrite, step 12) · P-20 (public-network governance, step 13) · P-1 (real TEE runs) · L-1…L-6 (languages, after R-114) · R-22 (needs a push).
Standing warnings: R-168 (never connect the yes-to-anything code as it is) · R-155 (design security review again before any open testnet) · R-145 residue: sharding and pipelining tests stay until P-10.
Open by design: O-12 (state keys out of memory) · O-13 (quantum-safe private balances).
Put aside by the owner: R-163 (no version comparing).

## 13. What this review did not verify

Said plainly, by the working method: no test was run (the 2,175 + 41 figures are the repository's own, dated 2026-12-27, and the 41 ignored markers were counted directly in the source); try_network.py was read but not executed; the five hardware TEE verifiers were not run against real evidence; the whitepaper was read for design alignment and status claims, not line by line for style; MODIFICATION_GUIDE 1–2's pasted patches were not diffed against today's code (the repo's own §0.0.1 says the same about its review); and the models (lane_order.py, object_loans.py, sections.py, candidate_line.py, chain_clock.py, finality.py, share_of_work.py) were read as to purpose, not re-run. Everything cited with a file, line or commit in this document was read directly at 764dab7.

The design is locked. The program follows it, not the reverse. Build it in the order above, and when an item is done, its waiting test must pass unchanged.

---

# Addition of 2026-12-28

> Written by the model at the owner's word: update the Eternal Review with all that is finalized. Everything above is unchanged and speaks of commit `764dab7`. Where this addition says more, it is the newer word; `29` holds the full text of each rule.

## A. What the owner has settled since

- **The rules are the agreement** (`29` §1). Nothing in the network is agreed on by voting, confirming or waiting. Governance settles the rules, they hold for their epoch, and everybody works by them along its own path.
- **Nobody leads and nobody follows blindly** (§1.8c). The checkpoint does not choose anybody. It records who was the fastest on the true path, so that there is no dispute later. The candidate can be dropped at any time; there is always a true path. This makes sections 2.5 and 9 above more exact: where they say "settles who goes ahead", it is speed on the true path that settles it.
- **The trail** (§1.8c, F-45). All who come to the line on the true path say so and fall in behind: one list, the same for everybody.
- **One true path, and who is in for which checkpoint** (§1.8, §1.8f, D42, D43, F-49). There is no network split: broken connections halt nobody and make no second network. There is one row of checkpoints. Validators are per checkpoint: whoever keeps to the margin and the rules is in, and may show itself again after a silence; whoever breaks them is dropped for this checkpoint, cannot come back into it, and can be in again with the next. Whoever was not there comes in, never those who were.
- **Beacons, baggage and the gap** (§1.0p, D38, F-45). The fastest is never unchecked and never slowed. Dropped baggage stays in the picture. The gap has a margin, for the fastest and for the slowest; whoever breaks it breaks the rules, is slashed and is dropped baggage. Nobody waits for a stalled node (owner, 2026-12-28).
- **Coming in side by side** (§1.8e, D39, F-46). A checkpoint holds nobody up. Strands already checked are laid on its rails; only what is missing is calculated, in parallel.
- **What is valid stands** (§1.8f, D40, F-47; the owner's answer to R-174). *"If the payment is valid and made on a lane it is sent and propagated."* Nothing that was shared is made anew, also when whoever entered it was not heard by all for a while: it is woven in as it is.
- **The path of an object** (§1.4, D7, D41, F-48, F-50; the owner in the evening). Everything is an object: payments, contracts, calls, work in the VM, things, votes. It is locked in a **lane.** A lane is an environment that governance has approved, a platform at an accepted version, that can be reproduced; all its validators store the object and can validate the work on it. A **home** is a validator's own copy of that environment. A user has none, and need not be a validator or run a node. The user unlocks the object by signing and gossips that to the lane; there it moves, and it can switch lanes. **No validator holds, locks or controls it.** What is shared with nobody was never transmitted; the user sees whether it is shared, with whom, and how many have it.
- **The gossip rule: how everything enters** (§1.4a, D44). Signed, to the lane, passed on first; one version, one use; whoever is ready enters it; one order for all. So nothing is spent twice and no call runs twice.
- **Side lanes** (§1.5, D45, F-51). A call goes the same way as a loan and private work: its objects go out into an execution lane and come back with the checkpoint.
- **The limbo lane** (§1.7b, D46, F-52). When governance takes a lane off, the validators hold its objects for governance, until their users sign them into an approved lane. They are there with the next checkpoint.
- **One global price** (§5.1, D35, F-10). No lane has a price of its own. It goes by the global one as it stood at the checkpoint it names.
- **The dilemma of the previews** (§1.0n, §1.0p): what each can look at is limited. Splices, a budget with rules for pruning, a share by lot and a margin settle it.
- **All algorithms are written down** ([35](35_ALGORITHMS.md)): what the rules come to when they are carried out, with every weight, and with what differs between the software TEE on testnet and hardware on devnet and mainnet.
- **Genesis is a document,** so there is neither a highest number of validators nor a least number on a platform.
- **Tests do not make the design.** Neither do their helpers.

- **Time and chance come along with the preview** (§1.8, §1.7a, D47, F-53; the owner, 2026-12-29). There is one time, the one the checkpoint names. Nothing is settled between nodes at the end: all move along the true path towards the checkpoint, and each shows on the way what its clock says and that its part of the next random value is ready. So both are seen and hardened before the checkpoint names them.
- **Whoever drops out stalls nobody** (§1.0p, §1.8f, D38; the owner, 2026-12-29). It is noted at once, like a cheat. The others work on what they can and do not care. Within the margin it comes in again; beyond it, not for this checkpoint. How long somebody is away is no question for anybody else.
- **Who signs, and when** (§1.0b, D14; asked by the owner, 2026-12-29). The user signs its object, once for each version. A validator signs its pieces and its beacons, one signature for thousands of payments, and at the checkpoint the state it comes in with. Never payment by payment, and nobody waits for a signature. The user's signature cannot move to a beacon or a checkpoint: it is what unlocks the object.

The register now runs to **D47 and F-53**; the review above speaks of D37 and F-44.

**Where the text above still says it the old way.** Sections 1 to 13 are kept word for word. In these places they repeat a wording of the model that the owner has set right since: 2.1 (*single writers, the homes*), 2.2 (D7, D13, D23, D32, D34), 2.3 (F-5, F-17, F-38), 2.4 (lending from the highest partition down; *one home has the word*), 2.6 (*65,536 partitions, one home each*), 4.2, 5.2 to 5.4, 5.7, 5.8, 9, 10 and 11. Where they speak of the *home* of an account or an object, read the lane in which it is locked, and no validator. The owner's own line in section 3 had it right all along: *"A home is a lane means they have the same environment."* How that was overlooked: CHECKLIST, Part F, TOP OFFENSE NO. 4.

## B. The three worst gaps of section 5.1

All three are closed in the program (`38d1257`): a node takes in no false lane, whoever confirms it; whoever follows calculates it itself; a lane that charges another price than its checkpoint had is refused. Crossing at the checkpoint (5.3) is built too, between lanes since 2026-12-29 (R-184; one test of it is open). ☐ Still open of them: sections (R-167), and apps that check the proof before the number.

## C. What was found that this review had not named

- **Tests called version 3 leaned on helpers of version 2.** 45 of 93 network tests waited until more than half had confirmed. The review counted the waiting tests rightly, but nobody had looked at what the others wait for.
- **After a split the parts came together by what more than half had followed** (`worth`, `go_on`), against section 9, second point. Gone since `838a061`. **What the model put in its place was drift again,** twice: first the path that got further won and lanes were made anew; then two rows of checkpoints were laid together, still chosen by length. There are no two rows (§1.8f). ☑ That shared strands stand is built (R-178), and since 2026-12-29 the one row, and who is in for which (R-181).
- **Every account and object hung on one validator.** The review took that for the design, and so did `29`. It was the model's. ☑ Gone from the program since 2026-12-29 (R-184).
- **What somebody did who was not heard by all.** Answered by the owner: what is valid stands (§1.8f). A small model says why it matters: of 77,705 payments made in smaller groups meanwhile, 57,279 would have cost another fee or not been possible any more if made anew; taken as they are, none.
- **Calculating every lane whole on every node costs the adding up of lanes** until there are sections (`29` §0.4).
- **Sections alone do not bring it back for plain payments** (measured 2026-12-29, `29` §2.0). Four fifths of the work on a payment is checking its user's signature, and that every home does. The number *77 times* in `29` §1.8b counted the calculating only. Which way is taken once more room is needed is for the owner (O-14); until then every home looks at every signature.
- **What is left to many who cheat together** (`29` §1.0a, written down 2026-12-29). More than half, together with a payer who signs one version twice, decide which of the two counts; they can go silent for it and come back. More than half, as long as they hold together, can keep the work of others out of the row; it stands all the same. More than a third can turn the chain's time ahead. All of it shows, and none of it makes something false true, takes what its owner has not signed, or undoes what was shared. By reasoning and by reading the program; no model has it yet (R-189).
- **Found with it in the program:** a validator's second confirmation for one height is counted like the first and not punished, although two things signed by one key that contradict each other are the proof (§1.0d). And who was there is told by whoever establishes the checkpoint alone, until the pictures of all are laid together (R-154, R-189).

## D. The work list of section 11, as it stands

| Step | State |
|---|---|
| 1. R-147 (1), R-158, R-162 | ☑ built. ☐ R-167 sections |
| 2. R-160, R-184 | ☑ built 2026-12-29: the path of an object, locked in a lane, the gossip rule, calls in execution lanes, the limbo lane, crossing between lanes. ☐ One test of crossings while others are silent fails |
| 3. R-147 (2), (3), R-169, R-161, R-148; with it R-172 (trail) | ◌ (2), R-169 without previews and R-172 built and committed (`838a061`); what was shared stands (R-178). ☑ 2026-12-29: one row of checkpoints and who is in for which (R-181), the last beacon stays (R-182; R-180 fell away). ☐ R-161, R-148 |
| 4. R-147 (4) to (7) | ◌ (4) built; ☐ punishments, showing how much has followed |
| 5. R-150, R-170, R-165, R-166 | ◌ 80%, no highest number of validators and no least number on a platform built; ☐ the rest |
| 6. R-149, R-151, R-154, R-157, R-152, R-156, R-153; with them R-173 (beacons, gap) and R-176 (side by side) | ☐ |
| 7. Baselines, first run, weights | ☐ (first numbers on one machine, 2026-12-29; they are no baselines) |

**R-177 is done:** 2,244 tests and 572 helpers were read. **The same was done once more** against the path of an object (R-184) and against §1.8f (R-181): documents ☑, tests and helpers by reading ☑, code ☑, run ◌ (the node's own tests once: 408 passed, 3 failed, one of them still open; the other crates not yet).

## E. The assessment of section 10

It stands. The design has become simpler and more of a piece: what is said about the candidate, the trail, the previews and the checkpoint is now one movement. That is a reason to build it, not a proof. Nothing has run between separate machines or on real chips, and nobody from outside has reviewed it. The first numbers of version 3 are from one machine and say nothing about a network of several (`29` §0.1); those of version 2 do not hold for it.

**Is version 3 sounder than version 2? Yes** (gone over on 2026-12-29 at the owner's wish). What was wrong in version 2 stands in a table in `29` §0.3, point by point, with whether it is gone. The three things the design rests on are the same as before (§1.0a). While it was being built, every fault that turned up lay in the program or in a sentence of the model, none in what the owner had settled. Where the program chose between two rows of checkpoints it needed one exception after another; with one row they fell away. What it costs: every node calculates everything, so for now more validators bring safety and no more payments.

## F. The owner's words of 2026-12-28 and 29, and where each stands

Shortened, spelling put right. Left the word, in the middle its place in `29`, right the algorithm in [`35`](35_ALGORITHMS.md) that carries it out.

| | The owner | `29` | `35` |
|---|---|---|---|
| 1 | The rules are the agreement. Governance sets them for their epochs; they are no agreement of a network, and nothing stalls for one | §1, §1.0l, §1.8b, §1.8d | A32 |
| 2 | What quorum, if there is no quorum? The proof decides, never a number | §1.0a, D13 | A9, A24 |
| 3 | The checkpoint chooses no leader. It records who came fastest on the true path, so that there is no dispute later | §1.8c | A18, A20 |
| 4 | The candidate can be dropped at any time; there is always a true path; the moment it proves a cheat, everybody goes on along its own | §1.8c | A19 |
| 5 | A checkpoint needs no agreement. It is made as it is reached, with the first signature, the proofs and the state of the previews | §1.8c | A20 |
| 6 | Everybody follows its own true path, by its own calculation | §1.0, §1.0a | A8, A9 |
| 7 | At the candidate line all who come on the true path declare with their preview and fall in line. A list, no blind following, no chaos | §1.8c (the trail) | A18 |
| 8 | Watching those in front as they get closer | §1.8c, §1.0p | A12, A19 |
| 9 | The rules for handling objects | §1.4, §1.4a, §1.5, §1.12 | A41, A1 to A3, A26, A27 |
| 10 | The pruning rule, our trees, and the right words for all of it | §1.0n, §1.0m | A14 |
| 11 | The dilemma: the resources for previews are limited, and each preview has its splices | §1.0n, §1.0p | A10, A14, A16 |
| 12 | Everybody checks pieces as they come in | §1.0c, §1.8b | A8, A12 |
| 13 | The full state of the previews; the previews are the rails | §1.0c, §1.8c, §1.0j | A11 to A13 |
| 14 | The fastest does not go unchecked. All are interwoven by the rules alongside the true path. Baggage: acknowledged, no burden | §1.0p | Part 0, A16 |
| 15 | Beacons: set by whoever goes ahead, captured by the others in their previews | §1.0p | A11, A12 |
| 16 | Slow, dropped or stalled slows nobody. It lies in the state of the previews with what it accomplished; others bring its picture along | §1.0p | A13, A16, A21 |
| 17 | The gap has a margin, for the fastest and for the slowest. Whoever breaks it breaks the rules, is slashed, and is dropped baggage | §1.0p, D38 | A16, A34 |
| 18 | The design is not changed around stalled nodes, and nobody waits for them | §1.0p, §1.8f | A17, A23 |
| 19 | Rules define, constrain and interweave; the constraints tighten towards the checkpoint | §1.0k, §1.0p, §1.8e | Part 0, A13, A22 |
| 20 | Whoever is first is known: a leader, but not one to be followed blindly, ahead because it has the records | §1.8e | A20 |
| 21 | A checkpoint holds nobody up. All come in side by side, like poles along a track, with strands they have checked on their way | §1.8e, D39 | A21 |
| 22 | The parallel in the parallel, as they all come in | §1.8e | Part 0, A21 |
| 23 | A valid payment made on a lane is sent and propagated to all in its lane | §1.8f, D40 | A6, A26 |
| 24 | A home is a validator's environment, replicated and shared with all in the lane. The lane locks a payment, not the home. Shared with nobody was never transmitted. The sender sees with whom (said more exactly in 37 to 41) | §1.4, §1.10, D41 | A6, A29 |
| 25 | No rollback, no side chain | §1.11, §1.8f, F-1 | A2, A23 |
| 26 | There is no network split. It ignores that, because it knows its true path | §1.8f, D42 | A23 |
| 27 | Two against two: each goes by its true path, its own calculation and those who keep to the rules | §1.8f | A9, A23 |
| 28 | Validators are per checkpoint. Dropped, one cannot come back during that checkpoint; whoever keeps to the rules can rejoin with the next | §1.8, §1.8f, D43 | A23 |
| 29 | They can show themselves again as long as they stay within the margin or the rules | §1.8f | A23, A24 |
| 30 | Global prices, not prices for each lane | §5.1, D35 | A5 |
| 31 | Lanes are approved environments that can be replicated, with versions that can be upgraded and can stop being valid | §1.7b | A7, A32 |
| 32 | Genesis is a document | §1.0h | A30 |
| 33 | The weights come from the baselines | §1.0n, §1.17 step 4 | A40, Part 9 |
| 34 | The software TEE for testnet, real hardware for devnet and mainnet | §3.6 | Part 10 |
| 35 | Capture all algorithms, because all the rules shape them | all | 35, whole |
| 36 | Tests do not make the design. Documents, then all tests by reading, then the code, then the run | CHECKLIST, Part F; [master prompt](../MASTER_PROMPT.md) | – |
| 37 | Who holds a payment? Lanes. A home is for validators; whoever transacts need not be a node or a validator. It is locked in a lane, and it has to be unlocked: they gossip to that lane first to move it | §1.4, D7, F-50 | A1, A26 |
| 38 | A user unlocks on a lane and gossips; it moves there. There is no validator's home on the lane that locks it or controls it. They can switch lanes | §1.4, F-50 | A1, A31, A41 |
| 39 | "When I say home, I meant the lane they are locked in" | §1.5, F-38 | A26, A50 |
| 40 | Look at everything as the path of an object: payments, VMs, execution. All of it is object based | §1.4 | Part 5, all of it |
| 41 | Lanes are set by governance: accepted environments that can be replicated, each a platform accepted by version. Homes are the validators' homes. Each lane stores a locked object, because these environments can validate the work | §1.0b, §1.4, §1.7b | A7, A32 |
| 42 | A side lane can be established for private work or for loans. The same for a call, and for how it handles objects: it goes to the execution lane | §1.3a, §1.5, D45, F-51 | A2, A27, A28, A50 |
| 43 | No double spending and no double calls: rules for how everything enters, the gossip rule, the signing of calls and of objects, and how that propagates. A payment is an object | §1.4a, D44 | A1, A49 |
| 44 | A lane is removed while objects are locked in it: the validators hold them in a limbo lane for governance. Their users sign, and they come back in the next checkpoint | §1.7b, D46, F-52 | A51 |
| 45 | This is all version 3. No going back to old papers, and no stale design as the reason for a correction | [master prompt](../MASTER_PROMPT.md); CHECKLIST, Part F, 107 | – |
| 46 | (2026-12-29) There is no network split. The one checkpoint, or the true time, goes along with the preview state, as they all move towards the checkpoint. If time or randomness give issues: we have a true path. The preview state can help harden both | §1.8, §1.7a, §1.0c, D47, F-53 | A11, A25, A33 |
| 47 | (2026-12-29) Somebody dropping its connection does not stall anyone. It is reported at once, instantly, like cheaters. Somebody going in and out can do some; it is not stalling, no one cares, they work on what they can | §1.0p, §1.8f, D38 | A16, A23 |
| 48 | (2026-12-29) Dropping and rejoining does not stall either, as long as they are within the margin established by rule. If not, they do not come back in, and it is reported just like cheaters | §1.8f, D43 | A16, A23, A24 |
| 49 | (2026-12-29) With the live preview and beacons: should they sign per payment, or with the beacon, or at the checkpoint, with the state everyone has and comes in with, aligned with the rules? *Answer from the rules:* validators with the beacon and at the checkpoint, never per payment; the user its object | §1.0b, D14 | A1, A11, A21 |
| 50 | (2026-12-29) Version 2 is stale. It is not run and not tested against any more; this is version 3 | §0.3 | – |
| 51 | (2026-12-29) We already have the rules for payments and objects that change lanes. *So it is:* the design is settled there; what is open is a fault in the program or in its test | §1.5, §1.17 | A22, A26 |
