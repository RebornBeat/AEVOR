# 29 — Canonical Design Record

**This is the one design document.** It says what AEVOR is meant to be. Code that differs from it is a task in
[`CHECKLIST.md`](CHECKLIST.md), not a new design; a measurement or finding can change this document, a shortcut in
the code cannot. It wins over the whitepaper, the README, the guides and the older review documents.

**Final review, 2026-12-23.** After every crate and document had been read, the decisions known then (F-1 to F-14) were weighed together; F-14 was restated and F-15 to F-19 were added since, with the owner; F-20 follows from F-19; F-21 to F-39 are the owner's of the same day; F-40 is withdrawn. F-41 to F-44 are the owner's of 2026-12-27, F-45 to F-49 those of 2026-12-28. The result is in this text. The eleven questions that remained were answered the same day (§9.1).
§9 lists each decision with what was rejected. What is built and what is not: §0.1; the order of work: `CHECKLIST.md` §0.0. **How each rule is carried out, step by step, with its numbers and with what differs between testnet and hardware: [35 — The algorithms](35_ALGORITHMS.md).** It follows from this record; where the two differ, this record wins.

**Read again from beginning to end on 2026-12-26** and compared with the running code, AevorVM and the execution included. What still described the time of the vote, or used figures from before, is corrected in place. **Read through again at the end of that day,** for places where earlier insights contradicted later ones (a cheater's seat; what a checkpoint gathers). **Before that read once more against §1.0,** the path as the owner described it; what contradicted it is corrected too.

**And once more on the evening of 2026-12-28,** against everything the owner had said that day: there is no network split, one true path, who is in is settled checkpoint by checkpoint, one global price. What still spoke of "two parts", or said "today" of something built since, is put right in place. Each of the owner's words of that day, and where it stands: [Eternal Review](ETERNAL_REVIEW.md), addition, part F.

**And on 2026-12-29,** after the path of an object and the one row of checkpoints had been built, with the first numbers of version 3 and everything the building had shown (documents only, at the owner's word). New in it: whether the design still holds and what that rests on (§1.0a), who signs what, and when (§1.0b), the dilemmas of blockchains and where AEVOR leaves that road (§1.16), what limits the speed (§2.0), and what was wrong in version 2 (§0.3).

**Locked in (owner, 2026-12-26, and again with everything of 2026-12-27 to 29):** everything has been gone over; this is the design, F-1 to F-53. From here on it is built, not redesigned. It changes only with new evidence and the owner's word, and what is marked ☐ is work to be done. Two questions are still open, both for later: keys of the state out of memory (O-12) and private balances that are safe against quantum computers (O-13). A third one, O-14, is settled as it stands; the owner decides whether it is to stay so once one lane has to carry more than one machine can check.

Order of authority: the owner's word, the [Eternal Review](ETERNAL_REVIEW.md) with its addition, this document, `CHECKLIST.md` (what is built), everything else.

---

## 0. What AEVOR is

> **AEVOR**
> A blockchain secured by hardware. The processor proves the result, and makes it fast.
> Proof of Uncorruption · Dual-DAG parallel execution + Execution DAG · Mixed Privacy · One chain, many languages

**Canonical (owner, 2026-12-25): this is what AEVOR was from its conception.** Whatever contradicts it is drift.

**AEVOR is secured by hardware.** A validator does its work once, inside a TEE. The hardware signs which code ran, on which state, with which result. Everybody else checks that proof and does not repeat the work, except on the branches it follows, which it calculates along (§1.0). That is Proof of Uncorruption.

1. **Same state, same code, same result.** Validators run the same accepted software in sealed environments, so that they can check each other. Within one TEE type the measurements are equal; between types only the results have to be (§3.6).
2. **The hardware proves and accelerates.** It makes a result trustworthy, and it sets the speed: whoever has the stronger machine does more and earns more (§2.6). Nothing in the consensus may take that away.
3. **Nobody leads and nobody waits.** Validators work side by side, the fastest as fast as it can. The others follow by checking, and confirmations add up afterwards (§1.0, §1.8).
4. **Stake punishes whoever is proven wrong.** It does not decide what is true and never blocks.
5. **The honest path has nothing to fear.** False paths, and all who follow them, do not reach it (§1.0d). Users decide when they trust a result (§1.0).
6. **Like Proof of Work, but light.** Hardware proves work there too, but on puzzles. Here the proven work is the useful work itself, and checking it is cheap.

| | What makes a result trustworthy | What hardware is for |
|---|---|---|
| Proof of Work (Bitcoin) | Computing effort that would have to be repeated | Solving puzzles |
| Proof of Stake (Ethereum, Sui) | Validators with enough stake agree | Running the software |
| **Proof of Uncorruption** | **A proof signed by hardware, which anyone can check** | **Proving the result, and speed** |

**What it rests on, and what has not been tried yet, always to be said with it:** the check is mathematics, but it rests on the maker of the chip and on the accepted code. The software TEE proves nothing against the operator of its machine. No strand has run on real TEE hardware. The whole design has run between nodes
inside one program, not yet between machines. That more hardware makes it faster has been measured on one laptop only (§0.1). It will be measured live, against Sui and others. Never write that AEVOR is faster or better than another network before it was compared with it.

**How it was lost and found again:** `CHECKLIST` Part F. In July 2026 all validators were made to start from the same state and so to wait for each other; in December a vote on every height was added to repair that. The proofs stayed; the waiting hid what they are for.

### 0.1 State on 2026-12-29

| Part of the headline | In the running node | Missing |
|---|---|---|
| **Secured by hardware: Proof of Uncorruption** | Every piece of a strand carries evidence; validators in the same approved environment check it; nobody votes on a result (§1.5 to §1.8) | A run on real TEE hardware; the split for SGX, TrustZone and Keystone (§1.6) |
| **The processor makes it fast** | All cores check signatures, run programs, make payments of different senders, check strands and merge each of them. Strands of different validators add up; no fixed waits, and at checkpoints the fastest waits for nobody | More work for the faster machine (§2.6); accelerators; the serial rest of making a piece |
| **Dual-DAG** | Micro-DAG in every piece, execution lanes for calls, Macro-DAG between strands: each names what it has taken in of the others (§1.3a) | Staking and deployments in the Micro-DAG |
| **Everything is an object, locked in a lane** (§1.4 to §1.7b) | Since 2026-12-29: its user unlocks it by signing, any home of the lane enters it, one version one use, one order for all, crossing between lanes, switching lanes, execution lanes, the limbo lane (R-184) | The random value (R-142; a fingerprint stands in for it); private lanes (P-19) |
| **Execution DAG** | Calls between contracts, signed with the result (§1.3a) | — |
| **Mixed Privacy** | Levels exist as a property of objects; anything above Public is refused, so nothing private becomes public by mistake | The mechanisms (§6, step 8b) |
| **One chain, many languages** | One bytecode, AevorVM (§1.14), and the common layer `aevor-ir` | Every language: L-1 to L-6. No compiler reaches the VM yet |
| **The honest path** (§1.0 to §1.0d, §1.8a to §1.8d) | Strands go ahead freely; time of its own; two pieces for one number are slashed at once. Since 2026-12-28: the proof decides (R-147, 1), whole pieces are calculated along (R-158), crossing at the checkpoint (R-160), the candidate line and its trail (R-169, R-172), the sender sees with whom its payment is shared (R-179), votes with 80% (R-170). Since 2026-12-29: one row of checkpoints, and who is in for which (R-181); the last beacon of whoever dropped out stays (R-182) | Sections (R-167), and with them coming in side by side by sections (R-176); beacons as others see them, the gap and its margin (R-173); signing on a path of its own (R-148); previews (R-149); validators in at the same checkpoint (R-150); numbers that hold for an epoch (R-167) |
| **Economy** (§5.1) | One global price for the whole network, by the second; a piece goes by it as it stood at the checkpoint it names; subnets with their own | Room that grows with the validators, measured gas (R-165); a share for those who calculate along (R-166) |
| **Neighbourhoods and one tree** (§1.0e to §1.0i) | One state tree over all objects; every validator sends to all others itself | Passing on through neighbours (R-151); signing off branches (R-152); a beginning between separate machines (R-153) |

**Which tests stand behind it:** the node's own tests, last run whole on 2026-12-29 (before R-182): 408 passed, 3 failed, 44 are left out because they wait for something or measure. One of the three was a fault of the test, one led to R-182, one is open (what crosses between lanes while others are silent, CHECKLIST R-184). **The other crates have not been run since the program was changed.**

**Measured: the first numbers of version 3** (2026-12-29, commit `cdfbca9`; one machine with 2 cores at 2.1 GHz, software TEE; [ledger](BENCHMARK_LEDGER.md); say what each number is about, and multiply none):

| | |
|---|---|
| One **validator** makes its strand | 29,136 payments a second with the check of the users' signatures, 230,726 without |
| One **node** calculates along what others bring, all of it, signatures included | 26,745 a second from one home, 21,596 from 32 homes together |
| Where that time goes | Four fifths into checking the signatures of users: 28 of 35 microseconds (§2.0) |
| A second core | 1.9 times as much |
| A **network** of four on this one machine, until everybody has calculated everything | 8,244 a second; four programs share two cores |
| Every node has calculated a payment | 34 ms after it was signed, when a message takes 30 |
| The same with one of the four gone | 32 ms: **whoever drops out stalls nobody** |

What versions 1 and 2 had: §0.3. These numbers do not hold for version 3.

A validator and the state of the chain are two things (§1.3a). Whoever mixes them concludes that more validators make AEVOR slower. What is true is this: as long as every node calculates everything, more validators bring no more payments either (§2.0).

### 0.2 AEVOR on one page
**What it really is, after everything has been gone over (2026-12-26 and 27).**

> **AEVOR is an open network of equal sealed environments, its lanes. Everything in it is an object, locked in a lane and moved only by the signature of whoever it belongs to. Each validator calculates at home what has come to it, by the same rules, as fast as it can, and beside that follows others, near and far. The hardware proves a result at once, whoever follows it calculates it along, and everybody sees in real time that the others are honest. The first on the true path establishes a checkpoint; the others come after, watching it, and their confirmations add up. Nobody rules, nobody waits, nothing is ever declared finished, and what is true stays.**

| Layer | What it is | § |
|---|---|---|
| **Environment** | Governance approves environments and rules. In them the same goes in and the same comes out | 1.0b, 3 |
| **Home** | A validator's own copy of that environment. It shares what it has done with the lane. A user has none and needs none | 1.4 |
| **Object** | Everything is one: money, a contract, a thing, a vote. It is locked in one lane, in one version. Its user unlocks it by signing, and gossips that to the lane. No validator holds or controls it | 1.4 |
| **How everything enters** | The gossip rule: signed, to the lane, passed on first; one version, one use; whoever is ready; one order for all | 1.4a |
| **Lane** | An approved environment: a platform at an accepted version, that anybody can reproduce. All its validators store what is locked in it. **The lane locks, and no home does** | 1.0b, 1.4, 1.7b |
| **Strand** | What a home has calculated, signed piece by piece. Each piece names the one before and what the home had taken in of others | 1.3, 1.3a |
| **Crossing** | From lane to lane: declared, locked, looked at, arrived at the checkpoint. One way for everything | 1.5 |
| **Side lanes** | A call, a loan, private work: each takes its objects along into a lane of its own and brings them back with the checkpoint. The objects of a lane that is taken off lie in the limbo lane until their users fetch them | 1.5, 1.7b |
| **Dual-DAG and Execution DAG** | What touches the same goes one after the other into one execution lane, everything else runs side by side (Micro-DAG); strands name what they have taken in, and that gives the order (Macro-DAG); which contract called which, signed with the result (Execution DAG) | 1.3a |
| **Preview** | Everybody shows where it is while it works | 1.0c |
| **Neighbourhood** | Near by nature; the ripple; patch what differs | 1.0f |
| **Bookmarks and sections** | A preview marks a place; from there anybody can calculate a section, many at once, live beside its own work. Some are always drawn for it | 1.0c, 1.8b |
| **Attention** | Limited; goes to whoever is aligned, proven and keeps my pace, and always a share by lot | 1.0n |
| **Candidate line, trail** | A line shortly before a checkpoint shows who is the fastest on the true path. The others fall in behind, one list for all, and watch it like hawks. Nobody is chosen, nobody leads, nobody follows | 1.8c |
| **Beacons, baggage, gap** | The fastest is never unchecked, and those behind never slow it. Whoever drops out stays in the picture | 1.0p |
| **Tree** | Strands are branches; everybody signs off as it goes | 1.0g |
| **Checkpoint** | Established by the first on the true path; one for each height, one row of them. Locks in the picture of all branches and previews, to look from and to start from. Confirmations add up afterwards | 1.0g, 1.8c |
| **Signatures** | Its user signs an object once for each version; each home checks that once, when it comes in. A home signs its pieces and beacons, one signature for thousands of payments, and at the checkpoint the state it comes in with. Nobody signs payment by payment for others, and nobody waits for a signature | 1.0b |
| **Strands and rails** | All come in at a checkpoint side by side. Each lays the strands it has checked on its way on the rails; only what is missing is calculated, in parallel | 1.8e |
| **In, checkpoint by checkpoint** | There is no network split. Whoever keeps to the margin and the rules is in, and may show itself again after a silence. Whoever does not is dropped for this checkpoint and can be in again with the next. Whoever drops out is noted at once and stalls nobody | 1.8f, 1.0p |
| **Flags** | Whoever sees something wrong warns all, and is heard | 1.0j |
| **Ball of vines** | With every checkpoint all lies tighter; the false is not woven in | 1.0k |
| **Harmony** | For each pair that would pull apart, a rule that holds it; everybody looks forward, and the picture grows with everyone who comes | 1.0o |
| **Governance and rules** | Votes are objects on the same path, 80% for now. Whoever does not keep to the rules is not on the lane | 1.0l, 1.8d |
| **Epoch** | The ground: what governance settles holds for a whole epoch. Limits no strand and no validator | 1.8a, 1.8b |
| **Genesis** | A document. Whoever releases it launches the network | 1.0h |
| **Privacy** | Belongs to the object, in five levels; costly private work goes beside the public path and comes back signed | 6 |
| **Price** | One global price for a whole network, by how full it is; subnets their own | 5.1 |
| **Languages** | Many, down to one bytecode, run by AevorVM | 1.14 |
| **Proof** | Decides what is true. Never the number, never the order, never the nearness | 1.0a |
| **Stake** | Lost at once by whoever is proven wrong. It decides nothing else about truth | 1.0d |
| **User** | Decides when the trust is enough | 1.10 |

**In one line:** *validity by proof, order by ownership, convergence by gossip, confidence by accumulation.*

The exact definition, what it promises, and all terms: §1.0m. What the rules settle, what is still to be built, and what really lies outside the design: §1.15.

### 0.3 The versions, so that they can be compared
**Named by the owner, 2026-12-26.** Nobody goes back to an earlier one. They are kept as points to compare with.

| | What it is | Commit (tag) | State |
|---|---|---|---|
| **Version 1** | Independent strands without a vote, with a fixed pause of one second between checkpoints | `d495ec0` (`aevor-v1`) | Was built; measured |
| **Version 2** | The same without the fixed pause, each with its own share, keys always in the state root | `a6b2ad0` (`aevor-v2`) | Was the program until 2026-12-28. Measured at `22cbb01`, before its last changes. **Stale; it is not run any more** (owner, 2026-12-29) |
| **Version 3** | The design of this record | tag `aevor-v3-design` marks it at F-39; locked in at F-44 on 2026-12-27 | Design, and the tests that demand it (§1.19). **The program is on its way there:** steps 1 to 3 of §1.17 are built but for sections, previews and signing on a path of its own: the proof and the candidate line since 2026-12-28 (`838a061`), the path of an object and the one row of checkpoints since 2026-12-29 (`65f8c54`, `cdfbca9`, `0c2fc87`). The rest is not built |

(The time before, when every height was voted on, has no number: it was never the design, and the owner wants no comparison with it.)

**Version 1 and version 2, measured** (one laptop, all validators in one program, a message takes 30 ms, `BENCHMARK_LEDGER.md`). Time until more than half have followed a payment and it is on the disk everywhere:

| | Version 1 | Version 2 |
|---|---|---|
| 4 validators | 1.99 s | 0.22 s |
| 4, one of them gone | 2.01 s | 0.17 s |
| 4, with 2,000 other payments a second | 3.6 s | 1.7 to 2.4 s |
| 8 | 2.1 s | 0.55 s |
| 16, on four processor threads | 3.9 s | 5.4 s |

That is not the length of a checkpoint: with four validators and nothing else to do, version 2 made 7.6 of them a second.

**What else was measured with version 2** (one laptop with 2 cores; stood in §0.1 until 2026-12-29):

| | |
|---|---|
| One validator makes, signatures included | 32,000 payments or 24,000 programs a second |
| More cores, for the signatures and programs of a piece | 1.9 times with two threads, 2.2 times with four, on 2 cores |
| Checking a piece's proof instead of running it again | Half a millisecond against 45 to 1,300 |
| One node's own copy of the state takes in, **by the proof alone** | 132,000 to 155,000 payments a second, in one strand or in 32. A node of version 3 does not go by the proof alone |
| More than half have followed a payment (once called "final") | After 0.2 seconds with four validators, 0.55 with eight, 5.4 with sixteen, all on this one laptop, a message taking 30 ms |

**Version 2 and version 3, by design:**

| | Version 2 (stale) | Version 3 (the design) |
|---|---|---|
| What makes a piece count | The report of the hardware, looked at by drawn checkers; or more than half have confirmed | The proof at once; whoever follows calculates it along; never the number |
| A false piece that more than half confirm | Is taken in | Is not |
| Who may change something | The one validator that an account is assigned to | Whoever it belongs to, by signing. Any validator of the lane in which it is locked carries it out |
| Who checks the signatures of users | The validator that enters it. The others believe the report | Every home that gets it, once, when it comes in |
| From lane to lane | As soon as one names the other | At the checkpoint, once calculated along; locked until then |
| Whose turn a checkpoint is | Drawn; the next waits for more than half | Nobody's; the first on the true path, known since the candidate line (§1.8c) |
| Seeing what others do | Only finished pieces | Previews, bookmarks, sections |
| Who sends to whom | Everybody to everybody, up to some 65 | Neighbourhoods and a drawn share, no highest number |
| Signing off | Whole checkpoints | Branches, each from its own position |
| New validators | From the next epoch on | At the same checkpoint |
| A cheat | Slashed for two pieces with one number | Also for a false result |
| "Final" | Two checkpoints in a row | Does not exist |

**What was wrong in version 2, and is it gone?** (Asked by the owner, 2026-12-29.) ☑ in the program · ☐ designed.

| In version 2 | In version 3 | |
|---|---|---|
| **A false piece was taken in** as soon as more than half had confirmed it | Never, however many stand by it. Each goes by its own calculation (§1.0a) | ☑ |
| **A forged report was enough.** The others looked at the chip's report and calculated nothing | Whoever follows calculates it itself, the users' signatures included. So a stolen key is a matter of that validator (§1.15) | ☑ whole pieces ☐ sections |
| **One validator held every account.** It could refuse a payment, hold it back or put it first, and if it fell silent, its accounts stood still | An object is locked in a lane. Its user alone unlocks it, any home there enters it, and if one does not, the next one does after a margin (§1.4, §1.4a) | ☑ |
| **A node stopped and built its state anew** when more than half had something else | It keeps to its own path and goes on (§1.0a) | ☑ |
| **The fastest waited:** for its drawn turn, for more than half, for patience to run out | It goes ahead. Shortly before the checkpoint everybody sees who it is (§1.8c) | ☑ ☐ previews |
| **"Final"** after two checkpoints in a row | There is no such moment. True by proof at once, tighter with every checkpoint (§1.0e) | ☑ |
| **When some had not heard the others,** one of two rows won, by followers or by length, and valid payments were made anew with another fee | One row. Whoever was not there comes in, never those who were, and what is valid stands as it is (§1.8f) | ☑ |
| **A lane could charge twice the price** | One global price, as it stood at the checkpoint the piece names. Another one is refused (§5.1) | ☑ |
| **Limits by number:** 256 open pieces, a highest number of validators, a least number on a platform | None. The rules do it (§1.0l) | ☑ |
| **A newcomer waits** for the next epoch | In with the checkpoint that takes it in (§1.8a) | ☐ R-150 |
| **Everybody sends to everybody,** up to some 65 validators | Neighbourhoods and a drawn share (§1.0f) | ☐ R-151 |
| **A cheat shows only in the finished piece,** and a false result costs nothing | It shows in the preview while it cheats, and costs 10% (§1.0c, §1.0d) | ☐ R-149, R-147 (5) |
| **The maker can choose its random value** | Nobody chooses it and nobody knows it beforehand (§1.7a) | ☐ R-142 |

**What it costs, said openly.** Every node calculates everything now. On the same machine four validators had all of 20,000 payments at 46,831 a second in version 2, because three of them only looked at a report, and at 8,244 in version 3, because all four check and calculate. One validator alone makes as many as before. (The two numbers are here because the owner asked for them; version 2 is not run again.) Sections are to bring back a part of it. How large that part is hangs on who checks the signatures: §2.0.

**What to expect.** Version 3 is *more secure* and should hold with many more validators. It is **not faster in everything:** calculating along is work that version 2 did not do, and what comes from another lane can be used one checkpoint later. Where it should win is with many validators, with slow or silent ones, and at checkpoints. Whether it does, only a run between machines shows.

### 0.4 What is finalized, and what it is worth (2026-12-29)
**All insights in one place.** ☑ in the committed program · ☐ design only.

| | The insight | Whose, when | § | State |
|---|---|---|---|---|
| 1 | **The proof decides,** never a number. One true path: same state, same code, same result | owner, 12-26 | 1.0, 1.0a | ☑ built, tested |
| 2 | **The rules are the agreement.** Governance settles them, they hold for an epoch, everybody works by them. Nothing else is agreed on, voted on or waited for | owner, 12-28 | 1, 1.0l | ☑ 80%; ☐ epochs |
| 3 | **Whoever follows calculates it itself.** So a stolen key or a forged report is a matter of that validator, not of the chain | owner, 12-26 | 1.0, 1.15 | ☑ whole pieces; ☐ sections |
| 4 | **Everything is an object, locked in a lane.** Its user unlocks it by signing and gossips that to the lane; there it moves, and it can switch lanes. No validator holds, locks or controls it. (This said *one home for each thing*: the model's, wrong) | owner, 12-28 | 1.4 | ☑ built, tested (R-184) |
| 5 | **From lane to lane everything crosses at the checkpoint:** declared, on its way, arrived, came back. An object is in one lane at any time | owner, 12-26 | 1.5, 1.17 | ☑ built between lanes; ☐ one test, of crossings while others are silent, fails, cause not known yet (R-184) |
| 6 | **Previews and bookmarks:** everybody sees the honest state of the others while they work; a cheat shows while it cheats | owner, 12-26 | 1.0c | ☐ |
| 7 | **The candidate line.** The checkpoint chooses nobody: it records who was the fastest on the true path. The candidate is dropped the moment it proves false | owner, 12-27, 12-28 | 1.8c | ☑ built, tested; ☐ previews with it |
| 8 | **The trail.** All who come on the true path fall in behind and say so: one list for all, no chaos at the line, the next is there already | owner, 12-28 | 1.8c | ☑ built, tested |
| 9 | **Coming in side by side.** A checkpoint holds nobody up. Each lays the strands it has checked on its way on the rails; only what is missing is calculated, in parallel | owner, 12-28 | 1.8e | ☑ whole pieces, in any order; ☐ by sections |
| 10 | **Beacons, baggage and the gap.** The fastest is never unchecked and never slowed. Whoever drops out slows nobody and stays in the picture. The gap has a margin for the fastest and for the slowest; whoever breaks it is slashed and dropped baggage | owner, 12-28 | 1.0p | ☑ the last beacon of whoever dropped out stays (R-182); ☐ the rest |
| 11 | **Attention is limited** and pruned by rules, always with a drawn share; so popularity is no attack | owner, 12-26 | 1.0n | ☐ |
| 12 | **The ball of vines.** Every checkpoint takes in the picture and tightens what is there. There is no "final" | owner, 12-26 | 1.0e, 1.0k | ☐ as a whole |
| 13 | **One true path, and no network split.** One checkpoint for each height, by the fastest on that path. Broken connections halt nobody. Whoever was not there comes in, never those who were. Who is in is settled checkpoint by checkpoint: within the margin and the rules everybody may show itself again; whoever breaks them is out for this one and can be in again with the next | owner, 12-28 | 1.8f | ☑ built, tested (R-181); ☐ more than half gone for 14 epochs (§1.8, rule 6) |
| 14 | **What is valid and shared stands.** The lane locks a payment, and no home does: once somebody else in the lane has it, it is transmitted, and it is never made anew. What a home shared with nobody was never transmitted. The sender sees which it is | owner, 12-28 | 1.4, 1.8f | ☑ |
| 15 | **Cheats are ignored, not blocked,** and slashed at once, on proof. A fault in the code is no cheat | owner, 12-26 | 1.0d, 1.0j, 1.18 | ☑ the telling apart; ☐ slashing for a false result |
| 16 | **Checkpoints weave, epochs ground.** Validators are registered once; an epoch measures and never limits | owner, 12-26, 12-27 | 1.8a, 1.8b | ☐ |
| 17 | **Weights come from baselines and running,** and governance keeps them up | owner, 12-26 | 1.0n | ☐ |
| 18 | **One global price.** No lane has a price of its own. A piece goes by the global one as it stood at the checkpoint it names | owner, 12-27, 12-28 | 5.1 | ☑ ☐ room that grows with the validators |
| 19 | **Environments have versions.** Governance approves them, they can be upgraded, and one can stop being valid | owner, 12-27 | 1.7b | ☑ |
| 20 | **Tests do not make the design.** A test is of a version only if its helpers and what it waits for are | owner, 12-28 | CHECKLIST F | ☑ all gone over by reading (R-177, R-181, R-184); ☐ the measurement of programs that write names no version (R-187) |
| 21 | **The gossip rule: how everything enters.** Signed, to the lane, passed on first; one version, one use; whoever is ready; one order for all. So nothing is spent twice and no call runs twice | owner, 12-28 | 1.4a | ☑ built, tested (R-184); ☐ the random value (R-142), a fingerprint stands in for it |
| 22 | **Side lanes.** A call goes the same way as a loan and private work: its objects go out into a lane of their own and come back with the checkpoint | owner, 12-26, 12-28 | 1.5, 6.2a | ☑ calls, with what they need from other lanes (R-184); ☐ private work (P-19) |
| 23 | **The limbo lane.** When governance takes a lane off, the validators hold its objects for governance until their users sign them into an approved lane | owner, 12-28 | 1.7b | ☑ built, tested (R-184) |
| 24 | **Whoever drops out stalls nobody.** It is noted at once, like a cheat. The others work on what they can. It comes in again within the margin; beyond it, not for this checkpoint | owner, 12-28, 12-29 | 1.8f, 1.0p | ☑ nobody waits, measured: with one of four gone a payment is known to all others after 32 ms instead of 34 (§0.1); ☐ noted at once: today after 10 seconds, with flags right away (R-154); ☐ the margin of the gap (R-173) |
| 25 | **One time, and chance that nobody chooses,** both hardened on the way to the checkpoint by the previews | owner, 12-29 | 1.8, 1.7a | ☑ the one time; ☐ hardened by previews (R-149), chance (R-142) |
| 26 | **Who signs, and when.** The user signs its object, once for each version. Validators sign with the piece and the beacon, and at the checkpoint the state they come in with. Never payment by payment, and nobody waits for a signature | owner, 12-26, 12-29 | 1.0b | ☑ pieces, checkpoints; ☐ beacons as others see them (R-149, R-173), signing on a path of its own (R-148) |
| 27 | **What limits the speed now is the check of the users' signatures:** four fifths of the work on a plain payment. Not the order, not the proof, not the checkpoints | measured, 12-29 | 2.0 | ☐ the way on is for the owner, O-14 |

**Is it a breakthrough? What can be said today.** *Sound* by reasoning, under the three assumptions of §1.0a: everybody goes by the proof, the hardware keeps its key, the accepted code is right. *Tried* with small models, and for what is built with tests inside one program. *New,* as far as we have found, in the combination: proof by hardware instead of agreement, objects that are locked in lanes and moved by their users alone, previews as rails, the candidate line and its trail, coming in side by side, trust that only tightens (§1.0i, §1.16; not searched exhaustively). *Not shown:* that it holds between separate machines, on real chips, against many who cheat together (§1.0a), or before reviewers from outside. **So: a design that holds together and has not been refuted, not yet a proven breakthrough.** That it holds together shows in small things too: when the program was made to choose between two rows of checkpoints, it needed one exception after another. The design has one true path and needs none of them (§1.8f). Since 2026-12-29 the program does it that way, and the exceptions are gone. The way there is in §1.15: baselines, a first run, real chips, an outside review.

**How many payments a second?** The first numbers of version 3 (2026-12-29; one machine with 2 cores at 2.1 GHz, software TEE; [ledger](BENCHMARK_LEDGER.md)):

| | Version 3, measured | What it means |
|---|---|---|
| One validator makes its strand | **29,136 a second,** signatures included; 230,726 without | The same work as in version 2 |
| One node calculates along what others bring | **21,596 to 26,745 a second, and that is for all strands together** | Every node calculates everything, as built today. So more validators bring no more payments for now. This is the price of the safety won in step 1, and it is known |
| Many validators | Four on this one machine: 8,244 a second, two cores for all four | Nothing about four machines. What brings more: §2.0 |
| A payment within one lane | Every node of four has calculated it after 34 ms, when a message takes 30 | There as soon as the lane has it, as designed |
| The same, with one of the four gone | After 32 ms | Whoever drops out stalls nobody |
| With 2,000 other payments a second | After 93 to 135 ms | Four programs share two cores |
| A payment to another lane | ☐ Not measured | With the next checkpoint |

**Nobody may multiply these numbers by validators,** nor set them beside numbers of other chains, which were measured on other machines and count other things. The baselines come once steps 3 to 6 are built (§1.17, step 4).

---

## 1. Consensus and state

> **The rules are the agreement (owner, 2026-12-28).** Nothing is agreed on in the network, by voting, by confirming or by waiting. Governance settles the rules, and they hold for their epoch (§1.0l, §1.8b, §1.8d). Everybody works by them, each along its own path, and so all arrive at the same. Nothing that waits for others to agree belongs into the path. Where a text or a test still asks for it, it is a remainder of version 2.

### 1.0 The path: the fastest goes ahead, the others follow by checking
**Canonical (owner, 2026-12-26).** This is how the network moves. The sections below say how each part is done; where they differ from this, this holds.

1. **Nobody is interfered with.** The fastest validator goes as fast as it can. The network never slows it, never makes it wait for a slower one, and never makes everybody keep step.
2. **Slow validators hold up nobody.** They work their way up to the checkpoint at their own pace. Once there, they go on with what follows. Slow is not absent: whoever still shows itself keeps its place, and being slow is never punished.
3. **The fastest is still checked.** Being first proves nothing. The others come after it in the order of their speed. Each follows its own path, by its own calculation, and all of them have to match. They all move the same way, because they all verify the same thing. **"Its own calculation" is meant literally** (owner, 2026-12-26): whoever follows a branch takes in the same and calculates it itself. Nobody has to follow all branches (§1.0g, §1.0n), so not everybody repeats everything. For the branches one does not follow, one checks the proof, merges the changes and works out the root. (This said that nothing is ever run again. That was the model's reading and too narrow.)
4. **There is only one true path.** Same state, same code, same result. So whoever calculates truly arrives at the same place as every other true validator, without asking or agreeing. Nobody has to be persuaded, and nobody true can be led off it.
5. **Trust grows with everyone who arrives.** Each further validator that comes to the same result adds its confirmation, and with it its stake and that of those who delegated to it. The proof makes a result true. The confirmations show how many have seen that it is. Every lane has its own validators, those with the same environment (§1.7), so what happens in one lane takes nothing from another.
6. **When it is enough is up to the user.** One accepts it at the first proof, another waits for a third of the stake or for a checkpoint. AEVOR shows how far it is and does not decide for them. Checkpoints are there for this: for display and for decisions, never as a gate (§1.13).
7. **Delegators choose whom they trust.** Who stakes with a validator does so by its own judgement and at its own risk. More trusted stake behind a validator means that its confirmation says more. That is a feature and not a fault. (Decided on 2026-12-25, §1.8: when a validator is punished, only its own stake is taken, not that of those who delegated to it. That holds: the risk of those who delegate is whom they trust, not their stake. They have no share in the income yet.)
8. **What is true stays true.** A true transaction on the true path never becomes invalid. Whoever works truly always has a path, knows that its work is valid, and knows that the others will come after. It has nothing to worry about and nothing to wait for.
9. **Nothing stops the network.** Strands are independent. If validators drop out, the others go on, down to the last one (§1.8). Each of them knows that its work is valid, because it can check it itself.

**It is a mechanism free of worry:** nobody has to wonder whether it backed the right side. There is only the true path and what does not match it.

**The main way to attack, and the warning that goes with it.** The freedom of the fastest is a feature and not a fault. It is also attack number one, where an attacker will always try: **be the fastest and set a wrong path**, hoping that somebody trusts it before the others arrive. This will be tried again and again. It is named here so that everybody stays wary of it.

| | |
|---|---|
| **Why it leads nowhere** | No true validator follows, because its own calculation gives something else. Only those who are broken themselves, or act together with the attacker, go along |
| **How it is noticed** | By the first true validator that checks it. A false path does not have to be voted down; it does not match. With previews this happens while it is still being made, before it is on the chain (§1.0c ☐) |
| **Who can be hurt** | Only somebody who trusted before anybody true had checked. So everything that shows a result shows how many have confirmed it, and at the very front it says so plainly |
| **What it costs** | Stake. **Whoever was at the front is punished more heavily** than one who followed, because the front is where a wrong path does harm |

**Why a majority does not help an attacker.** Stake and numbers do not make anything true (§0). With 51% of either, nobody can turn a wrong result into a right one, take money or undo what is shared: the true validators, however few, go on along the true path. (What a majority that cheats together can do all the same stands in full in §1.0a.)

**What else can be tried, and what answers it.** These are not limits of the design. Each has its answer in it; ☐ marks an answer that is not built yet.

| Tried | Answer |
|---|---|
| A false proof | Does not match. Every true validator sees it at once and refuses it |
| A genuine proof from broken hardware, which looks right to all who have the same hardware | Whoever follows that branch calculates it itself and has another result (§1.15); a random 1% is run again on another platform besides (§1.7); governance can remove a broken platform at once (§7) ☐ |
| Many staying silent, or leaving things out | They cannot stop or falsify anything. Strands go on; only what may happen once in the whole network waits until enough are back (§1.0e). The silent leave the list (§1.8), and what one validator holds back another one of the lane takes up (§1.4a, U5). How far more than half together get with it: §1.0a |
| Using one object twice: signing one version twice and giving the two to different validators, or working together with one that holds the second one back | One version, one use. Everybody in the lane passes on what it has, so everybody sees both. One order for all picks one, and the other never was (§1.4a) |
| Breaking connections, so that some do not hear the others | It halts nobody and makes no second network: *"there is no network split"* (owner, 2026-12-28). Everybody goes on along the one true path, with what is there. There is one row of checkpoints. Whoever is not heard is baggage, not waited for, and comes in again by the rules (§1.8f). What it shared stands; what it shared with nobody was never transmitted (§1.4). What may happen only once, a new list, takes more than half of the list before it, so it cannot happen twice (§1.8, rules 2 and 5) |
| An operator who controls the machine | Real hardware keeps it out. AEVOR's software TEE cannot, and is for testnet only (§3.6) |

**What is punished, and how much** (seen at once and slashed at once, on proof: §1.0d):

| | Loses |
|---|---|
| Going first with something wrong: whoever made the piece or published the checkpoint | 10% of its own stake, twice what a double piece costs ☐ It stays registered as long as enough stake is left, and goes on if its work is true (§1.0j). If it shows that its hardware is broken: as in the next line |
| Signing two pieces for one number | 5% of its own stake, and out until it has a newly approved environment (§1.0l). ☐ In the running node its seat is gone for good |
| Confirming something wrong | 1% of its own stake, the existing step for a false attestation ☐ Not punished at all today |
| Vanishing again and again | 1% of its own stake (§1.8). Built |
| Being slow | Nothing |

**Where the running node does not do this yet** (compared with the code on 2026-12-26, again on 2026-12-29; CHECKLIST R-147):

| Point | Today |
|---|---|
| 1, 2 | ☑ Since 2026-12-28 the fastest waits for nobody at checkpoints, and the next one begins at once (§1.8c) |
| 1 | ☑ Since 2026-12-28 no number of open pieces stops a home (it was 256, chosen by the model). It keeps its own pieces until a checkpoint covers them; the others keep what fits into its share and fetch the rest when they get there |
| 5, 6 | ☐ The share of stake that has confirmed a transaction is not shown (§1.10). What is shown is *proven* and *covered by a checkpoint* |
| Punishment | ☐ The front is not punished more heavily; two pieces for one number cost 5% whoever it was. ☐ A piece with a false proof is refused by everybody, but costs its producer nothing |


### 1.0a Is it sound? Each claim with its reason
Weighed 2026-12-26, by reasoning, at the owner's request. **Yes, the design is sound, and it stands on three things** (if the second fails at one validator, that validator has a problem and the chain has none: §1.15): (a) everybody goes by the proof and never by how many agree; (b) the hardware keeps its key, so one validator cannot make two pieces for one number; (c) the accepted code is right. Everything below follows from these three.

| Claim | Why it holds | What it needs |
|---|---|---|
| **One true path** | A piece is its inputs, their order and the accepted code. That gives one result. Each version of an object is used once, payments only add, and the order follows from what the strands name. So the same strands give the same state in whatever order they arrive (§1.4a) | (b), (c) |
| **The fastest may run ahead** | It decides about nothing but its own strand. If it is right, the others find the same; if not, they do not follow. Nobody ever builds on its word | (a) |
| **Slow ones hold up nobody** | Nothing that a fast one does needs an answer from a slow one. The proof stays valid, so it can be checked later just as well | (a) |
| **A cheat is noticed by the first true validator** | A false proof fails by itself. It takes one who checks, not many who agree | (a), (b) |
| **What is true stays true** | A proof does not age, and what follows builds on it. What a home has shared with nobody is not transmitted yet and is shown so; it is no exception to this | (b) |
| **Nothing stops the network** | Each home needs only itself. Agreement is needed for the list alone, and the number needed falls with the list | §1.8 |
| **The user decides** | True or false is settled by the proof. How many have looked at it is information, and only the user knows what is at stake | §1.10 |

**The 51%, in full.** In Bitcoin 51% of the computing power decides which history counts; in Proof of Stake two thirds of the money do. There a majority *is* the truth. Here it is not, because nobody asks it:

| Somebody with more than half | |
|---|---|
| Turns a wrong result into a right one | **No.** The proof is missing or does not match, and that does not change with numbers |
| Takes somebody's money | **No,** not by being many. It takes the owner's signature, and the accepted code to have run on it. Whoever forges a report for its own strand is seen by those who calculate that branch along (§1.15) |
| Makes money | **No.** Every node adds up for itself |
| Signs two pieces for one number, both calculated correctly, and so spends the same money twice | **Not by being many.** An enclave signs a number once, so it takes broken hardware first. Then only the piece counts that the established checkpoint has woven in, and the other is seen in the previews and slashed (§1.8c). It could only deceive somebody who is cut off meanwhile; what was handed out twice is put right forward (§1.18) |
| Goes silent together, on purpose, and comes back | **This is left to it** (written down 2026-12-29; it follows from §1.8f). It takes no broken chip: an operator can pull its own cable. More than half were together, so theirs is the row, and the others come in. What the others had shared stands all the same and is woven in. But if a *payer* works together with them and signs one version of its money twice, once here and once there, theirs is the one that counts. Whoever relied on the other one has been cheated by that payer. A payment of an honest payer is not touched by it, unless it was made out of that very money |
| Rewrites what has been | **No.** The chain is only added to, and whoever has it, keeps it. Which of two payments counts that one payer has signed twice is another matter (the row above). Once more than half have come in at a checkpoint they can change that only by going on along another one for the same height. That is two things signed by one key which contradict each other, and so the proof for slashing (§1.0d) ☐ today the program counts both signatures and punishes neither (R-189). Somebody who comes back after more than 14 epochs compares the network's fingerprint (§1.8) |
| Stops the others | **No.** They go on |
| Is slow to confirm, or stays silent | It delays how quickly trust grows, and what may happen only once (§1.0e). Not whether something is true |
| Leaves strands of others out of its own checkpoints | **As long as it holds together, this is left to it** (put right 2026-12-29; it said *for a while*). Anybody may establish one that has them in it. But if more than half do not come in there, theirs is the row (§1.8f). *Nothing becomes false or is undone:* the strands stand, every honest home has them, has calculated them, goes on with them and shows how many have them. *What waits* is what happens at the checkpoint only: crossing into another lane, and the order for what many use, where the majority is first then. *It shows:* those left out name the pieces of the others, and the others never name theirs, though they have been in the lane for longer than the margin (U7). *It ends* as soon as one of them lets a strand in: then all of it is woven in as it is |
| Has a say in when absent ones are taken off the list | Yes, that is what agreement is for (§1.8, rule 5). So whoever is left out as above counts as absent although it is there: it has no income meanwhile, and the third time it loses 1% of its stake. A false result does not come of it |
| Turns its clocks ahead | **For this more than a third are enough,** and there is no limit to how far. The chain's time is the latest that more than a third have reached, and it never goes back (§1.8). What is measured in time could end too early: bound stake, the notice before a rule counts, exclusion, loans, deadlines in contracts. What is true and whose something is does not change by it, unless a contract goes by the time. *Against it:* chips with a clock that their operator cannot turn; with the software TEE every operator can. And the time goes along with the preview, so that it shows before the checkpoint (owner, 2026-12-29; §1.8) ☐ R-149, R-189 |
| Puts its parts of the random value together early | More than half of the parts, out of broken chips; with the software TEE it is enough to work together. Then it knows beforehand who will be first where two are head to head, and what a bet will bring. It can foresee and not choose (§1.7a) ☐ R-142. Until that is built whoever establishes a checkpoint can try |
| 80% of the votes: decide on new accepted code | Yes, openly and with 14 epochs of notice, in which everybody can leave (§1.8d, §7). This is governance on the same path and not an attack on it: it settles which rule holds from now on, and never what is true. It is why (c) is watched so closely |

**So the exact answer to the 51% is this. A majority decides nothing about what is true, about whose something is, or about how much money there is.** It is *not* that it can do nothing. A majority that cheats together can, as long as it holds together, decide which of two payments counts that one payer has signed twice, and keep the work of others out of the row. More than a third can turn the time ahead. All of it shows, and is done with keys that are known and have stake. (Gone over again on 2026-12-29 by reasoning and by reading the program. The model had first written, and told the owner, that only one thing is left; wall of shame 125. **No model and no test has many who cheat together yet:** R-189.)

**What stands against going silent: it shows while it happens.** In Bitcoin one can only guess, from blocks that come more slowly, that most of the power is working on a row of its own. Here everybody sees at once that more than half of the list is silent, and with each payment how many have it (§1.10). Whoever waits until more than half have come past it cannot be cheated by a silence any more; it would take them going against their own signatures. And two signatures for one version show who did it.

**One alone can do a little of it, as long as it is always the fastest.** Whoever establishes a checkpoint says in it which strands it weaves in, and who was there, as it has heard it. So it could leave somebody out for as long as nobody else is the first. The next one that somebody else establishes puts that right, and a note that somebody has vanished falls with it (§1.8f). By design it does not hang on one at all: the pictures of all are laid together, so what one leaves out another brings (§1.0j, §1.0o) ☐ R-154, R-156, R-189.

**So a number never decides what is true.** It counts in two places only: the votes of governance on a rule (§1.8d), and who is on the list, which tells who was there (§1.8, rule 5; §1.8f). (Two more things are *made* by many together and need enough of them, without anybody deciding anything: the chain's time, from more than a third, and the random value, from more than half; §1.8, §1.7a.) It follows that nobody, node or app, may ever take the number of confirmations for the proof. First the proof, then how many have seen it.

**What would really hurt, and what stands against it:** a fault in the accepted code. All would run it, all would match, and the proof would be genuine. No blockchain finds that by agreeing. Against it: public source code, 14 epochs of notice, reviews from outside, and that a version can be withdrawn at once (§7). Broken hardware of one maker: the 1% on another platform.

**How far it has been tried:** order of pieces, broken connections, vanishing and returning, false pieces, a false clock and flooding, with models and with the real code inside one program. Not tried: real TEE hardware, separate machines, and a majority that cheats together.

☑ **The running node keeps (a) since 2026-12-28** (R-147, 1): it takes only what holds against its own calculation, however many have confirmed something else, and it neither stops nor rebuilds for that. ☐ An app that looks only at how many signed a checkpoint does not yet.

**Does it still hold, now that most of it is built?** (Asked by the owner, 2026-12-29.) **Yes, on the same three things.** What the building has shown about each:

| | What we know now |
|---|---|
| (a) Everybody goes by the proof | ☑ Built. **One place is left where a node goes by somebody's word:** a piece that builds on a checkpoint more than 1,024 away from every bookmark the node has, or, after a restart, on one older than the newest it had then. Such a piece it takes in once one other says it has calculated it, and shows it as *by others* ☐ (R-182) |
| (b) The hardware keeps its key | If it does not, that is a matter of that validator, because whoever follows calculates along (§1.15). ☐ Never tried on a real chip |
| (c) The accepted code is right | **This one carries the most now.** Everybody runs the same program and calculates everything, so what is wrong in it is wrong for all alike, and nobody notices. ☐ A second AevorVM, written independently (R-159); ☐ a review from outside |

- **Every fault that turned up while building lay in the program or in a sentence of the model.** None lay in what the owner had settled. Where the program chose between two rows of checkpoints it needed one exception after another; with one row they fell away.
- **All of it hangs on one sentence: two honest ones never differ.** So nothing may enter a calculation that two can see differently: no clock of one's own, no order of arrival, no number of signatures, no random number of one's own. One such place had been in the program: many signatures were checked at once with random numbers, and two honest nodes could disagree about a specially made one. It went (R-110), and it may not come back in that form, however much faster it is (§2.0).
- **Sections (☐ §1.8b) will be a little less safe than today's program,** in which everybody calculates everything. That is the trade: a little of what is more than enough, for many times the room. The table there says how much.

### 1.0b Computed on the machine, signed onto the chain
**Canonical (owner, 2026-12-26).** What a lane is for, what happens off the chain and what on it.

**A lane is the guarantee of an environment that everybody can reproduce.** Governance approves it: a platform at an accepted version (§1.7b). What is locked in it is stored by all its validators (§1.4). The environments are the same everywhere; **what each calculates in it is first of all its own home,** that is what has come to it (owner, 2026-12-26). Whoever follows another home, a neighbour or not, takes in the same data as that home and calculates it along. So not all calculate the same, but whoever calculates the same thing gets the same. The approved code and the rules are fixed beforehand: which objects come in, in which order, and how each is treated. So the path is laid down before anybody walks it, and whoever takes in the same objects arrives at the same result.

| | **On the machine (off the chain)** | **On the chain** |
|---|---|---|
| What happens | The calculation. It goes by the objects taken in, their order and the rules, and by nothing else | What was calculated is **signed** by whoever made it, and so becomes part of the chain |
| Who | Each what has come to it, and beside it the sections of others that it follows, all in the same environment | Each signs its own: a home the pieces of its strand, a validator its confirmation. The signatures add up |
| What it is worth | A result that anybody with the same environment can work out too | A result that somebody stands by, with its proof, and that everybody can check |

**Rules:**
1. **Everything that goes on the chain is signed.** Nothing unsigned is ever part of it.
2. **Nobody waits for anybody else's signature.** The fastest is the fastest: it calculates, signs its own and goes on. The others sign when they get there (§1.0).
3. **Signing does not interfere** with taking in objects, transactions and strands, nor with calculating.
4. **Signatures are collected beside the work,** in any order, by anybody, at any later time, and can be put together to save space (BLS, §2.1). Nobody signs for others, and a missing signature is only missing. A piece is signed once as a whole, not for each transaction.
5. **No result depends on how many have signed.** Signatures of validators are not an input of the calculation. (Those of users are: whether an owner has signed is checked when a transaction is taken in.)

**Preview.** Before a result is on the chain, the validators in a lane can show each other how far they are and what they have: §1.0c.

**Who signs, and when.** The owner asked it on 2026-12-29: *"With the live preview and beacons, should they sign per payment, or with the beacon, or at the checkpoint, with the state everyone has and comes in with, aligned with the rules?"* (Shortened, spelling put right.) **With the beacon, and at the checkpoint. Never payment by payment.** It follows from the rules that stand. There are three signatures, and each does something else:

| | Who | What it says | How often | Who looks at it |
|---|---|---|---|---|
| **1. The user's** | Whoever the object belongs to | *Unlock this, in this version, for this* (§1.4a, U1) | Once for each object and version | Every home of the lane, once, when it comes in with the gossip and before any work on it (U3) |
| **2. The validator's, on its way** | A home, on each piece of its strand, and on each beacon that shows where it is | *This is what I have calculated up to here* | One for thousands of payments. A later one contains all before it (§1.0o) | Whoever comes to that place and compares (☐ beacons as others see them, R-149, R-173) |
| **3. The validator's, at the checkpoint** | Whoever comes in | *This is the state I come in with, and this much of it I have calculated myself* (§1.8e, point 5) | One for each checkpoint | They add up by themselves. Nobody waits for any of them |

- **The user's signature cannot move to the beacon or to the checkpoint.** It is what unlocks the object. If only validators signed, they would be the ones who hold a payment, and that is payment control (CHECKLIST, Part F, TOP OFFENSE NO. 4).
- **A validator's signature never stands in for the user's.** It says *I have calculated this*. It never says *the owner wanted this*.
- **The one on a beacon confirms nothing.** A beacon is a preview. It is signed so that its maker can be held to it (§1.0c).
- **In version 2** the user signed as well, but only the validator that entered a payment looked at that signature. The others believed the report of the chip. Now everybody looks, and that is what most of the time goes into (§2.0).
- ☐ **Does every home have to look at every user's signature?** By U3 it does, and so it stays. What it costs, and which ways there are if one lane is to carry more than one machine can check: §2.0, and O-14 for the owner.

**Is it sound? Yes.** The calculation contains no signatures of validators, so they cannot change it, and more than half of them cannot either (§1.0a). What is on the chain always has somebody who signed it and can be held to it.

**In the running node:** every piece, checkpoint and confirmation is signed by whoever makes it, and nobody waits for the signatures of others, neither for a piece nor at a checkpoint. ☐ Within one node a single thread does everything in turn, so its strand pauses while it signs its own confirmation and writes it to disk (R-148).

### 1.0c Preview: everybody sees the honest state of the others, in real time
**Canonical (owner, 2026-12-26).** ☐ Not built.

**The idea.** There are rules for how data is handled, and they are the same for all. So a validator can show, while it works, what state it is in and how far it has come. Everybody else is aware of it in real time. Whoever works on the same data and has the same result as you is seen to be right by you at once, because you have it yourself. Whoever has something else stands out at once.

| What a preview shows | What it tells you |
|---|---|
| What it is working on: which objects and pieces it has taken in, up to which place | Whether you are looking at the same thing |
| How far it is | Who is ahead, who follows, who has stopped |
| A fingerprint of its state at that place | Whether it has the same as you, without sending the data |
| What the clock in its enclave shows, and that its part of the next random value is ready (owner, 2026-12-29) | Where the time stands, and whether the value will be there. Both come along on the way and are hardened there (§1.8, §1.7a) |

**Why this matters so much:**
1. **Honesty can be seen.** Not as a promise and not afterwards: the state of everybody lies open while they work, and it can be compared by everybody.
2. **A cheater is noticed while it cheats,** not when its result has been passed on. The attack that matters most, to be the fastest and go the wrong way (§1.0), loses its head start: the wrong path shows before it is on the chain and before anybody could trust it.
3. **It spreads by itself.** The first who sees a difference tells the others, each checks for itself and tells the next. It runs through the network as fast as messages travel, without a vote and without anybody in charge.
4. **Matching is quick.** Comparing two fingerprints costs next to nothing, however much work lies behind them.
5. **Trust starts earlier.** When a result comes onto the chain, those who follow already know it. They sign at once instead of beginning to look.
6. **Slow and stopped can be told apart.** Whoever makes progress is seen to make it, so slowness is never mistaken for absence (§1.0).
7. **It interferes with nothing.** It is off the chain (only the checkpoint keeps the picture of the last ones, §1.0j), nobody waits for it, and no result depends on it. If previews are missing, everything goes on as without them.

**A preview is a bookmark, not a fork** (owner, 2026-12-26). It marks a place in the calculation: *from here I calculate, with this state.* Nobody leaves its own path for it. It is a hook at which others can take hold.

- **From any bookmark on one can calculate.** The way between two bookmarks is a **section** (a splice). Whoever wants to look at a branch need not begin at its beginning; it takes a section.
- **Many sections at the same time,** by many, at different places of the same branch. What would be long for one is short for all together.
- **Most of it somebody has looked at already.** Whoever has calculated a section says so: *from this bookmark to that one, and it is right.* Others see it and take a section nobody has looked at yet.
- **Own work comes first and is not disturbed.** Everybody follows its own calculation; looking at others is done beside it, a section at a time, whenever there is room. That is how the limited attention (§1.0n) is enough.

| Is it sound? | |
|---|---|
| Are sections put together as good as the whole? | Yes, if each begins with the state at which the one before ends. The end of one bookmark is the beginning of the next, by the same fingerprint. If every section has been calculated by somebody honest, the whole is right |
| Somebody sets a bookmark with a false state | The section *before* it does not end there. Whoever calculates that one sees it |
| Somebody says it has calculated a section, and has not | It counts as said by that one, and no more. Therefore each section is taken by more than one, part of them drawn. If it was false, what it signed speaks against it (§1.0d) |
| Is trusting somebody else's section a breach of "own calculation"? | No, as long as one says which is which: *calculated by me* and *looked at by others*. The first counts as my confirmation, the second does not |

*Terms:* bookmark = *state anchor, resumable snapshot*; section, splice = *segment*; many at once = *segmented parallel verification*.

**What a difference means.** Two who took in the same and have something else cannot both be right. Who is wrong is settled by the rules and the proof, never by which of them has more on its side (§1.0a). So a preview is the alarm; the proof is the judgement. **The difference alone costs nobody anything.** It makes everybody look, and as soon as somebody has the proof, the cheater is slashed at once (§1.0d).

**Is it sound? Yes, with these rules** (added by the model, so that the preview itself cannot be used to cheat):

| Tried | Answer |
|---|---|
| Showing the right thing and then signing something else | The preview is signed by the enclave of its maker, for the other validators and not for the chain. If the piece then says something else for the same place, both together prove it |
| Copying the preview of another without working | It shows the same result, not that somebody has done the work. The proof of the hardware shows that. So a preview earns nothing and counts as no confirmation |
| False alarm, to harm somebody | Nobody believes an alarm. Everybody compares for itself, and an alarm that does not hold goes no further |
| Punishing on a preview alone | Never. Only what is signed and contradicts itself, or a false proof, costs stake |
| Comparing different things | A fingerprint names its place: whose strand, which number, what was taken in. Only the same place is compared. Being further ahead is no difference |
| Reading something private from it | Fingerprints of private objects are made with a key that only the enclaves have, or one could guess contents and compare. What leaves the enclave is "the same" or "not the same" |
| Drowning others in previews | One for each place and validator, the newest only, within its share (§1.8) |
| Taking a preview for more than it is | It is shown as a preview, never as proven |
| Using previews to see whom it pays to attack | ☐ They show who is where. Several ways to reach a validator help, and that the others go on without it. To be looked at when previews are built (R-149) |

**How it fits what is there.** Every node merges the strands and has a state at every place; that is what is compared for all branches. For the branches it follows, a validator with the same environment works out the piece itself and compares the *result*. That is why no forged report helps anybody (§1.15).

### 1.0d The honest path, and why it has nothing to fear
**Canonical (owner, 2026-12-26).** This is what §1.0 to §1.0c come to.

**An honest node has an honest path.** It takes in what is there, follows the rules, and gets the result that everybody honest gets. It need not know who else is honest, ask anybody, or trust anybody. Its path is right because it was calculated right, and that is in its own hands alone.

**A false node is on a path of its own making.** It can calculate something else, sign it, and find others who follow. Then they are together on a path that exists only for them. It is a delusion they share: it leads nowhere, and it takes nothing from the honest path. The honest path does not have to fight it, outvote it or wait until it ends. It simply goes on.

| | Honest | False |
|---|---|---|
| Its path | The one that everybody finds who calculates | One that only those have who made it up |
| Who comes along | Everybody honest, by themselves | Only whoever is false too |
| What it fears | Nothing: not the false, not their number, not punishment | To be seen, and it is seen at once |
| What becomes of it | Goes on | Ends with those who follow it |

**Seen at once, slashed at once, on the honest path.** (Owner, 2026-12-26. First thought of as "after a period of time"; the owner thought it through to the end, and this holds.)
1. **Seen.** The cheater stands out in the preview or by its false proof (§1.0c). Everybody honest is aware of it.
2. **Dropped.** The honest path stops counting it in the same moment. Nobody honest builds on it any more.
3. **Slashed.** The honest validators on that lane put the proof on the chain, and with it its stake is taken. They wait for nothing and ask nobody; the proof is enough. It is not blocked from the network (§1.0j). If its hardware no longer keeps its key, it is out until it has a newly approved environment (§1.0l).
4. **It cannot run off with its stake.** That is bound for 14 epochs (§1.8), so it is there when the proof comes.
5. **There is no way back as if nothing had been.** The cheater may go on along its false path and believe that nothing has happened. There, its stake may even look untouched. But the moment it tries to come back to the honest path, it finds that it **has been slashed already,** by those who were on that lane. It cannot be quicker than that. If it does true work from then on, that counts like any other, with the stake it has left. It is in again with the next checkpoint and not with the one from which it was dropped (§1.8f).

**Why at once is not rash.** Being slashed takes a proof that anybody can check in a moment, and that does not get better by waiting. A difference in a preview is no such proof, it only makes everybody look (§1.0c). So there is nothing to wait for, and nothing to regret.

**Why all honest nodes have the same state after it.** The proof stands in a signed piece like everything else on the chain. Each checks it for itself and takes the same stake at the same place in the same order. Some learn of it a moment earlier than others; that changes when they stop following, not what is booked.

**What the false path loses is real, what it believes is not.** Its stake exists on the honest path only. A path that nobody honest follows has nothing to give and nothing to keep.

**Why an honest node cannot be punished as a cheater.** Not because others are kind to it, but because there is nothing to show. It takes a proof: two things signed by the same key that contradict each other, or a proof of hardware that is false. Whoever has made neither cannot be shown either. No accusation, no majority and no false alarm can take the place of it.

**The meaning of it.** In other networks honesty is a hope: that enough are honest, that the honest find each other, that the many are not wrong. Whoever is honest there can still end up on the losing side. Here honesty is a property of the calculation. One honest node is as right as a thousand, and a thousand false ones are no more right than one. The honest do not have to win. They only have to go on, and they meet on the way, because there is only one. That is what is meant by *uncorrupted*: not that nobody tries, but that it does not reach the path.

**Is it sound? Yes.** It follows from the three things in §1.0a. What an honest operator has to see to itself: that its own key is not stolen, since whoever has it could sign in its name, and that its hardware is not broken. Being away for long costs a little (1% the third time, §1.8). That has nothing to do with cheating, and nobody is called a cheater for it.

**In the running node:** ☑ Two pieces for one number: whoever sees them puts both on the chain; with that, 5% of the stake and the seat are gone, for good (☐ by design it can come back with a newly approved environment, §1.0l). ☑ Whoever was punished while away does not come back. ☑ Since 2026-12-28 a node keeps to its own path, whatever others confirm (R-147, 1). ☑ Since 2026-12-29 whoever was dropped is out for the rest of that checkpoint (R-181). ☐ The same punishment for a false proof, which is only refused today (R-147, 5).

### 1.0e There is no "final"
**Canonical (owner, 2026-12-26).** Replaces every rule that calls something final.

**The chain goes forward and does not look back.** It is only ever added to. A result is **true** by its proof, from the first moment. **Trust** in it grows with everybody who follows, and it goes on growing. There is no moment at which anybody declares it finished, and nothing waits for such a moment.

| Asked | Answer |
|---|---|
| Is it true? | Its proof says so, at once |
| How sure can I be? | See how many have followed, and decide yourself (§1.0, §1.10) |
| Can it be taken back? | What is true is not taken back (§1.11). Not because it was declared final, but because nothing honest leads elsewhere |
| When are two nodes the same? | When they have taken in the same strands. Whoever has less is behind, not different (*eventual consistency*) |

**What may happen only once still needs a clear order:** a change of who is registered or present. For this, and only for this, there is the condition of §1.8 rule 2: more than half have followed. It is no verdict on strands or payments, and nobody waits for it. (This also named a partition that moves to another home. An object has no validator as its home, §1.4; it lies in one lane, and the checkpoint says in which.)

**The word in older text and in the code.** Where "final" still stands there, it means: *more than half have followed it.*

### 1.0f Neighbourhoods: near by nature, in step by rule
**Canonical (owner, 2026-12-26).** ☐ Not built: today every validator sends to all others itself.

**An open network in which everybody gossips.** Nobody assigns groups and nobody interferes with how the network finds its ways. Neighbourhoods arise by themselves, as in nature.

1. **Whoever has something new tells a few validators around the world.** Each of them passes it on to those **nearest** to it, they to theirs. That is the ripple effect (*epidemic propagation*).
2. **Near is whoever reaches you soon,** measured all the time and changing with the network. Nearness carries the ripple. **Whom one previews goes by more than that:** aligned, proven, at my pace, and near (§1.0n). Everybody has a neighbourhood of its own, and they overlap. The rules allow closeness; they do not prescribe it.
3. **Neighbours receive mostly the same, in mostly the same order.** Not guaranteed, but far more often than not (*partial order*). So their calculations stay close, and what differs is small.
4. **Each knows where the others are:** up to which place it has every strand (*frontier*), and a fingerprint of its state there. That is the preview (§1.0c).
5. **What differs is found and patched, not done all over.** The fingerprints are compared branch by branch down to the place that differs (*Merkle reconciliation*). Only the missing piece is fetched and replayed from there. Seldom does everything differ; mostly it is a section.
6. **All of it is open.** Anybody can look at the preview of anybody, replay it, follow and confirm it, near or far.

**What governance settles** is the frame: lanes, versions, environments, and the rule by which neighbours keep in step. Everything else the network does by itself.

| So that it is sound | Why |
|---|---|
| **The order of arrival never changes a result** | Everybody hears things in another order. The order that counts follows from what the strands name (§1.4a, U6). Clock, neighbours and order of arrival are no input of any calculation |
| **Behind is not false** | Missing pieces are filled in. Only *the same taken in and another result* points to a cheater, and the proof decides (§1.0c) |
| **A fixed share of the connections is far, and drawn** | Whoever had only near ones, or only a few far ones, could be surrounded by cheaters, or be on an island without noticing (§1.0i) |
| **Near means heard first, not trusted more** | Anybody can seem near by answering quickly. It gains no trust by it, and what it withholds shows at the far connections |
| **Nobody is checked by its neighbours alone** | Every piece is also checked by validators that are drawn (§1.7). The draw makes sure that somebody looks; it keeps nobody else from looking |

(The reasons, and the far connections, are the model's; so is "near is whoever reaches you first" as a measure.)

### 1.0g One tree of many branches: everybody signs off as it goes
**Canonical (owner, 2026-12-26).** ☐ Not built.

**A home is a home; it has its own DNA.** Every home's strand is a branch of one tree. Only that home writes to its own strand, and the branch has a root of its own.

1. **Everybody follows branches of others along with its own** and keeps their state beside it (*watching*). So it can confirm theirs whenever that is needed.
2. **Everybody signs off as it progresses:** "I have checked this branch up to this place, and this is its root." Not everybody signs everything, and never all at the same moment. Each signs from its own position (*incremental attestation*).
3. **Branches come together at the root.** Whoever holds the tree can check the branch of anybody quickly, by the way from that branch up, without working out the rest.
4. **Positions move, validators do not.** Who is registered stays as it is (§1.8a). What changes is who is near whom and which branches it follows. Where few are watching, more are drawn. Roots are kept where they are needed most and have the most effect (*adaptive coverage*). So the whole stays in harmony without anybody arranging it.
5. **A checkpoint is the picture of all branches that have been signed off.** Everybody sees in it where everybody is. It is a place to look from and to start from, not a moment for which anybody waits.

| So that it is sound | Why |
|---|---|
| **Every signature names the branch and the place** | Otherwise "further ahead" would look like "different" |
| **At the same place a branch has the same root for everybody** | Only its home writes it, and it names what it has taken in of others (§1.5). So it does not matter in which order anybody heard of anything |
| **Every branch always has some far watchers, drawn and not chosen** | Friends of a cheater could otherwise cover its branch among themselves |
| **Watching confirms, the proof decides** | As everywhere (§1.0a) |

**It fits what is there.** The state is already one tree (§4.1), and every strand is a chain of signed pieces, each with the fingerprint of what it changed. **What it is not:** a root over everything for every piece. That was rejected because it took 89% of a node's time (F-7), and stays rejected. ☐ What signing off branches costs is to be tried with a model first, and how often. (The names in italics are the usual terms.)

### 1.0h Genesis is a document
**Canonical (owner, 2026-12-26).** Not more than this.

1. **A document says how it begins:** rules, approved environments, who has what, who is a validator first.
2. **Whoever releases it launches the network. Anybody can.** One validator is enough.
3. **It holds at once.** With its release it is there, the chain's time begins, and everything in this record applies from the first moment. There is no phase before, no phase in between and no special right for whoever released it.
4. **Its fingerprint is the name of the network.** Same document, same fingerprint, same first state: everybody works it out by itself. A document that does not match the source is simply not this network. There is nothing to be repaired or decided about it.
5. **All else grows as designed:** validators register and are in at the same checkpoint (§1.8a), neighbourhoods arise (§1.0f), and whatever has to be found by running is found by running, baselines first (§1.0n).

**Is it sound? Yes,** because nobody has to be believed: the document is open, and from it on everybody can calculate along. What one has to know from outside is only *which* fingerprint is meant. That is so with every network.

**In the running node:** ☑ the first state comes from the document alone, its fingerprint is compared, and nodes with another do not connect; ☑ a single validator can begin. ☐ Beginning between separate machines has not been tried (R-153).

### 1.0i Order: what nobody can rule over, and what we do instead
**Canonical (owner, 2026-12-26).** This is what holds §1.0 to §1.0g together.

**Most have tried to rule over the order in which things arrive.** All are to agree on what came first. That costs messages, it costs waiting, and it slows the fastest down to the pace of the agreement. And it does not work: everybody hears things in another order, and out of many true orders there need not be one that fits all.

**We do not interfere with it.** Things arrive as they arrive. In a chain without a "final" (§1.0e) nobody needs one order for everything.

| Question | Goes by |
|---|---|
| What comes first **for what belongs to one person** | That person says so, by signing one version after the other (§1.4a, U4) |
| What comes first **for what many may use** | What the strands name. Where two are head to head, a random value that is the same for all (§1.4a, U6) |
| What comes first **for everything else** | Nothing has to: it comes out the same (§1.5) |
| Whose work do I look at first | Whoever is **aligned with me, proven, and keeps my pace,** and among those whoever is near. Never simply the fastest or the nearest (§1.0n) |
| What is true | The proof. No order at all (§1.0a) |

**So there is an order, but of closeness and not of arrival:** close in what has been calculated, in pace, and in distance. Nobody makes it and nobody enforces it. It arises by itself, like a sense of what is close by. It carries the ripple: everybody goes on with its own work and at the same time looks at what is closest to it, signs off that branch, and passes it on. So as much as possible of the tree is being checked at any time, by many, in different places, **while** all work forward (§1.0g).

**Is it sound? Checked against what is known** (search of 2026-12-26; read in summaries, not in full):

| What we say | What research says |
|---|---|
| A fair order of arrival for all cannot be had | Shown in 2020: even if every single order makes sense, together they can go round in a circle, so no protocol can have it together with consistency and progress ([Kelkar and others](https://iacr.org/archive/crypto2020/12171344/12171344.pdf)). Protocols that come close pay with many messages ([overview](https://arxiv.org/html/2411.09981v3)) |
| Where one person alone orders, nobody else has to agree | Shown in 2019: for payments from accounts with one owner no consensus is needed, because the owner alone gives the order. For accounts that several share it is needed among those ([Guerraoui and others](https://arxiv.org/pdf/1906.05574)). That is how it is here: what belongs to one person is ordered by its versions, and what many may use gets its order with the checkpoint (§1.4a, U9) |
| Whoever has taken in the same has the same, however many are false | Shown for data of this kind, linked by hashes, with any number of false participants, as long as the true ones can reach each other ([Kleppmann](https://martin.kleppmann.com/papers/bft-crdt-papoc22.pdf)). But whoever cheats has to be recognised, or it can go on polluting for ever ([Blocklace](https://arxiv.org/html/2402.08068v4)). Here it is recognised and slashed at once, and every try costs stake; it need not be blocked from the network (§1.0j) |
| Finding a difference branch by branch | In use for a long time to keep copies of databases alike |
| Letting nearness form the network makes it faster | Measured: a third less time until everybody has it ([Perigee](https://arxiv.org/pdf/2006.14186)) |
| Nearness can be abused | **Yes, and more than we had written.** Whoever answers faster than the honest can fill the places around a node. A few far connections alone are held to be too little ([CougaR](https://arxiv.org/pdf/2207.04911)). See below |

**What follows for nearness** (added by the model): being surrounded can never make something false true, because the proof decides. But it can keep things from a node, and so slow it down or leave it behind. So: (a) far connections are not a few leftovers but a fixed share, drawn anew from time to time and not chosen by anybody; (b) only validators that are registered and have stake can be neighbours, so places cannot be filled with inventions; (c) whoever sees at the far ones that it lacks something knows that its near ones are withholding it, and changes them. ☐ How large that share has to be a model shows first and running shows then; governance keeps it up (§1.0n, R-151).

**What is ours, and what is not.** The single parts are known, and that is good: they have been examined. What we have not found anywhere is all of it together: proof by hardware instead of agreement, objects locked in lanes, previews among neighbours that are near by nature, signing off branches while working forward, and no "final". ☐ We have not searched exhaustively, so nobody may write that it has never been done, or that others did not understand it. **It is a design with reasons, not yet a proven network:** previews, neighbourhoods and branches have neither been simulated nor built.

### 1.0j Flags, and cheaters that are ignored and not blocked
**Canonical (owner, 2026-12-26).** ☐ Not built.

**Flags.** Validators can send each other warnings, and these are accepted. All validators have come in through governance, so a warning always comes from somebody who is known and has stake. Flags keep the ways open for what matters when somebody floods.

| A flag | |
|---|---|
| says | who, at which place, what was seen, and where the proof is |
| is | small, always of one size, signed by whoever sends it |
| goes | before everything else, in a share of its own, so that no flood can cover it |
| does | make everybody look. It is a warning and no judgement (§1.0c) |

One flag from each sender for each matter; the same again is dropped. Whoever sends flags that do not hold is soon not listened to by those who have checked them, and it fills only its own share.

**A cheater is recognised at once, and shared at once.** Others see it in its preview too. **It is not blocked from the network.** That would be a headache: somebody would have to decide it, enforce it, and keep it alike everywhere. Instead:
1. **Whoever has recognised it ignores it,** at once and by itself. It need not ask or wait.
2. **Its stake is taken, on proof** (§1.0d).
3. **Others whom it still reaches recognise it too,** in time, and ignore it too. Until then it can do nothing but show them something that does not match.
4. **If its work is true, it goes on,** from the next checkpoint on (§1.8f). A true result is true, whoever made it (§1.0a).

**So neither nearness nor flooding is an attack that pays.** Whoever pushes close and floods is ignored by those it floods, warned about to the others, and loses its place there to somebody else.

**The state of the previews is kept in the checkpoint.** Previews themselves are off the chain and pass by. A checkpoint keeps the picture: for every validator the last place it showed and its fingerprint, and the flags with their proofs. So it can still be seen later who was where, who was honest, and who stood out. It matters most just when somebody has cheated.

| Is it sound? | |
|---|---|
| Can somebody who is not blocked pollute for ever? | Research warns of that (§1.0i). Here every proven cheat costs stake again. Whoever has none left is no validator any more. So the number of tries is limited by what it is willing to lose |
| May it always go on when its work is true? | Yes, with one case apart: who signs two pieces for one number, or shows a genuine proof for something false, has hardware that no longer keeps its key. Then its proofs say nothing any more. It is out until it has a newly approved environment (§1.0l). ☐ The running node takes its seat for good |
| Can flags be used against somebody honest? | No. A flag without a proof that holds changes nothing |
| Do all have the same state although each ignores by itself? | Yes. Ignoring is about whom I listen to. What is booked goes by proof and strand, the same for everybody (§1.0d) |

### 1.0k The ball of vines: how everything tightens as it goes on
**Canonical (owner, 2026-12-26).** ☐ Not built as a whole; the links between pieces and checkpoints are.

**The picture.** Think of a ball made of interwoven vines. Every home has a strand, and it grows at its own pace. On the outside, where it grows, it is loose: there is room, strands lie side by side, one further than another. With every checkpoint that is passed, the strands lie over and under each other once more, and what lies beneath is drawn **closer and tighter.** Further in nothing can be moved any more without tearing the whole ball.

| In the picture | In AEVOR | The usual term |
|---|---|---|
| A strand | What a home has done, piece by piece; each piece names the one before | *hash chain* |
| Strands crossing | A piece names the strands it uses; signed branches name what they have seen of others | *hash-linked DAG, cross-attestation* |
| The loose outside | The state of the previews: who is where, still moving | *preview state, open frontier* |
| Drawn tighter at every checkpoint | The checkpoint takes in the state of the previews and all signed branches, and the next one builds on it | *cumulative commitment* |
| Tight inside | To change something old, everything woven over it would have to be made anew, by all who signed it | *immutability by depth* |
| A foreign strand that is not woven in | A false path: nobody honest names it. The ball closes without it, and it is caught outside or between the strands, with no way further | *orphaned branch* |

**Why the state of the previews matters so much.** It is the layer that is being woven right now. There everybody sees everybody, there a wrong strand stands out, and from there the ripple goes through all. When it is taken in with a checkpoint, it is held fast: who was where, with what fingerprint.

**So there needs to be no "final"** (§1.0e). Nothing is declared finished at some moment. Everything becomes tighter, all the time, by itself.

**Is it sound? Yes.** Each knot is a hash that names what lies beneath, signed by several who are independent of each other. Changing something beneath changes every hash above it. How tight it is can be counted: how many have woven over it, and how often. That is exactly what the user is shown (§1.10).

### 1.0l The rules carry it
**Canonical (owner, 2026-12-26).** Governance settles the rules of a lane: its environment, its version, how data is taken in and handled, that the proof decides. **They are not advice. They are what makes a lane a lane.**

- **Whoever does not keep to them is not on the lane.** That is no danger to the design, it is a breach of its rules, and it shows: in the preview, in the result, in the proof. It is ignored and slashed (§1.0d, §1.0j).
- **To follow the number instead of the proof is such a breach.**
- **Hardware that is broken is out until it is repaired** and approved again. The same holds for whoever has signed two pieces for one number: its hardware no longer keeps its key. It can come back with a newly approved environment and not before. (This settles the question left open in §1.0j.)

### 1.0m AEVOR in exact terms
**Put together 2026-12-26 from all that is settled, completed on 2026-12-27.** For whoever wants to examine, cite or build it. The plain words stay the ones we use; here is what each is called elsewhere.

#### The definition
> **AEVOR is a hardware-secured, leaderless, asynchronous, append-only distributed ledger.**
>
> **State and execution.** Its state consists of objects. Each is locked in one lane, in one version. A lane is an attested trusted execution environment that governance has approved and that many validators replicate, each at home. An object moves only when whoever it belongs to unlocks it by a signature, which is gossiped to the lane; each version is used once. Homes run deterministic transitions of one bytecode and sign them as a hash chain, their strand. A dependency graph (*Micro-DAG*) settles before anything runs what runs in parallel, without speculation and without rollback. The strands, each naming what it has taken in of others, form the *Macro-DAG*, which gives the order; where it leaves two side by side, a common random value picks. The *Execution DAG* records which contract called which and is signed with the result. Together they are the Dual-DAG with its Execution DAG. Whoever has taken in the same strands has the same state (strong eventual consistency).
>
> **Validity.** A transition is valid by its proof and never by a quorum. The hardware attests it at once; whoever follows a branch calculates it along, live, in segments, beside its own work.
>
> **Between lanes.** What goes from one lane to another is declared, locked, looked at, and takes effect with a checkpoint. It is in one lane at any time. Calls, loans and private work each take their objects into a side lane and bring them back the same way.
>
> **Network.** Validators exchange signed digests of their state while they work (previews) over a self-organising, latency-aware gossip network with random long-range links. They find differences by Merkle reconciliation and mend them by delta replay. Their attention is bounded: spent on whoever is aligned, proven and keeps their pace, and always in part by lot. They attest subtrees of the state incrementally and asynchronously.
>
> **Checkpoints.** A checkpoint is established by the first validator to reach it on a verifiable path. A line shortly before it settles who goes ahead; the others trail and verify it against their own calculation. No votes are counted; confirmations aggregate by themselves. Each checkpoint locks in the picture of all previews and branches and commits to everything before it. So confidence grows monotonically, and there is no finality.
>
> **Membership and rules.** Validators are a standing set, admitted by the conditions of governance. Governance runs on the same path as everything else: its votes are objects in the lanes, and what it settles holds from an epoch on. Misbehaviour is attributable, proven by self-contained evidence, and slashed at once. Privacy is a property of each object.

In one line: ***validity by proof, order by ownership, convergence by gossip, confidence by accumulation.***

**How much of it runs today** (2026-12-29, §0.3): the proof decides whatever the number; objects locked in lanes, unlocked by their users, and the gossip rule; calls in execution lanes; the limbo lane; the sender sees with whom a payment is shared; whoever follows calculates along (whole pieces); crossing between lanes at the checkpoint; the candidate line and its trail; one row of checkpoints, and who is in for which; 80%; leaderless; strands as hash chains; Micro-DAG, Macro-DAG and Execution DAG; attested, deterministic transitions of one bytecode; the same state from the same strands; slashing for two pieces for one number; governance by transactions for accepted code and subnets; all with the software TEE. ☐ Designed only: sections (R-167); previews (R-149); beacons as others see them, and the gap (R-173); the self-organising gossip (R-151); attention (R-157); attesting subtrees (R-152); checkpoints that lock in the previews (R-154, R-156); epochs as the ground (R-167); random values nobody chooses (R-142); privacy and private lanes (P-19).

| | Decided by | Not by |
|---|---|---|
| **What is true** (validity) | The proof: the report of the hardware over accepted code, and the calculation of whoever follows | Votes, stake, majority |
| **What comes first** (order) | Whoever a thing belongs to, version by version; for what many use, what the strands name and a random value | A leader, time of arrival, agreement of all |
| **Which checkpoint counts** | The first on a verifiable path; who is the fastest shows at the candidate line | Votes, signatures, a drawn turn |
| **That all have the same** (convergence) | Taking in the same strands | Moving in step |
| **How sure one can be** (confidence) | How many have woven over it, and how often | A moment called final |
| **Who takes part** (membership) | The conditions of governance | Rotation, epochs |
| **Which rule holds** (governance) | Votes, 80% for now, counted on the same path, from an epoch on | Whoever is fastest, whoever has more machines |
| **Who pays for a cheat** (accountability) | Evidence that stands by itself | Accusation, votes |

#### What it promises, by the names research uses
| Property | In plain words | Rests on | |
|---|---|---|---|
| **Validity** | Nothing false becomes part of it | Attestation, accepted code, calculating along | Built; ☐ apps that go by the proof first |
| **Determinism** | Same inputs, same result | One bytecode, no clock or order of arrival as input | Built |
| **Non-equivocation** | One piece for one number | Strand key in the enclave; checkers approve one only | Built for the software TEE |
| **Convergence** (*strong eventual consistency*) | Same strands, same state | One writer for each thing; additions in any order | Built, tried in many random orders |
| **Conservation** | No money comes or goes | Every node adds up for itself | Built |
| **Durability** (*monotonicity*) | What is true is not taken back | Append-only, hash links | Built; ☐ §1.0k |
| **Accountability** | Whoever cheats can be named and proven | Signatures that name network, place and thing | Built for two pieces with one number; ☐ false proofs |
| **Progress of each home** (*non-blocking*) | Nobody can hold up another | Strands need nobody's answer | Built, for strands and checkpoints |
| **Dissemination** | Whatever one honest one has reaches all | Gossip with far connections | Built from each to all; ☐ §1.0f |
| **Uniqueness of an object** | It is never in two lanes, and no version of it is used twice | One version, one use; what the established checkpoint has woven in counts (§1.4a) | Built; ☐ one test of crossings while others are silent is open (R-184) |
| **No control by a validator** (*censorship resistance*) | None can hold back, put first or freeze what belongs to somebody | Every home of the lane has what was signed, and any of them can enter it (§1.4a, U5) | Built; ☐ the random value for head to head (R-142) |

**What is assumed** (the *system model*): messages may be late, lost or in any order, but whoever is honest can in the end reach the honest (*asynchronous network, eventual delivery*). Any number of validators may cheat without making something false true (*Byzantine faults, no bound for validity*). For what may happen only once in the network, more than half of those present have to be honest and reachable. The hardware keeps its key, the accepted code is right, and signatures and hashes cannot be forged.

#### All insights of 2026-12-26 and their terms
| What is meant | Term used here | Usual term in research and engineering |
|---|---|---|
| Everybody has the same sealed environment and can work out the same | Reproducible environment | *Deterministic replicated execution in attested enclaves* |
| The hardware proves what ran | Proof of Uncorruption | *Remote attestation* |
| A validator's own copy of an approved environment, sharing what it does with all in its lane; its own DNA | Home | *Replica of a state machine* |
| An environment that governance has approved and anybody can reproduce; what is locked in it is stored by all its validators | Lane | *Replicated, attested execution environment* |
| Everything on the chain: it lies in one lane, in one version, and moves by the signature of whoever it belongs to | Object | *Versioned object with an owner* |
| A lane set up for one piece of work, which takes its objects along and gives them back | Side lane: execution lane, loan, private lane | *Escrow with a time limit* |
| Where the validators hold the objects of a lane that governance has taken off | Limbo lane | *Quarantine* |
| Within and between lanes side by side | Dual-DAG | *Partial order in a directed acyclic graph* |
| The fastest goes ahead, the others follow by checking | The path | *Leaderless, asynchronous progress* |
| One honest one is as right as a thousand | The proof decides | *Validity by proof, not by quorum* |
| Never finished, only forward | No "final" | *Append-only log, eventual consistency, monotonic confidence* |
| Everybody sees the honest state of the others while they work | Preview | *Speculative state digest, frontier gossip* |
| It goes through all by itself | Ripple | *Epidemic (gossip) dissemination* |
| Near by nature, like DNA | Neighbourhood | *Self-organising, latency-aware overlay network* |
| Tell a few around the world first | Far connections | *Random long-range links (small-world network)* |
| Nobody rules what came first | Order by closeness | *No total order; causal order only* |
| A place in the calculation from which others can go on | Bookmark | *State anchor, resumable snapshot* |
| A bookmark as others see it, who come to that place later | Beacon | *Progress announcement*. Not the random value of a checkpoint, which research calls a *random beacon* |
| Those behind who watch and calculate | Baggage | *Trailing verifiers* |
| How far the fastest is ahead, and how far one can compare | Gap, margin | *Lead; comparison window* |
| The way between two bookmarks | Section, splice | *Segment; segmented parallel verification* |
| Attention is a limited resource | Budget of attention | *Bounded verification bandwidth* |
| The fastest cheater wants all eyes | Attack on attention | *Attention capture by preferential attachment* |
| Look at whoever is aligned, proven and keeps my pace | Factors | *Multi-factor peer scoring, pace-matched peers* |
| Let go and take in | Pruning the tree of previews | *Pruning and grafting* |
| Found by running, kept up by governance | Official weights | *Governed adaptive parameters, feedback control* |
| Always look at some by lot | Drawn share | *Random exploration* |
| Everybody signs where it is; the past is contained in it | Looking forward | *Forward-only, cumulative attestation* |
| Each has its own part of the picture | Picture | *Partial view* |
| Laid together they give the whole | The large picture | *Join of partial views (monotone merge)* |
| As many correct validators in it as attention allows | What pruning is for | *Coverage maximisation under a bounded budget* |
| All holds each other | Harmony | *Balanced feedback between independent rules* |
| Find the place that differs and patch only that | Patching | *Merkle reconciliation, delta replay* |
| Carry the state of others along | Watching | *Shadow replica, watchtower* |
| Everybody signs off as it goes, from its own position | Signing off branches | *Incremental, asynchronous attestation* |
| Roots where they are needed most | Harmony of the tree | *Adaptive replication and coverage* |
| The ball of vines | It tightens | *Cumulative, interlocking commitments* |
| Warnings that are always heard | Flags | *Prioritised out-of-band alerts* |
| Ignored and not blocked | Ignoring | *Local, subjective peer exclusion* |
| Slashed already when it tries to come back | Slashed on the honest path | *Accountable safety, slashing by self-contained evidence* |
| In once and accepted, no change with time | Registered once | *Standing validator set, no epoch rotation* |
| An epoch only measures | Epoch | *Unit of logical time* |
| Out of the public path and back as a signed object | Private lane | *Off-chain execution with state locks and attested commit* |
| Where it all begins: a document, released by anybody | Genesis | *Genesis configuration, trust anchor* |
| Shortly before the checkpoint it is known who is the fastest | Candidate line | *Contention avoidance by early announcement, random tie-break* |
| What a home has done, one piece after the other, as a thread of the whole | Strand | *Per-writer hash chain* |
| Where the pieces join, each with its fingerprint; laid by previews and checkpoint | Rails | *Segment commitments* |
| Each has taken hold of strands on its way and brings them in | Poles along a track | *Verifiers holding verified segments* |
| All lay down what they have at the same time, in any order | Coming in side by side | *Parallel catch-up; conflict-free merge* |
| Slow, silent or caught: slows nobody, and its last beacon stays in the picture | Dropped baggage | *Pruned peers, retained last state* |
| Who is in is settled for each checkpoint anew; who was dropped can be in with the next | In, checkpoint by checkpoint | *Per-checkpoint participation set* |

#### All other terms of AEVOR
| Group | Term | What it is | Usual term |
|---|---|---|---|
| **Base** | Validator | Registered, with stake and an approved environment; has a home in its lane, checks and signs off | *Replica, node operator* |
| | Follower, full node | Keeps the whole state and checks it, confirms nothing | *Full node, observer* |
| | Client | Checks answers against proofs without keeping the state | *Light client* |
| | Producer | The validator whose strand it is | *Proposer of its own chain* |
| | Checkers | Those drawn to look at the proof of a piece | *Sampled committee, attesters* |
| | Certificate, settled | **Version 2's words,** used by the running node: two thirds of the checkers have found the proof good. In version 3 nothing waits for a number (§1.7) | *Quorum certificate on evidence, not on results* |
| **State** | Partition | One of 65,536 parts of the state | *Shard key range* |
| | Object, account | What has an owner, a version and a place | *Resource, owned object* |
| | Maker | The contract that made an object and sets its rules | *Type issuer* |
| | State root | One hash for the whole state | *Merkle root, state commitment* |
| | Named view | What a home counts of others: only what its strand has named | *Causal cut* |
| **Crossing** | On its way | Declared and locked in the lane it comes from, not yet arrived | *Escrowed, in flight* |
| | Checklist | What has to hold before it crosses | *Precondition verification* |
| **Execution** | Micro-DAG | What touches the same objects, one after the other in an execution lane; everything else side by side | *Dependency graph, conflict graph* |
| | Macro-DAG | Strands and what they name | *Block DAG* |
| | Execution DAG | Which contract called which | *Call graph, trace commitment* |
| | Declaration | What a transaction says beforehand that it touches | *Access list, read-write set* |
| | Loan | An object goes into the execution lane of a call elsewhere, and comes back | *Distributed lock with a time limit* |
| | Locks for one call | All at once, at one place in the order (§1.5) | *Atomic multi-object locking* |
| | AevorVM, `aevor-ir` | The machine for the one bytecode; the layer for the languages | *Virtual machine; intermediate representation* |
| | Trial run ☐ | Finds out what a transaction touches | *Simulation, access-list generation* |
| **Proof** | Evidence, report | What the chip signs about code and result | *Attestation quote* |
| | Measurement | Fingerprint of the code that runs | *Enclave measurement* |
| | Accepted code | What governance has approved | *Allow-list of measurements* |
| | Security version | Below it, hardware is not accepted | *SVN* |
| | Strand key | Made in the enclave, never leaves it, signs each place once | *Enclave-bound ephemeral key, monotonic counter* |
| | Software TEE | AEVOR's own, for testnet only | *Simulated TEE* |
| **Time** | The chain's time | Measured in the enclaves, counted from a third of the stake up | *Byzantine-tolerant logical clock* |
| | Checkpoint | The picture of all branches and previews | *Consistent snapshot* |
| | Candidate line | A line shortly before a checkpoint, two ripples as a first value (§1.8c) | *Pre-announcement window without election* |
| | Candidate | Whoever comes to that line first on the true path. The fastest, chosen by nobody, dropped as soon as it proves false | *First ready proposer* |
| | Trail | All who come to the line with the same state, each behind those it has found there. One list, the same for everybody; nobody follows it | *Signed arrival list* |
| | Head to head | Several came together, before they could hear of each other. A value fixed beforehand settles which stands first | *Random tie-break* |
| | Tree of previews | What one watches of others beside its own path, as far as its attention goes (§1.0n). Not the tree of branches, which is the state (§1.0g) | *Peer sampling view* |
| | Pruning | Letting go in the tree of previews: whoever has something else and cannot prove it, shows no progress, or cannot be compared any more. Never in the state | *Pruning and grafting* |
| | Height | The number of a checkpoint; order and nothing else | *Sequence number* |
| | Covered | A checkpoint has taken it in | *Included* |
| **Network** | Present | Registered validators that show themselves; settled checkpoint by checkpoint (§1.8f) | *Live view, membership view* |
| | Share | What of each validator may wait to be read | *Per-peer quota, back-pressure* |
| | Two in a row | The condition for absent ones leaving the list | *Two-chain commit rule* |
| **Trust** | Level: 2, 10, 33, 67% | How much of the stake has followed; for users only | *Confirmation depth by stake* |
| | Corruption, uncorrupted | A result that is not what the rules give; one that is | *Safety violation; integrity* |
| | Uncorrupted Frontier | The newest checkpoint with the proven pieces on top | *Verified frontier* |
| **Economy** | Gas, fee | Work done, bytes signed, bytes stored; price by the second | *Metered execution, dynamic base fee* |
| | Bound stake | Cannot be taken out for 14 epochs | *Unbonding period* |
| | Share of work ☐ | Whoever is ready takes up what lies in the lane | *Work stealing* |
| **Randomness** ☐ | Value of a checkpoint | Made by all enclaves together, fixed before, known after | *Threshold verifiable random beacon* |
| **Privacy** ☐ | Five levels | Belongs to the object | *Per-object confidentiality labels* |
| | Mixed privacy | Several levels in one transaction | *Information-flow control (highest level wins)* |
| | Secret-shared | No enclave ever holds the whole | *Threshold secret sharing, MPC* |
| **Governance** | Environment | TEE, version, settings: approved as one | *Trusted computing base* |
| | Subnet | A network of its own with the same software | *Sovereign chain, app-chain* |
| | Rules by version | Every place goes by the rules of its time | *On-chain versioned configuration* |

#### Words we do not use, and what to say instead
| Not | Why | Instead |
|---|---|---|
| Final, finality | There is no such moment (§1.0e) | *True by proof; followed by so many; how tight* |
| Vote on a result, quorum | Results are not voted on | *Confirmation, signing off* |
| Leader, elected proposer | Nobody rules. For one checkpoint somebody goes ahead, because it is first (§1.8c) | *Candidate; whoever is first on the true path* |
| Round | Nobody moves in step | *Place in a strand; checkpoint* |
| Majority decides | Not on what is true, nor which checkpoint counts | *Governance has voted (80% for now)* |
| Validator rotation | Validators do not change | *Registered, present* |
| Days | Epochs measure | *Epochs* |
| Groups of validators | Nobody assigns them | *Neighbourhood* |
| Block | There is no one chain of blocks | *Piece, strand, checkpoint.* (In the API "block" is a checkpoint) |
| Network split, both parts, side chain | There is one true path and one row of checkpoints (§1.8f) | *Not heard for a while; dropped; in again with the next checkpoint* |
| Price of a lane, its own price | There is one global price (§5.1) | *The global price as it stood at the checkpoint the piece names* |

(The usual terms are chosen by the model. Where one fits only nearly, the plain words count.)

### 1.0n Attention is limited: whom to preview
**Canonical (owner, 2026-12-26).** ☐ Not built. Makes §1.0f and §1.0i more exact: nearness is one factor and not the only one.

**Looking costs something.** Nobody can preview everybody all the time. What a validator can follow beside its own work is a valuable and limited resource. So it matters whom it spends it on, and that is exactly where somebody can try to abuse it.

**The attack on attention** (*popularity attack*). Somebody is the fastest, or says so, and all look at it. If everybody previewed whoever is fastest, the fastest cheater would have the attention of all, and nobody would be looking elsewhere. **So speed is taken into account and never trusted blindly.** The same holds for nearness, and for being known.

**What counts, taken together:**

| Factor | Question | How it is known, and not merely claimed |
|---|---|---|
| **Aligned** | Has it had the same as I, at the same places? | Compared fingerprints, and proofs that held |
| **Speed compared with mine** | Does it go at my pace, a little ahead or behind? | From places that are *proven*, over time. What it says of itself does not count |
| **Height** | Is it where we can compare? | Its place in the strands and checkpoints |
| **Status** | Is it present, does it make progress, is there a flag against it? | The state of the previews |
| **Nearness** | Do I hear it soon? | Measured |

**First comes who is aligned, has been proven, and keeps my pace.** Among those, whoever is near. Neither the fastest nor the nearest has a claim to be looked at.

**The rules for pruning the tree of previews:**
1. **Each has a budget of attention,** as large as its machine has room for beside its own work. Own work comes first. No fixed number for all.
2. **Let go** of whoever has something else and cannot prove it, of whoever has shown no progress for long, of whoever has become too far ahead or behind to be compared, and of whoever has a flag that holds.
3. **Take in** whoever fits better by the factors, and begin with little: a newcomer earns more attention by being right, place by place.
4. **Nobody gets more than its part.** However good one is, it never takes the attention of the others.
5. **A share is always drawn,** from all, whatever the factors say. There the very fast, the slow, the far and the new have their turn.
6. **Looked over again and again,** as the network changes. Nobody has a place for good.

| Is it sound? | |
|---|---|
| Somebody is right for long, wins attention, and then cheats | Attention is no trust. At the first place that differs it stands out, and to those who know it best first |
| Somebody claims to be fast | Only proven places count |
| **All whom I look at are wrong in the same way as I** | This is the one danger of looking at those who are aligned: whoever is wrong finds those who are wrong as well, and feels confirmed. **The drawn share is what shows it.** That is why it may never fall away |
| Several cheats confirm each other | They are aligned only among themselves. With the honest they differ at the first false place |
| Nobody looks at the slow or the unknown | Where few watch, more are drawn (§1.0g), and every piece has its drawn checkers (§1.7). Being seen does not depend on being liked |
| Two choose differently, do they get different results? | No. Whom I look at is no input of any calculation (§1.0i) |

**So popularity is not a danger to the network,** as long as attention is spent by these rules.

**The weights are found and kept up, not fixed (owner, 2026-12-26).** How much each factor counts, how large the drawn share is, and the most that one may get, nobody writes down once and for all:
1. **They come from running.** First the baselines are taken, then comes the first test run, and only after it are weights sought (owner, 2026-12-26). Tests, and later the network itself, show what works: how fast the ripple goes, how much of the picture is covered, how soon something false is noticed. The checkpoints keep the picture from which this can be read (§1.0j).
2. **Governance maintains the official weights.** They stand in the state with their version, like the other rules.
3. **Governance may work by epochs, for security:** at most one change of weights in an epoch, known beforehand and the same for all. If one was not good, the next epoch puts it right.
4. **Within them each adapts by itself** to what it measures, as its machine and its place in the network allow.

*Is it sound?* Yes, because weights steer attention only. They are no input of any calculation, so different weights at two nodes never give two results, and a bad weight makes the network look less well but never wrong. Somebody could try to bend the measurements to get better weights for itself. Therefore two things may only be moved within limits that governance cannot lift by a change of weights: **the drawn share never falls to nothing, and no one ever gets all.** (These limits are the model's.) ☐ R-157: a model gives the first values, running gives the rest.

*Terms:* attention budget = *bounded verification bandwidth*; attack on attention = *attention capture by preferential attachment*; whoever keeps my pace = *pace-matched peers*; the factors = *multi-factor peer scoring*; letting go and taking in = *pruning and grafting*; the drawn share = *random exploration*; all wrong alike = *echo chamber, correlated peers*; proven places over time = *verifiable throughput*.

### 1.0o Harmony: how all of it holds each other
**Canonical (owner, 2026-12-26).** This is where §1.0 to §1.0n come together. ☐ As a whole not built.

**Not a dilemma but a harmony.** Blockchains are usually described by a trilemma: secure, fast, open to many, and only two of them at a time. That is so where security comes from many repeating and agreeing on the same work. Then every gain on one side is a loss on another. Here security comes from the proof, speed from everybody working at home, and openness from nobody having to be waited for. **They no longer pull at the same rope.** What would pull apart is held together by a rule for each pair:

| Would pull apart | Is held by | So that |
|---|---|---|
| The fastest and the slow | Nobody waits; the others follow by checking (§1.0) | speed costs nobody their place |
| Going ahead and being sure | The proof at once, the trust later (§1.0a) | nobody has to choose between the two |
| Freedom of each and the same state for all | One lane, one version, one use for each object, and one order for all (§1.4, §1.4a) | no agreement is needed |
| Near and far | Neighbourhoods and a drawn share (§1.0f, §1.0i) | quick, and never an island |
| Looking and working | A budget of attention, own work first (§1.0n) | checking slows down nobody |
| Trusting the known and staying open to the new | Aligned first, always some by lot (§1.0n) | no circle closes on itself |
| Openness and private data | Signed objects that go out and come back (§6.2a) | both on one chain |
| Going ahead at home and relying on others | Within a lane as soon as the lane has it, between lanes at the checkpoint (§1.5) | nothing false reaches anybody |
| Letting everybody in and keeping cheats out | Registered once; ignored and slashed on proof (§1.8a, §1.0j) | nobody has to guard the door |

**Everybody looks forward.** (Owner, 2026-12-26.) Nobody goes over the past again, and no signature reaches back to it. The fastest signs ahead, the others sign where they are, and all of them move on. What is past is simply *contained* in where somebody is now, because it came through it to get there.

1. **The fastest signs away ahead.** Its previews show where it is.
2. **Each of the others is at its own place,** at a time of its own, and shows that too. So at any moment the previews together show many places at once: not everything, but always more.
3. **Each has a picture of its own,** as large as its attention allows and pruned by the rules (§1.0n).
4. **As more come to a checkpoint, the picture grows.** The pictures of all overlap. Where they overlap they match, by nature, since there is only one true path. Laid together they give the large picture that no one of them has by itself.
5. **The next state takes in what has come by then,** and all go on. Nothing waits until the picture is complete. The ripple runs on.

**What the rules for the previews are there for:** that this picture always holds **as many correct validators as it can,** with the attention there is. That is what a limited resource should be spent on.

**The state of the previews is itself a part of the security.** Not only proof and stake protect AEVOR, but also that so many look, from so many places, at the edge where it is growing. A false place does not match in every picture in which it appears, and is seen there and then, not when somebody goes back one day to look.

| Is it sound? | |
|---|---|
| Contained is not examined again | Right, and it need not be. Whoever has come through a place has checked it on its way. That stays true. Its later signature says: *I have come this far on this path* |
| Somebody begins later, from a checkpoint | It has not come through what was before. It counts from the place where it began, and says where that was |
| Do the pictures together show everything? | Not by themselves. If all looked at the same ones, there would be a hole. That is why few watchers draw more (§1.0g) and a share is always by lot (§1.0n) |
| Two pictures do not match where they overlap | Then one of them has something false or is missing a piece. The proof shows which (§1.0c) |
| The same one is seen in many pictures | It counts once |
| Does it cost more and more? | No. Each names its newest place only. What came before is in it |

**The rules of harmony.** The rules for pruning (§1.0n) are the first that were found by looking for this balance: a budget, letting go, taking in, a part for each, a share by lot, looking again. More will be found. Each has to pass the same questions: *Does it hold up anybody? Can somebody win by it who should not? Does it ever decide what is true?* Only if the answer is no three times does it belong here.

**What this does not say.** It does not say that the trilemma has been proven wrong. It says that its reason does not apply here in the same way. Three things still have to be paid for: every node keeps the whole state for now (§2.2), a validator needs approved hardware, and one has to trust its maker (§1.15). Whether the harmony holds among many separate machines only a model and then a real network can show.

*Terms:* everybody looks forward = *forward-only, cumulative attestation*; a picture = *partial view*; the large picture = *join of partial views*; as many correct ones as possible = *coverage maximisation under a bounded budget*; harmony = *balanced feedback between independent rules*.

### 1.0p Beacons, baggage and the gap: why being the fastest is no threat
**Canonical (owner, 2026-12-28).** ☐ Not built, but for the trail at the candidate line (§1.8c) and the last beacon of whoever dropped out, which stays (R-182; ☑ 2026-12-29). It brings together §1.0, §1.0c, §1.0n, §1.0o and §1.8c.

**The fastest does not go unchecked.** Everybody is interwoven by the rules, and all move alongside the one true path. Whoever goes ahead has others behind it who watch its state and calculate. That is its **baggage**: acknowledged, and no burden. It slows nobody down, neither the one ahead nor those behind. Nobody trusts the fastest blindly, and nobody follows it.

**Everybody sets beacons as it goes.** A beacon is a bookmark (§1.0c) as others see it: *here I was, with this state.* Those behind take it into their own picture. When they reach that place themselves they hold their own state against it. So whoever is behind does not stall anybody and is not lost either: it brings its own picture along, with what it saw, true ones and caught cheaters alike, and lays it to the others at the checkpoint.

> **The margin is a rule, for both ends (owner, 2026-12-28).** *"Stalled nodes don't affect the network, we don't wait for them if they are stalled. … There is for the fastest a margin, and for the slowest one as well. Anyone breaking that margin is breaking the rules, and slashed, and dropped baggage."* (Shortened, spelling put right.)

**Dropped baggage.** Whoever is slow, drops out, stands still or is caught cheating slows nobody down. It stays in the state of the previews with what it had accomplished up to then.

> **Dropping out stalls nobody (owner, 2026-12-29).** *"Someone dropping connection doesn't stall anyone. It is reported right away, instantly, like cheaters. Someone going in and out, they can do some; it's not stalling, no one cares, they work on what they can. … Someone dropping and rejoining doesn't stall, as long as they are within the margin established by rule. If not, they don't come back in, and it's reported just like cheaters."* (Shortened, spelling put right.)

So how long somebody is away is no question for anybody else, only for the one who is away: within the margin it goes on, beyond it, it is out for this checkpoint. ☑ Measured the same day: with one of four gone a payment is known to all others as soon as before (§0.1). ☐ *Reported right away:* today a checkpoint notes it after 10 seconds and three checkpoints; with flags it is told at once (R-154).

| Who | What becomes of it |
|---|---|
| Slow, and true, within the margin | Keeps its place and stays in order. Arrives later and confirms then |
| Beyond the margin, ahead or behind | Has broken the rules: it is slashed, and it is dropped baggage, out for this checkpoint (§1.8f). Nobody waits for it |
| Dropped out or standing still | Is let go from the attention. Its last beacon stays in the picture, and what it did stays true. As long as it is within the margin and the rules it can show itself again and has its place; after that it can be in again with the next checkpoint (§1.8f) |
| Caught cheating | Is let go at once, out for this checkpoint, and slashed on proof. Its false beacon stays in the picture, with the proof |
| True, and still in order | Knows the others who are. They are the trail (§1.8c) |

**The gap.** Between the fastest and the others on the true path lies a gap. The rules for it:
1. **The fastest may be as far ahead as the margin allows.** Nobody behind makes it wait (§1.0, point 1); the margin is a rule that it keeps itself, like all others.
2. **It leaves beacons all along the gap,** so that everybody behind, at whatever place, has something to hold its state against.
3. **The gap has a margin, for the fastest and for the slowest.** Within it one can compare, and there one looks. Whoever breaks it, ahead or behind, breaks the rules: it is slashed and becomes dropped baggage. The network goes on without it. (This said that it is "no judgement" and about attention only. That was the model's.)
4. **Some always look beyond the margin,** drawn by lot (§1.0n, rule 5). So whoever runs far ahead is never without eyes.
5. **What lies in the gap is shown as it is:** proven, and calculated along by so many so far. Whoever uses it decides (D18).

**So the rules define, constrain and interweave, and all weave on towards the checkpoint.** Pruning is what keeps this light. It lets go of baggage that no longer helps to see, and never of anything in the state.

**The dilemma, and how pruning settles it.** (Owner, 2026-12-28: *"marginal rules or the pruning rules … for the dilemma we have, which is around the pruning rule"*, and later that evening: *"our own dilemma of resources for preview, each preview's splices"*.) Everybody should be seen by as many as possible, and each can look only at as much as its machine has room for beside its own work. To look at a preview costs the calculation of its splices. Whoever looks at too few lets something false run on unseen; whoever looks at too many stands still itself. No single number is right for both, so it is not left to one:

| Rule | So that |
|---|---|
| Own work first; a budget for the rest, as large as the machine has room (§1.0n, rule 1) | looking slows down nobody |
| Splices instead of whole branches, each taken by several, first those that nobody has looked at yet (§1.0c, §1.8b) | the same room covers more |
| Let go of whoever no longer helps to see: false, standing still, or beyond the margin (§1.0n, rule 2; the margin above) | the room goes to where one can compare |
| Some always by lot, beyond the margin too (§1.0n, rule 5) | nobody runs on without eyes |
| One margin for all, from the baselines, settled by governance for an epoch. What one *looks at* may differ, what is *punished* may not | nobody is let go by somebody's mood, and each can save its room without harming anybody |
| The last beacon stays in the picture (☑ R-182), and what was shared stays in the lane (§1.4). Whoever was silent may show itself again within the margin and the rules, and whoever was dropped can be in again with the next checkpoint (§1.8f) | letting go loses nothing and is never for good |

How it is worked out, step by step: [35](35_ALGORITHMS.md), A10, A14 and A16.

| Is it sound? | |
|---|---|
| A cheat runs far ahead, beyond the margin, so that nobody compares | The drawn ones look there, its beacons lie open, and everybody who gets to that place finds them. At the checkpoint it counts for a node only if that node's own calculation gives the same (§1.0a) |
| A cheat sets no beacons | Then it shows no progress and is let go. A strand without them can be calculated from its beginning all the same |
| An honest one is slow | Within the margin nothing happens to it. Beyond it the rule holds for it too, as for whoever vanishes (§1.8: no exception for outages). What it did stays true, and it can be in again with the next checkpoint (§1.8f) |
| Does the margin decide what is true, or who the candidate is? | Neither. What is true is told by the proof and one's own calculation. The margin says who keeps to the rules |
| Can the margin differ from node to node? | What one looks at can (§1.0n). What is punished cannot: it is one number for all, settled by governance for an epoch, and what broke it has to be shown by what is signed, like every punishment (§1.0d) |

**The margin, how close beacons lie, and all other weights come from the baselines,** then the first run, and governance keeps them up (§1.0n, §1.17 step 4). None is written down before it has been measured. **What it costs and how it is shown** stands already: slashed only on proof (§1.0d); behind, as whoever vanishes, 1% the third time, with no exception for outages (§1.8; owner, 2026-12-25); in front, as whoever goes first with something wrong or competes knowingly (§1.0a, §1.8c). Being cut off is no cheating by itself (§1.8f). (Points 4 and 5 of the gap are the model's reading of the owner's words.)

*Terms:* beacon = *checkpointed progress announcement*; baggage = *trailing verifiers*; dropped baggage = *pruned peers, retained last state*; gap = *lead over the verifying set*; margin = *comparison window*.

### 1.1 Corruption detection is attestation verification — NOT re-execution
**Canonical, with one addition (owner, 2026-12-26):** for the branches it follows, a validator calculates along (§1.0, §1.15). What this section rules out is that *everybody* repeats *everything*. A verifier establishes correctness by verifying the producer's TEE
attestation and checking its enclave **code measurement** against a network-agreed
registry. This costs the same however much the piece did, and requires no re-execution.

**Evidence** (measured 2026-12-25 on one laptop, `BENCHMARK_LEDGER.md`). Checking the proof of a piece takes half a millisecond, running it again 45 to 1,300. The whole check of a piece, applying it included, is 35 times cheaper
than running it again on one core. With storing it was 2.0 to 4.5 times; the checkpoint has become more than twice as fast since (R-136). Using re-execution as the mechanism would
reintroduce the O(N) execution cost Proof-of-Uncorruption exists to remove.

**Supersedes.** Any text implying validators re-execute to detect corruption. A
re-execution primitive was built, measured, found anti-scaling, and reverted. An
*optional, sampled* re-execution quorum remains available as defence-in-depth
against a compromised TEE — a tunable dial, not the mechanism.

### 1.2 Balances: strands state changes, checkpoints prove totals
**Canonical (final review).** A piece says what it adds to and takes from each account, bound by a commitment in the signed body. It never states a new total,
because payments from other strands may arrive in between. Built 2026-12-25, for stake too.

No piece carries a state root. One root over **everything** (objects, balances, stakes, nonces, code, settings) is worked out per checkpoint (§4.1). A piece signs only a hash of what it changed.
So light clients get proofs for balances too, without slowing any strand. This replaces the earlier rule that balances stay outside the root: the cost measured then
(+112–136%) came from doing it for every batch.

### 1.3 The attestation body binds the producer
**Canonical.** The signed body binds the producer, the piece's position (network, height, ledger), the state change, and
commitments to its transactions, reads, balances, stakes, nonces, contract code, call flow and settled fees. A piece's
claimed producer must equal the attested one, and slashing attributes only to the attested producer.

**Evidence.** Without this binding, `LaneBlock.producer` was attacker-mutable
metadata used as the slashing offender: an attacker could submit a deliberately
invalid piece labelled with a **victim's** id and have the victim slashed. Fixed and
regression-tested (`lane_cannot_be_attributed_to_a_victim_validator`).

**Supersedes.** Any description of piece attribution as metadata alongside the
attestation.

### 1.3a The Dual-DAG, the Execution DAG and the execution lane
**Canonical** (whitepaper §4; this record left it out until 2026-12-25). With the execution lane: owner, 2026-12-28. Three graphs, each at its own level. None of them needs a vote or a leader.

| Graph | What it connects | In the running code |
|---|---|---|
| **Micro-DAG** | What is to run, by the objects it touches. What touches the same goes into the same **execution lane,** one after the other. Everything else runs beside it, in execution lanes of its own | `DependencyAnalyzer::execution_waves`, used by `aevor-execution/src/composed`. Programs, deployed contracts included. Payments since 2026-12-25: they depend only on their sender's account, so different senders run side by side (`node/src/engine/payments.rs`). ☐ Staking, deployments, and payments of senders who also do something else in the same piece run one after the other. ☑ Since 2026-12-29 a call takes all it needs into its execution lane at once, from whatever lane (§1.5; `node/src/engine/calls.rs`) |
| **Execution DAG** | Within an execution lane: which signed call called which contract, and which contract that one called | AevorVM records each call as it happens (`CrossContractTracer`). The hash (`flow_commitment`) is signed with the result: the same result by another path is not the same piece. What depends on what between transactions is not repeated there; it follows from their order and the objects they declare, and both are signed |
| **Macro-DAG** | The strands of all homes in all lanes. Each piece names the one before it and what its home had taken in of the others. **That gives the order** (§1.4a, U6) | `LaneHead.previous`, and the checkpoint it builds on (`base`, `on`). `in_order` follows it, so all nodes get the same state in whatever order pieces arrive. ☑ Since 2026-12-29 a piece also names what it has taken in of every other strand since that checkpoint (`names`). Where two had not seen each other, a value that is the same for all picks: ☐ the fingerprint of the checkpoint, until there is the random value (§1.7a). Pieces are merged in that order, each of them on all cores: accounts lie in 16 parts that are changed side by side. `aevor-dag/src/macro_dag` is an earlier form and not used for it |

**Conflicts are never refused, only ordered.** Several crates and guides still said that the second of two is rejected; that was the rule before R-46 (§1.11). Two signatures of *one* person for *one* version are no conflict but an attempt to spend twice: one of them never was (§1.4a, U4 and U8).

**Signatures are checked once in each home,** by the accepted code, when a payment comes in with the gossip and before anything is done with it; the list of what waits belongs inside the TEE like the strand key. What stands in a piece of somebody else and is on the home's own list already is not checked a second time. What comes from anywhere else is. ☑ Many come in side by side, on all cores, and nothing else waits for that. (Who has to check what, and what it costs: §2.0.)

**A validator and the state of the chain are two things.** A validator runs what has come to it and waits for nobody; more strands do not slow it. The state of the chain is what all strands together changed. Every node merges it, and calculates along only what it follows (§1.0).
**The Uncorrupted Frontier** is the newest checkpoint with the pieces on top of it.

**What goes from lane to lane, seen by each graph** (owner, 2026-12-26: not only payments). The one way across is in §1.5: declared, locked, looked at, arrived at the checkpoint.

| | Within a lane: as soon as the lane has it | Between lanes: at the checkpoint |
|---|---|---|
| **Micro-DAG** | Sorts what is to run into execution lanes | An execution lane may take objects from several lanes; there it is the same |
| **Macro-DAG** | Strands name each other as they go | A checkpoint carries across what the strands of one lane have sent to another |
| **Execution DAG** | Calls between contracts, as one signed graph | The contracts of other lanes are in the same execution lane while the call runs. So it stays one graph |
| **AevorVM** | A program reads and writes what is in its execution lane, runs to its end and never waits in the middle | It begins once everything it needs is there |
| **Looking elsewhere** (`LookAt`, `LookInfo`) | — | Shows the state of the last checkpoint. So it can be a moment old, and never false |
| **Payments, objects, private lanes** | As soon as the lane has it | The same way |
| **Staking, registration, rules** | — | Booked with the checkpoint anyway (§1.8a) |

☑ Built between lanes since 2026-12-29 (R-184). ☐ Private lanes (P-19).

### 1.4 An object is locked in a lane, and its user unlocks it
> **The owner, 2026-12-28** (shortened, spelling put right): *"Who holds a payment? I said lanes. A home is for validators, but users, those transacting, may not be a node or validator. It's locked in a lane. It has to be unlocked; they gossip to that lane first to move it. A user unlocks on a lane, gossips, it moves there. There isn't a validator's home on the lane who locks it or controls it. They can switch lanes."*
> *"Lanes are set by governance: an accepted environment, a replicable environment. Homes are the validators' homes. Each lane stores a locked object, because these are approved environments that can validate the work within the design. Each is a platform, accepted by version."*

**Canonical (owner, 2026-12-28).** Everything on the chain is an object: money, a contract and what it stores, a thing that belongs to somebody, a name, stake, a vote. All of it goes the same path.

| | What it is |
|---|---|
| **Lane** | An environment that governance has approved: a platform at an accepted version, with the accepted code, that anybody can reproduce (§1.0b, §1.7b). Its validators store what is locked there. They can check the work on it, because they all have the same environment |
| **Home** | A validator's own copy of that environment: its machine with its enclave. *"A home spreads it across the lane"* (owner). **A user has none and needs none** |
| **Object** | It lies in exactly one lane, in one version |
| **Locked** | Nobody can change it, no validator either. *"The lane locks it, not a home"* (owner): as soon as others in the lane have what was done, it stands there, whatever becomes of the home it came from |
| **Unlocked** | By the signature of whoever it belongs to. A contract, which many may use, is unlocked by its own rules for whoever may call it |
| **Transmitted** | At least one other validator of the lane has it and has calculated it. *"If a home never shares it with others, then it never was transmitted"* (owner), however long that home has had it |
| **What the user sees** | Whether it is shared, with whom, and how many have it (§1.10) |

**The path of an object**

| | Step | What happens |
|---|---|---|
| 1 | **It lies locked in a lane** | All validators of the lane store it |
| 2 | **Its user unlocks it** | By signing: this object, in this version, is to do this |
| 3 | **It goes to the lane** | To any home there, or to several. Each passes it on in the lane. Nobody looks up a validator, and none is the right one |
| 4 | **It is calculated** | In the sealed environment. Whoever has done it signs it in its strand. The others calculate it along and get the same, because the environment is the same |
| 5 | **It is locked again** | In its next version, as soon as the lane has it. The version before is used up and can never be used again |
| 6 | **It is seen** | The user and whoever is to receive it see with whom it is shared, and whether anything speaks against it |
| 7 | **It is woven in** | With the checkpoint. From then on every other lane has it too |
| 8 | **It can switch lanes** | When its user says so, or when work needs it: unlocked here, on its way, locked there with the checkpoint (§1.5). It is never in two lanes and never in none |

**The same path for everything:**

| What | What is unlocked | What happens then |
|---|---|---|
| **Payment** | The payer's money | It goes to whoever is to have it. There it is only *added*, so nobody has to unlock anything for it, and it always arrives. In the same lane it is there as soon as the lane has it, in another one with the checkpoint |
| **Call to a contract, work in the VM** | What the caller gives: fee, money, things. The contract itself, by its own rules | All of it goes into an execution lane, runs there, and comes back with the checkpoint (§1.5) |
| **Private work** | The objects it is about | They go into a private lane until a time that is named (§6.2a) |
| **A thing, a name** | The thing, by its owner | It gets a new owner and stays in its lane, or it switches lanes |
| **Deploying, upgrading** | The money for it; for an upgrade the maker's right | A new object, locked in the lane in which it was made |
| **Staking, registering, voting** | The signer's money, or its right | Booked with the checkpoint (§1.8a, §1.8d) |

*(The model's reading:* a new object lies in the lane in which it was made, and so does the money of somebody who never had any, until its user moves it.*)*

**What this section said before, and what goes with it.** Until the evening of 2026-12-28 it said that every account and object has a *home*, one validator, and that only this one may change it. **That was the model's and never the owner's** (CHECKLIST, Part F, TOP OFFENSE NO. 4). With it go: the assignment of 65,536 partitions to validators, moving them, the table of homes, passing a payment on to "its" validator, and the condition for a partition that moves. ☑ Out of the program since 2026-12-29 (`homes.rs` is gone; removal log): an account and an object lie in a lane (`node/src/engine/approved.rs`), any home of that lane takes up what their user signs, and `aevor lane` shows where something lies and switches it. The partitions themselves stay as what they are good for: how the state is laid out (§4.1), so that a contract and what it stores lie together.

### 1.4a The gossip rule: how everything enters
> **The owner, 2026-12-28** (spelling put right): *"Ensure no double spending or double calls. We need to define rules around this, and this is the gossip rule of how everything enters: the signing of calls, the signing of objects, and how that propagates. The same for a payment; a payment is an object. You see why the rules are so important, just as how we handle objects as they come in with the gossip."*

**Canonical in its idea (owner, 2026-12-28).** The rules below put together what the design has already; where the model added something it says so. ☑ Built 2026-12-29 (R-184); each rule has its test (§1.19). ☐ The random value of U6 (R-142): until then the fingerprint of the checkpoint picks.

| | Rule | From |
|---|---|---|
| **U1** | **Signed.** A signature names the network, the lane, the object and its version, what is to happen, what may be touched, the most it may cost, and until when. One signature is one thing, and its fingerprint is its name, however often and to however many it is sent. *("Until when" is the model's: without it, something that nobody can take up would block its object for ever)* | §1.0b, §1.5, §3.3 |
| **U2** | **To the lane.** It goes to the lane in which the object is locked: to any home there, or to several at once | owner, 12-28 |
| **U3** | **Passed on first.** Whoever gets it checks signature, network, lane, version and cover, and passes it on in the lane before working on it. What does not hold is not passed on | owner, 12-28; §2.7 |
| **U4** | **One version, one use.** Whoever has one signature for a version takes up no other for it. Whoever sees a second one passes on both, so that everybody sees it. So no money is spent twice, and no call runs twice: every call uses up a version of what its caller gives for it | §1.12; owner, 12-28 |
| **U5** | **Whoever is ready.** The home that has it from the user calculates it and enters it in its strand. If it shows in no strand within the margin, the next home that has it does. The same thing entered twice is one thing with one result and counts once. So nobody can hold up anybody | §1.0; the order of who goes next is the model's |
| **U6** | **One order for all.** What a strand had taken in when it entered something comes before that; the strands say so themselves (§1.3a). Two that had not seen each other came head to head: then the random value of the checkpoint that has woven them in picks, the same for everybody, and known to nobody beforehand | §1.0b, §1.3a, §1.7a, §1.8c |
| **U7** | **In step.** A strand is in step if what it shares arrives within the margin, and if it names everything that has been in the lane for longer than the margin. What is not in step comes in with the next checkpoint | §1.0p, §1.8f |
| **U8** | **What counts.** What the established checkpoint has woven in. Of two signatures for one version the other one never was | D42 |
| **U9** | **What can be built on.** What belongs to one person is settled as soon as three margins have passed with no second signature in sight, and at the latest with the checkpoint. Only what is settled can be passed on. What many may use is settled with the checkpoint, because only there its order is fixed *(the model's, from trying it)* | §1.5: *"the chain never does"* |

**Why three margins:** a second signature has one margin in which it can still be entered by somebody who has not seen the first, one in which that can still be shared, and one until everybody has it. After that whoever brings it is not in step and comes in too late.

**Which margin:** that of the lane, a few times as long as a message takes (`35` W23; first value 3 times the longest). It is not the margin of §1.0p, which is much longer. Not being in step costs nothing; it only means that a strand comes in with the next checkpoint.

| Is it sound? | |
|---|---|
| Somebody signs one version twice and gives the two to different homes | Both homes pass on what they have. Whoever has one takes up no other. If both were entered at the same moment, the order picks one and the other never was. Whoever is to be paid sees that there are two |
| It works together with a validator that holds the second one back | Then that strand is silent. Within the margin it still counts as being at the same moment. Beyond it the strand is not in step and comes in when the first one is woven in already |
| The same call reaches several validators | It has one name. It runs once |
| A validator does not pass something on, or falls silent | The user sees that it is shared with nobody, and gives the same signature to another home. It cannot happen twice |
| A validator wants to put a call of its own in front of one that it has seen | It cannot: its enclave had the other one, so its strand names it, and the other one comes first. If it hides that from its enclave, it is head to head at best, and the random value picks |
| A validator refuses somebody | Any other of the lane takes it up |
| Fewer than half are there, so there is no new random value (§1.7a) | The fingerprint of the checkpoint takes its place, and nothing waits. Whoever establishes it could then try for a place in the order, which is why the value is used as soon as there is one *(the model's)* |
| Does anybody have to agree, vote or wait? | No. Everybody works by the same rules on the same strands and gets the same |

**How the program does it** (2026-12-29; first values of the model **[M]**, to be found by running): a signature counts for five minutes of the chain's time unless its user says otherwise (U1); a payment that waits is entered by one home, and by one more for every margin in which it shows nowhere (U5); a strand is in step if what it does not name has been in the lane for less than two margins (U7); what belongs to one person is settled after three (U9). A payment that failed for lack of money in a piece that stands stays failed. A home without a seat takes up nothing and passes everything on.

**Tried with a small model** (`models/object_path.py`, 2026-12-28): 1,000 random networks of 4 to 9 homes in up to three lanes. Some hear nobody for a while, some hold back what they made, users sign one version twice and work together with such a validator, and lanes are taken off. *By the rules* every home had the same state at every checkpoint. Of 5,444 pairs signed twice never both were paid. 19,449 calls, 7,956 of them with contracts of several lanes: none ran twice. No money was made or lost.
- *Without U6,* by the order of arrival, nodes had two states in 452 of 500 networks. *Without U4,* 3,996 of 8,367 calls ran twice and 649 pairs were both paid.
- *Three margins:* with no second signature in sight, whoever was to be paid was wrong 1,012 times at once, 53 times after one margin, 6 times after two, and never after three (13,859 pairs). Money passed on at once fell with somebody else's cheat 74 times in 24,413, after one margin 6 times in 23,422, after three or with the checkpoint never.
- *What it costs:* one call in ten came out differently than the preview had shown, under this heavy load, because its order is fixed only with the checkpoint.
- *Not in it:* false results (the proof finds them, §1.7), fees, hidden contents, and how one row of checkpoints comes about (`models/one_row.py`).

### 1.5 From lane to lane, and side lanes; nobody agrees on anything, the rules carry it
**Canonical.** Strands independent of each other: built 2026-12-25 (`node/src/engine/lanes.rs`, `node/src/network/lanes.rs`).

| Question | Rule |
|---|---|
| Is the work correct? | The TEE evidence says so, and whoever follows calculates it along. No vote. |
| Could the producer sign two pieces for one number? | Not without breaking its TEE (§1.6). |
| Who checks the evidence? | Validators with the same TEE, version and environment (§1.7, §3.6), in the order of their speed (§1.0). |
| Is 2/3 of all validators needed? | **No,** for nothing. A checkpoint is established by the first on a verifiable path (§1.8c). More than half of the previous list agrees only when absent ones leave it (§1.8). Governance counts votes, 80% for now, inside an object (§1.8d). |
| When does a piece apply? | When its evidence holds and the pieces it names have been applied. Nobody waits for unrelated validators, and its producer waits for nobody. |

**Why every node reaches the same state, in whatever order things arrive.** Four rules, all needed:

1. An object lies in one lane, and each of its versions is used once (§1.4a, U4).
2. Strands state additions and subtractions, not totals. Additions can be applied in any order.
3. A strand may use something from another one only if it names it. **Every node judges it by what it names, never by what the node happens to see.** Otherwise a piece that spends too much is refused on one node and accepted on another.
4. The order follows from what the strands name, and where two are head to head from the random value (U6). It never follows from arrival.

**A program reads and writes only what is in its execution lane.** To look at something elsewhere it uses a separate instruction, which gives the version of the last checkpoint (☑ 2026-12-28) and may be out of date. The piece names that version. (Built 2026-12-26: `LookAt`, `LookInfo`; the transaction declares such objects apart, and does not wait for them.) A piece states the version of every object its programs took from the state, found or not, and every node compares (built 2026-12-26): what it was to change must be exactly what the node has; what was only looked at may be older, never newer. The reason: an operator could feed its enclave old data from its own disk.

**Checked with models.** `models/object_path.py` tries the rules of today (§1.4a). `models/lane_order.py` (1,500 random networks with cheating producers) showed on 2026-12-23 why rule 3 is needed: when nodes judged by the balance they saw, they differed in 343 networks; with the rule of refusing stale reads, in 1,158.

#### From lane to lane: declared, locked, looked at, arrived
**Canonical (owner, 2026-12-26;** what this record called a *home* in it is the lane: *"when I say home, I meant the lane they are locked in"*, owner, 2026-12-28). One way for everything that crosses: payments, objects, calls, and private work going out and coming back (§6.2a). ☑ Built between lanes 2026-12-29 (`node/src/engine/lanes.rs`, `calls.rs`; R-184) ☐ one test, of crossings while others are silent, fails: something is missing at the end; whether it is lost or only late, and why, is not known yet ☐ looking at it in the preview (R-149) ☐ private work (P-19) ☐ clients ask for the four words (`word_of` in the engine).

*Within a lane it is there as soon as the lane has it. Between lanes it crosses at the checkpoint.*

| Step | What happens |
|---|---|
| **1. Declared** | The user signs and gossips it to the lane. A home there enters it in its strand: this goes from here to there, until this time at the latest |
| **2. Locked** | By the lane, as soon as others in it have it. From then on it is away from the sender. It cannot be used a second time, and the other side has it not yet. It is *on its way*, in exactly one place |
| **3. Looked at** | The lane it goes to sees the declaration in the preview, and so does the person who is to receive it. Anybody there can calculate that section along, and sees who else has |
| **4. Arrived** | The checkpoint that weaves it in carries it across. From there it is locked in the other lane and can be used by whoever it belongs to |
| **5. Not used** | A payment always arrives; it asks nothing of the other side. For what asks something (a call, a loan, private work) the lane it went to gives the answer: done, refused, or time over. Then it goes back the same way. It is never taken back from the side it came from (§1.17) |

**The checklist before it crosses:** the user has signed it · it was there to be given · its version is used once · it comes from the lane in which it was locked and goes to an approved one · the sums are right · **somebody honest has calculated the section along** (part of them drawn, §1.0g) · no flag that holds. What nobody has calculated along yet goes into the next checkpoint. It holds up nobody.

| Is it sound? | |
|---|---|
| Can it be in two places, or in none? | No. It lies in one lane, in one version. The checkpoint says in which |
| Can something false reach another lane? | It is seen while it is still outside, and is not woven in. So nobody can use it in good faith |
| The *piece* was false, but the user's payment in it was right | The payment is not lost. What the user signed is still true and its version is not used yet, so any other home of the lane takes it up (U5) |
| Does it hold up the fastest? | No. It goes on. Only what crosses waits for the next checkpoint |
| What does it cost? | Whoever receives something in another lane can use it one checkpoint later |
| Somebody acts earlier, on the preview | A person may, at its own risk, and is shown that it is *on its way* and who has calculated it. The chain never does |
| All who had calculated it along were false | About 1 in 59,000 with ten drawn and a third of them false. Nobody goes back then either (§1.0e): it is put right forward, first of all out of the stake of whoever cheated (the model's proposal) |

*Terms:* declared and locked = *escrow*; the whole way = *two-phase handover, atomic cross-shard commit*; the checklist = *precondition verification*.

#### Side lanes: calls, loans, private work
> **The owner, 2026-12-28** (spelling put right): *"Remember how we can establish a side lane for private work or for loans? This is the same for a call, and for how it handles objects, if you are talking about contract calls. It goes to what we have, the execution lane."*

**Canonical (owner, 2026-12-26 for private work and loans, 2026-12-28 for calls).** A side lane is established for a piece of work. It takes the objects along that the work needs, holds them locked while it runs, and gives them back. Everything else goes on beside it.

| Side lane | Established for | What goes in | When it comes back |
|---|---|---|---|
| **Execution lane** | Calls to a contract, work in the VM | What the caller gives; the contract; every other contract it calls, from whatever lane | With the checkpoint |
| **Loan** | An object that work elsewhere needs for a while. The same thing, seen from the object | The object | When the work is done; after 20 seconds of the chain's time at the latest |
| **Private lane** | Work that nobody is to see, or that costs a lot | The objects, and the keys to them | Redeemed at the checkpoint after it is done. The time can be estimated from what such work costs under its privacy mechanism, or its owner sets a limit (owner, 2026-12-27; §6.2a) |
| **Limbo lane** | Objects whose lane governance has taken off | Everything that was locked there | Nothing runs there. An object leaves it when its user signs it into an approved lane (§1.7b) |

**A call, step by step:**
1. The caller signs it (U1): which contract, with what, what it gives, the most it may cost. That unlocks what the caller gives.
2. It goes to the lane and is passed on there (U2, U3).
3. A home enters it. The contract goes into an execution lane. Calls that touch the same contract join it there, one after the other; calls that touch nothing in common have execution lanes of their own, side by side (Micro-DAG, §1.3a). Every home calculates ahead what is there so far and shows it in the preview.
4. **The order is fixed with the checkpoint** (U6). Where nobody was head to head, nothing changes. Where somebody was, that contract is calculated from that place on in the order that came out.
5. Contracts and money lie in their lanes again, in their next version. What was set aside and not used goes back to the caller. Each home earns the gas for what it entered.

**No call runs twice,** because it uses up a version of what its caller gives (U4). **None is lost,** because the lane has it. **None is refused for coming second:** it is put behind the first (§1.3a). If a caller insisted on a version or a state of the contract that is no longer there when its turn comes, the call fails and is paid back, never the piece (§1.12).

**Several lanes in one call.** All it needs goes into its execution lane at once, at one place in the order. So no call holds one object and waits for another, and two calls can never wait for each other. (*What this record said before:* each home lends its objects in its turn, from the highest partition down to the lowest, one checkpoint for each step. `models/lending_order.py` had shown that from the lowest up 2,978 of 3,000 networks stood still for ever. That was needed only because a validator was to hold each object.)

**While something is away** in a private lane, whoever wants it is told at once that it is locked and until when. A call that has waited 20 seconds of the chain's time for it fails and is paid back. **A long line that moves on fails nobody:** counting each call's own waiting time, as first written, made busy contracts refuse honest users (found by a test).

**What a user declares.** Objects, or **a whole contract**, which covers everything that contract stores. Anything else is refused at run time. The declaration tells what can run side by side, and what the user allows to be changed. The user does not have to know it: a trial run fills it in (R-104). If a contract may pick a different object by the time it really runs, declare the contract.
**A whole contract: built 2026-12-26** (`ReadContract`, `ChangeContract`; `aevor contract call --whole`). It covers what lies in the contract's partition and belongs to it: its slots, what it made, and to read, its code. For the order it counts as the whole partition, so two such calls run one after the other; a neighbour that happens to share the partition waits too, but is never touched. Name single objects where they are known.

**Within an execution lane** the result must equal running the calls one after another in their order. How a home gets there is its own affair: today it runs those with different objects in parallel (R-46).

**Nobody can jump the line (O-1).** The order comes from what the strands name and from a value that nobody knows beforehand, so no operator can put a call of its own in front of one it has seen. Holding back is of no use, since every home of the lane has the call. If there is more than fits, the highest signed price goes first. ☐ What a call does can be hidden as well until it runs, encrypted for the enclaves of its lane. How such a key is kept is settled together with the keys of §6.3.

**If a validator goes away,** nothing waits for it. What it had shared is in the lane; what it had not shared its user gives to another home.

**The limits, stated openly:**

| What | Limited by | Way out |
|---|---|---|
| One object | One step at a time | Spread data over several objects |
| One contract | One execution lane, all cores of whoever calculates it | Faster hardware; several contracts |
| Payments in AEVOR or any plain token | Nothing in common: each payer's own money | §5.2 |
| The whole network | What **one** node can check, take in and receive, since every node looks at every signature and keeps all state. ☑ Measured on one machine with 2 cores: 21,596 to 26,745 payments a second, nearly all of it for signatures. Receiving: a payment comes to every home twice, as signed and inside the piece, about 500 bytes each time; at 1 Gbit/s that is some 125,000 a second (calculated) | §2.0: more cores, sections, the signatures (O-14), naming a payment in the piece instead of sending it again (P-17: some 235,000 a second at 1 Gbit/s, calculated). Beyond that, §2.2. (This said 330,000 and 900,000, for the shorter payments of before.) |


### 1.6 One piece for each number: the enclave's strand key
**Canonical (2026-12-23). Built 2026-12-25 for the software TEE** (`aevor-tee/src/enclave.rs`); on hardware the same code runs where the whole node runs inside, the split for SGX, TrustZone and Keystone does not exist. This is what makes the consensus hardware-based.

**The problem.** TEE evidence proves the accepted code did the work. It does not prove the producer did it only once. Before the strand key (built 2026-12-25) a piece was
signed with the operator's key file, which lives outside the TEE. An operator could start the accepted code twice and get two
genuine pieces for one position. A search of the older documents found nothing that addresses this.

**The rule.** The enclave creates a **strand key** inside itself when it starts. It never leaves the enclave and is never saved. The
evidence ties it to the validator and the accepted code. A checkpoint accepts exactly one strand key per validator. The
enclave remembers its position in memory and signs each position once. A restart or a second copy has a different key,
so its pieces are refused until a checkpoint accepts that key.

**Changing the key takes two checkpoints.** The first marks the old key as closing, and verifiers approve no more of its pieces. The
second records the old key's last certified position and accepts the new key from there. With one step, a piece certified just before
the change could be left out and undone. (Moving an absent validator's senders went with §1.4.) T-5 must test pieces certified while
the first checkpoint is still spreading.

**Why a vote is the wrong tool for this.** Verifiers are drawn, at most 64 per piece, so that checking does not grow with the network.
A draw cannot also guarantee uniqueness, because two pieces need only some of the drawn verifiers to cheat:

| Share of a platform's validators that cheat | Chance that one draw of 64 can approve two pieces | Chance that every approval of a piece is from a cheater |
|---|---|---|
| 20% | up to 0.4% | none in practice |
| 30% | 15–25% | below 1 in a billion |
| 33% | about 45% | about 1 in 130 million at worst |

(Calculated for platforms of 100–1,000 validators, 43 approvals of 64.) There is a new draw for every piece, so the first
column of odds is not acceptable and the second is. With uniqueness in the hardware, the draw only has to contain honest checkers, which
it does. The number 64 or 65 is not special: it is a constant (`CHECKERS`) where one symptom became visible. The code of that time
made it worse by also accepting two thirds of the whole group, which can share no member with the draw. Very small
groups are weak too: with three verifiers, one cheat is enough. §1.7 closes that.

**If a vendor's TEE is broken,** two signed pieces for one position are proof. The piece is frozen and the validator slashed. Which one counts: the one that the established checkpoint has woven in (§1.8c). (This said: the settled one, otherwise the one with more confirmed stake. That counted, and went with F-43 on 2026-12-27.)
**Someone who must not trust any hardware waits for the checkpoint,** shortly after. (Corrected: this said 67% confirmations were enough. They make a reversal very unlikely, but a
checkpoint might not have seen them.)

What a broken TEE can take is also limited. Every node checks that a piece touches only what somebody has unlocked by signing, and creates no money (§1.7). So a false piece reaches
only that and the contracts that were called, and whoever calculates it along sees it.

**The software TEE cannot give this guarantee,** because its operator controls the memory. It follows the same path and rules, and there
double pieces are only detected and punished. That is why mainnet needs hardware. Only testnet accepts the software TEE (owner, 2026-12-25; before: all test networks).

**What must run inside the TEE.** The strand key means nothing if the operator can reach the code or memory next to it. Inside: checking
signatures, checking the versions of what is read, executing, computing the result, choosing the position and signing. Outside, and not trusted: the
network, the disk, the APIs. Old state fed in from outside gives stale versions, and the piece is refused.

| Platform | How |
|---|---|
| AMD SEV-SNP, AWS Nitro | The whole node runs in the confidential machine. The measurement covers the whole image, and the image has no operator login and no debug mode |
| Intel SGX, ARM TrustZone, RISC-V Keystone | Only the inside part above is built as the enclave; the rest of the node runs next to it. **This split does not exist yet** |

Today the node is one ordinary program, so on the second group it cannot give this guarantee at all. The waiting list of checked transactions belongs to the inside part (§1.3a).

**Two keys, two jobs.** The strand key signs pieces and verdicts, inside the enclave. The operator's key signs confirmations of checkpoints, outside, with a journal on disk. If confirmations needed the strand key,
a power cut that restarted more than a third of the validators would stop the chain for good, since no new key could be accepted.

**To confirm on real machines:** that a paused or copied confidential VM cannot resume with its strand key, on each platform.

### 1.7 What a certificate means, and what everyone checks
**Who can check a piece (owner, 2026-12-25).** Validators with the same TEE, the same version and an identical environment as its producer, that is, those of the same lane (§1.4). That is why each of them can prove it: what ran there would run the same with them. **Which environments exist is governance's decision (owner, 2026-12-25):** only approved ones are accepted, so there are no further rules for upgrades. Built 2026-12-25: the state names the environment behind each enclave key, from the evidence for that key; if nobody else has the producer's environment, its evidence alone counts, checked by every node against the approved list.

**☑ In version 3 no piece waits for two thirds of its checkers to count** (owner, 2026-12-27: pieces and checkpoints know no such number). Their word is information for those who do not know that platform. What counts is that the piece is on the path which is calculated along, and that the established checkpoint has woven it in (§1.8c). What follows is how the running node does it.

**The group.** 64 places are drawn by stake among those validators, all of them if there are fewer. **One group per producer from one checkpoint to the next, and no extra draws:** a second group would only need to
overlap a little less to let two pieces through. Two thirds must say: the evidence is valid, the code is accepted, the piece names a checkpoint of the true path (this said "one of the two newest"; whoever is slower may name an older one, §1.8), I hold this piece's data, and I have approved no other piece at this position.

**So double pieces are stopped twice (O-8).** Even if some platform let an operator copy a running enclave with its key, the checkers' enclaves would each approve only one of the two pieces, and two thirds twice out of one group always overlap by a third.
An operator would have to break the TEE of a third of its checkers as well. Per platform: SEV-SNP guests must forbid migration in their policy, which the evidence shows; SGX and Nitro have no way to copy a running enclave; TrustZone and Keystone
machines are admitted only with encrypted memory. Still to be tried on real machines.

**Silence does not pay (O-2).** Someone with more than a third of a platform's stake could stop its pieces from being certified by not answering. Every piece lists the pieces its validator has accepted (§1.10), so silence is on record: whoever left out more than half of what it was drawn for between two checkpoints
is not drawn again until it has answered a trial for one interval, and gets nothing. What was given to a silent validator is taken up by the next one in the lane (§1.4a, U5). Such an attack lasts a moment and steals nothing. (☐ "Between two checkpoints" was meant when there were 10 seconds between them. It is 20 seconds of the chain's time now, and a slow checker that still answers does not count as a silent one, §1.0.)

**A piece never waits for its checkers (accepted by the owner, 2026-12-25).** It is proven by its own evidence, and its home goes on. Two thirds of its checkers **settle** it: from then on it is never undone. If checkers vanish, others from the list take their place; until then the piece shows as proven, not settled. What it has shared is held by the lane and stands (§1.4); what it has shared with nobody was never transmitted.

**Verdicts are made and signed inside the checker's enclave.** Then a dishonest operator can only stay silent. A false certificate needs a broken TEE, not just a majority on a
small platform. This closes the weakness of small groups, which stake alone cannot: someone could own most of a rarely used platform.

**If a TEE vendor is broken,** checkers of the same platform who only look at reports are of no use. The first answer is that whoever follows a branch calculates it itself (§1.0, §1.15; owner, 2026-12-26). Besides a random 1% of the pieces is run again in enclaves of **another** platform (starting value; accepted by the owner, 2026-12-25). The draw is not known before the piece is signed. Another result is proof (§1.11); the platform can then be removed at once (§7). Built with P-9.

**The draw** uses the last checkpoint, the producer and the position, and the random value of §1.7a, so nobody can influence it. (☐ Until that is built it goes by the hash of the last block, which whoever publishes it can influence, R-43.)

**A platform takes part as soon as governance has approved it.** There is no least number of validators on a platform and no highest number in all (owner, 2026-12-28: genesis is a document; §1.8, R2, R7). One that is alone on its platform is a validator like any other, since everybody calculates along whatever its TEE.
(This said: at least 4 on mainnet. It was taken out of the program and of §1.8 the same day, and overlooked here until the evening.)

**What every node checks itself, on every piece, without running anything:** certificate and position; that everything changed was unlocked by a signature of whoever it belongs to, in the lane in which it is locked (§1.4); that old versions match and none is used twice;
that no money is created; that the changes match the signed commitments; that price and fees are right.

### 1.7b Environments have versions
**The owner, 2026-12-27:** lanes are approved, replicable environments with versions; they can be upgraded, and a version can stop being valid; governance records this. The rows put together what §1.0b, §1.0l, §1.7, §1.8, §3.6 and §7 say already. **No new rule for upgrades** (§1.7).

| | Rule | From |
|---|---|---|
| E1 | An environment is a TEE platform, a version, its settings and the accepted code, approved as one. The same goes in and the same comes out, for everybody who has it | §1.0b, §1.0m |
| E2 | Which environments exist is governance's decision, recorded in the state. Only an approved one makes pieces that count | §1.7 |
| E3 | Several versions of one platform may be approved at once. **An upgrade is the approval of the next one;** a validator moves when it likes, and each version has its own checkers meanwhile | §3.6 |
| E4 | A version can stop being valid: governance takes it off the list, or raises the lowest security version. Removing what is unsafe holds at once, every other change from an epoch on | §3.6, §1.8b, §7 |
| E5 | A validator whose version is no longer valid makes no piece that counts. It stays registered, follows, and is back as soon as it runs an approved one. Being out of date is no cheat and costs no stake | §1.0l, §1.8a, §1.0d |
| E6 | What was done in a version while it was approved stays: every checkpoint goes by the rules of its time, and a mistake is put right by a next version, never by changing what was | §1.8, §1.11 |
| E7 | The state names the environment behind every enclave key, so that everybody who calculates along gets the same answer about it | §1.7, §1.14 |
| E8 | A report is checked by those who have the same environment. Measurements of different platforms are never compared; only results are | §1.7, §3.6 |
| E9 | **When governance takes a lane off, its objects go to the limbo lane** from the checkpoint on with which that holds. All validators hold it, for governance. Nothing runs there, and every object is as the last checkpoint that wove it in has it | owner, 2026-12-28 |
| E10 | **Its user signs it into an approved lane** and gossips that to the lane it is to go to. With the next checkpoint it is locked there. Nobody else can do it, governance neither | owner, 2026-12-28 |

> **The owner, 2026-12-28** (spelling put right): *"Where are those held while they wait for a user to unlock them in an approved lane? Governance holds a limbo lane for objects in such a situation, and they sign and come back in the next checkpoint. Or validators, I mean to say, or validators for governance."*

**What goes with the limbo lane** (the model's reading; tried in `models/object_path.py` are the new version, contracts that go along, money that arrives, and what comes back from a side lane):
- **An object gets a new version when it goes there.** So nothing that was signed for the old lane can turn up again. And what its user signs now is no second signature for the same version. (Without this rule objects stayed stuck there for good: whoever had signed something just before the lane was taken off could not sign any more. The model found it.)
- **A contract goes along with the first call** into the approved lane in which that call runs. Whoever may call a contract may unlock it, there as anywhere (§1.4). So nobody is stuck because a contract's maker is gone.
- **Money for somebody whose money lies there arrives all the same.** It is only added.
- **What is away in a side lane** when its own lane is taken off comes back to the limbo lane. If the side lane itself is taken off, the lock ends as if its time were over.
- **An upgrade is not a removal** (E3). What is locked in a lane stays locked in it when a next version is approved. The limbo lane is for a lane that has no approved version left.
- **Nothing runs out there.** An object can lie in the limbo lane for as long as its user likes.

☑ Built 2026-12-29 (R-184; `node/src/engine/approved.rs`). Nothing is rewritten: a lane's number is never given out again, so lane and number together are the new version. A piece made in a version that was removed as unsafe, before any checkpoint wove it in, is not woven in. What its users had signed for that lane ends with it, and they sign again.

### 1.7a Random values that nobody chooses and nobody knows beforehand
**Accepted by the owner, 2026-12-26** (the idea of fixing them in advance inside the shared environment is the owner's). Replaces "from the proposer's enclave", where whoever publishes could give up its turn if the value did not suit it.

1. **Made together.** When a list of validators begins, their approved enclaves make one secret together. Each holds only its parts, by its stake. The whole exists nowhere, not even inside an enclave.
2. **Fixed in advance.** With the secret, the value of every later checkpoint is fixed. Nobody knows it yet, and nobody assigns it.
3. **Shown when it is time.** An enclave gives its part for a checkpoint only once it has seen that this checkpoint is established (§1.8c; before 2026-12-27: that enough have confirmed it). Any parts of more than half give **the same** value. Whoever stays silent or gives up its turn changes nothing.
4. **Anyone can check it** from the public key of that secret, which stands in the state. That is mathematics and does not rest on hardware; the hardware keeps the parts from being used too early.
5. **A new list makes a new secret.** Parts of the old one are deleted.

6. **Hardened by the preview** (owner, 2026-12-29; his words are in §1.8, the network's clock). ☐ With previews (R-149, R-142). *The model's reading, for the owner to check* **[M]:** **(a)** a beacon says that its home has its part for the next checkpoint **ready**, and never the part itself: whoever had more than half of them early would know the value. So everybody sees on the way whether there will be enough, and who says so and gives nothing. **(b)** The value is taken together with the fingerprint of the picture that the checkpoint locks in (§1.0j). All homes have a hand in that picture, so nobody can foresee the value from its part of the secret alone, not even if the secret were broken. **(c)** The picture alone would not do: whoever establishes the checkpoint sees it last and could try what to put in. With the parts it cannot, because they come only after that. **(d)** Until the parts are built the fingerprint of the checkpoint stands in for them. There the one who establishes it could try. The previews narrow that: what all have had for longer than the margin and what it leaves out shows (U7). To be tried in a model before it is built.

**Why not one secret in every enclave?** It would be simpler, and Secret Network did it: in 2022 researchers took it out of a single machine (sgx.fail). Here more than half of the parts would have to be broken, and even then the values could be foreseen, not chosen.
**If fewer than half are there,** there is no new value until enough are back. Everything goes on without it; for the order of what many use, the checkpoint's own fingerprint takes its place meanwhile (§1.4a). Only a contract that asks for a value waits for one. **With the software TEE** the operators can read their own parts, so there it rests on more than half not working together.

**What a contract must do, whatever the source.** Two attacks work against any random value:
- *Undoing a loss:* a program sees that it has lost, fails on purpose, pays only its gas and tries again. So the bet has to be fixed before the value exists.
- *Backdating:* a piece may build on an older checkpoint, so somebody could see the value and then slip in an "earlier" bet.

Therefore a contract does not ask for "a random number now". It asks for the value that belongs to an object, such as the stored bet: that of the first checkpoint **after** the one that covers the object's last change. If it does not exist yet, the answer is "not yet". `Entropy` stays for what has no prize: spreading and shuffling.

**Used for:** the draw of checkers (§1.7), the 1% run again on another platform (§1.7), which of several checkpoints that come at the same time is confirmed first, and contracts. ☐ To be built after the clock and the pace.

### 1.8 Checkpoints, and why the Tendermint voting goes
**A checkpoint records:** how far each strand has got, the state root, validators with their stake and strand keys, the approved lanes with their versions, what lies in the limbo lane, accepted code and settings, slashing, and the random value.

**The network's clock (accepted by the owner, 2026-12-26).** Three things that were one before, when everything was counted in checkpoints:

| | By what | |
|---|---|---|
| **Order** | The number of the checkpoint. Always, and nothing else | "Height" in the code and the API is this number; `CurrentHeight` the newest one a piece names, `BlockHashAt` its hash |
| **How long something takes** | The chain's own time. Each validator's enclave measures with its processor how much time has passed since it learned the chain's time, and signs that with its confirmation | Epochs, bound stake, notice, absence, loans, deadlines in contracts |
| **The date** | UTC, worked out from the chain's time and its start | Only shown to people. No outside clock decides anything (whitepaper of June 2025: time comes from the chain) |

- **What counts:** a checkpoint carries the readings of more than half of the list. The chain's time becomes the latest that validators with **more than a third of the whole stake** have reached. It never goes back. As long as no more than a third cheat together, one of them at least is honest, so time can be late, never early. (More than a third can turn it ahead, as far as they like: §1.0a ☐ R-149, R-189.) The middle reading would not do: whoever publishes a checkpoint chooses which readings it carries. Simulated (`models/chain_clock.py`, 60 validators): with 30% liars the middle puts the chain a year ahead, this rule less than a second. With clocks set from outside it could be 34 minutes ahead.
- **The chips differ.** AMD SEV-SNP can keep its timer from the operator (Secure TSC), ARM TrustZone has a secure one, Intel SGX has had none since 2020; AWS Nitro and RISC-V Keystone are to be checked when there are machines. So the rule above holds for all, and a chip's own timer makes lying harder where there is one.
- **While fewer than half follow, time stands still,** and catches up when it does again. Stake is bound longer meanwhile, never shorter.
- **There is one time, the one the checkpoint names, and it goes along with the preview** (owner, 2026-12-29). ☐ With previews (R-149).
  > *"There is no network split. The one checkpoint, or the true time, goes along with the preview state, as they all move towards the checkpoint. Time, randomness: if any of these give issues, remember we have a true path, the checkpoint, with all moving on a true path with our rules. And the preview state can help harden time as well as randomness."* (Spelling put right.)

  So the time is nothing that is settled between nodes at the end. Every beacon shows what the clock in its enclave says at that place, signed with the rest of it. *How that hardens it* **[M]** (the model's reading, for the owner to check): **(1)** everybody sees on the way where each clock stands and how far it is from the others, so one that runs wrong shows before the checkpoint and not at it; **(2)** a clock goes forward only: a reading before an earlier one of the same enclave, or before the time of the checkpoint it stands on, is two signed words that contradict each other; **(3)** by the rule of the third everybody can say beforehand what the checkpoint will name, so whoever names something else is seen at once. *What decides stays as it is:* the readings in the checkpoint and the rule of the third. If previews are missing, everything goes on as without them (P6).
- **A piece may build on an older checkpoint,** for slow validators and for those that were not heard for a while. No epoch limits that (§1.8a; ☑ 2026-12-28); a node can go back 64 checkpoints (§1.17). So the time a piece claims is no proof of when it was made. What must not be backdated, a bid or a bet, goes by the checkpoint that **covers** it. A contract can ask which one that was for an object, and its time.
- **Built 2026-12-26** (rules version 32): readings signed by the enclaves in every confirmation, worked out again by every node, in the state root and in every block; epochs, bound stake, notice, commitments, jail, absence and loans go by it; contracts read it with `CurrentTime`. A validator is absent after 10 seconds without a sign, and at least three checkpoints (chosen by the model: in a quiet network 10 seconds are only two). Before, an epoch was 86,400 checkpoints: a day only if one came every second, five days in a quiet network. Tried with one of four validators whose clock is a year ahead. ☐ The covering checkpoint of an object, for bids and bets.

A person sees a transaction by its strand and position, and which checkpoint covers it.

**How often (owner, 2026-12-26; replaces "at least 1 second apart"):** no fixed wait, and nobody waits for anybody. Whoever has finished one checkpoint goes on to the next. The fastest is first, the others confirm in the order of their speed, and whoever is late can still confirm older ones (§1.0; rule 3 below).
**Built** (since 2026-12-28 as designed): the next begins at once, whoever has confirmed the last; the fastest is first, and nobody's turn is drawn (§1.8c). What arrives while one checkpoint is under way goes into the next. **No wait is limited by a fixed value** (owner, 2026-12-26). Every validator measures how long the network needs to answer it. If the candidate falls silent, the next in the trail takes over after what is usual here and now. Measured is the time until more than half have confirmed anything at that height, so it is right also where they did not come together, and whoever does not hear the others keeps its pace. How far the network is counts only when validators with more than a third of the stake show it. So a network that becomes slow, or spans continents, finds its own pace. A node is woken by what arrives and does not look around at intervals. Only where nothing happens at all a checkpoint notes every 5 seconds who is there; that holds up nobody.
**Built 2026-12-26** (rules version 34); what the review of the same day found and repaired is in R-146. Measured **with version 2,** all validators on one laptop, a message taking 30 ms: more than half have followed a payment after 0.22 seconds with four validators, 0.55 with eight, and 5.4 with sixteen, where the old pause of a second gave 3.9. Sixteen programs share four threads there; it says nothing about sixteen machines. **With version 3** (four validators, 2026-12-29, §0.1): every node has calculated a payment after 34 ms, and 30 checkpoints a second follow each other. ☐ Seen and not looked into yet (R-188): a network that has just begun needs about a second longer for its first checkpoint, and once in eight payments it took 3.6 seconds instead of 0.2 until a checkpoint had it that everybody had. Chosen by the model: one second as the first guess, until something has been measured; waiting no longer doubles after the eighth silent validator, or it would take hours when many vanish at once.

**Who is heard, and when** (built 2026-12-26 after the owner's remark that only accepted validators work here):
- *At the door:* only validators that stand in the state, or that the operator has listed, are connected, encrypted and with proof of who they are. **Each has a share of its own** for what waits to be read. Whoever sends too much pushes out only its own messages. This is what stops flooding.
- *Between checkpoints:* pieces, at any time, because the Macro-DAG has to have them when a checkpoint covers them, and validators with the same environment check them meanwhile. A piece counts only with its evidence, in the order of its producer, one for each number.
- *At a checkpoint* (today; with §1.0g everybody signs off branches as it goes instead ☐): one checkpoint and one confirmation of each validator; a second is kept as proof of cheating. (☐ Whoever establishes two for one height is dropped for it. A second *confirmation* is kept and counted like the first, and neither is punished yet; found by reading, 2026-12-29, R-189.) A checkpoint may name only validators of the state. Strands are merged there and nowhere else (§1.3a).
- *Not waiting for the checkpoint with pieces* is on purpose: if they were sent only then, all of them would have to travel while everybody waits.

Each checkpoint names the root of the state after the one before. A "height" in the code and the API is the number of a checkpoint. `aevor status node` shows the newest checkpoint, the epoch, and how many of its heights are done.
**Built 2026-12-24 (R-115, R-10, R-86):**
- **Who confirms** is part of the state: each validator's key, address and stake. Confirmations count by stake. **Validators do not change with the epoch; whoever is registered and accepted is in at that same checkpoint (§1.8a; ☐ today from the next epoch on).** **Whatever lasts is counted in epochs, not in days (owner, 2026-12-26);** only short waits, such as those for an absent validator or a loan, are seconds of the chain's time. How long an epoch is, each network sets in seconds of the chain's time: 86,400, on devnet 100. The state that takes in a change is signed by those who were there before. **Only the punished node loses stake; whoever delegated to it does not** (owner, 2026-12-25). Whoever is punished with exclusion or jail (`aevor-consensus`, slashing) loses its vote at once, for good or for that many epochs.
- **Accepted TEE code, platforms, vendor keys and lowest versions** are part of the state from genesis (built 2026-12-25, R-73). Clients prove them like anything else. They change as the rules do: next point.
- **The rules have versions** (designed with the owner, built 2026-12-25): fees and members of a subnet, its validators, accepted TEE code. A change is a transaction of the validators, so newcomers learn it from the chain. 80% of the validators decide on a subnet (a first value, §1.8d; a subnet may settle another), with one epoch of notice; on public networks 80% of all stake, seven epochs, and only TEE code (the rest: P-20; ☐ for new code the design has 14 epochs, §7, and the program still seven for everything). History, balances, ownership and the chain id never change; each height goes by the version of its time; a mistake is corrected by another version. **What to change is up to those who decide.** The node refuses only what would stop the network: no validators, or validators left without accepted TEE code. All decided changes are checked together.
- **Commitments.** An account can commit to the present version until a height. Each change says whether earlier commitments hold until then or end, so that whoever wants one commits again (owner). A committed account never pays more than the others. A transaction signed where nothing cost anything is dropped when fees begin. Who was a member or validator, or used the subnet while it was open to all, can always take money and objects out.
- **Joining** is a transaction with stake, TEE platform and address, and holds with the checkpoint that takes it in (§1.8a); leaving is unstaking. Running nodes connect to newcomers and cut off those who left, without a restart. Stake stays bound for 14 epochs, so nobody has a vote and nothing to lose.
- **Clients check every answer by default** (owner: checking is the client's option, so there is also a fast mode that takes the node's word). Provable: objects, accounts, blocks, results with their notes and events, and that something does not exist. All blocks before the newest stand in the state in a few hashes, so an old one is proven as quickly as a new one. What no checkpoint covers yet is proven by its strand (§1.13).
- **A client** starts from the network's fingerprint, which stands for the first validators, and follows every change. One that was away for longer than stake stays bound has to compare the fingerprint again or ask several nodes.
- **Chosen by the model and not confirmed by the owner:** networks without a least stake have one vote per validator and a set their operators agree on; without a published fingerprint the first node asked is believed once.
- **No least and no highest number (built 2026-12-28).** Nobody is kept out because too few run the same TEE, or because there are many already. Genesis is a document that names the first validators, and governance settles who comes in after them; whoever meets that is in. ☐ Today about 65 nodes can be connected to each other; that is lifted with neighbourhoods (R-87, R-151), not by a number.

**Two lists, not to be confused.** *Registered* are all validators; that changes only by joining, leaving or a proof (§1.8a). *Present* are those of them who show themselves; that is the list in the rules below.

**Nothing waits (accepted by the owner, 2026-12-25; replaces the vote by two thirds of the stake).** Stake never blocks. It is there to punish whoever is proven wrong.
1. **Proven at once, and nobody leads.** Any validator can publish the next checkpoint. It is worked out inside its enclave from pieces that are proven already, and carries TEE evidence like a piece, so it cannot say anything false and nobody has to be waited for. If several come for one number, all are true. Who was the fastest is seen before, at the candidate line (§1.8c; owner, 2026-12-27).
2. **When something that may happen only once counts** (a change of the list; §1.0e. Until 2026-12-26 this was called "final" and held for everything). It is two in a row (corrected 2026-12-25): a checkpoint names the confirmations of the one before, if its proposer has more than half of the list. The condition is met once the next one names them and has more than half itself. This said that more than half once is enough. But nodes may change to another checkpoint, and some may know of the half while others do not: simulated (`models/finality.py`), 79 of 2,000 networks counted two different checkpoints for one height, with two in a row none.
   For the same reason nobody confirms on another branch than the one it last saw confirmed, unless that branch has been confirmed since. It costs no message and holds up nobody.
   ☐ **When the fastest does not wait (R-147):** more than half have often not confirmed the last checkpoint yet when it publishes the next. So a checkpoint names the newest earlier one that more than half have confirmed, however many lie between. For that one, with all before it, the condition is met once more than half have also confirmed the checkpoint that names it. It is the same rule of two, only no longer tied to neighbours. To be tried with the model before it is built.
   **Confirmations add up.** Verifiers sign as they come in, and the share is shown (§1.10). A confirmation also covers every checkpoint before it.
3. **The next one starts as soon as this one is proven,** whoever has confirmed it by then. A validator that is done goes on to the next; whoever is late can still confirm older ones. No checkpoint, piece or checker holds up another.
4. **Each checkpoint lists who is there: who is in is settled checkpoint by checkpoint** (owner, 2026-12-28; §1.8f). Whoever is missing, breaks the margin or leaves the true path is out for this one, so work and checks are given only to those present. It stays registered (§1.8a). It can be in again with the next, as long as it keeps to the margin and the rules, and comes back by saying so. Whoever is there again before its removal counts stays on the list. ☐ Who was there is told today by whoever establishes the checkpoint, as it has heard it; by design the pictures of all are laid together (§1.0j, §1.0o; R-154, R-189).
   *A new list counts from the first checkpoint from which it is certain that more than half have followed the change itself (rule 2). For the next one both lists have to agree, the old and the new.* (2026-12-25)
5. **Only what may happen once in the whole network needs a number:** a new list. It takes more than half of the stake on the **previous** list, or exactly half with the first on that list. So the number needed falls with the list, down to one validator, and two groups that do not hear each other can never both do it.
6. **More than half vanish at once:** all others go on; only the list waits. After 14 epochs of silence (the time stake stays bound) the silent no longer count, **if at least a third of the previous list signs that it has waited so long,** each by its own clock. Otherwise one operator could set the clock of its machine ahead and go on alone, with genuine evidence, to deceive a client that is cut off. Below a third only the list goes on waiting. Clients show such a step ("continued with 41% of the list"). (This said that a split which lasts longer can end as two networks. There is no network split, owner, 2026-12-28. ☐ Rule 6 is not built; how it keeps to §1.8f is gone over before that, R-181.)
7. **Nothing hangs on a validator that vanishes** (owner, 2026-12-28). What it had shared stands, because the lane holds it (§1.4). What it had shared with nobody was never transmitted, and its user gives it to another home. When it comes back it goes on with a new enclave key, because its enclave never signs a number twice. (This was about a partition that comes back to an earlier home.)
8. **Everything that later decisions go by is in the state root** (2026-12-25): who was missing for how long, whether checkpoints were confirmed, which list is on its way. (Enclave keys were missing until the first piece of a network was covered; repaired 2026-12-26, R-146.) When it was not, two nodes could have the same root and decide differently later.

Simulated (`models/lanes_never_wait.py`, 1,200 networks of 12 in each of seven cases): no settled position ever got a second result, except where two groups did not hear each other for longer than the limit in 6. Without rule 7 it happened in 74 of 400 networks; when whoever is left simply takes over, in all of 3,000 (`models/live_list.py`).

**Built (2026-12-25):** all of the above except rule 6 (14 epochs). Of rule 1, the enclave signs a checkpoint with its strand key; it does not carry evidence of its own, that of the key stands in the state. The vote on every height is deleted. If more than half vanish at once, the others go on, and what may happen only once waits until enough are back. Confirmations are signed by the operator's key, outside the TEE.

**Whoever vanishes is punished (owner, 2026-12-25).** Starting values, chosen by the model: out of the list and without income until it is back; 1% of its own stake the third time within 14 epochs, or when it stays away for more than one epoch without having unstaked. Those who delegated to it lose nothing. How many others are gone makes no difference (owner, 2026-12-25: no exception for outages).

**A new strand key takes two checkpoints.** The first closes the old: checkers who know it approve that producer's pieces only if they name it, and each says in its own strand which position it approved last. The second needs such statements from
more than half of the group, so it cannot miss a certified piece; it records the last position. (Moving its partitions to a new home went with §1.4.)
☑ Since 2026-12-28 no piece waits for its checkers (§1.7, V9), so the second one needs no such statements either, and no number (rule 5): the first checkpoint announces the new key and closes the old one, the next one takes it in.

**A new or returning node (O-4)** follows the checkpoints from genesis or from one younger than the waiting time for stake, fetches the partitions of the newest one from several peers, each checked against the state root, and then the pieces since. For this every node keeps the state of the two newest checkpoints.
Checkpoints are kept forever, their signatures only for the newest and wherever somebody joins or leaves, since each covers the ones before.
**History (settled 2026-12-25; the owner left it to the model; replaces "30 days").** Each node chooses how long it keeps full pieces: all, which is the default, or a number of days, at least 30. The network keeps all of them for ever: a validator that keeps less stores its share of the pieces made by the existing Reed-Solomon code, any third of which restores a piece, is asked for random pieces, and earns nothing without an answer. With fewer than 10 validators everyone keeps everything. The state itself is never discarded.

**Quantum computers (O-11).** Confirmations of checkpoints are signed twice, with Ed25519 and ML-DSA-65 (the existing hybrid). Settled 2026-12-25 (left to the model): only about once a minute; at every one, the signatures of 100 validators alone would take some 7,300 GB a year if kept. That is 5.3 KB per confirmation and key, or about 11 MB per checkpoint with 1,000 validators and two rounds of them: affordable, so nothing has to be combined. Piece certificates stay Ed25519, because a checkpoint replaces them within seconds.
Everything a checkpoint covers is then safe. What remains outside our control is the vendors' own signatures under the TEE evidence.

**Why the voting went (deleted 2026-12-25).** A piece was accepted only on the exact state it was built on, so all validators had to move together and one
offline validator stopped the chain. Commit `4899a65` (2026-12-22, written by a model) answered with a vote on every
round. That treated the symptom. §1.4 to §1.6 removed the causes. `prior_root` in the evidence now holds the digest of the producer's piece before. **No vote on results may come back.**

### 1.8a Validators are registered once; an epoch only measures
**Canonical (owner, 2026-12-26).** Replaces "validators change with the epoch".

1. **Validators do not change.** Whoever is registered is a validator and stays one. Nobody is rotated, chosen anew or replaced because time has passed.
2. **Governance decides who gets in.** What is needed is settled beforehand: an approved environment, the stake, the rules of that network. A registration that is accepted goes in as an object from governance.
3. **In at the same checkpoint.** With the checkpoint that takes in the accepted registration, the newcomer is a validator. It waits for nothing, not for an epoch either, and can work, follow and confirm.
4. **An epoch is a measure and never a limit.** It says how long something has lasted, as a metre says how far something is. No piece, no checkpoint and no validator begins, ends or stops because an epoch does. **Governance may use it as its rhythm,** for security: its own changes, such as weights and rules, hold from an epoch on, so that all know of them beforehand (§1.0n). Nobody waits for that either.

**What ends being a validator:** only the validator itself, by taking out its stake, or a proof against it that leaves it too little stake or shows its hardware to be broken (§1.0d, §1.0l). Both hold with the checkpoint that takes them in.
**Absent is not gone.** Whoever gives no sign stays registered. It is only not counted among those present and gets no work meanwhile. Within the margin and the rules it may show itself again at any time. Once it has been taken off the list, it is in again with the next checkpoint, without registering anew (§1.8, rule 4; §1.8f).

| Where epochs are named in this record | What they do there |
|---|---|
| Stake stays bound for 14 epochs | Measures how long. It holds up no work |
| Notice before new code or rules count | Measures how long everybody has to look at it. Strands and checkpoints go on meanwhile |
| Being away again and again | Measures how often and how long |
| Shares of work | Measures what was proven lately (§2.6) |
| Weights, numbers and rules of governance | The ground they stand on: what is settled holds for a whole epoch (§1.8b) |

**Is it sound? Yes.**
- *At once is safe,* because nobody can make something false true (§1.0a), a newcomer as little as anybody. What it can do harm with is what everybody can: cheat, and then it is slashed at once. Its stake is there from the first moment.
- *Everybody has the same list,* because the registration stands in a checkpoint like everything else. The checkpoint that takes it in is confirmed by those who were there before; from the next one on it counts itself. As long as fewer than half have followed that checkpoint, a list change needs the old and the new to agree (§1.8, rule 4). Nobody waits for that.
- *Many joining at once* gain a say in governance, never in what is true. They need stake for it, and it is bound.
- *Nobody is pushed out.* With a highest number of validators, somebody with more stake would push out another. That is a change of validators nobody asked for, and one more reason why that number goes (§1.7).

The model's reading, where the owner's words leave it open: governance settles the conditions, and whoever meets them is accepted without a vote on each. A subnet may decide on each one if its rules say so (§7).

**In the running node** (R-150): ☐ a newcomer counts from the next epoch on, and leaving counts then too. ☑ Since 2026-12-28 there is no highest number of validators and none is needed on a platform, and no piece is too old because an epoch has passed.

### 1.8b Checkpoints weave, epochs ground
**Canonical (owner, 2026-12-27).** ☐ Not built in this form.

**Two rhythms.** Checkpoints are fast: each is one more turn of the vine (§1.0k), and there are very many in an epoch. The epoch is slow: it is **the ground on which governance stands** and into which the vine is rooted. Neither waits for the other.

| | Checkpoint | Epoch |
|---|---|---|
| How often | As soon as somebody is ready (§1.0) | A day (first value) |
| What it does | Weaves in strands, previews, branches; who registers or leaves holds with it (§1.8a) | Holds what governance has settled |
| Who | The candidate: the first on the true path (§1.8c) | Governance, by votes on the same path (§1.8d) |
| What changes in it | The state | **The rules by which the state is worked out** |

**What holds for a whole epoch,** so that everybody who calculates along has the same: how many calculate each section, the share they get, the table of gas, the room and the target for the price (§5.1), the weights of attention (§1.0n), the accepted environments (§7). A change is known beforehand and holds from the next epoch on. One exception: removing what has been shown to be unsafe, at once (§7).

**Validators and the epoch.** At its beginning stands the list of those who are validators, and all assigning goes by it. **Whoever is accepted meanwhile is in with that same checkpoint** and is drawn from then on; nobody waits for the next epoch (§1.8a, F-25). ☐ *The model's reading:* the owner said "we have the validators per epoch assigned"; it is written down as the list that the epoch stands on, not as a new choice for every epoch, because the owner settled the day before that validators do not change and an epoch never limits.

**Sections: who calculates what.** (Owner: bookmarks and sections, §1.0c.) This is not a second check afterwards and nobody waits for it: each calculates its sections live, beside its own work.
1. For each strand some are drawn, 64 at most, by stake and **from all validators, whatever their TEE.** A public piece gives the same on every platform (§1.18: if results divide by platform, it is held back). Were they drawn only from the platform of the producer, whoever owns all validators of a rare platform would be watched by nobody honest. (Added 2026-12-27; the *report* is still checked by those who know that platform, §1.7.)
2. They divide its strand into **sections** between bookmarks. Each section goes to several of them, drawn anew from checkpoint to checkpoint, so that nobody knows long beforehand whom it would have to win over.
3. **Every section is calculated by several, and all sections together cover the strand.** Nobody calculates everything.
4. Sections join where their fingerprints meet. A section that does not begin where the one before ends is noticed by whoever calculates that one.
5. One who gets something else sets a flag, and everybody can calculate that one section. The calculation decides, never how many say so (D13).
6. Whoever likes may look at any section besides (§1.0n).

**How many for each section?** This number says how many are drawn so that surely somebody looks. It is no hurdle: nobody counts them off, and nothing waits for them. Calculated in `models/sections.py`. A false section gets through only if *all* who calculated it belong together with the producer. *Through:* once. *Ever:* in all tries it can pay for, each costing a tenth of its stake, without anybody else ever looking, which is the worst case. With 1,000 validators and a third of the stake cheating together:

| For each section | Through | Ever | The network *calculates* so much more than one machine |
|---|---|---|---|
| 3 | 3.6% | 56% | 250 times |
| 5 | 0.4% | 8% | 167 times |
| 8 | 0.014% | 0.3% | 111 times |
| **12** | 0.00016% | **0.0035%** | **77 times** |
| 64, all of them the whole piece | none | none | 15 times |

**First value: 12** (chosen by the model); with fewer than 13 validators, all others. Governance keeps it up for each epoch, from what running shows (F-35). **And with a majority of cheats?** One false section meets only cheats in 0.03% of the cases at 51% of the stake (0.7% over all tries), in 0.8% at 67% (17% over all tries). So the chain is not lost at 51% as with work or stake, but far beyond it "one honest one is enough" no longer holds by itself. Governance can ask for more than 12, and whoever has something at stake can always calculate it itself. *What the calculation does not say:* how long it takes between separate machines, and it assumes that calculating along costs as much as making the piece, which was measured on one laptop only.

> **Put right 2026-12-29, after the first measurements.** The last column counts what sections share out: *calculating.* It had been read as what the whole network does, and that was wrong (CHECKLIST, wall of shame 121). Two things every node does for all strands, however many sections there are: it checks the users' signatures (§1.4a, U3; §1.15), and it takes the changes into its own state. For a plain payment that is nearly all there is to do: of 35 microseconds on the measured machine 28 go into its signature and 4 into taking it in; only 3 are calculating. **So for plain payments sections alone bring about a tenth, not 77 times.** For programs that calculate for long they bring nearly what the column says. What can be done about the signatures: §2.0. The model (`models/sections.py`) is to be completed with both (R-186).

### 1.8c The candidate line: who establishes a checkpoint
**Canonical (owner, 2026-12-27).** ☑ Built 2026-12-28 (`node/src/network/lanes.rs`): the line, the trail, dropping a false or silent candidate, head to head. ☑ 2026-12-29: dropped is dropped for the whole checkpoint, and one row of checkpoints (§1.8f, R-181) ☐ the preview that goes with it (R-149) ☐ the picture locked in (R-154) ☐ slashing whoever competes knowingly (needs the preview) ☐ the distance measured between machines.

**Nobody votes on a checkpoint and nobody waits for a number. The first to get there on a path that can be verified establishes it.** Validators race; speed counts. So that they do not run into each other at the end, there is a line shortly before it: not the finish, but the **candidate line.**

1. A checkpoint lies at a certain height. Shortly before it lies its line.
2. **The fastest on the true path that crosses the line is the candidate.** It is only that. Being a candidate does not say that it is right.
3. **The line makes a trail: the others go behind it.** They do not overtake it at the checkpoint and do not compete with it. **They do not follow blindly, and not because it is popular: they watch it like hawks.** Each goes on calculating its own path and holds the candidate against it, all the way to the checkpoint. That somebody trails does not say either that it is honest: everybody goes on being looked at.
4. **If the candidate is honest, it establishes the checkpoint,** with the first signature on it, its proofs and the state of the previews. **Nobody is chosen, nobody leads and nobody agrees** (owner, 2026-12-28): the line only says who was the fastest, so that there is no dispute later. The candidate can be dropped at any time. The moment it proves false all go on along their own path, and the next fastest is the candidate. There is always a true path. **Whoever has been dropped as a candidate is not the candidate again for this checkpoint** (§1.8f).
5. **Head to head:** if several cross together, one is picked, quickly and at random, each with the same chance. Which one does not matter to anybody. All trail behind that one.
6. **Whoever breaks this and competes all the same is slashed.**

**The trail** (owner, 2026-12-28). As they come to the line, each on its own path, all whose state is the same declare it, with their preview, and fall in behind those who are there already. So there is one list, the same for everybody, and no chaos at the line or at the checkpoint. *Nobody leads it and nobody follows it.* Each has calculated its way there itself.
- **Who is in it:** whoever comes with the same state (its preview says so, by the fingerprint). Whoever has another state is not on this path and not in the list, however fast it is.
- **The order:** each says whom it has found there. Who found nobody is the fastest. If several found nobody, or the same ones, it is head to head (point 5).
- **What it is for:** if the candidate proves false or falls silent, the next in the trail is there already. Nobody has to look for it or decide on it.
- **What it is not:** a vote, a condition or a wait. The checkpoint is established whether all have come or not.
- **Pruning** (§1.0n) does the rest beforehand: whoever has something else and cannot prove it, or shows no progress, is let go from the tree of previews. So whom one watches at the line are mostly those who are on the true path, and always some who were drawn.

**The previews are the rails** (owner).
- *Before the line:* everybody sees who is where, so it is known who comes first, and whoever is on another path stands out.
- *At the checkpoint the picture of the previews is locked in* (§1.0j): where everybody was, with which state.
- *Whoever is still behind* sees it when it gets there, and has rails to go by: at each place it can hold its own state against the one that is locked in.
- *What branches off later* carries the picture with it. So the rails for the future are laid already, and a cheat is told by its place.
- *And all of it within one's attention* (§1.0n): everybody looks at what it needs, not at everything. Own work comes first.

**Nobody signs for another, and nobody waits for a signature.** The candidate establishes the checkpoint. The others arrive one after the other, each by its own calculation, and each adds its own confirmation. **They add up by themselves** (*aggregation*), while everything goes on. How many there are is shown, and the user decides (§1.10). It is never a condition for anything.

**Which piece counts?** The one that the established checkpoint has woven in. What it has not woven in is not on the path.

**What it is like** (owner's picture): a graphics processor. Not one task after the other, as on a single core, but very many small parts side by side, each with its own, and fast lines between them. **So nothing is checked again afterwards.** Each looks, live and beside its own work, at what it needs, and calculates that along (§1.0c, §1.0n).

| Added by the model, so that it holds | Why |
|---|---|
| **The distance is measured in ripples, not in a fixed share.** First value: twice as long as a preview takes round the world | Everybody has to have heard of the candidate before the checkpoint. The owner named 1% as an example. Calculated (`models/candidate_line.py`, 100 validators): at 1% of a one-second checkpoint nearly every one is established twice, at one ripple 5.5%, at two none. If checkpoints come faster than that, the line of one lies before the checkpoint ahead of it |
| Slashed only on proof: its own signed preview shows that it knew of the candidate, and it established one all the same | Whoever has not heard yet is honest |
| The pick follows from a value fixed beforehand (§1.7a) | Otherwise somebody would try until it wins |
| The place of the candidate is checked like any other | Somebody might say it has crossed and has not |
| If nothing more is coming, whoever has something makes the checkpoint | In a quiet network a payment must not wait for a height that is not reached |
| Only the race for the checkpoint slows down, never anybody's own strand | §1.0, point 1: nobody is interfered with |
| Establishing a checkpoint earns nothing extra. *The same chance* is about being picked, not about a reward to be shared | So there is nothing to be won by pushing |

| Is it sound? | |
|---|---|
| The candidate leaves out strands of others | They are proven without it, and the next checkpoint covers them |
| One is always the fastest | It establishes often and decides nothing by it: neither what is true nor what a piece contains |
| A candidate falls silent | The next takes over. With a third of all silent, half a ripple is lost on average |
| Some do not hear the others for longer than the line is ahead | Everybody goes on along the true path, and nobody waits. There is one row of established checkpoints all the same. Whoever has missed one comes in with the next, and what it has shared stands (§1.8f) |
| **Somebody with broken hardware signs two pieces for one number,** both calculated correctly | Normally one of them is woven in and the other shows in the previews, and that is the proof for slashing. Only somebody who is cut off for longer than the line is ahead could be shown the other one meanwhile. It is seen as soon as they hear each other. No share of the stake helps or prevents it. Against it: drawn far connections (§1.0f), and for large sums waiting until more is woven over it |

### 1.8d Governance runs on the same path
**Canonical (owner, 2026-12-27).** ☐ Built in part: proposals and votes are transactions and are counted by every node; the 80% and the public network's own rules are not.

**There is one path, and governance is on it like everything else.** A proposal is an object. Each vote is a signed object. They go through the same lanes, are seen in the same previews, are calculated along by whoever follows, and are woven in by the same checkpoints.

- **80% for now** (owner): a proposal is accepted once it holds the votes of 80% of the stake on the list. This is a count inside an object. Whoever calculates along counts the same votes and gets the same.
- **"Enough votes are there" when they are not** is a false piece like any other. It shows, nobody follows it, and it is slashed.
- **It holds from an epoch on** (§1.8b). In a system this fast a vote may take longer than one epoch.

**This is no 51% attack, not even in part.** There a majority decides *which history is true*. Here votes decide *which rule holds from now on*, and whether the votes are genuine and rightly counted is settled by the path.

| What 80% can do | What it cannot |
|---|---|
| Settle a rule, also a bad one, such as bad code. That is a real decision and no attack on the path. Against it stands that everybody sees it coming and has notice (§7) | Make a false payment true, take money, rewrite what has been |

**A true fork is a true fork.** Whoever does not accept a decision can go on by the old rules. Then there are two networks with two sets of rules, each true by its own, for everybody to see. Nobody has been deceived and nothing past has been changed.

### 1.8e Coming in at the checkpoint: side by side, on the rails
**Canonical (owner, 2026-12-28).** ☑ With whole pieces, tested (C12, C13). ☐ By sections (R-176).

**Does a checkpoint hold others up while they calculate? No.** Whoever establishes it is ahead because it is the first with the records. *"There is a leader, a non-blind leader, established at the checkpoint, because it's the one with the records. We always know who is first"* (owner, 2026-12-28; spelling put right). So somebody is in front, in everybody's sight. Nobody has chosen it, and nobody follows it blindly. The trail is woven in, and the constraints tighten towards the checkpoint (§1.0k). All others come in as they get there, **in parallel and not in order**. The order in the trail (§1.8c) says only who is the candidate and who would be next. It is no queue.

**Nobody arrives with empty hands.** On its way each has already checked strands of others: sections it has calculated, with the fingerprint at which each ends (§1.0c, §1.8b). So at the checkpoint nothing has to be gone over again. What is left is putting the strands together, and that completes the rails.

**The parallel in parallel** (owner, 2026-12-28). It is not only that all validators come in side by side. Within each of them its own strand, the strands of others, the rails and the state of the previews go on at the same time as well, and none of these waits for another. At the checkpoint they come in together.

**Like poles along a track** (owner). On its way each validator has taken hold of strands and checked them, and holds them like a pole. When they come in, the strands only have to be drawn together between the poles, and the rails are whole. No pole is stuck behind another, and none has a position to wait for.

**How they are put together:**
1. **The first lays the rails.** The established checkpoint names the pieces it has woven in, the root, and for each strand the places at which its sections join, each with its fingerprint. From then on what it contains is fixed.
2. **Whoever comes in lays its own strands on them.** For each section it has calculated it compares one fingerprint. That costs next to nothing. The same: its strand is part of the rails.
3. **What is missing** it takes from others who have calculated it, and says so (*by others*, never *by me*). If nobody it knows has, it calculates that section itself, all missing ones side by side, on as many cores as it has. Each begins at a joint, so none waits for another.
4. **It goes on at once.** It takes in the changes with their proofs, holds the root against the checkpoint's, and works on from there. Whatever it still wants to look at runs beside that.
5. **It signs what it stands for:** which strands it has calculated itself. That is laid to those of all others.
6. **Something else at one place:** that one strand is held back, a flag goes out, and the proof decides (§1.0c, §1.0j). All other strands stand, and everybody goes on.

**Why it can go on side by side.** Laying strands together is a union: for each place the fingerprints, and for each fingerprint who has calculated it. It gives the same in whatever order they come, however they are grouped, and if something is heard twice. So nobody has to come in before anybody else, nobody is asked for its turn, and whoever has heard of the same strands has the same picture.

| Is it sound? | |
|---|---|
| Does the checkpoint change when somebody comes in later? | No. What it has woven in is fixed. What grows is how much of it has been calculated by how many. What somebody brings besides, pieces of its own and its picture, goes into the next one (§1.0o) |
| Is it a condition that all strands are there? | No. It is shown how far it is, and the user decides (D18, V9) |
| Does taking over the strands of others weaken "own calculation"? | No, as long as it says which is which (V5). A confirmation covers only what one has calculated oneself |
| All take over from each other, and nobody has calculated a strand | A strand nobody has calculated is shown as that. Some are drawn for every section (§1.8b), and a checkpoint takes in only pieces that somebody honest has calculated along (D32) |
| Somebody lays down a strand it has not calculated | It says no more than that one has said it. If the strand is false, its signature speaks against it (1%, §1.0d) |
| A false strand among many true ones | Shows as two fingerprints at one place as soon as one other has calculated it. Nothing else is touched |

**Tried with a small model** (`models/weaving_in.py`): 2,000 random networks, each laid together in six random orders, with strands heard twice. Never another result, no false strand missed that somebody else had, no true one doubted. In steps of one strand, with 100 validators, 400 strands and 8 cores, the last one is in after 7 steps if each has 90% already, and after 50 if it has nothing; one validator after the other would take 545 and 5,000. *What it does not say:* anything about time. A step is a strand, comparing is free, and messages take none. The real numbers come from the baselines (§1.17, step 4).

*Terms:* what is laid down = a section of a strand that somebody has calculated, *verified segment*; rails = the joints of all sections with their fingerprints, *segment commitments*; laying together = *join of a semilattice, conflict-free merge*; coming in = *parallel catch-up*.

### 1.8f One true path: there is no network split, and what is valid stands
**Canonical (owner, 2026-12-28).** ☑ What is shared stands and is not made anew. ☑ Since 2026-12-29: one row of checkpoints, and who is in for which (R-181; `node/src/network/lanes/row.rs`, `engine/presence.rs`). ☐ More than half gone for 14 epochs (§1.8, rule 6).

> *"There is no network split. When a network split doesn't halt anything … it ignores, because it knows its true path."*
>
> *"How do they cut? Because once one derails, it means it's a cheater. … Validators are per checkpoint, meaning those dropped, following the rules, can rejoin next checkpoint. So how can someone who strayed from the true path come in? Once it's dropped it can't come back during the checkpoint. That's a rule."*
>
> *"They can show themselves again as long as they stay within the margin or rules."*
>
> *"If the payment is valid and made on a lane it is sent and propagated, it's sent to all validators in its lane."*
>
> (Owner, 2026-12-28; shortened, spelling put right.)

**Connections break; the network does not split.** Somebody may not be heard for a while. That is a silence. It halts nobody, nobody waits for it, and it makes no second network: there is one true path and **one row of checkpoints,** each established by the fastest on that path (§1.8c).

**Who is in is settled checkpoint by checkpoint:**

| | In this checkpoint | In the next |
|---|---|---|
| **Within the margin and the rules,** also when it was slow or silent for a while | In. It may show itself again at any time, and comes in side by side with all others (§1.8e) | In |
| **Dropped:** it has broken the margin or left the true path | Out until this checkpoint is over. A dropped candidate too: the next in the trail has its place | In again, if from then on it keeps to the margin and the rules |
| **Dropped, and proven a cheat** | Out, and slashed at once (§1.0d) | The same, with the stake it has left. After two pieces for one number only with a newly approved environment (§1.0l) |

*Dropped and slashed are two things.* Whoever is off the true path is dropped, always and at once: to stop counting somebody takes no proof. Slashing takes a proof (§1.0d) or a broken margin (§1.0p). (How the owner's two sentences, *can't come back during the checkpoint* and *can show themselves again*, go together in this table is the model's reading.)

**Which is the one row, when some did not hear the others and all went on?** Nobody chooses it and nobody is asked. Rules that stand already tell it, from what everybody has signed anyway:

> **Whoever was not there comes in. Never those who were.**

| | | From |
|---|---|---|
| **Who was there** for a checkpoint | Whoever has come in at it; its signature says so (§1.8e, point 5) | §1.8, rule 4 |
| **More than half of the list before were there,** or exactly half, with the first on the list among them | That is the row, however far somebody else has got alone | §1.8, rule 5; D13 |
| **Nowhere so many,** because more than half are silent for everybody | As at the candidate line: whoever is ahead counts; if they are as good as level (first value: within 3 checkpoints), head to head | §1.8c, points 2 and 5 |
| **Somebody was noted as vanished and is there again** before that counts | The note falls, and it stays on the list | *They can show themselves again*, above |

So a stalled or silent one does not affect the network, and neither does one that ran ahead alone. Two against two has its answer in it: the two with the first on the list go on, the other two come in. *Nobody wins by that.* What those two have shared stands all the same, and what is true is told by the proof and by one's own calculation, never by this.

*What it costs:* each signs once for each height. Whoever comes in from a row that had got further can sign again only from there on. Where more than half depends on exactly that one, what may happen only once waits until then. Payments, strands and crossing do not.

(That the owner's words and these rules go together like this is the model's reading. **Tried with a small model,** `models/one_row.py`: 2,000 random networks of 3 to 9 in which some do not hear the others for a while. *By this rule* there was one row again after 2 moments in the middle case and 26 at most (a message takes 1 to 3). In 1,323 of them more than half were there, and in none did they have to go over. Nothing that somebody had ever went away, and all that was shared was woven in at the end. Three who were there were taken off the list: silent for 80 moments, where 60 are allowed. *By length,* as the program did it until then, more than half had to go over to fewer in 83 networks, somebody was taken off who was there in 196, and something went away for a moment in 1,014. *By this rule, but coming in at once,* something went away in 977. Two lists side by side: never. Not modelled: cheats, two homes that write the same thing, the time a calculation takes.)

**What becomes of its work.** Each question has its answer already:

| Question | Answer | From |
|---|---|---|
| What it shared with others in the lane? | It is transmitted, and the lane holds it. It stands as it is: its place in its strand, its result, its fee, its time. The next checkpoint weaves it in. Nothing is made anew | §1.4, D40 |
| What it shared with nobody? | It was never transmitted. Its users see that and give the same signature to another home | §1.4a, U5 |
| What it has established as checkpoints meanwhile? | They are none. There is one row. They stay what every preview is, bookmarks: from them its strands can be calculated (§1.0c) | §1.8c; §1.17, step 3 |
| Is anything undone? | No. There is no rollback and no side chain. Nobody goes back; everybody only adds what it lacks | §1.11, F-1 |
| How does it come in, and when? | **With the next checkpoint.** Its strands go ahead; beside its own state it calculates what it has missed. The next checkpoint of the row weaves its strands in, and with that one it comes in and goes on from there. So nothing that somebody has is away in between. Meanwhile its own strand goes on, and it establishes no checkpoint. If it hears nobody any more, it goes on by itself | §1.8, §1.8e |
| How do the others look at its strands? | From the bookmark they name. With the state that was there they calculate the section, beside their own work. The last beacon of whoever dropped out stays in the picture for that, for as long as it is away and for 64 checkpoints more (§1.0p) ☑ R-182. Ways of up to 1,024 checkpoints are calculated at once **[M]** ☐ meanwhile the node does nothing else (R-167) ☐ after a restart of its own a node has no older bookmarks | §1.0c, D31 |
| Which price and which time hold in its pieces? | There is one global price. A piece goes by it as it stood at the checkpoint the piece names, the last one its home knew. The time likewise | D35, §1.18 |
| Meanwhile somebody unlocked the same object here and there? | Only its own user can do that, by signing one version twice. What the established checkpoint has woven in counts; the other signature never was, and holds up nothing else in its piece ☑ R-184 | §1.4a, U4, U8 |
| Calls to the same contract here and there? | None is lost and none runs twice. They come after those that are woven in already, and run in that order. What showed as their result before that was a preview | §1.4a, U6, U9 |
| The same signed payment comes to two homes? | It counts once; it has one name | §1.4a, U1 |
| Somebody signs *different* payments with one number, or more than the account holds, here and there? | **What the established checkpoint has woven in counts.** The other is not on the path, and nobody is given money that does not exist. The signatures show who did it. Whoever is to receive something sees with whom it is shared and whether it is woven in | §1.8c, §1.10 |
| Two against two, or any other numbers? | No side wins, and nobody counts. *"All a node cares about is its true path, its own calculations, and correct validators following the rules. Whoever breaks them is a cheater, corrupt, dropped baggage."* (Owner, 2026-12-28.) Not being heard is no cheating by itself: that is told by the proof and by the margin | §1.0a, §1.0p |

**That it stands, tried with a small model** (`models/both_parts.py`, written for the earlier text of this section): 2,000 random networks in which some do not hear the others for a while, 77,705 payments in the smaller groups. Taken as they are: no other fee, none impossible, the same result in every order, no money made or lost. Made anew instead, as the model had built it, 31,973 would have cost another fee and 25,306 would not have been possible any more. The prices, limits and moves in it are made up.

**Put right here on the evening of 2026-12-28.** This section was called "two parts come together". It let both sides go on with checkpoints of their own, chose between them by length, and let an account *owe* what its owner had spent twice. All of that was the model's (CHECKLIST, wall of shame 94 to 96). The first two are against the owner's words above. The third would have paid out money that does not exist, against §1.8c and the promise of conservation in §1.0m.

### 1.9 The rules by number
D1–D11 are quoted by checklist items; D12–D33 are the owner's of 2026-12-26; D34 follows from D32; D35–D37 are the owner's of 2026-12-27, D38–D43 those of 2026-12-28.

| # | Principle | Source |
|---|---|---|
| D1 | Correctness comes from verifying the producer's TEE attestation and code measurement, not from re-execution. Sampled re-execution is an optional backstop. | §1.1; `22` §2–5, §8; guide 02.02 |
| D2 | A validator's weight counts only if its attestation is for this piece, not a repeat, fresh, with a real measurement, and binds the outcome. | guide 02.02c; `aevor-consensus::pou` |
| D3 | Security levels (Minimal 2%, Basic 10%, Strong 33%, Full 67%) are **information for dapps and wallets**: how much of the stake has confirmed a transaction, so a client can decide how long to wait. They never decide what is valid or produced. | Owner's decision, 2026-12-23; `LAUNCH_GUIDE.md` line 91; `15` §4 |
| D4 | No level is raised, lowered or enforced by consensus. The whitepaper and guides 02.04, 02.05 and 02.02c said otherwise; this supersedes them. | Owner's decision, 2026-12-23 |
| D5 | "Valid until proven corrupted": the frontier advances only with attested work, is audited, corruption names its producer and is slashed, what is true is not taken back (the one exception: §1.11). | §1.11; guides 02.04, 02.08 |
| D6 | No leader. Validators work side by side, each on its own strand, and what they make adds up. | `WHITEPAPER`, sections 4.3 and 4.5; §2.1; `15` §2 |
| D7 | Everything is an object, locked in one lane, in one version. Whoever it belongs to unlocks it by signing. No validator holds, locks or controls it. Conflicts are settled before execution: ordered, never refused. (Until 2026-12-28 this said *one home lane*: the model's.) | §1.4, §1.4a, §1.11 |
| D8 | Looking is spread and live. Every section is calculated along by several, drawn from all validators whatever their TEE; all sections together cover the strand. Nobody waits for them; whoever does not answer is replaced. | §1.7, §1.8b |
| D9 | Pipelining: the pieces of a validator's strand follow each other without waiting. | §2.5; §17.232 |
| D10 | Where several enclaves run the same work, their results must be unanimous; divergence is evidence. | guide 06.08 |
| D11 | A network is as strong as the weakest platform it accepts. | §3.4 |
| D12 | The fastest goes ahead unhindered. The others follow in the order of their speed, each by its own calculation. Slow ones hold up nobody and are not punished. | §1.0 |
| D13 | The proof decides what is true, never a number. Numbers count in two places only, and never on truth: the votes of governance, and when absent validators leave the list. | §1.0a, §1.8, §1.8d |
| D14 | Calculated on the machine, each in the same environment; everything on the chain is signed by whoever made it; nobody waits for the signature of another. Users sign an object once for each version; validators sign their pieces, their beacons, and at a checkpoint the state they come in with, never payment by payment. | §1.0b |
| D15 | Validators show each other their state while they work. A difference is the alarm, the proof the judgement. | §1.0c |
| D16 | A cheater is seen, dropped and slashed at once, on proof. Whoever comes back from a false path has been slashed already. A false path does not reach the honest one. | §1.0d |
| D17 | Validators are registered once, accepted by the rules of governance, in at that same checkpoint, and do not change. An epoch measures and never limits. | §1.8a |
| D18 | When a result is trusted enough is up to its user. | §1.0, §1.10 |
| D19 | Private and other costly work goes out of the public path and back in as a signed object, and interferes with nothing. The object decides what is private, not the lane. | §6.2a |
| D20 | There is no "final". The chain is only added to; proof makes true, following makes trust. Only what may happen once needs an order. | §1.0e |
| D21 | Neighbourhoods arise by themselves. Neighbours keep in step, see each other's preview, and patch only what differs. The order of arrival never changes a result. | §1.0f |
| D22 | One tree of many branches. Everybody signs off branches as it goes, from its own position; a checkpoint is the picture of them. | §1.0g |
| D23 | Nobody rules over the order of arrival. What belongs to one person is ordered by its versions, what many may use by what the strands name; everything else needs no order. What is looked at first goes by closeness (D27). | §1.0i, §1.4a |
| D24 | Validators warn each other with flags, which are heard before everything else. A cheater is ignored by whoever has recognised it and slashed on proof, but not blocked. The checkpoint keeps the state of the previews. | §1.0j |
| D25 | It tightens by itself: every checkpoint takes in the state of the previews and all branches and lies over what was before. What is false is not woven in. | §1.0k |
| D26 | The rules are what makes a lane. Whoever does not keep to them is not on it. Broken hardware is out until it is repaired and approved again. | §1.0l |
| D27 | Attention is limited. It goes to whoever is aligned, proven and at my pace, then near; never blindly to the fastest; nobody gets more than its part; a share is always drawn. | §1.0n |
| D28 | Everybody looks forward. Each signs where it is; the past is contained in it and is not gone over again. Whoever began later counts from there. The pictures of all, laid together, give the state of the previews, and that is a part of the security. | §1.0o |
| D29 | Numbers that governance keeps up (weights, sections, shares, gas, room) are found by running and hold for a whole epoch. They never decide what is true. | §1.0n, §1.8b |
| D30 | Whoever follows a public branch calculates it itself. Every branch has somebody who does, some of them drawn. So a stolen key or a forged report is a matter of that validator and not of the chain. | §1.0, §1.15 |
| D31 | A preview is a bookmark and never a fork. From it anybody can calculate a section; sections join where their fingerprints meet. Each says what it has calculated itself and what others have. | §1.0c |
| D32 | Within a lane as soon as the lane has it, between lanes at the checkpoint, for everything: payments, objects, calls, deployments, looking elsewhere: declared, locked, looked at, arrived. The checkpoint takes in only what somebody honest has calculated along. | §1.5 |
| D33 | Genesis is a document. Whoever releases it launches the network, at once, and has no special right afterwards. Its fingerprint is the name of the network. | §1.0h |
| D34 | An object is in one lane at any time. What was sent somewhere is answered or sent back from the lane it went to, once, and never taken back from the side it came from. | §1.5, §1.17 |
| D35 | One global price for a whole network, by how full all of it is. No lane has one of its own. A piece goes by the global price as it stood at the checkpoint it names. Each subnet as its own rules say. | §5.1 |
| D36 | A checkpoint is established by the first on a verifiable path. Shortly before it lies the candidate line: the fastest across is the candidate, for as long as it is true; nobody follows it, everybody goes along its own path and holds the candidate against that. Confirmations add up by themselves and are never waited for. No number of signatures decides which one counts. | §1.8c |
| D37 | Governance runs on the same path. Votes are objects, counted by whoever calculates along; 80% for now. They settle which rule holds from now on and never what is true. | §1.8d |
| D38 | The fastest is never unchecked. All are interwoven by the rules alongside the one true path. Everybody sets beacons as it goes, and those behind hold their state against them. Whoever is slow, drops out or is caught slows nobody and stays in the picture with what it did. The gap has a margin at both ends: whoever breaks it breaks the rules, is slashed and is dropped baggage, out for this checkpoint. It never decides what is true. | §1.0p |
| D39 | A checkpoint holds nobody up. All come in side by side and lay the strands they have calculated on its rails; what is missing is calculated in parallel. The order in which they come changes nothing. | §1.8e |
| D40 | What is valid stands. A valid payment made on a lane has been sent to all who follow that lane, and it counts as it is. Nothing that was shared is made anew, also when whoever entered it was not heard by all for a while. | §1.8f |
| D41 | A lane is an environment that governance has approved. A home is a validator's own copy of it; a user has none and needs none. The lane locks an object, and no home does. Shared with nobody is never transmitted. The user sees whether it is shared, with whom, and how many have it. | §1.4, §1.10 |
| D42 | There is one true path and one row of checkpoints. There is no network split: broken connections halt nobody and make no second network. Whoever was not there comes in, never those who were; the list tells who was (§1.8, rule 5). Where more than half are silent for everybody it goes as at the candidate line. What somebody has established for itself meanwhile is a bookmark and no checkpoint. What the established checkpoint has woven in counts. | §1.8f, §1.8c |
| D43 | Who is in is settled checkpoint by checkpoint. Within the margin and the rules everybody may show itself again after a silence, and a note that it has vanished falls then. Whoever breaks them is dropped for this checkpoint, cannot come back into it, and can be in again with the next. To drop somebody takes no proof; to slash takes a proof or a broken margin. | §1.8f, §1.8 |
| D44 | Everything enters by the gossip rule: signed, to the lane, passed on first; one version, one use; whoever is ready enters it; one order for all, from what the strands name, and by a random value where two are head to head. So nothing is spent twice, and no call runs twice. | §1.4a |
| D45 | A call, a loan and private work go the same way: their objects go out into a side lane, locked, and come back with the checkpoint. | §1.5, §6.2a |
| D46 | When governance takes a lane off, all validators hold its objects in the limbo lane, for governance, until their users sign them into an approved lane. They are there with the next checkpoint. | §1.7b |
| D47 | There is one time, the one the checkpoint names. Time and the random value go along with the preview while all move towards the checkpoint, and are hardened on the way. The checkpoint decides, as before. | §1.8, §1.7a, §1.0c |


**Superseded:** Tendermint voting; any text that makes security levels a consensus rule; `16` where it says a signature prevents double
signing (it only proves it afterwards).

### 1.10 Security levels: for dapps, never a limit
**Canonical (final review). Not built yet;** what is built is that the API tells apart *proven* and *covered by a checkpoint* (§1.13). The Security Level Accelerator was meant to make confirmations fast and visible. It never was a brake. The separate accelerator code goes (CHECKLIST R-77); this replaces it.

- **Shared or not comes first (owner, 2026-12-28).** The sender sees whether its payment is shared, with whom, and how many have it. As long as nobody else has it, it is shown as *not transmitted yet* (§1.4). ☑ R-179 (☐ GraphQL and gRPC).
- **This is what the user decides by (§1.0).** Trust grows with every validator that arrives at the same result. A result that nobody but its producer has checked yet is shown as exactly that.
- **Confirmations cost no extra messages.** Every piece lists the newest pieces its validator has accepted since its last one. The piece is signed anyway, so this is a signed confirmation of those pieces and of all they list. A confirmation of a checkpoint counts too, for validators with nothing to send.
- **Accepted is not the same as needed.** The list is separate from the pieces this one depends on (§1.5). Nothing ever waits for it, so a level cannot slow or stop a piece.
- **A level is a share of stake:** 2%, 10%, 33%, 67%. By stake, because a count could be raised with many tiny validators. The API reports the number of validators as well.
- **It shows how tight something is:** how many have woven over it, and how often (§1.0k ☐).
- **It is fast by itself.** Nearby validators receive a piece first and so confirm first. (Whom one previews is another matter: §1.0n.) Asking the nearest ones on purpose is not needed, and choosing who certifies by distance would break the random draw (§1.7).
- **Full is not the same as a checkpoint** (§1.6). The API shows both.
- **What a dapp can do:** read the level, get told when it rises, or wait for one before it goes on. A contract cannot read the level, because each node sees its own at a given moment. It can accept a proof (the signed confirmations) as input, which every node checks the same way.

### 1.11 What is never undone, and what is only dropped
**Canonical (final review, F-1): no rollback.**

**What was decided, and why.** The first whitepapers (2025) ran transactions on a guess and rolled back on conflict. Commit `7e7c604` (March 2026) removed that.
Its reasons, from its text: no work is wasted on transactions that cannot commit, there is never a half-correct state, and a sender gets a clear answer.
It gives no measurement.

**Does the reason hold with PoU?** Yes, and more strongly than the text says:

| Point | No rollback (now) | Run on a guess, roll back |
|---|---|---|
| Evidence | A piece states one result, once | Fine only if every guess is settled *before* the enclave signs. Undoing signed work would make evidence worthless |
| Between strands | A refused piece affects only its own producer | Undoing one piece undoes every piece built on it, on every node |
| Taking back | What is true stays | An application must handle a result that disappears |
| Busy objects | Calls run in order | Repeated re-runs, slowest exactly when load is highest |
| **What the user must supply** | **Every object, in advance** | Nothing. **This is the real advantage of the other side** |
| Contracts that choose at run time | Fail if they touch something undeclared, and the sender pays | Work |

**So the price of this choice is the declaration, and today the user pays it alone:** there is no way to try a transaction first and learn its objects (R-104). With a
trial run that fills in the list, no rollback keeps its advantages and loses most of its disadvantage. What remains: the state may change between the trial and the real run,
so a contract may then touch an object that was not listed.

**Guessing inside the enclave** is allowed and changes nothing for anyone: a producer may run transactions on a guess and repeat those that clashed, as long as it signs only the result
of running them in order (§1.5). Whether that is faster than today's way is a question for the measurements, not for the design. Undoing anything *signed* stays ruled out.

**The rule in each case.** The March text refused the second of two clashing transactions, but also said that dependent transactions are ordered. Ordering serves its reasons better:

| Situation | What happens | Is anything undone? |
|---|---|---|
| Two transactions in one piece touch the same object | They run in the piece's order. The order is fixed before either runs (§1.5) | No. Nothing is guessed |
| A program touches an object it did not declare | It fails | No. Its writes were only in its own buffer |
| A program fails or runs out of gas | None of its writes are stored. **Its nonce is used and it pays for its gas** (R-48) | No |
| A called contract fails | The whole transaction fails | No |
| Two strands use the same version of an object | If one person signed both: what the established checkpoint has woven in counts, the other never was. If two people call the same contract: both run, one after the other (§1.4a) | No. Nothing of it had counted yet |
| A call fails | The payment and the unused fee go back to the sender as an ordinary credit | No |
| A producer goes on before its last piece is certified (§2.5) | If that piece is refused, the producer drops it and its own later pieces, and its transactions wait for a new piece | Only work in the producer's memory. No other node had applied it |
| A node stops while saving | It finds the last complete height | No, once a height is saved as one unit (R-58) |
| A piece is proven, not yet settled | The lane holds it, once it is shared | No. What was shared with nobody was never transmitted, and its user gives it to another home (§1.4a) |
| A piece is settled | It stays, on every node | **One exception:** a broken vendor TEE that signed two pieces for one number (§1.6). It can only concern pieces after the last checkpoint |
| A checkpoint covers it | It stays | No |
| Whoever entered it was not heard for a while | What it shared stands as it is and is woven in with a later checkpoint (§1.8f) | No |

**Why not refuse the second transaction?** It uses no less work in total, since the sender must send it again, and a popular contract would serve one call per
piece while its other users see failures that are not their fault. The cost of ordering is that calls to one object do not run in parallel, which is true either way.

**Three words, used strictly.** *Refused*: never ran, costs nothing. *Failed*: ran, stored nothing, pays gas. *Stays*: is not taken back. "Final" is not used any more (§1.0e), and "rolled back" is not used for transactions.

### 1.12 Objects
**Canonical. Approved by the owner on 2026-12-24, built the same day (R-106).** It restores the design of April 2025 (`84c6db1`, `cd6b182`) and adds what is marked +. ☐ Two consequences were not put to the owner at the time: handing over contract code also hands over the right to upgrade it, and a person's objects lie in that person's partition.

An object has an owner, a kind, data, a privacy level and a version. + It also records its **maker**, the contract that created it.

| | Rule |
|---|---|
| Contents | Changed only by the maker's code, if that contract owns the object or its owner signed the transaction (+). Without a maker, by the owner |
| Hand over, delete | The owner, unless the maker locked the object (+); or the maker's code under the same condition as above |
| New ids | Only the network gives them out, from maker, signer, nonce and a counter. An id begins like its maker's address, so an object lies in its maker's partition of the state (§4.1), a person's object in that person's (+). Handing over changes the owner, not the lane |
| Deleted | Marked, not erased; the id is never used again (+) |
| Size | 16 KB (+; owner left the number to the model, 2026-12-25). It was 256 KB for a day, which let files into the chain (§4.0) |
| Price of storing | The same per byte however it gets there: 200 gas for 8 bytes (+) |
| Contract code | Can be handed over, and with it the right to upgrade; not changed or deleted by a program |
| Conditions | A transaction may insist on the version or the fingerprint its sender saw. It is judged when the transaction's turn comes; the transaction *fails* (§1.11), never the piece |
| State root | Covers the object whole, not only its data |

People create, hand over and delete without a contract by a transaction with an empty program. Tokens that are money are balances, not objects (§5.2). A transaction may carry a note of up to 1 KB (+) that everyone can read. The security level is not part of a transaction: it is what a transaction *has reached* (§1.10).

### 1.13 Proven at once; a checkpoint is a baseline, never a gate
**Owner, 2026-12-25.** PoU is evidence, not opinion. A piece whose evidence holds is correct from that moment. A checkpoint does not make it so.

| | What it is |
|---|---|
| **The piece's evidence** | Proves that the accepted code ran, on exactly these inputs, with exactly this result |
| **The checkpoint** | A common starting point: from it, anyone can work forward without knowing anything older. It is also where validators, stake and lanes change, and what people see and decide by (§1.0) |

- **Anyone can check any object, account or stake by themselves:** take the value and proof from the last checkpoint, then the pieces since then in which it was used (§1.4), and check the evidence of each. Nobody has to be asked, and nothing older is needed.
- **What it takes:** the vendor's public keys and the network's list of accepted code (§3.2). Someone with the same TEE and version can also run a piece again. Neither needs a vote.
- **Nothing waits for a checkpoint** within a lane: no payment, no object, no app and no display. What goes from one lane to another crosses at the checkpoint (§1.5; owner, 2026-12-26), and there the order of calls to one contract is fixed (§1.4a, U9). An app shows a result as soon as its piece's evidence holds, and may show how much stake has confirmed it (§1.10) and whether a checkpoint covers it as further information.
- **Words.** *Proven* means the evidence holds. *Covered by a checkpoint* is said separately. Nothing proven is called unproven because no checkpoint covers it yet.
- **What evidence alone cannot show** is that a producer has not signed a second piece for the same position. The strand key in the hardware prevents that (§1.6), and the certificate of the checkers is the second barrier (§1.7). With the software TEE neither is a guarantee.

**Built 2026-12-25 (P-30):** objects, and what became of a transaction with its note and events, are proven by the piece at once: last checkpoint, then the evidence of the piece that changed it. `proven` and `checkpoint` are told separately everywhere; live events are sent when the piece's evidence holds.
Nothing waits for a vote any more. ☐ **Still to come:** balances and stake are proven as of the last checkpoint. Pieces state additions and subtractions now, so the way named above (checkpoint, then the pieces in which the account was used) is open for them too.

### 1.14 AevorVM and execution on this design
**Reviewed 2026-12-26:** `aevor-vm`, `aevor-execution/src/composed`, `aevor-dag/src/dependency` and `execution_dag`, and how a piece uses them. One path only: `make_lane` → `verify_execute_commit` → `ComposedExecutor::process_with_limits` → the interpreter.

| What the design asks | In the code | |
|---|---|---|
| Order fixed before anything runs, nothing undone (§1.11) | `execution_waves`, from declared objects alone. Writes stay in the transaction's own buffer until it succeeds | ☑ |
| All cores (§2.6) | Every wave runs in parallel, without a lock. A wave waits for its slowest program; one after another are only putting away what a wave wrote and collecting results | ☑ |
| What comes from or goes to another lane crosses at the checkpoint (§1.3a, §1.5) | Since 2026-12-29 between lanes (`node/src/engine/lanes.rs`, `calls.rs`) | ☑ ☐ one test open, R-184 |
| A program touches only what it declared, in its execution lane (§1.5) | `GatedObjectStore` refuses the rest at run time; every node checks what changed. A call takes all it needs into its execution lane at once (2026-12-29) | ☑ |
| Failed: stores nothing, pays its gas | Yes | ☑ |
| Order and time are those of the checkpoint the piece names (§1.8) | `CurrentHeight`, `BlockRound` and `BlockHashAt` go by `LaneHead.base`, `CurrentTime` by `LaneHead.time` | ☑ |
| A call that comes from another lane sees its sender's balance from there | It brings it along | ☑ |
| The path is signed, not only the result | Execution DAG (§1.3a) | ☑ |
| Randomness | `Entropy` follows from where the piece belongs: its number, the one before it, its checkpoint, what its home had taken in. What else is in the piece plays no part (since 2026-12-29). **Its producer can still choose it,** by choosing in which of its pieces something goes (shown: `open_weakness_the_maker_of_a_lane_can_choose_its_random_value`). Good for spreading things, not for lotteries | ☐ §1.7a: an instruction for the value that belongs to an object |
| Money (§5.2) | `SelfBalance` is the sender's, not the contract's; a value in a call is refused | ☐ step 8 |
| A whole contract declared; looking at objects elsewhere (§1.5) | Built 2026-12-26, and tried on random networks with pieces in any order | ☑ |
| The enclave was given the true state (§1.5) | The gate notes the version of every object it takes from the store, failed programs included; every node compares | ☑ |
| `TeeEnter`, `TeeExit`, `TeeAttest` | Only set a flag. **They stay (owner, 2026-12-26), but a program that uses them is refused until each does what it says:** see below | ☐ |

**What the TEE instructions are for.** The design of June 2025 says that contracts can ask for secure environments themselves. The whole piece runs in the TEE already, so these are four different abilities:

| Ability | Where it belongs |
|---|---|
| Keep a part of a contract secret (`TeeEnter`, `TeeExit`) | The level of each object decides (§6.2), not a statement of the program. They come with step 8b, as the part of a program that may touch such objects |
| Prove a result to outsiders | The evidence of the piece does (§1.13) |
| Use a service in another enclave | Requests and signed answers (§7, P-18) |
| **Know in which approved environment it runs,** for example to work only on real hardware (`TeeAttest`) | New here; stood in no plan. Answered from the state, which names the environment behind the producer's key, so everybody who checks gets the same answer |

`aevor-execution/src/enclave` is an earlier way of making evidence, used by tests only; the node makes it for the whole piece. What else has no users in these crates is in R-78, R-95 and R-103, and is not removed without the owner's go.

### 1.15 Security review: what AEVOR has to reckon with
**Done 2026-12-26 over the whole design, without looking at the code again.** Three things are kept apart: what the rules settle already, what is settled but still has to be built, and what really lies outside the design. *Built* means it runs in the node; ☐ means it does not yet.

#### What the Dual-DAG can and cannot do
| Point | What it means | What helps |
|---|---|---|
| The changes of one object come one after the other, version by version | That is its order, not a limit of the network. **How much something is used slows down nobody else:** all other strands go on, and all others follow this one by preview and ripple without waiting for it (owner). Nor does it draw all eyes to itself (§1.0n) | — |
| One contract is one execution lane | It goes as fast as whoever calculates it ahead, and the fastest is never held back | Faster machines; several contracts |
| A call over several lanes counts with the checkpoint | All it needs is in its execution lane meanwhile, and others come after it | Keep in one lane what belongs together |
| Calls to one contract at the same moment get their order with the checkpoint | Until then their result is a preview. In the model, under heavy load, about one in ten came out differently (§1.4a) | Whoever needs certainty waits for the checkpoint |
| Everything a transaction touches is declared beforehand | Without it nothing could run side by side safely | A trial run fills it in ☐ (R-104) |
| What is seen of another lane may be a moment old | Never use it for something where the newest value matters | A call that takes the object along |
| Every node keeps the whole state | What one machine can take in is what the network can take in | Send only changes ☐ (P-17); share the state (§2.2) ☐ |

#### All that has a state, and who may change it
| | Changed by | Order from |
|---|---|---|
| Account: balance, nonce, delegations | Its owner, by signing. Payments may be *added* by anybody | The strand of whoever entered it, in the lane in which it is locked |
| Objects, and what contracts store | Their owner, or whoever may call, by the rules of their maker (§1.12) | Same; while a call runs, its execution lane |
| Contract code | Whoever deploys it; for an upgrade whoever holds that right | Same |
| Waiting calls, loans, locks | Nobody. They follow from what was signed, and are part of the state | Same |
| Stake, registration, leaving | Put in by a transaction, booked with the checkpoint (§1.8a) | Checkpoint |
| Lanes and what lies in the limbo lane, rules, fees, time, punishments | Nobody. Worked out alike by everybody with the checkpoint, from what governance has settled | Checkpoint |
| Who is present, previews, flags | The picture in the checkpoint (§1.0j) ☐ | Checkpoint |

#### All that is signed
| What | By whom | With which key | |
|---|---|---|---|
| Transaction | The owner of the account | Its own: Ed25519, ML-DSA-65 or both | Built |
| Key of an enclave | The hardware | Report of the chip, down from its maker | Built for the software TEE; checks for five makers written, never tried on real ones |
| A piece of a strand | Its home | Strand key in the enclave (`lane_key` in the program), with evidence, and the validator's key | Built |
| Verdict on a piece | Drawn checkers | Strand key in the enclave | Built |
| Checkpoint | Whoever publishes it | Strand key in the enclave | Built |
| Reading of the clock | Each validator | Strand key in the enclave | Built |
| Confirmation | Each validator | ☐ **The operator's key, outside the enclave** | Built |
| Report of a cheat, registration, change of rules | A validator or owner | As a transaction | Built |
| Branch signed off, preview, flag | Each validator | Strand key in the enclave | ☐ |
| Private lane: going out, coming back | The owner, and the home that enters it; the enclave that did the work | Strand key in the enclave | ☐ |

**The rule behind it:** nothing on the chain is unsigned, each signs its own, and every signature says for which network, which place and which thing it is, so that it fits nowhere else.

#### Settled by the rules: no dangers of the design
(Owner, 2026-12-26. The first version of this list called them dangers.)

| Somebody or something | What the rule says |
|---|---|
| follows the number and not the proof | It breaks the rule of its lane, shows, and is slashed (§1.0l) |
| goes first with something wrong | Nobody true follows; slashed (§1.0, §1.0d) |
| has more than half | Decides nothing about what is true, and as long as all hear each other nothing about which checkpoint counts (§1.8c). Where they go their own way together, theirs is the row (§1.8f). What that lets them do, and what not: §1.0a |
| has broken hardware | Out until it is repaired and approved again (§1.0l) |
| has taken the key out of its own machine and forges reports | Whoever calculates that branch along has another result. Seen in the preview, not woven in, slashed (below) |
| signs two pieces for one number | Slashed at once; back only with a newly approved environment |
| floods, or pushes close | A share for each, ignoring, flags that go before everything else (§1.0j) |
| warns falsely | A flag without proof changes nothing (§1.0j) |
| surrounds somebody | Can withhold, never falsify; far connections and flags show it (§1.0i) |
| breaks connections | Nobody halts, and there is no second network: one true path, one row of checkpoints; no version of an object is used twice (§1.4a, §1.8f) |
| is popular, or the fastest, and draws attention | Attention goes by what is proven and is limited for each; a share is always drawn (§1.0n) |

#### Settled, but still to be built
| What | Where |
|---|---|
| **Our own program has to keep the rule too:** ☑ the node, since 2026-12-28 ☐ apps that only count | R-147 (1) |
| ☑ One row of checkpoints, and who is in for which (2026-12-29) ☐ more than half gone for 14 epochs | R-181 |
| ☐ One place is left where a node goes by the word of one other: what builds on a checkpoint very far back, or on one from before its own restart (§1.0a) | R-182 |
| ☐ Slashing for a false proof and for a broken margin; fees 90/10 | R-147 (5), R-173, step 8 |
| ☑ No validator can hold back, prefer or refuse: every home of the lane has what was signed, and the order comes from the strands (§1.4a; 2026-12-29) ☐ and from a random value where two are head to head | R-184, R-142 |
| ☐ Random values that nobody chooses, and a draw nobody influences | R-142, R-43 |
| ☐ No backdating of bids and bets | R-141 (3) |
| ☐ Neighbourhoods, flags, branches, previews; answers only to whoever asks | R-149, R-151, R-152, R-154, R-146 |
| ☐ Confirmations signed inside the enclave as far as a restart allows; today with the operator's key outside, so a stolen key could sign them | §1.6 |
| ☐ The node split for SGX, TrustZone and Keystone. Until then these are not approved for more than tests | §1.6, P-1 |
| ☐ 1% run again on another platform, so that broken hardware is noticed soon and not only by whoever calculates along | §1.7, P-9 |
| ☐ Private data does not show by size, time or use | P-19 |
| ☐ Confirmations also safe against quantum computers | O-11, O-13 |
| ☐ Governance of the public network with its notice, so that bad code can be seen and refused in time | §7 |
| ☐ A beginning between separate machines tried; a client that was away for long compares the fingerprint (built) | R-153 |

#### What really lies outside the design
Only these. No rule of ours can settle them; one has to know them and take care.
1. **The accepted code is right.** A fault in it is the same for all, so everything matches, previews included. Care: public source, reviews from outside, notice before new code, withdrawing a version. ☐ There has been no outside review.
2. **What is private is safe only as far as the machine it lies on.** Whoever has the machine in hand can read it out today. Care: §6, and below. (That chips can be broken does not reach what is public: below.)
3. **Validators are not all in one hand or one place.** With one cloud, one country or one owner all can be true and still be gone or forced at the same moment. Care: conditions of governance. ☐ Nothing shows it today.
4. **Operators and users look after their own keys.**

#### A stolen key: a matter of that validator, not of the chain
**Owner, 2026-12-26.** The model had called this the weightiest hole of the design. It is none.

**What is known.** In 2025 researchers took the keys with which common Intel and AMD chips sign their reports out of running machines, with parts for under 1,000 dollars ([TEE.fail](https://tee.fail/)). It takes physical access and control of the system, which a validator has over its own machine. With such a key it can forge a report for anything. The makers do not protect against it ([report](https://thehackernews.com/2025/10/new-teefail-side-channel-attack.html)). In 2026 an attack by software alone on an older AMD series followed ([paper](https://arxiv.org/pdf/2605.12990)).

**Why it does not reach the chain.** A forged report says "this is right". Whether it *is* right follows from the inputs and the rules, and these lie open to everybody:
1. Whoever follows that branch has taken in the same and has calculated it itself. It has something else.
2. That shows in the preview, while it happens (§1.0c). The ripple carries it on. Everybody can check it by calculating.
3. The honest do not weave it in. They go on and wait for nothing.
4. It is slashed at once: same inputs, another result, signed with its own key, is the proof (§1.0d).

So the thief of its own key has gained the possibility of being a cheater, like every other. For cheaters the rules are there. **It holds back nobody, and it makes nothing false true.**

| What else holds without any hardware | |
|---|---|
| No money can be made | Every node adds up |
| Nobody can be made to have signed something | Every node checks the users' signatures |
| Nothing can be touched without the signature of whoever it belongs to | Every node checks it (§1.7) |
| Two pieces for one number | Seen, slashed |

The second and third row are what most of a node's time goes into (§2.0). They are also why the answer to the 51% holds without any "but" for what belongs to somebody: even if all chips of all others were broken, nobody could move what its owner has not signed. Whoever wants to save here gives up a part of that (O-14).

**Whoever does not calculate, such as a wallet or an app,** has only the evidence and what others say. The evidence alone is as good as the chip of its maker; a forged one deceives no validator, but it could deceive a wallet that asks nobody else. So three things are shown apart (§1.10, V5): *proven by its evidence · calculated by so many others · covered by a checkpoint.* ◌ The client library shows the first and the third; ☐ the second comes with the levels.

**What it rests on, and has to be built so:** that somebody honest does calculate each public branch along. **One is enough.** The rules see to it: where few watch, more are drawn, and a share is always by lot (§1.0g, §1.0n). If a third were false, only 1 branch in 59,000 would meet nobody honest among 10 that are drawn. ☑ Since 2026-12-28 every node calculates every strand it follows (R-158); there is no switch for it any more. ☐ In sections, with some drawn (R-167).

**Said to the user as two things:** *proven* by the report, and *calculated along by so many*.

**What was built on a false piece before it was seen?** Nothing in another lane: there things cross only at the checkpoint, and it takes in only what has been calculated along (§1.5; owner, 2026-12-26). Within the lane, nothing by anybody who calculates for itself: a home takes up a next step only on what it has calculated along. So nobody can have used it in good faith.

**What the hardware is for, then:** it lets a result be taken up *at once*, before anybody has calculated it, and so lets the fastest go ahead. It is not the only witness.

**The one place where it matters: private work.** What is private is not open to others, so they cannot calculate it along, and whoever takes the key out of its own machine can *read* what it was given. No preview shows that, because nothing false happens. This too concerns that validator and those who trusted it with their data, and not the chain. It is settled when privacy is built (§6): private lanes only in environments whose operator has no hand on the machine, or split among several. ☐

**And the code is one for all.** With Ethereum a fault in one program took about a quarter of the validators off in December 2025, and the others went on, because there are several programs ([report](https://cointelegraph.com/news/ethereum-prysm-bug-fusaka-client-diversity-risk)). Here everybody runs the same, so calculating along does not show a fault in it. ☐ Later: a second AevorVM, written independently (R-159).

**What it comes to.** The core is sound, and the rules carry it. **Gone over once more on 2026-12-27, as somebody who wants to break it.** Two weak spots, both in rules the model had added the day before, both closed: sections were calculated only by validators of the producer's own platform (§1.8b, point 1), and which piece counts was settled by counting signatures. The owner's candidate line took its place (§1.8c). What is left is written where it belongs: the last row of the table in §1.0a, and majorities far beyond half in §1.8b. **This is reasoning and small models by the same who wrote it down.** It is no proof and no review from outside. (What the building has shown since: §1.0a, *Does it still hold*.)

### 1.16 AEVOR beside others
**Looked up on 2026-12-26.** Compared are designs, not speeds: AEVOR has not run between separate machines, so no number of ours stands beside theirs.

| | What makes a result true | What gives the order | When it is firm | Who could overturn it |
|---|---|---|---|---|
| **Bitcoin** (Proof of Work) | Every node checks for itself; work decides between chains | The longest chain | Never quite; more with each block | Whoever has more than half of the computing power |
| **Ethereum** (Proof of Stake) | Every node runs everything again; two thirds confirm | One proposer for each slot | After about 15 minutes ([its roadmap](https://ethereum.org/en/roadmap/single-slot-finality/)) | Two thirds; one third can hold it up |
| **Solana** | Validators run it again and vote | One leader after the other | 150 milliseconds as the goal since October 2026; 6.6 seconds were read on the first day ([report](https://cointelegraph.com/news/solanas-alpenglow-launches-mainnet-99-faster-finality)) | As with Proof of Stake |
| **Sui** | Validators run it again and confirm | A graph of blocks with leaders; objects with one owner had a shorter way | About half a second ([paper](https://arxiv.org/abs/2310.14821v6)) | As with Proof of Stake |
| **Nano** | Each account has a chain of its own; representatives vote | The owner of the account | At 67% of the weight ([its documents](https://docs.nano.org/protocol-design/orv-consensus/)) | Two thirds of the weight |
| **Linera** | More than two thirds sign each block of a small chain | The owner of the small chain | At the certificate ([its documents](https://linera.dev/developers/core_concepts/microchains.html)) | Two thirds |
| **PoET** (Sawtooth) | Nodes run it again; the chip draws who is next | Whoever waited the shortest | As a chain | Whoever breaks chips; one maker only ([survey](https://arxiv.org/pdf/1904.04098)) |
| **AEVOR** (by design) | Proof of the hardware at once; whoever follows a branch calculates it itself | Whoever a thing belongs to; for what many use, the strands (§1.4a) | Never declared; tighter with each checkpoint | What is false: nobody by numbers alone. Two pieces for one number: only with broken hardware, and only towards somebody who is cut off meanwhile (§1.0a) |

#### The dilemmas blockchains have, and where AEVOR leaves that road
**Put together 2026-12-29 at the owner's wish;** what is linked was looked up that day. ☐ = AEVOR's answer is designed and not built.

**In one sentence:** *the others have to agree on what is true, and every dilemma below comes from agreeing. In AEVOR nobody agrees on it. Everybody calculates it.* The proofs behind these dilemmas are not wrong, and AEVOR does not refute them. They speak about agreeing. Where AEVOR does without it, they do not reach. In the one place where it cannot do without, a new list of who is present (§1.8, rule 5), they hold for AEVOR too, and there it waits.

| The dilemma | Elsewhere | Here | What it costs, and what stays |
|---|---|---|---|
| **The majority: 51%** | The most computing power, or two thirds of the money, decides which history is true | Nobody asks the majority. One honest node is as right as a thousand (§1.0a) | Somebody honest has to calculate everything. Today everybody does. ☐ With sections a majority far beyond half gets a small chance (§1.8b). Many who cheat together, and as long as they hold together, can still decide which of two payments counts that one payer signed twice, and keep the work of others out of the row; more than a third can turn the time ahead. It shows, and it makes nothing false true (§1.0a) |
| **Spending twice** | Wait for blocks on top, or for votes | Each version of an object is used once. Whoever sees two signatures for one version shows both. What the established checkpoint has woven in counts (§1.4a) | Whoever is cut off and relies on a payer that cheats can be shown the wrong one for a while. It is told with whom a payment is shared |
| **Safe, fast, open to many: only two of them** (*trilemma*) | Everybody repeats the same work; more safety means more repeating | Safety comes from the proof and from somebody honest calculating along, speed from everybody working on its own strand (§1.0o) | Approved chips and trust in their makers; the whole state at every node. **Today everybody still repeats everything,** so room does not grow with the validators yet (§2.0) |
| **Traitors among the generals** | By messages alone, agreement works only if more than two thirds are loyal ([Lamport, Shostak, Pease](https://www.microsoft.com/en-us/research/publication/byzantine-generals-problem/)) | There is nothing to agree on. Any number of cheats makes nothing false true | Only a new list needs more than half of those before, honest and reachable |
| **Agreement that never ends** | Shown in 1985: if messages may be late, no method is sure to come to an end, not even if a single one may stop ([Fischer, Lynch, Paterson](https://groups.csail.mit.edu/tds/papers/Lynch/jacm85.pdf)) | No moment of agreement is promised, and nothing waits for one | Only the list can wait |
| **Always there, or the same everywhere** (*CAP*) | Shown in 2002: when messages are lost, a service cannot be both ([Gilbert, Lynch](https://groups.csail.mit.edu/tds/papers/Gilbert/Brewer2.pdf)) | Each thing gets the one it needs. Strands, payments and checkpoints go on. What two groups could do differently waits, and that is a new list | Some see less than others for a while. Behind is not different (§1.0e) |
| **Keeping blocks back** (*selfish mining*) | With Proof of Work it pays to hide blocks, with far less than half of the power ([Eyal, Sirer](https://arxiv.org/abs/1311.0243)) | What is shared with nobody was never transmitted (§1.4). Establishing a checkpoint earns nothing extra (§1.8c). So there is nothing to win by hiding | — |
| **Who checks, if checking earns nothing?** (*verifier's dilemma*) | Checking costs time and brings nothing, so it pays to skip it ([Luu and others](https://eprint.iacr.org/2015/702)) | Whoever does not calculate has no state to go on from. ☐ A share of the fees goes to those who calculate along (§5.1) | ☐ Whether it can pay to copy the fingerprint of somebody else is still to be worked out (R-166) |
| **When is it certain?** | After some blocks, or once two thirds have voted | True at once, by proof. Trust grows, and how far it has got is shown (§1.0e, §1.10) | Nobody says "now" in the user's place |
| **Who settles the order?** | A leader or proposer, who can put its own first | What the strands name; head to head a value that nobody knows beforehand (§1.4a, U6) | ☐ Until that value is built a fingerprint stands in for it, and whoever establishes the checkpoint could try for a place |
| **Writing the past anew, long afterwards** | Whoever has sold its stake can sign another history for nothing | An enclave signs a number once, and two are proof against it. Stake stays bound for 14 epochs (§1.8) | Whoever was away for longer compares the network's fingerprint with somebody it trusts |
| **Energy** | Spent on puzzles that are good for nothing else | Spent on the payments themselves | Today as many times as there are nodes. ☐ Sections bring the calculating down to about 13 times; the signatures of users stay with everybody (§2.0) |
| **Time and chance** | From outside, or chosen by whoever makes the block | Time is measured in the enclaves, and it takes more than a third of the stake to turn it ahead. ☐ Chance is made by all enclaves together. Both come along with the preview (§1.8, §1.7a) | While fewer than half follow, time stands still |

**Published work that points the same way.** Guerraoui and others showed in 2019 that preventing double spending needs no agreement among all, as long as each account has one owner; an account that several people draw on needs agreement among those ([The consensus number of a cryptocurrency](https://arxiv.org/abs/1906.05574)). That is the line AEVOR draws as well: what belongs to one person is settled within the lane, and for what many use the checkpoint fixes an order (§1.4a, U9). It is their result for their model. It proves nothing about this program.

**What AEVOR has instead of these dilemmas are two of its own.** *Attention:* everybody should be seen by as many as possible, and nobody can look at everything (§1.0n, §1.0p). *The accepted code:* everybody runs the same, so what is wrong in it is wrong for all (§1.0a, c). The first is settled by rules, the second only by a second program and by people from outside.

#### With Proof of Work in particular
| | Bitcoin | AEVOR |
|---|---|---|
| What the hardware works on | Puzzles without other use | The transactions themselves |
| What the energy buys | Security: about 138 TWh a year, half a percent of the world's electricity ([Cambridge](https://www.jbs.cam.ac.uk/2025/cambridge-study-sustainable-energy-rising-in-bitcoin-mining/)) | Not measured. By design a result is calculated once, and again by a few |
| **What more than half can do** | Write the recent past anew, spend the same money twice, keep out payments of others. It costs energy, and nobody can be held to it: the machines are still there afterwards | Nothing by itself: it has more say in governance, and when absent ones leave the list. It cannot make a false result true, take money, make money or replace the past. Whoever cheats is known by its key and loses stake |
| **What protects against spending twice** | The work of the honest majority, and waiting for some blocks | Each version of an object is used once, and every home of the lane sees every signature (§1.4a); an enclave signs a number once; one candidate for each checkpoint, known to all before it is reached (§1.8c) |
| **What has to be trusted** | That more than half of the work is honest | That the hardware keeps its key, *or* that receivers are not cut off for longer than the candidate line is ahead: one of the two is enough against spending twice. And that the accepted code is right |
| A majority, seen in practice | Can write the recent past anew. Monero saw 18 blocks replaced in September 2025, more than 100 payments fell out; who did it is not established ([report](https://www.theblock.co/post/370628)) | Cannot make a false result true, and cannot replace what others have. It can keep others out of its row as long as it holds together (§1.0a) |
| More hardware | A larger share of the same number of blocks | More work done by all together |
| **Where Bitcoin is stronger** | **It trusts no maker of chips.** Anybody can take part without being admitted. It has run in the open since 2009. Its rules are so simple that a fault is unlikely | Needs approved chips, conditions of governance and much more code, and has not run in the open for a day |

#### What is AEVOR's own, and what it means if it holds
Single parts exist elsewhere: a chain for each account (Nano), small chains with one owner (Linera), payments without consensus ([FastPay](https://arxiv.org/pdf/2003.11506)), chips in the consensus (PoET), hardware proof with others who may object ([a rollup design](https://arxiv.org/pdf/2512.20176)). What sets AEVOR apart is what it leaves out: **no quorum for a result, no leader, no agreed order, no moment called final,** and what takes their place: a proof at once, objects that only their users can move, previews in real time, and trust that tightens. We have not found this whole elsewhere (§1.0i; not searched exhaustively).

**If it holds,** then:
- a network becomes faster with every machine instead of slower, since nobody repeats everything and nobody waits;
- a majority is no longer a danger to what is true;
- hardware is bought to do work, not to win puzzles;
- private and public work can stand on one chain; how private it is depends on the machine it lies on.

**What has to be shown first,** in this order: ☑ (1) the proof decides in our own program (R-147, 1), ☑ (2) whoever follows a branch calculates it (R-158; whole pieces), ☐ (3) a model of ripple, attention and pictures, (4) baselines (☑ first numbers on one machine, 2026-12-29), (5) a first run between separate machines, (6) real chips, (7) a review from outside. Until then it is a promising design, and nobody should write more than that.

### 1.17 Before building: the first four steps thought through
**Written down 2026-12-26, at the owner's wish, before anything is built.** The rules are those above. What is here is how they fit together when built, what each step needs from the others, and what was found while thinking it through. *Found* marks what follows from the rules and was not said before; it is the model's and is tried in a model first.

#### Step 1: the proof decides, and whoever follows calculates along (R-147 (1), R-158)
**What a node knows of a piece** is one of four, and it never mixes them up:

| | How it knows | What it does |
|---|---|---|
| *Calculated by me* | It took in the same and has the same result | Signs it off as its own confirmation |
| *Calculated by others* | Others who follow it, some of them drawn, have the same result and say so | Takes it in; says that it is from others |
| *Report only* | The hardware's report holds, nobody has calculated yet | Shows it as proven; it goes into the next checkpoint once somebody has |
| *False* | Its own calculation gives something else, or a report does not hold | Never takes it in, whatever anybody confirms; flag, slashing |

**A checkpoint with a piece that a node knows to be false is no checkpoint for it,** however many have confirmed it. The node goes on on its own path and does not stop.

**What is needed to calculate a piece along** (*found:* this also solves why the present switch skips pieces on an older base):
- The state it builds on: that of the checkpoint it names, with what it names of its own strand and of others since. So it is the same for everybody, whatever else happened meanwhile. ☑ 2026-12-29.
- What the piece has taken in from others, and prices and time: from the checkpoint the piece names. So these few values are kept for each checkpoint.
- Nothing else. No clock, no order of arrival, no present state of the node.

**The proof of a false piece** is the piece itself, with what it took in, and the place. Whoever doubts it calculates it. No accusation has to be believed.

*Found:* **if two honest ones get different results, the code has a fault,** and nobody has cheated. Then nobody may be slashed. How to tell: the results divide by version or platform, and not with one validator on one side and all others on the other (§1.18). Such a piece is held back, a flag goes out, and governance looks at it.

**Built 2026-12-28** (`node/src/engine/along.rs`): a piece names the checkpoint it builds on by height and block. Whoever calculates it does so from that bookmark, with the state that was there, and its own state stays as it is: it puts the home's own pieces since on top, runs it and compares everything, the Execution DAG too. A node can go back 64 checkpoints. *Found while building:*
- What was lent elsewhere is changed there meanwhile. Whoever only looks at it has to see it as the checkpoint has it, or two nodes see two things. (`whole_contracts_and_looks_elsewhere_are_the_same_on_every_node`)
- "I could not calculate it" is not "it is false". A node without its TEE took honest pieces for false until the two were kept apart.
- A piece that names a checkpoint this node does not know, because one of them was not heard for a while, needs the bookmarks that lead there. They come with it, and it is calculated from there (§1.0c, §1.8f). ☑ 2026-12-28.
- Its own pieces a producer weaves in once somebody else has calculated them: before that they are not transmitted (§1.4; owner, 2026-12-28). Whoever is cut off alone goes on working, and keeps its pieces until somebody has them. It weaves nothing in that only it has. (This said "if nobody else is there, it goes on alone". That was the model's.) A network of one validator is a lane of one: there is nobody else to share with.

#### Step 2: from lane to lane (R-160, R-184)
**An object is in one lane at any time.** That is the whole of it:

| | Where it is |
|---|---|
| Before it is declared | Locked in its lane |
| Declared, not taken in by a checkpoint yet | Still there, but bound: its version is used, and nothing else can be done with it |
| Arrived | Locked in the lane it went to |
| Sent back, and that has arrived | Locked in its own lane again, in its next version |

- **A payment only adds.** It needs no answer and no time limit. If the piece it stands in is true, it arrives with certainty; if that piece is false, any other home takes the payment up.
- **A call, a loan, private work** need an answer: done, refused, or time over. Time over goes by the chain's time in the checkpoint, so everybody comes to the same. An answer that comes after it is refused.
- **If the home that entered it vanishes,** nothing hangs on it. The others in the lane have it and go on with it.
- **The user sees four words:** *declared · on its way · arrived · came back.*
- **Fees:** whoever entered it earns its part, and whoever did the work elsewhere earns that. What was set aside and not used comes back the same way.

☑ Built between lanes since 2026-12-29 (R-184). ☐ Private lanes; ☐ clients ask for the four words; ☐ one test, of crossings while others are silent, fails.

#### Step 3: nobody waits at checkpoints, and only the strand counts (R-147 (2) to (4), R-148)
**Several checkpoints at the same time do not matter (owner, 2026-12-26).** Those who care are only the lanes that need something from another lane. And they do not ask which checkpoint is the right one. They ask about **one strand:** that of whoever entered what they need. Only that home writes it, so every true checkpoint shows the same there; some reach further than others. (Said more exactly on 2026-12-28: only one of them is the established one for its height, and none goes on as a second row beside it, §1.8f.)

**Two questions about a strand,** and why the answer is not there at once:

| | Who answers | When |
|---|---|---|
| Is it right? | One's own calculation from the bookmark | As soon as the section is calculated |
| Is it the one that counts? | The established checkpoint: what it has woven in is on the path (§1.8c) | With that checkpoint |

One's own calculation alone is not enough: a cheater could show one piece to me and another to somebody else, both calculated correctly. The checkpoint, established by one candidate, holds one of them. **So whoever needs something waits, for this one thing, and goes on with all else.** Nobody else waits.

**To look at when it is built** (owner: be aware of it):
1. **How far before the checkpoint the line lies:** two ripples as a first value, measured (§1.8c). No number of signatures is needed.
2. **Chains:** if C needs B and B needs A, the ways add up, one checkpoint each. What often works together belongs into one lane.
3. **Time and price belong to no strand.** Both are those of the checkpoint the piece names (§1.18). There is one price for the whole network (§5.1).

(The model had proposed to lay checkpoints together as a mechanism of its own. It is hardly needed: several checkpoints are several views of the same strands.)

**Only what may happen once** needs more: a change of the list. There the condition of §1.8 rule 2 stays.

**Signing gets a path of its own** beside taking in and calculating. What is signed is on the disk before it is sent, as today.

**The 256 pieces go.** A home keeps its own until they are taken in. Others keep of it what fits its share, and fetch the rest from it when they get there.

#### Step 4: baselines, the first run, then weights (R-41, R-157, R-153)
**In this order** (owner). Nothing is weighed before it has been measured. Baselines are taken once version 3 is built. (Version 2 is put aside; owner, 2026-12-26, and again 2026-12-29: it is not run any more.) On 2026-12-29 the owner asked for first numbers beforehand (§0.1). They are no baselines: each was run once, on one machine, and what is still to be built will change them.

| | What | What it says, and what not |
|---|---|---|
| **Baselines, one machine** | Making a piece; calculating one along; taking in pieces; a checkpoint; signing; each alone, then together | What the parts cost here. Nothing about a network |
| **Baselines, many nodes in one program** | How large the gap gets, and how many still compare at which distance (the margin); how close beacons have to lie; how much each has calculated when it comes to a checkpoint, and how long the last one takes to come in; how long until the trail is whole; how long until all have something; how much of the tree is calculated along; how soon a false piece is noticed; how long a crossing takes; bytes sent | How the rules behave. No speed, since all share one machine |
| **The first run, separate machines** (needs the owner's go) | The same again, with real distances; a validator that leaves and comes back; one that cheats | The first numbers about a network |
| **Weights** | Set from these, given to governance as first official values, then looked at again (§1.0n) | |

**For every number:** which commit, which machine, how often, median and spread, and one sentence on what it is about. A number that contradicts the design is first doubted itself (Part F, top offense no. 2).

#### What has to be true after each step
| Step | Tried by |
|---|---|
| 1 | A majority confirms a false piece: every honest node goes on without it. One forged report: noticed by whoever calculates along. An old base: calculated all the same |
| 2 | Broken connections, vanishing validators and expired times at random: no sum ever changes, nothing is in two places or in none |
| 3 | Several checkpoints at once, seen in every order: whoever needs a strand always gets the same. A home that shows two different pieces for one number is noticed before anybody uses one. The fastest is never held up by a slow or silent one |
| 4 | Every baseline can be repeated and gives about the same |

These are written first and have to fail on the present program, as with the attacks of R-144. Which rule has which test, and which of them still wait: §1.19. **A test is never bent to pass.**

### 1.18 The open questions, answered
**2026-12-26.** The owner asked the model to answer all that was still open, so that the tests and then the code can be gone through. Each answer follows from a rule that stands already; which one is named. Numbers are first values, kept up by governance (§1.0n).

| Question | Answer | Follows from |
|---|---|---|
| **Is a strand true?** | Its path says so, to everybody who calculates it. Whoever trails calculates sections of it live, and some are always drawn, so that every section has somebody who looks (§1.8b). **Nobody waits until a number of them is done.** One whose result differs is enough: it is shown, on proof, and nobody honest weaves it in | F-36, F-37, F-42 |
| **Which piece counts?** (§1.17, step 3; owner, 2026-12-27) | The one that the established checkpoint has woven in. The fastest establishes it and all others hold it against their own path meanwhile (§1.8c). No signatures are counted and nobody waits | F-43 |
| Does a number decide anywhere? | Not on what is true, and not on which checkpoint counts. Governance counts votes inside an object (§1.8d). One place is left: when absent ones leave the list, more than half of those before have to have followed, or two groups that do not hear each other could both do it (§1.8, rule 5). By the same rule it is told who was there, if some did not hear the others (§1.8f) | D13, F-44 |
| **What if drawn ones do not answer?** | Others are drawn in their place. That strand waits; nothing else does | §1.7, D12 |
| **A fault in the code or a cheat?** (§1.17, step 1) | If those who calculate agree among themselves and only the producer has something else: a cheat, or its machine is broken. Slashed. If the results divide *by version or by platform*: a fault in the code. Then the strand is held back, a flag goes out, governance looks at it, and nobody is slashed | D26, F-32 |
| **What time holds in a piece?** (§1.17, step 3) | That of the checkpoint the piece names, worked out from the readings in that checkpoint alone, and never before the time of that home's last piece. So everybody who calculates it along gets the same, whatever other checkpoints there are | §1.8, D34 |
| Two strands have different times | That does no harm: a time limit is judged by the time of the checkpoint, the same for everybody | §1.17, step 2 |
| **What price holds?** (corrected 2026-12-27) | The one global price of the network, as it stood at the checkpoint the piece names, like the time. No lane has a price of its own | §5.1 |
| **Somebody was dropped: when is it in again?** (owner, 2026-12-28) | With the next checkpoint, never with the one it was dropped from, and only if it keeps to the margin and the rules. Within them everybody may show itself again after a silence | F-49, §1.8f |
| **Something false got through after all** (all who calculated it were false) | Put right forward: out of the stake of whoever made it, then of those who signed it. What that does not cover stays a loss. Nobody's balance is touched for it, by governance neither | §1.0e, §7 |
| **A cheater whose stake is used up** | Is no validator any more. Nothing hangs on it: what is locked is locked in the lane | §1.0j, §1.4, §1.8a |
| **Does governance decide on each new validator?** | No. It settles the conditions; whoever meets them is in | §1.8a |
| **Previews show who works on what: does that make it a target?** | There is nothing to win: whatever it works on lies in the lane, and if it is attacked the next one goes on with it. A validator has several addresses | §1.4, §1.4a |
| **A bid that must not be too late or too early** | What the strands name gives the order, and head to head the random value (§1.4a, U6). Who sees it cannot slip one in before it: its strand names what it has seen | F-38, F-50 |
| **A second AevorVM** | Yes, after the first run. It is the only thing that shows a fault of the first (§1.15) | F-36 |
| **Private work** | Only in environments whose operator has no hand on the machine, or split among several. Settled as a condition; how is worked out when privacy is built | §6.2a, §1.15 |
| **Punishments** | 10% for a false result, 5% for two pieces with one number, 1% for signing off something false, 1% for vanishing again and again; stake of those who delegated is not taken | §1.0, §1.8 |

**Left for later on purpose,** and in nobody's way: keys of the state out of memory (O-12), private balances that are safe against quantum computers (O-13).

**What is next:** the tests. They have to demand version 3 before the program can be changed to it (CHECKLIST R-164).

### 1.19 The rules register
**Put together 2026-12-27** (owner: identify all rules, for the rails, the preview states, the handling of objects, the validators on the path, the pieces). It adds no rule: each row points at the section that says it. The last column names the test that demands it. *Waits* means the test is written for version 3 and left out of the usual run until it is built. Every row has a test (CHECKLIST R-171), those of the path of an object and of the one row of checkpoints since 2026-12-29 (R-184, R-181), but for T3 as far as it needs previews. **Failing: X4 and X8** (`whatever_crosses_is_never_in_two_places_or_in_none`; cause not known yet, R-184). The names of the tests still say *lane* where this record says *piece*.

#### Lanes, homes and strands
| | Rule | § | Test |
|---|---|---|---|
| L1 | Every object is locked in one lane. Only whoever it belongs to can unlock it, by signing; a contract by its own rules. No validator can; every node checks that | 1.4 | `nobody_can_touch_what_nobody_has_unlocked` |
| L2 | A piece is a hash chain: each names the one before, and a producer signs a number once | 1.3, 1.6 | `signing_twice_is_punished_and_a_restart_is_not` |
| L3 | A piece states changes, never totals, and makes no money | 1.2, 1.7 | `false_lanes_are_refused_by_everybody` |
| L4 | Everything a piece did is bound by what it signs | 1.3 | `a_lane_does_in_every_part_what_it_attests` |
| L5 | A piece belongs to one network | 1.15 | `a_lane_belongs_to_one_network` |
| L6 | A home goes on however many pieces of its strand no checkpoint has woven in | 1.17 | `a_home_goes_on_with_more_than_256_open_lanes` |
| L7 | A piece is never too old because time or an epoch has passed | 1.8a | `no_lane_is_too_old_because_an_epoch_has_passed` |
| L8 | The same strands give the same state in whatever order they arrive | 1.5 | `nodes_agree_in_whatever_order_lanes_arrive` |
| L9 | What does not touch runs side by side with the result of running in order | 1.3a, 1.11 | `payments_side_by_side_do_what_they_do_one_after_the_other` |

#### Validity and calculating along
| | Rule | § | Test |
|---|---|---|---|
| V1 | The proof decides, never a number: a false piece is never taken in, whoever confirms it | 1.0a, 1.17 | `a_majority_does_not_make_a_false_lane_true`, for apps `an_app_believes_no_false_lane_however_many_have_confirmed_it` (waits) |
| V2 | No node stops or rebuilds because others confirm something else: it goes on on its own path | 1.0a, 1.17 | `a_node_keeps_to_its_own_path_whatever_others_confirm` |
| V3 | Whoever follows a public branch calculates it itself; this is not a switch | 1.0, 1.15 | `whoever_follows_finds_a_false_result`, `every_node_calculates_without_being_told_to` |
| V4 | A piece on an older checkpoint is calculated all the same, with that checkpoint's price and time | 1.17 | `a_false_result_is_found_on_an_older_checkpoint_too` |
| V5 | A node knows a piece as calculated by me, by others, report only, or false, and never mixes them | 1.17 | `a_node_knows_of_each_lane_how_it_knows_it` |
| V6 | What a home has shared with nobody is not transmitted and in no checkpoint; it holds up nothing else | 1.4, 1.4a, 1.17 | `a_lane_that_nobody_has_calculated_waits_and_holds_up_nothing`, `what_is_shared_with_nobody_was_never_transmitted` |
| V7 | Each strand is looked at in sections between bookmarks; sections join where fingerprints meet | 1.0c, 1.8b | `sections_join_where_their_fingerprints_meet` (waits) |
| V8 | At most 64 are drawn for a strand, from all validators whatever their TEE; every section by several; nobody has all | 1.8b | `every_section_has_several_and_nobody_has_them_all` (waits) |
| V9 | No count of sections, signatures or checkers is a condition for anything | 1.7, 1.8c | `a_lane_is_taken_in_by_calculating_and_not_by_anybodys_word` |
| V10 | Results that divide by version or platform are a fault in the code: held, flagged, nobody slashed | 1.18 | `a_fault_in_the_code_punishes_nobody`, `a_cheat_is_not_taken_for_a_fault_in_the_code` |

#### Objects and crossing
| | Rule | § | Test |
|---|---|---|---|
| X1 | An object is changed by its owner or by its maker's rules, and stays in its lane when handed over | 1.12 | `objects_live_and_change_hands_identically_everywhere` |
| X2 | A transaction touches only what it declared | 1.5 | `whole_contracts_and_looks_elsewhere_are_the_same_on_every_node` |
| X3 | Within a lane everything is there as soon as the lane has it; between lanes at the checkpoint that weaves it in | 1.5 | `within_a_lane_at_once_and_between_lanes_at_the_checkpoint` |
| X4 | Declared and locked at the sender: never spent twice, never in two places or in none | 1.5, 1.17 | `whatever_crosses_is_never_in_two_places_or_in_none` (fails, cause not known yet) |
| X5 | An object is in one lane at any time; the lane it went to answers or sends back, once | 1.17 | `an_object_is_in_one_lane_at_any_time` |
| X6 | A payment always arrives | 1.5 | `a_payment_arrives_though_the_other_lane_is_silent` |
| X7 | A true payment in a false piece is taken up by any other home of the lane | 1.4a, 1.5 | `what_a_user_signed_in_a_false_lane_is_still_paid` |
| X8 | The user sees four words: declared, on its way, arrived, came back | 1.17 | `whatever_crosses_is_never_in_two_places_or_in_none` |
| X9 | Looking elsewhere shows the last checkpoint: a moment old, never false | 1.3a | `looking_elsewhere_shows_the_last_checkpoint` |
| X10 | A call takes all it needs, from whatever lane, into its execution lane at once, and gives it back with the checkpoint | 1.5 | `a_call_runs_in_an_execution_lane_and_pays_for_what_it_used`, `a_call_runs_as_soon_as_what_it_waits_for_is_back` |
| X11 | A call that waits 20 seconds of the chain's time for a borrowed object fails and is paid back | 1.5 | `a_call_that_waits_too_long_fails_and_is_paid_back` |
| X12 | Private work leaves as a signed object, locked until its own named time, and interferes with nothing | 6.2a | `a_private_lane_takes_an_object_out_and_brings_it_back_once` (waits) |
| U1 | Whatever enters is signed: network, lane, object and version, what is to happen, what may be touched, the most it may cost, until when | 1.4a | `a_signature_counts_for_its_network_its_lane_its_version_and_its_time`, `what_a_signature_unlocks_it_names_in_its_version` |
| U2 | It goes to the lane in which the object is locked, to any home there; no validator is the right one | 1.4a | `any_home_of_the_lane_takes_it_up_and_passes_it_on_first` |
| U3 | Whoever gets it checks it and passes it on in the lane before working on it. So every home looks at every user's signature, once (what it costs: §2.0) | 1.4a | `what_a_user_has_signed_goes_out_before_anybody_works_on_it`, `what_waits_was_checked_and_nothing_false_gets_among_it` |
| U4 | One version, one use: nothing is spent twice, and no call runs twice, however often it is sent | 1.4a | `whoever_has_one_signature_for_a_version_takes_up_no_other_and_shows_both`, `a_call_runs_once_however_often_it_is_entered`, `the_same_payment_given_to_homes_that_do_not_hear_each_other_counts_once` |
| U5 | Whoever is ready enters it; if it shows nowhere within the margin, the next one does. Nobody can hold it up | 1.4a | `what_one_home_does_not_enter_the_next_one_does`, `what_one_home_does_not_enter_another_one_does_after_the_margin` |
| U6 | One order for all, from what the strands name; head to head by a random value that nobody knows beforehand | 1.4a | `what_was_seen_comes_before_and_head_to_head_a_value_picks` (with a fingerprint in its place, until R-142) |
| U7 | In step is whoever shares within the margin and names what has been there for longer; whatever is not comes in with the next checkpoint | 1.4a, 1.0p | `whoever_is_out_of_step_comes_in_with_the_next_checkpoint`, `a_piece_is_judged_by_what_it_names_and_not_by_what_is_here` |
| U8 | What the established checkpoint has woven in counts; a second signature for the same version never was | 1.4a, 1.8f | `of_two_signatures_for_one_version_only_one_ever_counts`, `a_second_signature_in_a_late_piece_is_seen_at_once` |
| U9 | Only what is settled is built on: after three margins without a second signature, or with the checkpoint; for what many use, with the checkpoint | 1.4a | `what_has_just_come_in_is_passed_on_once_it_is_settled` |
| X13 | The objects of a lane that is taken off lie in the limbo lane, in a new version, until their users sign them into an approved lane | 1.7b | `what_a_removed_lane_has_locked_waits_in_the_limbo_lane_for_its_user`, `a_contract_leaves_the_limbo_lane_with_the_first_call`, `nodes_agree_while_a_lane_is_taken_off`, `what_no_checkpoint_wove_in_before_its_version_was_removed_has_no_effect` |

#### Previews, the rails
| | Rule | § | Test |
|---|---|---|---|
| P1 | A preview names its place (home, piece, step, what was taken in) and the fingerprint of the state there, signed in the enclave | 1.0c | `previews_show_where_everybody_is_and_match` (waits) |
| P2 | A preview is a bookmark, never a fork and never a confirmation or a proof | 1.0c | `a_preview_changes_no_balance_and_confirms_nothing` (waits) |
| P3 | A difference is the alarm and costs nothing by itself; the proof is the judgement | 1.0c | `a_preview_that_differs_raises_the_alarm_and_takes_no_stake` (waits) |
| P4 | One preview per place and validator, the newest, within its share | 1.0c | `many_previews_of_one_place_are_kept_as_one` (waits) |
| P5 | Fingerprints of private objects are made with a key only enclaves have | 1.0c | `a_private_fingerprint_cannot_be_made_outside_an_enclave` (waits) |
| P6 | Nobody waits for a preview and no result depends on one | 1.0c | `whom_one_looks_at_changes_no_result` (waits) |
| P7 | The checkpoint keeps the picture: each validator's last place and fingerprint, and the flags with their proofs | 1.0j | `a_checkpoint_keeps_where_everybody_was` (waits) |
| P8 | Whoever is behind holds its own state against the locked picture at each place | 1.8c | `whoever_is_behind_compares_itself_with_the_picture` (waits) |
| P9 | Every checkpoint lies over what was before and tightens it; how much followed is shown and only grows | 1.0k, 1.10 | `trust_grows_and_is_shown_as_it_is` (waits) |
| P10 | Pictures laid together give the whole; the same one counts once; nothing waits for completeness | 1.0o | `pictures_laid_together_show_everybody_once` (waits) |
| P11 | Each signs off branches from its own place, naming branch and place | 1.0g | `branches_are_signed_off_each_from_its_own_place` (waits) |
| P12 | Everybody sets beacons as it goes; whoever comes to that place holds its own state against them, however long ago it was | 1.0p | `whoever_gets_there_later_finds_the_beacons_of_those_ahead` (waits) |
| P13 | Whoever is slow, drops out or is caught slows nobody, and its last beacon stays in the picture | 1.0p | `what_somebody_brings_who_was_not_heard_for_long_everybody_calculates_itself`; in the picture of the checkpoint: `dropped_baggage_slows_nobody_and_stays_in_the_picture` (waits). ☐ A test that whoever drops out stalls nobody; measured on 2026-12-29 (§0.1) |

#### Checkpoints and the validators on the path
| | Rule | § | Test |
|---|---|---|---|
| C1 | No leader and no drawn turn; whoever is ready goes ahead, with no fixed wait | 1.0, 1.8 | `whoever_is_ready_publishes_at_once` |
| C2 | A line shortly before a checkpoint says who is the fastest on the true path. It is the candidate until it proves false or falls silent; nobody is chosen and nobody leads | 1.8c | `the_fastest_is_the_candidate_and_the_others_trail` |
| C3 | The others hold it against their own path; a false one is dropped at once and all go on along their own path | 1.8c | `a_false_candidate_is_watched_and_not_followed` |
| C4 | All who come on the true path fall in behind the fastest and say so: one trail, the same for everybody. A silent or false candidate is passed by the next in it | 1.8c | `all_who_come_on_the_true_path_fall_in_behind_the_fastest`, `the_next_in_line_takes_over_from_a_silent_candidate` |
| C5 | Only those who crossed together are picked from, at random, by a value fixed beforehand; the pick never goes before the fastest | 1.8c, 1.7a | `head_to_head_everybody_picks_the_same_and_not_always_the_same_one`, `the_pick_never_goes_before_the_fastest` |
| C6 | Whoever competes knowingly is slashed on its own signed preview; not having heard costs nothing | 1.8c | `competing_knowingly_costs_stake_and_not_having_heard_does_not` (waits) |
| C7 | What counts is what the established checkpoint has woven in; confirmations add up and are never a condition | 1.8c | `a_checkpoint_counts_without_anybody_confirming_it` |
| C8 | Only the strand counts: whoever needs something asks about the strand it stands in | 1.17 | `what_one_needs_from_a_strand_waits_for_no_other` |
| C9 | Broken connections halt nobody, and nothing true is lost. Only what may happen once (a new list) needs more than half of those before, two in a row | 1.0, 1.8 | `connections_that_break_at_random_halt_nobody_and_nothing_true_is_lost` (not run again since the last beacon stays), `whoever_starts_a_new_enclave_stays_with_the_others` |
| C10 | There is no final: no program or answer says it | 1.0e | `no_status_of_a_transaction_says_final`, `no_event_says_final` |
| C11 | Signing has a path of its own; what is signed is on disk before it is sent | 1.0b, 1.17 | `a_slow_disk_holds_up_no_lane` (waits) |
| C12 | Validators come in at a checkpoint side by side; in whatever order they lay down their strands, the picture is the same | 1.8e | `strands_laid_together_in_any_order_give_the_same_picture` |
| C13 | What one has calculated on its way is not calculated again at the checkpoint; what is missing goes side by side, and nobody waits for another to come in | 1.8e | `whoever_comes_in_calculates_only_what_is_missing` |
| C14 | What is valid and shared stands: no payment is made anew and no fee changes, also when whoever entered it was not heard by all for a while | 1.8f | `what_somebody_shared_who_was_not_heard_stands_as_it_is` |
| C17 | A piece goes by the global price and the time as they stood at the checkpoint it names, also when its home knew no newer one | 1.8f, 1.18, 5.1 | `what_somebody_shared_who_was_not_heard_stands_as_it_is`, `connections_that_break_at_random_halt_nobody_and_nothing_true_is_lost`; for a piece as such: M1 |
| C16 | What somebody received and passed on while it did not hear the others stands too, and nobody who has it sees it go away | 1.8f | `what_was_received_and_passed_on_meanwhile_stands_and_never_goes_away`, `what_has_crossed_meanwhile_never_goes_back` |
| C18 | One row of checkpoints. Whoever was not there comes in, never those who were, however far somebody has got alone; what it has established meanwhile is none | 1.8f | `whoever_was_not_there_comes_in_and_never_those_who_were`, `the_list_tells_which_is_the_one_row_and_length_only_where_it_cannot`, `whoever_is_to_come_in_establishes_none_of_its_own_as_long_as_it_hears_the_others` |
| C19 | Who is in is settled checkpoint by checkpoint. Within the margin and the rules everybody may show itself again; whoever was dropped is out for this one, also as a candidate, and can be in again with the next | 1.8, 1.8f | `whoever_was_dropped_is_out_for_this_checkpoint_and_can_be_in_again_with_the_next`, `whoever_is_there_again_before_its_removal_counts_stays_on_the_list`, `whoever_vanishes_leaves_the_list_and_comes_back_by_saying_so` |
| C15 | The lane locks, and no home does. The user sees whether it is shared, with whom, and how many have it | 1.4, 1.10 | `the_sender_sees_with_whom_its_payment_is_shared` |

#### Attention, flags, neighbourhoods
| | Rule | § | Test |
|---|---|---|---|
| F1 | What one has reaches all from neighbour to neighbour; a drawn share of far connections stays | 1.0f, 1.0i | `a_payment_goes_round_from_neighbour_to_neighbour` (waits) |
| F2 | Attention goes to the aligned, proven, pace-matched, then near; nobody gets all; some is always drawn | 1.0n | `nobody_gets_all_the_attention_and_some_is_drawn` (waits) |
| F3 | A flag goes first, in a share of its own, one per sender and matter; without a proof it costs nobody anything | 1.0j | `a_flag_is_heard_in_a_flood_and_harms_nobody_by_itself` (waits), `every_refusal_of_evidence_says_why` (waits) |
| F4 | A cheat is ignored and not blocked; its true work goes on | 1.0j | `a_cheat_is_ignored_and_not_blocked` (waits) |
| F5 | The gap has a margin at both ends. Whoever breaks it is slashed and dropped baggage; nobody waits for it; some are always drawn to look there | 1.0p | `whoever_is_far_ahead_is_not_held_back_and_never_without_eyes` (waits; written before the owner's word on the margin, to be gone over with R-173) |

#### Validators, governance, time
| | Rule | § | Test |
|---|---|---|---|
| R1 | A validator is registered once and is in with the checkpoint that takes it in | 1.8a | `a_new_validator_is_in_with_the_checkpoint_that_takes_it_in` (waits) |
| R2 | No highest number of validators | 1.8a | `however_many_validators_there_are_all_of_them_are_in` |
| R7 | Whoever is accepted is in, on whatever approved platform, also as the only one on it: everybody calculates along whatever its TEE (owner, 2026-12-28; it had been four on one platform) | 1.8a, 1.8b | `one_alone_on_its_platform_is_a_validator_like_any_other` |
| R3 | Absent is not gone; 1% for vanishing again and again, never from delegators | 1.8 | `vanishing_again_and_again_or_for_long_costs_the_validator_and_nobody_else` |
| R4 | An environment approved or removed changes for everyone at one place (§1.7b) | 1.7b | `accepted_code_changes_for_everyone_at_one_height`, `several_versions_of_a_platform_are_approved_at_once_and_one_can_stop` |
| R5 | A validator on a removed version makes no piece that counts, keeps its place and stake, and is back with an approved one | 1.7b | `a_lane_of_a_removed_version_is_refused_and_costs_no_stake`, `whoever_runs_what_is_not_approved_any_more_follows_and_establishes_nothing` |
| R6 | What was done in a version while approved stays after its removal | 1.7b | `what_was_done_in_a_version_stays_after_it_is_removed` |
| G1 | Votes are objects on the same path; 80% of the stake on the list, for now | 1.8d | `three_quarters_do_not_decide_and_four_fifths_do`, `four_fifths_of_the_validators_decide_with_notice`, `four_fifths_is_the_least_that_decides` |
| G2 | What governance settles holds from an epoch on, for everybody at once; removing the unsafe at once | 1.8b, 7 | `what_governance_settles_holds_for_a_whole_epoch` (waits) |
| G3 | Every place goes by the rules of its time | 1.8 | `who_is_a_validator_stands_in_the_rules_and_newcomers_learn_it_from_the_chain` |
| T1 | Order is the checkpoint number; durations the chain's own time, which never goes back | 1.8 | `the_chains_time_is_measured_and_a_false_clock_changes_nothing` |
| T2 | Random values nobody chooses or knows beforehand | 1.7a | `what_else_is_in_a_lane_does_not_change_a_random_value`; `a_random_value_is_there_only_after_what_it_belongs_to` (waits, R-142) |
| T3 | One time, the one the checkpoint names; nothing else moves it. Time and the random value come along with the preview and are hardened there | 1.8, 1.7a | that nothing else moves it: every test that takes in a checkpoint (`same_result`); ☐ in the preview: to be written with R-149 |

#### Money and punishment
| | Rule | § | Test |
|---|---|---|---|
| M1 | One global price for a whole network; a piece goes by it as it stood at the checkpoint it names | 5.1 | `a_lane_that_charges_another_price_than_its_checkpoint_had_is_refused` |
| M2 | More validators bring more room; calculating and keeping are counted, the fuller moves the price | 5.1 | `the_same_work_costs_less_where_more_validators_share_it` (waits) |
| M3 | Gas is counted by the enclave and stated by the piece | 5.1 | `a_lane_states_the_gas_it_used_and_the_gas_it_keeps` (waits) |
| M4 | Whatever is kept is paid for | 5.1 | `a_payment_that_creates_an_account_pays_for_keeping_it` (waits) |
| M5 | A share of the fees for those who calculate along, credited in the producer's next piece | 5.1 | `those_who_calculate_along_get_a_share_of_the_fees` (waits), `what_a_sender_pays_arrives_at_those_who_worked` |
| S1 | 10% for a false result, at once, only on proof | 1.0, 1.18 | `a_false_result_costs_a_tenth_of_the_stake` (waits), `a_false_result_costs_a_tenth_and_no_time` (waits) |
| S2 | 5% for two pieces with one number, and out until a newly approved environment | 1.0, 1.0l | `two_lanes_for_one_number_cost_stake_and_seat`, `broken_hardware_is_out_until_it_is_approved_again` (waits) |
| S3 | 1% for signing off something false | 1.0 | `signing_off_something_false_costs_a_hundredth` (waits) |
| S4 | Never without proof; a preview, an alarm or a number is none | 1.0d | `nothing_but_a_proof_takes_stake` |
| K1 | A level of privacy is kept or the transaction refused; nothing private is published | 6 | `a_private_transaction_is_taken_and_never_published` (waits) |

---

## 2. Scaling

The measured figures are in §0.1 and the ledger. Older ones from one core (11,500 a second made, 1.05 million checked, projections to 100 million) are withdrawn (R-41): do not quote them.

### 2.0 What limits the speed now, and what lifts it
**Put together 2026-12-29** from the first measurements of version 3 and from the rules that stand. *Measured* and *calculated* are said each time.

**Where a node's time goes for one plain payment** (measured: 2 cores at 2.1 GHz, both working, 32,000 payments in one strand):

| | Microseconds | Do sections share it out? |
|---|---|---|
| Check its user's signature | **28** | No. Every home does it (§1.4a, U3) |
| Calculate it | 3 | Yes |
| Take what it changes into the state, with the root and the checkpoint | 3 | No, as long as every node keeps the whole state (§2.2) |
| The evidence of the piece, and handing it to the disk | 1 | No |
| **Together** | **35,** that is 28,400 a second | |

**So today what one node can do is what the whole network can do,** because every node does all of this for every payment. Neither the order nor the proof nor the checkpoints are the limit. The signatures of users are. That is new: in version 2 only the validator that entered a payment looked at its signature, and the others believed the chip.

**What lifts it,** by what it brings and what it costs:

| | Way | What it brings | State, and what speaks against it |
|---|---|---|---|
| 1 | **More cores.** Signatures have nothing to do with each other, and they arrive before the piece does, so the work is spread over the time | Nearly as many times as cores: 1.9 times with two (measured) | ☑ Side by side, beside everything else. Costs no safety |
| 2 | **One signature for several payments of the same user** (wages, an exchange, a shop) | The 28 are paid once for all of them | ☐ A kind of transaction for it (`Batch`) is there and refused until it works (R-107). Costs no safety: its owner has signed every one |
| 3 | **Machines made for it:** graphics processors, special chips | Much; not measured | ☐ Interface only (R-12). Whoever has none must get the same answer |
| 4 | **Checking many at once** | About twice as fast, by [what its authors have published](https://ed25519.cr.yp.to/) | ☐ Only in a form in which one alone and many at once always give the same answer ([why that is not so by itself](https://eprint.iacr.org/2020/1244)). The earlier one, with random numbers, let two honest nodes differ (R-110). It would change a rule and bring a library: for the owner |
| 5 | **Sections** (§1.8b) | For programs that calculate for long, up to 77 times with 1,000 validators (calculated). For plain payments a tenth, as long as everybody looks at every signature | ☐ R-167 |
| 6 | **Sharing out the signatures too** | With 1,000 validators nearly 8 times on the measured machine (calculated). Then taking in is the limit | ☐ O-14, for the owner; the three ways are below |
| 7 | **Naming instead of sending twice.** A payment reaches every home twice today: as its user signed it, and again in the piece of whoever entered it, about 500 bytes each time. The piece could name it by its fingerprint of 32 bytes; whoever lacks it asks for it | Nearly half of what goes through the cable | ☐ R-186, with P-17 |
| 8 | **A faster checkpoint** (§4.1) | Moves the limit that comes after 6 | ☐ R-136 |
| 9 | **Splitting the state by lanes** (§2.2) | Lanes add up: each home keeps, checks and takes in what is locked in its lane | ☐ The last limit. Only once it is needed |
| 10 | **Neighbourhoods** (§1.0f) | Takes away *everybody sends to everybody,* which ends at some 65 validators | ☐ R-151 |

**The three ways for the signatures (O-14).** They differ only where a chip has been broken: a sound enclave lets nothing in that its user has not signed.

| | | Room | Safety |
|---|---|---|---|
| **A** | The signature goes with the section and the beacon. Whoever is drawn for a section looks at it, all others take it as *calculated by others* | Most | That of sections: 0.0035% ever with a third cheating, 17% with two thirds (§1.8b) |
| **B** | **As it stands (U3).** Every home looks at every signature; faster by 1 to 4 only | Grows with the machine, not with the network | Full. Nobody can ever move what its owner has not signed, whoever cheats |
| **C** *(the model's proposal)* | As in A, and beside it every home goes on looking for itself: always at those it builds on, and at as many others by lot as it has room for. Each draws its own lot, so nobody knows beforehand who will look at what | Nearly as much as A | Nearly that of B: see below |

*Why C comes so close to B.* A signature that does not hold is the cheapest proof there is. Anybody can check it in 56 microseconds, without any state, and nobody has to believe whoever found it. **So one honest home that happens to look is enough for all.** The more homes there are, the surer it is that one does. Calculated for this machine (not measured, and no speed to be quoted):

| 1,000 validators; the lane carries so many times what one home can do today | Each home still looks at | No honest home has looked at a given one, if a third cheats | if two thirds cheat |
|---|---|---|---|
| 2 times | 47% of all | never | never |
| 4 times | 15% | never | never |
| 5 times | 9% | never | never |
| 6 times | 5% | never | 1 in 20 million |
| 7 times | 2% | 1 in 300,000 | 1 in 600 |

(*Never:* less than once in a million million tries.) With 100 validators it carries twice as much with 1 in a million at two thirds; three times as much is too much for so few. **So with C the room grows with the number of validators, and it grows safely only as long as they have time left to look.** That could be a rule for the room (§5.1): it follows from how much the homes can still look at.

**Until the owner has decided, B holds,** and nothing in the program changes. Before any code comes a small model (R-186), then the owner's word.

**The owner's question was the right one:** *should they sign per payment, or with the beacon, or at the checkpoint?* Validators do it with the beacon and at the checkpoint already (§1.0b). In A and C the beacon says one thing more, without another signature: *up to here I have looked at these signatures myself.*

**What must never be done to be faster:** believing the chip's report alone (version 2) · counting confirmations · dropping the user's signature · checking many at once with random numbers of one's own · letting a validator hold accounts.

**Signatures of validators limit nothing:** one for a whole piece, one for a beacon, one for a checkpoint. They can be put together into one (BLS, §2.1), because all sign the same. Those of users cannot: each signs something else.

### 2.1 The governing equation
```
network throughput ≈ strands that grow side by side × what each makes
```
**Making strands adds up.** Each validator runs what has come to it, waits for nobody, and is not slowed by further strands. (Older documents say *lanes × rate per lane* and mean these strands.)

**How far it goes is given by what one node can check, calculate along and take in.** As built, every node does that for all strands: 21,596 to 26,745 payments a second on the measured machine, in 32 strands or in one (2026-12-29). So for now more validators bring more safety and no more payments; §2.0 says what changes that. (*Before:* 132,000 to 155,000 a second on a laptop with version 2, which only checked the report of the chip.)
**What limits one validator with many cores** is the part of making a piece that runs on one core: about 180,000 payments a second with today's code (calculated, R-138).

BLS signatures are only a convenience for light clients and viewers (C-40). They never decide what is valid and are not needed to produce or apply a piece.

### 2.2 Splitting the state: later, and prepared for now
**Canonical (final review, F-13).** In the first release every validator keeps all state. Splitting it does not make strands faster; it lifts the last limit in §1.5, what one node can
receive and store. The natural cut is the lane: its validators store what is locked there (§1.4; owner, 2026-12-28). Below that the partitions are the unit: a validator could later keep some of them, and the state root is already built as a tree over partitions (§4.1).
**How (O-6).** Partitions are grouped into 256 parts. 64 **keepers** per part are drawn by stake across all platforms at a checkpoint and change a few at a time. They store it, and make for it the checks that every node makes today (§1.7): unlocked by whoever it belongs to, old versions, no money created. Two thirds of them sign the part's root, and the checkpoint takes it from there. (☐ *To be settled before it is built:* this count is of 2026-12-23. Since then no count of signatures is a condition for anything, §1.0a, V9.)
A producer reads what it does not hold from keepers, with a proof. Checkers of a piece's evidence need no state. Built only if the measurements of step 11 show that one node cannot keep up.

**The sharded mode stays (owner, 2026-12-25;** this said it goes). A node that keeps only its part of the state uses `ShardingMode`, and pieces store through it already (`apply_owned_delta`). What goes are the functions that checked whole rounds with it (R-47): there are no rounds any more.

### 2.3 Where a node's time goes
32,000 payments of others, in milliseconds. **Version 3** (2026-12-29; 2 cores at 2.1 GHz) beside version 2 (2026-12-26; a laptop, so not to be compared line by line):

| Part of taking in the strands of others | Version 3, one strand | 32 strands | Version 2 | |
|---|---|---|---|---|
| Checking their evidence, side by side | 22 | 26 | 22 to 26 | |
| **Calculating them along, signatures included** | **995** | **1,209** | not done; merging them took 25 | In the order of the Macro-DAG, each on all cores. In one strand nine tenths of it are the signatures |
| The checkpoint: the fixed order, state root, results | 105 | 129 | 127 to 137 | |
| Handing the one before to the disk | 4 | 4 | 33 to 58 | In version 2 mostly waiting until the disk had the one before that |

What follows from it: §2.0.

### 2.4 One root per checkpoint
See §4.1. It is what lets every node keep up with many strands. It is put together from the roots of the branches (§1.0g).

### 2.5 Cross-round pipelining applies to both modes
**Canonical.** Pipelining is a round-*lifecycle* property, independent of state
partitioning: a validator makes its next piece on top of its last one without waiting for a checkpoint.
Work advances at the speed of production; those who follow come after.

**Corrected 2026-12-23.** Only the producer goes ahead, in memory, on its own strand. Every other node applies a piece when its evidence is accepted (§1.5),
so no node ever has to undo another's piece. Going ahead of the others holds for the producer alone (§1.11).

---

### 2.6 Hardware makes it faster; consensus must not cap it
The **TEE** makes a result proven at once, so that nobody waits for anybody. **Sections** (☐ §1.8b) will let strands add up. **Cores and accelerators** make each node faster. (This said that the TEE replaces calculating again. Since 2026-12-26 whoever follows calculates along; §1.15.)

| Hardware | Should give | Today |
|---|---|---|
| TEE | Proven at once, without asking anybody | Live; never run on real hardware |
| More cores | Everything faster, the signatures of users first of all | Signatures, independent programs, payments of different senders and the strands of others are worked on by all cores. Measured on 2 cores: 1.9 times with two threads (version 3); 2.2 times with four (version 2) |
| Faster validator | More work and more fees; it goes ahead and is never held back (§1.0) | Neither strands nor checkpoints wait for others, and no number of open pieces stops a home. ☑ Since 2026-12-29 whoever is ready takes up what lies in the lane (R-184) |
| GPU | Batches of signature checks, hashing | Interface only (R-12) |
| CPU crypto instructions | Faster encryption and hashing | The wallet uses them; the node's detection code is not called |

| Other lever | Today |
|---|---|
| Many strands at once | Built. Validators work side by side and are not slowed by each other. What one node can check and calculate along is the limit, whether it comes in one strand or in 32 (§2.0) |
| Evidence instead of execution | The evidence says at once that a piece is proven. Whoever follows it calculates it along all the same (§1.0, §1.17); since 2026-12-28 every node does so for all strands, ☐ later in sections (R-167) |
| Next piece before the last is certified | Live: the pieces of a validator's strand follow each other without waiting. `node/src/pipeline` is the earlier form, kept (owner, 2026-12-25) |
| Each validator follows only some strands | ☐ With sections (R-167). Today every node calculates all of them. The *evidence* is checked by those with the same environment (§3.6) |
| Size of a piece: about 2,000–10,000 transactions | Not tuned; limited to 4 MiB |

**Share of work (owner, 2026-12-26: from whoever has work left over to whoever has none).** With the path of an object (§1.4) this needs no rule of its own: what is to be done lies in the lane, and whoever is ready takes it up (§1.4a, U5). A faster machine takes up more, does more and earns more. Nobody is given a share and nobody can take one away.
**What this said before** (P-10): a few partitions, 1% at most, move at each checkpoint to whoever has shown that it can do more, up to one and a half times the share its best proven work justifies, and no more than 5% of all; simulated in `models/share_of_work.py`. That was needed only because every partition was to have one validator, and goes with it. ☐ To be tried instead: how often two take up the same thing at the same moment, and what that costs; one machine posing as many validators; flooding a lane. Contracts that call each other often meet in one execution lane by themselves.

---

### 2.7 How things travel (O-5)
**First what users have signed** (§1.4a, U3): small, whole, and passed on before anybody works on it, to the lane in which the object is locked. **Then the strands:** the producer cuts a piece of its strand into parts with the existing Reed-Solomon code, one per receiver, and each receiver passes its part to the others; a third of the parts is enough. The producer sends about three times the piece's size however many validators there are, not once per validator. Small pieces are sent whole. The checkers get the full piece, everyone else the
changes and the certificate (P-17). (☐ To be gone over with O-14: that was written when only the checkers looked at the users' signatures. Since every home has what users have signed anyway, a piece can name it instead of carrying it; §2.0, 7.) **Who passes it to whom follows from the neighbourhoods (§1.0f; owner, 2026-12-26).** This said: up to 500 validators everybody is connected to everybody, above that through groups. No fixed groups and no fixed number. Missing parts are asked for by hash. Shares are per validator, in bytes (R-87).

---

## 3. TEE model

### 3.1 One validator, one TEE, five supported platforms
**Canonical.** AWS Nitro, Intel SGX, AMD SEV-SNP, ARM TrustZone, RISC-V Keystone are
**options**, not a fused multi-attestation. Each is implemented with its real
format: Nitro `COSE_Sign1`/ES384 to the pinned AWS root; SGX DCAP v3 (P-256 over
header‖body, QE key binding, PCK chain); SEV-SNP (P-384 over the signed region with
the VCEK); TrustZone PSA token (ES256 `COSE_Sign1` + PSA claims); Keystone
(device→SM→enclave Ed25519 chain, `verify_strict`).

### 3.2 Producing requires hardware; verifying requires only public keys
**Canonical.** This asymmetry is deliberate: checking evidence takes only public keys and is O(1). In the
network, checking a piece is still *assigned* only to validators on the piece's own platform (§3.6). Forgery is prevented
because each format chains to a vendor root the network **pins as configuration**
(`TeeTrustRoots`), never carried inside the evidence. Platforms whose root is
configuration (TrustZone, Keystone) **fail closed** when it is absent.

### 3.3 Replay is prevented by binding
**Canonical.** Evidence binds the attestation body, which includes the piece's position on the chain. An old piece cannot be used again.

### 3.4 Mixed-platform networks are a genesis policy choice
**Canonical.** `CodeRegistry` is platform-scoped, so a network chooses its exposure
by which identities it registers — a network is only as strong as the weakest
platform it accepts. This should be an explicit genesis decision, not a default.

### 3.5 Code identity subsumes the protocol rules version
**Canonical.** The enclave measurement uniquely pins the exact binary including its
economic rules, so under real TEE it subsumes `PROTOCOL_RULES_VERSION` (retained as
a coarse interim pin and a human-readable tag).

### 3.6 How one TEE type accepts another's work

A validator never has to understand a different vendor's TEE.

1. **Same environment checks same environment.** A piece is checked only by validators with the same TEE and the same version as its
   producer (owner, 2026-12-25; §1.7), against that vendor's root keys and that platform's accepted code. Built 2026-12-25.
2. **They sign the verdict.** Enough matching signatures from that group form a certificate: two thirds of those
   drawn (§17.230).
3. **Everyone else checks the certificate.** It is ordinary signatures, the same for every platform. This is the
   bridge between platforms (§17.235).

**No piece waits for that certificate any more** (§1.7, V9; ☑ 2026-12-28). Every node checks the report itself, with public keys, and calculates the piece along. What those who know the platform say is information for the others.

**Versions need not align across the network.** Within a piece they do (point 1); during an upgrade each version has its own checkers. Measurements of different platforms are never compared. Each platform has its own
list of accepted code, which may hold several versions during an upgrade (§17.138 part 4), and a minimum
security version shuts out vulnerable ones (guide 06.09). What must match everywhere is the *result*, and it
does because every platform runs the same canonical bytecode (guide 02.07).

`12`, `27`, `28` §2.1 and `29` §3.2 say anyone *can* check any platform's evidence with public keys. That is
true of the mathematics. §17.242 decides who *is assigned* to: otherwise every validator would have to carry
and update every vendor's roots, code lists and version rules.

**The cost:** the certificate is only as strong as the platform's hardware (§1.7), and a network as the weakest platform it admits (§3.4).

The software TEE is one of these platforms, for machines without hardware. It takes exactly the same path. **Since 2026-12-25 that is true of its evidence too** (`aevor-tee/src/software.rs`): a device key made at start and
certified by a root, a report with code measurement, security version and bound data, checked from the root down. Before, it only named its measurement, and the checker filled in the bound data itself.
**Which TEE a validator uses is what it registered** (R-07; owner, 2026-12-25), never what its machine happens to have. The software TEE is registered like any other and is the path for tests; where none is named, it is meant.
**The software TEE is only ever for testnet:** never mainnet, devnet or a subnet (owner, 2026-12-25). A node there does not start with it, and the validators cannot vote it in. It is meant to be as finished as the others: what testnet users run.
It measures the source code the program was built from, because everybody builds their own and the finished files differ: same version, same measurement; one changed line, another. Chips measure the finished program.
If the registered TEE makes no report, there is no piece; that validator follows the others. The code of the five hardware platforms stays as it is until there are machines to test it on (owner, 2026-12-25); the software TEE is what is tested and extended now.
The software TEE still proves nothing against its operator: the root's key is public and the device's key lies in ordinary memory. Its strand key is built (§1.6).

---

## 4. Storage

### 4.0 What belongs where
**Reviewed with the owner on 2026-12-24.** Sources: `Project-Structure-Overview.md` (`d00d073`, June 2025) and `new-project-structure.md` (`f828155`), both deleted since; the article on consensus and service TEEs (`da6dcd2`); `Tokenomics`; `LAUNCH_GUIDE` (names, storage strategy); `MODIFICATION_GUIDE_PART2` part 14. It settles G-30.

| Area | Holds | Kept by | Who pays |
|---|---|---|---|
| **1. Core records** (`aevor-storage`) | Accounts, validators, settings; later names with their basic DNS records | Every validator | Nobody extra. A name pays when it is registered, basic service included |
| **2. Contract data** (`aevor-storage`, an area of its own) | Contract slots, objects, contract code | Every validator | Whoever stores it, per byte, once |
| **3. AEVOR Storage** (a TEE service, §7) | Files, mail, video, large data of dapps | The providers of the service, in a store of their own | The customer, per GB and day and per MB served |

- **No contract can write into area 1.** Names get an area of their own there; a name is owned like an object, but only the network's own code changes it.
- **Area 3 never shares a store with areas 1 and 2,** so customers' files can neither slow nor fill what validators need. The chain holds a file's fingerprint, not the file.
- AevorVM never had a store of its own; since July 2025 it uses `aevor-storage`.
- A registration includes 12 changes of DNS records a year, paid in advance with it; further ones cost the normal fee. So nothing is free (§5.1) and basic service is included (`LAUNCH_GUIDE`). The number was left to the model (2026-12-25).

### 4.1 State root
**Canonical (final review, F-7).** A tree over the 65,536 partitions, each with its own tree by key hash in which empty branches are skipped, so its depth follows the number of entries.
The tree has two halves, objects, and accounts with settings, so a piece can sign the objects half alone. **The state root may move to the background only if nobody who needs it is worse off** (owner, 2026-12-25): values are there at once, and no proof is ever missing or of another state. Settled 2026-12-26: it stays within the checkpoint, because the block names it and contracts read the block's hash; the list of transactions is worked out at the same time. Nobody ever sees a height without its root. It is kept in memory and worked out again from the records at every start; storing its nodes belongs to O-12 (§4.2). At a checkpoint all changes since the last one are put in together, partitions in parallel. The cost follows the number of changes, not the size of the state.

**Measured 2026-12-23** against the two existing trees (one laptop, 4 threads, in memory, 60-byte values; milliseconds to apply the changes and get the root):

| Entries in the state | Changes | Sorted tree (removed) | Sparse tree, 256 steps | This tree |
|---|---|---|---|---|
| 10,000 | 10,000 | 13.8 | 1,440 | **11.9** |
| 100,000 | 10,000 | 60.8 | — | **21.5** |
| 1,000,000 | 10,000 | 264 | — | **17.7** |
| 1,000,000 | 100,000 | 715 | — | **97** |

A proof from the sorted tree takes 264 ms at a million entries, since it recomputes everything; here it is a walk of 22 steps. The earlier advice (`15` §1b) was to keep both trees: sorted for validators, sparse for answering with proofs. This one is
faster than each at its own job, so one is enough.
**Measured again 2026-12-24 with the real old code,** because `LAUNCH_GUIDE`, the whitepaper, two guides and the checklist said to keep both: 1,000 changes among a million entries 6.8 ms (sorted 247 ms); a proof 0.003 ms (sorted 272 ms; sparse 0.045 ms at 10,000 entries); 413 MB of memory for a million entries (sorted 340 MB; sparse 618 MB for 30,000). Only below some 10,000 entries is sorted slightly faster (3.2 against 4.0 ms).
**Two trees could not have worked side by side:** they give different roots for the same data, and validators compare roots. The new one also proves that something does not exist.

### 4.2 Saving
**Canonical.** Everything a piece changes is written as one unit, together with its position. Each account and object is its own record. After a crash the node finds the last complete
position of each strand. An unreadable record stops the node; it is never read as empty. One process per data folder.

**`LogBackend` stays and is repaired** (owner's decision, 2026-12-23, confirming the one of 2026-07-18). The final review had said to replace it with `redb`, without naming the July decision and without measuring. Compared since on one laptop, 600,000 records:

| | `LogBackend` | `redb` 5.0.1 |
|---|---|---|
| Save 2,000 changes, forced to disk | 12 ms | 198 ms |
| Load all records | 2.6 s | 21 s |
| Read one record | 1.8 µs | 5.2 µs |
| Memory for keys | about 118 bytes each | almost none |
| Read one partition | 974 ms | 0.01 ms |

AEVOR writes far more than anything else, so the log is the right kind of store. What it lacked can be added: damage stops the start, a failed write leaves nothing behind, one process per folder (R-91, R-92); keys grouped by partition, rewriting in the background. All built 2026-12-24 (R-60).

**History has files of its own** (accepted by the owner and built 2026-12-25; `aevor-storage/src/history.rs`). Blocks, results, events and decided rounds are written once and never end. In the state's store each processed transaction cost 134 bytes of memory for ever, about 1.2 GB a day at 100 per second; and every height was a file.
- They are stored in the same unit as the height: history first, then the state with a mark of how far the history goes. After a power cut both are there or neither. Missing or damaged history is an error, never "there is no such thing".
- Only the keys of the newest file (at most 256 MB or a million entries) are in memory. Full files have a sorted index on disk.
- **Each node chooses** `history_days`, at least 30, or keeps everything, the default. Hashes of blocks, the list of blocks, changes of validators and punishments stay in any case: contracts and clients may ask for them, and every node must answer alike. ☐ That the network as a whole keeps everything (§1.8, Reed-Solomon pieces) comes with step 6; until then some nodes must keep all.
- **What a validator has signed is forced to disk before it is sent.** Else a power cut could make it sign twice. **With it the checkpoint itself and its pieces** (2026-12-25): if all validators restart at once, nobody else has them, and none may confirm anything else for that height. Without this the network stood still for good (found by a test). After a restart every validator goes on from there.
- **A checkpoint that more than half have followed is written in the background** (2026-12-25), one after the other, each whole or not at all. Until it is on disk it is read from memory, and what the validator confirmed stays beside it. So a power cut loses nothing: what was not written yet is applied again from there.
- A commitment to a subnet's rules stands with the account that made it, and is proven with it. Growing lists have one record per entry.
- **"Which objects are mine?"** Every node answers it, page by page, from an index in memory that follows the stored state. Each object is proven; that the node names all of them cannot be.

☐ **Open question (O-12): keys of the state out of memory.** Every key is held in memory, about 12 GB for 100 million records, and opening takes longer as the file grows. Not a problem at launch; to be answered before the chain gets that large.


---

## 5. Money

### 5.1 Fees
**Canonical (owner, 2026-12-27, and again on 2026-12-28: one global price for a whole network; replaces "each lane has its own price", which was the model's, 2026-12-23).** Gone over against version 3 the same day. ☐ marks what the program does not do yet (R-165, R-166).

**No lane has a price.** Where this record speaks of "the price of the checkpoint the piece names", it is the one global price, as it stood at that moment. It moves from checkpoint to checkpoint, and it is the same for everybody.

**One formula everywhere:** *fee = gas × price.* Gas says how much work it is, the price what a unit costs just now.

| Network | Price |
|---|---|
| Mainnet, testnet, devnet | One for everybody in that network, whatever lane something is locked in. Each network has its own |
| Subnet | As its rules say: by demand, flat, its own numbers, or none (§7) |

**The price**

| | Rule |
|---|---|
| What moves it | How full the **whole** network is, by the second of the chain's time and not by the checkpoint, of which there may be many (owner, 2026-12-26). One busy lane makes nothing dearer for others |
| Where there is more than fits | The highest signed price goes first. Whoever has room takes up what is left (§1.4a, U5) |
| Which one holds in a piece | That of the checkpoint the piece names, as with the time (§1.18). So whoever calculates along gets the same ☑ 2026-12-28 |
| How much room there is | **Calculating:** the room of one validator times those present, divided by what calculating along takes of it. **Keeping:** the room of one node, since every node keeps everything (until the state is split, §2.2). Whichever of the two is fuller moves the price. ☐ Today one fixed number, 30 million gas a second, however many validators there are |
| Who sets the numbers | Room, target, how fast the price moves and its lowest: governance, for an epoch at a time (§1.8b), first from the baselines |

**The gas**

| | Rule |
|---|---|
| What is paid for | Work done, bytes signed, bytes kept |
| Kept is kept | Whatever stays in the state costs the same for each byte, however it gets there. ☐ A payment that creates an account does not pay for it |
| Every instruction | Costs what it takes, measured. ☐ The table of the AevorVM holds starting values nobody has measured; it comes from the baselines and stands in the rules of the network |
| Counted by the enclave | Every piece states its gas, for calculating and for keeping. ☐ Today it is worked back from the fees at the present price, which is wrong where somebody pays another price (commitments, calls accepted earlier) |
| The hardware's protection | Costs nothing extra, because everything runs in it. ☐ Two unused surcharges, 30% and double, go |
| Privacy | More, because it is more work: §6.1 has starting values ☐, measured when privacy is built |
| Going to another lane | Whoever enters it earns its part, and whoever does the work there earns that (§1.17) |

**Who pays and who gets it**

| | Rule |
|---|---|
| Limit | The gas limit and highest price the sender signed. That much is set aside before anything runs |
| Failed | Pays for what it used |
| Who pays | Every transaction, staking and slashing reports included. No free kind |
| Who gets it | The producer that did the work, credited in the piece itself; and **a share for those who calculated its sections along,** credited in the producer's **next** piece: when a piece is signed, nobody has looked yet. First value 10% ☐ Today the producer gets all |

With all fees going to the producer, nobody would have a reason to look. **Is 10% enough?** Not known. Calculating along costs about as much as making the piece (158 against 169 ms for 5,000 payments on a laptop), and with 12 for each section (§1.8b) those twelve share a tenth. Each does for others what others do for it, and what it is really paid for is that its own strand is looked at as well. Whether that holds, or silence would pay, the model and the baselines have to show; governance keeps the number up.

### 5.2 Contracts and tokens hold money
**Canonical (final review, F-9).** A balance belongs to an owner **and an asset**. The owner is an account or a contract. AEVOR is the first asset; a contract can create others and is the only one that may issue or destroy them.
Plain payments in any asset are carried out by the network itself, like AEVOR today. Without this, every payment in a popular token would have to pass through the one execution lane
of its contract. Tokens with rules of their own (a tax, a blocklist) run as contracts.

A payment attached to a call reaches the contract before it runs, and goes back if the call fails. Contracts can send money. `TxValue` is what was really received; `SelfBalance` is the contract's own balance.

### 5.3 Where validators' income comes from
**Canonical (final review, F-12).** Fees, and a reserve set aside at genesis. **No new coins are ever made.** `Tokenomics` (no inflation) and the launch guide (40% of the supply for validators) agree once
that 40% is a reserve inside the fixed supply of 1,000,000,000. It pays out by checkpoint, half of what is left every four years, shared by certified work. The 5% inflation in `aevor-config` goes.
The four years are a starting value for the owner to confirm before mainnet.

### 5.4 Changing an account's key
**Canonical (final review).** An address is fixed when the account is made, from its first key. After that the account's own record says which key may sign, so a key can be replaced without moving anything. A new key
is announced and becomes valid after a waiting time, during which the old one can cancel it. An owner may instead deposit the hash of a quantum-safe key in advance: from then on **only** that key can replace the current one, so breaking the
old key gains nothing.


---

## 6. Privacy
**Privacy per object with levels: in the whitepaper since April 2025.** The table of five levels follows `WHITEPAPER` §5 and guides 02.06 and 02.06b. What is marked **+**, and how keys are kept (§6.3), was added by a model (Claude Opus 5.6) on 2026-12-23. The owner left them to the model on 2026-12-25: all are taken, private balances only once O-13 is answered.

### 6.1 What it is
Privacy belongs to each **object** and to each **transaction**: what a transaction carries and what a dapp stores. The owner chooses. One transaction may use objects of several levels.

| Level | Who can read it | What anyone can see | Price of the work |
|---|---|---|---|
| Public | Anyone | Everything | 1 |
| Protected | Chosen parts, for chosen people | That it exists, its shape, and its public parts | 2 |
| Private | The owner and people the owner allows | That it exists | 4 |
| Confidential | Nobody. Only code inside an enclave uses it | That it exists. Its use is disguised as far as the chosen strength goes | 8 |
| Secret-shared | Nobody, and no single enclave ever holds the whole | That it exists, and its parties | 16 |

**Contracts** have the same choice: public; protected (public code, private state); private (code and state); or **hybrid**, with objects of several levels.
**A subnet** may demand a lowest level. **A level that cannot be kept leads to refusal,** never to silent publication.
**Two kinds of joint computing:** secret-shared objects, built in; and computing that an application defines itself, with its own participants.

### 6.2 The object decides, not the lane
A transaction follows the levels of the objects it uses, whichever lane it is in. For each object above Public: decrypt, check who may read, run, encrypt again.

**Where the work runs is another question (owner, 2026-12-26).** On 2026-12-23 this said that there are no private lanes and no separate pathways ("it was never my original idea"). That was about lanes deciding what is private, and it stays so: **the object decides.** There are private lanes in another sense: work which costs more, private work above all, runs on a lane of its own that validators offer for it, and goes in and out of the public path as a signed object: §6.2a.

### 6.2a Private lanes: in and out of the public path as a signed object
**Canonical (owner, 2026-12-26).** The public path is the most open one, and most work takes it. Work on private objects costs more to compute. It is allowed, but it must not hold the others up. So it leaves the public path, runs beside it, and comes back. **Out and in it goes as a signed object, and interferes with nothing** (owner).

1. **Leaving.** The owner signs: these objects go to that lane, under these rules, until this time at the latest; and gossips it to the lane in which they lie (§1.4a). A home there enters it in its strand. That is the agreement, and everybody can see it. From then on the objects are **locked**, and nobody changes them meanwhile. The time can be estimated from what such work costs under its privacy mechanism, or the owner sets a limit (owner, 2026-12-27).
2. **Beside it.** The work runs in the private lane, at validators that offer this, at its own pace. Everything else goes on: other objects, all strands and all checkpoints. Nobody waits.
3. **Coming back.** The result returns as a signed object, with its proof and the encrypted changes. A home of the lane enters it, the next checkpoint weaves it in, and the lock ends: it is redeemed at that checkpoint and holds up nothing (owner, 2026-12-27). Which checkpoint that is makes no difference to any other.
4. **Not coming back.** When the time is over, by the time of the checkpoint, the lock ends and the objects are as they were. What comes after that is refused.

| Question | Answer |
|---|---|
| Can there be two results? | No. The object went out in one version, and the answer uses that version up (§1.4a, U4). Whether it came in time is told by the time of the checkpoint that weaves it in, the same for everybody |
| Can one be stuck for ever? | No. The time is named when it leaves, in the chain's time (§1.8) |
| Can somebody lock what others need? | Only its owner, or a contract as its own rules allow. Locking costs, by its length. Whoever wants the object meanwhile is told at once that it is locked and until when, and does not wait in a queue |
| Can several objects block each other? | No. They all leave at once, at one place in the order (§1.5) |
| Is the result right? | Its proof is checked as for any piece, by validators with the same environment, and the check needs no contents (§1.7). It may change only what was locked for it, and no money may come of it |
| Can others look at it meanwhile? | Validators with the same environment, if the lane allows a preview: off the chain, and without anything private getting out (§1.0c) |
| Who learns what? | Everybody: that these objects are away, and until when. Contents: only the enclave that works on them. It is handed their keys, after both sides have proven what they are (§6.3), for this work only |
| What does it cost? | More, because it is more work: the prices of §6.1, and the length of the lock. The validator that did it earns it |
| Who runs such lanes? | Validators that offer it, with an approved environment like all others. Offering it is a choice, and it is no privilege: their work counts as much and as little as that of others |

**It goes across in the same way as everything else:** declared, locked, looked at, arrived (§1.5). **It is one mechanism with calls and loans,** the side lanes of §1.5, only that the owner names the time instead of the 20 seconds that hold for ordinary calls; and requests with signed answers for services (§7). Joint computing among several parties and other long work can take the same path.

**When (owner, 2026-12-26):** this is written down so that it is not lost. It is worked out further when privacy is built, not now.

**Is it sound? Yes,** for the same reason as every side lane: an object is always in exactly one place, and the checkpoint says where. ☐ Not built; it comes with privacy (P-19), after side lanes for calls have been proven with several machines. Until then everything above Public is refused. Chosen by the model: who may lock, the price by length, and that late results are refused (the last one tried in `models/object_path.py`).

### 6.3 How it is kept
Five levels for the user need only **three mechanisms**:

| Mechanism | For |
|---|---|
| Encryption, with a list of who may read, applied by the enclave | Protected (per part), Private, Confidential (empty list) |
| Disguising use: sizes, timing, access patterns. Strength adjustable | Confidential, Secret-shared |
| Splitting among several enclaves, with the parties and the number needed | Secret-shared |

- **Everyone stores the encrypted form,** and the state root covers that. The evidence proves that the accepted code produced it.
- **What is read stays private.** What a transaction writes takes the highest level it has read. **+ And only people who may read everything it has read may read the result.** The level alone is not enough: a contract could copy your private object into *its author's* private object. Same level, and the author can read it.
- **Releasing.** Only the owner may lower a level or show something, or a rule the owner fixed beforehand: at a time, on an event, after a vote (an auction opens its bids). Never the contract by itself.
- **A private transaction stays encrypted after it has run.** Published are its sender, fee, whether it succeeded, the objects it names, and the encrypted changes. **+** For Confidential, the fee and sizes are rounded up, since the exact gas used can betray what was inside.
- **+ Private balances.** Every node must still see that no money was made (§1.7). The amount is hidden behind a commitment whose sums can be checked, with the existing range proof. ☐ Open (O-13): these commitments are not safe against quantum computers, which could forge an amount, though not read it.
- **Keys.** Each object has a key of its own. Only approved enclaves that work on the object hold it: those of its lane that take part, and for private work the enclave it goes to (§6.2a). An owner or allowed person asks one of them, which answers encrypted to them. (☐ *To be gone over before it is built:* this said that one enclave, the home of a partition, holds one key for everything in it. That went with §1.4 on 2026-12-28. Which and how many enclaves of a lane hold a key is settled with privacy, P-19.) Taking away a permission works for the future, not for what someone has already read.
- **One way of holding secrets together.** The secret of §1.7a and the keys below use the same mechanism: made or split inside approved enclaves, sent only over connections in which both enclaves have proven what they are, never whole outside, renewed when the holders change. What differs is only who holds the parts and when they are given out.
- **If the enclaves are lost, or their lane is taken off.** The key is split among 16 enclaves on at least two platforms, 11 needed. They give their parts only to an enclave whose strand key a checkpoint has accepted, which makes a new key. So what lies in the limbo lane can still be opened for its owner (§1.7b). Rejected: one key for the whole network, because one broken enclave would open everything.
- **Limits, stated openly.** Encrypted data is public for ever: whoever breaks an enclave can read the objects whose keys it held. Confidential does not hide that something happened. The software TEE protects nothing: levels can be tried there on test networks, and the API says so.

### 6.4 Is it more than needed?
| Part | Verdict |
|---|---|
| Five levels | **Right.** Each answers a different question, and they share three mechanisms |
| Secret-shared objects | **Right, but last.** First version: sums and joint approval. Computing without limits among several parties is a research subject; it is not promised for a date |
| Prices 1, 2, 4, 8, 16 | Starting values. `00_CODEBASE_OVERVIEW` says TEE work costs 1.1 to 1.3 times as much, so they may be too high. To be measured at step 11 |
| **The code** | **Too much.** `core::privacy` has about 25 types, and the same ideas exist again in `vm::privacy`, `execution::privacy_boundaries`, `storage::encrypted`, `network::privacy`. None protects anything. One implementation is needed (R-127) |
| 16 enclaves holding key parts | Needed in some form, or a broken machine destroys private data. The numbers are starting values |

### 6.5 When
A level is offered once its mechanism works; until then it is refused (`90e201e`). That is a guard, not the design.
Needed first: objects locked in lanes (☑ R-184), enclave keys (step 4), checkpoints that can move keys (step 6), balances per asset (step 8). So: **step 8b** Private, Protected, hybrid contracts, and Confidential with its contents protected; **step 13** disguised use and secret-shared objects.

---

## 7. What the chain itself contains
**Canonical (final review, F-11).** The rule of guide 09.xx applies: not being called is never a reason to delete. What is unique is moved over first, and each removal is logged.

**Built 2026-12-25 (R-72): a subnet that runs on its own,** with members, validators and optional fees. Its chain id comes from its genesis. Anchored and secured ones: step 13.

**Subnets (O-7).** A subnet is a network of its own with the same software: its own genesis, validators, fees and checkpoints. Mainnet knows it by its validator set and follows its checkpoints, and the other way round, so both can check proofs from each other. Money sent to a subnet is locked on mainnet, and never more comes back than was locked, so a
broken subnet can harm only itself. Three ways to run one: on its own; anchored, where it pays to have its checkpoints recorded on mainnet so that they cannot be rewritten; or secured, where it pays mainnet validators to run it (the launch guide's rule).

**What governance keeps up all the time:** the approved environments, the conditions for validators, the rules of the lanes, and the official weights for attention (§1.0n), these at most once in an epoch.

**80% for now** (owner, 2026-12-27; before: two thirds). Votes run on the same path as everything else (§1.8d). ☑ In the program since 2026-12-28.

**Governance of the public network (accepted by the owner, 2026-12-25; replaces the table a model wrote on 2026-12-23).** Built in step 13, except where noted.
- **Nobody can end mainnet, governance included.** Nor can a vote rewrite history, touch balances or objects, create coins, open private data, or block a person. There is no list of banned users. Validators are excluded only by proof. No emergency power for the founder on mainnet; on test networks yes. Honest limit: new code could in theory do anything. Against that stand the high threshold, the waiting time, public source code, and that every operator chooses what to run.
- **Who votes:** everyone with stake. Who delegated can vote themselves; otherwise their validator votes for them. To propose takes 0.1% of the stake and a deposit, lost if fewer than a tenth agree.
- **"The stake" means the stake on the present list** (§1.8) and what is delegated to it, so absent stake cannot block a decision for good. New code, a new platform and removing one also need **more than half of all stake, absent stake included for its first 14 epochs.** Otherwise whoever knocks others offline during a vote could pass code of its own.

| What | Needed | Takes effect |
|---|---|---|
| A setting, within limits fixed in the code | 7 epochs of voting; 80% of the stake | After 7 epochs |
| New accepted code, a new platform | 80% of the stake | After 14 epochs, the time it takes to get one's stake out |
| Remove an unsafe platform or code version | 80% of the stake ☐ (whether removing should need less, so that it is quick, is for the owner) | At once. It can only remove, never the last that works, and ends after 14 epochs unless a normal vote confirms it |
| A release with new rules | As new code | At the decided height, once more than half are ready. The others count as absent until they upgrade; their node says so |
| Paying from the reserve for the treasury (15% in the launch guide) | As a setting | As a setting |

Votes are public until privacy is built (step 8b); then each vote is secret and the total is proven.

**How a subnet decides is defined when it is deployed** (accepted by the owner, 2026-12-25).
- **Who decides:** one operator's key; several owners, of whom a number is needed; the validators; or the members. Only they can hand it over. A contract of its own can be added later.
- **What can never change** is named at the start, for example a highest fee, the notice, or that it cannot be closed. Everybody sees it before joining.
- **Validators vanish:** as in §1.8. If more than half vanish at once, those who decide can name replacements by a signed order, even while no block is made. Same network, same id.
- **The operator cannot go on:** hand it over, or close it with 30 epochs of notice. A last height, then a final signed state that everyone can keep and prove from. The closing says whether it waits for commitments or ends them. No software can make someone keep machines running.
- **Fees for some users only, caps and credits** (launch guide): with fees, step 8. Commitments get one record per account in step 2.

**One mechanism for everything outside a lane.** A contract cannot wait for a service in the middle of a call. It leaves a request; the answer comes back as a transaction to the contract, signed inside the provider's
enclave. Checkers check that evidence and do not repeat the work, so an answer need not be repeatable. TEE services, the oracle and access for other chains are all this one mechanism (P-18), to be built right after step 8 (owner, 2026-12-25). The customer's check of such evidence is built (`aevor-client::service`).

| Part | Decision |
|---|---|
| TEE services, oracle, access for other chains | Build on requests and answers, with payment |
| Agent transactions | Build: a second key for an account, with limits on amount, contracts and time |
| Names (`aevor-ns`) | Build: a name is an owned object. Keep the real DNS lookup |
| Bridge | Build one chain at a time, each with real proofs, after an outside review |
| Governance | Build: settings and accepted code change by a stake vote recorded in a checkpoint, after a waiting time (P-20) |
| Languages | L-1 to L-6, after `aevor-ir` is repaired (R-114) |
| `aevor-zk` | Keep range proofs and private sums, for §6 |
| `aevor-metrics` | Build real node figures. Remove the added noise |
| `aevor-consensus` | Keep the slashing rules, carry over four rules, remove the rest (R-74) |
| `aevor-dag` | Keep parallel execution within a piece and the Execution DAG. The graph of strands from §1.5 is built, in `node/src/engine/lanes.rs`. The rest (R-78) only with the owner's go |
| `aevor-tee` | Keep `evidence`, `registry`, `verify`; remove the imitations **at once** (R-85) |
| `aevor-security` | Remove. The protections it names are built where they work: R-62, R-87, R-128 |
| Empty types in `core`, `storage`, `execution`, `vm`, `network`, `client`, `node` | Remove, unless an item in the checklist builds them (R-71, R-88, R-94, R-95, R-103, R-108). **Not to be removed:** `encrypted`, `indexing`, `snapshots`, `pruning`, `versioned`, `cache`, `blocks`, `transactions`, `validators` in `aevor-storage`, which items t1 to t10 are to connect |

---

## 8. Engine modes

| axis | default | alternative |
|---|---|---|
| state | every validator keeps all of it | `ShardingMode`: a node keeps its part (§2.2); not tried on the new network |
| transport | encrypted validator links over TCP | `LocalNetwork` (tests only) |
| attestation | the TEE the validator registered (§3.6) | the software TEE is one of them, on testnet only |

---

## 9. The decisions of the final review

| | Decided | Rejected, and why |
|---|---|---|
| F-1 Rollback | None. Ordered within a lane; trial run; a whole contract can be declared (§1.5, §1.11) | Rollback between nodes: it would undo signed evidence and everything built on it. Refusing the second transaction: same work, worse for users |
| F-2 One piece for each number | Strand key in the enclave; operator key only for confirming checkpoints (§1.6) | A vote per piece: slow, and a drawn group cannot guarantee it |
| F-3 Who certifies | 64 places by stake on the same platform, verdicts signed inside the enclave (§1.7) | All validators: does not grow. Verdicts signed outside: someone could own a small platform |
| F-4 Votes | None on results. Checkpoints are proven at once and confirmed afterwards (§1.8; owner, 2026-12-25; how often: F-15) | One vote per validator: can be bought by splitting. Removing absent stake automatically: splits the chain |
| F-5 Shared contracts | An object like any other, locked in a lane; calls take it into an execution lane, in one order for all (§1.4a, §1.5; owner, 2026-12-28). Reads elsewhere may be old and say so | A validator as home, by partition (the model's, 2026-12-23 to 28). Refusing stale reads between strands: nodes would disagree |
| F-6 Security levels | Information, by stake, from the strands (§1.10) | Levels as a rule: owner's decision |
| F-7 Root and storage | One root per checkpoint, over everything; our own log, repaired (§4.2) | Root per piece: 89% of a node's time |
| F-8 Privacy | Five levels, set per object and mixed freely; refused until enforced (§6) | Offering levels in name only. Lanes that decide what is private: the object does. (Where costly work runs: F-22) |
| F-9 Money in contracts | Balances per owner and asset; plain tokens carried by the network (§5.2) | Tokens only as contracts: one validator would carry a whole currency |
| F-10 Fees | One global price for a whole network, by how full all of it is; subnets as their rules say; a share for those who calculate along; nothing free (§5.1; owner, 2026-12-27). Changes "price per lane" of 2026-12-23, which was the model's | A price for each lane: the same thing would cost more here and less there. A fixed room: more validators would bring nothing |
| F-11 Uncalled code | Table in §7 | Deleting because unused; keeping imitations |
| F-12 Validators' income | Fees and a fixed reserve, no new coins (§5.3) | Inflation: against `Tokenomics` |
| F-13 Splitting the state | Later, by partition (§2.2) | The sharded mode was to go; it stays (owner, 2026-12-25) |
| F-14 Time | Order by the number of the checkpoint; durations by the chain's own time, measured in the enclaves; UTC only for showing (§1.8; owner, 2026-12-26) | A block height, which needs all strands in step. Counting checkpoints as seconds: a "day" lasted one to five. Clocks set from outside: against the design of June 2025. The middle reading: the publisher chooses whose count |
| F-15 Pace | No fixed wait between checkpoints, and nobody waits for anybody (§1.0, §1.8; owner, 2026-12-26) | A second, or a quarter: fixed waits hold up what is ready and protect nothing |
| F-16 Random values | Made by the enclaves together, fixed in advance, shown in time (§1.7a; owner, 2026-12-26) | From the publisher's enclave: it can give up its turn. From everybody's contributions: the publisher chooses whose. One secret in all enclaves: a single broken machine gives it away |
| F-17 Work for faster machines | From whoever has work left over to whoever has none (owner, 2026-12-26). With objects locked in lanes this comes by itself: whoever is ready takes it up (§1.4a, U5; §2.6) | Moving partitions from validator to validator, up to what proven work justifies (the model's): needed only as long as each had one validator |
| F-18 TEE instructions | Kept, refused until each does what it says (§1.14; owner, 2026-12-26) | Removing them: contracts could never ask where they run. Leaving them: they claim what they do not do |
| F-19 The path | The fastest goes ahead unhindered, the others follow by checking, users decide when they trust it; being first with something wrong costs most (§1.0; owner, 2026-12-26) | Everybody in step; a vote on what is true; a waiting time that the network imposes |
| F-20 Majority | Decides nothing about what is true, nor which checkpoint counts; the proof comes first, for nodes and apps (§1.0a, §1.8c) | Following whatever more than half have confirmed |
| F-21 Machine and chain | Calculated on the machine, each in the same environment; everything on the chain is signed by whoever made it; nobody waits for the signature of another (§1.0b; owner, 2026-12-26) | Signatures as a step of the calculation: the slowest signer would set the pace. Anything unsigned on the chain |
| F-22 Private lanes | Costly and private work goes out of the public path and back in as a signed object, its objects locked meanwhile; it interferes with nothing (§6.2a; owner, 2026-12-26). Details when privacy is built | Private work in the middle of a lane for all: everybody behind it would wait. Lanes that decide what is private: the object does |
| F-23 Preview | Everybody sees in real time what state the others are in, so honesty shows and a cheater stands out while it cheats; off the chain, the proof judges (§1.0c; owner, 2026-12-26) | Waiting for the finished piece to notice anything. Treating a preview as a confirmation or as proof |
| F-24 The honest path | A cheater is seen, dropped and slashed at once by the honest on that lane; if it tries to come back, it has been slashed already. False paths, however many follow them, do not reach the honest one, and whoever is honest has nothing to fear (§1.0d; owner, 2026-12-26) | Waiting before punishing: the proof does not get better, and the cheater could come back as if nothing had been. Punishing without proof |
| F-25 Validators | Registered once, accepted by the rules of governance, in at that same checkpoint; they do not change. An epoch measures and never limits (§1.8a; owner, 2026-12-26) | A new set for every epoch: whoever is accepted would wait for a date that means nothing. A highest number: the richer push out the others |
| F-26 No finality | True by proof, trusted by following, never declared finished; an order only for what may happen once (§1.0e; owner, 2026-12-26) | A moment at which everything counts as final: everybody would look back and wait for it |
| F-27 Neighbourhoods | Arise by nearness, keep in step by rule, patch only what differs; always some far connections (§1.0f; owner, 2026-12-26) | Everybody sending to everybody: ends at some 65 validators. Assigned groups: interfere with the network. Only near ones: islands |
| F-28 One tree, many branches | Everybody signs off branches as it goes; the checkpoint is the picture of them (§1.0g; owner, 2026-12-26) | All signing the same at the same moment. A root over everything for every piece (F-7) |
| F-29 Order | By closeness, which arises by itself, and never by arrival; nobody interferes with it (§1.0i; owner, 2026-12-26) | One agreed order of arrival for all: cannot be had fairly, costs messages and waiting, and slows the fastest |
| F-30 Flags and cheaters | Flags in a share of their own; ignore, slash, do not block; the state of the previews stands in the checkpoint (§1.0j; owner, 2026-12-26) | Shutting somebody out of the network: somebody has to decide and enforce it, alike everywhere |
| F-31 Ball of vines | Trust as something that tightens with every checkpoint, countable, never finished (§1.0k; owner, 2026-12-26) | A single moment that decides |
| F-32 The rules carry it | A breach of the rules is dealt with as such, and broken hardware is out until repaired (§1.0l; owner, 2026-12-26) | Treating every breach as a danger of its own with a protection of its own |
| F-33 Attention | A limited resource, spent by several factors and pruned by rule (§1.0n; owner, 2026-12-26) | The nearest alone: can be surrounded. The fastest alone: the fastest cheater would have all eyes. The aligned alone: whoever is wrong would only be confirmed |
| F-34 Harmony | A rule for every pair that would pull apart; everybody looks forward and signs where it is, and the picture grows with each; new rules only if they hold up nobody, cannot be won by abuse, and never decide what is true (§1.0o; owner, 2026-12-26) | Accepting a trilemma as given. Going over the past again |
| F-35 Weights | Found by running, official values in the state, kept up by governance epoch by epoch, within limits (§1.0n; owner, 2026-12-26) | Numbers guessed once and for all. Weights that only a new release can change |
| F-36 Calculating along | Meant literally for the branches one follows; the report of the hardware lets others go on at once and is not the only witness (§1.15; owner, 2026-12-26) | Believing a report alone: keys can be taken out of chips. Everybody repeating everything: nobody would gain by more machines |
| F-37 Bookmarks | Branches are looked at in sections, many at once, beside one's own work (§1.0c; owner, 2026-12-26) | Following a branch from its beginning or not at all: attention would never be enough |
| F-38 Crossing | One way for all that goes from lane to lane, with a lock and a checklist, across at the checkpoint (§1.5; owner, 2026-12-26; *home* in it meant the lane, owner, 2026-12-28). Changes the decision of 2026-12-25 that nothing waits for a checkpoint | Using what somebody else sent as soon as one names it: something false could be used in good faith before it is seen |
| F-39 Genesis | A document, released by anybody, holding at once (§1.0h; owner, 2026-12-26) | A founding phase, special rights for a time, rules for how founders are spread: not needed |
| F-40 | Withdrawn 2026-12-27. F-43 took its place | Counting signatures, of those drawn or of all: somebody would wait for a number |
| F-41 Epochs ground | Checkpoints weave quickly, one after the other; the epoch is the ground governance stands on: what it settles holds for a whole epoch (§1.8b; owner, 2026-12-27) | Numbers that may change at any checkpoint: two who calculate the same could have other rules |
| F-42 Sections | Those drawn for a strand take sections of it; every section is calculated by several of them, all together cover the strand (§1.8b; owner, 2026-12-26 and 27). First value 12 (`models/sections.py`) | Every drawn one calculates the whole piece (the model's, 2026-12-26): the same work more than 40 times, and more machines would bring little |
| F-43 Candidate line | The first on a verifiable path establishes the checkpoint; a line before it says who is the fastest, the others trail and watch it like hawks; confirmations add up by themselves; head to head is picked at random; whoever competes knowingly is slashed (§1.8c; owner, 2026-12-27) | Counting signatures: somebody waits for a number. A drawn turn: the fastest waits for a slower one. No line: at the checkpoint several compete |
| F-44 Governance | Votes are objects on the same path; 80% for now; holds from an epoch on (§1.8d; owner, 2026-12-27) | Two thirds (2026-12-25). A way of its own beside the path |
| F-45 The trail; beacons, baggage and the gap | All who come to the line on the true path fall in behind the fastest and say so, one list for everybody (§1.8c). The fastest carries baggage that never slows it; dropped baggage stays in the picture; the gap has a margin at both ends, and breaking it costs stake (§1.0p; owner, 2026-12-28) | Trusting the fastest blindly. Slowing it down so that others can check. Forgetting who dropped out |
| F-46 Coming in side by side | Each brings the strands it has checked on its way; they are laid together on the rails of the checkpoint, in any order (§1.8e; owner, 2026-12-28) | Coming in one after the other. Going over everything again at the checkpoint |
| F-47 What is valid stands | A valid payment made on a lane has been sent; it counts as it is, also when whoever entered it was not heard by all for a while (§1.8f; owner, 2026-12-28, in answer to R-174) | Making it anew on the path that got further, with another fee (the model's, built the same day): that is the longest chain of Bitcoin again. Going by how many have followed one of the two |
| F-48 Home and lane | A lane is an environment that governance has approved, a home a validator's own copy of it. The lane locks, and no home does. What is shared with nobody was never transmitted; the user sees with whom it is shared (§1.4; owner, 2026-12-28) | "That home speaks for it" and "one exception: a home that moved" (both the model's): thought from the home instead of from the lane |
| F-49 One true path | There is no network split. One row of checkpoints, each by the fastest on the true path; whoever was not there comes in, never those who were. Who is in is settled checkpoint by checkpoint: within the margin and the rules everybody may show itself again; whoever breaks them is out for this one and can be in again with the next (§1.8f; owner, 2026-12-28) | Two rows of checkpoints that are laid together later, with a choice between them by length or by followers. Coming back into the checkpoint one was dropped from. An account that owes what its owner spent twice. All three were the model's |
| F-50 An object is locked in a lane | Its user unlocks it by signing and gossips that to the lane; it moves there, and it can switch lanes. No validator holds, locks or controls it. How everything enters is one rule for payments, calls and all other objects (§1.4, §1.4a; owner, 2026-12-28) | One validator for each account and object, its *home* (the model's, 2026-09-05 and 2026-12-23). That is payment control: such a validator can refuse, hold back or put first, and if it is silent its accounts stand still |
| F-51 Calls in side lanes | A call takes its objects into an execution lane and brings them back with the checkpoint, like a loan and private work (§1.5; owner, 2026-12-28) | Running at the contract's home, with objects lent from partition to partition, one checkpoint for each step (the model's) |
| F-52 The limbo lane | The validators hold the objects of a lane that is taken off, for governance, until their users sign them into an approved one (§1.7b; owner, 2026-12-28) | Leaving them locked where they were (the model's first reading): nobody would be left who can validate anything there |
| F-53 Time and chance come along | There is one time, the one the checkpoint names. Each beacon shows its home's clock, and that its part of the next random value is ready; so both are seen and hardened on the way (§1.8, §1.7a; owner, 2026-12-29) | Settling at the end, between nodes, which time is right. A random value from the picture alone: whoever establishes the checkpoint sees that last |

### 9.1 The eleven open questions, answered 2026-12-23

| | Question | Answer |
|---|---|---|
| O-1 | Delay and favouritism | Every home of the lane has what was signed, and any of them enters it; the order comes from the strands and a random value (§1.4a; 2026-12-28). Before: encrypted to one enclave, and holding back costs the partition |
| O-2 | One owner stops a small platform | Silent checkers are not drawn; the next in the lane takes up what a silent one was given (§1.7, §1.4a) |
| O-3 | Lending and moving | Side lanes: all that a call needs goes into its execution lane at once and comes back with the checkpoint (§1.5; 2026-12-28). A new strand key needs statements from half the group (§1.8) |
| O-4 | Catching up, old transactions | From checkpoints; each node chooses what it keeps, the network keeps all (§1.8) |
| O-5 | How things travel | Reed-Solomon parts (§2.7) |
| O-6 | Splitting the state | 64 keepers per part, only if needed (§2.2) |
| O-7 | Subnets | Own networks that follow each other's checkpoints (§7) |
| O-8 | Copied enclaves | Stopped by the checkers as well (§1.7). ☐ Try on real machines |
| O-9 | Keys of private objects | One for each object, split among 16 enclaves on two platforms (§6.3) |
| O-10 | Governance | §7, decided anew with the owner on 2026-12-25 |
| O-11 | Quantum computers | Confirmations of checkpoints signed twice (§1.8). Vendors' signatures stay outside our control |
| O-12 | Keys of the log out of memory | ☐ Open, found later (§4.2) |
| O-13 | Private balances that are safe against quantum computers | ☐ Open, found later (§6.3) |
| O-14 | Does every home have to look at every user's signature, if one lane is to carry more than one machine can check? | **It stands as it is: every home does** (§1.4a, U3). ☐ Whether that is to stay is for the owner, once more room is needed; three ways, and the model's proposal, in §2.0. Found by measuring, 2026-12-29 |

### 9.2 Where this review overruled an earlier decision without saying so
Found 2026-12-23. All of them have been weighed against the earlier text and settled since.

| | Earlier | Here | Before |
|---|---|---|---|
| Store on disk | Own log (`CHANGELOG` Milestone 6) | `redb` | ☑ Settled: own log (§4.2) |
| State tree | Keep both trees and choose by workload; the sorted one is best for one large batch (`CHANGELOG`, `aevor-storage` review) | One new tree (§4.1) | ☑ Settled: measured, the new tree is faster than both |
| `aevor-security` | 11 of 12 modules "genuine, needed", to be connected; only `slashing` goes (`CHANGELOG`, `aevor-security` review) | Remove all (§7) | ☑ Settled: the code goes, four protections it only named are kept as R-128 |
| Privacy | Five levels per object and per transaction, mixed; hybrid contracts (`WHITEPAPER` §5, guides 02.06, 02.06b) | Changed what three levels mean, left out mixing and prices, and put it last (§6) | ☑ Settled: levels and mixing restored; the owner left the additions marked + to the model, all are taken (§6) |
| `aevor-consensus` | Votes, finality, checkpoints and selection to be connected (`CHANGELOG`, `aevor-consensus` review) | Keep only the slashing rules (§7) | ☑ Settled: the code goes, four rules are carried over (R-74) |

**Numbers chosen here** are starting values, set at genesis and changed only by a checkpoint: 65,536 partitions (fixed), 64 places, 1 minute, 30 days, 10 validators, 5%, 90/10, four years; later 10 seconds and three checkpoints until a validator counts as absent, 20 seconds for a loan. They are to be
found by running and kept up by governance, not defended (§1.0n; owner, 2026-12-26).

**What is not shown yet:** the rules passed small models and tests with the real code in many random orders of arrival, inside one program. That is not a proof, and not a network of separate machines. An outside expert should read §1.5 to §1.8 before mainnet.
