# 35 — The algorithms

> What the rules of [`29`](29_CANONICAL_DESIGN_RECORD.md) come to when they are carried out, step by step. Written on 2026-12-28 at the owner's word: *"the algorithms based around all of our rules, because all of our rules shape the algorithms … and those going into the weights … those we will use in software TEE for testnet, and those in real live environments for devnet and mainnet. So capture all, in full, without omission."* (Shortened, spelling put right.)
>
> **It adds no rule.** Where it differs from `29`, `29` wins and this is put right.

**How to read it**

| Mark | Means |
|---|---|
| ☑ ◌ ☐ | In the program · in part · design only. `R-…` is the item in the [CHECKLIST](CHECKLIST.md) |
| **[M]** | The rule leaves open *how*. This is the model's working out: a first form, to be tried in a model and with the baselines before anybody builds on it |
| W1 to W40 | A number. What it is, whose it is and how it is found: Part 9 |
| *Testnet / hardware* | Named only where something differs. All of it together: Part 10 |

**Three words, each with one meaning** (`29` §1.4): a **lane** is an environment that governance has approved; objects are locked in it. A **home** is a validator's own copy of it; a user has none. A **strand** is what a home has done, piece after piece, each signed and naming the one before.

*Place* means the exact spot in a strand: which home, which piece, which step in it, and which checkpoint that piece names. A *fingerprint* is the hash of what that home has changed up to that place.

**The parts:** [0 All at once](#0-all-at-once) · [1 At home](#1-at-home-taking-in-and-calculating) A1–A5 · [2 In the lane](#2-in-the-lane-sharing-and-calculating-along) A6–A10 · [3 The state of the previews](#3-the-state-of-the-previews-the-rails) A11–A16 · [4 The line and the checkpoint](#4-the-candidate-line-and-the-checkpoint) A17–A25 · [5 The path of an object](#5-the-path-of-an-object) A26–A29 · [6 Validators, rules and chance](#6-validators-rules-and-chance) A30–A35 · [7 Money and storing](#7-money-and-storing) A36–A39 · [7a What stands on the path](#7a-what-stands-on-the-path) A41–A51 · [8 How a weight is found](#8-how-a-weight-is-found-and-kept-up) A40 · [9 All weights](#9-all-weights) · [10 Testnet, devnet and mainnet](#10-testnet-devnet-and-mainnet) · [11 Which rule shapes what](#11-which-rule-shapes-what)

---

## 0. All at once

**Everything below goes on at the same time, in every validator, and between all of them.** Nothing here is a step that waits for the step before it. That is the parallel in the parallel (`29` §1.8e): all validators work side by side, and within each of them its own strand, the strands of others, the previews and the signing go on side by side too.

```
 time ───────────────────────────────────────────────────────────────────────────►

 own strand      ████ piece ███ piece ███ piece ███ piece ███ piece ███ piece ███     A1–A5    never waits for anything
 beacons            •    •    •    •    •    •    •    •    •    •    •    •          A11      here I was, with this state
 strands of      ▒▒ splice ▒▒ splice ▒▒ splice ▒▒                                     A7–A10   as many side by side as there is room
   others          ▒▒ splice ▒▒ splice ▒▒ splice ▒▒
 previews        ···compare···compare···compare···compare···compare···compare···      A12–A16  whom, how much, whom to let go, flags
 the line                                    ┆line┆        ■ checkpoint               A17–A20  the fastest crosses, the others fall in
 coming in                                                 ╞══▶ all at once           A21–A24  lay strands on the rails, go on
 signing            s   s    s   s    s    s   s   s     s   s    s   s               A4 A11 A21  beside all of it
```

**What each hands to the others**

| From | Goes | To | What for |
|---|---|---|---|
| A1 what enters | what a user has signed | every home of the lane; there A4, A31 | so that the lane has it, and not one validator alone |
| A4 making a piece | the piece | A6, A7 | to be shared, checked, calculated along |
| A11 a beacon | place and fingerprint | A12, A13 | to be compared, and as the joint at which a splice begins or ends |
| A14 attention, A10 the draw | whom, and which splice | A8 | to be calculated beside one's own work |
| A8 a calculated splice | *the same* or *something else* | A9 | to be signed as *by me*, or to raise the alarm |
| A9 what is known of a strand | *by me, by others, report only, false* | A20, A21 | a checkpoint takes in only what somebody honest has calculated |
| A12 a difference | the splice before it | A8, then A15, A23, A34 | first look, then warn, then drop, and slash on proof |
| A13 the picture | who is where, with which state | A18, A19, A20 | the trail, the watch on the candidate, what the checkpoint keeps |
| A20 the checkpoint | rails: strands, joints, root | A21, A49 | everybody lays its own strands on them; the one order for what many use |
| A21 coming in | *I have come in; these I calculated myself* | A23, A24, A25, A29 | who was there, what may happen only once, the time, how much has followed |
| A22 weaving in | what was on its way arrives; side lanes give back what they had | A26, A27, A50, A51 | it is locked in its lane, in its next version |
| A25, A5 | time and price of that checkpoint | A4, A8 | the same for whoever makes the piece and whoever calculates it along |

**How they act on each other: the fastest, the others and the baggage**

| Meet | What each does | What does not happen |
|---|---|---|
| **The fastest and those behind it** | The fastest works on, sets beacons (A11) and crosses the line first (A18). Those behind hold every beacon against their own state when they get there (A12). They are its baggage: it is acknowledged, and it weighs nothing | The fastest waits for nobody. Nobody follows it blindly |
| **Two at the same place** | Compare one fingerprint. The same: each is confirmed to the other at once, and both earn attention (A14) | Nobody sends the state, nobody asks for permission |
| **One behind and one slower still** | The slower keeps its place within the margin (A16). What it has calculated already is laid beside that of all others when it comes in (A21) | Nobody waits for it, and nothing it did is lost |
| **A true one and a cheat** | The splice before the difference is calculated (A8). It is false: ignored at once, a flag with the proof goes out (A15), out for this checkpoint (A23), slashed on proof (A34). Its false beacon stays in the picture | No vote, no waiting, and the cheat is not blocked from the network |
| **Somebody who dropped out** | Is let go from the attention (A14). Its last beacon stays in the picture, what it shared stays in the lane (A6). It shows itself again and is in, or in again with the next checkpoint (A23) | The network does not slow down and does not change because of it |
| **A newcomer** | Is in with the checkpoint that takes it in (A30). It begins with little attention and earns more place by place (A14). The share drawn by lot finds it anyway | It is not trusted, and not suspected either |
| **All who come to the line** | Say on which state they are and whom they find there (A18). One list, the same for everybody | It is no queue: they come in at the checkpoint side by side (A21) |

---

## 1. At home: taking in and calculating

### A1 How everything enters: the gossip rule
*Rules:* D7, D14, D19, D44, U1 to U5, L1, X2, §1.3a, §1.4, §1.4a, §1.5, §1.12, §2.0, F-50. *Who, when:* every home of the lane, as things arrive. *State:* ☑ since 2026-12-29 (R-184; `node/src/engine/taking_up.rs`, `waiting.rs`), ☐ step 8, ☐ a trial run that fills in what is touched (R-104).

A payment, a call, a thing that changes hands, stake, a vote: each is an object that somebody unlocks by signing. All enter in the same way. Whoever signs need not be a validator or run a node.

1. **Signed by its user:** the network · the lane · the object and its version · what is to happen · what may be touched, objects or a whole contract, and apart from these what is only looked at (☐ a trial run fills that in, R-104) · the most it may cost · until when (W40, if its user says nothing). Its fingerprint is its name.
2. **It reaches a home** of the lane in which the object is locked, from its user or from another home. If I have that name already, nothing more happens.
3. **Does it hold?** It names this network, and it is not larger than W26. The signature holds: Ed25519, ML-DSA-65, or both. It is checked **once in each home,** by the accepted code, when it comes in; what comes from anywhere else is checked again. Many are checked side by side, on all cores, and nothing else waits for that. (This is most of what a node has to do for a payment, and whether every home has to look at every one is O-14: `29` §2.0.) The object lies in this lane, in this version. Its time is not over. What it sends and the highest fee it signed for are there. If one of these fails, it is refused with the reason and not passed on.
4. **One version, one use.** Have I another signature for this version? *No:* it is taken up. *Yes:* I take up no second one, keep both, and pass on both. **[M]** The first one no longer stands in the way once it has shown in no strand and its time has been over for three margins (W23).
5. **I pass it on in the lane, before anything else** (A35).
6. **Who enters it?** The home that has it from its user, with its next piece (A4). Every other one: if it shows in no strand within the margin (W23), the next one that is ready does (A31).
7. What waits is on a list: for each object by version, and if there is more than fits, the highest signed price first. A full list lets go of whoever pays least.
8. ☐ Something above *Public* is refused until its mechanism is built (A28).

**What comes of it:** nobody can hold back, refuse or freeze what belongs to somebody else, because every home of the lane has it and any of them can enter it. No money is spent twice and no call runs twice, because each uses up a version. If it is shared with nobody, its user sees that (A29) and gives the same signature to another home; it still counts only once.

*Beside it:* nothing waits for this. Strands are made from what is on the list.

### A2 The order, and what runs side by side
*Rules:* D7, D45, L9, §1.3a (Micro-DAG, execution lane), §1.11, F-1. *Who, when:* the home, before a piece runs; everybody, before calls run in the one order (A49). *State:* ☑ (☐ staking and deployments one after the other).

1. The order is the one on the waiting list (A1, 7); for what a checkpoint has woven in, the one order (A49). It is fixed before anything runs.
2. Go through the transactions in that order. Each gets the **earliest wave** in which everything it touches is free: after every earlier one that changes what it reads, and after every earlier one that reads or changes what it changes. A whole contract counts as its whole partition. A payment depends only on its sender.
3. All of one wave run at once, on all cores. Then the next wave. What hangs together by the objects it touches is one **execution lane**; execution lanes that touch nothing in common never wait for each other.
4. The result is the same as running them one after the other. So nothing is guessed, and nothing is ever taken back.

### A3 Running a program
*Rules:* D9, X2, L4, M3, E7, §1.11, §1.14, F-18. *Who, when:* the home, for each call in a wave. *State:* ☑, ☐ gas measured and stated (R-165), ☐ step 7.

1. The program reads and changes through a gate that lets through only what was declared and is in its execution lane. Anything else ends it as *failed*.
2. The gate notes the version of every object it took, found or not. So everybody can see that the enclave was given the true state.
3. What it changes stays in its own buffer until it ends well. Height, time and price are those of the checkpoint the piece names, never those of a clock or of the node.
4. Every call of another contract is written down as it happens. The hash of that graph (Execution DAG) is signed with the result: the same result by another way is not the same piece.
5. It ends well: the buffer counts. It fails or runs out of gas: nothing of it is stored, its number is used, and it pays for the work.
6. ☐ The enclave counts the gas (W27), for calculating and for keeping apart, and the piece states both.
7. ☐ **What a program can ask of the TEE:** in which approved environment it runs (`TeeAttest`), answered from the state, so everybody gets the same answer; and `TeeEnter`, `TeeExit` around the part that may touch objects above *Public* (A43). Refused until each does what it says.

*Three words, used strictly:* **refused** never ran and costs nothing · **failed** ran, stored nothing and pays its gas · **stays** is not taken back.

### A4 Making a piece of the strand
*Rules:* L2 to L7, D6, D9, D14, D41, U5, U7, §1.0b, §1.2, §1.3a, §1.6, §2.5, F-2, F-21. *Who, when:* each home, whenever there is work. *State:* ☑, ☐ signing on a path of its own (R-148).

1. Head: my number (the last one plus one) · the digest of my last piece · the checkpoint I build on, by height and block · **its** time · my strand key · **what I have taken in of every other strand.**
2. Take from the list what fits (W26). Run it (A2, A3) on trial, on top of what I have taken in since that checkpoint, my own strand and those of others.
3. Write down **changes, never totals:** what was unlocked and by which signature, balances, versions, objects, stake, what goes to other lanes, what is asked of the network (joining, votes, reports).
4. The enclave signs it: evidence that this code ran on this state with this result, bound to producer, number and network. **It signs each number once.** Started again it has another key, and that key counts only once a checkpoint has taken it in (A24).
5. Send it (A6) and go straight on with the next one. No number of open pieces stops a home.

*Beside it:* ☐ writing to disk and signing off others run on their own path and hold up no piece. *Testnet / hardware:* the most important difference of all, Part 10, 1 to 3.

### A5 The one global price
*Rules:* D35, M1, M2, §5.1, F-10. *Who, when:* everybody alike, with each checkpoint. *State:* ☑ steps 1 to 4, ☐ 5 (R-165).

1. *Fee = gas × price.* There is one price for the whole network and none of a lane.
2. With each checkpoint: add up the gas of all pieces woven in since the price moved last.
3. For **each whole second of the chain's time** that has passed, however many checkpoints came in it:
   `price = price × (1 + step × (used − target) / target)`, with *used* per second and never more than the room, *target* half of the room, and never below the lowest price (all of them W21).
4. A piece goes by the price as it stood at the checkpoint it names, and so does everybody who calculates it along.
5. ☐ **The room grows with the network.** *Calculating:* the room of one validator × those present ÷ what calculating along takes of it. *Keeping:* the room of one node, since every node keeps everything. Whichever is fuller moves the price.

*Subnets* by their own rules: by demand, flat, or none.

---

## 2. In the lane: sharing and calculating along

### A6 Sharing: transmitted and locked
*Rules:* D40, D41, C15, V6, L8, §1.4, §2.7, F-47, F-48. *Who, when:* a home with every piece it makes; everybody who has one passes it on. *State:* ☑ (all to all), ☐ parts and neighbours (R-151, P-17).

1. The home sends its piece to all in the lane. ☐ A large one is cut into parts of which any third is enough; each receiver passes its part on (A35).
2. Whoever has it and has calculated it says so, signed (A9), and says it again when its maker sends it again: one lost word must not leave it *not transmitted* for ever. Others keep W16 pieces of each strand until a checkpoint covers them, and fetch the rest when they get there; the home itself keeps all.
3. **From that moment the lane locks it, and no home does.** Whatever was unlocked lies locked again in its next version, held by everybody in the lane. If the home that entered it vanishes, nothing is missing.
4. **Shared with nobody is not transmitted,** and no checkpoint names it. Its user sees that and gives the same signature to another home (A1). It holds up nothing else.
5. The sender sees: *not transmitted yet*, or shared, with whom, and how many have it (A29).

### A7 Checking a piece by itself
*Rules:* D1, D2, D10, D11, L1, L3, L4, L5, U1, U4, R5, §1.1, §1.3, §1.7, §3.1 to §3.3, §3.6, E1 to E8, F-3, O-8. *Who, when:* everybody, for every piece, many side by side. *State:* ☑, real hardware never tried (P-1).

1. Signed by its validator and by its enclave, for this network, this number, after this last piece.
2. What it says it changed is what its evidence binds.
3. The evidence is genuine: from the maker's root key, which the network has fixed, down to this report. It never brings that root along. The code is approved, the security version is not too low, and there is no debug mode.
4. It is the platform its validator registered, in the environment the state names behind that enclave key.
5. It changes only what somebody has unlocked by signing, in the lane in which it is locked, in the version that stands, and what was in the execution lane of a call it ran. It makes no money. Its fees are the ones that gas and price give.
6. A second piece of the same enclave for the same number: both go on the chain as proof (A34).
7. Whoever has the same environment as the maker signs in its enclave what it found: a verdict, as information for those who do not know that platform. **No number of verdicts is a condition for anything.**

*It costs* a few signatures, however much the piece did. That it is *right* only step 3 and A8 say, never how many have confirmed it.

### A8 Calculating a splice
*Rules:* D30, D31, V3, V4, V7, D34, §1.0c, §1.17 step 1, F-36, F-42. *Who, when:* whoever follows, beside its own work, one splice for each free core. *State:* ☑ with whole pieces (one piece = one splice), ☐ joints within a piece (R-167).

A splice lies between two joints. A joint is a beacon (A11) or the end of a piece.

1. **The state at its beginning:** that of the checkpoint the piece names, with what it names of its own strand and of others since, as they say it. What happened elsewhere meanwhile does not matter.
2. Its fingerprint is that of the first joint. If not, something is missing here, or the splice *before* is false. Both are for whoever calculates that one.
3. Price, time, lanes and accepted enclaves are those of the checkpoint the piece names.
4. Run what lies between, in the same order with the same code (A2, A3).
5. Compare everything: changes, fees, results, events, what was sent, the graph of calls, and the fingerprint at the second joint.
6. The same: *calculated by me* (A9). Something else: A9, the last two rows. Could not be calculated here (no bookmark, no TEE): that says **nothing** about the piece.

**No splice waits for another.** Each begins with the state its joint claims. Whether that claim is right is told by whoever has the splice before. If every splice has been calculated by somebody honest, the whole is right.

*A bookmark that is not here* is asked for, with what leads to it. The last beacon of whoever dropped out stays as long as it is away, so that what it brings can be calculated from there ☑ (R-182; W29). For all others a node keeps bookmarks of 64 checkpoints.
*What still goes by somebody's word:* a place further than W29 from every bookmark, and, after a restart, one older than the newest checkpoint the node had then. There it takes a piece in once one other says it has calculated it, says *by others*, and confirms nothing of it itself ☐ (R-182).

### A9 What a node knows of a strand
*Rules:* V1, V2, V5, V6, V9, V10, D13, D16, §1.17, §1.18. *Who, when:* each for itself, for every strand. *State:* ☑, ☐ slashing for a false result (R-147, 5).

| It knows it as | How | What it does |
|---|---|---|
| **Calculated by me** | A8 gave the same | Says so, signed: from this joint to that one. Only this is its own confirmation |
| **Calculated by others** | Somebody besides the maker has said so | Takes it in and says *by others*, never *by me* |
| **Report only** | The evidence holds, nobody has calculated it yet | Shows it as proven. It goes into a checkpoint once somebody has |
| **False** | Its own calculation gives something else, or the evidence does not hold | Never takes it in, **whoever confirms it, however many.** Goes on along its own path |

*Something else came out. Whose fault is it?*
1. Those who calculate it have the same among themselves and only the maker has something else: a cheat, or its machine is broken. Drop (A23), flag (A15), slash (A34).
2. The results divide **by version or by platform,** and others besides the maker have what it has: a fault in the code. The strand is held back, a flag goes out, governance looks at it. **Nobody is slashed.**
3. What users signed in a false piece is still true and its version is not used yet: any other home of the lane takes it up (A31).

### A10 Who calculates which splice
*Rules:* D8, V7, V8, F-36, F-37, F-42, O-2, §1.7, §1.8b, §1.0c. *Who, when:* everybody, anew from checkpoint to checkpoint. *State:* ☐ R-167. Today everybody calculates everything.

**Drawn, as a duty.** For each strand and each stretch between two checkpoints:
1. Draw up to W4 from **all** validators on the list, by stake, whatever their TEE, without the home itself (A33). With fewer than 13 validators: all others.
2. **[M]** For each splice, each of those drawn gets a number from the random value, the home and the splice. The W5 lowest take it. So each splice has twelve, each of those drawn has about every fifth splice, nobody has them all, and nobody knows long beforehand whom it would have to win over.
3. Whoever does not answer within the usual time (A17) is passed: the next lowest takes its place. Nobody waits for it.
4. ☐ **Silence does not pay:** whoever has left out too much of what it was drawn for (W39) is not drawn again until it has answered a trial, and gets no share of the fees (A36) meanwhile. Slow is not silent.
5. ☐ **On another platform:** W24 of the pieces, drawn only after they are signed, are calculated once more in the enclave of another maker's chip. Something else comes out: that is proof (A34), and if it is the chip, the platform can be taken off at once (A32).

**Chosen, beyond that,** with the room that is left (A14).

**Which first? [M]** Each core that is free takes the next in this order:
1. the splice before a difference that somebody has seen (A12);
2. one that I build on: what somebody passes on to *my* strand, or brings to my lane with the next checkpoint (A26);
3. my duty, the oldest first;
4. of those I watch: one that nobody has calculated yet, then the one with the fewest;
5. whatever I like. Everybody may look at anything.

Own work always goes before all five.

---

## 3. The state of the previews: the rails

> **The dilemma** (owner, 2026-12-28): the resources for previews are limited. Everybody should be seen by as many as possible, and each can look only at as much as it has room for beside its own work. A10, A14 and A16 are what settles it: splices instead of whole branches, a budget with rules for pruning, a share by lot, and a margin.

### A11 Setting a beacon
*Rules:* D15, D31, D38, D47, P1, P2, P4, P6, P12, T3, §1.0c, §1.0p, F-23, F-37, F-45, F-53. *Who, when:* each home, while it works. *State:* ☐ R-149, R-173.

1. At the end of every piece, and within a long one after every stretch of W3, note: **the place · what was taken in up to there · how far I am · the fingerprint of my branch · what the clock in my enclave shows (A25) · that my part of the next random value is ready (A33), and never the part itself.**
2. Sign it in the enclave with the strand key, *as a preview*: the words it signs are other ones than for a piece, so it can never be taken for one.
3. Send it to those who watch me (A14, A35). Only the newest counts: one that has not gone out yet is replaced by the next. If sending falls behind, own work does not.
4. Each beacon is at the same time a **joint** at which others can begin a splice (A8).
5. Keep my beacons until a checkpoint has woven that place in and all present have come past it.
6. For objects above *Public* the fingerprint is made with a key that only enclaves have. What leaves the enclave is *the same* or *not the same* (P5).

A beacon is no proof, no confirmation and no promise. If none come, everything goes on as without them.

*Testnet / hardware:* step 6 hides something only on hardware.

### A12 Comparing previews: everybody checks as they come
*Rules:* D15, D31, P2, P3, P6, P8, §1.0c, §1.0f, F-23. *Who, when:* each, with every beacon that arrives and at every place it gets to itself. *State:* ☐ R-149.

A beacon of *v* arrives:
1. From a registered validator, signed by its accepted enclave, within its share, newer than the last one of it. Otherwise it is dropped.
2. Which case is it?

| | Then |
|---|---|
| **I was at that place and had taken in the same** | Compare two fingerprints. *The same:* both are confirmed to each other, and it earns attention (A14). *Not the same:* step 3 |
| **I am not there yet** | It waits in my picture. When I get there, I hold my own state against it, however long ago it was set |
| **I had taken in something else** | Nothing to compare. **Being behind is not being false.** What is missing is found branch by branch and fetched (A35) |
| **I do not follow that home** | Only its newest beacon stays in my picture (A13) |

3. **A difference is the alarm, not the judgement.** The splice between the last joint at which we were the same and this one goes before all other looking (A10). My own calculation tells which of us is wrong. It costs nobody anything until there is proof.
4. It was false: ignore it from now on, send a flag (A15), out for this checkpoint (A23). If a piece then says the same as the false beacon, the piece is the proof; if it says something else for the same place, the two together are (A34).

### A13 The picture, and laying pictures together
*Rules:* D22, D25, D28, P7, P9, P10, P11, C12, §1.0g, §1.0j, §1.0k, §1.0o. *Who, when:* each has its own, all the time. *State:* ☐ R-149, R-154, R-152, R-156; ☑ who has calculated which whole piece.

1. **What is in it:** for each validator the newest place it has shown, with its fingerprint; for each strand which splices who has calculated; the flags, with their proofs.
2. **As rows of bits [M]:** each splice since the last checkpoint is one bit. *Mine* is one row, *by others* another; they are never mixed.
3. **Laying two pictures together:** for each place all fingerprints, and for each fingerprint all who have it. That is a union. It gives the same in whatever order pictures come, however they are grouped, and if one is heard twice. The same validator counts once.
4. **One place with two fingerprints** is the alarm (A12, 3).
5. **At a checkpoint the picture is locked in** (A20): where everybody was, with which state, and the flags. Whoever is behind has rails to go by: at each place it can hold its own state against the one that is locked in.
6. Everybody signs off branches from where it is: *I have checked this branch up to this place, and this is its root.* Where few watch, more are drawn. ☐
7. **How tight something is:** how many have woven over it, and how often. It is shown to the user (A29) and only ever grows. There is no moment at which it is declared finished.

### A14 Attention: whom to look at, whom to let go
*Rules:* D27, D29, F2, §1.0n, §1.0i. *Who, when:* each for itself, again and again (every ripple). *State:* ☐ R-157. ☑ tried in a model.

**The room.** What is left of my cores after my own work, after what is needed to come in (A21), and after my duty (A10). It is measured, not set. To watch somebody costs the splices of it that I calculate.

**Whom to let go, at once** (pruning): whoever has something else and cannot prove it · whoever has shown no progress for long · whoever is beyond the margin, ahead or behind (A16) · whoever has a flag against it that holds.

**Whom to take in, and how much. [M]** For everybody else:

| Factor | How it is known | Counts |
|---|---|---|
| **Aligned** | places at which we were the same ÷ (all we have compared + W9). A newcomer begins with nothing and earns it place by place | W6a |
| **At my pace** | the smaller of *its pace ÷ mine* and *mine ÷ its*. Pace is what has been **proven** in a second of the chain's time, never what somebody claims | W6b |
| **Height, status** | comparable and present, or not at all | yes or no |
| **Near** | how soon I hear it, measured | only between those who are otherwise alike |

1. **First a share by lot** (W7): drawn from all, whatever the factors say. There the very fast, the slow, the far and the new have their turn.
2. Then by *aligned* and *pace* together, in steps of a tenth; within one step the nearer first.
3. Nobody gets more than its part (W8), however good it is.
4. Nobody has a place for good: one place at a time goes to the next in the order (W10).

**Tried** (`models/attention.py`: 40 networks of 100, room for 8; the duty of A10 left out, so this is attention alone). Steps until an honest one looks at whoever begins to be false, and until somebody new who is surrounded by a fifth that belongs together sees anybody else:

| Chosen by | False: the fastest | Anybody | A newcomer | Surrounded | Most that one gets |
|---|---|---|---|---|---|
| the fastest | 1, worst: **never** | **never** | **never** | 1 | 12.5% |
| the nearest | 1 | 1 | 1 | **never** | 2.0% |
| the factors, none by lot | 1, worst: **never** | 1, worst 7 | 6, worst 8 | **never** | 2.3% |
| + 5% by lot | 1, worst 11 | 1, worst 2 | 3, worst 11 | 3, worst 12 | 2.4% |
| **+ 10% by lot** | 1, worst 4 | 1, worst 1 | 2, worst 4 | 1, worst 10 | 2.3% |
| + 20% by lot | 1, worst 1 | 1, worst 1 | 1, worst 4 | 1, worst 5 | 2.3% |

So the share by lot is what closes the holes, as `29` §1.0n says: it may never fall away. *Not said:* anything about time on real machines.

**Why no weight here can do harm:** whom I look at is no input of any calculation. A bad weight makes the network see less well, never wrong.

### A15 Flags
*Rules:* D24, F3, F4, §1.0j. *Who, when:* whoever has seen something. *State:* ☐ R-154.

1. A flag says who, at which place, what was seen, and where the proof is. It is small, always of one size, and signed in the enclave.
2. It goes **before everything else,** in a share of its own. So no flood can cover it.
3. One from each sender for each matter; the same again is dropped.
4. Whoever gets one looks for itself: the splice in question goes to the front (A10). If it holds, it passes the flag on.
5. It does not hold: nothing happens to the one it is about, and I listen less to whoever sent it. It fills only its own share.
6. A flag without proof costs nobody anything. Flags with their proofs are kept in the checkpoint (A20).
7. **A cheat is ignored, not blocked.** If its work is true later on, that counts from the next checkpoint on (A23).

### A16 The gap, the margin and the baggage
*Rules:* D12, D38, P12, P13, F5, §1.0p, F-45. *Who, when:* each holds itself to it, and everybody can see it of everybody. *State:* ☐ R-173. Built is only *vanished* (A24).

1. **Behind [M]:** the time of the newest checkpoint less that of the last one at which it came in. **Ahead [M]:** what its home has done since the newest checkpoint, in the time those drawn for it need to calculate it along. Both are read from what is signed, so everybody gets the same.
2. **Within the margin** (W11 behind, W12 ahead) nothing happens to anybody. Slow is not absent and is never punished.
3. **The fastest keeps the margin itself, without standing still:** it sets beacons all along the gap, and since it is ahead, it is the first at the line and brings the checkpoint about (A18, A20). With that the gap is closed. Whoever runs beyond the margin has done neither.
4. **Beyond it,** ahead or behind: it has broken the rules. Out for this checkpoint (A23), let go (A14), slashed on what is signed (A34). There is no exception for outages.
5. **Dropped baggage:** its last beacon and all splices anybody has calculated of it stay in the picture. What it shared stays in the lane.
6. Some always look beyond the margin (A14, 1). So nobody who runs far ahead is without eyes.
7. The margin says who keeps to the rules. It never says what is true, nor who the candidate is.

---

## 4. The candidate line and the checkpoint

### A17 Where the line lies
*Rules:* D36, C1, C2, §1.8, §1.8c. *Who, when:* each measures it all the time. *State:* ☑, ☐ measured between machines.

1. Measure how long the network needs to answer: from my own coming in until more than half have come in at that height or above. Smoothed as TCP does it: `usual = 7/8 usual + 1/8 new`, `varies = 3/4 varies + 1/4 |usual − new|`.
2. **The way** from the line to the checkpoint is one such answer: there and back, two ripples (W1). So everybody has heard of the candidate before it establishes anything.
3. **Patience,** after which somebody counts as silent: `2 × usual + 4 × varies` (W14).
4. An answer that did not come measures a silence and not the way: one silence counts once.
5. If nothing more is coming, whoever has something goes to the line. If nothing happens at all, a checkpoint notes every W13 who is there.

No fixed wait limits anybody. The first guess, until something has been measured, is one second.

### A18 Coming to the line: the trail
*Rules:* D36, C2, C4, C5, §1.8c, F-45. *Who, when:* each, as soon as it is ready for the next checkpoint. *State:* ☑, ☐ with the preview (R-149).

1. Ready is whoever has something for it: strands that somebody has calculated, a new enclave key, something under way that may happen only once, or the quiet time is over.
2. Declare, signed: *I have come to the line of height h, on this state* (root, block, checkpoint), *and I found these there: …* ☐ With it goes my newest beacon.
3. **Who is in the trail:** whoever is on the very same state. Whoever has another state is not on this path, however fast it is.
4. **The order:** whoever found fewer there stands before. Whoever found nobody is the fastest.
5. **Head to head:** those who found the same number came together. A value fixed 16 checkpoints before (W15), the height and their key give each a number; the lowest stands first. It never goes before 4.
6. Whoever finds somebody there falls in behind. It does not overtake and does not compete, goes on with its own strand, and watches (A19).

The trail is one list, the same for everybody who has heard of the same ones. It is no vote, no queue and no condition: the checkpoint is established whether all have come or not.

### A19 The candidate: watched like a hawk, dropped at any time
*Rules:* D16, D36, C2, C3, C6, §1.8c, §1.0. *Who, when:* everybody, from the line to the checkpoint. *State:* ☑, ☐ on previews; ☐ slashing whoever competes knowingly.

1. The candidate is the first in the trail who is not out for this checkpoint (A23).
2. Everybody goes on calculating its own path and holds the candidate's beacons and its checkpoint against it. That it is first says nothing about being right.
3. **False** (a place, a piece or a checkpoint of it does not match my own calculation): dropped at once, out for this checkpoint. All go on along their own path, and the next in the trail is the candidate. It is there already.
4. **Silent** for longer than *way + patience*: passed. The next has the same time after it, and so on.
5. If somebody establishes one all the same although its own signed preview shows that it knew of the candidate: ☐ slashed (A34). Whoever had not heard has broken nothing.
6. If the others are seen to go on, there **is** a checkpoint for this height that has only not come here yet. Then I ask for it instead of making one.

### A20 Establishing the checkpoint
*Rules:* D32, D36, V6, C1, C7, C8, P7, §1.8, §1.8c, §1.8e. *Who, when:* the candidate, one *way* after it crossed. *State:* ☑ whole pieces; ☐ joints (R-167), picture and flags (R-154).

What it writes down, sorted:
1. height · the state, block and checkpoint it stands on · who established it;
2. **the rails:** every piece it weaves in, ☐ with the places where its splices join and their fingerprints. Only strands that somebody besides their maker has calculated, none that is false for it. Its own only if they are shared (A6). What is left goes into the next one;
3. new enclave keys, with their evidence (A24);
4. who is there without a piece of its own;
5. those who came in at the checkpoint before, if they are more than half: with that the time (A25), and what may happen only once counts (A24);
6. ☐ the picture of the previews and the flags with their proofs (A13, A15);
7. ☐ its part of the next random value (A33).

Its enclave signs it, one for each height. **It is established with that,** by the first signature on it. Nobody confirms it first. It leads nobody: it is ahead because it is the first with the records.

### A21 Coming in, side by side
*Rules:* D28, D39, C11, C12, C13, V5, V9, §1.0b, §1.8e, F-46, O-11. *Who, when:* everybody else, as soon as it gets there, all at the same time. *State:* ☑ with whole pieces, ☐ with splices (R-176).

> Like poles along a track (owner). Everybody has taken hold of strands on its way and checked them. Coming in only draws them together.

1. **Take the rails:** which strands, where they join, with which fingerprints. ☐
2. **Lay my strands on them.** For each splice I have calculated, compare one fingerprint. The same: my bit is set. Not the same: that strand is held back and goes to A12; all others stand.
3. **What is missing** = rails *and not* (mine *or* by others). Take from others what they have calculated, and say *by others*. What nobody has: calculate it, all missing splices side by side (A8). Each begins at a joint, so none waits for another.
4. **Is it a checkpoint for me?** It stands on the state I know, everything in it holds, and none of its pieces is false for me. If one is, it is none for me, however many have come in there (A9).
5. **Weave it in** (A22) and compare the root.
6. **Go on at once** with my next piece on it. Whatever I still want to look at runs beside that.
7. **Sign what I stand for:** *I have come in at this one; these splices I have calculated myself;* and what my clock shows (A25). This is the only signature a checkpoint asks of me: for the state I come in with, never for each payment (`29` §1.0b). One for each height, on disk before it leaves. ☐ On a path of its own, so that a slow disk holds up no piece. ☐ About once in W32 with a quantum-safe signature besides. Anybody may put signatures together to save space (BLS), in any order and at any later time: a convenience for light clients, never a condition.
8. My own strands and my picture that are not in it go into the next one.

**Nobody is asked for its turn, and none has a position to wait for.** The order in the trail says who goes ahead, not who comes in when. In a model with 100 validators, 400 splices and 8 cores the last one is in after 7 steps if each has 90% already, and after 50 if it has nothing; one validator after the other would take 545 and 5,000 (`models/weaving_in.py`; steps, not time).

*What it costs:* laying strands together is next to nothing. What takes time are missing splices, and one signature to check for each message. That is why neighbours pass things on (A35) and branches are signed off (A13, 6) instead of everybody telling everybody everything.

### A22 Weaving in
*Rules:* L8, D20, D25, D32, D34, X3, C7, C8, U8, §1.0k, §1.3a, §1.5, F-31, F-38. *Who, when:* everybody, at each checkpoint it comes in at. *State:* ☑.

1. The order: A49. What belongs to one person comes out the same in any order; for what many may use, the one order counts.
2. Put in each piece's changes, accounts in 16 parts side by side.
3. **Whatever was on its way arrives now,** for everybody alike: what goes to another lane, what comes back from a side lane (A26 to A28, A50), what goes into the limbo lane or out of it (A51).
4. Enclave keys turn in two steps (A24). Reports of cheats are booked (A34).
5. The next height. Its time (A25), its price (A5), stake that has waited long enough, who is there (A24).
6. Work out the root over the whole state (A37), then the block. It names the root before it and so everything before it. One more turn of the vine lies over all that was.

What the established checkpoint has woven in counts. What it has not woven in is not on the path, or comes with the next one.

### A23 Who is in, and the one row
*Rules:* D17, D42, D43, C9, C14, C16, C18, C19, §1.8, §1.8f, F-47, F-49. *Who, when:* each, for each checkpoint. *State:* ☑ since 2026-12-29 (R-181; `node/src/network/lanes/row.rs`), ☐ the margin of the gap (R-173). Tried in a model first.

**Out for this checkpoint.** There is a list *out(h)*. It is empty when height *h* begins.
1. On it comes whoever is off the true path: a piece, beacon or checkpoint of it is false by my own calculation, or it has signed two for one number, or ☐ it has broken the margin.
2. Whoever is on it is not in the trail, is not the candidate, and no checkpoint of it for *h* is taken. It cannot come back during this checkpoint, with whatever it sends.
3. When the checkpoint is established, *out(h)* is over. Whoever comes to the next line on the true state is in again, with the stake it has left. After two pieces for one number only with a newly approved environment.
4. What it had shared before, and what is true, stands.

**Silent is something else.** Whoever is silent can show itself again at any time within the margin and the rules. It is noted as missing with every checkpoint without a sign of it. The note falls as soon as it is there again. After W11 it leaves the list (A24) and is in again with the next checkpoint by saying so.

**The one row.** Some may not hear the others for a while. Everybody goes on all the same. When they hear each other again, each finds the row by itself:

```
at = the last checkpoint that is settled here
repeat
    next = checkpoints that stand on `at`, that are true for me, and whose maker is not out
    none?                                              stop: this is the row
    one at which all on the list have come in?         take it
    more than half of the list (or exactly half, with
      the first on the list) have come in there,
      or further on along it?                          take it; if at several, where that is highest
    otherwise, as at the line:
        leave those that are more than W2 checkpoints behind the one that is furthest
        of the rest: head to head, the lowest number (A18, 5)
    at = the one taken
```

**Coming in from elsewhere:** if I am not on that row, I was not there for it. I come in **with the next checkpoint:**
1. **My strands go ahead.** I send what I have and what is not woven in there yet: my pieces, those of others I hold, and the bookmarks they stand on. The others calculate them from there (A8).
2. **Beside my own state** I calculate the row along from the last checkpoint that both have (A8, A21).
3. Meanwhile I go on with my own strand. I establish no checkpoint and do not come to the line: what I would establish is none.
4. **The next checkpoint of the row weaves my strands in, each as it is:** its place, its result, its fee, its time. Nothing is made anew. (For what many may use, calls come behind those that are woven in already, A49; what they showed before was a preview.) With that one I come in. Whoever has something sees it all the time and never sees it go away.
5. What I had established for myself is no checkpoint. It stays a bookmark.
6. I go on from there. I sign again from the height on that I have not signed yet, and until then I do not come to the line either.

If I have nothing that is missing there, I come in at once. If I hear none of the others any more, I go on by myself as before. ☐ *If the row leaves my strands out again and again,* although it hears me, more than half cheat together: what they can do with that, and what not, is in `29` §1.0a. No model has that yet (R-189). What two signatures for one version have brought about holds up nobody: A26, A49.

**Tried** (`models/one_row.py`): 2,000 random networks of 3 to 9 in which some do not hear the others for a while. *By this rule* there was one row again after 2 moments in the middle case and 26 at most (a message takes 1 to 3). In 1,323 of them more than half were there, and in none did they have to go over. Nothing that somebody had ever went away, and all that was shared was woven in at the end. Three who were there were taken off the list: silent for 80 moments, where 60 are allowed. *By length,* as the program did it until then, more than half had to go over to fewer in 83 networks, somebody was taken off who was there in 196, and something went away for a moment in 1,014. *By this rule, but coming in at once,* something went away in 977. Two lists side by side: never. Not modelled: cheats, so nothing about many who cheat together (R-189); two homes that write the same thing; the time a calculation takes.

### A24 What may happen only once
*Rules:* D13, C9, R3, S4, §1.0e, §1.6, §1.8 rules 2 to 8. *Who, when:* with the checkpoints. *State:* ☑, ☐ rule 6 (R-181).

Only one thing needs a number: a new list of those present. (Until 2026-12-28 this named two more. A partition that moves to another validator: there is none, A31. A new enclave key: it needs none since no piece waits for its checkers, `29` §1.8.) A new enclave key only has to happen in an order, step 6.

1. **Noted** in a checkpoint, with a mark that something of the kind is under way.
2. **It counts** once more than half of the list before (or exactly half, with the first on it) have come in at that checkpoint **and** at the next one that names them. While it is under way both lists have to agree, the old and the new.
3. Whoever has seen one followed like this helps no other row on which it did not happen, unless something later has been followed there.
4. **Vanished:** no sign for W11 → noted → off the list. ☐ Whether there was a sign, whoever establishes the checkpoint says today, as it has heard it; by design the pictures of all are laid together (A13; R-154, R-189). Nothing hangs on it: what it shared the lane holds, and what it had not shared its users give to others (A31).
5. **Back:** it has caught up and says so, signed; it is on the list with the next checkpoint.
6. **A new enclave key** takes two checkpoints: the first closes the old one and announces the new one, the second lets that begin after the last piece that is known. Nobody counts for it.
7. **More than half are gone at once:** the others go on. Only a new list waits. ☐ After 14 epochs of silence the silent no longer count, if a third of the list before signs that it has waited so long.

### A25 The chain's time
*Rules:* T1, T3, D47, C17, §1.8, §1.18, F-53. *Who, when:* with each checkpoint that names more than half. *State:* ☑, ☐ step 7 (R-149).

1. Every enclave has a clock of its own. It is told the chain's time once and then measures by itself. No clock from outside decides anything.
2. With coming in, each signs what its clock shows (A21, 7).
3. The checkpoint's time is **the latest that validators with more than a third of the whole stake have reached,** and never earlier than before. As long as no more than a third cheat together, one of them at least is honest. So the time can be late and never early. (More than a third can turn it ahead: `29` §1.0a ☐ step 7, R-189.)
4. Fewer than half have come in: the time stands still and catches up later. Stake is bound longer then, never shorter.
5. **A piece goes by the time of the checkpoint it names,** and never by one before that of its home's last piece.
6. Order is the number of the checkpoint and nothing else. Durations (loans, epochs, notice) go by this time.
7. **There is one time, and it goes along with the preview** (owner, 2026-12-29). ☐ Each beacon shows what its home's clock says (A11). Whoever compares beacons (A12) compares the clocks as well. **[M]** A reading before an earlier one of the same enclave, or before the time of the checkpoint it stands on, contradicts itself: a flag (A15). By step 3 everybody can say beforehand what the next checkpoint will name. The checkpoint decides, as before; without previews all goes on as in 1 to 6.

*Testnet / hardware:* on hardware the operator cannot turn the clock where the chip has one of its own. The rule of the third holds in both.

---

## 5. The path of an object

*It lies locked in a lane → its user unlocks it by signing → it is gossiped to that lane (A1) → a home that is ready calculates and enters it (A31, A4) → the lane has it, and it is locked again (A6) → everybody sees with whom it is shared (A29) → the checkpoint weaves it in (A22, A49) → it lies in the same lane, or in the one it switched to.* The same for everything (`29` §1.4). What follows is what differs from kind to kind.

### A26 A payment
*Rules:* D7, D32, D34, D40, D44, X3 to X8, U1 to U9, §1.4, §1.4a, §1.5, §1.17 step 2, F-38, F-47, F-50. *State:* ☑ since 2026-12-29 (R-184), ☐ seen in the preview (R-149). ☐ One test fails, of crossings while others are silent; its cause is not known yet.

Money is an object. It is locked in a lane, and its user moves it. No validator holds it.

1. **Unlocked:** the payer signs: from my money, in this version, so much to this address. That goes to the lane in which the money is locked (A1).
2. **Entered:** a home of that lane takes amount and fee from the payer and adds the amount for the payee, in its strand (A4). The version is used up.
3. **Locked again:** as soon as others in the lane have it, the lane holds it (A6). If the payee's money lies in the same lane, it is there now.
4. **To another lane:** it is on its way, in exactly one place. That lane sees it coming (☐ in the preview) and can calculate that splice along (A10, 2). It arrives with the checkpoint that weaves it in (A22, 3).
5. **Passed on:** the payee can use it once it is settled: with the checkpoint, or after three margins (W23) with no second signature in sight **[M]**.
6. A payment only adds. The payee unlocks nothing for it. It needs no answer and always arrives.

*Signed once and sent to many:* it has one name and counts once. *Two signatures for one version:* everybody in the lane sees both (A1, 4), the one order picks one of them (A49), and what the established checkpoint has woven in counts. The other one never was. It holds up nothing else in its piece.

### A27 A call: out into an execution lane, and back
*Rules:* D7, D9, D34, D45, X4, X5, X7, X10, X11, U4, U6, U9, §1.3a, §1.4a, §1.5, F-5, F-38, F-51. *State:* ☑ since 2026-12-29 (R-184; `node/src/engine/calls.rs`), ☐ value in a call (step 8 of the plan).

1. **Unlocked** (A1): what the caller gives, that is the fee limit, money and things. The contract is unlocked by its own rules for whoever may call it.
2. **Out:** everything the call needs goes into one execution lane, from whatever lane, all at once, at its place in the order (A49). So no call holds one thing and waits for another, and no two calls can wait for each other.
3. **Together or side by side:** calls that touch the same contract join the same execution lane, one after the other. Calls that touch nothing in common have execution lanes of their own (A2).
4. **Ahead:** everybody calculates what is there so far and shows it as a preview (☐ R-149).
5. **The order is fixed with the checkpoint.** Where two came head to head, that contract is calculated from there on in the order that came out. Everything else stands as it was calculated.
6. **Back:** contract, money and things lie in their lanes again, in their next version. What was set aside and not used goes back to the caller. Whoever entered the call earns its gas.
7. **Something it needs is away** in a private lane: it is told until when. After W18 it fails and is paid back. A long line that moves on fails nobody.
8. **A condition of the caller** (this version, this state) no longer holds when its turn comes: the call fails and is paid back, never the piece (A41, 6).

**Never twice:** the call has used up a version of what its caller gave. **Never lost:** the lane has it. **Never refused for being second:** it is put behind the first.

### A28 Private work: out into a private lane, and back
*Rules:* D19, D45, X12, P5, U4, §1.5, §6, §6.2a, F-8, F-22. *State:* ☐ P-19. Until it is built, everything above *Public* is refused.

1. **Out:** the owner signs which objects go to which private lane, under which rules, until when at the latest, and gossips it to the lane in which they lie (A1). The time can be estimated from what such work costs under its privacy mechanism, or the owner sets a limit. A home enters it. From then on the objects are locked. Several leave at once (A27, 2).
2. **Beside it:** the work runs at validators that offer this, at its own pace. The enclaves have proven to each other what they are, and only the keys of these objects are handed over. The public path goes on.
3. **Back:** result, proof and the encrypted changes come as a signed object. A home of the lane checks the proof like that of any piece, that only what was locked has changed, and that no money was made, and enters it. It is redeemed with the checkpoint that weaves it in.
4. **Time over,** by the time of that checkpoint: the lock ends, the objects are as they were, and what comes later is refused.

*Who may read what, and the keys:* A43.

*Testnet / hardware:* on testnet the levels can be tried and protect nothing, and the API says so.

### A29 What a user sees
*Rules:* D3, D4, D18, X8, X9, P9, C10, C15, §1.10, §1.13. *State:* ◌ shared with whom, proven, covered; ☐ levels, the four words over the API.

1. **Shared or not:** *not transmitted yet*, or with whom and how many.
2. **Where it is:** *declared · on its way · arrived · came back.*
3. **Proven:** the evidence of its strand holds. At once.
4. **Calculated along** by so many; **covered** by checkpoint so and so.
5. **How much has followed,** as a share of the stake: 2, 10, 33, 67% (W25). It only grows. It is information, never a condition.
6. **Looking at something elsewhere** shows it as of the last checkpoint: a moment old, never false.
7. When that is enough the user decides. Nothing is ever called *final*.

---

## 6. Validators, rules and chance

### A30 Beginning, coming in, coming back
*Rules:* D17, D33, R1, R2, R7, G3, §1.0h, §1.8a, §3.4, F-25, F-39, O-4. *State:* ☑ genesis; ☐ in at the same checkpoint (R-150), between separate machines (R-153).

**A network begins** with a document: rules, approved environments (with that, how far it trusts which maker of chips), who has what, who is a validator first. Everybody works out the same first state from it, and its fingerprint is the network's name. Whoever releases it launches it. One validator is enough.

**A validator comes in:**
1. It registers with stake, platform, environment and address: an object that enters like any other (A1).
2. Governance has settled the conditions beforehand. Whoever meets them is in, without a vote on each. There is no highest number, and none is needed on a platform.
3. **With the checkpoint that takes it in it is a validator.** ☐ Today with the next epoch.
4. It leaves by taking out its stake, which stays bound for 14 epochs. An epoch never ends anything.

**A new node, or one that was away:** follows the checkpoints from genesis or from one it trusts, fetches the state of the newest one from several others, each piece proven against the root, then the strands since. It counts from the place where it began, and says where that was.

### A31 Who takes up what
*Rules:* D6, D7, L1, U2, U5, §1.4, §1.4a, §2.6, F-17, F-50. *State:* ☑ since 2026-12-29 (R-184; `node/src/engine/taking_up.rs`).

1. What users have signed lies in the lane. Every home there has it (A1).
2. **The home that has it from its user enters it.** It goes first because it is nearest, not because it has a right to it.
3. **What shows in no strand within the margin** (W23) is taken up by the next home that is ready **[M]:** one more with every margin that goes by, in an order that is another for each transaction, so that not all take it at once. If two take the same, it counts once, and whoever comes first in the one order earns the fee (A49).
4. **Faster machines do more by themselves:** whoever has work left over leaves it lying in the lane, whoever has none takes it up. Nobody is given a share, and nobody can take one away.
5. **A validator that vanishes** leaves nothing behind that waits for it.

*Until 2026-12-28* this was *homes, and who gets how much work:* 65,536 partitions, each with one validator, and a table by which they move. That was the model's (CHECKLIST, Part F, TOP OFFENSE NO. 4).

### A32 Rules, votes and versions
*Rules:* D26, D29, D37, G1, G2, G3, R4, R5, R6, E1 to E8, §1.0l, §1.7b, §1.8b, §1.8d, §3.5, §7, F-32, F-41, F-44, O-10. *State:* ☑ votes, 80%, versions of environments; ☐ epochs as the ground (R-167), the public network's own rules (P-20).

1. A proposal is an object, each vote a signed object. They go through the lanes like everything else, and everybody counts the same.
2. **Accepted** once it has the votes of 80% of the stake on the list (W17). New code also needs more than half of all stake, those absent included. To say that there are enough when there are not is a false piece like any other.
3. **It holds from an epoch on,** after its notice (W20), for everybody at the same place. Removing what is unsafe holds at once. Everything goes by the rules of its own time.
4. **An environment** is a platform, a version, its settings and the code, approved as one. Several versions may be approved at once; the approval of the next one is the upgrade. A version can stop being valid. Then whoever still runs it makes no piece that counts, stays registered, loses no stake, and is back with an approved one. What it did while it was approved stays.
5. Votes settle which rule holds from now on. **Never what is true.**
6. **Who votes:** everybody with stake. Whoever has delegated may vote itself; otherwise its validator votes for it. To propose takes some stake and a deposit, which is lost if hardly anybody agrees (W34).
7. **A release with new rules** begins at the decided height, once more than half are ready. Whoever has not upgraded yet counts as absent until it has, and its node says so.
8. **Taking off what is unsafe** can only take off, never the last that works, and ends after 14 epochs unless a usual vote confirms it.
9. **What no vote can do:** end mainnet, change what was, touch balances or objects, make coins, open what is private, shut out a person.

### A33 A value nobody chooses, and drawing by it
*Rules:* T2, T3, D47, C5, V8, D27, §1.7a, F-53. *State:* ☐ R-142, R-43. Today the hash of a block 16 checkpoints back.

1. When a list begins, the enclaves of its validators make one secret together. Each holds only its parts, by its stake. The whole exists nowhere.
2. With that, the value of every later checkpoint is fixed, and nobody knows it.
3. An enclave gives out its part for checkpoint *h* only once *h* is established. Any parts of more than half give the same value; anybody can check it against the public key in the state. Whoever stays silent changes nothing.
4. A new list makes a new secret. The old parts are deleted.
5. **Drawing by stake [M]:** a number from the value, from what it is drawn for, and from a counter, taken over the sum of all stake left, points at one validator. It is taken out, and the next is drawn. The same for everybody.
6. A contract does not ask for *a number now*. It asks for the value that belongs to an object: that of the first checkpoint **after** the one that covers the object's last change.
7. **Hardened by the preview** (owner, 2026-12-29). **[M]** A beacon says that its home's part is ready (A11). What comes out of the parts is taken together with the fingerprint of the picture the checkpoint locks in (A13). Never from the picture alone: whoever establishes the checkpoint sees it last. ☐ First a model.

*Testnet / hardware:* on testnet the operators can read their own parts, so there it rests on more than half not working together.

### A34 Punishing
*Rules:* S1 to S4, D5, D16, D24, C6, R3, §1.0, §1.0d. *State:* ☑ two pieces, vanishing; ☐ the rest (R-147, 5; R-173).

1. **Proof first.** Two things signed by one key that contradict each other; a proof of hardware that is false; a piece whose calculation gives something else. Never a preview, an alarm, a number of accusers.
2. Whoever has it puts it on the chain as a transaction. Every node checks it for itself.
3. With the checkpoint that weaves it in the stake is taken, the same for everybody. A tenth of it goes to whoever reported it, the rest leaves circulation.
4. It is taken **only from the validator itself,** never from those who delegated to it. Each case once.

| What | How it is shown | Costs (W19) | |
|---|---|---|---|
| A false result, at the front | The piece itself: calculate it | 10% | ☐ |
| Competing though it knew of the candidate | Its own signed preview and its checkpoint | 10% **[M]** | ☐ |
| Two pieces for one number | Both pieces | 5%, and out until a newly approved environment (☐ today for good) | ☑ |
| Two checkpoints for one height, established or come in at | Both signatures (step 1). Whoever establishes two is dropped for that height ☑ | ☐ not written down yet; the model's proposal: as for two pieces **[M]** | ☐ R-189 |
| Signing off something false | Its signature and the calculation | 1% | ☐ |
| Vanishing for the third time in 14 epochs, or for more than one epoch | The checkpoints without it | 1% for each absence | ☑ |
| Breaking the margin | Its place and the checkpoint, both signed | Behind: as vanishing. Ahead: as at the front | ☐ |
| Being slow · having had no way of hearing · an outdated version · a fault in the code | – | nothing | ☑ |

### A35 Ripple and neighbours
*Rules:* D21, D23, D27, F1, §1.0f, §1.0i, §2.7. *State:* ☐ R-151. Today everybody sends to everybody.

1. Whoever has something new tells a few around the world; each passes it on to those nearest to it, they to theirs.
2. *Near* is who is heard soon, measured all the time. **A fixed share of the connections is far, and drawn** (W33), anew from time to time. So nobody can be surrounded without noticing.
3. Everybody says up to where it has each strand, with a fingerprint. What differs is found branch by branch, and only the missing piece is fetched.
4. Whoever sees at the far ones that it lacks something knows that its near ones withhold it, and changes them.
5. Each sender has a share of its own for what waits to be read, in bytes. Whoever sends too much pushes out only its own.
6. **The order in which things arrive never changes a result.** Nobody tries to rule over it.

---

## 7. Money and storing

### A36 Who gets the fees
*Rules:* D29, M4, M5, §5.1, §5.3, F-12. *State:* ◌ the producer gets all; ☐ R-166, the reserve.

1. The fee for the work is credited to the producer in the piece itself.
2. ☐ W22 of it goes to those who calculated its splices along, in equal parts for each splice, credited in the producer's **next** piece: when a piece is signed nobody has looked yet.
3. ☐ Whatever stays in the state is paid for by the byte (W27), however it gets there.
4. ☐ A reserve set aside at genesis pays out by checkpoint, half of what is left every four years, by proven work (W31). No new coins are ever made.

### A37 The state root
*Rules:* D22, F-7, §4.1. *State:* ☑, ☐ signing off branches (A13, 6).

A tree over the 65,536 partitions, each with its own tree by key in which empty branches are skipped. At a checkpoint all changes since the last one go in together, partitions side by side. The cost follows what has changed, not how large the state is. One root covers everything: objects, balances, stake, numbers, code, rules, who is there. It also proves that something does not exist.

### A38 Saving, and history
*Rules:* C11, §4.2, §1.8. *State:* ☑, ☐ pieces for the whole network.

1. **What I sign is on disk before it leaves,** with the checkpoint it stands on and its pieces. After a power cut I can never sign something else for the same height, and if all start again at once, nothing is missing.
2. A height is written whole or not at all, one after the other, in the background. Until then it is read from memory.
3. Something unreadable stops the node. It is never read as empty.
4. Blocks and results have files of their own that are written once. Each node keeps all of them, or W30 at least. ☐ The network as a whole keeps all: each stores its share of pieces of which any third restores a piece, and earns nothing without answering for them.

### A39 What an app checks
*Rules:* V1, D2, D18, L7, §1.8, §1.13. *State:* ☑, ☐ the proof before the number (apps that only count).

1. Begin with the network's fingerprint, or a checkpoint one trusts that is younger than stake stays bound.
2. Follow each change of the list: it is signed by those who were there before.
3. An object or account: its value and proof at the last checkpoint, then the pieces since then in which it was used, each with its evidence.
4. **First the proof, then the number.** A false piece stays false however many have confirmed it.
5. Nobody has to be asked, and nothing older is needed.

---

## 7a. What stands on the path

*Added when each section of `29` was held against this document, and not only each numbered rule. None of these makes a path of its own: all of it goes the path of an object, crosses at the checkpoint and is calculated along like everything else. Numbered on from A40, so that no number above changes.*

### A41 An object: who may do what with it
*Rules:* D7, L1, X1, M4, §1.4, §1.12. *Who, when:* the home that enters it; everybody who calculates it along. *State:* ☑ (R-106; step 7 since 2026-12-29, R-184: `aevor lane switch`).

1. It has an owner, a kind, data, a privacy level, a version, and a **maker:** the contract that created it.
2. **A new one:** only the network gives out its id, from maker, signer, number and a counter. The id begins like its maker's address, so an object lies beside its maker in the state, and a person's object beside that person. It is locked in the lane in which it was made. Size: W26.
3. **Changing its contents:** the maker's code, if that contract owns it or its owner has signed the transaction. Without a maker, the owner.
4. **Handing it over, deleting it:** the owner, unless the maker has locked it; or the maker's code under the same condition. That changes the owner and not the lane.
5. **Deleted** is a mark, and the id is never used again.
6. **Conditions:** a transaction may insist on the version or the fingerprint its sender has seen. That is judged when its turn comes. If it does not hold, the transaction fails, never the piece.
7. **Switching lanes:** its owner signs: from this lane into that one. It is declared, locked, looked at, and lies there with the checkpoint (A22, 3). Never in two lanes, never in none.
8. **Contract code** can be handed over, and the right to upgrade it with it. No program changes or deletes it.
9. People do all this without a contract by a transaction with an empty program.

### A42 Money in any asset, and contracts that hold it
*Rules:* L3, X4, §5.2, F-9. *State:* ☐ P-16, step 8. Until then a value in a call is refused.

1. A balance belongs to an owner **and an asset.** The owner is an account or a contract. AEVOR is the first asset.
2. A contract can create others, and is the only one that may issue or destroy them.
3. **A plain payment in any asset goes like one in AEVOR** (A26), without asking the contract. Otherwise all payments in a popular token would have to pass through one execution lane.
4. A token with rules of its own (a tax, a blocklist) runs as a contract (A27).
5. **Money with a call** travels with it, reaches the contract before it runs, and goes back if the call fails. A contract sees what it has really received, and its own balance.
6. A piece states its changes for each asset, and none of any may come out of nothing (A7, 5).

### A43 Who can read it: the five levels
*Rules:* K1, P5, D19, §6.1 to §6.3, §6.5, F-8, O-9, O-13. *State:* ☐ P-19, R-127. Until a level is kept, it is refused, never published silently.

| Level | Who can read it | Kept by |
|---|---|---|
| **Public** | Everybody | – |
| **Protected** | Chosen parts, for chosen people | Encryption, with a list of who may read, for each part |
| **Private** | Its owner and those it allows | The same for the whole |
| **Confidential** | Nobody; only code in an enclave uses it | The same with an empty list, and its use is disguised: sizes, times, accesses |
| **Secret-shared** | Nobody, and no enclave ever holds the whole | Split among several enclaves, with the parties and the number needed |

1. **The object decides, never the lane.** One transaction may use objects of several levels; a contract may be public, protected, private or mixed; a subnet may demand a lowest level.
2. **Using it:** an enclave that holds its key decrypts, checks who may read, runs, and encrypts again. Everybody keeps the encrypted form, and the state root covers that.
3. **What is written takes the highest level it has read,** and only whoever may read *all* it has read may read the result.
4. **Showing it or lowering its level:** only the owner, or a rule the owner has fixed beforehand (a time, an event, the end of a vote). Never the contract by itself.
5. **What everybody sees of a private transaction:** sender, fee, whether it succeeded, which objects it names, and the encrypted changes. For *Confidential*, fee and sizes are rounded up.
6. **Keys:** each object has one. Only approved enclaves that work on it hold it (☐ which and how many of a lane is settled with privacy, P-19; this said one enclave for each partition). Whoever may read asks one of them, which answers encrypted to that person. Taking a permission away holds from now on, not for what somebody has read.
7. **Those enclaves are lost, or their lane is taken off:** the key is split (W28), on at least two platforms. The holders give their parts only to an enclave whose strand key a checkpoint has accepted, and that one makes a new key.
8. **Private amounts** are commitments whose sums everybody can check, so that no money is made unseen. Open: they are not safe against quantum computers (O-13).

*Testnet / hardware:* on testnet the levels can be tried and protect nothing.

### A44 Changing a key, and a second key with limits
*Rules:* §5.4, §7. *State:* ☐ R-112, step 8.

1. An address is fixed by the first key. From then on the account's own record says which key may sign.
2. **A new key** is announced and holds after a waiting time (W35). During it the old one can cancel it.
3. **Prepared against quantum computers:** the owner deposits the hash of a quantum-safe key beforehand. From then on **only** that one can replace the present key, so breaking the old one gains nothing.
4. **A second key, for an agent:** with limits on amount, contracts and time in the account's record. Whatever goes beyond them is refused. **[M]** The owner's key can end it at any time.

### A45 Asking somebody outside: request and answer
*Rules:* D19, §4.0, §7, F-11. *State:* ☐ P-18, step 8a. ☑ how a customer checks an answer.

One way for all of it: TEE services, the oracle, access for other chains, AEVOR Storage.

1. A contract cannot wait in the middle of a call. It leaves a **request**: what, by whom, by when, and the payment for it, locked.
2. The provider does the work in its enclave, beside every strand, and signs the answer there.
3. The answer comes back **as a transaction to the contract** and runs like any other call (A27).
4. Its evidence is checked like that of a piece (A7, 3). The work is not repeated, so an answer need not be repeatable.
5. **[M]** Time over: the payment goes back, and what comes later is refused, as in A28.
6. **Files** and other large data lie with the providers, in a store of their own. The chain holds the fingerprint, never the file. So customers' data can neither slow nor fill what validators need.

### A46 A subnet, and money that goes there and back
*Rules:* §7, §8, O-7. *State:* ☑ on its own (R-72); ☐ steps 3 to 5 (P-28, step 13).

1. A network of its own with the same software: genesis (A30), validators, fees, checkpoints. Its id comes from its genesis.
2. **Who decides** is fixed when it is deployed: one key, several owners of whom a number is needed, the validators, or the members. What can never be changed is named at the start, for everybody to see before joining.
3. ☐ **Each follows the other's checkpoints** and changes of the list (A39). So each can check the proofs of the other.
4. ☐ **Money goes there:** it is locked on mainnet, and the proof of that brings it into the subnet. **It comes back:** given up there, set free here. Never more comes back than was locked, so a broken subnet can harm only itself.
5. ☐ **Three ways to run one:** on its own · *anchored*, where it pays to have its checkpoints recorded on mainnet, so that they cannot be rewritten · *secured*, where it pays mainnet validators to run it.
6. **More than half vanish at once:** those who decide can name others by a signed order, also while nothing moves. The same network, the same id.
7. **It closes** with notice (W36): a last height, then a final signed state that everybody can keep and prove from.

*Testnet / hardware:* a subnet never runs on the software TEE.

### A47 A name
*Rules:* §4.0, §7. *State:* ☐ step 13; `aevor-ns` has no user yet (R-120).

1. A name is owned like an object (A41). Only the network's own code changes it, in an area no contract can write to.
2. Registering it costs a fee, with basic records and some changes a year included (W37); more of them cost the usual fee.
3. It is looked up like everything else, with its proof (A39), and by ordinary DNS as well.

### A48 When one node cannot keep everything any more
*Rules:* §2.2, F-13, O-6. *State:* ☐ P-27. **Only if measuring shows that it is needed.**

1. The natural cut is the lane: its validators store what is locked there. Below that the 65,536 partitions are put into parts, and for each part **keepers** are drawn by stake over all platforms at a checkpoint (A33, W38). A few of them change at a time.
2. They keep that part, and make for it the checks that every node makes today (A7, 5).
3. The checkpoint takes the root of the part from them. ☐ *Still to be settled:* `29` §2.2 lets two thirds of them sign it. That is a count from before 2026-12-26 and cannot be a condition (V9).
4. Whoever makes a piece reads what it does not hold from keepers, with a proof against the root. To check a piece's evidence takes no state.

### A49 The one order
*Rules:* D23, D44, L8, U6 to U9, §1.0i, §1.3a, §1.4a, §1.7a, F-29, F-50. *Who, when:* everybody, at each checkpoint; ahead of it for the preview. *State:* ☑ since 2026-12-29 (R-184), ☐ the random value (R-142): until then the fingerprint of the checkpoint picks. Tried in a model first.

Only for what many may use does the order make a difference. It is worked out from what is there, by everybody alike:

```
free   = pieces that this checkpoint has woven in and the one before had not,
         of which everything they name is placed already
repeat   of all that are free, take the one with the lowest number:
         fingerprint of (random value of this checkpoint, its home, its number)
         place it
until    none is left

go through what is signed in them, in that order
    carried out already                         nothing: it has one name
    its versions are the ones that stand now    carry it out (A26, A27)
    one of them is used up                      it never was
```

1. **What had been seen comes before.** A piece names what its home had taken in when it made it. So nobody can put something before what it had already seen.
2. **Two that had not seen each other are head to head,** and the random value picks. Nobody knows it before the checkpoint is established (A33), so nobody can aim at a place. If there is none, because fewer than half are there, the fingerprint of the checkpoint takes its place: nothing waits.
3. **In step** (U7): a piece is taken in for this checkpoint if it came within the margin (W23) and names everything that has been in the lane for longer than its home can have needed to get it, and this to get here (first value: two margins). If not, it comes in with the next one. That is no punishment; the margin of A16 is another and a much longer one. *Whoever was away judges nothing yet:* a piece is always judged from the checkpoint it names (A8, 1), so whoever has not come in there does that first (A23).
4. The same pieces and the same value give the same order, however they arrived. Execution lanes that have nothing in common are run side by side (A2).
5. **In the preview** a fixed number stands for the random value. Where nobody is head to head, the preview shows what will come out. Where somebody is, it says so.
6. **Settled:** what belongs to one person, after three margins with no second signature in sight, or with the checkpoint. What many may use, with the checkpoint.

**Tried** (`models/object_path.py`; `29` §1.4a): 1,000 random networks, with users and validators that cheat together and lanes that are taken off. One state for all at every checkpoint, no version used twice, no call twice, no money made or lost. By the order of arrival instead there were two states in 452 of 500 networks. After three margins with no second signature in sight nobody who was to be paid was ever wrong (13,859 pairs); after one margin 53 times.

### A50 Side lanes: out and back
*Rules:* D34, D45, X4, X5, X10, X11, X12, U4, §1.3a, §1.5, §6.2a, F-22, F-38, F-51. *Who, when:* everybody alike, with the checkpoints. *State:* ☑ calls and loans since 2026-12-29 (R-184), ☐ private lanes (P-19).

One mechanism for calls (A27), loans, and private work (A28):

1. **Established** by what somebody has signed: for this work, with these objects, until this time at the latest.
2. **Out:** each object is locked in its own lane, *away, there, until then.* It is in one place: in the side lane.
3. **Beside it** everything else goes on. Whoever wants the object meanwhile is told at once where it is and until when.
4. **Back** with one answer: done, refused, or time over. The answer uses up the version in which the object went out, so there cannot be two.
5. **In time?** That is told by the time of the checkpoint that weaves the answer in (A25), the same for everybody. Too late: refused, and the object is as it was.
6. **Its own lane was taken off meanwhile:** it comes back into the limbo lane (A51). **The side lane was taken off:** as if its time were over.

| Side lane | How long |
|---|---|
| Execution lane | Until the checkpoint |
| Loan | Until the work is done, W18 at the longest |
| Private lane | As its owner has named it, or as such work is estimated to take |

### A51 The limbo lane
*Rules:* D46, E4, E9, E10, X13, §1.7b, F-52. *Who, when:* all validators, for governance, with the checkpoint on with which a removal holds. *State:* ☑ since 2026-12-29 (R-184; `node/src/engine/approved.rs`), ☐ step 6 (P-19). Tried in a model first.

1. Governance takes a lane off (A32). With the checkpoint from which on that holds, everything that was locked there lies in the limbo lane, as the last checkpoint that wove it in has it. All validators store it.
2. **It gets a new version with that.** What had been signed for the old lane can never turn up again, and what its user signs now is no second signature for one version.
3. Nothing runs there. Money for somebody is added all the same.
4. **Its user signs it into an approved lane** and gossips that to the lane it is to go to (A1). The homes there check that it lies in the limbo lane, in this version, and that the signature is that of its owner. With the next checkpoint it is locked there.
5. **A contract** goes along with the first call, into the approved lane in which that call runs **[M]:** whoever may call it may unlock it.
6. Its keys, if it is private: from the parts that are kept on at least two platforms (A43, 7).
7. Nothing runs out there. An upgrade is no removal: the next version of a lane takes over what is locked in it.

---

## 8. How a weight is found and kept up

### A40 From a first value to an official one
*Rules:* D29, D37, G2, F-35, §1.0n, §1.17 step 4. *State:* ☐ R-41, R-157, R-153.

In this order (owner): baselines, then the first run, then the weights.

1. **A first value** from a model, or from what is measured on one machine. It is marked as that.
2. **Baselines on one machine:** making a piece, calculating one along, taking strands in, a checkpoint, signing; each alone, then all together. What the parts cost.
3. **Baselines with many nodes in one program:** how large the gap gets, how close beacons have to lie, how much each has when it comes to the line, how long until the last one is in, how soon something false is noticed. How the rules behave; no speed.
4. **The first run between separate machines** (the owner's go): the same again, with real distances, one that leaves and comes back, one that cheats.
5. **Set the weights** from these. Governance takes them as the first official ones; they stand in the state with a version.
6. **Kept up** by governance: at most one change in an epoch, known beforehand, the same for all. The picture that the checkpoints keep (A13) shows how well they work.
7. **Within them each adapts by itself** to what it measures: its room, its neighbours, its patience.

Two limits no change of weights can lift: **the share by lot never falls to nothing, and nobody ever gets all the attention.**

Every number carries: which commit, which machine, how often, median and spread, and one sentence on what it is about. A number that contradicts the design is doubted first itself.

---

## 9. All weights

*Whose:* **O** the owner's · **M** the model's first value · **m** measured by each node, all the time. *From:* where the official value will come from. Governance keeps up all but those marked **m** or *fixed*.

| | What | Used in | First value | Whose | From |
|---|---|---|---|---|---|
| W1 | From the line to the checkpoint, in ripples | A17 | 2 | M (the owner named 1% as an example) | first run |
| W2 | As good as level: checkpoints | A23 | 3 | M | many nodes |
| W3 | How close beacons lie | A11 | none yet. First form: what one core calculates in a tenth of a ripple | M | many nodes |
| W4 | Drawn for each strand, at most | A10 | 64 | M, accepted | model, first run |
| W5 | Who calculate each splice | A10 | 12 | M | model `sections.py`, first run |
| W6 | Attention: aligned, pace | A14 | 0.6 and 0.4; near only between alike | M | model `attention.py`, many nodes |
| W7 | Share by lot | A14 | 10%. **Never nothing; [M] never under 5%** | M | the same |
| W8 | Most that one gets of somebody's room | A14 | one part in eight | M | the same |
| W9 | How slowly a newcomer earns attention | A14 | half of it after 3 right places | M | the same |
| W10 | How often a place is given to the next | A14 | one place every second ripple | M | the same |
| W11 | Margin behind, until off the list | A16, A24 | 10 seconds and 3 checkpoints | M | many nodes, first run |
| W12 | Margin ahead | A16 | none yet | – | many nodes |
| W13 | Quiet network: a checkpoint notes who is there | A17 | 5 seconds | M | first run |
| W14 | Patience | A17 | 2 × usual + 4 × varies | m | – |
| W15 | How long before the value for *head to head* is fixed | A18 | 16 checkpoints | M | with A33 |
| W16 | Pieces of one strand that others keep until a checkpoint covers them | A6 | 256 (the home itself keeps all) | M | baselines |
| W17 | Time: more than ⅓ · only once: more than ½ · governance | A25, A24, A32 | ⅓ · ½ · 80% | fixed · fixed · O | – |
| W18 | Longest loan; longest wait of a call for something that is away | A27, A50 | 20 seconds | O | first run |
| W19 | Punishments | A34 | 10 · 5 · 1 · 1% | O and M | governance |
| W20 | Epoch · stake bound · notice | A30, A32 | 86,400 s (devnet 100) · 14 epochs · 7 for a setting, 14 for code, 1 on a subnet | O and M | governance |
| W21 | Price: step · target · lowest · first · room | A5 | 1.25% a second at most · 50% · 100 · 1,000 nano · 30 million gas a second ☐ to grow | M | one machine |
| W22 | Share of the fees for calculating along | A36 | 10% | M | baselines, first run |
| W23 | The margin in the lane: how long until a strand has to name what is there, and until the next home enters what shows nowhere | A1, A31, A49 | 3 times as long as a message takes at the longest. *Of these:* in step within 2, one more home enters with each, settled after 3 | M | model `object_path.py`, then many nodes |
| W24 | Pieces run again on another platform | A10, Part 10 | 1% | M, accepted | governance |
| W25 | Levels shown to users | A29 | 2, 10, 33, 67% | O | fixed |
| W26 | A transaction · transactions of a piece · an object · waiting for one sender · waiting in all | A1, A4, A41 | 256 KB · 4 MB · 16 KB · 100 · 20,000 | M | baselines |
| W27 | Gas: each instruction, each byte kept | A3, A36, A41 | 200 for 8 bytes kept; the rest never measured ☐ | M | one machine |
| W28 | Privacy: prices · parts of a key | A28, A43 | 1, 2, 4, 8, 16 · 16 parts, 11 needed, 2 platforms | M | when it is built |
| W29 | How far back a splice can begin; longest way calculated at once | A8 | 64 checkpoints, and the last beacon of whoever dropped out for as long as it is away · 1,024 checkpoints | M | baselines |
| W30 | History a node keeps at least | A38 | 30 days; default: all | O | each node |
| W31 | Reserve for validators | A36 | 40% of the supply, half of what is left every 4 years | O (40%), M (4 years) | owner, before mainnet |
| W32 | Quantum-safe signature on checkpoints | A21 | about once a minute | M | governance |
| W33 | Share of far connections | A35 | none yet | – | model, first run |
| W34 | To propose: own stake · deposit is lost if fewer agree than | A32 | 0.1% of all stake · a tenth | M, accepted | governance |
| W35 | Until a new key holds | A44 | none yet | – | when it is built |
| W36 | Notice before a subnet closes | A46 | 30 epochs | M, accepted | fixed |
| W37 | Names: changes of records included in a year | A47 | 12 | M | when it is built |
| W38 | Splitting the state: parts · keepers for each | A48 | 256 · 64 | M | only if needed |
| W39 | Drawn, but silent: how much left out · in how long | A10 | more than half · 20 seconds | M | first run |
| W40 | How long a signature counts, if its user says nothing | A1 | 5 minutes of the chain's time | M | first run |

---

## 10. Testnet, devnet and mainnet

**The same algorithms everywhere, the same code, the same path.** What differs is what the proof is worth, because on testnet the "hardware" is a program. The software TEE is **only ever for testnet:** never for mainnet, devnet or a subnet (owner, 2026-12-25). A node there does not start with it, and no vote can take it in. ☑

| | What | Testnet: software TEE | Devnet, mainnet, subnets: real hardware |
|---|---|---|---|
| 1 | **The strand key** (A4) | Made in ordinary memory. Whoever runs the machine can read it | Made inside, never leaves, never saved |
| 2 | **One signature for each number** (A4) | The program keeps to it. An operator who starts it twice can break it: that is *found and punished* (A34), not prevented | The hardware keeps the key to one running enclave. Another start is another key. ☐ To confirm on each platform: a copied or paused machine cannot go on with its key |
| 3 | **What the evidence proves** (A7) | That a report was made by this path. **Nothing against the operator:** the root's key is public | That the approved code ran on a genuine chip, as far as its maker can be trusted |
| 4 | **How the code is measured** (A7) | The source the program was built from, since everybody builds their own | The finished program or machine image. So it has to be built the same everywhere ☐ |
| 5 | **Calculating along** (A8) | The same. **Here it is what the truth rests on** | The same. It also holds where a chip is broken |
| 6 | **The clock** (A25) | The computer's timer; its operator can turn it | AMD SEV-SNP has one its operator cannot reach, ARM TrustZone too; Intel SGX none since 2020; AWS Nitro and RISC-V Keystone ☐ to be checked. The rule of the third holds for all |
| 7 | **Encrypted transactions, private previews and objects** (A1, A11, A28) | Can be tried, protect nothing. The API says so | Protect what they say, as far as nobody takes the chip apart (`29` §1.15) |
| 8 | **Random values** (A33) | Operators can read their own parts: it rests on more than half not working together | The hardware keeps a part back until its checkpoint is established |
| 9 | **1% again on another platform** (W24) | There is only one; A8 does it | Another maker's chip, drawn after the piece is signed ☐ |
| 10 | **How much runs inside** | The whole node, as one ordinary program | SEV-SNP and Nitro: the whole node, in a sealed machine without login or debug mode. SGX, TrustZone, Keystone: only the inner part (checking signatures, running, choosing the number, signing). **That split does not exist yet** ☐ |
| 11 | **Broken hardware** (A23, A34) | Two pieces for one number are the operator's cheat | The chip no longer keeps its key: out until it has a newly approved environment |
| 12 | **Beginning** (A30) | One validator is enough, no approved chip needed | At least one approved platform with its maker's root fixed in the genesis document. Without a root it refuses |

**How each maker's report is checked** (A7, step 3) ☑ written, ☐ never tried on a real machine (P-1):

| Platform | Report |
|---|---|
| AWS Nitro | `COSE_Sign1` with ES384, up to the pinned AWS root |
| Intel SGX | DCAP v3: P-256 over header and body, the quoting enclave's key, the certificate chain |
| AMD SEV-SNP | P-384 over the signed region with the chip's key (VCEK); the policy must forbid migration |
| ARM TrustZone | PSA token: `COSE_Sign1` with ES256; only machines with encrypted memory |
| RISC-V Keystone | Ed25519 chain from device to monitor to enclave; only machines with encrypted memory |

**What testnet shows, and what it cannot.** It shows whether the rules hold together between many machines: the trail, coming in, the ripple, attention, the weights. It cannot show that an operator is kept out, how fast evidence of real chips is checked, or how their clocks behave. **That is what devnet is for,** with real chips, before mainnet.

**Before devnet** ☐: a run on real machines of at least one platform (P-1) · step 4 of the table, the same build everywhere · step 2, copied and paused machines · for SGX, TrustZone and Keystone the split of step 10 · the check for debug mode on real TrustZone (R-82) · the security review (R-155), which comes before any open testnet already.

---

## 11. Which rule shapes what

Every rule of `29` (§1.9, §1.7b and the register of §1.19), every decision (§9) and every section, with the algorithms that carry it out. Made by script from the *Rules* lines above, so that nothing can be left out unseen.

**The numbered rules (§1.9)**

| Rule | In short | Algorithms |
|---|---|---|
| D1 | Correctness comes from verifying the producer's TEE attestation and code measurement, not from re-execution | A7 |
| D2 | A validator's weight counts only if its attestation is for this piece, not a repeat, fresh, with a real measurement, and binds the outcome | A7, A39 |
| D3 | Security levels (Minimal 2%, Basic 10%, Strong 33%, Full 67%) are information for dapps and wallets | A29 |
| D4 | No level is raised, lowered or enforced by consensus | A29 |
| D5 | "Valid until proven corrupted" | A34 |
| D6 | No leader | A4, A31 |
| D7 | Everything is an object, locked in one lane, in one version | A1, A2, A26, A27, A31, A41 |
| D8 | Looking is spread and live | A10 |
| D9 | Pipelining | A3, A4, A27 |
| D10 | Where several enclaves run the same work, their results must be unanimous | A7 |
| D11 | A network is as strong as the weakest platform it accepts | A7 |
| D12 | The fastest goes ahead unhindered | A16 |
| D13 | The proof decides what is true, never a number | A9, A24 |
| D14 | Calculated on the machine, each in the same environment | A1, A4 |
| D15 | Validators show each other their state while they work | A11, A12 |
| D16 | A cheater is seen, dropped and slashed at once, on proof | A9, A19, A34 |
| D17 | Validators are registered once, accepted by the rules of governance, in at that same checkpoint, and do not change | A23, A30 |
| D18 | When a result is trusted enough is up to its user | A29, A39 |
| D19 | Private and other costly work goes out of the public path and back in as a signed object, and interferes with nothing | A1, A28, A43, A45 |
| D20 | There is no "final" | A22 |
| D21 | Neighbourhoods arise by themselves | A35 |
| D22 | One tree of many branches | A13, A37 |
| D23 | Nobody rules over the order of arrival | A35, A49 |
| D24 | Validators warn each other with flags, which are heard before everything else | A15, A34 |
| D25 | It tightens by itself | A13, A22 |
| D26 | The rules are what makes a lane | A32 |
| D27 | Attention is limited | A14, A33, A35 |
| D28 | Everybody looks forward | A13, A21 |
| D29 | Numbers that governance keeps up (weights, sections, shares, gas, room) are found by running and hold for a whole epoch | A14, A32, A36, A40 |
| D30 | Whoever follows a public branch calculates it itself | A8 |
| D31 | A preview is a bookmark and never a fork | A8, A11, A12 |
| D32 | Within a lane as soon as the lane has it, between lanes at the checkpoint, for everything | A20, A22, A26 |
| D33 | Genesis is a document | A30 |
| D34 | An object is in one lane at any time | A8, A22, A26, A27, A50 |
| D35 | One global price for a whole network, by how full all of it is | A5 |
| D36 | A checkpoint is established by the first on a verifiable path | A17, A18, A19, A20 |
| D37 | Governance runs on the same path | A32, A40 |
| D38 | The fastest is never unchecked | A11, A16 |
| D39 | A checkpoint holds nobody up | A21 |
| D40 | What is valid stands | A6, A26 |
| D41 | A lane is an environment that governance has approved | A4, A6 |
| D42 | There is one true path and one row of checkpoints | A23 |
| D43 | Who is in is settled checkpoint by checkpoint | A23 |
| D44 | Everything enters by the gossip rule | A1, A26, A49 |
| D45 | A call, a loan and private work go the same way | A2, A27, A28, A50 |
| D46 | When governance takes a lane off, all validators hold its objects in the limbo lane, for governance, until their users sign them into an approved lane | A51 |
| D47 | There is one time, the one the checkpoint names | A11, A25, A33 |

**Lanes, homes and strands**

| Rule | In short | Algorithms |
|---|---|---|
| L1 | Every object is locked in one lane | A1, A7, A31, A41 |
| L2 | A piece is a hash chain | A4 |
| L3 | A piece states changes, never totals, and makes no money | A4, A7, A42 |
| L4 | Everything a piece did is bound by what it signs | A3, A4, A7 |
| L5 | A piece belongs to one network | A4, A7 |
| L6 | A home goes on however many pieces of its strand no checkpoint has woven in | A4 |
| L7 | A piece is never too old because time or an epoch has passed | A4, A39 |
| L8 | The same strands give the same state in whatever order they arrive | A6, A22, A49 |
| L9 | What does not touch runs side by side with the result of running in order | A2 |

**How everything enters (§1.4a)**

| Rule | In short | Algorithms |
|---|---|---|
| U1 | Whatever enters is signed | A1, A7, A26 |
| U2 | It goes to the lane in which the object is locked, to any home there | A1, A26, A31 |
| U3 | Whoever gets it checks it and passes it on in the lane before working on it | A1, A26 |
| U4 | One version, one use | A1, A7, A26, A27, A28, A50 |
| U5 | Whoever is ready enters it | A1, A4, A26, A31 |
| U6 | One order for all, from what the strands name | A26, A27, A49 |
| U7 | In step is whoever shares within the margin and names what has been there for longer | A4, A26, A49 |
| U8 | What the established checkpoint has woven in counts | A22, A26, A49 |
| U9 | Only what is settled is built on | A26, A27, A49 |

**Validity and calculating along**

| Rule | In short | Algorithms |
|---|---|---|
| V1 | The proof decides, never a number | A9, A39 |
| V2 | No node stops or rebuilds because others confirm something else | A9 |
| V3 | Whoever follows a public branch calculates it itself | A8 |
| V4 | A piece on an older checkpoint is calculated all the same, with that checkpoint's price and time | A8 |
| V5 | A node knows a piece as calculated by me, by others, report only, or false, and never mixes them | A9, A21 |
| V6 | What a home has shared with nobody is not transmitted and in no checkpoint | A6, A9, A20 |
| V7 | Each strand is looked at in sections between bookmarks | A8, A10 |
| V8 | At most 64 are drawn for a strand, from all validators whatever their TEE | A10, A33 |
| V9 | No count of sections, signatures or checkers is a condition for anything | A9, A21 |
| V10 | Results that divide by version or platform are a fault in the code | A9 |

**Objects and crossing**

| Rule | In short | Algorithms |
|---|---|---|
| X1 | An object is changed by its owner or by its maker's rules, and stays in its lane when handed over | A41 |
| X2 | A transaction touches only what it declared | A1, A3 |
| X3 | Within a lane everything is there as soon as the lane has it | A22, A26 |
| X4 | Declared and locked at the sender | A26, A27, A42, A50 |
| X5 | An object is in one lane at any time | A26, A27, A50 |
| X6 | A payment always arrives | A26 |
| X7 | A true payment in a false piece is taken up by any other home of the lane | A26, A27 |
| X8 | The user sees four words | A26, A29 |
| X9 | Looking elsewhere shows the last checkpoint | A29 |
| X10 | A call takes all it needs, from whatever lane, into its execution lane at once, and gives it back with the checkpoint | A27, A50 |
| X11 | A call that waits 20 seconds of the chain's time for a borrowed object fails and is paid back | A27, A50 |
| X12 | Private work leaves as a signed object, locked until its own named time, and interferes with nothing | A28, A50 |
| X13 | The objects of a lane that is taken off lie in the limbo lane, in a new version, until their users sign them into an approved lane | A51 |

**Previews**

| Rule | In short | Algorithms |
|---|---|---|
| P1 | A preview names its place (home, piece, step, what was taken in) and the fingerprint of the state there, signed in the enclave | A11 |
| P2 | A preview is a bookmark, never a fork and never a confirmation or a proof | A11, A12 |
| P3 | A difference is the alarm and costs nothing by itself | A12 |
| P4 | One preview per place and validator, the newest, within its share | A11 |
| P5 | Fingerprints of private objects are made with a key only enclaves have | A28, A43 |
| P6 | Nobody waits for a preview and no result depends on one | A11, A12 |
| P7 | The checkpoint keeps the picture | A13, A20 |
| P8 | Whoever is behind holds its own state against the locked picture at each place | A12 |
| P9 | Every checkpoint lies over what was before and tightens it | A13, A29 |
| P10 | Pictures laid together give the whole | A13 |
| P11 | Each signs off branches from its own place, naming branch and place | A13 |
| P12 | Everybody sets beacons as it goes | A11, A16 |
| P13 | Whoever is slow, drops out or is caught slows nobody, and its last beacon stays in the picture | A16 |

**Checkpoints**

| Rule | In short | Algorithms |
|---|---|---|
| C1 | No leader and no drawn turn | A17, A20 |
| C2 | A line shortly before a checkpoint says who is the fastest on the true path | A17, A18, A19 |
| C3 | The others hold it against their own path | A19 |
| C4 | All who come on the true path fall in behind the fastest and say so | A18 |
| C5 | Only those who crossed together are picked from, at random, by a value fixed beforehand | A18, A33 |
| C6 | Whoever competes knowingly is slashed on its own signed preview | A19, A34 |
| C7 | What counts is what the established checkpoint has woven in | A20, A22 |
| C8 | Only the strand counts | A20, A22 |
| C9 | Broken connections halt nobody, and nothing true is lost | A23, A24 |
| C10 | There is no final | A29 |
| C11 | Signing has a path of its own | A21, A38 |
| C12 | Validators come in at a checkpoint side by side | A13, A21 |
| C13 | What one has calculated on its way is not calculated again at the checkpoint | A21 |
| C14 | What is valid and shared stands | A23 |
| C15 | The lane locks, and no home does | A6, A29 |
| C16 | What somebody received and passed on while it did not hear the others stands too, and nobody who has it sees it go away | A23 |
| C17 | A piece goes by the global price and the time as they stood at the checkpoint it names, also when its home knew no newer one | A25 |
| C18 | One row of checkpoints | A23 |
| C19 | Who is in is settled checkpoint by checkpoint | A23 |

**Attention, flags, neighbourhoods**

| Rule | In short | Algorithms |
|---|---|---|
| F1 | What one has reaches all from neighbour to neighbour | A35 |
| F2 | Attention goes to the aligned, proven, pace-matched, then near | A14 |
| F3 | A flag goes first, in a share of its own, one per sender and matter | A15 |
| F4 | A cheat is ignored and not blocked | A15 |
| F5 | The gap has a margin at both ends | A16 |

**Validators**

| Rule | In short | Algorithms |
|---|---|---|
| R1 | A validator is registered once and is in with the checkpoint that takes it in | A30 |
| R2 | No highest number of validators | A30 |
| R3 | Absent is not gone | A24, A34 |
| R4 | An environment approved or removed changes for everyone at one place | A32 |
| R5 | A validator on a removed version makes no piece that counts, keeps its place and stake, and is back with an approved one | A7, A32 |
| R6 | What was done in a version while approved stays after its removal | A32 |
| R7 | Whoever is accepted is in, on whatever approved platform, also as the only one on it | A30 |

**Governance**

| Rule | In short | Algorithms |
|---|---|---|
| G1 | Votes are objects on the same path | A32 |
| G2 | What governance settles holds from an epoch on, for everybody at once | A32, A40 |
| G3 | Every place goes by the rules of its time | A30, A32 |

**Time and chance**

| Rule | In short | Algorithms |
|---|---|---|
| T1 | Order is the checkpoint number | A25 |
| T2 | Random values nobody chooses or knows beforehand | A33 |
| T3 | One time, the one the checkpoint names | A11, A25, A33 |

**Money**

| Rule | In short | Algorithms |
|---|---|---|
| M1 | One global price for a whole network | A5 |
| M2 | More validators bring more room | A5 |
| M3 | Gas is counted by the enclave and stated by the piece | A3 |
| M4 | Whatever is kept is paid for | A36, A41 |
| M5 | A share of the fees for those who calculate along, credited in the producer's next piece | A36 |

**Punishment**

| Rule | In short | Algorithms |
|---|---|---|
| S1 | 10% for a false result, at once, only on proof | A34 |
| S2 | 5% for two pieces with one number, and out until a newly approved environment | A34 |
| S3 | 1% for signing off something false | A34 |
| S4 | Never without proof | A24, A34 |

**Privacy**

| Rule | In short | Algorithms |
|---|---|---|
| K1 | A level of privacy is kept or the transaction refused | A43 |

**Environments (§1.7b)**

| Rule | In short | Algorithms |
|---|---|---|
| E1 | An environment is a TEE platform, a version, its settings and the accepted code, approved as one | A7, A32 |
| E2 | Which environments exist is governance's decision, recorded in the state | A7, A32 |
| E3 | Several versions of one platform may be approved at once | A7, A32 |
| E4 | A version can stop being valid | A7, A32, A51 |
| E5 | A validator whose version is no longer valid makes no piece that counts | A7, A32 |
| E6 | What was done in a version while it was approved stays | A7, A32 |
| E7 | The state names the environment behind every enclave key, so that everybody who calculates along gets the same answer about it | A3, A7, A32 |
| E8 | A report is checked by those who have the same environment | A7, A32 |
| E9 | When governance takes a lane off, its objects go to the limbo lane from the checkpoint on with which that holds | A51 |
| E10 | Its user signs it into an approved lane and gossips that to the lane it is to go to | A51 |

**The decisions (§9)**

| Decision | Algorithms |
|---|---|
| F-1 Rollback | A2 |
| F-2 One piece for each number | A4 |
| F-3 Who certifies | A7 |
| F-4 Votes | none on results: A9, A24 |
| F-5 Shared contracts | A27 |
| F-6 Security levels | information: A29 |
| F-7 Root and storage | A37 |
| F-8 Privacy | A28, A43 |
| F-9 Money in contracts | A42 |
| F-10 Fees | A5 |
| F-11 Uncalled code | A45 |
| F-12 Validators' income | A36 |
| F-13 Splitting the state | A48 |
| F-14 Time | A17, A20, A23, A24, A25, A38, A39 |
| F-15 Pace | A17, A19, A20, A23, A24, A25, A34, A38, A39 |
| F-16 Random values | A33, A49 |
| F-17 Work for faster machines | A31 |
| F-18 TEE instructions | A3 |
| F-19 The path | A19, A34 |
| F-20 Majority | none on what is true: A9, A24 |
| F-21 Machine and chain | A4 |
| F-22 Private lanes | A28, A50 |
| F-23 Preview | A11, A12 |
| F-24 The honest path | A34 |
| F-25 Validators | A30 |
| F-26 No finality | none is called final: A29 |
| F-27 Neighbourhoods | A12, A35 |
| F-28 One tree, many branches | A13 |
| F-29 Order | A49 |
| F-30 Flags and cheaters | A13, A15 |
| F-31 Ball of vines | A22 |
| F-32 The rules carry it | A32 |
| F-33 Attention | A14, A40 |
| F-34 Harmony | A13 |
| F-35 Weights | A40 |
| F-36 Calculating along | A8, A10 |
| F-37 Bookmarks | A10, A11 |
| F-38 Crossing | A22, A26, A27, A50 |
| F-39 Genesis | A30 |
| F-40 Withdrawn | withdrawn |
| F-41 Epochs ground | A32 |
| F-42 Sections | A8, A10 |
| F-43 Candidate line | A17, A18, A19, A20 |
| F-44 Governance | A32 |
| F-45 The trail; beacons, baggage and the gap | A11, A16, A18 |
| F-46 Coming in side by side | A21 |
| F-47 What is valid stands | A6, A23, A26 |
| F-48 Home and lane | A6 |
| F-49 One true path | A23 |
| F-50 An object is locked in a lane | A1, A26, A31, A49 |
| F-51 Calls in side lanes | A27, A50 |
| F-52 The limbo lane | A51 |
| F-53 Time and chance come along | A11, A25, A33 |

**The sections**

| Section | Algorithms |
|---|---|
| §1.0 | A19, A34 |
| §1.0b | A4, A21 |
| §1.0c | A8, A10, A11, A12 |
| §1.0d | A34 |
| §1.0e | A24 |
| §1.0f | A12, A35 |
| §1.0g | A13 |
| §1.0h | A30 |
| §1.0i | A14, A35, A49 |
| §1.0j | A13, A15 |
| §1.0k | A13, A22 |
| §1.0l | A32 |
| §1.0n | A14, A40 |
| §1.0o | A13 |
| §1.0p | A11, A16 |
| §1.1 | A7 |
| §1.2 | A4 |
| §1.3 | A7 |
| §1.3a | A1, A2, A4, A22, A27, A49, A50 |
| §1.4 | A1, A6, A26, A31, A41 |
| §1.4a | A1, A26, A27, A31, A49 |
| §1.5 | A1, A22, A26, A27, A28, A50 |
| §1.6 | A4, A24 |
| §1.7 | A7, A10 |
| §1.7b | A32, A51 |
| §1.7a | A33, A49 |
| §1.8 | A17, A20, A23, A24, A25, A38, A39 |
| §1.8a | A30 |
| §1.8b | A10, A32 |
| §1.8c | A17, A18, A19, A20 |
| §1.8d | A32 |
| §1.8e | A20, A21 |
| §1.8f | A23 |
| §1.10 | A29 |
| §1.11 | A2, A3 |
| §1.12 | A1, A41 |
| §1.13 | A29, A39 |
| §1.14 | A3 |
| §1.17 | A8, A9, A26, A40 |
| §1.18 | A9, A25 |
| §2.0 | A1 |
| §2.2 | A48 |
| §2.5 | A4 |
| §2.6 | A31 |
| §2.7 | A6, A35 |
| §3.1 | A7 |
| §3.2 | A7 |
| §3.3 | A7 |
| §3.4 | A30 |
| §3.5 | A32 |
| §3.6 | A7 |
| §4.0 | A45, A47 |
| §4.1 | A37 |
| §4.2 | A38 |
| §5.1 | A5, A36 |
| §5.2 | A42 |
| §5.3 | A36 |
| §5.4 | A44 |
| §6 | A28 |
| §6.1 | A43 |
| §6.2 | A43 |
| §6.2a | A28, A50 |
| §6.3 | A43 |
| §6.5 | A43 |
| §7 | A32, A44, A45, A46, A47 |
| §8 | A46 |

Without steps of their own: §0 (overview) · §0.1 (overview) · §0.2 (overview) · §0.3 (versions) · §0.4 (overview) · §1 (heading) · §2 (heading) · §3 (heading) · §4 (heading) · §5 (heading) · §9 (decisions, table above) · §9.1 (history) · §9.2 (history) · §1.0a (reasons: why it is sound) · §1.0m (definition and words) · §1.9 (the numbered rules, table above) · §1.15 (what the rules settle, and what lies outside them) · §1.16 (beside other networks) · §1.19 (the register, table above) · §2.1 (what adds up, and what limits it) · §2.3 (where time goes) · §2.4 (one root for each checkpoint: §4.1) · §6.4 (whether it is more than needed).
