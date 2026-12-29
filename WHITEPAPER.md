# AEVOR

### A Blockchain Secured by Hardware: Proof, Speed, and Private Computation

**Whitepaper — Version 2.0**

---

> **How to read this document.** Sections 1 and 2 are written for everyone — investors, operators, and newcomers — and require no technical background. Sections 3 through 12 go progressively deeper into the technology, economics, and security for readers who want the full picture. Section 13 is a candid account of what is built today versus what is on the roadmap. A plain-language glossary is included as Appendix B.

> **What is not true yet** (2026-12-29; design: [`docs/review/29`](docs/review/29_CANONICAL_DESIGN_RECORD.md), open work: [`CHECKLIST`](docs/review/CHECKLIST.md)). This text describes the goal. Today:
> nothing has run on real TEE hardware, and the software TEE used instead trusts whoever runs it; validators work side by side without a vote, tested between nodes inside one program but not yet between separate machines; speed has been measured on single small machines only, and not against other networks; every validator still calculates everything, so more validators bring more safety and not yet more speed;
> privacy is **not** built: only Public objects are accepted; validators are not paid beyond fees; contracts cannot hold money; accounts cannot change their key; there are no bridges to other chains and no Move, Rust, WASM or Solidity compiler.

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Introduction: Beyond the Trilemma](#2-introduction-beyond-the-trilemma)
3. [Proof of Uncorruption: Trust You Can Verify](#3-proof-of-uncorruption-trust-you-can-verify)
4. [The Dual-DAG: Parallel Execution at Scale](#4-the-dual-dag-parallel-execution-at-scale)
5. [Privacy: The Five Levels](#5-privacy-the-five-levels)
6. [Trusted Execution: Multi-Platform TEE-as-a-Service](#6-trusted-execution-multi-platform-tee-as-a-service)
7. [Execution: One Chain, Many Languages](#7-execution-one-chain-many-languages)
8. [Networking: Global Coordination](#8-networking-global-coordination)
9. [Economics and Tokenomics](#9-economics-and-tokenomics)
10. [Interoperability](#10-interoperability)
11. [Security Model](#11-security-model)
12. [Deployment Flexibility: Subnets](#12-deployment-flexibility-subnets)
13. [Implementation Status and Roadmap](#13-implementation-status-and-roadmap)
14. [Conclusion](#14-conclusion)
- [Appendix A: Technical Parameters](#appendix-a-technical-parameters)
- [Appendix B: Glossary](#appendix-b-glossary)

---

## 1. Executive Summary

Blockchains promised a world where value and agreements could move as freely as information — without a bank, a broker, or a government in the middle. Two decades on, that promise remains half-kept. The networks that are the most secure are slow and expensive. The ones that are fast tend to centralize power in a handful of operators. And almost all of them are radically transparent in a way that makes them unusable for the vast majority of real business, where confidentiality is not optional.

**AEVOR brings blockchain back to hardware.** Bitcoin showed that machines can secure a network, at the price of enormous energy spent on puzzles. Later chains replaced the machines by locked money and voting. AEVOR uses the sealed areas that modern processors already have: the hardware itself proves that a result is right, and better hardware makes the network faster.

**It is designed to resolve these tensions at the architectural level rather than trading one away for another,** and rests on four ideas that work together:

1. **Proof of Uncorruption (PoU)** — a new way of reaching agreement. Instead of relying on the *probability* that enough participants are honest (the model behind most chains, where you wait for "confirmations" and hope), AEVOR uses secure hardware to produce *evidence* that each computation ran correctly and was not tampered with. All others can check that evidence, which is mathematics, and go on at once. Whoever follows a result also calculates it along, so not even a broken chip can deceive the network. Trust becomes something you can check, not something you assume.

2. **The Dual-DAG** — a structure that lets thousands of independent transactions execute *at the same time* instead of single-file. Most blockchains process transactions in one long queue; AEVOR detects which transactions actually conflict, runs those in order, and everything else in parallel. Throughput grows with the hardware available rather than hitting a fixed ceiling.

3. **Mixed Privacy** — the ability to choose, *per object and per transaction*, exactly how much is public and how much is private, from fully transparent to fully confidential. A payroll system, a sealed-bid auction, and a public token can all live on the same chain, each with the confidentiality it needs.

4. **One chain, many languages** — developers can write applications in Move, Rust, or other languages, all compiling to a single common format the network executes. Teams build in the language they already know.

Underlying all of this is a working, extensively tested software foundation. The core of the system — agreement, parallel execution, state storage, and cryptography — is implemented in Rust across roughly two dozen components and validated by a large automated test suite (the current count is in the README), including end-to-end tests that run a live node and drive transactions through the complete pipeline. AEVOR is engineered as production software, not a paper design.

**For investors, the thesis is simple.** The blockchain market has repeatedly shown that whoever delivers *scalability without sacrificing security or decentralization* captures enormous value. AEVOR's approach — hardware-backed proof, genuine parallel execution, and built-in privacy — targets these together. It has not been compared with other chains yet. This document explains how it works, what is built, and what remains on the path to mainnet.

Section 13 is deliberately candid about that path. AEVOR today is a robust, well-tested core with a comprehensive surrounding architecture that is being progressively connected and hardened for public networks. We believe honesty about status is itself a competitive advantage in a field crowded with overpromises.

---

## 2. Introduction: Beyond the Trilemma

### 2.1 The trilemma, restated

The central difficulty in blockchain design is usually framed as a "trilemma": a system can be *secure*, *scalable*, or *decentralized*, and conventional wisdom says you can have at most two. Bitcoin and Ethereum chose security and decentralization, and pay for it in throughput and cost. Many newer chains chose scalability, and pay for it in a smaller, more concentrated set of validators, or in weaker finality guarantees.

The reason the trade-off feels iron-clad is that most designs share the same two bottlenecks:

- **Sequential execution.** Transactions are processed one after another so that everyone computes the same result in the same order. This is simple and safe, but it means the network can only go as fast as a single processor working through the queue.
- **Probabilistic finality.** Because no single participant can be trusted, security comes from *many* participants voting, and from the economic cost of overturning their votes. You wait for confirmations because each additional block makes reversal exponentially less likely — but "less likely" is not "impossible," and the waiting is the cost.

AEVOR's position is that these are not laws of nature; they are consequences of specific engineering choices. Change the choices and the trilemma loosens. Its reason is that security comes from many repeating and agreeing on the same work, so every gain on one side is a loss on another. Where security comes from a proof, speed from everybody working on what has come to it, and openness from nobody having to be waited for, the three no longer pull at the same rope. AEVOR has a rule for each pair that would still pull apart. It is not free of cost: a validator needs approved hardware, its maker has to be trusted, and for now every node keeps the whole state and calculates everything. The trilemma is not the only dilemma of blockchains. Section 11 goes through the others one by one, and through what a majority can and cannot do.

### 2.2 The two dimensions everyone forgets

There is also a deeper problem the trilemma framing ignores entirely: **privacy** and **interoperability**.

Public blockchains are, by default, radically transparent — every balance, every trade, every contract interaction is visible to the entire world forever. For a hobbyist this is a curiosity. For a business it is a non-starter. No company will run its payroll, its supply-chain pricing, or its treasury on a system where competitors can read everything. This single fact keeps most of the real economy off-chain.

And no blockchain is an island. Value and data increasingly need to move *between* chains, and the bridges that connect them have been the single largest source of catastrophic losses in the industry's history.

A blockchain built for the real world therefore needs to be **secure, scalable, decentralized, private, and interoperable** — all at once. AEVOR is designed around exactly that five-part goal.

### 2.3 How AEVOR approaches it

The rest of this paper develops four interlocking mechanisms:

- **Proof of Uncorruption (Section 3)** replaces probabilistic finality with hardware-verified mathematical evidence, so that a result is true at once, without a large voting overhead.
- **The Dual-DAG (Section 4)** replaces sequential execution with parallel execution, letting throughput scale with available hardware.
- **Mixed Privacy (Section 5)** and **multi-platform trusted execution (Section 6)** make confidentiality a first-class, per-object choice.
- **A common bytecode with many language front-ends (Section 7)**, a **high-performance network layer (Section 8)**, a **carefully designed economic model (Section 9)**, and **safe interoperability (Section 10)** round out a complete platform.

None of these is a bolt-on. They are designed together, which is why the same system can offer capabilities that are usually mutually exclusive.

---

## 3. Proof of Uncorruption: Trust You Can Verify

### 3.1 The core idea, in plain terms

Imagine two ways to trust that a sealed vote was counted correctly. In the first, you ask a large crowd of independent observers to each watch and vote on whether the count looked right; if enough of them agree, you accept the result. This works, but it is slow, it costs a lot to run the crowd, and it is only ever *probably* correct — a large enough, well-coordinated group of dishonest observers could fool you.

In the second, the count happens inside a tamper-evident machine that produces a cryptographic receipt: a piece of mathematical evidence proving *this exact computation ran, unmodified, inside a genuine secure environment*. Anyone can check the receipt. If it verifies, the result is correct — not "probably," but as a matter of cryptography and hardware.

**Proof of Uncorruption is the second model applied to a blockchain.** Modern processors from Intel, AMD, ARM, RISC-V, and AWS include *Trusted Execution Environments* (TEEs) — secure enclaves that isolate a computation from everything else on the machine, including the machine's own operator, and can attest (cryptographically prove) what code ran inside them. AEVOR uses these enclaves to execute transactions and produce attestations that the execution was correct and untampered. Validators verify these attestations and can go on at once; nobody votes. The attestation is not the only witness, though: whoever follows a piece of work also calculates it along, live, beside its own (Section 3.3a).

The name says it precisely: rather than proving *who* did the work (as in Proof of Work) or *how much stake* backs it (as in Proof of Stake), AEVOR proves the work was **uncorrupted**.

**Why it adds up.** Validators run the same accepted software by the same rules, each in a sealed environment and each on what has come to it. Think of identical sealed laboratories: to trust an experiment you check the seal and go on. Those who follow it repeat it beside their own work, so that a broken seal deceives nobody (Section 11). Within one type of TEE even the fingerprint of the software is the same; between types, Intel and AMD for example, only the results have to be.

| | What makes a result trustworthy | What hardware is for | What it costs |
|---|---|---|---|
| Proof of Work (Bitcoin) | Computing effort that would have to be repeated | Solving puzzles | Energy for work that has no other use |
| Proof of Stake (Ethereum, Sui) | Validators with enough locked money agree | Running the software | Every result waits for enough signatures, and the work is done by all |
| **Proof of Uncorruption (AEVOR)** | A proof signed by hardware, which anyone can check | Proving the result, and speed | Trust in the maker of the chip and in the accepted code |

In that sense it is a featherweight Proof of Work: hardware proves work in both, but here the proven work is the useful work itself, and checking it is light.

### 3.2 Why this matters

Two consequences follow, and they are the heart of AEVOR's value:

**A result is true at once.** Correctness is established by verifying an attestation rather than by accumulating votes over many blocks. There is no moment at which AEVOR calls something "final": the chain only goes forward, a result is true by its proof, and trust in it grows with everybody who follows. There is no need to wait for a long series of confirmations to drive the probability of reversal down — the attestation either verifies or it does not.

**Security scales differently.** In a purely vote-based system, more security means more validators voting on everything, which slows the system down — security and speed are in direct tension. Under PoU, verifying a hardware attestation is cheap, nobody waits for anybody's vote, and one honest validator who calculates along is enough to expose something false. By design those who calculate along share it out among them, so that room can grow with the network. That sharing is not built yet: today every validator calculates everything (Section 4.5).

**Hardware becomes the multiplier.** Nobody leads, nobody waits for the slowest, and nothing is voted on before it counts. A validator with more cores does more work and earns more; by design the network's capacity grows with every machine that joins, up to what one node can check, receive and store (Section 4.5). Stake does not decide what is true. It is lost by whoever is proven wrong.

### 3.3 Security levels: how long an application waits

Not every application needs to wait equally long. Buying a coffee and settling a billion-dollar contract sit at very different points on the risk spectrum.

AEVOR describes how widely a transaction has been confirmed with **security levels**, from *Minimal* to *Full*: 2%, 10%, 33% and 67% of the stake (designed; not shown by the node yet). They are information for applications and wallets, which decide which level to wait for. They do not affect consensus: validity comes from verified attestation, and the network runs the same way at every level.

### 3.3a The path: the fastest first, the others by checking

Validators are not equally fast, and AEVOR does not pretend that they are. **The fastest goes ahead as fast as it can.** Nobody holds it back, and it waits for nobody. The others come after it in the order of their speed. Each checks for itself, and a slow one holds up nobody.

This works because there is only one true path. The same software on the same state gives the same result, so everybody who calculates truly arrives at the same place without having to agree on it first. **Trust grows with every validator that arrives,** and with the stake of those who chose to back it. When it is enough is for each user to decide: one acts on the first proof, another waits for a third of the stake or for a checkpoint. Checkpoints are there to show how far things are, not to hold them up. What is true stays true; it does not become invalid later.

**The obvious attack is to be the fastest and go the wrong way,** hoping that somebody trusts the result before anybody else has checked it. It will be tried again and again, and we would rather name it than hide it. Nobody true follows, because their own check gives something else, and the first of them to arrive exposes it. Nor does it help to have a majority: 51% of the stake cannot turn a wrong result into a right one, because nobody asks for a majority: the proof is either there or it is not. Those with more than half can slow how quickly trust grows, and have their say in who is on the list. They cannot take money, make money or change what is true. (What is left to them if they cheat together: Section 11.) The one who can be hurt is somebody who trusted a result that nobody had checked yet, and so an application should show how many have. Whoever was at the front pays more than anybody else for going wrong.

**What it stands on:** that everybody goes by the proof and not by the number of those who agree, that the hardware keeps its key, and that the accepted code is right. A fault in that code would look right to all; against it stand public source code, reviews, and a waiting time before new code counts.

(In the node since December 2026, but for the higher penalty for going first.)

### 3.3b Computed on the machine, signed onto the chain

A lane is an environment that governance has approved and that everybody can reproduce: a platform at an accepted version. Its rules are fixed before anything runs: which objects come in, in which order, and how each is treated. Each validator has a copy of it, its home, calculates there what has come to it, and follows others beside that. Whoever takes in the same gets the same result.

That calculation happens on the machine. **What goes on the chain is signed,** always, by whoever made it. Nobody waits for the signature of anybody else: the fastest calculates, signs its own work and goes on, and the others add theirs when they get there. Signatures say who stands by a result. They are not part of the calculation, so no number of them can change it.

**Who signs, and when.** The user signs each object it unlocks, once, and every validator that gets it looks at that signature. A validator signs each piece of its work, one signature for thousands of payments, and at a checkpoint the state it comes in with. It never signs payment by payment for others, and its signature never stands in for the user's: it says *I have calculated this*, not *the owner wanted this*.

(Within a single node today, its own signing still takes turns with its own work; it is to get a path of its own.)

### 3.3b1 The path of an object

Everything on the chain is an object: money, a contract and what it stores, a thing that belongs to somebody, a vote. An object is **locked in a lane.** All validators of that lane store it, and none of them holds or controls it. Whoever it belongs to, who need not be a validator or run a node, **unlocks it by signing:** this object, in this version, is to do this. The signature is gossiped to the lane. Any validator there calculates it, the others get the same because their environment is the same, and it is locked again in its next version. It can switch lanes.

**How everything enters.** One rule holds for payments, calls and everything else. What is signed goes to the lane and is passed on there before anybody works on it. Each version of an object can be used once, so nothing is spent twice and no call runs twice, however often it is sent. Whoever is ready takes it up, and if one validator does not, the next one does; so none can hold anybody up. Where many use the same thing, everybody works out the same order: what had been seen before comes before, and where two came at the same moment, a random value that nobody knew picks.

**From one lane to another** everything takes the same way:

1. **Declared:** its user signs, and a validator of the lane enters it.
2. **Locked:** it is away here and not yet there, in exactly one place.
3. **Looked at:** the other side sees it on its way, and can calculate it along.
4. **Arrived:** the checkpoint that takes it in carries it across. A payment always arrives. What asks something of the other side is answered there, or sent back from there.

**Side lanes.** A call to a contract takes what the caller gives, the contract, and every other contract it needs, from whatever lane, into an *execution lane*. It runs there to its end, and everything comes back with the checkpoint. Calls that touch the same contract run one after the other, all others side by side. A loan and private work (Section 5.3a) go the same way. The whole path of a call is one signed graph, the Execution DAG.

**The limbo lane.** Governance can take a lane off, for example because its hardware has turned out to be unsafe. Then the validators hold its objects in a limbo lane. Nothing happens to them there. Their users sign them into an approved lane, and with the next checkpoint they are there.

A checkpoint takes in only what somebody has calculated along. So something false is seen while it is still outside, and nobody can have relied on it. The price is small: whoever receives something in another lane can use it one checkpoint later. (In the node since December 2026, but for private work and for what is seen beforehand in previews. Until then every account was tied to one validator, which was never meant to be so. One test of things that cross between lanes while others fall silent still fails; the rule is settled, the fault in the program is not found yet.)

### 3.3c Preview: honesty that can be seen (designed, not built)

The rules for handling data are the same for everybody. So a validator can show, while it is still working, what it works on, how far it has come, and a fingerprint of the state it has reached. Others compare it with their own. If it matches, they know that it is right, because they have the same result themselves. If it does not, it stands out at once.

This changes *when* a cheater is caught. Elsewhere, and in AEVOR today, a wrong result is found when it arrives. With previews it shows while it is being made, before it is on the chain and before anybody could trust it. The first to notice tells the others, each checks for itself and passes it on, and the news runs through the network as fast as messages travel. Nobody has to vote, and nobody is in charge.

A preview is a bookmark, not a fork. It marks a place in the calculation and the state there, and nobody leaves its own path for it. From any bookmark others can calculate a section, many of them at the same time at different places, and each says which it has done. So nobody has to follow a branch from its beginning, most of it has been looked at already by somebody, and the limited attention of each is enough for all together. Sections join where the state at the end of one is the state at the beginning of the next.

A preview is off the chain. Nobody waits for it, and what is private stays private in it. It is an alarm and not a judgement: only the proof decides who is right, a false alarm goes no further than the first who checks it, and nobody is punished on a preview alone.

### 3.3d The honest path has nothing to fear

An honest validator takes in what is there, follows the rules, and gets the result that everybody honest gets. It does not have to know who else is honest, and it does not have to ask. A false one can calculate something else, sign it, and find others who follow. Then they are together on a path that exists only for them, a delusion they share. It takes nothing from the honest path, which does not have to fight it, outvote it, or wait for its end. It simply goes on.

**Whoever drops out stalls nobody.** A validator that loses its connection is noted, as a cheater is. The others do not wait for it and need nothing from it: whatever it had shared, the lane has. It works on what it can meanwhile. If it is back within the margin that the rules set, it comes in with the next checkpoint; if not, it is out for this one. (Measured in December 2026 with four validators in one program: all others had a payment 34 milliseconds after it was signed, and 32 when one of the four was gone. A message took 30.)

**Seen, dropped and slashed at once.** A cheater stands out immediately. The honest path stops counting it in the same moment, and the honest validators on that lane put the proof on the chain, which takes its stake. It is not blocked from the network; whoever has recognised it ignores it, and true work it does afterwards counts like any other. The cheater may go on along its false path and believe that nothing has happened. But when it tries to come back, it has been slashed already. This is quick and still not rash, because it takes a proof that anybody can check in a moment and that does not get better by waiting. For the same reason an honest validator cannot be punished as a cheater: there is no proof of it.

In other networks honesty is a hope: that enough are honest, and that the many are not wrong. Here it is a property of the calculation. One honest validator is as right as a thousand, and a thousand false ones are no more right than one. That is what *uncorrupted* means: not that nobody tries, but that it does not reach the path.

(In the node since December 2026: a validator keeps to its own calculation, whoever confirms something else, and two pieces of work with one number cost stake. Still to come: stake lost for a false result.)

### 3.3e The rules carry it, and validators are registered once

Governance settles the rules of a lane: its environment, its version, how data is taken in and handled, and that the proof decides. These are not advice; they are what makes a lane a lane. Whoever does not keep to them is not on it. That is a breach of the rules and no danger to the design: it shows, it is ignored, and it costs stake. Hardware that is broken is out until it has been repaired and approved again.

Many networks choose a new set of validators for every epoch. AEVOR does not. Governance settles what a validator needs: an approved environment, a stake, the rules of that network. Whoever is accepted goes in with the checkpoint that takes in its registration, and stays. It stops being a validator only by leaving or by a proof of cheating. Whoever is away for a while stays registered and takes part again when it is back.

An epoch is a measure, as a metre is one. It says how long stake is bound or how much notice a change has. Nothing begins, ends or waits because of it. A newcomer may start at once because it cannot do any harm that others could not: it can make nothing false true, and its stake is there from the first moment. (Designed. Today a newcomer still waits for the next epoch. A highest number of validators there is not any more.)

**Checkpoints weave, epochs ground.** Checkpoints are fast, one turn of the vine after another. The epoch is the ground on which governance stands: the numbers and rules it settles hold for a whole epoch, so everybody who calculates along has the same. Those drawn to look at a strand share it out in sections: each section is calculated by several of them, and all together cover the strand (designed, not built).

**The candidate line.** Who establishes a checkpoint? The first to get there on a path that can be verified. Validators race, and so that they do not collide at the end there is a line shortly before the checkpoint. The fastest on the true path that crosses it is the candidate; nobody is chosen and nobody leads. All who come there on the true path fall in behind it and say so, which makes one list, the same for everybody; if the candidate is dropped, the next is there already. The fastest is never unchecked: it leaves beacons on its way, and whoever reaches that place holds its own state against them. Those behind never slow it down. Nor does a checkpoint hold anybody up: all come in side by side, each with the strands it has already checked on its way, and only what is still missing is calculated, in parallel. The order in which they come changes nothing. The others go behind it, and they do not follow blindly: each calculates its own path and holds the one in front against it, all the way. Nobody signs for another and nobody waits for signatures; confirmations add up by themselves as the others arrive. With the checkpoint the picture of where everybody was is locked in. It is the rail for those who come later and for whatever branches off. If two come head to head, one is picked at random, each with the same chance. If the one in front is false, nobody honest follows, and the next is there already. Whoever knows the candidate and competes all the same loses stake. How far ahead the line lies follows from how long word takes round the world. *One true path:* connections can break, but the network does not split. Everybody goes on, nobody waits, and there is one row of checkpoints. Who is in is settled checkpoint by checkpoint. Whoever keeps to the rules may show itself again after a silence; whoever breaks them is dropped for this checkpoint and can be in again with the next. Whoever was not there comes in, never those who were. *What is valid stands:* a valid payment that others in its lane have is transmitted: the lane holds it, not the one validator that wrote it down first. It is not made again, also when its home was not heard by all for a while. What a validator has shared with nobody was never transmitted, and the sender can see that: whether it is shared, with whom, and how many have it. (In the node since December 2026, but for the previews and that penalty.)

**Governance runs on the same path.** A proposal is an object, and so is each vote. They travel through the same lanes, are seen in the same previews, and are counted by everybody who follows. For now 80% are needed. This is not the 51% problem of other chains: there a majority decides which history is true, here votes decide which rule holds from now on. Whoever does not want to go along can continue by the old rules. That is a true fork, open to everybody, and nothing past is changed by it.

### 3.3f Neighbourhoods, and one tree of many branches (designed, not built)

AEVOR is an open network in which everybody passes on what is new. Whoever has something tells a few validators around the world; each of them tells those nearest to it, and it ripples outward. Nobody assigns groups. **Neighbourhoods arise by themselves,** from who reaches whom first, and they change with the network. A share of far connections, drawn and not chosen, always remains, so that nobody ends up on an island or surrounded by cheaters.

Neighbours receive mostly the same things in mostly the same order, so their calculations stay close. Where they differ, they compare fingerprints of their state branch by branch, find the place, and patch only that piece. The order in which something arrives never changes a result.

What every validator has done, its strand, is **a branch of one tree,** and only that validator writes to it. Validators follow the branches of others along with their own, and sign off as they go: this branch, checked up to this place. Nobody signs everything, and never all at the same moment. Where few are watching, more are drawn. A checkpoint is the picture of all these branches: everybody sees where everybody is, and nobody waits for it.

**Everybody looks forward.** Nobody goes over the past again. The fastest signs far ahead, the others sign where they are, and what is past is contained in that, because each came through it. Everyone sees only a part of the edge where the network is growing. These parts overlap, and where they overlap they match, since there is only one true path. Laid together they give a picture that no one has alone, and that grows with everyone who comes. This picture is itself a part of the security: whatever is false does not match in it, and is seen there and then.

**Attention is limited.** Nobody can watch everybody. If all watched whoever is fastest, the fastest cheater would have the eyes of all, and nobody would look elsewhere. So speed counts only as far as it is proven, and compared with one's own. A validator watches first those who have had the same results, keep its pace and are near. Nobody gets more than its part of the attention. And a share is always drawn by lot, because whoever watched only those who agree with it would never notice that all of them are wrong. How much each of these counts is not written down once and for all: it is found by running the network, and governance keeps the official values up to date, epoch by epoch. Attention is not trust: whether something is true is decided by its proof, whatever the weights.

**Flags.** Validators warn each other when they see something wrong. Flags are small, signed, and go before everything else, so that no flood can cover them. A cheater is not shut out of the network, because somebody would have to decide and enforce that. Whoever has recognised it ignores it, its stake is taken on proof, and the checkpoint keeps the picture of who was where.

**A ball of interwoven vines.** Every validator has a strand that grows at its own pace. Outside, where it grows, there is room. With every checkpoint the strands cross once more, and what lies beneath is drawn tighter, because each new layer names and signs what is under it. To change something old, everything woven over it would have to be made anew by all who signed it. A false strand is not woven in at all. This is why AEVOR needs no moment called final: everything becomes firmer all the time, and how firm can be counted.

**Order without ruling over it.** Many networks spend their effort on agreeing in which order things arrived. A fair order of arrival for everybody cannot be had: it was shown in 2020 that even sensible single orders can contradict each other when put together ([Kelkar et al.](https://iacr.org/archive/crypto2020/12171344/12171344.pdf)). Nor is one needed for what belongs to one person: that person gives the order, by signing one version after the other ([Guerraoui et al.](https://arxiv.org/pdf/1906.05574)). So AEVOR does not interfere. For what many use, the order follows from what the strands name. And what a validator looks at first follows from who is closest to it: in results, in pace, and in distance. In this way as much of the tree as possible is being checked at any moment, by many, while everybody works forward.

The parts of this are known from research. Putting them together in this way, on proof by hardware, is AEVOR's own design. It has not been simulated or built yet.

The tree begins at genesis, and genesis is a document. It says which rules and environments hold, who has what, and who is a validator first. Whoever releases it launches the network, at once; anybody can, and one validator is enough. Its fingerprint is the name of the network, and everybody works out the same first state from it. Whoever released it has no special right afterwards.

(Today every validator sends to all others itself, which works for some 65 of them, and confirms whole checkpoints.)

### 3.3g AEVOR in exact terms

For readers who want to place it. This is the design (version 3); what of it runs today is in Section 13.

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

In one line: **validity by proof, order by ownership, convergence by gossip, confidence by accumulation.**

### 3.4 What PoU is not

PoU does not ask you to trust any single hardware vendor blindly. AEVOR verifies attestations against the published trust roots of each platform (for example, the platform's certified signing chain), supports multiple independent hardware families so that no one vendor is a single point of failure, and can require agreement *across* different platforms for the strongest assurance. The security argument rests on the combination of well-understood cryptography, published hardware roots of trust, and cross-platform corroboration — not on faith in one company.

The check of a proof is mathematics, but it is not mathematics alone: it relies on the maker of the chip having built the sealed area well, and on the accepted code being right. Bitcoin does not need the word of a chip maker, admits everybody, and has run in the open since 2009; in this it is stronger. AEVOR answers with several independent makers, minimum versions, a list of accepted code, and by running a random part of the work again on another platform (designed, not built).

It is also worth being precise about the current state. Validators already accept each other's work by checking its evidence instead of repeating it. That evidence comes from AEVOR's software TEE so far, which proves nothing against the operator of its machine; nothing has run on real TEE hardware. Nobody votes on results any more; validators work side by side, so far between nodes inside one program (Section 13.2c).

---

## 4. The Dual-DAG — Plus a Third, VM-Specific Structure: Parallel Execution at Scale

AEVOR's parallel-execution core has two structures, at two different granularities — this is the **Dual-DAG** the section title names, and it is what most of this section describes. A third, narrower structure — the **Execution DAG** (Section 4.6) — sits inside it specifically for cross-contract call tracking within the VM. It is not a competing or redundant design: it exists because nothing *outside* bytecode execution makes a call in the first place, so it is the one structure that is inherently VM-specific rather than something the other two simply don't yet cover. Some readers will find it natural to call the whole picture a "Triple-DAG"; either description is accurate — what matters is the distinction each structure actually draws, not the count.

### 4.1 The problem with single-file processing

Picture a supermarket with one checkout lane. No matter how many customers arrive, they must queue and be served one at a time. Adding more customers does not add more capacity; it just lengthens the line. This is how most blockchains work: transactions are ordered into a single sequence and executed one after another, because that guarantees everyone computes the same final state.

The insight AEVOR builds on is that **most transactions do not actually interfere with each other.** If Alice pays Bob and, at the same moment, Carol pays Dave, these two payments touch completely different accounts. There is no reason they must wait in line behind one another — they could be processed simultaneously, like opening a second and third checkout lane. The only transactions that genuinely must be ordered are those that touch the *same* piece of state.

### 4.2 The Micro-DAG: running independent work in parallel

AEVOR's execution engine begins by analyzing each transaction to determine exactly which pieces of state it reads and writes. From this it builds a **Micro-DAG** — a map of which transactions depend on which others. Transactions with no shared state have no dependency between them and can run in parallel; transactions that touch the same object are linked and ordered.

Crucially, AEVOR settles conflicts by **order before execution, not rollback after.** Some parallel systems optimistically execute everything at once and then undo (roll back) whatever turns out to conflict — which wastes work and adds complexity. AEVOR detects conflicts *up front*: if two transactions touch the same object, the second runs after the first, in an order that is fixed before either runs. Nobody has to send a transaction again because somebody else used the same object. No speculative execution, no rollback, no wasted computation. All others are provably independent and run simultaneously with deterministic results.

This design has a property that matters enormously for scale: **finding the order is cheap.** One pass over what the transactions declare is enough; they are not compared with each other pair by pair, so the work grows with their number and not with its square.

The same rule holds for every kind of transaction: two depend on each other if one changes what the other goes by. A program goes by the objects it declares. A payment goes by its sender's account and nothing else, because what it pays is added to the receiver, and additions can come in any order. So payments of different senders run at the same time and those of one sender one after the other. Staking and deployments still run one after the other; they are to follow.

### 4.3 The Macro-DAG: producing blocks without a bottleneck

There is a second bottleneck in conventional designs: **block production**. Many chains elect a single leader to produce each block, one at a time. That leader is a throughput ceiling and a point of centralization.

AEVOR's **Macro-DAG** removes the single leader. Multiple validators can produce blocks concurrently, each in a chain of its own, called its *strand*. Each piece of it names the one before and what its maker had taken in of others, which makes a directed graph rather than a single chain. That graph gives one order for everybody, and each version of an object can be used only once, so every node gets the same state in whatever order things arrive. There is no leader election bottleneck and no ambiguity about the result.

Together, the Micro-DAG (parallel *transactions*) and the Macro-DAG (parallel *blocks*) form the **Dual-DAG**: parallelism at both the transaction and the block level.

### 4.4 The Uncorrupted Frontier

The advancing edge of the Macro-DAG — the current agreed-upon state — is called the **Uncorrupted Frontier**. It is the newest checkpoint with the proven strands on top of it. AEVOR continuously checks this frontier for corruption: if any part of the attested state fails verification, it is detected and flagged rather than silently accepted. This frontier is where Proof of Uncorruption and the Dual-DAG meet — the frontier advances only with work that carries valid attestation.

### 4.5 Why throughput scales with hardware

The significance of the Dual-DAG is that it removes the fixed ceilings. There is no single queue, so adding processor cores adds real capacity. There is no single block producer, so adding validators adds production capacity. Truth is established by verifying attestations rather than by accumulating confirmations, so nobody waits longer as the network grows.

**What limits it today.** Every validator calculates everything that the others do, and so none can be deceived. It also means that the network as a whole can do what one validator can check and calculate, however many there are. In the first measurements of the present design (December 2026, one machine with two cores) four fifths of that work was looking at the signatures of users. Ways to more: more cores, which help almost in full; one signature for several payments of the same user; sharing out the calculating in sections (designed); and sharing out the signatures as well, which costs a little of the safety and is not decided. The design record goes through them one by one, with what each costs (`docs/review/29`, §2.0).

We are deliberately not quoting a specific transactions-per-second figure in this document. The honest reason is that meaningful throughput numbers must be measured on representative production hardware with multiple cores, and AEVOR's public performance benchmarking is part of the testnet phase (Section 13). What we can state is the *architectural* claim, which is still to be measured: AEVOR's design removes the three structural bottlenecks — sequential execution, single-leader block production, and multi-confirmation finality — that cap throughput in conventional chains. Performance grows with the resources committed rather than hitting a wall. Quantifying that growth precisely, on real hardware, is exactly what the next phase is for.

Several more specific architectural properties are already established by the repository's own reproducible benchmark suite, and are worth stating even without a headline number attached, because they shape *how* the system should be operated rather than merely *how fast* it is:

- **A block has a genuine sweet-spot size, and it is a cache effect, not a tuning preference.** Applying a batch of settled state to storage is proportional to the batch's size; at small-to-moderate batch sizes that work stays resident in cache, and past a certain size it spills out and slows down per-transaction. The correct operational response is not a different data structure — it is working in many moderately-sized pieces rather than fewer, larger ones, which is precisely what the Dual-DAG already encourages.
- **One state tree serves every role.** Earlier versions kept two: a sorted tree that applied whole blocks quickly and proved slowly, and a sparse tree the other way round. They gave different roots for the same data, so validators could not have mixed them. The present tree skips empty branches: its cost follows the number of changes, a proof takes a walk of about twenty steps at a million entries, and it also proves that something does not exist.
- **A post-quantum signature is paid for by whoever chose it.** Its size is priced byte by byte. Every validator checks it, though, as it checks every signature of a user, so its cost in time is borne by all. (Earlier editions said that no other validator pays anything extra, because the attestation covers the signatures. Since whoever follows calculates along, that does not hold any more.)
- **Security-level selection costs confirmation latency, not steady-state throughput.** An application that waits for a higher level waits for more confirmations; it does not slow down the rate at which the network processes work. Throughput and the trust somebody waits for are independent knobs, not a single trade-off.
- **Calculating along can be shared out, and that is how the ceiling is to be lifted** (designed, not built). As long as every validator goes over everything, the network can do what one validator can check. That is the case today. One honest validator that finds something false is enough, because everybody can go over that one place. So those who calculate along can divide the work into sections, each section calculated by several of them, drawn by lot. For programs that calculate for long this brings nearly as much as there are validators to share it. For plain payments it brings little by itself, because the signature of each is looked at by everybody.

The one measurement this section deliberately does not include is aggregate, multi-machine throughput. That validators work side by side is a genuinely multi-machine property — each on its own hardware — so it can only be honestly measured on a real multi-validator deployment, not modeled from a single machine. That live measurement is correctly scoped to the testnet phase alongside the rest of production-hardware benchmarking, not asserted here ahead of it.

### 4.6 A third structure: the Execution DAG

The Micro-DAG and Macro-DAG describe *what may run in parallel* and *how blocks are produced concurrently*. A state root — the commitment the Uncorrupted Frontier ultimately advances by — proves *where execution ended*, but nothing about the causal path taken to get there. For a network whose central claim is that computation was *uncorrupted*, not merely that it landed on a correct-looking final state, that gap is real: a verifier holding only the state root cannot distinguish a correct execution from a different route to the same destination.

AEVOR closes it with a third structure, the **Execution DAG**: a record of which transactions and cross-contract calls actually executed, and which causally depended on which. Its commitment is bound into the same attestation digest as the outcome, so an attestation for the right final state reached by a different causal path fails to verify. This structure is inherently specific to the VM, and not because the Micro-DAG or Macro-DAG exclude it — objects do not call other objects, and blocks do not call other blocks. Only bytecode execution makes a call, so the VM is necessarily the only component that can produce this record.

The commitment is one hash over all recorded calls and dependencies, in the order in which they stand. Programs that ran at the same time are each recorded on their own and put together in that order, so parallel execution needs no waiting and every node arrives at the same value. A call that happens twice is recorded twice.

As of this writing, the Execution DAG's structure, commitment scheme, and attestation-binding seam are implemented, tested, and wired into the node's production execution path: the VM records each call as it executes, and the resulting commitment is signed with the result — confirmed by tracing the real call sites, not inferred from a commit message. What remains open, and is tracked separately because it is a genuinely different question, is hardware-attestation *fidelity*: the node gathers hardware evidence when the machine provides it, but does not yet place execution inside an enclave itself. Closing that gap is Section 13's top priority; it is not a further step in this structure's own completion, which is done. We note this precisely, consistent with this document's general policy of stating status honestly (Section 13).

---

## 5. Privacy: The Five Levels

### 5.1 Privacy as a property of objects

On AEVOR, the unit of state is the **object** — a token balance, a contract's data, an NFT, a record. Privacy is a property of each object, decided by its owner and enforced by the system. This is the key design decision: privacy is not a separate side-chain or an afterthought bolted onto transparent state. It lives in the core data model. Every object carries a privacy level, and the execution and hardware layers enforce whatever that level requires.

Because the choice is per-object, a single application — even a single transaction — can mix public and private data freely. A trade can reveal that it happened and settle publicly while keeping the price confidential. This is **Mixed Privacy**, and it is what makes AEVOR usable for real business rather than only for fully-public applications.

### 5.2 The five levels

AEVOR defines a spectrum of five privacy levels, from fully transparent to cryptographically secret-shared:

1. **Public** — fully transparent, like a normal public blockchain. Anyone can read the object. Ideal for public tokens, open governance, and anything meant to be verifiable by all.

2. **Protected** — visible, but with access controls and selective disclosure. The object's existence and structure are known, while specific fields can be revealed only to authorized parties.

3. **Private** — the object's contents are hidden from the public; only authorized parties can read them. Suitable for confidential records where existence may be known but contents must not be.

4. **Confidential** — the object's data is processed *inside a secure enclave* and never exposed in the clear to anyone, including validators. This is where trusted execution (Section 6) does its work: a Confidential object can be computed on without ever revealing its contents. Payroll, private balances, and sensitive business logic live here.

5. **Secret-Shared** — the strongest level. The object's state is mathematically split across multiple independent parties so that *no single party ever holds the whole secret*. Computation happens across the shares without reconstructing the plaintext anywhere. This is the level for the most sensitive multi-party scenarios — sealed-bid auctions, threshold-controlled treasuries, dark-pool settlement — where even a single trusted enclave is not enough and trust must be distributed.

### 5.3 How the strongest levels work: TEE and MPC

The two strongest levels rely on two complementary technologies:

- **Confidential** objects use **Trusted Execution Environments** — secure hardware enclaves (Section 6). The data is decrypted only inside the enclave, computed on, and re-sealed; it is never visible outside.

- **Secret-Shared** objects use **secure multi-party computation (MPC)** — a cryptographic technique where several parties jointly compute a result over data that is split among them, without any party seeing the others' inputs. Because AEVOR treats this as an object-level property, secret-sharing is a *native* capability of the state model, not something each application must reinvent.

AEVOR supports secure multi-party computation in two distinct modes, which is a subtle but important design point:

- **Native object-level MPC** — the Secret-Shared level above, built into the core state model in the platform's own code. Standard secret-shared object state gets strong guarantees automatically.
- **Application-level MPC** — for arbitrary custom multi-party computations that an application defines itself, invoked through the execution layer. This mode handles the general case where a developer needs bespoke joint computation beyond standard secret-shared objects.

Keeping these two modes distinct means simple cases are simple (use a Secret-Shared object) while advanced cases remain possible (define an application-level computation).

### 5.3a Private lanes beside the public path (designed, not built)

Work on private objects costs more to compute, and nobody else should have to wait for it. So it runs on a private lane, and goes out of the public path and back in **as a signed object,** without interfering with anything:

1. **It leaves with a note** that everybody can see: these objects are away, until this time at the latest. From then on they are locked.
2. **It runs beside,** on a lane that a validator offers for such work, at its own pace. Everything else goes on, checkpoints included.
3. **It comes back with its proof,** and the next checkpoint covers it. If it does not come back in time, the lock ends and the objects are as they were.

An object is always in exactly one place, so there can never be two results. The higher price pays for the work and for the length of the lock. What is private is decided by the object, never by the lane it runs on.

### 5.4 What this unlocks

Mixed Privacy is what lets genuinely useful, confidential applications run on a public, verifiable network: confidential payments and payroll; sealed-bid auctions where bids stay secret until reveal; over-the-counter and dark-pool trading where order flow is protected; private voting; multi-party treasuries where no single custodian holds the keys; and confidential business logic between competitors who need a shared, trusted computation without exposing their data to each other. These are not fringe cases — they are most of the real economy, and they are precisely what fully-transparent chains cannot serve.

---

## 6. Trusted Execution: Multi-Platform TEE-as-a-Service

### 6.1 Five hardware families, one interface

Trusted Execution Environments are the hardware foundation beneath Proof of Uncorruption and the Confidential privacy level. AEVOR is designed to work across **five independent TEE platforms**:

- **Intel SGX** — enclave technology on Intel processors.
- **AMD SEV** — secure encrypted virtualization on AMD processors.
- **ARM TrustZone** — secure-world execution on ARM processors.
- **RISC-V Keystone** — open enclave technology on RISC-V.
- **AWS Nitro** — secure enclaves in Amazon's cloud.

Supporting multiple families is a deliberate resilience choice. If any one platform were the sole foundation, a flaw in that platform — or reliance on a single vendor — would be a systemic risk. By spanning five, AEVOR ensures no single hardware vendor is a point of failure, and it can require agreement *across* platforms for its strongest assurance.

### 6.2 Genuine attestation, verified against real roots of trust

For each platform, AEVOR performs *real* cryptographic verification of attestations — not a placeholder. Each platform's attestation is checked against that platform's published root of trust and security requirements. Malformed, unsigned, stale, or tampered attestations are rejected. Attestations from different platforms can be cross-checked to confirm that independent hardware produced consistent results. This per-platform verification, grounded in each vendor's certified trust chain, is what makes the "uncorrupted" claim meaningful rather than assumed.

### 6.3 Behavioral consistency

A subtle but essential requirement: a computation must produce **identical results on every platform**. If the same contract behaved differently inside an Intel enclave than inside an AWS enclave, the network could not agree on outcomes. AEVOR is designed for behavioral consistency across all five platforms and verifies that independent enclaves reach the same result — so the choice of hardware is an operator's concern, never a source of divergence in the ledger.

### 6.4 TEE-as-a-Service

Beyond securing the chain's own execution, AEVOR's trusted-execution layer is designed to be offered as a **service**: a marketplace of confidential compute. Applications — and potentially external users — can request secure computation with quality-of-service guarantees, health monitoring, failover across a mesh of providers, cross-network coordination, and features aimed at enterprise needs such as auditability and data-residency controls. This turns the validator network's secure hardware into a broadly useful confidential-computing resource, and it is a distinctive potential revenue and utility dimension for the platform.

### 6.5 Anti-snooping

Even inside a secure enclave, subtle side channels (timing, memory access patterns, network traffic shape) can leak information. AEVOR's design includes anti-snooping measures — traffic obfuscation and side-channel protections — to harden confidential execution against these more sophisticated attacks. The strength of these protections is configurable, so applications can trade a little performance for a lot of additional privacy when they need to.

---

## 7. Execution: One Chain, Many Languages

### 7.1 The problem with picking one language

A blockchain's smart-contract language is one of the biggest factors in whether developers adopt it. Force everyone onto a single, unfamiliar language and you shrink your potential builder community to those willing to learn it. Yet most chains do exactly that.

### 7.2 A common bytecode with many front-ends

AEVOR takes the approach of a modern compiler toolchain. At the center is a single **canonical bytecode** — a compact, deterministic instruction format that the network actually executes and agrees on. Around it sit multiple **language front-ends**: developers write in the language they prefer, and each language compiles down to the same shared intermediate representation and then to the canonical bytecode.

The planned front-ends include:

- **Move** — a resource-oriented language designed for safe digital assets.
- **A Rust-based dialect** — for teams already fluent in Rust.
- **A WebAssembly path** — opening the door to a range of mainstream languages (such as C, C++, and others that target WebAssembly).
- **EVM compatibility** — a path for the large body of existing Ethereum/Solidity contracts.

The initial priority is Move, the Rust dialect, and the WebAssembly path.

### 7.3 Why bytecode is the right foundation

Choosing a common bytecode as the thing the network agrees on — rather than any one high-level language — is what makes the multi-language vision work, and it is tightly connected to the rest of AEVOR's design:

- **Determinism across hardware.** Because the same bytecode must produce identical results inside every one of the five TEE platforms, the execution format has to be small, precise, and fully deterministic. Bytecode meets this bar; arbitrary native code does not.
- **A small trusted base.** The less code that must run inside secure enclaves, the smaller the security-critical surface. A compact bytecode interpreter keeps that surface minimal.
- **Uniform enforcement.** The object model, the five privacy levels, gas metering, and the hardware guarantees are all enforced at the bytecode/execution layer — so they apply identically no matter which language a contract was written in. A privacy level or a TEE-execution request is a property enforced by the execution layer, and every front-end simply expresses it in its own syntax.

The result: developers get language choice, and the network gets a single, deterministic, secure execution target.

---

## 8. Networking: Global Coordination

A blockchain that executes transactions in parallel is only as fast as its ability to move data between validators. If the network layer cannot keep up, parallel execution is wasted. AEVOR's networking is therefore designed to match the throughput the Dual-DAG makes possible.

The design includes several complementary capabilities:

- **Topology-aware routing** that aims to use available bandwidth efficiently rather than naively broadcasting everything everywhere.
- **Zero-copy, RDMA-style transport** for high-throughput data movement between well-connected nodes, minimizing the overhead of copying data through the operating system.
- **Gossip-based propagation** for spreading blocks and transactions across the network, built on real, tested transport.
- **Erasure-coded data availability** — data is encoded with redundancy (using Reed-Solomon coding) so that the network can recover it even if some pieces are lost, without every node storing everything.
- **A pluggable transport layer** so that plain TCP can be used for local and fallback connections (where it is fastest), while TLS — real, opt-in, and verified end-to-end on both the node's own wire protocol and its REST/gRPC/WebSocket interfaces — secures production peer and client links. QUIC is designed for and configurable in this same layer, but is not yet an implemented transport; stated plainly rather than implied alongside TLS as though both were equally real today. The fastest hardware paths are used where available.

**On peer selection and honesty about location.** A naive design might route based on where nodes *claim* to be located — but nodes can lie about their location. AEVOR's approach favors *measured* latency instead: the round-trip time to a peer is a trustworthy lower bound (a node can make itself appear farther away, but it cannot appear closer than physics allows), and it can be sampled essentially for free from traffic the node is already exchanging. Peer selection is designed to combine this measured latency with deliberate *diversity* — deliberately keeping a mix of peers rather than only the closest ones — because clustering exclusively around the nearest nodes would make the network easier to isolate or eclipse. This is a security property as much as a performance one, and whether latency-based routing yields a worthwhile gain at all is something to be validated by measurement rather than assumed.

---

## 9. Economics and Tokenomics

### 9.1 Design goals

AEVOR's economic model is designed to do three things at once: make transaction costs **predictable and fair**, **reward validators** for the real work and hardware they contribute, and **penalize misbehavior** in proportion to its severity. The parameters below reflect the model implemented in the platform's core.

### 9.2 The gas model: predictable and byte-fair

Every transaction pays a **gas** cost that reflects the resources it consumes. AEVOR's intrinsic cost has two components:

- A **base cost per transaction** — a fixed amount every transaction pays simply for being processed (implemented as an intrinsic cost of 100 gas units).
- A **per-byte cost** — an additional charge proportional to the transaction's size (implemented as 1 gas unit per byte).

This simple, transparent structure has a deliberate and important consequence for AEVOR's post-quantum design. Post-quantum signatures (which protect against future quantum computers, Section 11) are considerably larger than classical ones. Under a byte-fair model, this size difference is priced automatically and precisely:

- A transaction signed with a classical Ed25519 signature (roughly 380 bytes) costs about **480 gas** intrinsically (100 base + 380 bytes).
- The same transaction signed with a post-quantum signature (roughly 5,545 bytes) costs about **5,645 gas** intrinsically (100 base + 5,545 bytes).

Users who opt for the larger, future-proof signatures pay for exactly the extra data they impose on the network — no more, no less. This is what we mean by an *economic sweet spot*: the pricing needs no special cases, follows directly from resource usage, and keeps the incentive structure honest as cryptography evolves.

Every transaction pays this way, staking and reports of cheating included.

**One price for a whole network.** What a unit of gas costs is the same for everybody in a network, whatever lane something is locked in, and follows how full the whole network is. A subnet may have a price of its own, or none. No lane has a price of its own. Everything goes by the global price as it stood at the checkpoint it names, so whoever calculates it along gets the same. Designed, not built yet: more validators bring more room and so a lower price; and those who calculate something along get a share of its fees.

### 9.3 Flexible fee models

AEVOR does not impose a single fee regime on everyone. Because the network supports **subnets** (Section 12), different deployments can adopt different fee models, all enforced by the same underlying system:

- **Standard (market) fees** on the main network, priced by a canonical fee configuration.
- **Feeless** subnets that charge nothing — appropriate for permissioned or enterprise deployments where the operator bears the cost.
- **Flat-fee** subnets that pin a fixed price and disable market adjustment — for predictable-cost environments.
- **Public fixed-price** subnets that pin a published price.

Per-transaction fees are capped by the transaction's own stated maximum, so users are never charged more than they agreed to.

### 9.4 Validator rewards

Validators are compensated for the value they provide, and AEVOR's reward model reflects that this value has more than one dimension:

- A **consensus reward** for participating in agreement and producing blocks.
- A **trusted-execution service reward** for contributing secure hardware capacity — recognizing that TEE hardware is a real, valuable resource the network depends on.
- A **performance multiplier** that scales rewards by how well a validator actually performs (uptime, responsiveness, attestation success).

This structure aligns incentives with the behaviors the network actually needs: reliable participation, real secure-hardware contribution, and consistent high performance.

### 9.5 Slashing: proportionate penalties

Misbehavior is penalized through **graduated slashing** — penalties scaled to the severity of the offense rather than a single blunt punishment:

- **Vanishing** means not being counted among those present and earning nothing until the validator is back. It stays registered. The third time within 14 epochs, or staying away for more than one epoch, costs 1% of its own stake. The others go on without it.
- **Invalid attestations** are treated as a moderate offense (today such work is refused by everybody, but its producer is not fined yet).
- **Going first with something wrong** costs more than anything done by those who follow, because at the front it can do the most harm (Section 3.3a; designed: 10% of its stake).
- **Being slow** costs nothing.
- **Double-signing** (equivocating — the classic attack on agreement) is treated as a serious offense that carries a severe penalty.
- The most serious violations lead to **tombstoning** — permanent removal — and the longest jailing periods.

Grading penalties this way avoids over-punishing honest operators for ordinary downtime while coming down hard on genuine attacks. A single canonical slashing policy governs these outcomes so that penalties are consistent and predictable.

### 9.6 A note on token supply and distribution

This document describes the *economic mechanisms* implemented in the protocol — gas, fees, rewards, and slashing — because those are concrete and verifiable in the code. Specific token-supply figures, emission schedules, and allocation details are governance and launch parameters that are set closer to network launch and are addressed in dedicated tokenomics material rather than fixed here. We prefer to state precisely what the protocol enforces and to be explicit about what remains a launch-time decision.

---

### 9.7 What this could mean for chip makers: a scenario

Bitcoin's money for machines goes mostly to makers of chips that can only mine; Proof of Stake needs few machines. A network secured by TEEs would buy general processors with a security feature their makers already build, and since stronger machines are meant to earn more, its operators would have a reason to keep renewing them.

How much that is depends entirely on what the network earns. **This is a scenario, not a forecast, and says nothing about how likely it is** (100,000 simulated runs each, `docs/review/models/chip_demand.py`):

| If the network earned | Processors running | To processor makers each year |
|---|---|---|
| 3 to 6% a year on twice the value of Sui | about 17,000 | about $28 million |
| A tenth of what Bitcoin's miners earn | about 120,000 | about $200 million |
| Half of what Bitcoin's miners earn | about 600,000 (290,000 to 1.3 million) | about $1 billion ($640 million to $1.45 billion) |

Sourced: Bitcoin's miners were projected to earn $17.2 billion in 2025 ([The Block](https://www.theblock.co/post/383997/2026-bitcoin-mining-outlook)); Sui was worth about $2.8 billion in December 2026 ([DefiLlama](https://defillama.com/chain/Sui)). Assumed: 15 to 35% of income spent on machines, $10,000 to $30,000 for a server used 3 to 5 years, 35 to 60% of its price for the processor.

---

## 10. Interoperability

No blockchain succeeds in isolation, and the connections between chains have historically been their most dangerous component. AEVOR treats interoperability as a first-class, security-critical concern.

The design supports moving assets and data between AEVOR and other major ecosystems, including Ethereum and EVM chains, Bitcoin, Solana, the Cosmos ecosystem (via its inter-blockchain protocol), Polkadot/Substrate chains, NEAR, and Move-based chains. Two complementary models are supported: **native adapters** tailored to each chain's specific verification model (for example, verifying another chain's consensus proofs directly), and a broader **open cross-chain accord** for general connectivity.

Critically, AEVOR's trusted-execution and privacy capabilities extend to cross-chain operations: bridging logic can itself run inside secure enclaves with attestation, hardening exactly the component that has proven most vulnerable across the industry. Connecting the bridge layer to the trusted-execution engine is part of the roadmap in Section 13; the architecture is designed so that cross-chain operations inherit the same "uncorrupted" guarantees as everything else on the network.

---

## 11. Security Model

AEVOR's security rests on several layers working together:

**Truth by proof (Proof of Uncorruption).** The primary guarantee is that computations are verified by hardware attestation, so a validated result is correct as a matter of cryptography rather than probability (Section 3).

**A stolen key is a validator's problem, not the chain's.** In 2025 researchers showed that with physical access and parts for under 1,000 dollars, keys can be taken out of servers with common Intel and AMD chips, and [reports forged with them](https://tee.fail/). A validator has physical access to its own machine. This does not reach the chain. A forged report says that something is right; whether it is right follows from inputs and rules that lie open. Whoever follows that branch calculates it itself, has another result, and sees the difference in the preview. The honest do not build on it, and the forger is slashed. One honest one who calculates along is enough. Today every validator calculates every public branch along; later the rules see to it that each has some who do, part of them drawn by lot (designed). The report lets others go on at once; it is not the only witness. It does matter for private data, which others cannot calculate along: they are as safe as the machine they lie on, and will be admitted only where its operator has no access to it, or split among several.

**What it stands on, and what it cannot give.** The core rests on two things that no design can provide: hardware that keeps its key, and accepted code that is right. A fault in the code would look right to everybody. Against it stand public source, outside reviews and a notice before new code counts; against broken hardware, several makers and running a part again on another one. What the rules settle, what is still to be built and what really lies outside the design is public in the design record (`docs/review/29`, §1.15).

**One true path.** A wrong result can be published first, but not made right: no true validator follows it, with whatever share of the stake (Section 3.3a).

**The 51% question.** In Proof of Work whoever has most of the computing power decides which history counts, and in Proof of Stake two thirds of the money do. There the majority *is* the truth. In AEVOR nobody asks it. A majority cannot make a false result true, take or make money, undo what others have shared, or stop them.

**What is left to many who cheat together, said openly.** (1) *More than half, with a payer who signs the same money twice,* decide which of the two payments counts. They can go silent together and come back with the other one. Whoever accepted a payment while fewer than half had it can be cheated by that payer. It shows while it happens: everybody sees that more than half are silent, and with each payment how many have it. Whoever waits until more than half have come past it is safe, unless those go against their own signatures, which is proof against each of them. (2) *More than half, as long as they hold together,* can leave the work of others out of their checkpoints. That work stands, and every honest validator goes on with it, but it cannot cross into another lane meanwhile, for a contract that many use it comes later, and those validators count as absent. It ends as soon as one of the majority lets it in. (3) *More than a third* can turn the chain's time ahead, and with it what is measured in time: how long stake stays bound, notice, deadlines. Chips with a clock that their operator cannot turn stand against that, and the previews are to harden it (designed). None of the three makes something false true. All of them are done with keys that are known and have stake. How the design holds against many who cheat together has been gone over by reasoning only; a model and tests of it come before any open network.

**The dilemmas of blockchains.** Most of them come from one place: many have to agree on what is true. In AEVOR nobody agrees on it, everybody calculates it. The proofs behind these dilemmas are not wrong. They speak about agreeing, and where AEVOR does without it they do not reach. In the one place where it cannot, a new list of who is present, they hold for AEVOR too, and there it waits.

| The dilemma | What is known | In AEVOR |
|---|---|---|
| Secure, scalable, open to many: only two of them | More safety by more repeating | Safety from the proof and from whoever calculates along, speed from everybody working on its own. Paid for with approved chips and the whole state at every node; today also with everybody calculating everything |
| Traitors among the generals | By messages alone, agreement needs more than two thirds who are loyal ([Lamport, Shostak, Pease](https://www.microsoft.com/en-us/research/publication/byzantine-generals-problem/)) | Not needed for what is true. A new list needs more than half of the one before |
| Agreement that may never end | If messages can be late, no method is sure to end ([Fischer, Lynch, Paterson](https://groups.csail.mit.edu/tds/papers/Lynch/jacm85.pdf)) | No moment of agreement is promised, and nothing but the list waits for one |
| Always there, or the same everywhere | When messages are lost, a service cannot be both ([Gilbert, Lynch](https://groups.csail.mit.edu/tds/papers/Gilbert/Brewer2.pdf)) | Payments go on, the list waits. Some see less than others for a while; behind is not different |
| Hiding blocks pays | With Proof of Work, with far less than half of the power ([Eyal, Sirer](https://arxiv.org/abs/1311.0243)) | What is shared with nobody was never sent, and there is nothing to win by hiding it |
| Who checks, if checking earns nothing? | It pays to skip it ([Luu and others](https://eprint.iacr.org/2015/702)) | Whoever does not calculate has no state to go on from; a share of the fees for those who do is designed |

That payments need no agreement among all, as long as each account has one owner, was shown in 2019 ([Guerraoui and others](https://arxiv.org/abs/1906.05574)). For what many people use, an order is needed, and AEVOR fixes it with the checkpoint. This is reasoning, small models and tests inside one program. No outside expert has tried to refute it yet.

**Proportionate slashing.** Economic penalties, graded by severity, make attacks costly while sparing honest operators for ordinary faults (Section 9.5).

**Byzantine resistance.** The system is designed to tolerate and detect misbehaving participants — including detecting low participation and isolating identified bad actors — while resolving disagreements deterministically (Section 4.3).

**Network-layer defense.** The design addresses denial-of-service, Sybil (fake-identity flooding), and eclipse (isolation) attacks by combining rate-limiting primitives with attack-detection, and by deliberately maintaining peer diversity so a node cannot be surrounded and cut off (Section 8).

**Post-quantum readiness.** A sufficiently powerful future quantum computer would break the classical signatures most blockchains rely on. AEVOR supports post-quantum signatures (based on the ML-DSA standard) and hybrid classical-plus-post-quantum keys, and — importantly — allows an account to *migrate* to quantum-safe keys without creating a new wallet, even if its classical key were later compromised. Combined with the byte-fair gas model that prices the larger signatures fairly (Section 9.2), this makes quantum resistance a practical, adoptable option rather than a theoretical footnote.

**Defense in depth.** No single mechanism is asked to carry the whole burden. Hardware attestation, economic incentives, byzantine-fault tolerance, network hardening, and cryptographic agility reinforce one another.

---

## 12. Deployment Flexibility: Subnets

Not every application wants the same network. A public consumer application and a private enterprise consortium have very different requirements for fees, membership, and privacy. AEVOR supports **subnets** — configurable network deployments that share the same underlying technology while differing in policy:

- **Fee model** — market-priced, feeless, flat-fee, or fixed-price (Section 9.3).
- **Membership** — open and permissionless, or permissioned to admit only approved participants.
- **Privacy baseline** — a minimum privacy level enforced for all objects in the subnet, so a confidentiality-sensitive deployment can guarantee that nothing falls below its required bar.

**How a subnet decides is set when it is deployed** (designed; today its validators decide): one operator, several owners of whom a number is needed, its validators, or its members. What can never change is named at the start, so that everybody sees it before joining. An operator who cannot go on hands the subnet over or closes it with notice and a final signed state that everyone can keep.

**The public network belongs to nobody** (designed). Everyone with stake can vote on settings and new code, those who delegate included. No vote can end the network, rewrite history, touch balances or objects, create coins, open private data, or block a person. New code takes effect after 14 epochs, long enough to withdraw one's stake first.

This flexibility lets AEVOR serve both public, permissionless applications and private, enterprise or consortium deployments — on the same core technology, without forcing either to compromise. A bank consortium can run a permissioned, feeless, privacy-baselined subnet; a public application can run open and market-priced; and assets and logic can be designed to move between them.

---
## 13. Implementation Status and Roadmap

**Which version is which.** Version 2 had independent strands without a vote and without fixed pauses. What Sections 3.3a to 3.3g describe is version 3. It is being built: calculating along, objects that are locked in lanes and that no validator controls, calls in execution lanes, the limbo lane, crossing between lanes at checkpoints, the candidate line and its trail, and one row of checkpoints run in the node; previews, sections, flags, neighbourhoods, random values and stake lost for a false result do not yet. Version 1, before it, still had a fixed pause between checkpoints.

This section is deliberately candid. In a field where whitepapers routinely describe running systems that do not exist, we think a clear-eyed account of *what is built today versus what is on the roadmap* is both more useful and more credible. AEVOR is real, extensively-engineered software — and it is not yet a finished mainnet. Both statements are true, and we state them plainly.

### 13.1 What is built and validated today

AEVOR's foundation is implemented in Rust across roughly two dozen components and validated by a large automated test suite, among it end-to-end tests that stand up a live node and drive transactions through the complete pipeline over a real network connection. The following core is genuinely wired together and exercised by those end-to-end tests:

- **The execution engine** — parallel execution with up-front conflict detection, where transactions that touch the same object run one after the other (the Micro-DAG model of Section 4), running real bytecode and committing results with no state left behind on failure.
- **The Dual-DAG structures** — both the transaction-level Micro-DAG and the block-level Macro-DAG, including concurrent block production and deterministic branch resolution.
- **State storage** — durable, crash-recoverable log-structured persistence and authenticated state in one tree that applies changes and proves presence or absence.
- **Cryptography** — the signature schemes (classical, post-quantum, and hybrid), aggregate signatures, hashing, encryption, and account key-migration.
- **The wallet** — key custody, address derivation, and transaction signing, including encrypted key storage and quantum-safe migration.
- **The node** — the integration layer that assembles these into a runnable node with a real network server, health and lifecycle management, and configurable deployment modes.
- **The application interface layer** — REST, gRPC, GraphQL, and WebSocket surfaces are genuinely wired end-to-end to the node, not scaffolding: sliding-window rate limiting applies to every route, and API-key checks exist but the server cannot register keys yet; the REST/gRPC/GraphQL bridge to the node runs over a real, pooled, reused TCP (or TLS, opt-in) connection rather than one connection per request; and REST, gRPC, and WebSocket each support real, opt-in TLS termination on their own listening sockets. Staking, delegation, and slashing are real transaction types that flow through this same interface, gossip, and consensus path — not a separate, node-local-only mechanism.

- **A network that goes on without those who vanish** — absent validators leave the list, are punished, and come back by themselves. Tried with four real nodes on one machine: two stopped at once, the others went on; all four were killed at once, came back, and had forgotten nothing. If more than half vanish at the same moment, the others go on with their own work, and only what may happen once in the whole network waits until enough are back.
- **Rules that stand on the chain** — accepted TEE code, and a subnet's fees, members and validators, change by transactions of its validators, with notice, and members can commit to the rules they joined under.
- **History that does not fill the memory** — blocks, results and events lie in files of their own, stored in one unit with the state. In a storage test, memory stayed at about 165 MB at 5.3 million transactions, and any of them was found in some 20 microseconds. (That is looking up history, not the speed of processing.)

This is not a mock-up. It is a working blockchain core with agreement, parallel execution, durable state, cryptography, and a real external interface operating end-to-end under test.

### 13.2 What is built and being connected

Surrounding that core is a comprehensive body of *built and unit-tested* infrastructure that is being progressively wired into the running system. Being honest about this distinction is important: the code exists and passes its own tests, but connecting it fully into the end-to-end path is ongoing engineering. The major items:

- **Hardware-attestation fidelity, uniformly across every execution path (the top priority).** The multi-platform TEE engine — with genuine attestation verification for all five hardware families and a trusted-execution service layer — is built and tested, and the execution path already routes *through* it on the node's production path, gathering genuine hardware evidence when the machine provides it. Placing that execution inside an enclave is what remains.
- ~~The Execution DAG's automatic population (Section 4.6)~~ — **closed.** Confirmed wired into the node's production execution path by tracing the actual call sites. What remains from this pairing is the hardware-attestation fidelity item above, which is a genuinely different question from this structure's own completion.
- **Multi-validator consensus at network scale.** The full Proof-of-Uncorruption machinery — attestation collection across validators, checkpointing and long-range-attack protection, and byzantine detection — is built (part of it from an earlier design, which a running node does not use; validators are not rotated, Section 3.3e), and real peer-to-peer convergence across multiple validator instances (including of staking, delegation, and slashing state specifically) is exercised by the current test suite. What remains is exercising this at the scale and on the real, independent hardware a genuine multi-validator test network provides, rather than the small, same-process validator counts current tests use.
- **Privacy. Not built:** only Public objects are accepted, and everything above that is refused. The five-level model, native secret-sharing and the two MPC modes are designed (Section 5).
- **The multi-language compiler.** The common bytecode is what the network runs today; the additional language front-ends (Move, the Rust dialect, WebAssembly, EVM compatibility) are on the roadmap to compile down to it.
- **Hardware-acceleration paths.** AES-NI, ARM Crypto Extensions, and SIMD detection and use are implemented and independently tested, but nothing in the execution path currently calls into them — real capability that does not yet contribute to measured throughput because it is not yet wired in.
- **The full network stack and interoperability.** The advanced networking capabilities (zero-copy transport, topology-aware routing, discovery, erasure-coded availability) and the cross-chain bridges are built and to be wired in.

### 13.2b Peer-to-peer value transfer

Transfers between accounts work on developer networks. The sender is debited the amount and a fee, the recipient is credited, and tests assert that value is neither created nor destroyed. Credits to a recipient are additive, so a transfer can cross without two validators settling the same account. They have not been exercised across shards.

### 13.2c Proof of Uncorruption on the network path

A running multi-validator network does not yet do everything that Section 3 describes. What is live: validators check each other's work by evidence and code measurement, the same way on every platform. Whoever follows a strand also calculates it, and never takes in one whose result is another, however many stand by it. What goes from one lane to another crosses at a checkpoint. Machines without TEE hardware use AEVOR's software TEE, which makes and checks reports the same way and is for testnet only, never mainnet, devnet or a subnet; its measurement, taken from the source code, is stated by the node itself and not proven. Each validator registers which TEE it uses. An object is locked in a lane, and only its user moves it (Section 3.3b1); any validator of that lane takes up what is signed for it. Validators work side by side: each has its own strand, and checkpoints that anybody may publish collect the confirmations afterwards. What may happen only once in the network, such as a new list, counts when a checkpoint and the next one have been confirmed by more than half; nothing else waits for that. Whoever is absent leaves the list, and the others go on. This has been tested between nodes inside one program, not yet between separate machines. Earlier versions voted on every height. That was not part of the design and never was: the whitepaper of June 2025 already had validators working side by side without a vote for each block. In July 2026 an AI model working on the code made all validators start from the same state, so that they had to wait for each other; in December another added the vote to repair the standstills this caused. The vote was removed in December 2026. Agreement is needed only for what can happen once in the whole network, such as a new list of validators. At checkpoints the fastest on the true path goes first and waits for nobody (Section 3.3a). Still to come: showing applications how much of the stake has confirmed a transaction.

### 13.3 The path to mainnet

The sequence that follows from the above is straightforward:

1. **The path, in full** (Sections 3.3a to 3.3f). Built: the proof decides whatever the number, the path of an object, the fastest does not wait at checkpoints, one row of checkpoints. To come: slashing for a false result, validators that are in at once, sections, previews, neighbourhoods and flags, signing off branches of the tree.
2. **Fairness:** bids that cannot be backdated, random values nobody chooses, more work for faster machines.
3. **Privacy and money:** the five levels and private lanes; contracts that hold money; keys that can be changed.
4. **Real machines:** several validators on independent hardware, and work on real TEEs of several makers. Only then are speed and behaviour measured in a way that can be quoted.
5. **Reach:** the language front-ends, bridges, governance of the public network.
6. **An outside review, then public beta and mainnet.**

Done since earlier editions: the Execution DAG is filled by the running node (Section 4.6), and nobody votes on every height any more (Section 13.2c).

Each step is accompanied by the same discipline that produced the current core: read before changing, comprehensive tests, and no capability quietly dropped along the way.

### 13.3a Time, pace and chance

**Time comes from the chain** (built). What came first is told by the number of the checkpoint. How long something takes is measured by the validators' own processors, inside their sealed areas, and counts only once validators with more than a third of the stake have reached it. So nobody can turn the clock forward, and no outside time server decides anything. Dates are shown in UTC for people.

**No fixed waits** (built; the fastest does not wait for the others at checkpoints either). With four validators in one program and messages that take 30 milliseconds, every one of them had calculated a payment 34 milliseconds after it was signed, and 32 when one of the four was gone (December 2026). That says nothing yet about a network of separate machines.

**Random values nobody chooses** (designed, not built). The validators' sealed environments make a secret together, of which each holds only a part. It fixes the value of every future checkpoint in advance, but nobody can know a value before its checkpoint is confirmed, and nobody can change it by staying silent. Anyone can check it.

### 13.4 Our philosophy

The engineering approach behind AEVOR has been review-first and correctness-obsessed: a complete, component-by-component audit of the entire codebase, tracing exactly what is connected to what, comparing every apparent duplicate to be sure no capability is lost when things are consolidated, and refusing to treat "not yet connected" as "not needed." That same discipline is why this section exists. We would rather tell an investor precisely where the system stands than describe a finished product that isn't there yet. In a market that has repeatedly punished the gap between promise and reality, candor is not a weakness — it is the strategy.

---

## 14. Conclusion

For fifteen years, blockchains have forced a choice: security or scale, transparency or privacy, one language or a bigger community. AEVOR is built on the conviction that these are engineering problems, not laws of physics — and that the right architecture can deliver what has been thought mutually exclusive.

Proof of Uncorruption replaces "probably correct after enough confirmations" with evidence from hardware that anyone can check. The Dual-DAG replaces the single-file queue with genuine parallelism that grows with the hardware behind it. Mixed Privacy makes confidentiality a per-object choice, so the real economy — payroll, trading, treasuries, private agreements — can finally run on a public, verifiable network. And a common bytecode with many language front-ends invites the whole developer world rather than a fraction of it.

Beneath the vision is real, working, extensively-tested software, and an honest roadmap from a validated core to a complete mainnet. AEVOR is not a promise of what might be built. It is a substantial system already built, and a clear, disciplined plan to finish connecting it.

The next internet of value will need to be secure, fast, decentralized, private, and connected — all at once. AEVOR is engineered, from the ground up, to be exactly that.

---

## Appendix A: Technical Parameters

*The following are concrete parameters and facts from the implementation, provided for technical readers. Figures describing throughput are deliberately omitted here and deferred to production-hardware benchmarking (Section 4.5, Section 13.3).*

**Consensus.** Proof of Uncorruption — truth by verifying hardware attestation rather than accumulating probabilistic confirmations. The fastest validator goes ahead, the others follow by checking. Security levels (Minimal through Full) that tell applications how much of the stake has confirmed a transaction. Efficient aggregate signatures.

**Execution.** Dual-DAG parallel execution. Conflicts detected before execution; those concerned run in order (no speculation, no rollback). The order is found in one pass over the declared objects. Strands of different validators name what they have taken in, so every node arrives at the same state. A third, VM-specific structure, the Execution DAG, records cross-contract causal structure and is bound into the same attestation (Section 4.6); its automatic population during live execution is wired into the node's production path, with hardware-attestation fidelity — a separate question from this structure's own completion — still open. One tree covers the whole state; it is fast both for applying changes and for proving an answer, and also proves that something does not exist.

**Privacy.** Five levels — Public, Protected, Private, Confidential, Secret-Shared — as a per-object property in the core state model. Confidential via trusted execution; Secret-Shared via native multi-party computation. Two MPC modes: native object-level and application-level.

**Trusted execution.** Five platforms — Intel SGX, AMD SEV, ARM TrustZone, RISC-V Keystone, AWS Nitro — with real per-platform attestation verification against published roots of trust, cross-platform consistency checks, deterministic in-enclave execution, isolation, anti-snooping, and a trusted-execution-as-a-service layer.

**Cryptography.** Signature agility across Ed25519 (classical), ML-DSA-65 (post-quantum), and hybrid schemes. Aggregate signatures. BLAKE3 / SHA / Keccak hashing. ChaCha20 and AES-GCM encryption. Account key rotation and quantum-safe migration without a new wallet.

**Economics.** Intrinsic gas of 100 units base plus 1 unit per byte. Worked example: a ~380-byte classical transaction costs ~480 gas intrinsically; a ~5,545-byte post-quantum transaction costs ~5,645 gas — larger signatures priced exactly by the data they add. Fee models: market, feeless, flat, and fixed-price, selectable per subnet, with per-transaction fees capped by the sender's stated maximum. Validator rewards combine a consensus reward, a trusted-execution service reward, and a performance multiplier. Graduated slashing: liveness faults minor (no slash at the low end), invalid attestation moderate, double-signing severe, worst offenses lead to tombstoning and the longest jailing.

**Networking.** Pluggable transport (plain TCP for local/fallback; TLS for production peer and client links, real and verified end-to-end; QUIC designed for and configurable in the same layer but not yet an implemented transport; zero-copy RDMA-style transport where available). Topology-aware routing, gossip propagation, erasure-coded (Reed-Solomon) data availability, and measured-latency peer selection with deliberate diversity for eclipse resistance.

**Interoperability.** Native adapters plus an open cross-chain accord, targeting Ethereum/EVM, Bitcoin, Solana, Cosmos/IBC, Polkadot/Substrate, NEAR, and Move-based chains, with cross-chain logic designed to run under trusted execution.

**Deployment.** Configurable subnets with independent fee models, permissioned or open membership, and enforceable privacy baselines.

**Implementation.** Roughly two dozen Rust components; a large automated test suite, end-to-end tests among it, running a live node over a real network connection; continuous linting clean. The core (consensus, parallel execution, storage, cryptography, wallet, node) is wired and exercised end-to-end; the surrounding architecture is built, tested, and being progressively connected (Section 13).

---

## Appendix B: Glossary

The plain words are the ones used in this paper; the usual technical term follows in italics. The complete list, with the exact definition of AEVOR and what it promises, is in the design record (`docs/review/29`, §1.0m).

**Attestation** — Cryptographic evidence produced by secure hardware proving that a specific piece of code ran, unmodified, inside a genuine secure environment.

**Attention** — What a validator can watch of others beside its own work. It is limited, goes to whoever is aligned, proven and at its own pace, and always partly by lot. *Bounded verification bandwidth, multi-factor peer scoring.* (designed)

**Ball of vines** — How trust grows in AEVOR: every checkpoint lies over all that was before and draws it tighter, without a last step. *Cumulative, interlocking commitments.*

**Bookmark** — A place in the calculation, shown in a preview, from which others can calculate a section. *State anchor; segmented parallel verification.* (designed)

**Bytecode** — A compact, low-level instruction format that the network executes. AEVOR uses a single canonical bytecode that all supported programming languages compile down to.

**Checkpoint** — The picture of where every strand and every validator is. A place to look from and to start from, not a gate. *Consistent snapshot.*

**Consensus** — In other networks, all agreeing on one shared history. In AEVOR nobody has to agree on results: a result is valid by its proof, whoever a thing belongs to orders it, and whoever takes in the same strands has the same state.

**DAG (Directed Acyclic Graph)** — A structure of items connected by one-way links with no cycles. AEVOR uses three, at three different granularities: a **Micro-DAG** of transactions within a block (which transactions may run concurrently), a **Macro-DAG** of blocks across concurrent producers (how blocks are ordered) — together, the **Dual-DAG** — and an **Execution DAG** of calls within one transaction's own bytecode execution (which cross-contract call caused which). The third is inherently specific to the VM, since nothing outside bytecode execution makes a call.

**Enclave / TEE (Trusted Execution Environment)** — A secure, isolated region of a processor that protects a computation from everything else on the machine, including the machine's operator, and can attest what ran inside it.

**Epoch** — A measure of how long something lasts. Nothing begins, ends or waits because of it.

**Finality** — In other networks, the point at which a transaction is declared irreversible. AEVOR has no such point: a result is true by its proof at once, it is not taken back, and trust in it keeps growing (Section 3.2).

**Flag** — A small, signed warning between validators that goes before everything else. *Prioritised alert.* (designed)

**Gas** — The unit measuring the computational cost of a transaction; users pay fees in proportion to the gas they consume.

**Genesis** — Where a network begins, with nothing before it. *Trust anchor.*

**Home** — A validator's own copy of a lane's environment. A user has none and needs none. *Replica of a state machine.*

**Lane** — An environment that governance has approved, a platform at an accepted version, that anybody can reproduce. Objects are locked in it, and all its validators store them. *Replicated, attested execution environment.*

**Limbo lane** — Where the validators hold the objects of a lane that governance has taken off, until their users sign them into an approved one. *Quarantine.*

**MPC (Multi-Party Computation)** — A cryptographic method for several parties to jointly compute a result over private inputs without any party revealing its input to the others.

**Neighbourhood** — The validators whose messages reach one first. It arises by itself. *Self-organising, latency-aware overlay network.* (designed)

**Object** — AEVOR's unit of state (a balance, a contract's data, an NFT). Each object carries a privacy level.

**Post-quantum cryptography** — Cryptography designed to remain secure against future quantum computers.

**Preview** — What a validator shows of its state while it works, off the chain. *Speculative state digest.* (designed)

**Private lane** — Where private or costly work runs beside the public path, going out and coming back as a signed object. *Off-chain execution with state locks and attested commit.* (designed)

**Proof of Uncorruption (PoU)** — AEVOR's consensus: hardware signs which code ran, on which state, with which result. Everybody can go on with that proof at once, nobody votes on it, and whoever follows calculates it along.

**Ripple** — How something new goes through the network from neighbour to neighbour. *Epidemic (gossip) dissemination.*

**Signing off** — Saying "I have checked this branch up to here", each from its own position. *Incremental, asynchronous attestation.* (designed)

**Slashing** — Taking stake from a validator that is proven to have cheated, at once, on evidence that stands by itself.

**Subnet** — A configurable deployment of AEVOR with its own fee model, membership rules, and privacy baseline, sharing the same core technology.

**Uncorrupted** — A result that is what the rules give for these inputs, proven by hardware.

**Validator** — A registered participant with stake and an approved environment. It has a copy of the environment of its lane, works there on what has come to it, checks the work of others and signs off what it has checked. It controls nobody's objects.

---

*This document describes AEVOR's architecture and current implementation status as of this writing. It is a technical and strategic overview, not an offer of securities or investment advice, and the forward-looking elements (notably the roadmap in Section 13) are subject to change as engineering progresses. Specific token-supply, distribution, and emission parameters are addressed in dedicated material set closer to network launch.*
