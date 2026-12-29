<div align="center">

# AEVOR

**A blockchain secured by hardware. The processor proves the result, and makes it fast.**

*Proof of Uncorruption · Dual-DAG parallel execution + Execution DAG · Mixed Privacy · One chain, many languages*

</div>

---

> **How to read this** (2026-12-27). The design is settled and locked in, in one place: [`docs/review/29`](docs/review/29_CANONICAL_DESIGN_RECORD.md). ☑ runs in the node today, ☐ is designed and not built yet. Open work, in order: [`CHECKLIST`](docs/review/CHECKLIST.md).
>
> **What is not there yet, in short:** the design described here is version 3, and the program is on its way there: some of it runs, much of it is still to be built (☐ below). No run on real TEE hardware and none between separate machines; no privacy (only Public objects are accepted); validators earn fees and nothing beyond; contracts cannot hold money; accounts cannot change their key; no bridges; no Move, Rust, WASM or Solidity compiler; no outside review.

> **Testers:** see the [developer-preview guides](docs/guides/testing/README.md). Not ready for real value or public networks.

**Contents:** [What it is](#what-is-aevor) · [Exactly](#aevor-in-exact-terms) · [On one page](#aevor-on-one-page) · [The path of a payment](#the-path-of-a-payment) · [How it moves](#how-it-moves) · [Checkpoints](#checkpoints-and-the-candidate-line) · [Governance](#governance-epochs-genesis) · [Execution](#execution-dual-dag-execution-dag-one-bytecode) · [Privacy](#privacy) · [Price](#price-and-pay) · [Security and 51%](#security-and-the-51-question) · [Highlights](#highlights) · [Status](#project-status)

## What is AEVOR?

**AEVOR brings blockchain back to hardware.** A validator does its work once, inside a sealed area of its processor (a *Trusted Execution Environment*, TEE). The hardware signs a proof: this exact code ran, on this state, with this result. Everybody else can go on with it at once. Nobody repeats everything: each calculates along, live, only what it follows.

| | What makes you trust a result | What hardware is for |
|---|---|---|
| **Proof of Work** (Bitcoin) | Huge computing effort | Solving puzzles |
| **Proof of Stake** (Ethereum, Sui) | Validators with enough stake agree | Running the software |
| **Proof of Uncorruption** (AEVOR) | **A proof signed by hardware, which anyone can check and calculate along** | **Proving the result, and speed** |

Like Proof of Work, but light: the proven work is the useful work itself. Nobody rules, no result is voted on, and stake only punishes whoever is proven wrong.

**In one line:** *validity by proof, order by ownership, convergence by gossip, confidence by accumulation.*

## AEVOR in exact terms

> **AEVOR is a hardware-secured, leaderless, asynchronous, append-only distributed ledger.**
>
> **State and execution.** Its state is partitioned among single writers, the homes. Each home runs deterministic transitions of one bytecode inside an attested trusted execution environment, and signs them as a hash chain, its lane. Within a lane a dependency graph (*Micro-DAG*) settles before anything runs what runs in parallel, without speculation and without rollback. The lanes, each naming what it uses of others, form the *Macro-DAG*: a partial order without a total one. The *Execution DAG* records which contract called which and is signed with the result. Together they are the Dual-DAG with its Execution DAG. Whoever has taken in the same lanes has the same state (strong eventual consistency).
>
> **Validity.** A transition is valid by its proof and never by a quorum. The hardware attests it at once; whoever follows a branch calculates it along, live, in segments, beside its own work.
>
> **Between homes.** What goes from one writer to another is declared, locked, looked at, and takes effect with a checkpoint. One writer at a time has the word on it.
>
> **Network.** Validators exchange signed digests of their state while they work (previews) over a self-organising, latency-aware gossip network with random long-range links. They find differences by Merkle reconciliation and mend them by delta replay. Their attention is bounded: spent on whoever is aligned, proven and keeps their pace, and always in part by lot. They attest subtrees of the state incrementally and asynchronously.
>
> **Checkpoints.** A checkpoint is established by the first validator to reach it on a verifiable path. A line shortly before it settles who goes ahead; the others trail and verify it against their own calculation. No votes are counted; confirmations aggregate by themselves. Each checkpoint locks in the picture of all previews and branches and commits to everything before it. So confidence grows monotonically, and there is no finality.
>
> **Membership and rules.** Validators are a standing set, admitted by the conditions of governance. Governance runs on the same path as everything else: its votes are objects in the lanes, and what it settles holds from an epoch on. Misbehaviour is attributable, proven by self-contained evidence, and slashed at once. Privacy is a property of each object.

What it promises by the names research uses, what it assumes, every term with its usual name, and the words we do not use: [`29` §1.0m](docs/review/29_CANONICAL_DESIGN_RECORD.md). Beside Bitcoin, Ethereum, Solana, Sui and others: §1.16.

## AEVOR on one page

| Part | What it is | |
|---|---|---|
| **Environment** | Sealed, approved by governance. Same objects in, same rules, same result out | ☑ software TEE ☐ real hardware |
| **Home** | A validator's environment, replicated and shared with all in the lane. Every account and object is changed at one home, and that gives the order | ☑ |
| **Lane** | What all with the same environment share. A home spreads across it what it has done, signed with proof, one after the other. The lane locks a payment, not the home | ☑ |
| **Dual-DAG** | Within a lane, side by side what does not touch (*Micro-DAG*). Between lanes, side by side always; each names what it uses of others (*Macro-DAG*) | ☑ |
| **Execution DAG** | Which contract called which, signed with the result | ☑ |
| **AevorVM** | One bytecode for all languages | ☑ ☐ compilers |
| **Proof** | Decides what is true. Never the number, never the order, never the nearness | ☑ whatever the number says |
| **Calculating along** | Whoever follows a branch calculates it itself, live, in sections, beside its own work. Some are always drawn for it | ☑ whole lanes, by everybody ☐ in sections, drawn |
| **Crossing** | From home to home: declared, locked, looked at, arrived at the checkpoint | ☑ |
| **Preview** | Everybody shows where it is while it works | ☐ |
| **Attention** | Limited; spent on whoever is aligned, proven and keeps my pace, and always in part by lot | ☐ |
| **Neighbourhood** | Near by nature; what is new ripples through; what differs is patched | ☐ |
| **Tree** | Homes are branches; everybody signs off as it goes | ☐ |
| **Candidate line** | Shortly before a checkpoint: the first on the true path goes ahead, the others trail and watch it like hawks | ☑ ☐ with previews |
| **Beacons, baggage, the gap** | The fastest is never unchecked: it leaves beacons, others behind it watch and calculate. They never slow it down, and whoever drops out stays in the picture | ☐ |
| **Checkpoint** | Locks in the picture of all branches and previews. Confirmations add up afterwards | ☑ ☐ previews in it |
| **Flags** | Warnings that are always heard | ☐ |
| **Ball of vines** | With every checkpoint all lies tighter. Nothing is ever declared final | ☑ links ☐ as a whole |
| **Stake** | Lost at once by whoever is proven wrong. It decides nothing about truth | ☑ double lanes ☐ false results |
| **Governance** | Votes are objects on the same path; they settle rules, never results | ☑ accepted code, subnets, 80% ☐ the rest |
| **Epoch** | The ground governance stands on. It limits no lane and no validator | ☐ |
| **Genesis** | A document. Whoever releases it launches the network | ☑ ☐ between separate machines |
| **Privacy** | Belongs to the object, in five levels | ☐ |
| **You** | Decide when the trust is enough | ☑ |

## The path of a payment

By design; ☐ marks what the program does differently today.

1. **You sign.** The payment goes to the home of your account. That home is the only one that can change it.
2. **It runs,** inside the sealed environment, beside everything that does not touch it. What you signed as the most it may cost is set aside first.
3. **It stands in the lane,** signed by the validator and by the hardware. From now on it is proven. As soon as others in the lane have it, it is transmitted, and the lane holds it, not that one validator. You see whether it is shared, with whom, and how many have it. If the money stays in the same home, it can be used at once.
4. **Others see it already.** ☐ While the lane is being made, its home shows where it is and with which state. Whoever follows calculates it along and has the same, or sees at once that something is wrong.
5. **To another home it goes locked.** ☑ You cannot use it any more, the receiver sees it on its way and can look at it, and it does not count there yet.
6. **At the checkpoint it arrives.** ☑ The first validator to get there on the true path establishes it. Now the receiver can use it. Nothing was ever in two places or in none.
7. **Trust grows.** Each validator that arrives adds its confirmation, and every further checkpoint lies over it. You see how many there are and decide for yourself when it is enough.

## How it moves

**The fastest goes ahead, the others follow by checking.**

- **There is one true path.** Same state, same code, same result. Everybody who calculates truly arrives at the same place, without having to agree on it.
- **The fastest is never held back, and slow ones hold up nobody.** Each works at its own pace. Being slow is not punished.
- **Trust grows with every validator that arrives.** The proof makes a result true; the confirmations show how many have seen that it is.
- **You decide when it is enough:** at the first proof, at a third of the stake, or at a checkpoint. Security levels (2, 10, 33, 67% of the stake) are there to show it. They are never a gate.
- **There is no "final".** The chain only goes forward. A result is true by its proof at once, trust in it keeps growing, and nobody waits for a moment that finishes it.
- **Nothing stops it.** Every validator has work of its own. If some vanish, the others go on, down to the last.

**Computed on the machine, signed onto the chain.** Each validator calculates its own home first, as fast as it can, and beside that follows others, near and far. The environment is the same for all, so whoever calculates the same thing gets the same. Everything on the chain is signed by whoever made it. Nobody signs for another, and nobody waits for the signature of another. (☐ Within one node, its own signing still takes turns with its own computing.)

**From one home to another, nothing can get lost or be doubled.** ☑ That holds for payments, objects, calls between contracts and deployments, ☐ and private work alike. The sender's home declares it and locks it, the other side sees it on its way and can check it, and at the next checkpoint it arrives. If it asks something of the other side that is not done in time, that side sends it back. Only one home ever has the word on it. So something false is seen while it is still outside, and never reaches anybody.

**Honesty can be seen, in real time.** ☐ Because the rules are the same for all, validators can show each other a **preview** while they work: what they are working on, how far they are, and a fingerprint of their state. If it matches yours, you know they are right, because you have the same. If it does not, a cheater stands out *while* it cheats, and word of it runs through the network as fast as messages travel. A preview is a bookmark and not a fork: from it anybody can calculate a **section**, many at once and beside their own work. It is like a graphics processor: very many small parts side by side, each with its own, and nothing is checked a second time afterwards. For every home some are drawn, whatever their hardware, so that surely somebody looks. Nobody waits for it, private contents stay private, and the proof has the last word.

**Attention is limited, so it is spent with care.** ☐ A validator looks first at whoever has had the same results, proven, at its own pace, and is near. Never blindly at the fastest, or the fastest cheater would draw all eyes to itself. And always at some by lot, so that nobody only hears what it already believes. Own work comes first. How much each of these counts is found by running and kept up by governance.

**Neighbourhoods arise by themselves.** ☐ Whoever has something new tells a few validators around the world, they tell those nearest to them, and it ripples through the network. Nobody assigns groups. Neighbours receive mostly the same in mostly the same order, so they stay close, see each other's preview, and patch only the small piece that differs. In which order something arrives never changes a result. **We do not try to rule over that order:** a fair one for everybody [cannot be had](https://iacr.org/archive/crypto2020/12171344/12171344.pdf), and trying costs messages and waiting.

**One tree of many branches.** ☐ Every home is a branch. Validators follow the branches of others along with their own and sign off as they go: "checked up to here". Nobody signs everything, or at the same moment.

**Warnings are always heard.** ☐ Validators send each other flags when they see something wrong, and flags go before everything else. A cheater is not shut out of the network. Whoever has recognised it ignores it, and its stake is taken on proof. What it can still reach recognises it too.

**Not a dilemma but a harmony.** Secure, fast, open to many: elsewhere one is paid for with another, because security comes from all repeating the same work. Here security comes from the proof, speed from everybody working at home, and openness from nobody having to be waited for. For each pair that would pull apart there is a rule that holds it ([`29` §1.0o](docs/review/29_CANONICAL_DESIGN_RECORD.md)). What still has to be paid for: every node keeps the whole state for now, and a validator needs approved hardware whose maker one trusts.

## Checkpoints and the candidate line

**Who establishes a checkpoint?** ☑ The first to get there on a path that can be verified. Nobody votes, and nobody waits for a number.

1. Validators race. Shortly before the checkpoint lies the **candidate line.**
2. The fastest on the true path that crosses it is the candidate. That does not say yet that it is right.
3. **The others go behind it, and not blindly: they watch it like hawks.** Each holds it against its own calculation, all the way. Their own lanes go on at full speed.
4. If it is honest, it establishes the checkpoint. If it is false it is dropped at once: everybody goes on along its own path, and the next fastest is the candidate.
5. **All who come to the line on the true path fall in behind it and say so.** That makes one list, the same for everybody. Nobody leads it and nobody follows it. If the candidate is dropped, the next in it is there already.
6. Head to head, one is picked at random, each with the same chance.
7. ☐ Whoever knows the candidate and competes all the same loses stake.

**A checkpoint holds nobody up.** ☑ (whole lanes, ☐ in sections) Everybody comes in side by side. Each has checked strands of others on its way and lays them on the rails of the checkpoint; only what is missing is still calculated, in parallel. In whatever order they come, the picture is the same ([`29` §1.8e](docs/review/29_CANONICAL_DESIGN_RECORD.md)).

**One true path.** ☐ Connections can break; the network does not split. Everybody goes on, and there is one row of checkpoints, each by the fastest on the true path. Who is in is settled checkpoint by checkpoint: whoever keeps to the margin and the rules is in, and may show itself again after a silence. Whoever does not is dropped for this checkpoint and can be in again with the next. Whoever was not there comes in, never those who were ([`29` §1.8f](docs/review/29_CANONICAL_DESIGN_RECORD.md)).

**What is valid stands.** ☑ A valid payment that was shared has been sent. It is not made again and its fee does not change, also when its home was not heard by all for a while. What a home has shared with nobody was never transmitted; it goes out when the home is heard again, and you see that all along.

How far ahead the line lies follows from how long a preview takes round the world; [a small model](docs/review/models/candidate_line.py) says about twice that.

**Being the fastest is no threat.** ☐ The fastest leaves beacons as it goes, and everybody who comes to that place holds its own state against them. Those behind it are its baggage: they watch and calculate, and never slow it down. Whoever is slow, drops out or is caught cheating slows nobody either. The gap has a margin at both ends, and whoever breaks it is slashed. What it had done stays in the picture ([`29` §1.0p](docs/review/29_CANONICAL_DESIGN_RECORD.md)).

**The checkpoint locks in the picture.** Where everybody was, and with which state. Whoever is still behind can hold itself against it, and whatever branches off later carries it along. The previews are the rails.

**Like a ball of interwoven vines.** Outside, where it grows, there is room. With every checkpoint the strands lie over each other once more, and what is beneath becomes tighter, until nothing in it can be moved any more. A false strand is not woven in. Nobody goes over the past again: everybody looks forward and signs where it is, and the past is contained in that. Each sees a part of the edge where it is growing. Laid together the parts give a picture that becomes larger with everyone who comes, and in which whatever is false does not match, there and then.

## Governance, epochs, genesis

**Governance runs on the same path.** Proposals and votes are objects that go through the lanes like everything else, seen and counted by whoever follows. 80% decide for now. They settle which rule holds from now on, never what is true. Everybody sees a change coming and has notice. Whoever does not want to go along can continue by the old rules: that is a true fork, open to everybody, and nothing past is changed by it. Nobody can end the public network, its governance included.

**The rules carry it.** Governance settles what makes a lane: its environment, its version, how data is handled, and that the proof decides. Whoever breaks these rules is not on the lane; it shows, and it costs stake. Broken hardware is out until it is repaired and approved again.

**Checkpoints weave, epochs ground.** ☐ Checkpoints are fast, one turn of the vine after another. The epoch is the ground on which governance stands: the numbers and rules it settles hold for a whole epoch, so everybody who calculates along has the same. No lane and no validator ever waits for one.

**Validators are registered once and stay.** Whoever meets the conditions is in at that same checkpoint. It stops being one only by leaving or by a proof against it. Whoever is away for a while stays registered and comes back by itself. (☐ Today a newcomer still waits for the next epoch.)

**Genesis is a document.** Whoever releases it launches the network, at once, and anybody can. Its fingerprint is the name of the network, and everybody works out the same first state from it.

## Execution: Dual-DAG, Execution DAG, one bytecode

- **Micro-DAG.** ☑ A transaction says beforehand what it touches. From that follows, before anything runs, what can run side by side and what has to run one after the other. No speculation, no rollback: two that want the same thing both run, in order.
- **Macro-DAG.** ☑ Validators work side by side, each in lanes of its own that name what they use of others. Every node gets the same state in whatever order the lanes arrive.
- **Execution DAG.** ☑ Records which contract called which, and is signed with the result. A call over several homes is signed part by part, each by its home.
- **Contracts** ☑ are deployed, called and upgraded; they call each other, also across homes. A transaction can declare single objects or a whole contract. ☐ Holding money.
- **AevorVM.** ☑ One bytecode, the same result on every machine. ☐ Compilers for Move, a Rust dialect, WebAssembly and EVM languages.

## Privacy

☐ Privacy is a property of each object, with five levels: *Public, Protected, Private, Confidential, Secret-shared.* Public tokens, confidential payroll and sealed-bid auctions can live on one chain. Until it is built, anything above Public is refused, so nothing private is ever published by mistake. Private work costs more to compute, so it runs on private lanes that validators offer for it. It goes out of the public path and back in as a signed object, its objects locked meanwhile, and interferes with nothing.

## Price and pay

- **One formula:** gas times price. Gas is the work done, the bytes signed and the bytes kept. 100 gas plus 1 per byte for every transaction, so a large (quantum-safe) signature pays for exactly the data it adds. ☑ ☐ measured amounts for each instruction
- **One price for a whole network,** by how full it is, second by second. ☑ No lane has a price of its own: it goes by the global price as it stood at the checkpoint it names, so everybody who calculates along gets the same. ☐ Room grows with the validators for computing, and stays that of one node for storing. ☐
- **Subnets** set their own: by demand, flat, or none. ☑
- **Fees go to whoever did the work,** ☑ and a share to those who calculated it along. ☐ No new coins are ever made.
- **Cheating costs stake,** at once and on proof: 5% for two lanes with one number ☑, 10% for a false result ☐, 1% for signing off something false ☐ or for vanishing again and again ☑. Those who delegated lose nothing.

More: [Tokenomics](./Tokenomics.md).

## Security, and the 51% question

**The honest path has nothing to fear.** A false validator, and everybody who follows it, is on a path that exists only for them. It takes nothing from the honest one, which does not have to fight it or outvote it. It simply goes on. A cheater is seen, dropped and slashed at once, on proof. If it tries to come back, it has been slashed already. An honest validator cannot be punished as a cheater, because there is nothing to show. **One honest validator is as right as a thousand, and a thousand false ones are no more right than one.**

**The attack to expect** is somebody who is the fastest and goes the wrong way, hoping to be trusted before anybody has looked. Nobody true follows, and the first true validator exposes it. Whoever went first with something wrong pays the most. ☐

**What about 51%?** Elsewhere the majority is the truth. Here nobody asks it: the proof is there or it is not.

| With more than half one can … | Proof of Work | AEVOR, by design |
|---|---|---|
| make a false result valid, or steal | No | No |
| write the recent past anew | **Yes** | No |
| keep out payments of others | **Yes** | For a moment; the next checkpoint covers them |
| spend the same twice | **Yes** | Not by being many. Only with broken hardware, and only towards somebody who is cut off meanwhile |
| afterwards | The machines are still there | Known by its key, and the stake is gone |

**Votes of governance are no 51% attack.** They settle a rule, not what is true. A bad rule, such as bad code, is a real decision, and against it stand notice and public source code.

**What this stands on:** everybody goes by the proof and not by numbers; the hardware keeps its key; the accepted code is right. If the second fails at one validator, that is its problem and not the chain's: keys [can be taken out of common chips](https://tee.fail/) by whoever owns the machine, but a forged report does not help, because whoever follows that branch calculates it itself and has another result ([`29` §1.15](docs/review/29_CANONICAL_DESIGN_RECORD.md)). Only for private data does it matter on whose machine they lie.

**Where Bitcoin is stronger:** it trusts no maker of chips, admits everybody, and has run in the open since 2009. AEVOR needs approved chips and much more code, and has not run in the open for a day.

☑ **Since 2026-12-28 the node does this:** it calculates every lane it follows and never takes in a false one, however many stand by it; and it neither stops nor rebuilds because others have something else. At checkpoints the fastest waits for nobody. The reasoning, claim by claim: [`29` §1.0a](docs/review/29_CANONICAL_DESIGN_RECORD.md).

For the vision, technology and economics in full, see the **[Whitepaper](./WHITEPAPER.md)**.

---

## Highlights

| Capability | What it means | |
|---|---|---|
| **Hardware proof** | Five TEE platforms (Intel SGX, AMD SEV, ARM TrustZone, RISC-V Keystone, AWS Nitro), checked against the makers' published roots of trust | ☑ checks written, tested with generated evidence ☐ never on a real TEE |
| **Hardware as the multiplier** | No repeated work, all cores used, validators add up and do not slow each other | ☑ ☐ more work and more fees for faster machines |
| **A clock of its own** | Time is measured inside the validators' sealed areas and counts once more than a third of the stake has reached it. Nobody can turn it forward, and no outside clock decides anything | ☑ |
| **No fixed waits** | Checkpoints follow each other as fast as the fastest gets there; nobody waits for confirmations | ☑ |
| **One home for everything** | Every account and object belongs to one validator's lane, and every node checks that. So two lanes never collide | ☑ |
| **Contracts** | Deploy, call, upgrade; calls between contracts at different homes; declare single objects or a whole contract | ☑ ☐ holding money |
| **One proven state** | One tree over objects, accounts and settings. Clients can check every answer themselves, or trust their node and be faster. History lies in files of its own and does not fill the memory | ☑ |
| **Each has its share** | Only validators known to the network are connected, and none can push out what others send | ☑ |
| **Rules on the chain** | Accepted TEE code, and a subnet's fees, members and validators, change by votes that go through the lanes, with notice | ☑ subnets, accepted code ☐ full governance |
| **Random values nobody chooses** | Made by the validators' sealed areas together, fixed in advance, shown when it is time | ☐ |
| **Post-quantum ready** | Ed25519, ML-DSA-65 and hybrid signatures | ☑ ☐ changing an account's key without a new wallet |
| **Fair fees** | 100 gas plus 1 per byte, so larger (post-quantum) signatures pay for exactly the data they add. One price for a whole network, which follows demand by the second; subnets set their own | ☑ ☐ more room with more validators |
| **Subnets** | Networks of their own with market, fixed, flat or no fees, open or for members only | ☑ ☐ a lowest privacy level |
| **Other chains** | EVM, Bitcoin, Solana, Cosmos, Polkadot, NEAR and Move chains, with adapters of their own and an open accord for the rest | ☐ |

**The versions.** Version 1 had a fixed pause between checkpoints. Version 2 went without that pause, but counted confirmations and drew whose turn it is. Version 3 is the design described here, and the program is built to it, step by step: calculating along, crossing at checkpoints, the candidate line and governance with 80% are in it. 37 tests fail on purpose until their part is built ([`29` §0.3](docs/review/29_CANONICAL_DESIGN_RECORD.md)).

**Measured on one laptop with two cores and the software TEE, partly with version 1 and partly with version 2** ([ledger](docs/review/BENCHMARK_LEDGER.md)). It says how the parts behave, not how fast a network is, and is not a comparison with others:

| | |
|---|---|
| Checking a lane instead of running it again | 35 times cheaper on one core |
| Four threads instead of one | 2.2 times as much |
| One validator, signatures included | about 32,000 payments a second; validators add up |
| One node's own copy of the whole state | takes in 132,000 to 155,000 payments a second, in one lane or in 32 |
| Until more than half of four validators have followed a payment, messages taking 30 ms | about 0.2 seconds |

AEVOR will be measured live, against Sui and others. Older figures are withdrawn and must not be quoted.

---

## Repository structure

AEVOR is a Rust workspace of ~23 crates plus the integrating `node`. Crates are grouped here by role; the ones that currently run end-to-end are marked **[core]**. A crate without that mark is written and tested, but a running node uses little or nothing of it yet.

**Foundation**
- `aevor-core` **[core]** — primitives, the object model, the five privacy levels, economics, and shared types.
- `aevor-crypto` **[core]** — signatures (Ed25519 / ML-DSA-65 / hybrid), aggregate signatures, hashing, encryption, key migration.
- `aevor-storage` **[core]** — durable log-structured persistence and authenticated state (one state tree with proofs of presence and absence).

**Execution & consensus**
- `aevor-dag` **[core]** — the Micro-DAG (which transactions may run side by side) and the Execution DAG (which contract called which). The Macro-DAG of lanes runs in `node`.
- `aevor-execution` **[core]** — the composed executor (conflicts found and ordered → parallel execution → commit) plus the fuller orchestration framework (multi-TEE, privacy boundaries, scheduling, cross-contract).
- `aevor-consensus` **[core]** — the graduated slashing rules. The rest is an earlier form that a running node does not use.
- `aevor-vm` **[core]** — AevorVM, the bytecode virtual machine and interpreter.
- `aevor-ir` — the common layer the language compilers are to use.

**Trusted execution & privacy**
- `aevor-tee` **[core]** — evidence of the five platforms and its checks, AEVOR's software TEE, the enclave with its lane key and clock; isolation, anti-snooping and TEE-as-a-Service to come.
- `aevor-zk` — range proofs for hidden amounts and private aggregation among several parties.

**Networking**
- `aevor-network` **[core]** — encrypted connections between validators over TCP. Written, not used yet: topology-aware routing, discovery, erasure-coded data availability. Designed: QUIC and RDMA.

**Interfaces & tooling**
- `aevor-wallet` **[core]** — key custody, address derivation, signing, encrypted keystore.
- `aevor-api` · `aevor-client` **[core]** — the API servers, and the client library that checks proofs.
- `aevor-cli` **[core]** — the operator/administration command-line tool.
- `aevor-faucet` — a standalone testnet faucet.

**Platform services**
- `aevor-config` — configuration across all subsystems.
- `aevor-governance` — on-chain governance.
- `aevor-bridge` — cross-chain interoperability.
- `aevor-move` — the Move language front-end.
- `aevor-ns` — the naming service.
- `aevor-security` — monitoring and models of attacks (parts of it accept anything and must not be connected as they are, R-168). The protections that count are built where they work, in `node` and `aevor-network`.
- `aevor-metrics` — observability.

**Integration**
- `node` **[core]** — assembles everything into a runnable node: the engine, independent lanes and checkpoints (`src/network/lanes.rs`), the RPC server, subnets, sharding, and node lifecycle.

---

## Building & testing

AEVOR is a standard Cargo workspace (Rust, edition 2021).

```bash
# Build the whole workspace (use the stable toolchain)
cargo +stable build

# Run all tests (2,217 on 2026-12-28)
cargo +stable test

# Run the end-to-end suite (stands up a live node and drives
# transactions through the complete pipeline over a real socket)
cargo +stable test -p node --test end_to_end

# Lint
cargo +stable clippy
```

---

## Project status

**In short (2026-12-28).** The design is finalized and written down in one place; [all insights in one table](docs/review/29_CANONICAL_DESIGN_RECORD.md), `29` §0.4. Built and tested: the proof decides, whoever follows calculates it, everything crosses at the checkpoint. Not built: previews, sections, attention, the finished candidate line, one row of checkpoints when some did not hear the others. **It is sound by reasoning and small models, and new as far as we have found. It is not proven:** nothing has run between separate machines or on real chips, and nobody from outside has reviewed it.

**Payments per second:** there is no number for version 3. One validator made 32,000 a second in version 2 (one laptop, 2 cores, software TEE). Since then every node calculates the lanes of all others, so for now more validators bring no more payments. Sections are meant to bring that back; measuring comes when they are built.

**AEVOR is real, extensively-tested software — and it is not yet a finished mainnet.** Both are true, and we state them plainly.

**Runs in the node today:** independent lanes without a vote, each with its evidence and calculated along by whoever follows; crossing between homes at checkpoints; checkpoints established by the fastest on the true path, with the others in the trail behind it; when some validators do not hear the others for a while, all go on and no payment is lost (what was shared keeps its lane and its fee; ☐ how they then come to one row of checkpoints is still built otherwise than designed, R-181); the chain's own time; no fixed waits; parallel execution with the order fixed beforehand; contracts with calls across homes; staking, delegation and punishment for double lanes and for vanishing; validators that vanish leave the list and come back by themselves; accepted code and subnet rules on the chain; one proven state, saved so that a power cut loses nothing; payments between accounts; REST, gRPC, GraphQL and WebSocket with rate limiting, pooled connections and optional TLS (☐ the server cannot register API keys yet); the wallet, the command line and a test faucet.

**Written and tested, not used by a running node yet:** hardware acceleration (AES-NI, ARM Crypto, SIMD), erasure-coded data availability, discovery and topology-aware routing, further transports, TEE services, and parts of earlier designs that stay until the step that needs them.

**How it has been tested:** 2,217 automated tests, all passing, among them networks in which connections break at random, restarted all at once, or lied to by one validator, always inside one program. 37 more wait for version 3. ☐ Not between separate machines, not on a real TEE, not with a majority that cheats together, and no outside security audit yet. On 2026-12-27 every test was held against the design: those that demanded something given up, or checked nothing, are gone or corrected; every rule of the design has at least one ([R-164, R-171](docs/review/CHECKLIST.md)).

**The software TEE** makes the same kind of report and passes the same checks as hardware, but it proves nothing against whoever runs the machine. So it works on `testnet` only, never on `mainnet`, `devnet` or a subnet, and is for testing among people you trust.

The engineering approach is review-first: the entire codebase has been audited component-by-component, tracing exactly what is wired versus what is built-but-not-yet-connected, comparing every apparent duplicate so no capability is lost during consolidation, and treating "not yet connected" as work to schedule rather than dead code to delete. See the **[Whitepaper, Section 13](./WHITEPAPER.md)** for the full status and roadmap.

**What comes next, in order:**

1. **The path, in full** ([order](docs/review/CHECKLIST.md)):
   1. ☑ the proof decides, never the number, and whoever follows calculates along; ☐ in sections;
   2. ☑ the crossing from home to home at the checkpoint;
   3. ☑ no "final" any more; the candidate line instead of a drawn turn; ☑ what was shared stands; ☐ **next:** one row of checkpoints, and who is in for which; signing on a path of its own;
   4. ☑ no fixed number of open lanes; ☐ punishment for false results; showing how much has followed;
   5. validators that are in at the same checkpoint; ☑ governance with 80%, ☐ holding for an epoch; the price by the room of the whole network;
   6. previews in full, neighbourhoods, flags and attention, signing off branches of the tree.
2. Bids and bets that nobody can backdate, then random values that nobody chooses.
3. More work for faster machines.
4. TEE instructions for contracts, then privacy.
5. Contracts that hold money, keys that can be changed, income for validators beyond fees.
6. Several real machines, real TEE hardware, live measurement against others, an outside audit.
7. Language compilers, bridges, governance of the public network, then public beta and mainnet.

---

## Documentation

- **[Design record](docs/review/29_CANONICAL_DESIGN_RECORD.md)** — the one design document. Where another text differs, it wins.
- **[The algorithms](docs/review/35_ALGORITHMS.md)** — how each rule is carried out, step by step, with all weights, on testnet and on real hardware.
- **[Checklist](docs/review/CHECKLIST.md)** — what is open, in order, and every mistake made on the way.
- **[Master prompt](docs/MASTER_PROMPT.md)** — how to take over the work.
- **[Guides](docs/guides/README.md)** — concepts, running a node, writing contracts, security.
- **[Whitepaper](./WHITEPAPER.md)** — vision, architecture, economics, security, and status.
- **[Tokenomics](./Tokenomics.md)** — the economic model in depth.
- **Mainnet documentation index** (`docs/mainnet/00_MAINNET_DOCUMENTATION_INDEX.md`) — the master plan for end-user, developer, node-operator, TEE, protocol, and ecosystem documentation.

---

## Design principles

- **The proof decides. A number never does.**
- **Hardware proves, hardware accelerates.** Nothing in the consensus may make a fast machine wait for a slow one. The slow ones follow at their own pace and hold up nobody.
- **No trade-offs by fiat.** Security, scale, decentralization, privacy, and interoperability are pursued together, at the architecture level.
- **Determinism everywhere.** The same bytecode must produce identical results across all five TEE platforms — which is why bytecode, not any single high-level language, is the consensus target.
- **Privacy in the core.** Privacy is a property of objects in the data model, enforced by execution and hardware — not a bolt-on.
- **Correctness over speed of delivery.** Read before changing; comprehensive tests; never drop a capability during consolidation.
- **Honesty about status.** We describe what is wired, what is built-but-unwired, and what is planned — clearly.

---

## License

See the `LICENSE` file in this repository for licensing terms.

---

<div align="center">

*AEVOR — engineered, from the ground up, to be secure, fast, decentralized, private, and connected, all at once.*

</div>
