# Note: AEVOR Chip

**A note, not a part of the design.** This folder is in `.gitignore`: it lies in the working folder and in the archive, and is never committed. No document of the design refers to it. (Owner, 2026-12-28: *"if there is no chip there is no chip … I just want to make note of chip insights."*)

**There is no AEVOR Chip, and the design needs none.** Everything here is an idea, weighed on one evening.

## How far is this the truth?
**It is a judgement, not a proven fact.** The numbers behind it are of version 2, on one laptop with 2 cores. Of version 3 nothing has been measured.

| | |
|---|---|
| **Holds, whatever the numbers** | The design needs no chip of its own. Homes share nothing and strands can be calculated in any order, so each core can have a task of its own on any ordinary processor (`29` §1.4, §1.8e) |
| **Holds only for that laptop and version 2** | "Signatures are 78% of a payment", "at most 4.5 times faster" (or 5.8 with another run and without the waiting list), "185,000 payments a second" |
| **Not known** | Whether a chip of our own would make version 3 faster, and by how much |

Three places where the numbers do not rest on the right design:
1. **The shares are times, not work.** The signatures used all cores, the lane mostly one. With more cores the signatures get quicker and the lane does not, so 78 to 22 is true for 2 cores and for nothing else. In version 3 every validator also calculates strands of others.
2. **The 4 millionths of a second are only the laying together** of bits, with a small program that is not AEVOR's. In the network every validator says with a *signed* message what it has calculated. Checking 1,000 such signatures takes about 25 thousandths of a second on that laptop, some 6,000 times longer. The rails cost nothing; the messages do. (Passing on through neighbours, `29` §1.0f, and signing off branches, §1.0g, are there for that.)
3. **The limit of one core is our program's, not the design's.** By design what touches different things runs side by side.

**What would tell:** the baselines of version 3 (`29` §1.17, step 4). Until then nobody should say that a chip is worth it, nor that it is not.

**Not checked again:** the outside figures below were looked up in an earlier session of 2026-12-28, each with its link. I have not opened the links again. The figures are their makers' own.

---

## The idea
**What comes from whom:** **[O]** the owner's words, **[C]** the owner's papers on [CIBOS and CIBIOS](https://github.com/RebornBeat/CIBOS-Complete-Isolation-Based-Operating-System) (read at `a1c78b1`), **[M]** put together or judged by the model.

> *"Capture this, the parallel in parallel, as they all come in. … This is like a processor design. It can be AEVOR Chip we call it. … There is CUDA, but what is ours? … We see how it works on binary, and then look into my CIBOS chips … for that quantum-like computing, and confirm then this for blockchain."*
>
> *"CUDA is CUDA, where the full processor works on one task. … It differs from CUDA, specialized for this. … Not for a network, but for them to be specialized, working on the tasks: their own home and rails, the preview state in parallel, and the rails, them coming in at checkpoint."*
>
> *"Go over how it would be seen in each chip type … to define if there is real value, not hype."* (Shortened, spelling put right.)

## What is meant
**One processor with many cores, each made for its task, all at work at the same time** [O]: the own home, the strands of others, the rails, the state of the previews. At the checkpoint they come in together, and none has waited for another.

| | What works together | On what |
|---|---|---|
| **CUDA** | All threads of one graphics processor | One task: the same program for all, each on other data. The usual word is *SIMT* |
| **NVLink** | Several graphics processors, joined | One task that is too large for one of them |
| **AEVOR Chip** | The cores of one processor | **Many different tasks at once.** Each core has its own program and its own memory; only messages go between them, and nobody stops for a common beat. The usual words are *MIMD, shared nothing, asynchronous* |

**Our unit is the strand:** a section of a home's lane, from bookmark to bookmark (§1.8e), as the thread is CUDA's. CUDA's groups of threads have to be able to run in any order ([NVIDIA](https://docs.nvidia.com/cuda/cuda-programming-guide/01-introduction/programming-model.html)), and that is our rule too: *what may happen in any order may happen at once.* But in CUDA all run one program, share memory, and whoever writes the program says what may run side by side. Here each strand has the state at its bookmark, shares nothing, and the declaration says what may run side by side (§1.3a). Its result is laid on the rails by fingerprint and carries a proof. So what CUDA is for graphics processors, **AevorVM with declarations, strands and rails** is for AEVOR.

## The tasks of a validator, on each kind of chip
All of these go on at the same time, each beside the others [O]. The second column is version 2 on a laptop with 2 cores and a software TEE (`BENCHMARK_LEDGER`, 2026-12-25: 5,000 payments take 121 ms for the signatures, on all cores; 7 for the waiting list; 27 for the lane, mostly on one core; programs 122, 8 and 80). **It is no share that holds elsewhere** (see point 1 above).

| Task | Time on that laptop, version 2 | Server processor | Graphics processor (CUDA) | Many cores, each its own program | AEVOR Chip |
|---|---|---|---|---|---|
| **Check signatures** | 78% of a payment, 58% of a program | Good: 1.2 million a second on 8 cores with a new library, not audited yet ([report](https://solanacompass.com/news/overclock-validators-narya-ed25519-cuts-solana-signature-verify-tile-count)) | Fastest: up to 6.8 million, in batches of a million ([one published test](https://github.com/boli112233/proof-of-parallel)) | Poor fit [M]: made for small inexact numbers; signatures need long exact ones | Not needed; can be bought |
| **Run the own home** | 22% of a payment, 42% of a program, the waiting list included | Good | Strong if all run the same program: 8.3 million simple transfers a second ([CuEVM](https://arxiv.org/abs/2611.14916)). Weak where each does something else | The right kind | The right kind |
| **Strands of others** | The same two once more (§0.4) | As above | As above | As above | As above |
| **The state and its root** | Most of taking in the lanes of others (§2.3) | Held up by memory | Hashing is fast; the state has to fit on the card | Too small: Graphcore has 900 MB ([source](https://arxiv.org/pdf/2403.04714)), some 2 million entries of ours (§4.1) | Each home beside a memory of its own. Fits the design; the gain is unknown |
| **Rails** (laying together) | Not in version 2; millionths of a second, below | Enough | Pointless | Pointless | Pointless |
| **Previews, beacons, flags** | Not in version 2. One signature each, and the way there | Enough | Only for the signatures | Pointless | Pointless |
| **Proof:** key, counter, clock | — | Has one, but the owner of the machine can take its keys out ([TEE.fail](https://tee.fail/)) | A sealed mode with a report of its own ([ACM](https://queue.acm.org/detail.cfm?id=3623391)), which can be passed off from another machine ([TEE.fail](https://tee.fail/)) | Graphcore, as an experiment ([2023](https://www.usenix.org/conference/atc23/presentation/vaswani)) | **Here is the value** |

## Is there real value? [M]
**None seen in silicon for the rails.** Laying together the rows of 1,000 validators for 400 strands, and finding what is missing, took 3.6 millionths of a second on one ordinary core (measured 2026-12-28: C, one core at 2.1 GHz, median of 21; 43 for 4,000 strands, 430 for 40,000). A message to the other side of the world takes about 100,000 through glass. Rails and previews need a core of their own, so that they disturb nobody. What costs time in them is the signature on each message (point 2 above), and that is ordinary signature work.

**None shown for speed, and none ruled out.** If signatures cost nothing at all, a payment would have been 4.5 times quicker on that laptop with version 2, and a program 2.4 times. The hardware for that can be bought. After it our own program is the limit: one part of making a lane still runs on one core and ends at about 185,000 payments a second with cores like that laptop's (R-138), however many there are. That is a limit of the program, not of the design (point 3 above).

**Real, and it needs no chip: a home for each core.** Only one home writes a thing (§1.4), so the cores of a validator can share nothing either: each holds its partitions, has its own memory, and sends messages. That is the way of working meant above, on a processor that can be bought. Makers of databases do it so and report five times the throughput on ordinary servers ([Seastar](https://www.scylladb.com/2015/02/20/seastar/); their own figure). The same for signing, previews and rails on cores of their own (R-148).

**Real, and only a chip gives it: the proof.** Whoever has a machine in hand can take keys out of common processors, with parts for under 1,000 dollars. What is public can bear that (§1.15). What is private cannot (§6). A chip that keeps the lane key, the counter that signs each number once, the clock and private memory inside itself would close it. It can be small. A chip with an open plan and a key of its own is in computers on sale since March 2026 ([OpenTitan](https://opensource.googleblog.com/2026/03/opentitan-shipping-in-production.html)). By itself it does not show which code ran on the processor beside it; that stays with the processor's own report. Together two makers would have to be broken instead of one.

**Unknown: homes beside a memory of their own.** If the baselines show that memory is what holds a validator up, a large chip could be worth its price, which starts at some 50 million dollars ([estimate](https://newsletter.semianalysis.com/p/the-dark-side-of-the-semiconductor)). Until then it is a guess.

## What comes closest today
| | The same | Not the same |
|---|---|---|
| [Graphcore IPU](https://docs.graphcore.ai/projects/ipu-programmers-guide/en/latest/about_ipu.html) | 1,472 cores, each with its own program and its own memory; only messages. As an experiment also a sealed mode | All stop at a common point in every step; the memory is small |
| [SpiNNaker](https://eprints.soton.ac.uk/380987) | Over a million cores, own memories, small messages, no common beat | Made to imitate nerve cells |
| [Tenstorrent](https://github.com/tenstorrent/tt-metal/blob/main/METALIUM_GUIDE.md) | Five small processors with fixed roles in every core, own memory, messages; RISC-V, open software | Made for AI |
| [Cerebras](https://arxiv.org/pdf/2511.09447) | Up to 900,000 cores with 48 KB each; a task starts when its data arrives | Made for AI |
| Chips for contracts ([EVMx](https://arxiv.org/abs/2507.23518), [MTPU](https://doi.org/10.1145/3579371.3589067)) and for signatures ([Wiredancer](https://jumpcrypto.com/resources/wiredancer-hardware-acceleration-for-high-performance-blockchains)) | Made for blockchains | One task only |

None was found with home, strands, rails, previews and proof together (a few searches on 2026-12-28, not exhaustive). *That nobody has it is no proof that it is worth having:* the section above says what is.

## How it works on binary
Every step of coming in (§1.8e) is one of the simplest things a binary processor does. That is why it costs so little:

| Step | On binary |
|---|---|
| Is my strand the one on the rails? | Two fingerprints of 256 bits: exclusive-or, and look whether all of it is zero |
| Who has which strand? | One bit for each strand. 400 strands are 50 bytes |
| Laying together what all have brought | OR of the rows |
| What is still missing? | *Rails* AND NOT *have* |
| Which missing strand can begin? | One for which *needs* AND NOT *arrived* is zero |
| Which of those first? | Any. It changes the pace and never the result |
| Has somebody laid down something else? | Two fingerprints at one place whose exclusive-or is not zero. That strand is held back; all others stand |

**This is why the order of coming in changes nothing:** OR has no first and no second, and 1 OR 1 is 1. Whoever comes first, last or twice, the row is the same. *Calculated by me* and *by others* are two rows (V5); only the first is signed as one's own. What takes time is only what is missing: 400 strands take 50 steps on 8 cores and one on 400 (counted, not measured; strands are not equally long).

**What stays one after the other, on any chip:** what touches the same thing within a home (§1.5); messages between far places; writing to disk what has been signed before it is sent (§4.2).

## CIBOS, checked for a blockchain
The owner's papers describe computing without shared state, on ordinary parts and at room temperature. They call it *quantum-like*: many results are kept side by side, by the way it is built and not by effects of quantum physics. Its four properties, held against this record [M]:

| Property [C] | In AEVOR | Does it hold for a blockchain? |
|---|---|---|
| **P: parallel ways,** all results kept | Homes, lanes and strands side by side. Nothing valid is thrown away (§1.8f) | **Yes** |
| **I: no interference.** No lock for all, no shared memory that changes, only messages | One home writes a thing; lanes hand each other only what is signed (§1.4, §1.5) | **Yes.** It is the same rule |
| **N: the order is open, the result is right** | Whatever the order of arrival, the same state (§1.5) | **For the order, yes. For a result, never:** it has to be the same bit for bit on every machine. Chance may choose only what does not matter. Where all have to choose the same (head to head, the drawn ones), the value fixed beforehand chooses (§1.7a) |
| **A: the application decides,** nothing collapses | The user decides when the trust is enough (§1.10) | **For trust, yes. For truth, never:** that the proof decides, and of two payments with the same money the established checkpoint has one (§1.8c) |

**Confirmed, with two limits that a blockchain adds.** An operating system may leave a result open and let the program choose. A blockchain may not. What fits as it is: cores that share nothing, readiness worked out from what has arrived ("Catch and Release"), messages instead of shared memory, isolation set by the firmware before anything else runs. That is the same kind of processor as above, so CIBOS and AEVOR ask for the same thing. The papers also keep Dilithium3 as a safe signature against quantum computers; it is the ML-DSA-65 AEVOR uses.

*Not taken over:* the papers' comparisons with quantum computers and their figures (some 100,000 contexts on ordinary machines, over 100 million on a chip of their own). They are estimates, and none has been measured. *One word means two things:* a *lane* there is one isolated running thing on a machine; here it is what a home has done, shared with all in its environment. On a chip we say **strand**.

## What the design asks of every hardware
1. **The same result, bit for bit.** If results divide by platform, the hardware or the code has a fault: the strand is held back and flagged, and nobody is slashed for it (§1.18, V10).
2. **The proof decides, not the speed** (§1.0a).
3. **Approved like any platform,** with a version, by governance (§1.7b).

## In which order [M]
1. ☐ **One home for each core, in our own program,** and signing, previews and rails on cores of their own (R-148). No chip is needed for it.
2. ☐ **Sections** (R-167) and **baselines** (§1.17, step 4). They say where the time of version 3 goes.
3. ☐ **Signatures on what can be bought:** newer processor instructions first, then a card or a programmable chip, inside an approved environment (R-12).
4. ☐ **The small chip for the proof,** begun from an open plan: key, counter, clock. With it private work on machines whose owner is not trusted (§6).
5. ☐ **The large chip,** only if step 2 shows that memory is the limit: first as a model, then on a programmable chip, then in silicon.

CIBOS plans two years for specification and simulation, up to the fourth for programmable chips, up to the eighth for first chips [C]. These are its own estimates for its own chips.

☐ **For the owner:** whether the small chip begins with OpenTitan and RISC-V; whether CIBIOS and CIBOS become an approved environment, first on processors that can be bought.

*Terms:* AEVOR Chip = *asynchronous shared-nothing many-core processor with on-chip root of trust*; one home for each core = *shard-per-core, thread-per-core*; the small chip = *discrete root of trust with monotonic counter and trusted clock*.
