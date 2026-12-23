# 29 — Canonical Design Record

**This is the one design document.** It says what AEVOR is meant to be. Code that differs from it is a task in
[`CHECKLIST.md`](CHECKLIST.md), not a new design; a measurement or finding can change this document, a shortcut in
the code cannot. It wins over the whitepaper, the README, the guides and the older review documents.

Order of authority: the owner's decisions, this document, `CHECKLIST.md` (what is built), everything else.

---

## 1. Consensus and state

### 1.1 Corruption detection is attestation verification — NOT re-execution
**Canonical.** A verifier establishes correctness by verifying the producer's TEE
attestation and checking its enclave **code measurement** against a network-agreed
registry. This is O(1) per block and requires no re-execution.

**Evidence.** Re-execution runs at the produce rate (~11.5k tx/s) versus ~1.05M tx/s
for attestation verification — ~90×. Using re-execution as the mechanism would
reintroduce the O(N) execution cost Proof-of-Uncorruption exists to remove.

**Supersedes.** Any text implying validators re-execute to detect corruption. A
re-execution primitive was built, measured, found anti-scaling, and reverted. An
*optional, sampled* re-execution quorum remains available as defence-in-depth
against a compromised TEE — a tunable dial, not the mechanism.

### 1.2 Balances settle off-Merkle, bound by commitment
**Canonical.** Balance changes ship as explicit per-account deltas in `StateDelta`,
committed by `balance_commitment` inside the attestation body. Verifiers apply them
as hash-map writes and check the commitment.

**Evidence.** Committing balances into the Merkle state root measured **+112–136%**
on the verify path. The delta+commitment design gives identical consistency and
enforcement at ~zero throughput cost.

**Supersedes.** Any description of account balances as Merkle-tree state. Light
client balance *proofs* remain an opt-in capability at that cost.

### 1.3 The attestation body binds the producer
**Canonical.** The signed body binds the producer, the lane's position (network, height, ledger), the state change, and
commitments to its transactions, reads, balances, stakes, nonces, contract code, call flow and settled fees. A lane's
claimed producer must equal the attested one, and slashing attributes only to the attested producer.

**Evidence.** Without this binding, `LaneBlock.producer` was attacker-mutable
metadata used as the slashing offender: an attacker could submit a deliberately
invalid lane labelled with a **victim's** id and have the victim slashed. Fixed and
regression-tested (`lane_cannot_be_attributed_to_a_victim_validator`).

**Supersedes.** Any description of lane attribution as metadata alongside the
attestation.

### 1.4 Multi-lane settlement is sender-sharded
**Canonical.** Each account's transactions route to one lane per round, and each
lane credits only its own validator, so concurrent lanes touch disjoint accounts and
per-lane absolute balance deltas apply without contention.

**Defended structurally.** The apply path rejects same-object and same-account
writes across lanes, so a routing violation becomes a rejected round rather than a
double-spend. Transfers work across lanes because the payer's lane debits and the payee is only credited, and
credits add up in any order (R-11).

---

### 1.5 Lanes are independent; agreement is only for checkpoints
**Canonical (2026-12-23). Not built yet.**

| Question | Rule |
|---|---|
| Is the work correct? | The TEE evidence says so. No re-execution, no vote. |
| Could the producer sign two versions of a lane? | Not without breaking its TEE (§1.6). |
| Who checks the evidence? | Validators on the same TEE platform (§3.6). They also confirm they hold the lane's data (§1.7). |
| Is 2/3 of all validators needed for a lane? | **No.** Only for a checkpoint. |
| Who orders a sender's transactions? | The sender's one lane (§1.4). |
| Who orders calls to a shared contract? | The contract's **home lane**. The sender's lane signs the call and reserves the fee; the home lane runs it. If a call writes contracts with different homes, it runs in the home of the lowest object id (the existing `CrossShard::coordinator` rule) after the others hand their objects over. |
| When does a lane apply? | When it is certified and the lanes it names have been applied. Nobody waits for unrelated validators. |
| Why does every node reach the same state? | Each account and object has one writer lane at a time, reads carry versions, credits only add. Lanes that do not depend on each other apply in any order. |
| What is voted on? | Checkpoints: how far each lane has got, the state root, the validator set, assignments, and each validator's lane key. |

**Cost.** Certifying takes one small signature per verifier per lane, not per transaction, and a producer keeps working
meanwhile. Total speed is the sum of the validators, not the pace of the slowest. One real limit: a single busy contract
runs no faster than one validator, unless its storage is split over several objects.

**If a validator goes away,** its senders and contracts wait until a checkpoint moves them; others carry on. If more than a
third of all validators are away, lanes continue but nothing can be moved. A home lane can delay or reorder calls, as a
sender's lane can; moving assignments at checkpoints limits it.

**What a call touches is known before it runs.** A transaction declares every object it reads or writes, including those of the contracts
it calls, and anything undeclared is refused (`GatedObjectStore`). It cannot be worked out by reading the program, because a contract can
choose at run time whom to call (archive §17.184). So the home lane is known without running anything. Conflicts are found in one pass
over all transactions, never one pass per kind (archive §17.116).

**Within a lane, transactions that touch the same object run one after the other, in the lane's order.** They are not refused. Those that
touch different objects run in parallel (built, R-46). Why this and not refusal: §1.11.

### 1.6 One lane per position: the enclave's lane key
**Canonical (2026-12-23). Not built yet.** This is what makes the consensus hardware-based.

**The problem.** TEE evidence proves the accepted code did the work. It does not prove the producer did it only once. Today a lane is
signed with the operator's key file, which lives outside the TEE. An operator can start the accepted code twice and get two
genuine lanes for one position. A search of the older documents found nothing that addresses this.

**The rule.** The enclave creates a **lane key** inside itself when it starts. It never leaves the enclave and is never saved. The
evidence ties it to the validator and the accepted code. A checkpoint accepts exactly one lane key per validator. The
enclave remembers its position in memory and signs each position once. A restart or a second copy has a different key,
so its lanes are refused until a checkpoint accepts that key.

**Changing the key takes two checkpoints.** The first marks the old key as closing, and verifiers approve no more of its lanes. The
second records the old key's last certified position and accepts the new key from there. With one step, a lane certified just before
the change could be left out and undone. Moving an absent validator's senders works the same way. T-5 must test lanes certified while
the first checkpoint is still spreading.

**Why a vote is the wrong tool for this.** Verifiers are drawn, at most 64 per lane, so that checking does not grow with the network.
A draw cannot also guarantee uniqueness, because two lanes need only some of the drawn verifiers to cheat:

| Share of a platform's validators that cheat | Chance that one draw of 64 can approve two lanes | Chance that every approval of a lane is from a cheater |
|---|---|---|
| 20% | up to 0.4% | none in practice |
| 30% | 15–25% | below 1 in a billion |
| 33% | about 45% | about 1 in 130 million at worst |

(Calculated for platforms of 100–1,000 validators, 43 approvals of 64.) There is a new draw for every lane, so the first
column of odds is not acceptable and the second is. With uniqueness in the hardware, the draw only has to contain honest checkers, which
it does. The number 64 or 65 is not special: it is a constant (`VERIFIERS_PER_LANE`) where one symptom became visible. The present code
makes it worse by also accepting two thirds of the whole group, which can share no member with the draw. Very small
groups are weak too: with three verifiers, one cheat is enough (§3.6).

**If a vendor's TEE is broken,** two signed lanes for one position are proof. The lane is frozen, the validator slashed, and the next
checkpoint settles which one counts; nodes that applied the other rebuild. A dapp that must not trust any hardware waits until 67%
of validators have confirmed. That is what the security levels are for: the dapp's choice, not a consensus rule.

**The software TEE cannot give this guarantee,** because its operator controls the memory. It follows the same path and rules, and there
double lanes are only detected and punished. That is why mainnet needs hardware.

**What must run inside the TEE.** The lane key means nothing if the operator can reach the code or memory next to it. Inside: checking
signatures, checking the versions of what is read, executing, computing the result, choosing the position and signing. Outside, and not trusted: the
network, the disk, the APIs. Old state fed in from outside gives stale versions, and the lane is refused.

| Platform | How |
|---|---|
| AMD SEV-SNP, AWS Nitro | The whole node runs in the confidential machine. The measurement covers the whole image, and the image has no operator login and no debug mode |
| Intel SGX, ARM TrustZone, RISC-V Keystone | Only the inside part above is built as the enclave; the rest of the node runs next to it. **This split does not exist yet** |

Today the node is one ordinary program, so on the second group it cannot give this guarantee at all.

**To confirm on real machines:** that a paused or copied confidential VM cannot resume with its lane key, on each platform.

### 1.7 What a certificate means
Two thirds of the **one** drawn group say: the evidence is valid, and I hold this lane's data. The group is drawn from the producer's
platform by a seed the producer cannot influence. If drawn validators are away, a further draw replaces them; that is safe once
§1.6 is in place, and not before.

### 1.8 Why the code has Tendermint voting
A lane is accepted only on the exact state it was built on (`prior_root`), so all validators had to move together and one
offline validator stopped the chain. Commit `4899a65` (2026-12-22, written by a model) answered with a Tendermint vote on every
round. That treats the symptom. The causes are that reads carry no versions, lanes do not name what they depend on, and nothing but
the vote prevents double lanes. §1.5 and §1.6 remove the causes; then the vote goes. **It must not be extended.**

### 1.9 The rules by number
D1–D11 are quoted by checklist items.

| # | Principle | Source |
|---|---|---|
| D1 | Correctness comes from verifying the producer's TEE attestation and code measurement, not from re-execution. Sampled re-execution is an optional backstop. | §1.1; `22` §2–5, §8; guide 02.02 |
| D2 | A validator's weight counts only if its attestation is for this block, not a repeat, fresh, with a real measurement, and binds the outcome. No verified weight, no finality. | guide 02.02c; `aevor-consensus::pou` |
| D3 | Security levels (Minimal 2%, Basic 10%, Strong 33%, Full 67%) are **information for dapps and wallets**: how many validators have confirmed a transaction, so a client can decide how long to wait. They never decide what is valid, produced or final. | Owner's decision, 2026-12-23; `LAUNCH_GUIDE.md` line 91; `15` §4 |
| D4 | No level is raised, lowered or enforced by consensus. The whitepaper and guides 02.04, 02.05 and 02.02c said otherwise; this supersedes them. | Owner's decision, 2026-12-23 |
| D5 | "Valid until proven corrupted": the frontier advances only with attested work, is audited, corruption names its producer and is slashed, finalized results are not reverted (the one exception: §1.11). | §1.11; guides 02.04, 02.08 |
| D6 | No leader. Validators produce concurrently on their own lanes; throughput ≈ lanes × per-lane rate. | `WHITEPAPER` §4.3, §4.5; §2.1; `15` §2 |
| D7 | Each sender belongs to one lane. Conflicts are settled before execution: ordered within a lane, prevented between lanes. | §1.4, §1.11; `22` §7 |
| D8 | Verification is spread: verifiers drawn from the lane's own platform, two thirds of them certify, drop and continue on timeout, never halt (§1.7). | CHECKLIST §17.230, §17.242, §17.245; §2.3 |
| D9 | Pipelining; `prior_root` stops gating admission once reads carry versions. | §2.5; §17.232 |
| D10 | Where several enclaves run the same work, their results must be unanimous; divergence is evidence. | guide 06.08 |
| D11 | A network is as strong as the weakest platform it accepts. | §3.4 |


**Superseded:** Tendermint voting; any text that makes security levels a consensus rule; `16` where it says a signature prevents double
signing (it only proves it afterwards).

### 1.10 Security levels: for dapps, never a limit
**Canonical (2026-12-23). Not built yet.** The Security Level Accelerator was meant to make confirmations fast and visible. It never was a brake. The separate accelerator code goes (CHECKLIST R-77); this replaces it.

- **Confirmations cost no extra messages.** Every lane lists the newest lanes its validator has accepted since its last one. The lane is signed anyway, so this is a signed confirmation of those lanes and of all they list. A checkpoint vote counts too, for validators with nothing to send.
- **Accepted is not the same as needed.** The list is separate from the lanes this one depends on (§1.5). Nothing ever waits for it, so a level cannot slow or stop a lane.
- **A level is a share of stake:** 2%, 10%, 33%, 67%. By stake, because a count could be raised with many tiny validators. The API reports the number of validators as well.
- **It is fast by itself.** Nearby validators receive a lane first and so confirm first. Asking the nearest ones on purpose is not needed, and choosing who certifies by distance would break the random draw (§1.7).
- **What a dapp can do:** read the level, get told when it rises, or wait for one before it goes on. A contract cannot read the level, because each node sees its own at a given moment. It can accept a proof (the signed confirmations) as input, which every node checks the same way.

### 1.11 What is never undone, and what is only dropped
**Current rule (2026-12-23). Settled in the final review (CHECKLIST §0.0.2, F-1), not before.**

**What was decided, and why.** The first whitepapers (2025) ran transactions on a guess and rolled back on conflict. Commit `7e7c604` (March 2026) removed that.
Its reasons, from its text: no work is wasted on transactions that cannot commit, there is never a half-correct state, and a sender gets a clear answer.
It gives no measurement.

**Does the reason hold with PoU?** Yes, and more strongly than the text says:

| Point | No rollback (now) | Run on a guess, roll back |
|---|---|---|
| Evidence | A lane states one result, once | Fine only if every guess is settled *before* the enclave signs. Undoing signed work would make evidence worthless |
| Between lanes | A refused lane affects only its own producer | Undoing one lane undoes every lane built on it, on every node |
| Finality | Final means final | An application must handle a result that disappears |
| Busy objects | Calls run in order | Repeated re-runs, slowest exactly when load is highest |
| **What the user must supply** | **Every object, in advance** | Nothing. **This is the real advantage of the other side** |
| Contracts that choose at run time | Fail if they touch something undeclared, and the sender pays | Work |

**So the price of this choice is the declaration, and today the user pays it alone:** there is no way to try a transaction first and learn its objects (R-104). With a
trial run that fills in the list, no rollback keeps its advantages and loses most of its disadvantage. What remains: the state may change between the trial and the real run,
so a contract may then touch an object that was not listed.

**One variant to weigh in F-1:** a producer may guess *inside* its enclave, before signing, and re-run what clashed. Nobody outside can see it and nothing signed is undone. It would
lift the need to declare within one lane, but the home lane (§1.5) must still be known beforehand, so it does not remove declarations between lanes.

**The rule in each case.** The March text refused the second of two clashing transactions, but also said that dependent transactions are ordered. Ordering serves its reasons better:

| Situation | What happens | Is anything undone? |
|---|---|---|
| Two transactions in one lane touch the same object | They run in the lane's order. The order is fixed before either runs (§1.5) | No. Nothing is guessed |
| A program touches an object it did not declare | It fails | No. Its writes were only in its own buffer |
| A program fails or runs out of gas | None of its writes are stored. **Its nonce is used and it pays for its gas** (R-48) | No |
| A called contract fails | The whole transaction fails | No |
| Two lanes touch the same object | Prevented by the home lane (§1.5). A lane that read an old version is refused | No. That lane was never applied |
| A producer goes on before its last lane is certified (§2.5) | If that lane is refused, the producer drops it and its own later lanes, and its transactions wait for a new lane | Only unpublished-as-final work in the producer's memory. No other node had applied it |
| A node stops while saving | It finds the last complete height | No, once a height is saved as one unit (R-58) |
| A lane is certified | It is final on every node | **One exception:** a broken vendor TEE that signed two lanes for one position (§1.6). It can only concern lanes after the last checkpoint |
| A checkpoint is certified | Final without exception | Never |

**Why not refuse the second transaction?** It uses no less work in total, since the sender must send it again, and a popular contract would serve one call per
lane while its other users see failures that are not their fault. The cost of ordering is that calls to one object do not run in parallel, which is true either way.

**Three words, used strictly.** *Refused*: never ran, costs nothing. *Failed*: ran, stored nothing, pays gas. *Final*: is not undone. "Rolled back" is not used for transactions.

---

## 2. Scaling

**All figures in this section** come from one core, a software TEE and no accelerator, before the benchmarks broke (R-41). They show
proportions. They are not AEVOR's speed.

### 2.1 The governing equation
```
network throughput ≈ N_lanes × per-lane production rate
```
**Production is the bottleneck** (~11.5k tx/s per core), not verification (~1.05M,
~90× headroom) and not finality. BLS signatures are only a convenience for light clients and viewers (C-40). They never decide what
is valid and are not needed to produce or apply a lane.

**Measured basis.** Per-lane production cost is **flat** with lane count
(first-half vs second-half of 32 isolated lanes: ratio 1.01 / 1.00 / 0.99 across
three runs), so N validators on N cores give N × per-lane linearly. Sharded
verification keeps each validator's slice bounded (2–5 lanes measured as N grows
8 → 128). The ~1M tx/s ≈ 90 lanes and ~100M ≈ 9,000 lanes figures are projections
from measured independence and measured slice-bounding, not arithmetic assertion.

### 2.2 What sharding does — and does not — do
**Canonical.** State sharding does **not** multiply production. It removes the
**state ceiling**: without it every validator holds all state, so sustained high
throughput eventually exceeds any single node. Sharding makes the projection
*sustainable* rather than a burst.

**Measured** (8 lanes / 16,000 objects, same round applied at increasing shard
counts): per-validator objects stored fall 100% → 6.2% and apply time 23.00 ms →
4.58 ms at 16 shards; per-node verify rises ~0.7M → ~3.5M tx/s.

### 2.3 Which per-round costs shard
| cost | scales with | shards? |
|---|---|---|
| storage + Merkle root | objects | **yes** — by shard ownership |
| cross-lane conflict checks | objects | **yes** — perfectly, by object space |
| attestation verification | lanes | yes — via quorum slice assignment |
| deterministic ordering | lanes | **no**, and must not (determinism); 1 µs |

**Conflict checks partition perfectly** because a conflict is defined on a *single
object*: object X's conflicts are detectable only by whoever owns X, so each shard
checking its own slice catches every conflict **exactly once**. Measured 1.660 ms →
0.106 ms at 16 shards (**15.7×**).

**Coverage is structural, never implicit.** A validator checking only its slice
knows only *its* slice is clean. `certify_shard_conflicts` emits a
`ShardConflictCertificate` bound to a commitment over the exact lane set, and
`apply_lane_round_certified` **rejects** any round whose certificates do not cover
every shard for that lane set. Applying on a partial check would silently downgrade
the double-spend guarantee.

**Residual model.** Each shard needs an honest quorum (a fully byzantine shard could
falsely certify its slice) — the same assumption as sharded verification, so a
tradeoff rather than a new class of risk.

### 2.4 The monolithic ceiling is the Merkle tree
**Canonical.** For a monolithic validator, apply is dominated by state insertion +
Merkle root: **89.4%** (18.912 ms of 21.148 ms), versus conflict checks 7.8% and
attestation verification 2.8%.

**Consequence.** A Merkle root depends on all leaves and does not partition the way
conflicts do. **Sharding is the architectural answer to monolithic's dominant cost** —
each shard owns its own subtree. This is the measured justification for sharding
existing at all.

**Core-parallel conflict checking (built, gated).** Conflict checking is a live
production cost: **every validator checks conflicts on every round it applies**, so
speeding it up helps every node, monolithic included. It parallelises across cores
for exactly the reason it shards across validators — bucketing by object hash keeps
both writes to the same object in one bucket, so per-bucket duplicate detection is
exactly as complete as one global pass.

`detect_object_conflicts` implements this, gated two ways:

- **available parallelism** — measured on a single core, the bucketed path cost
  **~57% more** than a straight pass (2.604 ms vs 1.660 ms): extra allocation and
  partitioning with no parallelism to recover it. It therefore runs sequentially
  unless `rayon::current_num_threads() >= 2`. After gating, single-core cost
  returned to 1.736 ms — baseline within variance.
- **round size** — below 4,096 owned objects the hand-off costs more than it saves.

The multi-core speedup is **not measurable in this environment** (`nproc` = 1); the
partition argument and correctness are verified by
`parallel_conflict_detection_matches_sequential_above_threshold` (5,200 objects:
clean round certifies, planted cross-lane double-spend caught).

The 7.8% figure bounds the *ceiling* of this gain on a monolithic node, since Merkle
dominates at 89.4%. It is **not** a reason to exclude conflict sharding, and conflict
sharding is **not** excluded from monolithic.

### 2.4.1 Conflict certification is universal, not sharded-only

`certify_shard_conflicts` is one code path used by both modes:

- **Monolithic** owns everything, so `owns_object` / `owns_account` are always true
  and the function checks the **whole round** — identical safety to the inline check,
  no behavioural change.
- Monolithic is shard 0 of 1, therefore **complete coverage by itself**:
  `apply_lane_round_certified(lanes, &[])` succeeds with no peer certificates.
- It produces the **same state root** as the default `apply_lane_round`, which is
  unchanged and remains the default path.
- It still rejects double-spends in monolithic mode.

Verified by `conflict_certification_degenerates_correctly_for_monolithic`. Nothing
about sharding degrades or bypasses the monolithic guarantee.

### 2.5 Cross-round pipelining applies to both modes
**Canonical.** Pipelining is a round-*lifecycle* property, independent of state
partitioning: a round's authenticated root is known at apply, before its finality
certificate aggregates, so the next round produces while earlier finality settles.
Applied state advances at production rate; finality trails by the pipeline depth.

**Corrected 2026-12-23.** Only the producer goes ahead, in memory, on its own lanes. Every other node applies a lane when it is certified (§1.5),
so no node ever has to undo another's lane. "Applied before final" above holds for the producer alone (§1.11).

---

### 2.6 Hardware makes it faster; consensus must not cap it
The **TEE** replaces re-execution, which is what lets lanes add up. **Cores and accelerators** make each lane faster.

| Hardware | Should give | Today |
|---|---|---|
| TEE | No re-execution | Live; never run on real hardware |
| More cores | Faster lanes | Held back by signatures checked one at a time (R-42) |
| Faster validator | More work and more fees | Nothing: equal shares and lockstep rounds (P-3, P-10) |
| GPU | Batches of signature checks, hashing | Interface only (R-12) |
| CPU crypto instructions | Faster encryption and hashing | The wallet uses them; the node's detection code is not called |

| Other lever | Today |
|---|---|
| Many lanes at once | Lost to lockstep: everyone waits for the slowest, at most one round a second (P-3) |
| Evidence instead of execution | Live, except for lanes with staking or slashing |
| Next lane before the last is certified | Built (`node/src/pipeline`), not live (P-6) |
| Each validator checks only some lanes | Live by platform group |
| Lane size of about 2,000–10,000 transactions | Not tuned; limited to 4 MiB |

**Share of work (P-10):** a validator's share follows the work it had certified since the last checkpoint, up to a limit so that one
machine cannot take over. The limit is still to be chosen.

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
network, checking a lane is still *assigned* only to validators on the lane's own platform (§3.6). Forgery is prevented
because each format chains to a vendor root the network **pins as configuration**
(`TeeTrustRoots`), never carried inside the evidence. Platforms whose root is
configuration (TrustZone, Keystone) **fail closed** when it is absent.

### 3.3 Replay is prevented by binding
**Canonical.** Evidence binds the attestation body, which includes the lane's position on the chain. An old lane cannot be used again.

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

1. **Same platform checks same platform.** A lane is checked only by validators declared on the lane's own
   platform (§17.242), against that vendor's root keys and that platform's accepted code.
2. **They sign the verdict.** Enough matching signatures from that group form a certificate: two thirds of those
   drawn (§17.230).
3. **Everyone else checks the certificate.** It is ordinary signatures, the same for every platform. This is the
   bridge between platforms (§17.235).

**Versions need not align.** Measurements of different platforms are never compared. Each platform has its own
list of accepted code, which may hold several versions during an upgrade (§17.138 part 4), and a minimum
security version shuts out vulnerable ones (guide 06.09). What must match everywhere is the *result*, and it
does because every platform runs the same canonical bytecode (guide 02.07).

`12`, `27`, `28` §2.1 and `29` §3.2 say anyone *can* check any platform's evidence with public keys. That is
true of the mathematics. §17.242 decides who *is assigned* to: otherwise every validator would have to carry
and update every vendor's roots, code lists and version rules.

**The cost:** the certificate is only as strong as the platform's group, so a platform needs at least two
validators (§17.245), and more are safer.

The software TEE is one of these platforms, for machines without hardware. It takes exactly the same path.

---

## 4. Engine modes

| axis | default | alternative |
|---|---|---|
| state | **Monolithic** (full state) | `Sharded { shard_id, assignment }` (library only) |
| transport | encrypted validator links over TCP | `LocalNetwork` (tests only) |
| attestation | hardware evidence when a TEE is present | software TEE, refused on mainnet |
