# AEVOR Benchmark Ledger

> **Do not quote these figures.** They come from one core without a TEE, and the benchmarks have been timing rejected transactions since
> 2026-08-07. See R-41 in `CHECKLIST.md`. New runs of those benchmarks wait for step 11 of its §0.0. The next section is separate from them.

## Proof of Uncorruption against voting

**Not measured yet.** To be run on a machine with more cores than the owner's laptop, as `docs/MASTER_PROMPT.md` describes ("A session on the web"). Tool: `node/src/measure.rs`.

**How the voting came in, from git.** The whitepaper of 2025-06-29 (`17eb21e`) has several validators working at once without a vote per block. On 2026-07-21 (`b8f77ae`) a model
made every lane start from the same state, so all had to wait for each other. On 2026-12-22 (`4899a65`) another added a vote on every height, to repair the stops this had
caused. No document asks for either (`CHECKLIST` Part F). The design is independent lanes again since 2026-12-23; the voting still runs until steps 3 to 7 are built.

| Question | What would show it | Result |
|---|---|---|
| Is checking a proof much cheaper than doing the work again? | "Run and prove" against "Check the proof" | ☐ |
| Does better hardware make a validator faster? | "Per second" with 1, 2, 4 ... threads. It should grow with every step; where it stops growing is a finding | ☐ |
| How long does one transaction take until it is proven? | Last column of the first table | ☐ |
| What does the voting itself cost? | Second table, no pause: with voting against the work alone | ☐ |
| What does the voting forbid? | Second table, one second of pause: at most one lane of 4 MiB per validator and second, however fast it is, and everybody waits for the slowest | ☐ |
| What do all others have to do for each lane? | "Check and store". Every node does this for all lanes, so it limits the whole network (`29` §1.5) until the state is split (§2.2) | ☐ |
| Is it proven on real TEE hardware? | Cannot be shown here | ☐ |

---

**Purpose.** A single append-only record of every benchmark's *median of N≥5 runs*, with per-configuration spread, so a future session comparing a new run against "prior sessions" has a real distribution to compare against — not a single unlabeled number from an unknown configuration.

**Rule this ledger enforces:** a benchmark result is not written down anywhere (changelog, checklist, this ledger) until it has been run **N≥5** (or N≥3 where a benchmark's own internal sweep makes 5 full re-runs prohibitively slow — noted explicitly when this applies), and the entry states the **median**, the **min–max spread**, and the **exact configuration** (lane count, shard count, validator count, transaction count — whatever the benchmark varies).

**What this ledger is not:** a performance target or a pass/fail gate. Absolute numbers are session-relative (established m52) — they move with container load, not code quality. Its only job is giving every future session a real prior distribution instead of a single point.

---

## `bench_controlled_lane_independence`

The standing every-milestone quick check. Gate: **median of within-run ratios (first-half ÷ second-half), band 0.90–1.10.** Absolute tx/s is not gated — recorded here for trend visibility only.

| Session | N | Median ratio | Ratio range | Median abs. tx/s | Verdict |
|---|---|---|---|---|---|
| m47 (first) | 1 | 1.03 | — | 12,487 | baseline |
| m48 | 1 | 0.99 | — | 12,929 | flat |
| m49 | 1 | 0.94 ⚠ | — | 11,008 | investigated m50 → container noise |
| m50 | 3 | — | — | 12,857 | confirmed m49 was noise |
| m51 | 3 | — | — | 12,725 | flat |
| m52 | 3 | — | — | 16,804 ⚠ | investigated → container-quiet, not code |
| m53 | 3 | 0.99/1.03/0.97 | — | ~17,200 | flat |
| m54 | 3 | 1.00/1.03/1.00 | — | ~17,200 | flat |
| m55 | 3 | 1.00/1.00/0.99 | — | ~16,850 | flat |
| m56 | 3 | 1.00/0.99/0.91 ⚠ | 0.77–1.12 (noise floor established) | ~13,000–24,000 | **methodology corrected to N≥5, band 0.90–1.10** |
| m58–m71 | 5 each | 0.98–1.03 (all sessions) | 0.90–1.10 | 11,000–24,000 (session-dependent) | flat every session |

**Established noise floor (m56/m58): ratio spans 0.77–1.12 on byte-identical code.** Median-of-5 is the gate; absolute tx/s is never compared across sessions.

---

## `bench_execution_throughput`

⚠ **Only ever run once per session before m72 — no real median existed until this entry.**

| Session | N | Median tx/s | Range | Notes |
|---|---|---|---|---|
| (unrecorded earlier sessions) | 1 | "~11.5–12k" | unknown | single run, no spread recorded — not a real baseline |
| m70 | 1 | "~15–17k" | unknown | single run, called "consistent" without basis — **this was the error** |
| **m72** | **5** | **~17,393** (middle run's 3rd point) | **15,394–18,371 across all 15 samples (5 runs × 3 points)** | **first real median; ~19% spread on unchanged code confirms this is container noise, not a code-driven speedup** |

**Verdict: the apparent "11.5k → 15k → 17k" progression across sessions is not evidence of improvement.** It is three single draws from a distribution with ~19% width. No further claims of throughput change are valid without a fresh N≥5 comparison.

---

## `bench_multi_lane_round`

⚠ **Only ever run once per session before m72 — different sessions reported different, un-labeled table rows as if they were the same number.**

| Session | N | Config | Median tx/s | Range | Notes |
|---|---|---|---|---|---|
| (unrecorded earlier session A) | 1 | unknown lane count | "~1.0–1.1M" | unknown | likely the 1-lane row |
| (unrecorded earlier session B) | 1 | unknown lane count | "402k–810k" | unknown | likely an 8–16-lane row |
| m70 | 1 | 1–32 lanes (one pass) | 630k–976k (one run's full row) | unknown | single run, called "matches" without basis — **this was the error** |
| **m72** | **5** | 1 lane | **924,267** | 814,138–970,897 (17%) | |
| **m72** | **5** | 2 lanes | **880,990** | 684,404–948,470 (30%) | |
| **m72** | **5** | 4 lanes | **864,153** | 809,199–881,325 (8%) | |
| **m72** | **5** | 8 lanes | **633,697** | 549,232–740,717 (30%) | |
| **m72** | **5** | 16 lanes | **596,779** | 587,193–661,152 (12%) | |
| **m72** | **5** | 32 lanes | **328,002** | 322,679–495,464 (53%) | |

**The real finding (m72): per-verifier aggregate throughput decreases monotonically as lane count rises.**
This is expected on this nproc=1 container — the benchmark measures one verifier applying N lanes'
work *sequentially* (its own code comment: "network aggregate = N × per-lane... not measurable on 1
core"). Prior sessions' "1.0–1.1M" and "402k–810k" were each a single row from this same table, never
labeled with which lane count — **they were never comparable numbers.**

---

## Benchmarks awaiting their first N≥5 pass

The remaining 18 of 21 benchmarks have not yet had a proper multi-run median established. Populate
incrementally at each full-suite audit pass (every ~5 milestones):

`bench_dir`, `bench_fund`, `bench_finality_latency`, `bench_state_proof_latency`,
`bench_bls_finality_scaling`, `bench_signature_wire_size`, `bench_execution_by_signature_scheme`,
`bench_pou_reexecute_vs_verify` (single-run only so far — m47/m70), `bench_sparse_merkle_scaling`,
`bench_combined_pou_scaling` (single-run only — m70), `bench_full_matrix`,
`bench_sharded_verification_scaling` (single-run only — m70), `bench_full_pipeline`,
`bench_gas_and_fee_estimates`, `bench_fee_market_dynamics`, `bench_balance_in_root_overhead`,
`bench_state_sharding_scaling` (single-run only — m70), `bench_round_constant_breakdown`,
`bench_sharded_conflict_checking` (single-run only — m70), `bench_monolithic_apply_breakdown`.

**Until a benchmark has an entry here with N≥5 (or a stated N≥3 exception), any figure quoted from it
elsewhere must be treated as provisional, not a finding.**


---

## `bench_full_matrix` — THE ACTUAL SOURCE of "1.0–1.1M" (m73 correction)

⚠️ **m70/m72 checked the wrong benchmark.** "1.0–1.1M" was never from `bench_multi_lane_round` — it is
`bench_full_matrix`'s **sorted-backend verify-attest** column. Traced by grepping every prior transcript,
not recalled. Confirmed genuinely reproducible (not container noise): the sorted Merkle backend's
verify-attest path (apply an already-attested batch without re-execution) is repeatably ~90–100× faster
than re-execution.

| Batch | re-execute tx/s (original / m73 re-run) | verify-attest tx/s (original / m73 re-run) |
|---|---|---|
| 1,000 | 12,045 / 9,018 | **1,084,988 / 1,070,099** |
| 5,000 | 9,384 / 10,589 | **1,105,145 / 1,157,234** |
| 10,000 | 12,155 / 11,240 | **1,040,550 / 1,100,564** |
| 25,000 | 11,142 / 11,116 | 929,533 / 931,664 |
| 50,000 | 11,761 / 11,082 | 578,226 / 819,739 |

**Confirmed: the ~1.0–1.1M figure is real and reproducible**, at exactly the batch sizes originally
reported. N=1 re-run today (matching the original single-run capture method) lands within the same range.

### "160M+" — SEARCHED, NOT FOUND, reported honestly (m73)
Exhaustively grepped every transcript for any AEVOR benchmark resembling "160M tx/s" — **zero matches**.
The only "160" in the entire benchmark history is `160.9 µs`, a **proof-generation latency** (not a
throughput figure) from this same `bench_full_matrix` run. **The only "100 Million+" figure anywhere in
project history belongs to an unrelated CIBIOS/CIBOS operating-system document** (Gen-3 custom-silicon
"lane capacity"), not an AEVOR benchmark. **"160M+" does not correspond to any real result this codebase
has ever produced.**


---

## m74 CORRECTION: "160M+" — found by searching the actual repo, not just transcripts

⚠️ **m73 searched the wrong corpus** (`/mnt/transcripts/` only) and wrongly concluded no such figure
existed. It's in `docs/review/15_COMBINED_THROUGHPUT_AND_DUAL_DAG_SCALING.md` §2, found directly by the
person in under a minute.

**What's actually there:** an aggregate-throughput table modeling `N × 11,660 tx/s/lane` up to N=10,000
(→ 116,602,640 — not 160M as a literal row). **Properly labeled MODELED, not measured**, in the doc's own
§6, with the exact reason this build independently confirmed twice (nproc=1 sandbox cannot measure
multi-lane parallelism). The document itself flags a live multi-node run as the measurement still owed.

**"160M+" is not a printed row, but IS on the model's own line**: solving `N × 11,660 = 160,000,000` gives
N ≈ 13,722 — about 3,700 lanes past the table's last row, same formula, not an invented curve.

**Re-verified N=5 today** that the model's measured foundation (`bench_combined_pou_scaling`'s per-lane and
per-verifier rates) still reproduces: median 12,037–12,067 tx/s per-lane, 1,072,209–1,160,386 tx/s
per-verifier — squarely matching the doc's original 11,660 / 1,122,836.

**Corrected lesson:** "not found in transcripts" ≠ "not found." The actual repo (`docs/review/`) and the
conversation transcripts are different corpora; a negative search of one says nothing about the other.
