# Benchmark Methodology & Scaling Verification

*Index: ADD-10 (Part 5 / Part 9) · Priority P1 · Overdue since m59, written m72 after a fifth instance of the mistake it exists to prevent*

Four corrections were earned the hard way across this project's build phase, each from taking an anomaly seriously instead of explaining it away. A fifth happened while this doc sat unwritten. Here is everything a future session — human or Claude — needs to not repeat any of them.

---

## The rule

**Every benchmark claim is a median of N≥5 runs, with the min–max spread and the exact configuration stated alongside it. A single run is never reported as a finding.**

This applies to every benchmark in the suite, not only the one designated as the quick per-milestone check. Reporting one number from one run — even if it happens to look like a prior number — is not verification; it's coincidence dressed as confirmation.

---

## Why: the noise is large and it is not subtle

Measured directly on this project's container: the same **unchanged code**, run five times, produced execution-throughput figures spanning **15,394–18,371 tx/s** — a ~19% width with nothing different about the code. A separate benchmark (`bench_multi_lane_round`) showed per-configuration spreads up to **53%** across five runs at the same lane count.

Absolute throughput on a shared or virtualized container reflects **container load at the moment of the run** far more than it reflects anything about the code being measured. A number from one run is a sample from a wide distribution, not a property of the system.

---

## The mistakes so far, and what each one teaches

1. **A benchmark drop can be a false alarm.** A ~15% apparent regression, investigated rather than accepted, turned out to be container contention — re-running the identical code three times reproduced the original range. *Lesson: investigate before concluding, and re-running unchanged code is the cheapest way to find out whether a change caused something.*

2. **A benchmark rise deserves the same scrutiny as a drop.** An unexplained ~30% *improvement* is just as suspicious as a regression — it can mean the benchmark stopped measuring what it claims to. *Lesson: a number moving in your favor is not evidence you can skip verifying.*

3. **A single outlier ratio is not a signal; a shifted median is.** Comparing one run's ratio against a fixed threshold produces false alarms at the edges of normal variance. *Lesson: the gate is the median across several runs, not any individual sample.*

4. **The gate itself must be measured, not guessed.** A threshold chosen by judgment rather than by measuring the actual noise floor can be tighter than the noise itself — which manufactures false alarms on unchanged code. *Lesson: measure the noise before setting a bound on it.*

5. **(This document's occasion.) A number from one run, called "consistent with a prior session," is not evidence of consistency — it's an unverified guess that happened to sound plausible.** Two different benchmarks were each run exactly once, their single results compared against single results from earlier sessions, and both comparisons stated as confirmed matches. Neither had ever actually been run more than once. When finally run N=5, one showed a genuine ~19% spread on unchanged code (the "consistency" was coincidence), and the other revealed that prior sessions had been quoting **different rows of the same table** without ever naming which row — meaning the numbers being "matched" were never comparable in the first place. *Lesson: "I ran it and got a similar-looking number" is not the same claim as "I ran it enough times to know what similar-looking even means for this benchmark," and only the second claim is safe to write down.*

6. **A "not found" claim is only as good as the corpus actually searched.** A figure ("160M+ tx/s") was searched for across every conversation transcript, found nowhere, and reported as not corresponding to any real result in the project. It was sitting in the actual repository the whole time — a properly-labeled *model* (not a raw measurement) in a committed analysis document, one step past that document's own last printed row on the same disclosed linear formula. The transcripts capture what was *run*; the repository captures what was *written and kept* — they are different corpora, and a negative result in one says nothing about the other. *Lesson: before reporting "not found," name which corpus was searched, and search the actual current repository content, not only historical conversation logs, before concluding something doesn't exist.*

7. **A benchmark is a test as well: it has to look whether the work it times was carried out** (2026-12-29). One measurement of version 3 timed programs that write to an object. Their signatures named no version, so the node refused every one of them, rightly. The measurement did not look, and printed a number for work that had not been done. *Lesson: every measurement ends by checking that what it timed has taken effect, and fails if it has not (`CHECKLIST.md` R-187).*

8. **A number about a whole network is taken through every step a node does for one payment** (2026-12-29). *77 times the work of one machine* stood in the design record for two days. It counted the calculating and left out that every node also checks every user's signature, which is four fifths of the work. For plain payments it is a tenth more, not 77 times. *Lesson: write down all steps with their times first, then say which of them are shared out (`29` §2.0).*

---

## What this means in practice

- **Every session that quotes a benchmark figure runs it N≥5** (or states explicitly why fewer runs were used — e.g., a benchmark whose own internal sweep already produces many data points may use N≥3 for practical time cost, but this must be stated, not silently substituted).
- **Report the median, the min–max range, and the exact configuration** the figure applies to (lane count, shard count, validator count — whatever the benchmark varies). "630k–976k tx/s" without saying at what lane count is not a usable number.
- **What has been measured only once says so beside the number.** The first numbers of version 3 (2026-12-29) are of that kind: they show where the time goes, and are no baselines.
- **Numbers of one version are never quoted for another.** Versions 1 and 2 did other work for a payment than version 3 does.
- **A number that "looks similar" to a past session is not verification of anything** unless both numbers came from a real multi-run median at the same configuration.
- **Absolute throughput is never compared across sessions as if it were a fixed property of the system.** It is session- and container-load-relative. The only reliable comparison is a within-session, same-code ratio (as used for the standing lane-independence check).
- **See `docs/review/BENCHMARK_LEDGER.md`** for the running, append-only record of every benchmark's real median-of-N figures, so this doc's rule has somewhere concrete to be applied and checked.

---

## The standing per-milestone / per-audit-pass procedure

1. **Every milestone:** run the designated quick-check benchmark N≥5, gate on the median ratio (band 0.90–1.10), record the run in the ledger.
2. **Every ~5 milestones (the full-suite audit pass):** run each of the 21 benchmarks N≥5 (or a stated N≥3), record medians and spreads in the ledger, and compare against the ledger's own prior entries for that exact benchmark and configuration — never against a differently-configured or single-run figure from memory.
3. **Any time a specific number is being used to settle a question** (a regression investigation, a design decision, a user's challenge) — the same N≥5 rule applies before the number is used as evidence, full stop.

---

## See also
`docs/review/BENCHMARK_LEDGER.md` (the data) · *Removal & Deprecation Log* (ADD-11) · `CHECKLIST.md` §17 (the methodology corrections' full history, in order).
