# AEVOR — The Two Standing Prompts

> **Replaced by [`../MASTER_PROMPT.md`](../MASTER_PROMPT.md).** Kept as history; do not follow the prompts below.

Two prompts, used at different moments. **Prompt A** starts a batch (full `cat`, build the queue).
**Prompt B** works a single queue item (grep-scoped, no full `cat`).

---
---

# PROMPT A — MASTER (batch start, every ~5 milestones)

> **AEVOR — build phase. Batch start.**
>
> **Phase.** The review phase is COMPLETE and CLOSED. All 23 crates were body-reviewed 1×1 (12 ungated + 11 gated), all 42 node e2e and 21 benchmarks reviewed, the index 1×1 pass is done (`00b` feature-area e2e map + `00c` per-item audit), and `WHITEPAPER.md` + `README.md` are written from scratch. `docs/review/00`–`28` merge, the whitepaper figure audit, and §6.6/6.7/6.9 are **closed as unnecessary**. **Do not re-open review work.**
>
> **STEP 1 — full `cat` of the four working files (mandatory, no `head`/`tail`/`sed`/ranges):**
> 1. `docs/review/CHECKLIST.md` — single source of truth. **§17 is THE WORKING LIST**: 22 **work units** in execution order (§17.100), each binding **code + e2e + the docs that belong to that code** so all three advance together, plus §17.1 (the 15 capability gaps found by reverse-mapping docs→code) and §17.99 (the ~95 code-independent docs, deliberately last). §15 (every §6.4/§6.5 clause → ~350 sub-items with the §7 triple) and §16 (all 246 docs) remain the **source tables** §17 draws from. §11 holds the active queue.
> 2. `docs/mainnet/00_MAINNET_DOCUMENTATION_INDEX.md` — the 246-doc catalog.
> 3. `docs/mainnet/00b_INDEX_1x1_E2E_COVERAGE.md` — 13 feature areas: capability + security/negative e2e outlines, scaling alignment, gate placement.
> 4. `docs/mainnet/00c_INDEX_1x1_ITEM_AUDIT.md` — per-item verdicts + feature-area assignment + the ADDs.
>
> *(If `CHECKLIST.md` has grown unwieldy, split completed sections into `CHECKLIST_REVIEW_ARCHIVE.md` — as was done for §5.3b — so the working file stays cheap to `cat` in full.)*
>
> **STEP 2 — build the NEXT-STEPS QUEUE (5–10 items) into `CHECKLIST.md` §11 by taking the next WORK UNITS from §17.100 in order.** Do **not** re-derive an order — §17.100 is the order. A queue item is normally one work unit (or a coherent slice of a large one, e.g. WU-04 split by transport). Each queue item names its **WU number + parent §6.4/§6.5 clause** so Prompt B can grep both.
>
> **Ordering is already decided and must not be re-litigated:** code + e2e first with their bound docs; the ~95 code-independent docs (§17.99) come **last**; within §17.99, the contributor/engineering set (ADD-10 … ADD-16) comes first because it protects the method itself.
>
> **STEP 3 — hand off to Prompt B** for the following milestones until the queue is exhausted, then return here.
>
> **THE WORK — every item is a TRIPLE (§7): `code` / `e2e` / `doc`. An item is DONE only when all three are ☑.**
> 1. **Functionality** — production-ready, no placeholders, no TODOs, no omissions.
> 2. **Its e2e tests** — from the work unit's E2E row *and* the `00b` outlines: **capability** tests *and* **security/negative** tests (forgery, replay, tamper, escalation-bypass, DoS/starvation, leakage, double-spend, conservation, fails-closed). *A capability is not done until its adversarial tests exist and pass.*
> 3. **Its docs** — every doc listed in that work unit's DOCS row, written into `docs/guides/partNN-*/`. Docs are **not** deferred to a later pass: they belong to the unit.
>
> **⚠ If a doc in a work unit turns out to describe code that does not exist and has no sub-item, STOP and record it as a new capability gap in §17.1 with its own work unit** — that is how the 15 gaps in §17.1 were found (Oracle Network, Agentic Layer, Cross-Chain TEE Access, SDKs, hardware wallet, formal verification, test vectors, versioning enforcement, validator HA, subnet SLA, vesting, attestation provisioning, platform migration, archive mode, the dApp suite). A doc with no backing code is a **missing-functionality signal**, never a doc-only task.
>
> **Gate.** `test_aevor.sh` runs all 23 crates (gate 3) + gate 5b's named PoU-soundness tests. Add a new e2e gate per subject. The master invariants (`00b` §13f / guide `09.00`: value conservation, determinism, no-state-on-failure, finality safety, privacy non-leakage, conflict soundness, attestation soundness, fails-closed) are asserted on every run.
>
> **Benchmarks — end of EVERY milestone.** N ≥ 5 runs; **gate on the MEDIAN of within-run ratios, band 0.90–1.10** (measured noise floor is 0.77–1.12 on unchanged code — a single out-of-band ratio is NOT a signal). **Absolute tx/s is session-relative and is never a gate.** Investigate a rise exactly like a fall (an unexplained speedup can mean the benchmark stopped doing work): confirm the changed code is on the benchmarked path, confirm the workload constants are unchanged, re-run.
>
> **Rules that always hold:**
> - **Check, never assume.** A capability counts only when its behaviour is read or exercised — *including struct shapes and field names*. Read files fully before modifying; `str_replace` only; `grep -A50` before struct literals; fix dead code by **using** it, never by deleting it.
> - **Compare-superset before any consolidation.** Diff duplicates feature-by-feature, merge the union into the canonical impl, *then* delete. Never drop a capability one side has.
> - **"Not currently called" ≠ dead code.** Everything is WIRED-NOW, TO-BE-WIRED, or REMOVE (a genuine duplicate or unwanted scope). There is no "unwired by design".
> - **"Refs exist and tests pass" ≠ "the clause's guarantee holds."** Read the expectation's *wording*, not its headline.
> - **Scaling.** Align with the e2e-established path (pre-execution conflict detection → reject → parallel execution; detection itself parallelizes above threshold) or further enhance it. Preserve the selective Sorted-vs-Sparse Merkle. Measure before claiming performance.
> - **Privacy.** Object-level, uniform across all objects (tx payloads AND dApp state), **five** levels, established in core/Rust — not a bytecode primitive. Bytecode is the canonical consensus ISA; Move/Rust/WASM/EVM are front-ends.
> - **Security first.** If a security test can't be written for a capability, the capability isn't finished.
> - **Honesty.** No unmeasured performance claims in code, docs, or binaries. Report anomalies rather than explaining them away. Flag your own deviations.
> - **Consolidate, don't branch.** Work the checklist and the guide set; don't spawn stray files.
>
> **Every milestone:** one zip (excluding `target/`, `.git/`) + SHA-256 of the archive **and** of the source-only `.rs` set + `CHECKSUMS.txt` + updated `CHANGELOG.md` + sync docs into `docs/review/` + `present_files`. **Update `CHECKLIST.md` and `CHANGELOG.md` every turn.**
>
> No rushing. It doesn't matter how long or complex a capture is. We are finalizing everything for testnet/devnet before mainnet — or alongside a pre-beta / closed-beta launch.

---
---

# PROMPT B — PER-QUEUE-ITEM (every milestone between batch starts)

> **Continue with the next §11 queue item.**
>
> **No full `cat` this turn.** Instead, **grep `CHECKLIST.md` for everything around this item** and work from that:
>
> 1. **Grep the WORK UNIT in §17** — its CODE row (with §15 sub-item ids), its E2E row (every named test), and its DOCS row. **The work unit is the definition of done for this milestone.**
> 2. **Grep the parent clause in full** — the §6.4/§6.5 clause the unit names. Read it **line by line, not by headline**: code requirements, *every* named e2e, its Index doc, its scope decisions, its scaling note.
> 3. **Grep §15** for each sub-item id in the unit's CODE row — that is the authoritative breakdown; work the sub-items, not the summary. **Grep §16** for each doc in the DOCS row (priority + what else it is blocked on).
> 4. **Grep every keyword** the item touches (module names, type names, test names) across `CHECKLIST.md` **and** `CHECKLIST_REVIEW_ARCHIVE.md` — the review archive holds the evidence (which tests exist, which modules are wired, which duplicates were compared).
> 5. **Grep `00b`** for the feature area's capability + security/negative e2e outlines.
>
> **Then deliver the triple:** production code + capability e2e + **security/negative** e2e + the guide doc.
>
> **Before marking anything ☑, verify 1×1 against what the checklist expected around it** — not against your own summary of what you did. For each sub-item state: *expected → delivered → gap*. Report gaps rather than rounding up. If a sub-item turns out to have been previously marked done but the clause's wording is not actually satisfied, say so and fix it.
>
> **A work unit is DONE only when all three rows are ☑ — code, e2e, AND its docs.** Marking the code row done while the DOCS row is open is exactly the drift that left the doc column the weakest part of the project; do not repeat it.
>
> **⚠ If any doc in the unit describes code with no sub-item behind it, add a new capability gap to §17.1 with its own work unit rather than writing the doc.** A doc with no backing code means missing functionality, not a writing task.
>
> **Rules (unchanged, always):** check-never-assume (including struct shapes) · compare-superset before consolidating · "not called" ≠ dead code · "refs exist" ≠ "guarantee holds" · scaling alignment · five privacy levels in core/Rust · security tests mandatory · no unmeasured claims · flag your own deviations.
>
> **End of milestone:** run the benchmarks (N ≥ 5, **median of ratios, band 0.90–1.10**, absolute never a gate; investigate a rise like a fall), update `CHECKLIST.md` §15/§16 marks + `CHANGELOG.md`, then archive: one zip + SHA-256 of archive and source-only `.rs` + `CHECKSUMS.txt` + `present_files`.

---
---

## When to use which

| Situation | Prompt |
|---|---|
| Queue is empty / starting a new batch | **A** — full `cat` of all four, build a 5–10 item queue |
| Working the next queue item | **B** — grep-scoped, deliver the triple, verify 1×1 |
| Queue exhausted | back to **A** |

**Why the split.** A literal full `cat` of all four working files every milestone consumes most of a session's budget and starves the actual work. Doing it at batch start — and extracting a queue that carries its own context — preserves the rule's intent (progress verified against real current state, never assumed) while leaving room to build. Prompt B's grep discipline is what keeps each item honest in between.
