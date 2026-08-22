# The VM's Connection to Real Objects (§6.4c6)

*Index: c6 · Priority P0 · The most safety-critical placement identified in this build phase (§17.127 Finding 4)*

## The gap, precisely

Confirmed repeatedly across this build: the plain `Interpreter::execute` path (still real today, used wherever no object access is needed) has **no connection to any storage backend at all**. Not a limited object model — none. A transaction's bytecode could not read or write a single persisted object, with the current minimal instruction set or any future one. This was dormant rather than a live bug, because the capability it would have exploited didn't exist either.

## What closes it

`aevor_vm::objects::GatedObjectStore` — a thin bridge to the real, already-existing `aevor_storage::objects::ObjectStore` (`get`/`put`/`delete`/`exists`, backed by a real `StorageBackend`). This is deliberately **not** a new storage layer: `aevor-storage`'s object store was already real and tested; the gap was purely that `aevor-vm` had never been wired to call into it.

## The gate — why this file exists at all

The Micro-DAG's pre-execution conflict rejection is this project's central scaling claim: two transactions are checked for conflicts *before* either executes, using each transaction's *declared* `ReadWriteSet`. If the VM could touch an object outside that declaration, a conflict could exist that was never checked — the scaling claim becomes actively false for any transaction that hits this path.

Every access through `GatedObjectStore` is checked:
- **Read**: refused unless the object id is in `declared.reads` *or* `declared.writes`.
- **Write**: refused unless the object id is specifically in `declared.writes` — an object declared read-only cannot be written, even though it's readable.
- **Exists**: same gate as read (existence is still information about the object).

A refused access returns `VmError::UndeclaredObjectAccess` and — verified directly in tests, not just by return value — **never reaches the storage backend at all**.

## Status

15 tests (6 pre-existing on the data types, 9 new on the gate itself), including the exact property this module exists for: an object declared read-only cannot be written, and an empty declaration refuses every object.

**Update (milestone 80): the interpreter is now wired.** `Interpreter::execute_with_objects` adds `ObjRead`/`ObjWrite` instructions to the ISA, calling through `GatedObjectStore` for real — bytecode can now genuinely read and write persisted objects, gated by the declared read/write set at every access. The plain `execute()` (unchanged, still the entry point for every existing caller) fails closed with a clear error if a program contains `ObjRead`/`ObjWrite`, rather than silently ignoring them.

A real, non-obvious property surfaced and is now documented: `ObjWrite` internally reads first (to preserve an existing object's owner/version rather than clobbering them), so **a transaction that declares only `writes` but no `reads` for an object cannot actually write it** — this is correct, not a bug, and matches `GatedObjectStore`'s existing design (a write-declared object is already readable).

A known, honest limitation remains: new objects are created with a placeholder zero owner, since the interpreter has no sender/caller context yet — that's exactly `context` (§6.4c7), the next sub-item, not yet wired. Writing to an *existing* object correctly preserves its real owner rather than reassigning it.

10 new interpreter-level tests prove this end-to-end through real bytecode (not just the gate's own isolated unit tests), including a full write-then-read-back roundtrip, gas costs reflecting real storage cost (`ObjWrite` costs more than `ObjRead`, both more than arithmetic), and a bytecode-codec roundtrip test guarding the opcode renumbering this required (TEE opcodes shifted from `0x0E–0x10` to `0x10–0x12` to make room — confirmed safe, since nothing in the workspace hardcodes raw opcode byte values).

---

## Update (milestone 81): §6.4c7 closed — real ownership, not a placeholder

`Interpreter::execute_with_objects` now takes `tx_context: &TransactionContext` — a newly-created object's owner is **`tx_context.sender`**, the real transaction sender, not the `Address([0u8; 32])` placeholder milestone 80 documented as a known, honest limitation.

Writing to an object that **already exists** still preserves its existing owner and privacy level, unchanged from milestone 80's behavior — a re-write is not a transfer, and must not silently change who owns the object. This is now proven with a genuinely meaningful test: object created by sender `0xAA`, re-written by a *different* sender `0xBB`, and ownership is confirmed to remain `0xAA`. Before this milestone, that test would have passed trivially (both writes shared the same zero placeholder regardless of sender) — it now proves the real security property.

Since `execute_with_objects` was added only last milestone with no external callers besides its own tests, extending its signature now was safe and cheap — the correct time to make this kind of change is before something else starts depending on the old shape, not after.

**Status:** 1 new test (`a_new_objects_owner_is_the_real_sender_not_a_placeholder`) plus one existing test's meaning strengthened by the real wiring underneath it, rather than merely re-asserted. `c7` (`context`) is closed to the extent that the VM's object-ownership assignment is real; `c8` (`memory`) and threading the fuller `VmExecutionContext` (block height, TEE state, privacy context) through execution remain open, not claimed complete here.

---

## Update (milestone 82): §6.4c8 closed — bounded memory, not unbounded growth

`Interpreter::execute_with_objects` now takes `private_heap: &PrivateHeap`. `Alloc` is refused with `VmError::MemoryCapacityExceeded { requested, capacity }` the moment an allocation would exceed the heap's configured capacity, rather than growing an unbounded `Vec<u64>` forever.

**The gap this closes:** gas metering bounds the *number* of instructions a contract executes, but nothing previously bounded how much heap a single allocation-heavy contract could claim short of that gas ceiling. A contract could `Alloc` up to `gas_limit / 300` times regardless of what a reasonable memory ceiling should be. Now there's an explicit, independent bound.

**What this does not yet do**, stated plainly: `PrivateHeap` vs `PublicHeap` separation and TEE-protected region isolation (`MemoryIsolation`) are not enforced — only the private heap's raw capacity limit is. Bytecode has no way to target the public heap specifically or request TEE-protected memory. Real, open scope.

4 new tests: allocation under capacity succeeds, allocation beyond capacity is refused with the exact requested/capacity figures (not silently capped or truncated), a refused allocation leaves memory state exactly as it was before the attempt (no partial growth), and a zero-capacity heap refuses every allocation.

`c6`, `c7` (ownership-assignment slice), and `c8` (capacity slice) are now all closed. Remaining scope across all three: the fuller `VmExecutionContext` (block/TEE/privacy), heap-type targeting, and TEE-protected region isolation.

---

## Update (milestone 83): privacy-level enforcement — the "fuller context" piece that mattered most

Found, while checking what `TeeContext`/`VmPrivacyContext` actually connect to: a real, tested `aevor_vm::privacy` module (`PrivacyBoundaryEnforcer`, `MixedPrivacyExecutor`) existed with genuine logic but was completely disconnected from `ObjRead`/`ObjWrite` — the same pattern found repeatedly this build. **A `Confidential` object was, until this milestone, readable and writable from plain non-TEE execution exactly like a `Public` one.** `GatedObjectStore` enforces *whether* a transaction may touch an object (the declared `ReadWriteSet`); nothing previously enforced *how* — whether that access happens inside the TEE context its privacy level requires.

`Interpreter::execute_with_objects` now checks `record.metadata.privacy_level.requires_tee()` (the canonical check, from `aevor_core::privacy::PrivacyLevel`) against `self.state.tee_active` on every `ObjRead` and, for existing objects, every `ObjWrite`. A privacy-requiring object outside an active TEE context is refused with `VmError::PrivacyViolation` — reusing the existing error variant rather than adding a redundant one.

**Also found, not yet fixed** (flagged, not silently absorbed into this milestone's scope): `SelectiveDisclosureVm::is_authorized`'s doc comment claims "full implementation... verify viewer against the object's disclosure policy," but the actual code only ever returns `true` for `Public` objects, regardless of viewer or any disclosure grant — a doc-vs-code mismatch of the same class as the old `ApiAuth::validate_key` stub from m75. Recorded in `CHECKLIST.md` as its own item rather than fixed opportunistically here.

6 new tests: a `Confidential` object is readable inside an active TEE context; refused outside one; refused even if `TeeEnter` was called earlier but `TeeExit` ran before the access (the context must be active *at the moment of access*, not merely entered at some point); a refused write is confirmed to never actually apply; ordinary `Public` objects are completely unaffected (the gate isn't a blanket TEE requirement); and a re-write inside an active TEE context preserves the object's privacy level rather than silently downgrading it to `Public` — the same non-downgrade principle m81 established for ownership.

**Honest remaining scope**: `BlockContext` (block height, timestamp) and the rest of `VmExecutionContext` are still not threaded through execution — no instruction exists yet to read the current block height, so there's nothing for such threading to connect to without also extending the ISA further. This is real, open work, not implied complete.

---

## Update (milestone 84): `CurrentHeight` — the first real block-context instruction

Added `CurrentHeight` to the instruction set: pushes `block_context.height.0` onto the stack. This is the first genuine consumer of block context in this interpreter — real time-based contract logic (vesting schedules, deadlines, time-locked objects) is now expressible in bytecode, not just declared as a data type with nothing reading it.

`Interpreter::execute_with_objects` gained a fifth parameter, `block_context: &BlockContext`. The plain `execute()` fails closed on `CurrentHeight`, consistent with `ObjRead`/`ObjWrite`.

**The motivating test proves real integration, not just a bare value**: a vesting-style computation (`unlock_height - current_height`, e.g. `50,000 − 48,000 = 2,000` blocks remaining) confirms `CurrentHeight` participates correctly in genuine arithmetic. A second test confirms the value tracks the actually-configured height rather than being hardcoded — two different heights through the identical program produce two different, correct results.

**Two real mistakes hit while building this, both caught immediately by the compiler**: a doc-comment edit briefly duplicated its own `# Errors` section with an `#[allow]` attribute stranded mid-comment, and — a second time this build phase — an `str_replace` consumed a test function's signature line without reproducing it, orphaning its body. Both diagnosed by reading the exact surrounding lines and fixed precisely. Also hit a genuine Rust borrow-checker error (a temporary value dropped before use) and a wrong type reference (`ConsensusTimestamp`'s real module and field shape) — both fixed by reading the actual definitions rather than guessing a second time.

**TEE opcodes renumbered a second time** to make room (`0x10`–`0x12` → `0x11`–`0x13`) — checked the whole workspace for hardcoded raw opcode bytes before trusting this was safe, same discipline as the first renumbering.

4 new tests. `c6`, `c7`, `c8`, object-level privacy/TEE enforcement, and now real block-height access are all wired into the interpreter — every module in the `(c)` object/context/memory trio genuinely connects to executable bytecode.
