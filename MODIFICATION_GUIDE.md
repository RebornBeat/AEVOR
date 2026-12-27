> **An older document, kept as it was.** What holds is [`29`](docs/review/29_CANONICAL_DESIGN_RECORD.md): AEVOR on one page in §0.2, all terms in §1.0m. Open work: [`CHECKLIST`](docs/review/CHECKLIST.md).

Understood completely. The sandbox being down means I can't verify anything programmatically right now, so this needs to be a precise, from-memory reconstruction you can apply and compile yourself. Given the true scope of this — three schema extensions, a full TLS implementation, per-connection threading, and two transaction-type redesigns — I'm going to build this as a numbered, chronological guide across multiple messages, exactly as you said. Starting now with Part 1.

---

# AEVOR Modification Guide — Complete Reconstruction from Memory
## Part 1 of ~8: Overview, Documentation Corrections, and Staking Schema Foundation

### How this guide is organized

This covers everything built after milestone 93 (the last archived state) through the point the sandbox failed, in the order it was actually built. Each numbered item names the exact file, whether it's an **ADD** (new file/field/function), **EDIT** (modify existing code), or **REPLACE** (swap old logic for new). Apply them in order — later sections depend on earlier ones compiling first. After each major section, stop and run `cargo build -p node --lib --tests` yourself to catch anything I misremember before continuing, exactly as I would have.

**Sections in this guide:**
1. Documentation corrections (§17.158) — no code, safe to apply first
2. Staking-as-transaction schema foundation (§17.159, part A) — `StateDelta`/`ExecutionAttestation`
3. *(Part 2 will cover)* the dispatch logic, `produce_attested_batch`, verifier wiring
4. *(Part 3)* register_validator swap, tests, read-timeout + replay protection (§17.160)
5. *(Part 4)* CLI `--network-wide` (§17.161), doc corrections, clippy cleanup
6. *(Part 5)* per-connection threading (§17.162), TLS server side (§17.163)
7. *(Part 6)* TLS client side + tests
8. *(Part 7)* delegated staking (§17.164) full
9. *(Part 8)* slashing-as-transaction (§17.165)

---

## SECTION 1 — Documentation corrections (§17.158)

These are pure documentation/checklist edits, no compilation risk. Safe to apply immediately.

### 1.1 — `docs/review/CHECKLIST.md` — ADD new finding section

Append this new section at the end of the file (after whatever the last `## §17.157` entry currently ends with):

```markdown
---

## §17.158 MAJOR FINDING — staking and slashing RPCs (§17.150/155/156) never reach network-wide consensus; the "closes Subject 4" framing was premature

**Confirmed by direct search**: every real (non-test) call site of
`NodeEngine::stake`/`register_validator`/`unstake` was enumerated. There are
exactly three — inside `register_validator`'s own internal call to `stake`,
inside `open_from_genesis`'s one-time genesis seeding, and
`node::server::process_stake`'s RPC dispatch. **None of them touch
`produce_attested_batch`, `apply_attested_batch`, `apply_foreign_lanes`, or
gossip.** `submit_verified_slashing_evidence` has the identical gap.

### What this means, precisely
Staking and slashing, as built via the direct RPC, are mutations on
whichever single node happens to receive the RPC call. They never become a
transaction, never enter a lane or block, and are never propagated by the
peer-to-peer sync mechanism. A caller who stakes against Node A gets a
genuine, correctly-verified success response — but Node B, C, and every
other validator has no way of learning this happened.

### What is NOT being walked back
The cryptographic verification logic in both systems is sound and remains
correctly tested: `SignedStakeRequest`'s ownership-proof and
`submit_verified_slashing_evidence`'s dual-attestation equivocation check
are both real security properties, proven by real tests, and both remain
reusable — specifically, inside a transaction payload, which is where this
logic actually belongs.

### Two compounding findings, applying to Layer 0 (the raw TCP transport)
1. **No read timeout anywhere in the codebase.** `NodeServer`'s accept loop
   is fully serial, single-threaded, and `read_frame` blocks on `read_exact`
   with no timeout — a single connection that sends nothing hangs the
   entire server indefinitely (Slowloris-class). Made materially worse by
   adding four more request types (Stake, Unstake, ValidatorStatus,
   ListValidators, SlashReport), two of which (Stake, SlashReport) are
   meaningfully more CPU-expensive to verify per request.
2. **Staking replay risk was understated.** Characterized earlier as "lower
   severity... can only move already-owned funds." Combined with no TLS (a
   `SignedStakeRequest` is fully observable in plaintext) and no
   server-tracked nonce history, a captured request is genuinely
   replayable — repeatedly locking or unbonding more of a user's own funds
   than they authorized.

### The real path forward
Staking (including delegated staking) belongs as a **transaction type**,
submitted via the existing `Submit` path (already gossips correctly,
already has REST/gRPC exposure via `q1`/`q3`) rather than a parallel,
consensus-bypassing RPC. New capability gap: *Staking-as-transaction-type*
— mempool → `produce_attested_batch` → gossip → `apply_foreign_lanes`
carrying a real stake/unstake/delegate payload, converging identically
across every validator that applies it.

### Corrections applied
- Subject 4 status note corrected to state the local-only limitation
  precisely.
- `4.13`/`5.08` doc status downgraded from ☑ to ◐, with a limitation note
  added to each doc directly.
- `NodeServer`'s read-timeout gap: real, standalone bug, to be fixed
  independently of the staking/slashing question.
```

### 1.2 — `docs/review/CHECKLIST.md` — EDIT Subject 4 status line

Find the existing line (near the top, in the Subjects 1-7 tracking section) that reads approximately:

```markdown
- ◐ **Subject 4 — Validator registration & staking.** `aevor validator` connected to
  the engine for register/stake/unstake/status/list — real, signed, tested end-to-end
  (engine, wire protocol, and CLI). `slash-report` remains explicitly not wired (states
  this honestly rather than printing or silently discarding); no delegation yet. Docs
  4.13/5.08 written and closed; 5.05/5.07/8.03 remain — 5.07 specifically is genuinely
  blocked on BLS validator key generation, which does not exist (see §17.142/150).
```

Replace with:

```markdown
- ◐ **Subject 4 — Validator registration & staking.** `aevor validator` connects real,
  correctly-verified cryptography (ownership-proof staking, dual-attestation slashing)
  through to the engine — but §17.158 found this never reaches network-wide consensus:
  neither operation touches `produce_attested_batch`/gossip, so a stake or slash is only
  ever visible to the one node that received it, not agreed upon across validators. The
  crypto is sound and tested; the RPC entry point is not a real multi-validator
  primitive and should not be extended further (no REST/gRPC exposure) until
  redesigned as a transaction type. Docs 4.13/5.08 downgraded ☑→◐ to match; 5.05/5.07/
  8.03 remain — 5.07 genuinely blocked on BLS validator keys, which don't exist.
```

### 1.3 — `docs/review/CHECKLIST.md` — EDIT table rows

Find and replace these two table rows (in the Part 4 and Part 5 tables respectively):

Find:
```markdown
| 4.13 | Validator/committee/staking RPC | P1 | ☑ 🔒 Subject 4 |
```
Replace:
```markdown
| 4.13 | Validator/committee/staking RPC | P1 | ◐ 🔒 Subject 4 |
```

Find:
```markdown
| 5.08 | Stake, register, join the validator set | P0 | ☑ | 🔒 Subject 4 |
```
Replace:
```markdown
| 5.08 | Stake, register, join the validator set | P0 | ◐ | 🔒 Subject 4 |
```

### 1.4 — `docs/guides/part04-interface/4.13-validator-committee-staking-rpc.md` — EDIT opening

Find the file's current opening (title line through the first `## What exists` heading) and replace the header block with:

```markdown
# Validator / committee / staking RPC (§6.4w, Subject 4)

*Index: 4.13 — Priority P1 — WU-04, Subject 4 — Status: ◐, corrected per §17.158*

> **⚠ Read this before anything else in this document.** Everything below describes
> real, correctly-verified cryptography — but neither operation described here reaches
> network-wide consensus. A stake or a slash applied through this RPC is visible only
> to the single node that received it; it is never gossiped, never included in a
> block, and other validators have no way of learning it happened. This makes the RPC
> genuinely useful only for a validator operating on their own single node (or a
> single-node devnet), never for a multi-validator network, delegated staking, or
> anything a "client"/regular user should rely on. Do not extend this RPC further (no
> REST/gRPC exposure) — the real fix is a staking transaction type flowing through the
> existing, working consensus pipeline (`Submit` → mempool → `produce_attested_batch` →
> gossip → `apply_foreign_lanes`), tracked as a new, separate capability gap. See
> §17.158 for the full finding.

## What exists

A real, signed staking wire protocol between `aevor-client` and a node's TCP
```

(This section will get a *second* edit in Part 4 of this guide, once the dual-mechanism world exists — don't worry about making it perfectly consistent yet, just apply this first pass now.)

### 1.5 — Same file — EDIT the nonce paragraph

Find (in the "The signed request" section):

```markdown
The `nonce` is domain separation — it, together with the operation kind and amount, is
what's actually signed (`SignedStakeRequest::signing_bytes`), so tampering with any one
field after signing invalidates the whole request. It is **not yet full replay
protection**: the server does not track per-address nonce history to reject a genuinely
*repeated* submission of an identical request. Stated honestly as a real, separate gap
— see [What's not yet done](#whats-not-yet-done).
```

Leave this as-is for now — it will be corrected in Part 3 once replay protection is actually built. (Noting this so you don't edit it twice.)

### 1.6 — Same file — EDIT "What's not yet done" section

Find:

```markdown
## What's not yet done

- **Slashing-evidence submission has no RPC request at all.** `NodeEngine::
  apply_slashing_evidence` is real and tested, but nothing lets a caller submit
  evidence to a node over the network — the CLI's `slash-report` subcommand states this
  plainly rather than accepting and silently discarding a report.
- **Full replay protection** — see [The signed request](#the-signed-request) above.
- **REST/gRPC do not yet expose this protocol.** Only the raw TCP wire protocol
  (`aevor-client::transport`) carries staking operations today; REST's `/network/:id/*`
  and gRPC's `network` field pattern (4.19) have not been extended to staking. A future
  increment, not attempted here.
```

**Important note**: this text is actually already stale relative to your real codebase — slashing WAS wired via RPC in an earlier milestone (§17.155/156). If your current file still says "no RPC request at all," fix it to:

```markdown
## What's not yet done

- **Slashing-evidence submission over RPC already exists.** `submit_verified_slashing_evidence`
  is real, tested, and reachable via `NodeRequest::SlashReport`; the CLI's `slash-report`
  subcommand genuinely submits it. The limitation is the same one every operation on
  this RPC has: local-node-only (see the warning at the top of this document).
- **Full replay protection** — see [The signed request](#the-signed-request) above.
- **REST/gRPC do not yet expose this protocol, and don't need to.** Only the raw TCP
  wire protocol (`aevor-client::transport`) carries these specific, local-node-only
  operations — by design, not as a gap.
```

### 1.7 — `docs/guides/part05-operations/5.08-stake-register-join-validator-set.md` — EDIT opening

Find the current title/status block and replace with:

```markdown
# 5.08 · Stake, register, and join the validator set

*Subject 4 — Validator registration & staking. Status: ◐, corrected per §17.158 — see
the warning immediately below before anything else on this page.*

> **⚠ This command works correctly, but only for a single node.** Every operation here
> is real and cryptographically sound — but none of it reaches network-wide consensus.
> Staking or slashing through this command only ever affects the one node you're
> talking to; no other validator learns about it, ever. This is genuinely useful for
> managing your own single node (including a single-node devnet), and not yet suitable
> for a real multi-validator network or delegated staking. See §17.158 in the
> project's own findings log for the full explanation and the real fix in progress
> (a staking transaction type through the existing consensus pipeline).

This document covers the `aevor validator` command: locking AEVOR into stake, joining
```

(Keep the rest of the document body unchanged for now — you'll edit it again in Part 4.)

### 1.8 — Same file — EDIT "Known limitations" section

Find the bullet about no cross-node consensus, delegation, DNS, and replay protection. It should currently read something close to:

```markdown
- **No cross-node consensus (the central limitation — see the warning at the top of
  this page).** `validator register`/`stake`/`unstake`/`slash-report` all reach a real,
  correctly-verified node — but the result is visible only to that one node. No other
  validator is informed, no gossip happens, and nothing here has been agreed upon by
  the network. Treat every result from this command as "this one node's local record,"
  never as "the network now recognizes this."
- **No delegation.** Staking always applies to the address that signs the request —
  there is no mechanism yet for staking on another address's behalf as a delegator, and
  given the point above, delegation wouldn't be meaningful here until staking becomes a
  real, consensus-propagated transaction type regardless.
- **DNS hostnames are not resolvable** for `--endpoint` — use a raw IP address and
  port.
- **Full replay protection is not yet implemented.** Each signed request includes a
  nonce that prevents it from being confused with a different operation or a different
  amount, but the network does not yet track per-address nonce history to reject a
  *repeated* submission of the exact same request. In practice this is a low-severity
  gap — a replayed stake request can only move funds you already own and already
  intended to move, not fabricate new ones — but it is real, and worth knowing about if
  you're building automation around this command.
```

Replace the **replay protection bullet specifically** (leave the others as-is for now, you'll touch them again in Part 4):

```markdown
- **Replay protection is weaker than it may appear, and the risk is real, not
  low-severity.** Each signed request includes a nonce that prevents it from being
  confused with a different operation or amount, but the network does not track
  per-address nonce history to reject a *repeated* submission of the same request — and
  since this protocol has no TLS, a request is fully observable in plaintext to anyone
  who can see the traffic. A captured request can be replayed, genuinely locking or
  unbonding more of your own funds than you authorized. This was previously described
  here as low-severity; on review that understated it. Treat this command as being run
  over a trusted network path (e.g. localhost or a private link to your own node) until
  this is closed.
- **No read timeout on the underlying server.** A single stalled or malicious
  connection can block the entire RPC server indefinitely — a real, separate,
  standalone bug (not specific to staking), being fixed independently.
```

---

## SECTION 2 — Staking schema foundation (§17.159, part A)

**Everything from here on is real code.** Compile after this section before moving to Part 2.

### 2.1 — `node/src/engine/mod.rs` — EDIT `StateDelta` struct

Find:

```rust
pub struct StateDelta {
    /// Written object id -> bytes (reproduces the object state root).
    pub objects: Vec<(ObjectId, Vec<u8>)>,
    /// Changed account -> new absolute balance (nano), canonically sorted by
    /// address. Committed via `ExecutionAttestation::balance_commitment`.
    pub balances: Vec<(Address, u128)>,
}
```

Replace with:

```rust
pub struct StateDelta {
    /// Written object id -> bytes (reproduces the object state root).
    pub objects: Vec<(ObjectId, Vec<u8>)>,
    /// Changed account -> new absolute balance (nano), canonically sorted by
    /// address. Committed via `ExecutionAttestation::balance_commitment`.
    pub balances: Vec<(Address, u128)>,
    /// Changed account -> new absolute stake (nano), canonically sorted by
    /// address (§17.159 — staking as a real transaction type, replacing the
    /// direct-RPC mutation §17.158 found never reached consensus). Same
    /// shape as `balances` deliberately: a validator applying a lane it
    /// didn't produce needs to converge on stake the identical way it
    /// already converges on balances. Committed via
    /// `ExecutionAttestation::stake_commitment`.
    pub stakes: Vec<(Address, u128)>,
}
```

**Note**: check the `#[derive(...)]` line immediately above `pub struct StateDelta`. It should read:
```rust
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
```
Leave this line unchanged — the new field works fine with these derives (all types involved implement them).

### 2.2 — Same file — ADD `stake_commitment` method to `impl StateDelta`

Find the existing `impl StateDelta` block, which should contain a `balance_commitment` function looking like:

```rust
impl StateDelta {
    /// BLAKE3 commitment over the balance changes (canonical address order). This
    /// is what the attestation binds, and what a re-executing validator recomputes
    /// to catch a producer that settled balances incorrectly.
    #[must_use]
    pub fn balance_commitment(balances: &[(Address, u128)]) -> [u8; 32] {
        let mut h = Blake3Hasher::new();
        for (addr, amt) in balances {
            h.update(&addr.0);
            h.update(&amt.to_le_bytes());
        }
        h.finalize().0 .0
    }
}
```

Replace with (adding the new method inside the same `impl` block, before the closing `}`):

```rust
impl StateDelta {
    /// BLAKE3 commitment over the balance changes (canonical address order). This
    /// is what the attestation binds, and what a re-executing validator recomputes
    /// to catch a producer that settled balances incorrectly.
    #[must_use]
    pub fn balance_commitment(balances: &[(Address, u128)]) -> [u8; 32] {
        let mut h = Blake3Hasher::new();
        for (addr, amt) in balances {
            h.update(&addr.0);
            h.update(&amt.to_le_bytes());
        }
        h.finalize().0 .0
    }

    /// BLAKE3 commitment over the stake changes (canonical address order) —
    /// the same real security property `balance_commitment` provides,
    /// applied to stake (§17.159): a producer that misreports a stake
    /// change produces an attestation a verifier's own recomputation
    /// rejects, exactly like a misreported balance.
    #[must_use]
    pub fn stake_commitment(stakes: &[(Address, u128)]) -> [u8; 32] {
        let mut h = Blake3Hasher::new();
        for (addr, amt) in stakes {
            h.update(&addr.0);
            h.update(&amt.to_le_bytes());
        }
        h.finalize().0 .0
    }
}
```

### 2.3 — Same file — EDIT `PROTOCOL_RULES_VERSION` constant

Find:
```rust
pub const PROTOCOL_RULES_VERSION: u32 = 1;
```
Replace with:
```rust
pub const PROTOCOL_RULES_VERSION: u32 = 2; // bumped by §17.159: stake_commitment now part of the signed body
```

**Important — you will edit this constant TWICE more later** (Part 7 bumps it to 3 for delegation). For now, `2` is correct.

### 2.4 — Same file — EDIT `ExecutionAttestation` struct

Find the field in `ExecutionAttestation` that looks like:

```rust
    /// BLAKE3 commitment over the per-account balance changes (see
    /// [`StateDelta::balance_commitment`]). Binds the settlement result into the
    /// attested body without paying the Merkle cost of state-root commitment: a
    /// verifier rejects balance deltas that do not hash to this, and a
    /// re-executing validator that recomputes a different value has caught a
    /// corrupt producer.
    pub balance_commitment: [u8; 32],
```

Replace with:

```rust
    /// BLAKE3 commitment over the per-account balance changes (see
    /// [`StateDelta::balance_commitment`]). Binds the settlement result into the
    /// attested body without paying the Merkle cost of state-root commitment: a
    /// verifier rejects balance deltas that do not hash to this, and a
    /// re-executing validator that recomputes a different value has caught a
    /// corrupt producer.
    pub balance_commitment: [u8; 32],
    /// BLAKE3 commitment over the per-account stake changes (see
    /// [`StateDelta::stake_commitment`]) — the same real security property
    /// `balance_commitment` provides, applied to stake (§17.159, closing the
    /// gap §17.158 found: staking was a direct RPC mutation with no
    /// consensus-level verification at all). `#[serde(default)]` so an
    /// attestation sealed before this field existed still deserializes.
    #[serde(default)]
    pub stake_commitment: [u8; 32],
```

**This is the end of Section 2.** Do NOT try to compile yet — `body()`, `seal()`, `verify()`, and every call site still need updating, which is Part 2. If you compile now you'll see real errors about missing fields/arguments; that's expected and matches what happens in Part 2.

---

**End of Part 1.** Say **continue** and I'll deliver Part 2: the `body()`/`seal()`/`verify()`/`check_measurement()` updates, the new `StakingTxResult` enum, `apply_staking_transactions()` in full, and the `produce_attested_batch` wiring — the pieces that make Section 2's schema change actually compile and do something.

Understood — maximizing content per message. Given the sheer volume here, I'll cut explanatory prose to a minimum and focus on precise, applicable code. Continuing immediately from Part 1.

---

# AEVOR Modification Guide — Part 2 of N
## Completing the Staking Schema (body/seal/verify) + Dispatch Logic + produce_attested_batch

### 2.5 — `node/src/engine/mod.rs` — EDIT `body()` function

Find:

```rust
    fn body(
        producer: &aevor_core::primitives::ValidatorId,
        prior: &[u8; 32],
        new: &[u8; 32],
        txc: &[u8; 32],
        balc: &[u8; 32],
        flow: &[u8; 32],
    ) -> Vec<u8> {
        let mut b = Vec::with_capacity(196);
        b.extend_from_slice(&producer.0);
        b.extend_from_slice(prior);
        b.extend_from_slice(new);
        b.extend_from_slice(txc);
        b.extend_from_slice(balc);
        b.extend_from_slice(flow);
        b.extend_from_slice(&PROTOCOL_RULES_VERSION.to_le_bytes());
        b
    }
```

Replace with:

```rust
    fn body(
        producer: &aevor_core::primitives::ValidatorId,
        prior: &[u8; 32],
        new: &[u8; 32],
        txc: &[u8; 32],
        balc: &[u8; 32],
        stkc: &[u8; 32],
        flow: &[u8; 32],
    ) -> Vec<u8> {
        let mut b = Vec::with_capacity(228);
        // Bind WHO produced this transition. Without it, lane attribution is
        // attacker-mutable metadata: a forged lane could name a victim as its
        // producer and the victim would be slashed for it.
        b.extend_from_slice(&producer.0);
        b.extend_from_slice(prior);
        b.extend_from_slice(new);
        b.extend_from_slice(txc);
        b.extend_from_slice(balc);
        b.extend_from_slice(stkc);
        b.extend_from_slice(flow);
        // Pin the finalized protocol rules into the attested body.
        b.extend_from_slice(&PROTOCOL_RULES_VERSION.to_le_bytes());
        b
    }
```

*(Your actual pre-existing capacity number and exact comment wording may differ slightly — what matters is: new `stkc: &[u8; 32]` parameter added between `balc` and `flow`, and `b.extend_from_slice(stkc)` added in the same position in the body.)*

### 2.6 — Same file — EDIT `seal()` function

Find:

```rust
    #[must_use]
    pub fn seal(
        producer: aevor_core::primitives::ValidatorId,
        prior_root: [u8; 32],
        new_root: [u8; 32],
        tx_commitment: [u8; 32],
        balance_commitment: [u8; 32],
        flow_commitment: [u8; 32],
    ) -> Self {
        let body = Self::body(&producer, &prior_root, &new_root, &tx_commitment, &balance_commitment, &flow_commitment);
        let signature = aevor_crypto::attestation::sim_sign(&body).to_vec();
        let tee_evidence = aevor_tee::evidence::produce(&body).ok().flatten();
        Self {
            producer,
            prior_root,
            new_root,
            tx_commitment,
            balance_commitment,
            signature,
            tee_evidence,
            flow_commitment,
        }
    }
```

Replace with:

```rust
    #[must_use]
    pub fn seal(
        producer: aevor_core::primitives::ValidatorId,
        prior_root: [u8; 32],
        new_root: [u8; 32],
        tx_commitment: [u8; 32],
        balance_commitment: [u8; 32],
        stake_commitment: [u8; 32],
        flow_commitment: [u8; 32],
    ) -> Self {
        let body = Self::body(&producer, &prior_root, &new_root, &tx_commitment, &balance_commitment, &stake_commitment, &flow_commitment);
        let signature = aevor_crypto::attestation::sim_sign(&body).to_vec();
        let tee_evidence = aevor_tee::evidence::produce(&body).ok().flatten();
        Self {
            producer,
            prior_root,
            new_root,
            tx_commitment,
            balance_commitment,
            stake_commitment,
            signature,
            tee_evidence,
            flow_commitment,
        }
    }
```

### 2.7 — Same file — EDIT `verify()` function

Find (inside `pub fn verify(&self, roots: &aevor_tee::evidence::TeeTrustRoots) -> bool {`):

```rust
        let body = Self::body(
            &self.producer,
            &self.prior_root,
            &self.new_root,
            &self.tx_commitment,
            &self.balance_commitment,
            &self.flow_commitment,
        );
```

Replace with:

```rust
        let body = Self::body(
            &self.producer,
            &self.prior_root,
            &self.new_root,
            &self.tx_commitment,
            &self.balance_commitment,
            &self.stake_commitment,
            &self.flow_commitment,
        );
```

### 2.8 — Same file — EDIT `check_measurement()` function

There is a **second, near-identical** `Self::body(...)` call further down in the file, inside a different method (I called it `check_measurement` — it may be named slightly differently in your copy; search for the second occurrence of `Self::body(`). It has the exact same shape as 2.7. Apply the identical fix: add `&self.stake_commitment,` as a new line between `&self.balance_commitment,` and `&self.flow_commitment,`.

If you're unsure, run this to find both call sites before editing:
```bash
grep -n "Self::body(" node/src/engine/mod.rs
```
You should see exactly **3** matches at this stage: one inside `seal()` (already fixed in 2.6), and two more (`verify()` fixed in 2.7, and the third one — fix it identically now).

---

### 2.9 — Same file — ADD `StakingTxResult` enum at module scope

Find `impl NodeEngine {` (the main impl block — there's a struct definition for `NodeEngine` immediately above it with its closing `}`). Insert this **between** the struct's closing `}` and `impl NodeEngine {`:

```rust
/// Real, per-transaction result of a staking-type transaction (§17.159) —
/// `Accepted` carries the address's *resulting absolute* stake (the same
/// "new absolute value" shape `balances` already uses), so it merges into a
/// [`StateDelta`] identically to how balance changes do.
#[derive(Debug)]
enum StakingTxResult {
    Accepted { addr: Address, resulting_stake: u128 },
    BadSignature,
    Rejected,
}
```

**IMPORTANT**: this must be at **module scope**, sitting outside/before `impl NodeEngine { ... }` — NOT nested inside the impl block. (I made this exact mistake once during original development; nested enum-in-impl-block does not compile in Rust for a standalone type like this.)

*(Note: this shape will be extended again in Part 8 to add a `delegated_to: Option<Address>` field — apply this simpler 3-field version now, extend it later.)*

---

### 2.10 — Same file — ADD `apply_staking_transactions()` method

Insert this as a new method inside `impl NodeEngine { ... }`, placed immediately **before** the existing `verify_execute_commit` method (find `fn verify_execute_commit(&mut self, txs: Vec<SignedTransaction>) -> NodeResult<BatchApplied> {` — insert everything below right above that line):

```rust
    /// Partition `txs` into staking-type transactions (`Stake`/`Unstake`),
    /// applied directly here, and everything else, passed through unchanged
    /// for the normal VM/settlement path (§17.159 — closes the gap
    /// §17.158 found: staking is a real transaction type now, not a
    /// consensus-bypassing direct RPC mutation).
    ///
    /// # Why staking is intercepted here, before VM execution, not inside it
    /// Staking is a protocol-level balance→stake reclassification, not a VM
    /// operation — it has no bytecode to execute and shouldn't be metered
    /// or gassed the way contract calls are. `TransactionType::Stake`/
    /// `Unstake` already existed as declared variants (confirmed: zero
    /// consumers anywhere in this codebase before this) — this is their
    /// first real handling, not a new type invented for this.
    ///
    /// # What "stake amount" means for a transaction
    /// `tx.value` (the same field `Transfer` already uses for the amount
    /// moved) is the amount to stake or unstake. `sender` is both the payer
    /// and the staking address in this initial version.
    ///
    /// # Relationship to the direct-RPC staking path (§17.150)
    /// That path still exists and is not being removed — it remains a real,
    /// intentionally local-only tool for a validator operator managing
    /// their own node directly. This function is the *other*, separate
    /// mechanism: real, consensus-propagated staking via a normal
    /// transaction.
    fn apply_staking_transactions(
        &mut self,
        txs: Vec<SignedTransaction>,
    ) -> (Vec<SignedTransaction>, Vec<(Hash256, StakingTxResult)>) {
        let mut passthrough = Vec::with_capacity(txs.len());
        let mut staking_results = Vec::new();
        for tx in txs {
            match tx.transaction.tx_type {
                aevor_core::transaction::TransactionType::Stake
                | aevor_core::transaction::TransactionType::Unstake => {
                    let hash = tx.transaction.hash;
                    if !verify_transaction(&tx) {
                        staking_results.push((hash, StakingTxResult::BadSignature));
                        continue;
                    }
                    let sender = tx.transaction.sender;
                    let amount = tx.transaction.value;
                    let result = match tx.transaction.tx_type {
                        // register_validator (not bare stake) — a strict
                        // superset: stakes, and additionally promotes this
                        // node's own validator_info if `sender` matches its
                        // identity.
                        aevor_core::transaction::TransactionType::Stake => self.register_validator(sender, amount),
                        aevor_core::transaction::TransactionType::Unstake => {
                            self.unstake(sender, amount, self.unbonding_period_blocks())
                        }
                        _ => unreachable!("outer match already narrowed to Stake | Unstake"),
                    };
                    match result {
                        Ok(()) => staking_results.push((
                            hash,
                            StakingTxResult::Accepted { addr: sender, resulting_stake: self.stake_of(sender).0 },
                        )),
                        Err(_) => staking_results.push((hash, StakingTxResult::Rejected)),
                    }
                }
                _ => passthrough.push(tx),
            }
        }
        (passthrough, staking_results)
    }

```

**CRITICAL NOTE**: I've written the `Stake` arm above calling `self.register_validator(sender, amount)` directly (this is the FINAL, correct version — it reflects a fix I made partway through original development, where I initially wrote `self.stake(sender, amount)` and then corrected it to `register_validator` so that self-staking also triggers self-promotion, matching the old direct-RPC behavior). **Use `register_validator` here — do not write `stake()` and fix it later; I'm giving you the final version directly to save you a step.**

Double-check `register_validator`'s own signature matches — it should read:
```rust
pub fn register_validator(&mut self, addr: Address, amount: Amount) -> NodeResult<()>
```
If your copy of `register_validator` still promotes based on `self.stakes.get(&addr)` reading BEFORE the stake was applied (a subtle bug), make sure it reads the value AFTER calling `self.stake(addr, amount)?` first. The correct body is:

```rust
    pub fn register_validator(&mut self, addr: Address, amount: Amount) -> NodeResult<()> {
        self.stake(addr, amount)?;
        if addr == Address::from_bytes(self.validator_id.0) {
            self.validator_info.role = aevor_core::validator::ValidatorRole::Full;
            self.validator_info.status = aevor_core::validator::ValidatorStatus::Active;
            self.validator_info.weight = aevor_core::primitives::ValidatorWeight::from_u64(
                u64::try_from(self.stakes.get(&addr).copied().unwrap_or(Amount::ZERO).0 / 1_000_000_000)
                    .unwrap_or(u64::MAX),
            );
        }
        Ok(())
    }
```

---

### 2.11 — Same file — EDIT `produce_attested_batch()` — full replacement

This is the most consequential edit in this part. Find your current `produce_attested_batch` function (starts with `pub fn produce_attested_batch(&mut self, txs: Vec<SignedTransaction>) -> NodeResult<AttestedBatch> {`). Replace the **entire function body** with:

```rust
    pub fn produce_attested_batch(
        &mut self,
        txs: Vec<SignedTransaction>,
    ) -> NodeResult<AttestedBatch> {
        let prior_root = self.state.root();
        // Real staking as a transaction type (§17.159) — intercepted before
        // shard/affordability filtering and VM execution.
        let (txs, staking_results) = self.apply_staking_transactions(txs);
        let (txs, routed_to_other_shard) = self.shard_admission_filter(txs);
        let (affordable, meta, insufficient_funds) = self.affordability_filter(txs);
        let applied = self.verify_execute_commit(affordable)?;

        let mut objects: Vec<(ObjectId, Vec<u8>)> =
            Vec::with_capacity(applied.written_object_ids.len());
        for object_id in &applied.written_object_ids {
            if let Some(record) = self.executor.object(object_id).map_err(|e| {
                NodeError::SubsystemCrash {
                    subsystem: "storage".to_string(),
                    reason: e.to_string(),
                }
            })? {
                objects.push((*object_id, record.data));
            }
        }

        let (gas_used, block_fee, balances) =
            self.settle_and_advance(&meta, &applied.accepted_tx_gas);

        // The stakes delta (§17.159): every address whose stake genuinely
        // changed, mapped to its new absolute value — accepted-only.
        let stakes: Vec<(Address, u128)> = staking_results
            .iter()
            .filter_map(|(_, result)| match result {
                StakingTxResult::Accepted { addr, resulting_stake } => Some((*addr, *resulting_stake)),
                StakingTxResult::BadSignature | StakingTxResult::Rejected => None,
            })
            .collect();
        let staking_tx_hashes: Vec<Hash256> = staking_results.iter().map(|(h, _)| *h).collect();

        self.height += 1;
        self.process_matured_unbonding();
        self.publish_block_finalized();
        self.publish_tx_confirmed(&applied.tx_senders);
        let state_root = self.state.root();

        let mut txh = Blake3Hasher::new();
        for h in &applied.tx_hashes {
            txh.update(&h.0);
        }
        for h in &staking_tx_hashes {
            txh.update(&h.0); // staking transactions are part of the committed block too
        }
        let tx_commitment = txh.finalize().0;
        let balance_commitment = StateDelta::balance_commitment(&balances);
        let stake_commitment = StateDelta::stake_commitment(&stakes);

        let flow_commitment = aevor_dag::execution_dag::ExecutionDag::new().commitment().0;

        let attestation = ExecutionAttestation::seal(
            self.validator_id,
            prior_root.0 .0,
            state_root.0 .0,
            tx_commitment.0,
            balance_commitment,
            stake_commitment,
            flow_commitment,
        );

        let mut hasher = Blake3Hasher::new();
        hasher.update(&self.height.to_le_bytes());
        hasher.update(&state_root.0 .0);
        for h in &applied.tx_hashes {
            hasher.update(&h.0);
        }
        for h in &staking_tx_hashes {
            hasher.update(&h.0);
        }
        let block_hash: BlockHash = hasher.finalize().0;

        let outcome = BlockOutcome {
            height: self.height,
            block_hash,
            accepted: applied.accepted,
            rejected: applied.rejected,
            bad_signature: applied.bad_signature,
            state_root,
            gas_used,
            fee_charged: block_fee,
            insufficient_funds,
            routed_to_other_shard,
        };
        Ok((outcome, attestation, StateDelta { objects, balances, stakes }))
    }

```

**Sanity checks specific to your codebase** — before considering this done, confirm each of these variable/field names actually exist in YOUR copy, since I'm reconstructing from memory and slight naming drift is possible:
- `applied.tx_senders` — used by `publish_tx_confirmed`
- `applied.written_object_ids`, `applied.accepted_tx_gas`, `applied.accepted`, `applied.rejected`, `applied.bad_signature`, `applied.tx_hashes` — all pre-existing fields on whatever your `BatchApplied` struct is called
- `self.shard_admission_filter`, `self.affordability_filter`, `self.settle_and_advance`, `self.process_matured_unbonding`, `self.publish_block_finalized`, `self.publish_tx_confirmed` — all pre-existing methods, unchanged, just reordered slightly (staking now happens BEFORE shard_admission_filter, which is the only reordering)

If any of these names differ in your actual file, keep YOUR original names — I've only added: the `apply_staking_transactions` call, the `stakes`/`staking_tx_hashes` computation, the `staking_tx_hashes` loop additions into `txh`/`hasher`, the `stake_commitment` computation, and the new `seal()` parameter + `StateDelta` field.

---

### 2.12 — Now fix every remaining `ExecutionAttestation::seal(...)` call site

At this point, if you compile (`cargo build -p node --lib --tests`), you'll get real, precise errors — this is expected. Every place that calls `ExecutionAttestation::seal(...)` with the OLD 6-argument signature needs a 7th argument (the stake commitment) inserted **between** the balance-commitment argument and the flow-commitment argument. Based on original development, there are **exactly 7 call sites total** across the codebase needing this fix (I already fixed one, inside `seal()`'s own definition doesn't count — I mean 7 *callers*, spread across engine/mod.rs tests, server/mod.rs tests, transport/mod.rs tests, and network/mod.rs tests):

**Site A** — `node/src/engine/mod.rs`, inside a test helper `fn seal(flow: [u8; 32]) -> ExecutionAttestation` (in a module likely called `execution_attestation_tests`). Find:
```rust
    fn seal(flow: [u8; 32]) -> ExecutionAttestation {
        ExecutionAttestation::seal(
            Hash256([1u8; 32]),
            [10u8; 32],
            [20u8; 32],
            [30u8; 32],
            [40u8; 32],
            flow,
        )
    }
```
Replace with:
```rust
    fn seal(flow: [u8; 32]) -> ExecutionAttestation {
        ExecutionAttestation::seal(
            Hash256([1u8; 32]),
            [10u8; 32],
            [20u8; 32],
            [30u8; 32],
            [40u8; 32],
            [45u8; 32],
            flow,
        )
    }
```

**Site B** — same file, a struct-literal (not a `seal()` call) constructing `ExecutionAttestation` directly, in a helper like `fn attestation_with_evidence(...)`. Find the block containing:
```rust
        ExecutionAttestation {
            producer: Hash256([9u8; 32]),
            prior_root: [0u8; 32],
            new_root: [0u8; 32],
            tx_commitment: [0u8; 32],
            balance_commitment: [0u8; 32],
            signature: Vec::new(),
```
Insert a new line right after `balance_commitment: [0u8; 32],`:
```rust
            stake_commitment: [0u8; 32],
```

**Site C** — same file, a compact one-line call like:
```rust
        let att = ExecutionAttestation::seal(Hash256([9u8; 32]), [0u8; 32], [0u8; 32], [0u8; 32], [0u8; 32], [0u8; 32]);
```
Replace with (insert one more `[0u8; 32]` argument, making 7 total `[0u8;32]`-style args plus the Hash256):
```rust
        let att = ExecutionAttestation::seal(Hash256([9u8; 32]), [0u8; 32], [0u8; 32], [0u8; 32], [0u8; 32], [0u8; 32], [0u8; 32]);
```

**Site D** — same file, inside a test module for slashing evidence (`verified_slashing_evidence_tests`), a helper:
```rust
    fn attestation(producer: Hash256, prior: [u8; 32], new: [u8; 32], tx_commitment: [u8; 32]) -> ExecutionAttestation {
        ExecutionAttestation::seal(producer, prior, new, tx_commitment, [40u8; 32], [50u8; 32])
    }
```
Replace with:
```rust
    fn attestation(producer: Hash256, prior: [u8; 32], new: [u8; 32], tx_commitment: [u8; 32]) -> ExecutionAttestation {
        ExecutionAttestation::seal(producer, prior, new, tx_commitment, [40u8; 32], [45u8; 32], [50u8; 32])
    }
```

**Site E** — `node/src/server/mod.rs`, an IDENTICAL helper (same name, same shape) inside the server test module:
```rust
    fn attestation(producer: Hash256, prior: [u8; 32], new: [u8; 32], tx_commitment: [u8; 32]) -> crate::engine::ExecutionAttestation {
        crate::engine::ExecutionAttestation::seal(producer, prior, new, tx_commitment, [40u8; 32], [50u8; 32])
    }
```
Replace with:
```rust
    fn attestation(producer: Hash256, prior: [u8; 32], new: [u8; 32], tx_commitment: [u8; 32]) -> crate::engine::ExecutionAttestation {
        crate::engine::ExecutionAttestation::seal(producer, prior, new, tx_commitment, [40u8; 32], [45u8; 32], [50u8; 32])
    }
```

**Site F** — `node/src/transport/mod.rs`, inside a `fn sample_lane(id: u8) -> LaneBlock` test helper:
```rust
            attestation: crate::engine::ExecutionAttestation::seal(
                Hash256([id; 32]),
                [0u8; 32],
                [1u8; 32],
                [2u8; 32],
                [3u8; 32],
                [4u8; 32],
                [5u8; 32],
            ),
```
Replace with (this one already has 6 args after the Hash256; insert a 7th between the two you see, the `[4u8;32]` and `[5u8;32]`):
```rust
            attestation: crate::engine::ExecutionAttestation::seal(
                Hash256([id; 32]),
                [0u8; 32],
                [1u8; 32],
                [2u8; 32],
                [3u8; 32],
                [4u8; 32],
                [4u8; 32],
                [5u8; 32],
            ),
```

**Site G** — `node/src/network/mod.rs`, inside a `fn lane_wire_round_trip()` test:
```rust
            attestation: ExecutionAttestation::seal(
                aevor_core::primitives::Hash256([9u8; 32]),
                [1u8; 32],
                [2u8; 32],
                [3u8; 32],
                [4u8; 32],
                [5u8; 32],
                [6u8; 32],
            ),
```
Replace with:
```rust
            attestation: ExecutionAttestation::seal(
                aevor_core::primitives::Hash256([9u8; 32]),
                [1u8; 32],
                [2u8; 32],
                [3u8; 32],
                [4u8; 32],
                [5u8; 32],
                [5u8; 32],
                [6u8; 32],
            ),
```

**After applying all 7 sites**, run:
```bash
grep -n "ExecutionAttestation::seal(" node/src/engine/mod.rs node/src/server/mod.rs node/src/transport/mod.rs node/src/network/mod.rs
```
Count the arguments at each result manually — every call should now have exactly 7 positional arguments (producer + 6 more) if it's the multi-line style, matching `seal()`'s new signature (producer, prior_root, new_root, tx_commitment, balance_commitment, stake_commitment, flow_commitment).

### 2.13 — Compile checkpoint

Run:
```bash
cargo build -p node --lib --tests
```

At this point `--lib` should compile clean. If `--tests` still shows errors, they'll be **additional** call sites I may have missed from memory — apply the same "insert a 7th arg between balance-commitment and flow-commitment position" fix to any remaining ones the compiler names. Do not proceed to Part 3 until this is fully clean.

---

**End of Part 2.** This completes: the schema (`StateDelta.stakes`, `ExecutionAttestation.stake_commitment`), the producer-side dispatch (`apply_staking_transactions`), and `produce_attested_batch`'s full rewiring. **What's still missing after Part 2**: the verifier side (`apply_attested_batch`, `apply_lane_round`, `apply_foreign_lanes` don't yet check or apply the stakes delta — a verifying node will build clean but will NOT yet converge on stake state). That's Part 3.

Say **continue** and I'll deliver Part 3: full verifier-side wiring (all three application paths), `apply_owned_delta` extension, and the real multi-node convergence test — plus as much of Part 4 (read-timeout, replay protection) as fits.

Continuing with maximum density. Parts 3, 4, and as much of 5 as fits.

---

# AEVOR Modification Guide — Part 3 of N
## Verifier-Side Wiring (apply_attested_batch, apply_lane_round, apply_foreign_lanes, apply_owned_delta) + Convergence Test

**Precondition**: Part 2 fully compiles clean (`cargo build -p node --lib --tests` succeeds). If not, stop and fix that first — everything below builds on it.

### 3.1 — `node/src/engine/mod.rs` — EDIT `apply_owned_delta()` — add `stakes` parameter

Find:
```rust
    fn apply_owned_delta(
        &mut self,
        objects: &[(ObjectId, Vec<u8>)],
        balances: &[(Address, u128)],
    ) -> usize {
        let mut stored = 0usize;
        for (object_id, data) in objects {
            if self.sharding.owns_object(object_id) {
                self.state
                    .insert(&Self::state_key(object_id), StorageValue::from_bytes(data.clone()));
                stored += 1;
            }
        }
        for (account, new_balance) in balances {
            if self.sharding.owns_account(account) {
                self.balances.insert(*account, Amount::from_nano(*new_balance));
            }
        }
        stored
    }
```

Replace with:
```rust
    fn apply_owned_delta(
        &mut self,
        objects: &[(ObjectId, Vec<u8>)],
        balances: &[(Address, u128)],
        stakes: &[(Address, u128)],
    ) -> usize {
        let mut stored = 0usize;
        for (object_id, data) in objects {
            if self.sharding.owns_object(object_id) {
                self.state
                    .insert(&Self::state_key(object_id), StorageValue::from_bytes(data.clone()));
                stored += 1;
            }
        }
        for (account, new_balance) in balances {
            if self.sharding.owns_account(account) {
                self.balances.insert(*account, Amount::from_nano(*new_balance));
            }
        }
        // Same ownership gating as balances (§17.159) — a sharded validator
        // owning an address's balance is assumed to own its stake too.
        for (account, new_stake) in stakes {
            if self.sharding.owns_account(account) {
                if *new_stake == 0 {
                    self.stakes.remove(account);
                } else {
                    self.stakes.insert(*account, Amount::from_nano(*new_stake));
                }
            }
        }
        stored
    }
```

### 3.2 — Same file — EDIT `apply_attested_batch()` — add stake commitment check

Find (inside `pub fn apply_attested_batch(...)`, right after the existing balance_commitment check):
```rust
        if StateDelta::balance_commitment(&delta.balances) != attestation.balance_commitment {
            return Err(NodeError::SubsystemCrash {
                subsystem: "attestation".to_string(),
                reason: "balance delta does not match attested balance commitment".to_string(),
            });
        }
```

Replace with:
```rust
        if StateDelta::balance_commitment(&delta.balances) != attestation.balance_commitment {
            return Err(NodeError::SubsystemCrash {
                subsystem: "attestation".to_string(),
                reason: "balance delta does not match attested balance commitment".to_string(),
            });
        }
        if StateDelta::stake_commitment(&delta.stakes) != attestation.stake_commitment {
            return Err(NodeError::SubsystemCrash {
                subsystem: "attestation".to_string(),
                reason: "stake delta does not match attested stake commitment".to_string(),
            });
        }
```

### 3.3 — Same file — EDIT `apply_attested_batch()` — apply the stakes delta

A bit further down in the same function, find where balances get applied:
```rust
        for (account, new_balance) in &delta.balances {
            self.balances.insert(*account, Amount::from_nano(*new_balance));
        }
        Ok(())
    }
```

Replace with:
```rust
        for (account, new_balance) in &delta.balances {
            self.balances.insert(*account, Amount::from_nano(*new_balance));
        }
        for (account, new_stake) in &delta.stakes {
            if *new_stake == 0 {
                self.stakes.remove(account);
            } else {
                self.stakes.insert(*account, Amount::from_nano(*new_stake));
            }
        }
        Ok(())
    }
```

**Note**: there may be more code between these two edited blocks (3.2 and 3.3) inside the same function — that's expected, leave everything in between unchanged. These are two separate, non-adjacent edits inside the same `apply_attested_batch` function body.

### 3.4 — Same file — EDIT `apply_lane_round()` — cross-lane stake conflict detection

Find the existing cross-lane account/balance conflict check, which looks like:
```rust
        let mut touched: std::collections::HashSet<Address> = std::collections::HashSet::new();
        for lane in &lanes {
            for (account, _) in &lane.delta.balances {
                if !touched.insert(*account) {
                    return Err(NodeError::SubsystemCrash {
                        subsystem: "macro_dag".to_string(),
                        reason: format!(
                            "account settled by two lanes (cross-lane balance conflict) at lane {}",
                            lane.lane_id
                        ),
                    });
                }
            }
        }

```

Insert immediately after it (before whatever comes next in the function):
```rust
        let mut stake_touched: std::collections::HashSet<Address> = std::collections::HashSet::new();
        for lane in &lanes {
            for (account, _) in &lane.delta.stakes {
                if !stake_touched.insert(*account) {
                    return Err(NodeError::SubsystemCrash {
                        subsystem: "macro_dag".to_string(),
                        reason: format!(
                            "account's stake settled by two lanes (cross-lane stake conflict) at lane {}",
                            lane.lane_id
                        ),
                    });
                }
            }
        }

```

### 3.5 — Same file — EDIT `apply_lane_round()` — commitment check + apply_owned_delta call

Find (inside the apply loop of the same function):
```rust
            if StateDelta::balance_commitment(&lane.delta.balances)
                != lane.attestation.balance_commitment
            {
                return Err(NodeError::SubsystemCrash {
                    subsystem: "macro_dag".to_string(),
                    reason: format!(
                        "lane {} balance delta does not match its balance commitment",
                        lane.lane_id
                    ),
                });
            }
            objects_applied += self.apply_owned_delta(&lane.delta.objects, &lane.delta.balances);
            ordered_lanes.push(lane.lane_id);
```

Replace with:
```rust
            if StateDelta::balance_commitment(&lane.delta.balances)
                != lane.attestation.balance_commitment
            {
                return Err(NodeError::SubsystemCrash {
                    subsystem: "macro_dag".to_string(),
                    reason: format!(
                        "lane {} balance delta does not match its balance commitment",
                        lane.lane_id
                    ),
                });
            }
            if StateDelta::stake_commitment(&lane.delta.stakes) != lane.attestation.stake_commitment {
                return Err(NodeError::SubsystemCrash {
                    subsystem: "macro_dag".to_string(),
                    reason: format!(
                        "lane {} stake delta does not match its stake commitment",
                        lane.lane_id
                    ),
                });
            }
            objects_applied += self.apply_owned_delta(&lane.delta.objects, &lane.delta.balances, &lane.delta.stakes);
            ordered_lanes.push(lane.lane_id);
```

### 3.6 — Same file — EDIT `apply_foreign_lanes()` — seed stake_accounts

Find:
```rust
        let mut accounts: std::collections::HashSet<Address> =
            own.delta.balances.iter().map(|(a, _)| *a).collect();
        let mut tx_sets: std::collections::HashSet<[u8; 32]> =
            std::iter::once(own.attestation.tx_commitment).collect();
```

Replace with:
```rust
        let mut accounts: std::collections::HashSet<Address> =
            own.delta.balances.iter().map(|(a, _)| *a).collect();
        let mut stake_accounts: std::collections::HashSet<Address> =
            own.delta.stakes.iter().map(|(a, _)| *a).collect();
        let mut tx_sets: std::collections::HashSet<[u8; 32]> =
            std::iter::once(own.attestation.tx_commitment).collect();
```

### 3.7 — Same file — EDIT `apply_foreign_lanes()` — commitment check, cross-lane check, apply call

Find (further down, in the loop over foreign lanes):
```rust
            if StateDelta::balance_commitment(&lane.delta.balances)
                != lane.attestation.balance_commitment
            {
                return Err(NodeError::SubsystemCrash {
                    subsystem: "macro_dag".to_string(),
                    reason: format!("foreign lane {} balance delta does not match commitment", lane.lane_id),
                });
            }
            for (object_id, _) in &lane.delta.objects {
                if !objects.insert(*object_id) {
                    return Err(NodeError::SubsystemCrash {
                        subsystem: "macro_dag".to_string(),
                        reason: format!("object written by two lanes (cross-lane double-spend) at lane {}", lane.lane_id),
                    });
                }
            }
            for (account, _) in &lane.delta.balances {
                if !accounts.insert(*account) {
                    return Err(NodeError::SubsystemCrash {
                        subsystem: "macro_dag".to_string(),
                        reason: format!("account settled by two lanes (cross-lane balance conflict) at lane {}", lane.lane_id),
                    });
                }
            }
            objects_applied += self.apply_owned_delta(&lane.delta.objects, &lane.delta.balances);
        }
```

Replace with:
```rust
            if StateDelta::balance_commitment(&lane.delta.balances)
                != lane.attestation.balance_commitment
            {
                return Err(NodeError::SubsystemCrash {
                    subsystem: "macro_dag".to_string(),
                    reason: format!("foreign lane {} balance delta does not match commitment", lane.lane_id),
                });
            }
            if StateDelta::stake_commitment(&lane.delta.stakes) != lane.attestation.stake_commitment {
                return Err(NodeError::SubsystemCrash {
                    subsystem: "macro_dag".to_string(),
                    reason: format!("foreign lane {} stake delta does not match commitment", lane.lane_id),
                });
            }
            for (object_id, _) in &lane.delta.objects {
                if !objects.insert(*object_id) {
                    return Err(NodeError::SubsystemCrash {
                        subsystem: "macro_dag".to_string(),
                        reason: format!("object written by two lanes (cross-lane double-spend) at lane {}", lane.lane_id),
                    });
                }
            }
            for (account, _) in &lane.delta.balances {
                if !accounts.insert(*account) {
                    return Err(NodeError::SubsystemCrash {
                        subsystem: "macro_dag".to_string(),
                        reason: format!("account settled by two lanes (cross-lane balance conflict) at lane {}", lane.lane_id),
                    });
                }
            }
            for (account, _) in &lane.delta.stakes {
                if !stake_accounts.insert(*account) {
                    return Err(NodeError::SubsystemCrash {
                        subsystem: "macro_dag".to_string(),
                        reason: format!("account's stake settled by two lanes (cross-lane stake conflict) at lane {}", lane.lane_id),
                    });
                }
            }
            objects_applied += self.apply_owned_delta(&lane.delta.objects, &lane.delta.balances, &lane.delta.stakes);
        }
```

### 3.8 — Compile checkpoint

```bash
cargo build -p node --lib --tests
```

Should be fully clean now. Run:
```bash
cargo test -p node --lib
```
All existing tests should still pass (same count as before Part 2/3 began — this wiring shouldn't change any existing test's outcome, only enable new behavior).

### 3.9 — `node/src/network/mod.rs` — ADD the staking convergence test

Find the existing test `two_validators_over_real_tcp_converge_via_run_continuous` (or similarly-named real TCP convergence test using `ValidatorNetwork::bind` + `run_continuous`). Immediately **after** its closing `}`, insert:

```rust
    #[test]
    fn a_staking_transaction_converges_across_real_nodes_the_way_a_direct_rpc_never_could() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);

        let base_port = 41_000 + (std::process::id() % 10_000) as u16;
        let addr_a = SocketAddr::new(lo, base_port);
        let addr_b = SocketAddr::new(lo, base_port + 1);

        let net_a = ValidatorNetwork::bind(addr_a, vec![addr_b]).unwrap();
        let net_b = ValidatorNetwork::bind(addr_b, vec![addr_a]).unwrap();

        let engine_a = std::sync::Arc::new(std::sync::Mutex::new(temp_engine("stake-conv-a")));
        let engine_b = std::sync::Arc::new(std::sync::Mutex::new(temp_engine("stake-conv-b")));

        let wallet = aevor_crypto::signatures::Ed25519KeyPair::from_seed([71u8; 32]);
        use aevor_crypto::agility::Signer;
        let staker_addr = aevor_crypto::agility::derive_address(&wallet.public_key_multi());
        engine_a.lock().unwrap().fund(staker_addr, aevor_core::primitives::Amount::from_nano(10_000));
        engine_b.lock().unwrap().fund(staker_addr, aevor_core::primitives::Amount::from_nano(10_000));

        let round_interval = std::time::Duration::from_millis(50);
        let cfg_a = RoundConfig {
            lane_id: 0,
            producer: aevor_core::primitives::Hash256([0xCC; 32]),
            expected_lanes: 2,
            poll: std::time::Duration::from_millis(30),
            max_polls: 20,
        };
        let cfg_b = RoundConfig { lane_id: 1, producer: aevor_core::primitives::Hash256([0xDD; 32]), ..cfg_a };

        let mut stake_tx = aevor_core::transaction::Transaction::new_simple(
            wallet.public_key_multi(),
            aevor_core::primitives::Nonce(0),
            &[],
            &[],
            Vec::new(),
        );
        stake_tx.tx_type = aevor_core::transaction::TransactionType::Stake;
        stake_tx.value = aevor_core::primitives::Amount::from_nano(4_000);
        let signed = aevor_crypto::agility::sign_transaction(stake_tx, &wallet);
        assert!(engine_a.lock().unwrap().submit(signed), "the staking transaction must be genuinely admitted to A's mempool");

        let handle_a = net_a.run_continuous(engine_a.clone(), cfg_a, round_interval);
        let handle_b = net_b.run_continuous(engine_b.clone(), cfg_b, round_interval);

        std::thread::sleep(std::time::Duration::from_millis(1500));

        handle_a.shutdown();
        handle_b.shutdown();

        let stake_a = engine_a.lock().unwrap().stake_of(staker_addr);
        let stake_b = engine_b.lock().unwrap().stake_of(staker_addr);
        assert_eq!(stake_a, aevor_core::primitives::Amount::from_nano(4_000), "the producing node must have genuinely applied the stake");
        assert_eq!(stake_a, stake_b, "B, which never received any staking-specific call, must independently converge on the identical stake");

        let root_a = engine_a.lock().unwrap().state_root();
        let root_b = engine_b.lock().unwrap().state_root();
        assert_eq!(root_a, root_b, "state roots must also converge, proving the stake_commitment check genuinely participated in consensus");
    }
```

**Adjust names if needed**: your `temp_engine` helper, `RoundConfig` struct, `ValidatorNetwork::bind`, and `run_continuous`/`SyncHandle::shutdown` should already exist from the earlier peer-to-peer sync milestone — this test just reuses them. If any field/type name differs slightly in your actual file, match your existing convergence test's exact usage pattern rather than my reconstruction.

### 3.10 — Compile and run checkpoint

```bash
cargo build -p node --lib --tests
cargo test -p node --lib a_staking_transaction_converges_across_real_nodes_the_way_a_direct_rpc_never_could
```
Should pass. Then run the full suite and e2e:
```bash
cargo test -p node --lib
cargo test -p node --test end_to_end
```
Both should be fully green with no regressions.

---

# Part 4 of N
## Direct-RPC Hardening: Read-Timeout Fix (§17.158) + Replay Protection (§17.160)

### 4.1 — `node/src/server/mod.rs` — EDIT imports

Find:
```rust
use std::sync::atomic::{AtomicBool, Ordering};
```
Replace with:
```rust
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
```
*(The `AtomicUsize` import is actually needed for Part 6's per-connection threading, not this part — but adding it now saves a step. If you're strictly doing Part 4 only, `AtomicBool, Ordering` alone is enough for this part; `AtomicUsize` becomes necessary in Part 6.)*

### 4.2 — Same file — ADD `DEFAULT_CONNECTION_TIMEOUT` constant

Find where `NodeServer` struct is defined, something like:
```rust
pub struct NodeServer;

impl NodeServer {
```
Replace with:
```rust
pub struct NodeServer;

/// Default per-connection read/write timeout (§17.158) — long enough for a
/// legitimate slow network or a large frame, short enough that a stalled or
/// malicious connection cannot hang the accept loop indefinitely.
const DEFAULT_CONNECTION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

impl NodeServer {
```

### 4.3 — Same file — EDIT `bind()` → split into `bind()` + `bind_with_timeout()`

Find your existing `pub fn bind(engine: Arc<Mutex<NodeEngine>>, addr: SocketAddr) -> std::io::Result<RunningServer> { ... }` — the WHOLE function, from signature through closing brace. Replace it entirely with:

```rust
    /// Bind a server to `addr` (use port 0 to let the OS choose) serving the
    /// given engine, and spawn its accept loop. Uses
    /// [`DEFAULT_CONNECTION_TIMEOUT`] for per-connection read/write timeouts.
    ///
    /// # Errors
    /// Returns an I/O error if the listener cannot bind or cannot be set to
    /// non-blocking mode.
    pub fn bind(
        engine: Arc<Mutex<NodeEngine>>,
        addr: SocketAddr,
    ) -> std::io::Result<RunningServer> {
        Self::bind_with_timeout(engine, addr, DEFAULT_CONNECTION_TIMEOUT)
    }

    /// Like [`Self::bind`], with an explicit per-connection read/write
    /// timeout (§17.158) rather than the default.
    ///
    /// # Errors
    /// Returns an I/O error if the listener cannot bind or cannot be set to
    /// non-blocking mode.
    pub fn bind_with_timeout(
        engine: Arc<Mutex<NodeEngine>>,
        addr: SocketAddr,
        connection_timeout: std::time::Duration,
    ) -> std::io::Result<RunningServer> {
        let listener = TcpListener::bind(addr)?;
        let local_addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let should_stop = Arc::new(AtomicBool::new(false));
        let should_stop_thread = should_stop.clone();
        let thread = std::thread::spawn(move || {
            loop {
                if should_stop_thread.load(Ordering::SeqCst) {
                    return;
                }
                match listener.accept() {
                    Ok((mut stream, _peer)) => {
                        // §17.158 — closes a real gap: without a read
                        // timeout, a stalled or malicious connection that
                        // never completes its frame can hang this whole
                        // single-threaded accept loop indefinitely
                        // (Slowloris-class DoS).
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(connection_timeout));
                        let _ = stream.set_write_timeout(Some(connection_timeout));
                        let Ok(request_bytes) = read_frame(&mut stream) else { continue };
                        let Ok(request) = bincode::deserialize::<NodeRequest>(&request_bytes) else {
                            continue;
                        };
                        let response = {
                            let mut engine = engine.lock().unwrap_or_else(PoisonError::into_inner);
                            Self::process(&mut engine, request)
                        };
                        if let Ok(response_bytes) = bincode::serialize(&response) {
                            let _ = write_frame(&mut stream, &response_bytes);
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(20));
                    }
                    Err(_) => {}
                }
            }
        });

        Ok(RunningServer { addr: local_addr, should_stop, thread: Some(thread) })
    }
```

**Note**: This is the Part 4 (single-threaded-but-timeout-safe) version. Part 6 will restructure this AGAIN into a per-connection-threaded design — that's expected, don't worry about doing both at once. Apply this version now, verify it compiles and passes tests, then Part 6 will replace it further.

### 4.4 — Compile checkpoint

```bash
cargo build -p node --lib --tests
cargo test -p node --lib
```
All existing tests pass unchanged (behavior for well-formed requests is identical; only stalled connections behave differently now).

### 4.5 — Same file — ADD the timeout-recovery test

Find `start_server` helper (used throughout the test module), and add this new test somewhere in the same `#[cfg(test)] mod tests { ... }` block, e.g. right before the closing `}` of the module:

```rust
    #[test]
    fn a_stalled_connection_does_not_permanently_hang_the_server() {
        let engine = NodeEngine::open(
            std::env::temp_dir().join(format!("aevor-timeout-proof-{}", std::process::id())),
            Address::from_bytes([1u8; 32]),
            PrivacyLevel::Public,
            SecurityLevel::Minimal,
        )
        .unwrap();
        let engine = Arc::new(Mutex::new(engine));
        let server = NodeServer::bind_with_timeout(
            engine,
            "127.0.0.1:0".parse().unwrap(),
            std::time::Duration::from_millis(300),
        )
        .unwrap();
        let addr = server.addr();

        let _stalled = std::net::TcpStream::connect(addr).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(600));

        let conn = aevor_client::transport::TcpNodeConnection::connect(addr);
        let result = conn.validator_status(Address::from_bytes([9u8; 32]));
        assert!(result.is_ok(), "the server must genuinely recover and serve a legitimate request after a stalled connection times out: {result:?}");

        server.shutdown();
    }
```

### 4.6 — Compile and run checkpoint

```bash
cargo build -p node --lib --tests
cargo test -p node --lib a_stalled_connection_does_not_permanently_hang_the_server
```
Should pass (takes about 1 second due to the sleep calls — that's expected).

---

### 4.7 — `node/src/engine/mod.rs` — ADD nonce-tracking field to `NodeEngine`

Find the struct field:
```rust
    unbonding_period_blocks: u64,
```
(This should already exist from earlier work.) Immediately after it, insert:
```rust
    /// Real, server-tracked replay protection for the direct-RPC staking
    /// path (§17.160). Per-address, strictly-increasing nonce requirement.
    stake_request_nonces: std::collections::HashMap<Address, u64>,
```

### 4.8 — Same file — EDIT constructor default

Find, in the constructor (wherever `NodeEngine`'s fields are initialized, e.g. inside `open()` or a similar function):
```rust
            unbonding_period_blocks: 0,
```
Replace with:
```rust
            unbonding_period_blocks: 0,
            stake_request_nonces: std::collections::HashMap::new(),
```

### 4.9 — Same file — ADD `check_and_record_stake_nonce()` method

Find `pub fn unbonding_period_blocks(&self) -> u64 { self.unbonding_period_blocks }` (or equivalent accessor). Immediately after its closing `}`, insert:

```rust

    /// Check `nonce` against the last one seen from `addr` on the direct-RPC
    /// staking path, and record it if valid (§17.160). `nonce` must be
    /// strictly greater than whatever was last accepted for this address.
    /// The first request from a never-before-seen address is always
    /// accepted.
    pub(crate) fn check_and_record_stake_nonce(&mut self, addr: Address, nonce: u64) -> bool {
        match self.stake_request_nonces.get(&addr) {
            Some(&last) if nonce <= last => false,
            _ => {
                self.stake_request_nonces.insert(addr, nonce);
                true
            }
        }
    }
```

**Note the `pub(crate)` visibility** — this needs to be callable from `node::server`, which is a different module in the same crate.

### 4.10 — `node/src/server/mod.rs` — EDIT `process_stake()` to check nonce

Find:
```rust
    fn process_stake(engine: &mut NodeEngine, req: &aevor_client::transport::SignedStakeRequest) -> NodeResponse {
        let Some(addr) = req.verify_and_derive_address() else {
            return NodeResponse::Error("stake request signature did not verify".to_string());
        };
        let amount = aevor_core::primitives::Amount::from_nano(req.amount_nano);
```

Replace with:
```rust
    fn process_stake(engine: &mut NodeEngine, req: &aevor_client::transport::SignedStakeRequest) -> NodeResponse {
        let Some(addr) = req.verify_and_derive_address() else {
            return NodeResponse::Error("stake request signature did not verify".to_string());
        };
        if !engine.check_and_record_stake_nonce(addr, req.nonce) {
            return NodeResponse::Error(
                "stake request nonce was already used or is not greater than the last accepted one for this address (possible replay)".to_string(),
            );
        }
        let amount = aevor_core::primitives::Amount::from_nano(req.amount_nano);
```

### 4.11 — Compile and test checkpoint

```bash
cargo build -p node --lib --tests
cargo test -p node --lib server::tests::
```
All 16 (pre-existing count at this point) tests should still pass — nonce state is per-engine-instance, and each test creates a fresh engine, so no cross-test nonce collisions.

### 4.12 — Same file (`node/src/server/mod.rs`) — ADD 4 replay-protection tests

Find your existing test `a_properly_signed_stake_request_succeeds_over_a_real_tcp_connection` (or similarly named — the basic success-path staking RPC test). Immediately after its closing `}`, insert:

```rust

    // ===== §17.160 — real, server-tracked replay protection =====

    #[test]
    fn a_genuinely_replayed_request_is_rejected_the_second_time() {
        let (addr, engine) = start_server("replay-basic");
        let (wallet, staker_addr) = funded_wallet(&engine, 130, Amount::from_nano(10_000));
        let req = SignedStakeRequest::sign(&wallet, StakeOperationKind::Stake, 100, 1);
        let conn = aevor_client::transport::TcpNodeConnection::connect(addr);
        assert!(conn.submit_stake(&req).unwrap(), "the first, genuine submission must succeed");
        let replay_result = conn.submit_stake(&req);
        assert!(replay_result.is_err(), "resubmitting the exact same request must be rejected as a replay");
        assert_eq!(engine.lock().unwrap().stake_of(staker_addr), Amount::from_nano(100));
    }

    #[test]
    fn a_new_request_with_a_higher_nonce_still_succeeds_after_a_prior_one() {
        let (addr, engine) = start_server("replay-higher-nonce");
        let (wallet, staker_addr) = funded_wallet(&engine, 131, Amount::from_nano(10_000));
        let conn = aevor_client::transport::TcpNodeConnection::connect(addr);
        let first = SignedStakeRequest::sign(&wallet, StakeOperationKind::Stake, 100, 1);
        assert!(conn.submit_stake(&first).unwrap());
        let second = SignedStakeRequest::sign(&wallet, StakeOperationKind::Stake, 200, 2);
        assert!(conn.submit_stake(&second).unwrap(), "a new request with a genuinely higher nonce must still succeed");
        assert_eq!(engine.lock().unwrap().stake_of(staker_addr), Amount::from_nano(300));
    }

    #[test]
    fn a_lower_nonce_than_previously_used_is_rejected_even_if_never_seen_before() {
        let (addr, engine) = start_server("replay-lower-nonce");
        let (wallet, staker_addr) = funded_wallet(&engine, 132, Amount::from_nano(10_000));
        let conn = aevor_client::transport::TcpNodeConnection::connect(addr);
        let higher_first = SignedStakeRequest::sign(&wallet, StakeOperationKind::Stake, 100, 10);
        assert!(conn.submit_stake(&higher_first).unwrap());
        let lower_second = SignedStakeRequest::sign(&wallet, StakeOperationKind::Stake, 100, 5);
        let result = conn.submit_stake(&lower_second);
        assert!(result.is_err(), "a nonce lower than the last accepted one must be rejected, not just exact duplicates");
        assert_eq!(engine.lock().unwrap().stake_of(staker_addr), Amount::from_nano(100));
    }

    #[test]
    fn nonce_tracking_is_genuinely_per_address_not_global() {
        let (addr, engine) = start_server("replay-per-address");
        let (wallet_a, addr_a) = funded_wallet(&engine, 133, Amount::from_nano(10_000));
        let (wallet_b, addr_b) = funded_wallet(&engine, 134, Amount::from_nano(10_000));
        let conn = aevor_client::transport::TcpNodeConnection::connect(addr);
        let req_a = SignedStakeRequest::sign(&wallet_a, StakeOperationKind::Stake, 100, 1);
        assert!(conn.submit_stake(&req_a).unwrap());
        let req_b = SignedStakeRequest::sign(&wallet_b, StakeOperationKind::Stake, 100, 1);
        assert!(conn.submit_stake(&req_b).unwrap(), "the same nonce VALUE from a genuinely different address must succeed");
        assert_eq!(engine.lock().unwrap().stake_of(addr_a), Amount::from_nano(100));
        assert_eq!(engine.lock().unwrap().stake_of(addr_b), Amount::from_nano(100));
    }
```

### 4.13 — Final compile/test checkpoint for Part 4

```bash
cargo build -p node --lib --tests
cargo test -p node --lib
cargo test -p node --test end_to_end
```

All should be green. Test count should now be higher than at the end of Part 3 by 5 (1 timeout test + 4 replay tests).

---

**End of Part 4.** I'm going to stop here to keep this message from becoming unreliable through sheer length — I'd rather you apply and verify what's above cleanly than have me push further and introduce transcription errors in code you can't cross-check against a compiler yet.

**Remaining parts, unchanged from the plan:**
- **Part 5**: CLI `--network-wide` flag (register/stake/unstake), `build_staking_transaction`/`submit_staking_transaction`, doc corrections round 2 (4.13/5.08 rewritten for the dual-mechanism world), the 12-import + 9-field-assignment + 1-wildcard clippy cleanup
- **Part 6**: Per-connection threading (replacing 4.3's accept loop again), TLS server side (`node/src/tls/mod.rs`, `Cargo.toml` additions for `rustls`/`rcgen`/`sha2`)
- **Part 7**: TLS client side (`aevor_client::tls`), the fingerprint-pinning tests
- **Part 8**: Delegated staking (full schema extension, `delegate_stake`/`total_backing`, verifier wiring, tests)
- **Part 9**: Slashing-as-transaction (`TransactionType::Slash`, dispatch, tests)

Say **continue** for Part 5.

Continuing at maximum density — cutting to essential instructions only. Parts 5, 6, and 7 in this message.

---

# Part 5 of N
## CLI `--network-wide` (§17.161) + Doc Corrections Round 2 + Clippy Cleanup

### 5.1 — `aevor-cli/src/validator/mod.rs` — EDIT args structs

Find:
```rust
#[derive(Debug, Args)]
pub struct RegisterArgs { #[arg(long)] pub stake: u128, #[arg(long)] pub key_file: Option<std::path::PathBuf> }
#[derive(Debug, Args)]
pub struct StakeArgs { #[arg(long)] pub amount: u128, #[arg(long)] pub validator: String }
#[derive(Debug, Args)]
pub struct UnstakeArgs { #[arg(long)] pub amount: u128, #[arg(long)] pub validator: String }
```

Replace with:
```rust
#[derive(Debug, Args)]
pub struct RegisterArgs {
    #[arg(long)] pub stake: u128,
    #[arg(long)] pub key_file: Option<std::path::PathBuf>,
    /// Submit as a real, gossiped transaction instead of the direct,
    /// local-node RPC (§17.159/161).
    #[arg(long)] pub network_wide: bool,
}
#[derive(Debug, Args)]
pub struct StakeArgs {
    #[arg(long)] pub amount: u128,
    #[arg(long)] pub validator: String,
    #[arg(long)] pub network_wide: bool,
}
#[derive(Debug, Args)]
pub struct UnstakeArgs {
    #[arg(long)] pub amount: u128,
    #[arg(long)] pub validator: String,
    #[arg(long)] pub network_wide: bool,
}
```

### 5.2 — Same file — EDIT `conn` declaration to `mut`

Find:
```rust
        let conn = aevor_client::transport::TcpNodeConnection::connect(addr);
```
(This is inside `pub fn run(&self, ...)`.) Replace with:
```rust
        let mut conn = aevor_client::transport::TcpNodeConnection::connect(addr);
```

### 5.3 — Same file — EDIT the match arms for Register/Stake/Unstake

Find:
```rust
        match self {
            Self::Register(args) => {
                let wallet = load_or_generate_wallet(args.key_file.as_ref())?;
                submit_and_report(&conn, output, &wallet, aevor_client::transport::StakeOperationKind::RegisterValidator, args.stake)
            }
            Self::Stake(args) => {
                let wallet = load_or_generate_wallet(Some(&std::path::PathBuf::from(&args.validator)))?;
                submit_and_report(&conn, output, &wallet, aevor_client::transport::StakeOperationKind::Stake, args.amount)
            }
            Self::Unstake(args) => {
                let wallet = load_or_generate_wallet(Some(&std::path::PathBuf::from(&args.validator)))?;
                submit_and_report(&conn, output, &wallet, aevor_client::transport::StakeOperationKind::Unstake, args.amount)
            }
```

Replace with:
```rust
        match self {
            Self::Register(args) => {
                let wallet = load_or_generate_wallet(args.key_file.as_ref())?;
                if args.network_wide {
                    submit_staking_transaction(&mut conn, output, &wallet, aevor_core::transaction::TransactionType::Stake, args.stake)
                } else {
                    submit_and_report(&conn, output, &wallet, aevor_client::transport::StakeOperationKind::RegisterValidator, args.stake)
                }
            }
            Self::Stake(args) => {
                let wallet = load_or_generate_wallet(Some(&std::path::PathBuf::from(&args.validator)))?;
                if args.network_wide {
                    submit_staking_transaction(&mut conn, output, &wallet, aevor_core::transaction::TransactionType::Stake, args.amount)
                } else {
                    submit_and_report(&conn, output, &wallet, aevor_client::transport::StakeOperationKind::Stake, args.amount)
                }
            }
            Self::Unstake(args) => {
                let wallet = load_or_generate_wallet(Some(&std::path::PathBuf::from(&args.validator)))?;
                if args.network_wide {
                    submit_staking_transaction(&mut conn, output, &wallet, aevor_core::transaction::TransactionType::Unstake, args.amount)
                } else {
                    submit_and_report(&conn, output, &wallet, aevor_client::transport::StakeOperationKind::Unstake, args.amount)
                }
            }
```

(Leave `Self::Status`, `Self::List`, `Self::SlashReport` arms unchanged.)

### 5.4 — Same file — EDIT `submit_and_report`'s stale comment

Find:
```rust
    // A real nonce would need server-tracked replay state per address (see
    // SignedStakeRequest's own doc on this being domain separation today,
    // not yet full replay protection) — a timestamp is a reasonable,
    // honest choice until that lands: distinct across genuinely repeated
    // CLI invocations, not a security property being claimed it doesn't have.
```
Replace with:
```rust
    // The server now genuinely tracks and rejects replayed nonces per
    // address (§17.160) — a timestamp remains a reasonable nonce source
    // (naturally increasing across real, sequential invocations), but this
    // is real replay protection now, not a domain-separation-only placeholder.
```

### 5.5 — Same file — ADD `build_staking_transaction` + `submit_staking_transaction`

Insert immediately after `submit_and_report`'s closing `}`:

```rust

/// Build the real, signed staking transaction [`submit_staking_transaction`]
/// sends — separated out so its correctness is directly testable without a
/// live server.
fn build_staking_transaction(
    wallet: &aevor_wallet::Wallet,
    kind: aevor_core::transaction::TransactionType,
    amount_nano: u128,
) -> aevor_core::transaction::SignedTransaction {
    let mut tx = aevor_core::transaction::Transaction::new_simple(
        aevor_crypto::agility::Signer::public_key_multi(wallet),
        aevor_core::primitives::Nonce(0), // TODO(§17.161): real per-address transaction nonce tracking on the CLI side.
        &[],
        &[],
        Vec::new(),
    );
    tx.tx_type = kind;
    tx.value = aevor_core::primitives::Amount::from_nano(amount_nano);
    wallet.sign_prepared(tx)
}

/// Submit a staking operation as a real, gossiped transaction (§17.159/161)
/// rather than the direct, local-node-only RPC [`submit_and_report`] uses.
///
/// # Errors
/// Returns a client error if the transaction cannot be submitted.
fn submit_staking_transaction(
    conn: &mut aevor_client::transport::TcpNodeConnection,
    output: &OutputWriter,
    wallet: &aevor_wallet::Wallet,
    kind: aevor_core::transaction::TransactionType,
    amount_nano: u128,
) -> CliResult<()> {
    use aevor_client::exec::NodeConnection;
    let signed = build_staking_transaction(wallet, kind, amount_nano);
    let response = conn.submit_transaction(&signed).map_err(|e| CliError::ConnectionFailed { reason: e.to_string() })?;
    if !response.admitted {
        return Err(CliError::ConnectionFailed {
            reason: "the node did not admit the staking transaction to its mempool".to_string(),
        });
    }
    output.print(&serde_json::json!({
        "submitted_as": "transaction",
        "tx_hash_hex": hex::encode(response.tx_hash.0),
        "note": "this stake will be recognized network-wide once the transaction is included in a block, not immediately",
    }));
    Ok(())
}
```

### 5.6 — Same file — ADD tests

Find the end of the `#[cfg(test)] mod tests { ... }` block (right before its final closing `}`). Insert:

```rust

    // ===== §17.161 — the real, gossiped transaction path (--network-wide) =====

    #[test]
    fn build_staking_transaction_sets_the_real_type_and_value() {
        let wallet = aevor_wallet::Wallet::generate().unwrap();
        let tx = build_staking_transaction(&wallet, aevor_core::transaction::TransactionType::Stake, 4_242);
        assert_eq!(tx.transaction.tx_type, aevor_core::transaction::TransactionType::Stake);
        assert_eq!(tx.transaction.value, aevor_core::primitives::Amount::from_nano(4_242));
        assert_eq!(tx.transaction.sender, wallet.address());
    }

    #[test]
    fn build_staking_transaction_produces_a_genuinely_valid_signature() {
        let wallet = aevor_wallet::Wallet::generate().unwrap();
        let tx = build_staking_transaction(&wallet, aevor_core::transaction::TransactionType::Unstake, 500);
        assert!(aevor_crypto::agility::verify_transaction(&tx));
    }

    #[test]
    fn build_staking_transaction_respects_the_requested_kind() {
        let wallet = aevor_wallet::Wallet::generate().unwrap();
        let stake_tx = build_staking_transaction(&wallet, aevor_core::transaction::TransactionType::Stake, 100);
        let unstake_tx = build_staking_transaction(&wallet, aevor_core::transaction::TransactionType::Unstake, 100);
        assert_ne!(stake_tx.transaction.tx_type, unstake_tx.transaction.tx_type);
    }
```

### 5.7 — Compile checkpoint

```bash
cargo build -p aevor-cli --lib --tests --bins
cargo test -p aevor-cli --lib
```
Should be fully green.

---

### 5.8 — `docs/guides/part04-interface/4.13-validator-committee-staking-rpc.md` — EDIT header (round 2)

Find the header block you applied in Part 1 (Section 1.4) and REPLACE it entirely with this newer version:

```markdown
# Validator / committee / staking RPC (§6.4w, Subject 4)

*Index: 4.13 — Priority P1 — WU-04, Subject 4 — Status: ◐, corrected per §17.158,
updated per §17.159/160/161*

> **⚠ Two real, different mechanisms exist for staking now — this document describes
> the RPC in this section, but read this note before choosing one.** This RPC's
> operations (`Stake`, `SlashReport`, and the rest) are real, correctly verified, and
> — as of §17.160 — hardened with real read-timeouts and server-tracked replay
> protection. But they reach **only the single node that receives the call**; nothing
> here is gossiped or included in a block, so other validators never learn what
> happened through this path. This is intentional, not a bug to route around: it's the
> right tool for a validator operator managing their own node directly.
>
> If you need a stake to be recognized **network-wide** — a multi-validator network,
> eventually delegated staking — use the transaction-based path instead:
> `aevor validator stake --network-wide` (or `register`/`unstake`), which submits a
> real `Stake`/`Unstake` transaction through the same `Submit` path this document's own
> `4.03`/`4.19` already cover, gossiped and consensus-converged exactly like a regular
> transfer. See [5.08](../part05-operations/5.08-stake-register-join-validator-set.md)
> for the CLI-level walkthrough of both.

## What exists

A real, signed staking wire protocol between `aevor-client` and a node's TCP
```

### 5.9 — Same file — EDIT the nonce paragraph (this is the one deferred from Part 1, Section 1.5)

Find:
```markdown
The `nonce` is domain separation — it, together with the operation kind and amount, is
what's actually signed (`SignedStakeRequest::signing_bytes`), so tampering with any one
field after signing invalidates the whole request. It is **not yet full replay
protection**: the server does not track per-address nonce history to reject a genuinely
*repeated* submission of an identical request. Stated honestly as a real, separate gap
— see [What's not yet done](#whats-not-yet-done).
```

Replace with:
```markdown
The `nonce` serves two real purposes now, not one. It's domain separation — together
with the operation kind and amount, it's what's actually signed
(`SignedStakeRequest::signing_bytes`), so tampering with any one field after signing
invalidates the whole request. And, as of §17.160, it's genuine replay protection too:
the server tracks the last-accepted nonce per address (`NodeEngine::
check_and_record_stake_nonce`) and rejects anything that isn't strictly greater. A
captured request (this protocol still has no TLS at the RPC layer, though §17.163 adds
opt-in TLS — see that section) can no longer be resubmitted to move funds a second time.
```

### 5.10 — Same file — EDIT "What's not yet done" (round 2, if you applied Section 1.6's fallback already, this supersedes it)

Replace whatever is currently in that section with:
```markdown
## What's not yet done

- **REST/gRPC do not expose *this* protocol, and don't need to.** Only the raw TCP wire
  protocol (`aevor-client::transport`) carries these specific, local-node-only
  operations — by design. The network-wide staking mechanism (`--network-wide`,
  §17.159) already has REST/gRPC exposure for free, via the existing `Submit` path.
- Slashing hasn't yet had the same transaction-type treatment staking received
  (see §17.165 if that's since been built in your codebase).
```

### 5.11 — `docs/guides/part05-operations/5.08-stake-register-join-validator-set.md` — EDIT header (round 2)

Replace the header block from Part 1 (Section 1.7) entirely with:

```markdown
# 5.08 · Stake, register, and join the validator set

*Subject 4 — Validator registration & staking. Status: ◐, corrected per §17.158,
updated per §17.159/160/161 — two real mechanisms now exist; read the section below to
choose the right one before running anything on this page.*

## Two mechanisms — choose based on who needs to know

**`aevor validator register/stake/unstake`** (no flag) talks directly to the one node
you specify. Real, cryptographically sound, and — as of §17.160 — hardened with a real
read-timeout and genuine, server-tracked replay protection. But it only ever affects
that one node's own record; no other validator learns about it. Use this for managing
your own node directly.

**`aevor validator register/stake/unstake --network-wide`** submits a real, signed
transaction instead — gossiped and applied consistently across every validator that
receives it (§17.159). Use this when the stake needs to be recognized by the network.

Both are real. If you're not sure which you need: if you're the only person who will
ever care whether this stake happened, the default (no flag) is fine. If a network of
validators needs to agree it happened, use `--network-wide`.

This document covers the `aevor validator` command: locking AEVOR into stake, joining
the validator set, adding to an existing stake, and beginning the unbonding process to
withdraw it. For consensus (BLS) and signing (Ed25519) key generation as a
*prerequisite* step, see [5.07](../5.07-generate-consensus-and-signing-keys.md) — at
the time of writing, only the Ed25519 signing half of that document is real; BLS
```

### 5.12 — Same file — EDIT "Registering as a validator" / "Adding to an existing stake" sections

Find:
```markdown
## Registering as a validator

```
aevor validator register --stake <amount-nano> --key-file <path-to-keystore>
```

This is the all-in-one path:
```

Insert a paragraph right after the code block, before "This is the all-in-one path":
```markdown
Add `--network-wide` to submit this as a real, gossiped transaction instead of the
direct RPC. The self-promotion behavior described below applies identically either
way: a `Stake`-type transaction from this node's own address promotes it too.

```
Similarly, find:
```markdown
## Adding to an existing stake

```
aevor validator stake --amount <amount-nano> --validator <path-to-keystore>
```

Adds `<amount-nano>` to whatever is already staked
```
Insert a paragraph after the code block:
```markdown
Add `--network-wide` here too for the gossiped-transaction path instead of the direct
RPC.

```

### 5.13 — Same file — EDIT "Known limitations" (round 2)

Find the bullets about cross-node consensus, delegation, and replay protection (as edited in Part 1, Section 1.8) and replace ALL of them with:

```markdown
- **No cross-node consensus — but only for the direct-RPC path (default, no flag).**
  `validator register`/`stake`/`unstake`/`slash-report` without `--network-wide` reach a
  real, correctly-verified node — but the result is visible only to that one node. Use
  `--network-wide` on `register`/`stake`/`unstake` when you need the network to agree
  something happened (§17.159). Note `slash-report` has no `--network-wide` option yet.
- **No delegation yet, on either path.** Staking always applies to the address that
  signs the request. The transaction-based path (`--network-wide`) is what delegation
  will eventually build on.
- **DNS hostnames are not resolvable** for `--endpoint` — use a raw IP address and
  port.
- **Replay protection is now real** (§17.160). The server tracks the last-accepted
  nonce per address and rejects anything not strictly greater.
- **Read timeouts are now real** (§17.158/160). A stalled or malicious connection can
  no longer block the entire RPC server indefinitely. The server remains
  single-threaded until §17.162's fix (see that section if it's since been applied in
  your codebase).
```

---

### 5.14 — Clippy cleanup

These 3 fixes are only needed if `cargo clippy -p node --lib --tests` shows warnings at this point. Given how much code has changed from memory-reconstruction, run clippy first and see what it actually reports before applying blind fixes — but here's what the original session found and fixed, in case yours matches:

**5.14a** — In `node/src/engine/mod.rs`, if you have repeated patterns like:
```rust
let mut consensus = ConsensusConfig::default();
consensus.min_validator_stake = 5000;
```
Convert each to:
```rust
let consensus = ConsensusConfig { min_validator_stake: 5000, ..Default::default() };
```
(There were 8 occurrences of this exact pattern with varying numeric values, inside `genesis_tests` module.)

**5.14b** — In `node/src/tee.rs`, find:
```rust
let mut cfg = TeeConfig::default();
cfg.platform_preference = PlatformPreference::Require(TeePlatform::AwsNitro);
```
Replace:
```rust
let cfg = TeeConfig { platform_preference: PlatformPreference::Require(TeePlatform::AwsNitro), ..Default::default() };
```

**5.14c** — Consolidate duplicate `use aevor_crypto::agility::Signer;` statements. If `node/src/network/mod.rs`'s test module has this import repeated mid-function in 2+ places, move it to the top of the `mod tests { use super::*; ... }` block once, and delete the duplicates. Same for `node/src/engine/mod.rs`'s `genesis_tests` module (had 10 duplicates originally).

**5.14d** — In `node/src/engine/mod.rs`, find any `other => panic!(...)` matching against an `Event` enum where clippy flags `match_wildcard_for_single_variants`. Change to `other @ Event::TxConfirmed { .. } => panic!(...)` (or whatever the actual excluded variant is).

Run `cargo clippy -p node --lib --tests 2>&1 | grep -c "^warning:"` after — target is 0.

---

# Part 6 of N
## Per-Connection Threading (§17.162) + TLS Server Side (§17.163)

### 6.1 — Workspace `Cargo.toml` — ADD dependencies

Find:
```toml
hex           = { version = "0.4" }
```
Replace with:
```toml
hex           = { version = "0.4" }
rustls        = { version = "0.23", default-features = false, features = ["ring", "std", "tls12"] }
rcgen         = { version = "0.13" }
```
(Confirm `sha2 = { version = "0.10" }` already exists somewhere in this file — it should, from earlier in the codebase's history. If not, add it too.)

### 6.2 — `node/Cargo.toml` — ADD dependencies

Find:
```toml
hex             = { workspace = true }
```
Replace with:
```toml
hex             = { workspace = true }
rustls          = { workspace = true }
sha2            = { workspace = true }
rcgen           = { workspace = true }
```

### 6.3 — `aevor-client/Cargo.toml` — ADD dependencies

Find:
```toml
hex          = { workspace = true }
```
Replace with:
```toml
hex          = { workspace = true }
rustls       = { workspace = true }
sha2         = { workspace = true }
```

### 6.4 — `node/src/server/mod.rs` — REPLACE `bind_with_timeout` entirely (threading restructure)

This SUPERSEDES the version from Part 4 (Section 4.3). Find your current `bind_with_timeout` function in full (the one from Part 4) and replace the ENTIRE function with:

```rust
    pub fn bind_with_timeout(
        engine: Arc<Mutex<NodeEngine>>,
        addr: SocketAddr,
        connection_timeout: std::time::Duration,
    ) -> std::io::Result<RunningServer> {
        let listener = TcpListener::bind(addr)?;
        let local_addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let should_stop = Arc::new(AtomicBool::new(false));
        let should_stop_thread = should_stop.clone();
        // §17.162: each accepted connection now gets its own thread instead
        // of sharing the accept loop's single thread with every other
        // connection. active_connections bounds concurrency so an attacker
        // opening many connections can't exhaust threads/memory instead —
        // beyond MAX_CONCURRENT_CONNECTIONS, a new connection is dropped
        // immediately at accept time.
        let active_connections = Arc::new(AtomicUsize::new(0));
        let thread = std::thread::spawn(move || {
            loop {
                if should_stop_thread.load(Ordering::SeqCst) {
                    return;
                }
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        if active_connections.load(Ordering::SeqCst) >= MAX_CONCURRENT_CONNECTIONS {
                            continue;
                        }
                        active_connections.fetch_add(1, Ordering::SeqCst);
                        let engine = engine.clone();
                        let active = active_connections.clone();
                        std::thread::spawn(move || {
                            Self::handle_connection(stream, &engine, connection_timeout);
                            active.fetch_sub(1, Ordering::SeqCst);
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(20));
                    }
                    Err(_) => {}
                }
            }
        });

        Ok(RunningServer { addr: local_addr, should_stop, thread: Some(thread) })
    }

    /// Handle one accepted connection end to end: read one request, process
    /// it, write one response. Runs on its own thread (§17.162).
    fn handle_connection(mut stream: std::net::TcpStream, engine: &Arc<Mutex<NodeEngine>>, connection_timeout: std::time::Duration) {
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(connection_timeout));
        let _ = stream.set_write_timeout(Some(connection_timeout));
        let Ok(request_bytes) = read_frame(&mut stream) else { return };
        let Ok(request) = bincode::deserialize::<NodeRequest>(&request_bytes) else {
            return;
        };
        let response = {
            let mut engine = engine.lock().unwrap_or_else(PoisonError::into_inner);
            Self::process(&mut engine, request)
        };
        if let Ok(response_bytes) = bincode::serialize(&response) {
            let _ = write_frame(&mut stream, &response_bytes);
        }
    }
```

### 6.5 — Same file — ADD `MAX_CONCURRENT_CONNECTIONS` constant

Find (from Part 4, Section 4.2):
```rust
const DEFAULT_CONNECTION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

impl NodeServer {
```
Replace with:
```rust
const DEFAULT_CONNECTION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Maximum connections handled concurrently (§17.162) — beyond this, a new
/// connection is dropped immediately at accept time, not queued.
const MAX_CONCURRENT_CONNECTIONS: usize = 256;

impl NodeServer {
```

### 6.6 — Compile and test checkpoint

```bash
cargo build -p node --lib --tests
cargo test -p node --lib server::tests::
```
All existing tests (including the Part 4 timeout test) should still pass unchanged.

### 6.7 — Same file — ADD the concurrency proof test

Insert after `a_stalled_connection_does_not_permanently_hang_the_server`'s closing `}`:

```rust

    #[test]
    fn a_stalled_connection_does_not_delay_a_concurrent_legitimate_one() {
        let engine = NodeEngine::open(
            std::env::temp_dir().join(format!("aevor-concurrency-proof-{}", std::process::id())),
            Address::from_bytes([1u8; 32]),
            PrivacyLevel::Public,
            SecurityLevel::Minimal,
        )
        .unwrap();
        let engine = Arc::new(Mutex::new(engine));
        let server = NodeServer::bind_with_timeout(
            engine,
            "127.0.0.1:0".parse().unwrap(),
            std::time::Duration::from_secs(5),
        )
        .unwrap();
        let addr = server.addr();

        let _stalled = std::net::TcpStream::connect(addr).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));

        let start = std::time::Instant::now();
        let conn = aevor_client::transport::TcpNodeConnection::connect(addr);
        let result = conn.validator_status(Address::from_bytes([9u8; 32]));
        let elapsed = start.elapsed();
        assert!(result.is_ok(), "a second, legitimate connection must be served even while a different connection is still stalled: {result:?}");
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "the legitimate request took {elapsed:?} — should be near-instant if connections are handled concurrently"
        );
        server.shutdown();
    }
```

```bash
cargo build -p node --lib --tests && cargo test -p node --lib a_stalled_connection_does_not_delay_a_concurrent_legitimate_one
```

---

### 6.8 — CREATE `node/src/tls/mod.rs` (new file)

```rust
//! Real, opt-in server-side TLS for the raw node RPC protocol (§17.163).
//!
//! Certificate *generation* only — a node is what needs to present a
//! certificate. The client-side counterpart (fingerprint-pinned
//! verification) lives in `aevor_client::tls` instead, since `node` already
//! depends on `aevor-cli`, so `aevor-cli` cannot depend on `node` in return.
//!
//! # The trust model — see `aevor_client::tls`'s own module doc
//! Fingerprint pinning, not a CA.
//!
//! # What this does not attempt
//! No certificate revocation, no expiry rotation, no mTLS.

use std::sync::Arc;

/// A self-signed certificate and private key, generated fresh (§17.163).
pub struct SelfSignedIdentity {
    pub cert_der: rustls::pki_types::CertificateDer<'static>,
    key_der: rustls::pki_types::PrivateKeyDer<'static>,
    /// SHA-256 digest of `cert_der`'s bytes.
    pub fingerprint: [u8; 32],
}

impl SelfSignedIdentity {
    /// # Errors
    /// Returns an error string if certificate generation fails.
    pub fn generate() -> Result<Self, String> {
        let cert = rcgen::generate_simple_self_signed(vec!["aevor-node".to_string()])
            .map_err(|e| format!("certificate generation failed: {e}"))?;
        let cert_der = rustls::pki_types::CertificateDer::from(cert.cert.der().to_vec());
        let key_der = rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der())
            .map_err(|e| format!("private key encoding failed: {e}"))?;
        let fingerprint = sha256_fingerprint(cert_der.as_ref());
        Ok(Self { cert_der, key_der, fingerprint })
    }

    /// # Errors
    /// Returns an error string if `rustls` rejects the certificate/key pair.
    pub fn server_config(&self) -> Result<Arc<rustls::ServerConfig>, String> {
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![self.cert_der.clone()], self.key_der.clone_key())
            .map_err(|e| format!("invalid certificate/key pair: {e}"))?;
        Ok(Arc::new(config))
    }
}

fn sha256_fingerprint(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}
```

### 6.9 — `node/src/lib.rs` — ADD module registration

Find:
```rust
pub mod server;
```
Replace with:
```rust
pub mod server;
pub mod tls;
```

### 6.10 — `node/src/server/mod.rs` — ADD `bind_tls_with_timeout` + `handle_tls_connection`

Insert immediately after `handle_connection`'s closing `}` (from 6.4):

```rust

    /// Real, opt-in TLS (§17.163) — bind a server that terminates TLS on
    /// every accepted connection using `identity`. A genuinely separate
    /// accept loop from [`Self::bind_with_timeout`] — the existing
    /// plaintext path is completely unaffected by this addition.
    ///
    /// # Errors
    /// Returns an I/O error if the listener cannot bind, or if `identity`
    /// cannot produce a valid `rustls::ServerConfig`.
    pub fn bind_tls_with_timeout(
        engine: Arc<Mutex<NodeEngine>>,
        addr: SocketAddr,
        connection_timeout: std::time::Duration,
        identity: &crate::tls::SelfSignedIdentity,
    ) -> std::io::Result<RunningServer> {
        let tls_config = identity
            .server_config()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        let listener = TcpListener::bind(addr)?;
        let local_addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let should_stop = Arc::new(AtomicBool::new(false));
        let should_stop_thread = should_stop.clone();
        let active_connections = Arc::new(AtomicUsize::new(0));
        let thread = std::thread::spawn(move || {
            loop {
                if should_stop_thread.load(Ordering::SeqCst) {
                    return;
                }
                match listener.accept() {
                    Ok((tcp_stream, _peer)) => {
                        if active_connections.load(Ordering::SeqCst) >= MAX_CONCURRENT_CONNECTIONS {
                            continue;
                        }
                        let _ = tcp_stream.set_nonblocking(false);
                        let _ = tcp_stream.set_read_timeout(Some(connection_timeout));
                        let _ = tcp_stream.set_write_timeout(Some(connection_timeout));
                        active_connections.fetch_add(1, Ordering::SeqCst);
                        let engine = engine.clone();
                        let active = active_connections.clone();
                        let tls_config = tls_config.clone();
                        std::thread::spawn(move || {
                            Self::handle_tls_connection(tcp_stream, &engine, &tls_config);
                            active.fetch_sub(1, Ordering::SeqCst);
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(20));
                    }
                    Err(_) => {}
                }
            }
        });

        Ok(RunningServer { addr: local_addr, should_stop, thread: Some(thread) })
    }

    fn handle_tls_connection(
        tcp_stream: std::net::TcpStream,
        engine: &Arc<Mutex<NodeEngine>>,
        tls_config: &Arc<rustls::ServerConfig>,
    ) {
        let Ok(conn) = rustls::ServerConnection::new(tls_config.clone()) else { return };
        let mut tls_stream = rustls::StreamOwned::new(conn, tcp_stream);
        let Ok(request_bytes) = read_frame(&mut tls_stream) else { return };
        let Ok(request) = bincode::deserialize::<NodeRequest>(&request_bytes) else {
            return;
        };
        let response = {
            let mut engine = engine.lock().unwrap_or_else(PoisonError::into_inner);
            Self::process(&mut engine, request)
        };
        if let Ok(response_bytes) = bincode::serialize(&response) {
            let _ = write_frame(&mut tls_stream, &response_bytes);
        }
    }
```

### 6.11 — Compile checkpoint

```bash
cargo build -p node --lib --tests
```
Should compile clean (server side only — client side comes in Part 7, so tests using `connect_tls` won't exist yet). Confirm with:
```bash
cargo test -p node --lib
```
All pre-Part-6 tests still green.

---

# Part 7 of N
## TLS Client Side (§17.163 completion) + Tests

### 7.1 — CREATE `aevor-client/src/tls/mod.rs` (new file)

```rust
//! Real, opt-in TLS for connecting to a node (§17.163).
//!
//! Lives here, not in `node`: `node` depends on `aevor-cli`, so `aevor-cli`
//! cannot depend on `node` in return. The client-side pieces belong
//! wherever `TcpNodeConnection` itself lives, which is here.
//!
//! # The trust model
//! Fingerprint pinning — the same trust-on-first-use model SSH's
//! `known_hosts` uses. Not a CA. A client with no prior fingerprint cannot
//! detect a first-connection man-in-the-middle.

use std::sync::Arc;

fn sha256_fingerprint(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

#[derive(Debug)]
struct PinnedCertVerifier {
    expected_fingerprint: [u8; 32],
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl PinnedCertVerifier {
    fn new(expected_fingerprint: [u8; 32]) -> Self {
        Self { expected_fingerprint, provider: rustls::crypto::ring::default_provider().into() }
    }
}

impl rustls::client::danger::ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let actual = sha256_fingerprint(end_entity.as_ref());
        if actual == self.expected_fingerprint {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "server certificate does not match the pinned fingerprint".to_string(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// # Errors
/// Currently always succeeds; `Result` allows future validation.
pub fn pinned_client_config(expected_fingerprint: [u8; 32]) -> Result<Arc<rustls::ClientConfig>, String> {
    let config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedCertVerifier::new(expected_fingerprint)))
        .with_no_client_auth();
    Ok(Arc::new(config))
}
```

### 7.2 — `aevor-client/src/lib.rs` — ADD module registration

Find:
```rust
pub mod transport;
```
Replace with:
```rust
pub mod transport;
pub mod tls;
```

### 7.3 — `aevor-client/src/transport/mod.rs` — EDIT imports

Find:
```rust
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
```
Replace with:
```rust
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
```

### 7.4 — Same file — EDIT `TcpNodeConnection` struct + `connect`/`round_trip`

Find:
```rust
pub struct TcpNodeConnection {
    addr: SocketAddr,
}

impl TcpNodeConnection {
    #[must_use]
    pub fn connect(addr: SocketAddr) -> Self {
        Self { addr }
    }

    fn round_trip(&self, request: &NodeRequest) -> ClientResult<NodeResponse> {
        let bytes = bincode::serialize(request)
            .map_err(|e| ClientError::InvalidResponse { reason: e.to_string() })?;
        let mut stream = TcpStream::connect(self.addr)
            .map_err(|e| ClientError::InvalidResponse { reason: e.to_string() })?;
        write_frame(&mut stream, &bytes)
            .map_err(|e| ClientError::InvalidResponse { reason: e.to_string() })?;
        let response_bytes = read_frame(&mut stream)
            .map_err(|e| ClientError::InvalidResponse { reason: e.to_string() })?;
        bincode::deserialize(&response_bytes)
```

Replace with:
```rust
pub struct TcpNodeConnection {
    addr: SocketAddr,
    /// Real, opt-in TLS (§17.163) — `None` (via [`Self::connect`]) means
    /// plaintext. `Some` (via [`Self::connect_tls`]) means every request is
    /// encrypted with the server's certificate verified against a pinned
    /// fingerprint.
    tls_config: Option<Arc<rustls::ClientConfig>>,
}

impl TcpNodeConnection {
    #[must_use]
    pub fn connect(addr: SocketAddr) -> Self {
        Self { addr, tls_config: None }
    }

    /// Like [`Self::connect`], but every request is sent over real TLS
    /// (§17.163), verified against `tls_config`'s pinned fingerprint.
    #[must_use]
    pub fn connect_tls(addr: SocketAddr, tls_config: Arc<rustls::ClientConfig>) -> Self {
        Self { addr, tls_config: Some(tls_config) }
    }

    fn round_trip(&self, request: &NodeRequest) -> ClientResult<NodeResponse> {
        let bytes = bincode::serialize(request)
            .map_err(|e| ClientError::InvalidResponse { reason: e.to_string() })?;
        let response_bytes = match &self.tls_config {
            None => {
                let mut stream = TcpStream::connect(self.addr)
                    .map_err(|e| ClientError::InvalidResponse { reason: e.to_string() })?;
                write_frame(&mut stream, &bytes)
                    .map_err(|e| ClientError::InvalidResponse { reason: e.to_string() })?;
                read_frame(&mut stream).map_err(|e| ClientError::InvalidResponse { reason: e.to_string() })?
            }
            Some(tls_config) => {
                let tcp_stream = TcpStream::connect(self.addr)
                    .map_err(|e| ClientError::InvalidResponse { reason: e.to_string() })?;
                let server_name = rustls::pki_types::ServerName::IpAddress(self.addr.ip().into());
                let conn = rustls::ClientConnection::new(tls_config.clone(), server_name)
                    .map_err(|e| ClientError::InvalidResponse { reason: format!("TLS handshake setup failed: {e}") })?;
                let mut tls_stream = rustls::StreamOwned::new(conn, tcp_stream);
                write_frame(&mut tls_stream, &bytes)
                    .map_err(|e| ClientError::InvalidResponse { reason: e.to_string() })?;
                read_frame(&mut tls_stream).map_err(|e| ClientError::InvalidResponse { reason: e.to_string() })?
            }
        };
        bincode::deserialize(&response_bytes)
```

(Leave the rest of `round_trip` — the closing `.map_err(...)` and function close — unchanged.)

### 7.5 — Compile checkpoint

```bash
cargo build -p aevor-client --lib
cargo build -p node --lib --tests
```
Both should be clean now.

### 7.6 — `node/src/server/mod.rs` — ADD the 3 real TLS tests

Insert at the end of the test module (after the concurrency test from 6.7):

```rust

    // ===== §17.163 — real, opt-in TLS =====

    #[test]
    fn a_request_over_real_tls_with_the_correct_pinned_fingerprint_succeeds() {
        let identity = crate::tls::SelfSignedIdentity::generate().unwrap();
        let engine = NodeEngine::open(
            std::env::temp_dir().join(format!("aevor-tls-correct-{}", std::process::id())),
            Address::from_bytes([1u8; 32]),
            PrivacyLevel::Public,
            SecurityLevel::Minimal,
        )
        .unwrap();
        let engine = Arc::new(Mutex::new(engine));
        let server = NodeServer::bind_tls_with_timeout(
            engine,
            "127.0.0.1:0".parse().unwrap(),
            std::time::Duration::from_secs(5),
            &identity,
        )
        .unwrap();
        let addr = server.addr();

        let tls_config = aevor_client::tls::pinned_client_config(identity.fingerprint).unwrap();
        let conn = aevor_client::transport::TcpNodeConnection::connect_tls(addr, tls_config);
        let result = conn.validator_status(Address::from_bytes([9u8; 32]));
        assert!(result.is_ok(), "a real TLS handshake with the correct pinned fingerprint must succeed: {result:?}");
        server.shutdown();
    }

    #[test]
    fn a_request_over_tls_with_the_wrong_pinned_fingerprint_is_rejected() {
        let identity = crate::tls::SelfSignedIdentity::generate().unwrap();
        let engine = NodeEngine::open(
            std::env::temp_dir().join(format!("aevor-tls-wrong-fp-{}", std::process::id())),
            Address::from_bytes([1u8; 32]),
            PrivacyLevel::Public,
            SecurityLevel::Minimal,
        )
        .unwrap();
        let engine = Arc::new(Mutex::new(engine));
        let server = NodeServer::bind_tls_with_timeout(
            engine,
            "127.0.0.1:0".parse().unwrap(),
            std::time::Duration::from_secs(5),
            &identity,
        )
        .unwrap();
        let addr = server.addr();

        let wrong_fingerprint = [0xAAu8; 32];
        let tls_config = aevor_client::tls::pinned_client_config(wrong_fingerprint).unwrap();
        let conn = aevor_client::transport::TcpNodeConnection::connect_tls(addr, tls_config);
        let result = conn.validator_status(Address::from_bytes([9u8; 32]));
        assert!(result.is_err(), "a client pinned to the WRONG fingerprint must have its connection rejected");
        server.shutdown();
    }

    #[test]
    fn two_independently_generated_identities_have_different_fingerprints() {
        let a = crate::tls::SelfSignedIdentity::generate().unwrap();
        let b = crate::tls::SelfSignedIdentity::generate().unwrap();
        assert_ne!(a.fingerprint, b.fingerprint);
    }
```

### 7.7 — Final compile/test checkpoint for Parts 6+7

```bash
cargo build -p node --lib --tests
cargo test -p node --lib
cargo clippy -p node --lib --tests
```
All tests green, clippy should be clean (or show only pre-existing warnings if you haven't done 5.14 yet).

---

**End of this message — Parts 5, 6, 7 complete.** Remaining: **Part 8 (delegated staking — the largest remaining section)** and **Part 9 (slashing-as-transaction)**.

Say **continue** for Parts 8 and 9.

Continuing with Parts 8 and 9 — the final two sections.

---

# Part 8 of N
## Delegated Staking (§17.164) — Full Schema Extension

### 8.1 — `node/src/engine/mod.rs` — EDIT `StateDelta` struct (second extension)

Find (this is what Part 2 left you with):
```rust
pub struct StateDelta {
    pub objects: Vec<(ObjectId, Vec<u8>)>,
    pub balances: Vec<(Address, u128)>,
    pub stakes: Vec<(Address, u128)>,
}
```

Replace with:
```rust
pub struct StateDelta {
    pub objects: Vec<(ObjectId, Vec<u8>)>,
    pub balances: Vec<(Address, u128)>,
    pub stakes: Vec<(Address, u128)>,
    /// Changed delegator -> the validator they now delegate to (§17.164).
    /// Same shape and reasoning as `stakes`. Committed via
    /// `ExecutionAttestation::delegation_commitment`.
    pub delegations: Vec<(Address, Address)>,
}
```

### 8.2 — Same file — ADD `delegation_commitment` method

Find the `impl StateDelta { ... }` block (containing `balance_commitment` and `stake_commitment` from Part 2). Insert a new method before the block's closing `}`:

```rust
    /// BLAKE3 commitment over delegation changes (canonical delegator
    /// order) — the same property `balance_commitment`/`stake_commitment`
    /// provide, applied to delegation (§17.164).
    #[must_use]
    pub fn delegation_commitment(delegations: &[(Address, Address)]) -> [u8; 32] {
        let mut h = Blake3Hasher::new();
        for (delegator, validator) in delegations {
            h.update(&delegator.0);
            h.update(&validator.0);
        }
        h.finalize().0 .0
    }
```

### 8.3 — Same file — EDIT `ExecutionAttestation` struct (add `delegation_commitment` field)

Find:
```rust
    #[serde(default)]
    pub stake_commitment: [u8; 32],
    /// TEE seal over the canonical body (64 bytes) — the simulation signature,
```

Replace with:
```rust
    #[serde(default)]
    pub stake_commitment: [u8; 32],
    /// BLAKE3 commitment over delegation changes (§17.164).
    /// `#[serde(default)]` so an attestation sealed before this field
    /// existed still deserializes.
    #[serde(default)]
    pub delegation_commitment: [u8; 32],
    /// TEE seal over the canonical body (64 bytes) — the simulation signature,
```

### 8.4 — Same file — EDIT `PROTOCOL_RULES_VERSION` (second bump)

Find:
```rust
pub const PROTOCOL_RULES_VERSION: u32 = 2; // bumped by §17.159: stake_commitment now part of the signed body
```
Replace with:
```rust
pub const PROTOCOL_RULES_VERSION: u32 = 3; // bumped by §17.164: delegation_commitment now part of the signed body
```

### 8.5 — Same file — EDIT `body()` (add `delc` parameter)

Find (this is the version from Part 2, Section 2.5):
```rust
    fn body(
        producer: &aevor_core::primitives::ValidatorId,
        prior: &[u8; 32],
        new: &[u8; 32],
        txc: &[u8; 32],
        balc: &[u8; 32],
        stkc: &[u8; 32],
        flow: &[u8; 32],
    ) -> Vec<u8> {
        let mut b = Vec::with_capacity(228);
        b.extend_from_slice(&producer.0);
        b.extend_from_slice(prior);
        b.extend_from_slice(new);
        b.extend_from_slice(txc);
        b.extend_from_slice(balc);
        b.extend_from_slice(stkc);
        b.extend_from_slice(flow);
        b.extend_from_slice(&PROTOCOL_RULES_VERSION.to_le_bytes());
        b
    }
```

Replace with:
```rust
    #[allow(clippy::too_many_arguments)]
    fn body(
        producer: &aevor_core::primitives::ValidatorId,
        prior: &[u8; 32],
        new: &[u8; 32],
        txc: &[u8; 32],
        balc: &[u8; 32],
        stkc: &[u8; 32],
        delc: &[u8; 32],
        flow: &[u8; 32],
    ) -> Vec<u8> {
        let mut b = Vec::with_capacity(260);
        b.extend_from_slice(&producer.0);
        b.extend_from_slice(prior);
        b.extend_from_slice(new);
        b.extend_from_slice(txc);
        b.extend_from_slice(balc);
        b.extend_from_slice(stkc);
        b.extend_from_slice(delc);
        b.extend_from_slice(flow);
        b.extend_from_slice(&PROTOCOL_RULES_VERSION.to_le_bytes());
        b
    }
```

### 8.6 — Same file — EDIT `seal()`

Find (the version from Part 2, Section 2.6):
```rust
    #[must_use]
    pub fn seal(
        producer: aevor_core::primitives::ValidatorId,
        prior_root: [u8; 32],
        new_root: [u8; 32],
        tx_commitment: [u8; 32],
        balance_commitment: [u8; 32],
        stake_commitment: [u8; 32],
        flow_commitment: [u8; 32],
    ) -> Self {
        let body = Self::body(&producer, &prior_root, &new_root, &tx_commitment, &balance_commitment, &stake_commitment, &flow_commitment);
        let signature = aevor_crypto::attestation::sim_sign(&body).to_vec();
        let tee_evidence = aevor_tee::evidence::produce(&body).ok().flatten();
        Self {
            producer,
            prior_root,
            new_root,
            tx_commitment,
            balance_commitment,
            stake_commitment,
            signature,
            tee_evidence,
            flow_commitment,
        }
    }
```

Replace with:
```rust
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn seal(
        producer: aevor_core::primitives::ValidatorId,
        prior_root: [u8; 32],
        new_root: [u8; 32],
        tx_commitment: [u8; 32],
        balance_commitment: [u8; 32],
        stake_commitment: [u8; 32],
        delegation_commitment: [u8; 32],
        flow_commitment: [u8; 32],
    ) -> Self {
        let body = Self::body(&producer, &prior_root, &new_root, &tx_commitment, &balance_commitment, &stake_commitment, &delegation_commitment, &flow_commitment);
        let signature = aevor_crypto::attestation::sim_sign(&body).to_vec();
        let tee_evidence = aevor_tee::evidence::produce(&body).ok().flatten();
        Self {
            producer,
            prior_root,
            new_root,
            tx_commitment,
            balance_commitment,
            stake_commitment,
            delegation_commitment,
            signature,
            tee_evidence,
            flow_commitment,
        }
    }
```

### 8.7 — Same file — EDIT `verify()` AND `check_measurement()` — both `Self::body(...)` calls

For BOTH remaining call sites (find via `grep -n "Self::body(" node/src/engine/mod.rs` — should show 3 total: `seal()` already fixed, plus 2 more), each currently looks like:
```rust
        let body = Self::body(
            &self.producer,
            &self.prior_root,
            &self.new_root,
            &self.tx_commitment,
            &self.balance_commitment,
            &self.stake_commitment,
            &self.flow_commitment,
        );
```
Replace EACH occurrence with:
```rust
        let body = Self::body(
            &self.producer,
            &self.prior_root,
            &self.new_root,
            &self.tx_commitment,
            &self.balance_commitment,
            &self.stake_commitment,
            &self.delegation_commitment,
            &self.flow_commitment,
        );
```

---

### 8.8 — Same file — EDIT `StakingTxResult` enum

Find (from Part 2, Section 2.9):
```rust
#[derive(Debug)]
enum StakingTxResult {
    Accepted { addr: Address, resulting_stake: u128 },
    BadSignature,
    Rejected,
}
```

Replace with:
```rust
#[derive(Debug)]
enum StakingTxResult {
    Accepted {
        addr: Address,
        resulting_stake: u128,
        /// The validator this stake now delegates to (§17.164), or `None`
        /// for a plain self-stake.
        delegated_to: Option<Address>,
    },
    BadSignature,
    Rejected,
}
```

### 8.9 — Same file — ADD `delegations` field to `NodeEngine` struct

Find:
```rust
    stake_request_nonces: std::collections::HashMap<Address, u64>,
```
(from Part 4, Section 4.7). Insert immediately after:
```rust
    /// Delegator -> the validator they currently delegate their stake to
    /// (§17.164). The delegator's own funds remain locked in `stakes`
    /// exactly as self-staking already locks them; this map only records
    /// *whose weight* that stake counts toward.
    delegations: std::collections::HashMap<Address, Address>,
```

### 8.10 — Same file — EDIT constructor default

Find:
```rust
            stake_request_nonces: std::collections::HashMap::new(),
```
Insert immediately after:
```rust
            delegations: std::collections::HashMap::new(),
```

### 8.11 — Same file — EDIT `register_validator` and ADD `delegate_stake`/`total_backing`/`delegation_of`

Find your `register_validator` function (should be unchanged from Part 2, Section 2.10's note). Immediately after its closing `}`, insert:

```rust

    /// Stake `amount` of `delegator`'s balance, and record that this
    /// stake's weight now backs `validator` rather than `delegator`
    /// themself (§17.164). Locks funds exactly [`Self::stake`] already
    /// does. Deliberately does **not** promote `validator`'s own role/
    /// status — only [`Self::register_validator`] does that.
    ///
    /// # Errors
    /// Same as [`Self::stake`].
    pub fn delegate_stake(&mut self, delegator: Address, amount: Amount, validator: Address) -> NodeResult<()> {
        self.stake(delegator, amount)?;
        self.delegations.insert(delegator, validator);
        Ok(())
    }

    /// The real total weight backing `validator`: their own stake plus
    /// every address currently delegating to them (§17.164).
    #[must_use]
    pub fn total_backing(&self, validator: Address) -> Amount {
        let own = self.stake_of(validator).0;
        let delegated: u128 = self
            .delegations
            .iter()
            .filter(|(_, v)| **v == validator)
            .map(|(delegator, _)| self.stake_of(*delegator).0)
            .sum();
        Amount(own.saturating_add(delegated))
    }

    /// Who `delegator` currently delegates to, if anyone (§17.164).
    #[must_use]
    pub fn delegation_of(&self, delegator: Address) -> Option<Address> {
        self.delegations.get(&delegator).copied()
    }
```

### 8.12 — Same file — REPLACE `apply_staking_transactions()` Stake/Unstake arm

Find the entire body of `apply_staking_transactions` (from Part 2, Section 2.10). Replace the whole function with (this version adds delegation dispatch AND is the pre-slashing version — Part 9 extends it once more):

```rust
    fn apply_staking_transactions(
        &mut self,
        txs: Vec<SignedTransaction>,
    ) -> (Vec<SignedTransaction>, Vec<(Hash256, StakingTxResult)>) {
        let mut passthrough = Vec::with_capacity(txs.len());
        let mut staking_results = Vec::new();
        for tx in txs {
            match tx.transaction.tx_type {
                aevor_core::transaction::TransactionType::Stake
                | aevor_core::transaction::TransactionType::Unstake => {
                    let hash = tx.transaction.hash;
                    if !verify_transaction(&tx) {
                        staking_results.push((hash, StakingTxResult::BadSignature));
                        continue;
                    }
                    let sender = tx.transaction.sender;
                    let amount = tx.transaction.value;
                    // §17.164: a Stake transaction's payload selects
                    // self-stake (empty) versus delegation (exactly 32
                    // bytes — the validator to delegate to). Any other
                    // length is malformed, rejected the same way a bad
                    // signature is.
                    let delegate_target: Option<Result<Address, ()>> = match tx.transaction.tx_type {
                        aevor_core::transaction::TransactionType::Stake if !tx.transaction.payload.is_empty() => {
                            Some(
                                <[u8; 32]>::try_from(tx.transaction.payload.as_slice())
                                    .map(Address::from_bytes)
                                    .map_err(|_| ()),
                            )
                        }
                        _ => None,
                    };
                    let (result, delegated_to) = match (tx.transaction.tx_type, delegate_target) {
                        (aevor_core::transaction::TransactionType::Stake, Some(Err(()))) => {
                            staking_results.push((hash, StakingTxResult::Rejected));
                            continue;
                        }
                        (aevor_core::transaction::TransactionType::Stake, Some(Ok(validator))) => {
                            (self.delegate_stake(sender, amount, validator), Some(validator))
                        }
                        (aevor_core::transaction::TransactionType::Stake, None) => {
                            (self.register_validator(sender, amount), None)
                        }
                        (aevor_core::transaction::TransactionType::Unstake, _) => {
                            (self.unstake(sender, amount, self.unbonding_period_blocks()), None)
                        }
                        _ => unreachable!("outer match already narrowed to Stake | Unstake"),
                    };
                    match result {
                        Ok(()) => staking_results.push((
                            hash,
                            StakingTxResult::Accepted { addr: sender, resulting_stake: self.stake_of(sender).0, delegated_to },
                        )),
                        Err(_) => staking_results.push((hash, StakingTxResult::Rejected)),
                    }
                }
                _ => passthrough.push(tx),
            }
        }
        (passthrough, staking_results)
    }
```

### 8.13 — Same file — EDIT `produce_attested_batch()` — add delegations collection + wiring

Find (from Part 2, Section 2.11):
```rust
        let stakes: Vec<(Address, u128)> = staking_results
            .iter()
            .filter_map(|(_, result)| match result {
                StakingTxResult::Accepted { addr, resulting_stake } => Some((*addr, *resulting_stake)),
                StakingTxResult::BadSignature | StakingTxResult::Rejected => None,
            })
            .collect();
        let staking_tx_hashes: Vec<Hash256> = staking_results.iter().map(|(h, _)| *h).collect();
```

Replace with:
```rust
        let stakes: Vec<(Address, u128)> = staking_results
            .iter()
            .filter_map(|(_, result)| match result {
                StakingTxResult::Accepted { addr, resulting_stake, .. } => Some((*addr, *resulting_stake)),
                StakingTxResult::BadSignature | StakingTxResult::Rejected => None,
            })
            .collect();
        let delegations: Vec<(Address, Address)> = staking_results
            .iter()
            .filter_map(|(_, result)| match result {
                StakingTxResult::Accepted { addr, delegated_to: Some(validator), .. } => Some((*addr, *validator)),
                _ => None,
            })
            .collect();
        let staking_tx_hashes: Vec<Hash256> = staking_results.iter().map(|(h, _)| *h).collect();
```

Find:
```rust
        let balance_commitment = StateDelta::balance_commitment(&balances);
        let stake_commitment = StateDelta::stake_commitment(&stakes);

        let flow_commitment = aevor_dag::execution_dag::ExecutionDag::new().commitment().0;

        let attestation = ExecutionAttestation::seal(
            self.validator_id,
            prior_root.0 .0,
            state_root.0 .0,
            tx_commitment.0,
            balance_commitment,
            stake_commitment,
            flow_commitment,
        );
```

Replace with:
```rust
        let balance_commitment = StateDelta::balance_commitment(&balances);
        let stake_commitment = StateDelta::stake_commitment(&stakes);
        let delegation_commitment = StateDelta::delegation_commitment(&delegations);

        let flow_commitment = aevor_dag::execution_dag::ExecutionDag::new().commitment().0;

        let attestation = ExecutionAttestation::seal(
            self.validator_id,
            prior_root.0 .0,
            state_root.0 .0,
            tx_commitment.0,
            balance_commitment,
            stake_commitment,
            delegation_commitment,
            flow_commitment,
        );
```

Find:
```rust
        Ok((outcome, attestation, StateDelta { objects, balances, stakes }))
```
Replace with:
```rust
        Ok((outcome, attestation, StateDelta { objects, balances, stakes, delegations }))
```

### 8.14 — Fix all 7 `seal()` call sites AGAIN (third time — now needing 8 args)

Same 7 locations as Part 2, Section 2.12, but now each needs an EIGHTH argument inserted between the stake-commitment position and the flow-commitment position. If you're going site by site from Part 2's already-7-argument versions, insert one more `[XXu8;32]`-style value right before the last argument at each site:

- **Site A** (`fn seal(flow...)` test helper): insert `[48u8; 32]` between `[45u8; 32]` and `flow`.
- **Site B** (struct literal): insert `delegation_commitment: [0u8; 32],` right after `stake_commitment: [0u8; 32],`.
- **Site C** (compact call, 7×`[0u8;32]`): make it 8×`[0u8;32]` total.
- **Site D** (`verified_slashing_evidence_tests::attestation`): insert `[48u8; 32]` between `[45u8; 32]` and `[50u8; 32]`.
- **Site E** (`server::tests::attestation`): same as D.
- **Site F** (`transport::tests::sample_lane`): insert an extra `[4u8; 32]` before `[5u8; 32]`.
- **Site G** (`network::tests::lane_wire_round_trip`): insert an extra `[5u8; 32]` before `[6u8; 32]`.

### 8.15 — `node/src/engine/mod.rs` — EDIT `apply_owned_delta` (add `delegations` param)

Find (from Part 3, Section 3.1):
```rust
    fn apply_owned_delta(
        &mut self,
        objects: &[(ObjectId, Vec<u8>)],
        balances: &[(Address, u128)],
        stakes: &[(Address, u128)],
    ) -> usize {
        let mut stored = 0usize;
        for (object_id, data) in objects {
            if self.sharding.owns_object(object_id) {
                self.state
                    .insert(&Self::state_key(object_id), StorageValue::from_bytes(data.clone()));
                stored += 1;
            }
        }
        for (account, new_balance) in balances {
            if self.sharding.owns_account(account) {
                self.balances.insert(*account, Amount::from_nano(*new_balance));
            }
        }
        for (account, new_stake) in stakes {
            if self.sharding.owns_account(account) {
                if *new_stake == 0 {
                    self.stakes.remove(account);
                } else {
                    self.stakes.insert(*account, Amount::from_nano(*new_stake));
                }
            }
        }
        stored
    }
```

Replace with:
```rust
    fn apply_owned_delta(
        &mut self,
        objects: &[(ObjectId, Vec<u8>)],
        balances: &[(Address, u128)],
        stakes: &[(Address, u128)],
        delegations: &[(Address, Address)],
    ) -> usize {
        let mut stored = 0usize;
        for (object_id, data) in objects {
            if self.sharding.owns_object(object_id) {
                self.state
                    .insert(&Self::state_key(object_id), StorageValue::from_bytes(data.clone()));
                stored += 1;
            }
        }
        for (account, new_balance) in balances {
            if self.sharding.owns_account(account) {
                self.balances.insert(*account, Amount::from_nano(*new_balance));
            }
        }
        for (account, new_stake) in stakes {
            if self.sharding.owns_account(account) {
                if *new_stake == 0 {
                    self.stakes.remove(account);
                } else {
                    self.stakes.insert(*account, Amount::from_nano(*new_stake));
                }
            }
        }
        for (delegator, validator) in delegations {
            if self.sharding.owns_account(delegator) {
                self.delegations.insert(*delegator, *validator);
            }
        }
        stored
    }
```

### 8.16 — EDIT `apply_attested_batch()` — add delegation commitment check + application

Find (from Part 3, Section 3.2):
```rust
        if StateDelta::stake_commitment(&delta.stakes) != attestation.stake_commitment {
            return Err(NodeError::SubsystemCrash {
                subsystem: "attestation".to_string(),
                reason: "stake delta does not match attested stake commitment".to_string(),
            });
        }
```
Insert immediately after:
```rust
        if StateDelta::delegation_commitment(&delta.delegations) != attestation.delegation_commitment {
            return Err(NodeError::SubsystemCrash {
                subsystem: "attestation".to_string(),
                reason: "delegation delta does not match attested delegation commitment".to_string(),
            });
        }
```

Find (from Part 3, Section 3.3):
```rust
        for (account, new_stake) in &delta.stakes {
            if *new_stake == 0 {
                self.stakes.remove(account);
            } else {
                self.stakes.insert(*account, Amount::from_nano(*new_stake));
            }
        }
        Ok(())
    }
```
Replace with:
```rust
        for (account, new_stake) in &delta.stakes {
            if *new_stake == 0 {
                self.stakes.remove(account);
            } else {
                self.stakes.insert(*account, Amount::from_nano(*new_stake));
            }
        }
        for (delegator, validator) in &delta.delegations {
            self.delegations.insert(*delegator, *validator);
        }
        Ok(())
    }
```

### 8.17 — EDIT `apply_lane_round()` — cross-lane delegation conflict + commitment check + call site

Find (from Part 3, Section 3.4, the stake_touched block):
```rust
        let mut stake_touched: std::collections::HashSet<Address> = std::collections::HashSet::new();
        for lane in &lanes {
            for (account, _) in &lane.delta.stakes {
                if !stake_touched.insert(*account) {
                    return Err(NodeError::SubsystemCrash {
                        subsystem: "macro_dag".to_string(),
                        reason: format!(
                            "account's stake settled by two lanes (cross-lane stake conflict) at lane {}",
                            lane.lane_id
                        ),
                    });
                }
            }
        }

```
Insert immediately after:
```rust
        let mut delegation_touched: std::collections::HashSet<Address> = std::collections::HashSet::new();
        for lane in &lanes {
            for (delegator, _) in &lane.delta.delegations {
                if !delegation_touched.insert(*delegator) {
                    return Err(NodeError::SubsystemCrash {
                        subsystem: "macro_dag".to_string(),
                        reason: format!(
                            "account's delegation settled by two lanes (cross-lane delegation conflict) at lane {}",
                            lane.lane_id
                        ),
                    });
                }
            }
        }

```

Find (from Part 3, Section 3.5):
```rust
            if StateDelta::stake_commitment(&lane.delta.stakes) != lane.attestation.stake_commitment {
                return Err(NodeError::SubsystemCrash {
                    subsystem: "macro_dag".to_string(),
                    reason: format!(
                        "lane {} stake delta does not match its stake commitment",
                        lane.lane_id
                    ),
                });
            }
            objects_applied += self.apply_owned_delta(&lane.delta.objects, &lane.delta.balances, &lane.delta.stakes);
            ordered_lanes.push(lane.lane_id);
```
Replace with:
```rust
            if StateDelta::stake_commitment(&lane.delta.stakes) != lane.attestation.stake_commitment {
                return Err(NodeError::SubsystemCrash {
                    subsystem: "macro_dag".to_string(),
                    reason: format!(
                        "lane {} stake delta does not match its stake commitment",
                        lane.lane_id
                    ),
                });
            }
            if StateDelta::delegation_commitment(&lane.delta.delegations) != lane.attestation.delegation_commitment {
                return Err(NodeError::SubsystemCrash {
                    subsystem: "macro_dag".to_string(),
                    reason: format!(
                        "lane {} delegation delta does not match its delegation commitment",
                        lane.lane_id
                    ),
                });
            }
            objects_applied += self.apply_owned_delta(&lane.delta.objects, &lane.delta.balances, &lane.delta.stakes, &lane.delta.delegations);
            ordered_lanes.push(lane.lane_id);
```

### 8.18 — EDIT `apply_foreign_lanes()` — seed set, checks, call site

Find (from Part 3, Section 3.6):
```rust
        let mut stake_accounts: std::collections::HashSet<Address> =
            own.delta.stakes.iter().map(|(a, _)| *a).collect();
        let mut tx_sets: std::collections::HashSet<[u8; 32]> =
            std::iter::once(own.attestation.tx_commitment).collect();
```
Replace with:
```rust
        let mut stake_accounts: std::collections::HashSet<Address> =
            own.delta.stakes.iter().map(|(a, _)| *a).collect();
        let mut delegation_accounts: std::collections::HashSet<Address> =
            own.delta.delegations.iter().map(|(a, _)| *a).collect();
        let mut tx_sets: std::collections::HashSet<[u8; 32]> =
            std::iter::once(own.attestation.tx_commitment).collect();
```

Find (from Part 3, Section 3.7 — this is the fully-edited block, now needing delegation added):
```rust
            if StateDelta::stake_commitment(&lane.delta.stakes) != lane.attestation.stake_commitment {
                return Err(NodeError::SubsystemCrash {
                    subsystem: "macro_dag".to_string(),
                    reason: format!("foreign lane {} stake delta does not match commitment", lane.lane_id),
                });
            }
            for (object_id, _) in &lane.delta.objects {
```
Replace with:
```rust
            if StateDelta::stake_commitment(&lane.delta.stakes) != lane.attestation.stake_commitment {
                return Err(NodeError::SubsystemCrash {
                    subsystem: "macro_dag".to_string(),
                    reason: format!("foreign lane {} stake delta does not match commitment", lane.lane_id),
                });
            }
            if StateDelta::delegation_commitment(&lane.delta.delegations) != lane.attestation.delegation_commitment {
                return Err(NodeError::SubsystemCrash {
                    subsystem: "macro_dag".to_string(),
                    reason: format!("foreign lane {} delegation delta does not match commitment", lane.lane_id),
                });
            }
            for (object_id, _) in &lane.delta.objects {
```

Find (near the bottom of this same loop):
```rust
            for (account, _) in &lane.delta.stakes {
                if !stake_accounts.insert(*account) {
                    return Err(NodeError::SubsystemCrash {
                        subsystem: "macro_dag".to_string(),
                        reason: format!("account's stake settled by two lanes (cross-lane stake conflict) at lane {}", lane.lane_id),
                    });
                }
            }
            objects_applied += self.apply_owned_delta(&lane.delta.objects, &lane.delta.balances, &lane.delta.stakes);
        }
```
Replace with:
```rust
            for (account, _) in &lane.delta.stakes {
                if !stake_accounts.insert(*account) {
                    return Err(NodeError::SubsystemCrash {
                        subsystem: "macro_dag".to_string(),
                        reason: format!("account's stake settled by two lanes (cross-lane stake conflict) at lane {}", lane.lane_id),
                    });
                }
            }
            for (delegator, _) in &lane.delta.delegations {
                if !delegation_accounts.insert(*delegator) {
                    return Err(NodeError::SubsystemCrash {
                        subsystem: "macro_dag".to_string(),
                        reason: format!("account's delegation settled by two lanes (cross-lane delegation conflict) at lane {}", lane.lane_id),
                    });
                }
            }
            objects_applied += self.apply_owned_delta(&lane.delta.objects, &lane.delta.balances, &lane.delta.stakes, &lane.delta.delegations);
        }
```

### 8.19 — ADD `#[allow(clippy::too_many_lines)]` on `apply_foreign_lanes`

Find:
```rust
    pub fn apply_foreign_lanes(
```
Replace with:
```rust
    #[allow(clippy::too_many_lines)]
    pub fn apply_foreign_lanes(
```

### 8.20 — Compile checkpoint

```bash
cargo build -p node --lib --tests
cargo test -p node --lib
```
Should be fully clean, all pre-Part-8 tests still passing (delegation is additive; nothing existing changes behavior).

### 8.21 — ADD delegated staking test module

Insert at the very end of `node/src/engine/mod.rs`:

```rust

#[cfg(test)]
mod delegated_staking_tests {
    use super::*;
    use aevor_crypto::agility::{sign_transaction, Signer};
    use aevor_crypto::signatures::Ed25519KeyPair;

    fn open(tag: &str) -> NodeEngine {
        NodeEngine::open(
            std::env::temp_dir().join(format!("aevor-delegation-{tag}-{}", std::process::id())),
            Address::from_bytes([1u8; 32]),
            PrivacyLevel::Public,
            SecurityLevel::Minimal,
        )
        .unwrap()
    }

    fn delegate_tx(wallet: &Ed25519KeyPair, amount_nano: u128, target: Address, nonce: u64) -> SignedTransaction {
        let mut tx = aevor_core::transaction::Transaction::new_simple(
            wallet.public_key_multi(),
            aevor_core::primitives::Nonce(nonce),
            &[],
            &[],
            target.0.to_vec(),
        );
        tx.tx_type = aevor_core::transaction::TransactionType::Stake;
        tx.value = Amount::from_nano(amount_nano);
        sign_transaction(tx, wallet)
    }

    #[test]
    fn delegate_stake_locks_funds_and_records_the_delegation() {
        let mut node = open("basic");
        let delegator = Address::from_bytes([70u8; 32]);
        let validator = Address::from_bytes([71u8; 32]);
        node.fund(delegator, Amount::from_nano(5_000));
        assert!(node.delegate_stake(delegator, Amount::from_nano(2_000), validator).is_ok());
        assert_eq!(node.stake_of(delegator), Amount::from_nano(2_000));
        assert_eq!(node.balance_of(delegator), Amount::from_nano(3_000));
        assert_eq!(node.delegation_of(delegator), Some(validator));
    }

    #[test]
    fn total_backing_sums_own_stake_and_every_delegation() {
        let mut node = open("total-backing");
        let validator = Address::from_bytes([72u8; 32]);
        let delegator_a = Address::from_bytes([73u8; 32]);
        let delegator_b = Address::from_bytes([74u8; 32]);
        node.fund(validator, Amount::from_nano(1_000));
        node.fund(delegator_a, Amount::from_nano(2_000));
        node.fund(delegator_b, Amount::from_nano(3_000));
        node.register_validator(validator, Amount::from_nano(1_000)).unwrap();
        node.delegate_stake(delegator_a, Amount::from_nano(2_000), validator).unwrap();
        node.delegate_stake(delegator_b, Amount::from_nano(3_000), validator).unwrap();
        assert_eq!(node.total_backing(validator), Amount::from_nano(6_000));
    }

    #[test]
    fn total_backing_with_no_self_stake_is_still_the_sum_of_delegations() {
        let mut node = open("no-self-stake");
        let validator = Address::from_bytes([75u8; 32]);
        let delegator = Address::from_bytes([76u8; 32]);
        node.fund(delegator, Amount::from_nano(1_000));
        node.delegate_stake(delegator, Amount::from_nano(1_000), validator).unwrap();
        assert_eq!(node.total_backing(validator), Amount::from_nano(1_000));
    }

    #[test]
    fn delegating_does_not_promote_the_targets_own_validator_status() {
        let mut node = open("no-unilateral-promotion");
        let self_addr = Address::from_bytes(node.validator_id().0);
        let delegator = Address::from_bytes([77u8; 32]);
        node.fund(delegator, Amount::from_nano(1_000));
        assert_eq!(node.validator_info().role, aevor_core::validator::ValidatorRole::Candidate);
        node.delegate_stake(delegator, Amount::from_nano(1_000), self_addr).unwrap();
        assert_eq!(node.validator_info().role, aevor_core::validator::ValidatorRole::Candidate);
    }

    #[test]
    fn a_stake_transaction_with_a_32_byte_payload_delegates_through_produce_attested_batch() {
        let mut node = open("via-transaction");
        let wallet = Ed25519KeyPair::from_seed([78u8; 32]);
        let delegator = aevor_crypto::agility::derive_address(&wallet.public_key_multi());
        let validator = Address::from_bytes([79u8; 32]);
        node.fund(delegator, Amount::from_nano(1_000));
        let tx = delegate_tx(&wallet, 600, validator, 0);
        node.produce_attested_batch(vec![tx]).unwrap();
        assert_eq!(node.stake_of(delegator), Amount::from_nano(600));
        assert_eq!(node.delegation_of(delegator), Some(validator));
        assert_eq!(node.total_backing(validator), Amount::from_nano(600));
    }

    #[test]
    fn a_malformed_delegation_payload_is_rejected_not_silently_coerced() {
        let mut node = open("malformed-payload");
        let wallet = Ed25519KeyPair::from_seed([80u8; 32]);
        let addr = aevor_crypto::agility::derive_address(&wallet.public_key_multi());
        node.fund(addr, Amount::from_nano(1_000));
        let mut tx = aevor_core::transaction::Transaction::new_simple(
            wallet.public_key_multi(),
            aevor_core::primitives::Nonce(0),
            &[],
            &[],
            vec![1, 2, 3],
        );
        tx.tx_type = aevor_core::transaction::TransactionType::Stake;
        tx.value = Amount::from_nano(500);
        let signed = sign_transaction(tx, &wallet);
        node.produce_attested_batch(vec![signed]).unwrap();
        assert_eq!(node.stake_of(addr), Amount::ZERO);
        assert_eq!(node.delegation_of(addr), None);
    }

    #[test]
    fn a_tampered_delegation_delta_is_rejected_by_the_verifier() {
        let mut node = open("tamper-source");
        let wallet = Ed25519KeyPair::from_seed([81u8; 32]);
        let delegator = aevor_crypto::agility::derive_address(&wallet.public_key_multi());
        let real_validator = Address::from_bytes([82u8; 32]);
        node.fund(delegator, Amount::from_nano(1_000));
        let mut verifier = open("tamper-verifier");
        verifier.fund(delegator, Amount::from_nano(1_000));
        let tx = delegate_tx(&wallet, 400, real_validator, 0);
        let (_, attestation, mut delta) = node.produce_attested_batch(vec![tx]).unwrap();
        let fake_validator = Address::from_bytes([99u8; 32]);
        delta.delegations = vec![(delegator, fake_validator)];
        let result = verifier.apply_attested_batch(&attestation, &delta);
        assert!(result.is_err());
        assert_eq!(verifier.delegation_of(delegator), None);
    }

    #[test]
    fn cross_lane_delegation_conflict_in_the_same_round_is_rejected() {
        let mut node = open("cross-lane-conflict");
        let wallet = Ed25519KeyPair::from_seed([83u8; 32]);
        let delegator = aevor_crypto::agility::derive_address(&wallet.public_key_multi());
        let validator_a = Address::from_bytes([84u8; 32]);
        node.fund(delegator, Amount::from_nano(1_000));

        let own_tx = delegate_tx(&wallet, 100, validator_a, 0);
        let (_, own_attestation, own_delta) = node.produce_attested_batch(vec![own_tx]).unwrap();
        let own_lane = LaneBlock { lane_id: 0, producer: node.validator_id(), attestation: own_attestation, delta: own_delta };

        let mut conflicting = open("cross-lane-foreign");
        conflicting.fund(delegator, Amount::from_nano(1_000));
        let validator_b = Address::from_bytes([85u8; 32]);
        let foreign_tx = delegate_tx(&wallet, 200, validator_b, 1);
        let (_, foreign_attestation, foreign_delta) = conflicting.produce_attested_batch(vec![foreign_tx]).unwrap();
        let foreign_lane = LaneBlock {
            lane_id: 1,
            producer: conflicting.validator_id(),
            attestation: foreign_attestation,
            delta: foreign_delta,
        };

        let mut verifier = open("cross-lane-verifier");
        verifier.fund(delegator, Amount::from_nano(1_000));
        let round_base = verifier.state_root().0 .0;
        let result = verifier.apply_foreign_lanes(round_base, &own_lane, std::slice::from_ref(&foreign_lane));
        assert!(result.is_err());
    }
}
```

### 8.22 — `node/src/network/mod.rs` — ADD delegation convergence test

Insert after the staking convergence test (Part 3, Section 3.9):

```rust

    #[test]
    fn a_delegation_converges_across_real_nodes_the_way_the_direct_rpc_never_could() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);

        let base_port = 42_000 + (std::process::id() % 10_000) as u16;
        let addr_a = SocketAddr::new(lo, base_port);
        let addr_b = SocketAddr::new(lo, base_port + 1);

        let net_a = ValidatorNetwork::bind(addr_a, vec![addr_b]).unwrap();
        let net_b = ValidatorNetwork::bind(addr_b, vec![addr_a]).unwrap();

        let engine_a = std::sync::Arc::new(std::sync::Mutex::new(temp_engine("delegate-conv-a")));
        let engine_b = std::sync::Arc::new(std::sync::Mutex::new(temp_engine("delegate-conv-b")));

        let wallet = aevor_crypto::signatures::Ed25519KeyPair::from_seed([72u8; 32]);
        let delegator_addr = aevor_crypto::agility::derive_address(&wallet.public_key_multi());
        let validator_addr = aevor_core::primitives::Address::from_bytes([200u8; 32]);
        engine_a.lock().unwrap().fund(delegator_addr, aevor_core::primitives::Amount::from_nano(10_000));
        engine_b.lock().unwrap().fund(delegator_addr, aevor_core::primitives::Amount::from_nano(10_000));

        let round_interval = std::time::Duration::from_millis(50);
        let cfg_a = RoundConfig {
            lane_id: 0,
            producer: aevor_core::primitives::Hash256([0xEE; 32]),
            expected_lanes: 2,
            poll: std::time::Duration::from_millis(30),
            max_polls: 20,
        };
        let cfg_b = RoundConfig { lane_id: 1, producer: aevor_core::primitives::Hash256([0xFF; 32]), ..cfg_a };

        let mut delegate_tx = aevor_core::transaction::Transaction::new_simple(
            wallet.public_key_multi(),
            aevor_core::primitives::Nonce(0),
            &[],
            &[],
            validator_addr.0.to_vec(),
        );
        delegate_tx.tx_type = aevor_core::transaction::TransactionType::Stake;
        delegate_tx.value = aevor_core::primitives::Amount::from_nano(3_000);
        let signed = aevor_crypto::agility::sign_transaction(delegate_tx, &wallet);
        assert!(engine_a.lock().unwrap().submit(signed));

        let handle_a = net_a.run_continuous(engine_a.clone(), cfg_a, round_interval);
        let handle_b = net_b.run_continuous(engine_b.clone(), cfg_b, round_interval);

        std::thread::sleep(std::time::Duration::from_millis(1500));

        handle_a.shutdown();
        handle_b.shutdown();

        let delegation_a = engine_a.lock().unwrap().delegation_of(delegator_addr);
        let delegation_b = engine_b.lock().unwrap().delegation_of(delegator_addr);
        assert_eq!(delegation_a, Some(validator_addr));
        assert_eq!(delegation_a, delegation_b);

        let backing_a = engine_a.lock().unwrap().total_backing(validator_addr);
        let backing_b = engine_b.lock().unwrap().total_backing(validator_addr);
        assert_eq!(backing_a, aevor_core::primitives::Amount::from_nano(3_000));
        assert_eq!(backing_a, backing_b);

        let root_a = engine_a.lock().unwrap().state_root();
        let root_b = engine_b.lock().unwrap().state_root();
        assert_eq!(root_a, root_b);
    }
```

### 8.23 — Final Part 8 checkpoint

```bash
cargo build -p node --lib --tests
cargo test -p node --lib
cargo clippy -p node --lib --tests
cargo test -p node --test end_to_end
```
All green, clippy 0.

---

# Part 9 of N
## Slashing-as-Transaction (§17.165)

### 9.1 — `aevor-core/src/transaction/mod.rs` — ADD `Slash` variant

Find:
```rust
    /// Unstake tokens from a validator.
    Unstake,
```
Replace with:
```rust
    /// Unstake tokens from a validator.
    Unstake,
    /// Submit slashing evidence against a validator (§17.165).
    Slash,
```

### 9.2 — Same file — EDIT `Display` impl (compiler will require this)

Find (inside `impl std::fmt::Display for TransactionType`):
```rust
            Self::Stake => write!(f, "Stake"),
            Self::Unstake => write!(f, "Unstake"),
```
Replace with:
```rust
            Self::Stake => write!(f, "Stake"),
            Self::Unstake => write!(f, "Unstake"),
            Self::Slash => write!(f, "Slash"),
```

Run `cargo build -p aevor-core --lib` — fix any OTHER exhaustive match the compiler flags the same way (add `Self::Slash => ...` with an appropriate value/behavior matching the surrounding arms).

### 9.3 — `node/src/engine/mod.rs` — EDIT `apply_staking_transactions` doc comment + ADD `Slash` arm

Find the doc comment section (from Part 3/8 versions) ending with:
```rust
    /// separate mechanism: real, consensus-propagated staking via a normal
    /// transaction. Both are legitimate; they serve different callers with
    /// different trust models.
```
Replace that final paragraph with:
```rust
    /// separate mechanism: real, consensus-propagated staking, delegation,
    /// and (§17.165) slashing, all via normal transactions.
```

Find the closing of the `Stake | Unstake` match arm — specifically:
```rust
                }
                _ => passthrough.push(tx),
            }
        }
        (passthrough, staking_results)
    }
```

Replace with (inserting a new `Slash` arm before the wildcard):
```rust
                }
                aevor_core::transaction::TransactionType::Slash => {
                    // §17.165: real, consensus-propagated slashing. The
                    // transaction's signature proves who is *reporting*
                    // this evidence, not who the offender is. The real
                    // security comes from submit_verified_slashing_evidence
                    // itself, reused here unchanged.
                    let hash = tx.transaction.hash;
                    if !verify_transaction(&tx) {
                        staking_results.push((hash, StakingTxResult::BadSignature));
                        continue;
                    }
                    let Ok(evidence) = bincode::deserialize::<aevor_consensus::slashing::SlashingEvidence>(&tx.transaction.payload)
                    else {
                        staking_results.push((hash, StakingTxResult::Rejected));
                        continue;
                    };
                    match self.submit_verified_slashing_evidence(evidence) {
                        Ok(penalties) => {
                            for penalty in penalties {
                                let offender_addr = Address::from_bytes(penalty.offender.0);
                                staking_results.push((
                                    hash,
                                    StakingTxResult::Accepted {
                                        addr: offender_addr,
                                        resulting_stake: self.stake_of(offender_addr).0,
                                        delegated_to: None,
                                    },
                                ));
                            }
                        }
                        Err(_) => staking_results.push((hash, StakingTxResult::Rejected)),
                    }
                }
                _ => passthrough.push(tx),
            }
        }
        (passthrough, staking_results)
    }
```

**Note**: `aevor_consensus::slashing::SlashingEvidence` must already be `use`d or fully-pathed correctly — confirm your existing `submit_verified_slashing_evidence` function (built in an earlier milestone) already imports this type at the top of `engine/mod.rs`; if so, you can shorten `aevor_consensus::slashing::SlashingEvidence` to just `SlashingEvidence` here to match.

### 9.4 — Compile checkpoint

```bash
cargo build -p node --lib --tests
cargo test -p node --lib
cargo clippy -p node --lib --tests
```
Should be fully clean — the `Slash` variant falling into a real handler now, not passthrough.

### 9.5 — ADD slashing transaction test module

Insert at the very end of `node/src/engine/mod.rs`:

```rust

#[cfg(test)]
mod slashing_transaction_tests {
    use super::*;
    use aevor_crypto::agility::{sign_transaction, Signer};
    use aevor_crypto::signatures::Ed25519KeyPair;

    fn open(tag: &str) -> NodeEngine {
        NodeEngine::open(
            std::env::temp_dir().join(format!("aevor-slash-tx-{tag}-{}", std::process::id())),
            Address::from_bytes([1u8; 32]),
            PrivacyLevel::Public,
            SecurityLevel::Minimal,
        )
        .unwrap()
    }

    fn attestation(producer: Hash256, prior: [u8; 32], new: [u8; 32], tx_commitment: [u8; 32]) -> ExecutionAttestation {
        ExecutionAttestation::seal(producer, prior, new, tx_commitment, [40u8; 32], [45u8; 32], [48u8; 32], [50u8; 32])
    }

    fn slash_tx(reporter: &Ed25519KeyPair, evidence: &SlashingEvidence, nonce: u64) -> SignedTransaction {
        let mut tx = aevor_core::transaction::Transaction::new_simple(
            reporter.public_key_multi(),
            aevor_core::primitives::Nonce(nonce),
            &[],
            &[],
            bincode::serialize(evidence).unwrap(),
        );
        tx.tx_type = aevor_core::transaction::TransactionType::Slash;
        sign_transaction(tx, reporter)
    }

    #[test]
    fn genuine_slash_evidence_via_a_real_transaction_applies_a_real_penalty() {
        let mut node = open("genuine");
        let offender = Hash256([90u8; 32]);
        let offender_addr = Address::from_bytes(offender.0);
        node.fund(offender_addr, Amount::from_nano(10_000));
        node.stake(offender_addr, Amount::from_nano(10_000)).unwrap();

        let att_a = attestation(offender, [1u8; 32], [2u8; 32], [3u8; 32]);
        let att_b = attestation(offender, [1u8; 32], [9u8; 32], [3u8; 32]);
        let evidence = SlashingEvidence {
            offender,
            evidence_type: SlashingEvidenceType::Equivocation,
            evidence_a: bincode::serialize(&att_a).unwrap(),
            evidence_b: Some(bincode::serialize(&att_b).unwrap()),
            timestamp: aevor_core::consensus::ConsensusTimestamp { round: 1, sequence: 0, block_height: 1 },
        };
        let reporter = Ed25519KeyPair::from_seed([91u8; 32]);
        let tx = slash_tx(&reporter, &evidence, 0);
        node.produce_attested_batch(vec![tx]).unwrap();

        assert!(node.stake_of(offender_addr) < Amount::from_nano(10_000));
    }

    #[test]
    fn a_framing_attempt_via_transaction_is_rejected_and_the_victim_is_untouched() {
        let mut node = open("framing");
        let real_producer = Hash256([92u8; 32]);
        let victim = Hash256([93u8; 32]);
        let victim_addr = Address::from_bytes(victim.0);
        node.fund(victim_addr, Amount::from_nano(10_000));
        node.stake(victim_addr, Amount::from_nano(10_000)).unwrap();

        let att_a = attestation(real_producer, [1u8; 32], [2u8; 32], [3u8; 32]);
        let att_b = attestation(real_producer, [1u8; 32], [9u8; 32], [3u8; 32]);
        let evidence = SlashingEvidence {
            offender: victim,
            evidence_type: SlashingEvidenceType::Equivocation,
            evidence_a: bincode::serialize(&att_a).unwrap(),
            evidence_b: Some(bincode::serialize(&att_b).unwrap()),
            timestamp: aevor_core::consensus::ConsensusTimestamp { round: 1, sequence: 0, block_height: 1 },
        };
        let reporter = Ed25519KeyPair::from_seed([94u8; 32]);
        let tx = slash_tx(&reporter, &evidence, 0);
        node.produce_attested_batch(vec![tx]).unwrap();

        assert_eq!(node.stake_of(victim_addr), Amount::from_nano(10_000));
    }

    #[test]
    fn a_malformed_evidence_payload_is_rejected_not_a_panic() {
        let mut node = open("malformed");
        let reporter = Ed25519KeyPair::from_seed([95u8; 32]);
        let mut tx = aevor_core::transaction::Transaction::new_simple(
            reporter.public_key_multi(),
            aevor_core::primitives::Nonce(0),
            &[],
            &[],
            vec![0xDE, 0xAD, 0xBE, 0xEF],
        );
        tx.tx_type = aevor_core::transaction::TransactionType::Slash;
        let signed = sign_transaction(tx, &reporter);
        let result = node.produce_attested_batch(vec![signed]);
        assert!(result.is_ok(), "a malformed evidence payload must be rejected cleanly, not panic: {result:?}");
    }
}
```

### 9.6 — Final full verification

```bash
cargo build -p node --lib --tests
cargo test -p node --lib
cargo clippy -p node --lib --tests
cargo test -p node --test end_to_end
cargo build -p aevor-cli --lib --tests --bins
cargo test -p aevor-cli --lib
cargo build -p aevor-client --lib
```

All should be green, clippy 0 everywhere.

---

**This completes the full reconstruction — Parts 1 through 9, everything built after milestone 93.** Apply in order; each part's compile checkpoint should be genuinely green before moving to the next. If the compiler flags anything I misremembered (a field name, a helper signature), trust the compiler over my reconstruction and adjust to match your actual codebase — the design intent and structure above are accurate even if an exact identifier drifted in memory.

Genuine retrospective, not a rubber stamp. Going through every major decision, naming what I'd stand by, what I'd reconsider, and — importantly — a few real problems this scrutiny surfaced that I hadn't caught before. Then the complete "what's left" list.

## Decisions I'd stand by

**Read-timeout + per-connection threading.** No real alternative design existed — these were objective bugs (unbounded hang, serial processing) with a clear, minimal-risk fix. The `bind()`/`bind_with_timeout()` split preserving every existing call site was the right shape.

**Keeping both staking mechanisms instead of picking one.** They genuinely serve different needs: direct-RPC gives instant local feedback, transaction-based gives real consensus at the cost of waiting for a block. I'd flag the honest cost, though — every future staking semantic (unbonding rules, minimum-stake enforcement) now has to be reasoned about across *two* code paths, not one. That's a real, ongoing maintenance tax, not a one-time cost.

**Fingerprint pinning over a CA for TLS.** Standing up a CA is a bigger operational and centralization commitment than this project needs right now, and mTLS would have been redundant — the application-layer signatures already authenticate the caller. TOFU is the same model SSH uses in production for exactly this reason. I'd make this choice again.

**Reusing the `stakes` delta for slashing** rather than a fourth schema field. This was the more economical choice and it's correct for the *stake effect* — but see the finding below, because it's not the whole story.

## Decisions I'd reconsider

**Delegation via a payload convention on `TransactionType::Stake`, instead of a dedicated `TransactionType::Delegate`.** On reflection, this is weaker than it should be. `tx.tx_type == Stake` doesn't tell you anything about delegation — you have to *also* check payload length, an invisible convention nowhere in the type system. A dedicated variant would have cost one more enum arm and one more exhaustive-match cycle, and would have been meaningfully more self-documenting. The current design works and is tested, but if I'm being honest about "best approach," this one I'd redo differently.

**Thread-per-connection instead of async/tokio.** The rest of this codebase (REST, gRPC, WebSocket) is already tokio-based. The raw TCP layer is synchronous because it predated my involvement, and rewriting it as async would have been a much larger, riskier undertaking than adding threading to what existed. Pragmatic given the constraint, but a green-field design today would likely have been async for consistency. Worth naming, not urgent to fix.

## Real problems this retrospective surfaced — not caught before

**1. Self-delegation double-counts in `total_backing()`.** If a validator delegates to *themselves* (a `Stake` transaction with a 32-byte payload equal to their own address), `delegate_stake` both adds to their own `stakes` entry *and* records a delegation from them to themselves. `total_backing` then computes `own_stake + sum(delegators' stakes)` — and since they appear in their own delegator set, their stake gets counted twice. This is a genuine, untested edge case and a real bug if it can be triggered. It needs either a guard in `delegate_stake` (reject `delegator == validator`) or a fix in `total_backing` (exclude the validator's own address from the delegator sum). I did not test this case anywhere in the guide above — worth adding both the fix and a test for it.

**2. Slashing's stake effect converges; slashing's *history* doesn't.** `submit_verified_slashing_evidence` calls `self.slashing_history.record(...)` on whichever node actually runs it — the producer. A verifying node applying the resulting stake-reduction via the delta will correctly converge on the *new stake number*, but its own `slashing_history` never gets that `SlashingRecord`. Any future logic that checks history for repeat offenses (the `SeverityClassifier`/`GraduatedSlashingPolicy` machinery already in this codebase) would give a different answer on the producer than on a verifier. This is a real, newly-relevant gap — it's inconsistent for the economic consequence to be consensus-propagated while the audit trail behind it isn't.

**3. TLS is built and proven, but not reachable from any real startup path.** I don't believe `bind_tls_with_timeout` is ever called from `NodeOrchestrator::start()`, and there's no CLI flag or config field to enable it. This is the exact same "real primitive, never wired" pattern that recurred throughout this whole session — the cryptographic core is genuinely correct and tested, but nobody running `aevor node start` today actually gets TLS. "TLS is done" would overstate this; "TLS's core is done, wiring it into the operator-facing surface is a separate, remaining step" is accurate.

**4. The CLI's `--network-wide` flag likely breaks on its second use per wallet.** `build_staking_transaction` hardcodes `Nonce(0)` with a TODO acknowledging this. If the engine's transaction pipeline enforces strict per-sender nonce sequencing (which is the normal, expected behavior), a second `--network-wide` call from the same wallet would be rejected as a nonce reuse. This was named honestly in a code comment at the time, but I want to be direct about the practical impact here: as built, this flag is reliable for exactly one use per wallet before it needs real nonce tracking.

**5. REST/gRPC exposure of Stake/Delegate/Slash transactions was assumed, never verified.** The architectural claim ("these ride the existing `Submit` path, so they're already reachable via REST/gRPC for free") is sound reasoning, but I never actually issued a REST or gRPC call carrying one of these transaction types to confirm it works end-to-end through that path specifically.

## What's left — complete, combining the interruption point and everything before it

**From the interruption itself:**
- The slashing test module's build/test run was never confirmed — the reconstruction guide gives you the code, but you need to compile and run it yourself.

**Never addressed, now newly surfaced:**
- Self-delegation double-counting fix + test (Finding 1)
- Slashing history convergence (Finding 2) — a real, separate piece of design work: either propagate `SlashingRecord` through the delta too, or explicitly document that history is producer-local by design and reason about whether that's acceptable
- TLS wiring into `NodeOrchestrator::start()` + a CLI flag/config field (Finding 3)
- Real per-address nonce tracking for the CLI's `--network-wide` path (Finding 4)
- A real test confirming Stake/Delegate/Slash transactions submit successfully through REST and gRPC specifically (Finding 5)

**Documentation debt:**
- No `CHECKLIST.md`/`CHANGELOG.md` entries were ever written for delegation (§17.164) or slashing-as-transaction (§17.165) — the log is now behind the code
- `4.13`/`5.08` still describe only the dual-staking-mechanism world from §17.161, not delegation or slashing-as-transaction specifically

**Explicitly deferred, never revisited:**
- Nothing archived this entire stretch, per your own "don't archive yet"

Findings 1 and 4 are the ones I'd prioritize — one's a real bug, the other breaks a shipped feature on its second real-world use.
