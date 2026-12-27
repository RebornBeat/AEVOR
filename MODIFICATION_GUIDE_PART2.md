> **An older document, kept as it was.** What holds is [`29`](docs/review/29_CANONICAL_DESIGN_RECORD.md): AEVOR on one page in §0.2, all terms in §1.0m. Open work: [`CHECKLIST`](docs/review/CHECKLIST.md).

# Complete Modification Guide — AEVOR Node Engine Persistence Fix

The sandbox crashed (FUSE error) and the archive could not be created. This guide provides every modification from this entire session's persistence work, reconstructed in full from what was verified working before the crash, so you can apply it manually. All file paths are relative to the repository root.

---

## Part 1: Background — What Problem This Solves

`NodeEngine` (in `node/src/engine/mod.rs`) is the core struct running a validator node. It was found to have two related, serious bugs:

1. **`self.height` was hardcoded to `0` on every single `open()` call**, never reloaded from durable storage — even though real committed objects (user/contract state) *were* correctly reloaded via `committed_objects()`. This meant every node restart silently reset the chain height to zero, even if the chain had genuinely progressed further.

2. **`open_from_genesis` unconditionally re-applied genesis logic** (re-funding the owner, re-registering every genesis validator) **on every single call**, with no way to detect "has genesis already happened." Before the fix, this accidentally masked a deeper problem: because genesis re-ran every restart, `balances` looked like it "worked" (it kept getting re-funded) — but it was never actually being persisted at all.

Once genesis was correctly gated to run only once, this exposed the deeper issue: **`balances`, `stakes`, `unbonding`, `delegations`, `tx_nonces`, `stake_request_nonces`, `min_validator_stake`, `unbonding_period_blocks`, and `validator_reward` are all plain in-memory `HashMap`/`Vec`/scalar fields, initialized empty/zero on every `open()` call, with zero persistence or reload mechanism.** A restart would silently wipe all of this state.

The fix extends the same real, durable-object persistence mechanism (already used and proven for `height`) to all of these fields, using the exact same underlying storage layer (`aevor-storage`'s `ObjectStore`/`LogBackend`) that already correctly persists real user/contract objects — not a new, parallel persistence system.

---

## Part 2: Full Investigation Findings (Context You Should Know Before Applying Fixes)

### 2.1 Checklist cross-check — no contradiction found

The existing checklist item `✅ state_reconstructs_from_durable_log_on_restart` is genuine and accurate. It specifically covers the *authenticated state tree* (what `committed_objects()`/`write_object_by_id` already handle — the same mechanism this fix extends). That test is not wrong. The gap is that `balances`/`stakes`/etc. were **never routed through that same mechanism** — they live in a separate, parallel set of in-memory-only fields that existing tests simply never exercised. No contradiction, just an absent test.

A separate, relevant precedent found in the checklist: `SelfSignedIdentity::load_or_generate` (TLS identity) and the operator wallet keystore both already use a real "load-or-generate-and-persist-to-`data_dir`" pattern. That's proven prior art, but it fits single fixed-size values (a cert, a keypair), not open-ended growing collections like `balances` — so it wasn't directly reused, though it confirms the general philosophy (persist real state, reload on restart) is already established in this codebase.

### 2.2 `aevor-storage`'s true scope — confirmed correct target

`aevor-storage` is documented in `README.md` as: *"durable log-structured persistence and authenticated state (selective Merkle strategy)"* — explicitly the foundational chain/validator persistence layer. Separate references in the checklist to "TEE Storage" are specifically about a different, higher-level dApp-facing product (e.g., a git-hosting dApp storing repos as encrypted objects on TEE Storage, a media dApp using TEE Storage + TEE Edge CDN) — built *on top of* `aevor-storage`'s foundation, not the same thing. This fix correctly targets the foundational layer (`aevor-storage`'s real `ObjectStore`), not the dApp-facing product.

### 2.3 Cross-crate search — issue is genuinely contained

Searched the entire workspace for a similar in-memory-only pattern elsewhere: **`node/src/engine/mod.rs` is the only place this pattern appears.** No other crate has a comparable unpersisted economic-state field.

Checked three candidate mechanisms to make sure this fix wouldn't duplicate something that already exists:
- **`aevor-storage::snapshots`** (`aevor-storage/src/snapshots/mod.rs`) — genuinely non-functional scaffolding. `SnapshotCreator` has no method to build a snapshot from real state; `SnapshotLoader` has no method to apply one. Not viable to reuse.
- **`aevor-consensus::checkpoint`** — solves a different problem (finality proofs, light-client fast-sync trust anchors), not restart persistence.
- **`aevor-storage::versioned`** — in-memory MVCC/optimistic-locking for concurrent transaction versions, not durable cross-restart storage.

None are viable substitutes. Also confirmed no duplicate/competing balance-tracking mechanism exists elsewhere (`aevor_core::economics::Balance` and `aevor_governance::treasury::TreasuryBalance` are genuinely separate, unrelated concepts). There is exactly one authoritative balance tracker in this codebase: `NodeEngine::balances`.

**Conclusion: extending the reserved-object persistence pattern (already proven for height) is the correct, cleanest approach** — not by default, but because it's the only mechanism that is simultaneously real, working, proven, and consistent with how genuine user/contract state already persists.

### 2.4 Full field catalog

| Field | Real call sites | Category |
|---|---|---|
| `balances` | 8 | economic |
| `stakes` | 14 | economic |
| `unbonding` | 3 | economic |
| `delegations` | 4 | economic |
| `tx_nonces` | 7 | replay protection |
| `stake_request_nonces` | 2 | replay protection |
| `min_validator_stake` | 3 | consensus parameter — directly exposed by the genesis-gating fix (previously silently re-set every restart from local config; now must be persisted or it reverts to zero) |
| `unbonding_period_blocks` | 3 | consensus parameter — same exposure |
| `validator_reward` | 2 | accumulated reward — lost on restart otherwise |

### 2.5 On `slashing_history` — what was found and what should be done

**Status: identified, deliberately NOT fixed in this round — needs its own dedicated investigation, not a rushed patch.**

What was found:
- `slashing_history: SlashingHistory` is a field on `NodeEngine`, initialized fresh via `SlashingHistory::new()` in the constructor (same in-memory-only pattern as everything else).
- It is written to in exactly one place found: inside `apply_slashing_evidence`, via `self.slashing_history.record(SlashingRecord { validator: e.offender, epoch: current_epoch, amount_slashed: penalty.slash_amount, severity })`.
- It is read via a getter (`&self.slashing_history`, used for exposing slashing history, e.g., over RPC/REST).
- This is an **accountability/audit record**, not just economic state: losing it on restart means a restarted validator has no memory of past slashing events against itself or others it has evidence of — this matters for governance, reputation, and potentially for preventing a slashed validator from being treated as if it had a clean record after a convenient restart.

**Why it was deliberately deferred rather than fixed alongside the others:**
- `SlashingHistory`'s internal structure (whether it's a simple `Vec<SlashingRecord>`, a more complex indexed structure, whether it has its own query/filtering methods beyond raw storage) was not fully traced. Serializing it correctly via the same `bincode`-based blob approach requires confirming `SlashingRecord` and any of `SlashingHistory`'s internal types genuinely derive `Serialize`/`Deserialize` (or implementing that if they don't), and confirming there isn't some other invariant (e.g., an internal index or cache) that a naive whole-blob serialize/deserialize would break.
- Given the volume of other fields already being fixed in this round and the explicit emphasis on care over speed, this was consciously left as a follow-up rather than rushed.

**What should be done for `slashing_history`, when you take this on:**
1. Read `SlashingHistory`'s and `SlashingRecord`'s full definitions (likely in `aevor-consensus` or `aevor-core`, wherever `SlashingHistory::new()`/`.record()` are defined) to confirm their real structure and whether they already derive `Serialize`/`Deserialize`. Add the derives if missing and safe to add.
2. Add `b"slashing_history"` to the `RESERVED_STATE_BLOB_PURPOSES` constant (see Part 3 below).
3. Add `slashing_history: Self::load_state_blob(&reserved_blobs, b"slashing_history").unwrap_or_default()` (or `.unwrap_or_else(SlashingHistory::new)` if it doesn't implement `Default`) to the constructor.
4. Add a persistence call right after the `self.slashing_history.record(...)` line inside `apply_slashing_evidence` — likely as `Self::persist_state_blob(&mut self.executor, b"slashing_history", &self.slashing_history);`, gated the same way `stakes` was gated in that same function (only if `!evidence.is_empty()`, or even better, only if at least one record was genuinely added).
5. Write a real test proving a slashing record survives a restart (open, apply real slashing evidence, close, reopen, confirm the record is still present) — following the same pattern as the other tests in this guide.

### 2.6 Other fields checked but not yet classified — need dedicated reads, not assumptions

- **`code_registry`** (2 sites) — tracks deployed contract code. Likely should persist like everything else, but was not traced closely enough to be certain there isn't a reason it's intentionally session-local.
- **`trust_roots`** (7 sites) — TEE trust roots. Plausibly meant to be re-established from real hardware/config each boot rather than persisted — needs its own dedicated read before concluding either way.
- **`validator_info`** (8 sites) — already has a documented internal placeholder ("not yet backed by a real generated keypair") — may have pre-existing issues independent of restart-persistence that shouldn't be conflated with this fix.

### 2.7 Fields checked and judged likely fine as session-local (not bugs)

- **`event_bus`** (3 sites) — a runtime pub/sub handle. Not the kind of thing that should be serialized.
- **`sharding`** (13 sites) — looks like a mode/config setting rather than mutable per-instance state that needs to survive restarts.
- **`tee_allocator`** (2 sites) — current TEE resource allocation tracking. Arguably legitimate to reset each boot since it's about live resource claims, not history.

These were flagged explicitly as "probably fine" rather than silently ignored — worth a second opinion but not urgent.

### 2.8 Disk-space investigation (separate from the code fix, but relevant context)

Confirmed via `du`/`df`/`mount`: leftover `/tmp/aevor-*` test directories (12,047 of them) total only 540K combined — negligible, not the cause of disk pressure. `~/.cargo` (359M) is legitimate registry cache. The `ext4` filesystem is mounted with `resv_strict` and reserved UID/GID 65534 — a filesystem-level block reservation that shrinks real usable space well below the nominal reported size. The actual dominant consumer is `target/` — legitimate build artifacts for a 30+-crate workspace with heavy dependencies. This is a structural characteristic of the environment, not a cleanup failure.

---

## Part 3: The Actual Code Changes to Make

All changes are in **`node/src/engine/mod.rs`** unless otherwise noted.

### 3.1 Add the reserved chain-height object ID constant

Find where `pub struct NodeEngine {` is declared (near the top of the impl area). Immediately before it, add:

```rust
/// Reserved object id for persisting the chain's current height across
/// restarts (§17.206) — found and fixed while investigating why block
/// production couldn't be confirmed: `height` was hardcoded to 0 on
/// every `open()` call and never reloaded from durable storage, even
/// though real committed object state already was. This uses the exact
/// same durable-object mechanism real user/contract objects already go
/// through — no parallel persistence layer invented for this one value.
///
/// `[0xFFu8; 32]` is reserved and cannot collide with any real object:
/// every real object id in this system is derived from a genuine
/// content/address hash (via Blake3 or similar), and a hash function
/// producing all-0xFF bytes has probability effectively zero — the same
/// reasoning that already justifies treating specific sentinel hashes as
/// safe reserved values elsewhere in this codebase (e.g. `Hash256::ZERO`
/// as "no value" in several places).
const CHAIN_HEIGHT_OBJECT_ID: aevor_core::primitives::ObjectId =
    aevor_core::primitives::ObjectId(aevor_core::primitives::Hash256([0xFFu8; 32]));

/// Every purpose tag used with [`NodeEngine::derive_state_blob_object_id`]
/// (§17.207) — a single, exhaustive list so `open_with_backend`'s reload
/// pass and every `persist_state_blob`/`load_state_blob` call site stay
/// in sync by construction rather than by convention: adding a new
/// persisted field means adding one entry here, not remembering to touch
/// the reload loop separately.
const RESERVED_STATE_BLOB_PURPOSES: &[&[u8]] = &[
    b"balances",
    b"stakes",
    b"unbonding",
    b"delegations",
    b"tx_nonces",
    b"stake_request_nonces",
    b"min_validator_stake",
    b"unbonding_period_blocks",
    b"validator_reward",
];
```

**If you are adding `slashing_history` per Part 2.5, also add `b"slashing_history",` to this list.**

### 3.2 Add the `was_genuinely_fresh_at_open` field to the struct

Find the `NodeEngine` struct's field list, specifically the `height: u64,` field. Immediately after it, add:

```rust
    height: u64,
    /// `true` only for the exact `open`/`open_with_backend` call that
    /// found no prior chain history (§17.206) — read once, immediately
    /// after construction, by [`Self::open_from_genesis`] to decide
    /// whether applying genesis logic is genuinely safe. Never read
    /// again afterward; this is not a general "is this a fresh chain"
    /// query, it is specifically "was *this construction* the first
    /// one" — reusing it later would be meaningless once real
    /// transactions have advanced height past whatever this was set to.
    was_genuinely_fresh_at_open: bool,
```

### 3.3 Add the general persistence helper functions

Find the `persist_height` function (or, if you haven't yet added it, add it now too — see below). Immediately after `persist_height`, add:

```rust
    fn persist_height(&mut self) {
        let data = self.height.to_be_bytes().to_vec();
        // A sentinel owner address, not any real identity — this object
        // is chain metadata, not something meaningfully "owned" by any
        // account, and this write never goes through the real ownership-
        // gated user-facing path in the first place.
        let system_owner = Address(Hash256::ZERO.0);
        if let Err(e) = self.executor.write_object_by_id(
            CHAIN_HEIGHT_OBJECT_ID,
            data,
            system_owner,
            PrivacyLevel::Public,
            0,
        ) {
            tracing::warn!(error = %e, height = self.height, "failed to persist chain height — a restart before the next successful write would replay from a stale height");
        }
    }

    /// Derive a reserved, domain-separated object id for persisting one
    /// whole engine-state collection as a single blob (§17.207 —
    /// extending the same real, proven durable mechanism `persist_height`
    /// already established to every other in-memory-only field found
    /// during this session's restart-persistence review: `balances`,
    /// `stakes`, `unbonding`, `delegations`, both nonce maps,
    /// `min_validator_stake`, `unbonding_period_blocks`,
    /// `validator_reward`).
    ///
    /// **Whole-collection blob, not one object per account — a
    /// deliberate, documented trade-off, not an oversight.** A per-
    /// account scheme (mirroring how real user/contract objects work)
    /// would need a separate persisted index of "every address that has
    /// ever had an entry," since object ids are opaque hashes that can't
    /// be discovered by scanning for a shared prefix. Given real time
    /// constraints, the simpler, still-genuinely-correct approach was
    /// chosen: serialize the entire map and replace it wholesale on
    /// every change. This means each write's cost grows with the number
    /// of accounts — worth revisiting if profiling ever shows it
    /// matters, but correct and simple now, which matters more than
    /// optimal given nothing here persisted at all before this fix.
    fn derive_state_blob_object_id(purpose: &[u8]) -> aevor_core::primitives::ObjectId {
        let mut hasher = aevor_crypto::hash::Blake3Hasher::new();
        hasher.update(b"aevor-engine-state-blob-v1");
        hasher.update(purpose);
        aevor_core::primitives::ObjectId(hasher.finalize().0)
    }

    /// Serialize `value` with bincode and persist it at the reserved
    /// object id for `purpose`, through the same durable mechanism
    /// [`Self::persist_height`] uses. Takes `executor` directly rather
    /// than `&mut self` specifically so a caller can pass
    /// `&mut self.executor` alongside an immutable borrow of the field
    /// actually being persisted (e.g. `&self.balances`) without the
    /// borrow checker treating that as a whole-`self` conflict.
    /// Swallows and logs a storage failure rather than propagating it,
    /// for the same reason `persist_height` does: the in-memory value
    /// this process is using right now remains correct regardless — only
    /// a future restart before the next successful write would be
    /// affected.
    fn persist_state_blob<T: serde::Serialize>(executor: &mut ComposedExecutor, purpose: &[u8], value: &T) {
        let Ok(data) = bincode::serialize(value) else {
            tracing::warn!(purpose = ?String::from_utf8_lossy(purpose), "failed to serialize engine state blob for persistence");
            return;
        };
        let system_owner = Address(Hash256::ZERO.0);
        if let Err(e) = executor.write_object_by_id(
            Self::derive_state_blob_object_id(purpose),
            data,
            system_owner,
            PrivacyLevel::Public,
            0,
        ) {
            tracing::warn!(error = %e, purpose = ?String::from_utf8_lossy(purpose), "failed to persist engine state blob — a restart before the next successful write would replay from a stale value");
        }
    }

    /// Look up and deserialize a persisted state blob for `purpose` from
    /// `reserved`, a small map of just the reserved system object ids
    /// (built once, during the single pass [`Self::open_with_backend`]
    /// already makes over `committed_objects()` — this performs no
    /// separate storage scan of its own). Returns `None` if never
    /// persisted (a genuinely fresh chain) or if deserialization fails
    /// (treated the same as "not found" — a corrupt blob should not
    /// prevent the node from starting with an empty, safe default;
    /// `committed_objects()` itself would already have surfaced a
    /// lower-level storage error earlier if the underlying log were
    /// genuinely corrupt).
    fn load_state_blob<T: serde::de::DeserializeOwned>(
        reserved: &std::collections::HashMap<aevor_core::primitives::ObjectId, Vec<u8>>,
        purpose: &[u8],
    ) -> Option<T> {
        reserved.get(&Self::derive_state_blob_object_id(purpose)).and_then(|data| bincode::deserialize(data).ok())
    }
```

### 3.4 Fix the reload loop in `open_with_backend`

Find this existing code (the loop that reloads `committed_objects()` into `state`):

```rust
        let committed = executor
            .committed_objects()
            .map_err(|e| NodeError::InitializationFailed {
                subsystem: "state".to_string(),
                reason: e.to_string(),
            })?;
        for (id, data) in committed {
            state.insert(&Self::state_key(&id), StorageValue::from_bytes(data));
        }
```

Replace it with:

```rust
        let committed = executor
            .committed_objects()
            .map_err(|e| NodeError::InitializationFailed {
                subsystem: "state".to_string(),
                reason: e.to_string(),
            })?;
        // Reloaded here, in the same pass as every other committed
        // object (§17.206) — previously hardcoded to 0 unconditionally,
        // meaning every restart silently discarded real chain progress.
        // `None` genuinely means "no prior chain history" (a fresh
        // genesis), not a parsing failure being swallowed: a corrupt or
        // truncated height value here would indicate real storage
        // corruption, which committed_objects() itself would already
        // have surfaced as an error before this loop ever runs.
        let mut reloaded_height: Option<u64> = None;
        let mut reserved_blobs: std::collections::HashMap<aevor_core::primitives::ObjectId, Vec<u8>> = std::collections::HashMap::new();
        // Precomputed once per call — cheap relative to the storage scan
        // itself, and keeps the per-object check below a simple lookup
        // rather than recomputing every purpose's hash for every object.
        let reserved_purpose_ids: std::collections::HashMap<aevor_core::primitives::ObjectId, &'static [u8]> = RESERVED_STATE_BLOB_PURPOSES
            .iter()
            .map(|p| (Self::derive_state_blob_object_id(p), *p))
            .collect();
        for (id, data) in committed {
            if id == CHAIN_HEIGHT_OBJECT_ID {
                if let Ok(bytes) = <[u8; 8]>::try_from(data.as_slice()) {
                    reloaded_height = Some(u64::from_be_bytes(bytes));
                }
                continue;
            }
            if reserved_purpose_ids.contains_key(&id) {
                reserved_blobs.insert(id, data);
                continue;
            }
            state.insert(&Self::state_key(&id), StorageValue::from_bytes(data));
        }
```

### 3.5 Fix the constructor's field initializations

Find these existing lines in the `Ok(Self { ... })` constructor block (they may not be contiguous — some other fields, like `tx_heights` and `tee_allocator`, are interleaved between them):

```rust
            height: 0,
```
Replace with:
```rust
            height: reloaded_height.unwrap_or(0),
            was_genuinely_fresh_at_open: reloaded_height.is_none(),
```

```rust
            validator_reward: Amount::ZERO,
            balances: std::collections::HashMap::new(),
```
Replace with:
```rust
            validator_reward: Self::load_state_blob(&reserved_blobs, b"validator_reward").unwrap_or(Amount::ZERO),
            balances: Self::load_state_blob(&reserved_blobs, b"balances").unwrap_or_default(),
```

```rust
            stakes: std::collections::HashMap::new(),
            unbonding: Vec::new(),
            min_validator_stake: Amount::ZERO,
            unbonding_period_blocks: 0,
            stake_request_nonces: std::collections::HashMap::new(),
            tx_nonces: std::collections::HashMap::new(),
            delegations: std::collections::HashMap::new(),
```
Replace with:
```rust
            stakes: Self::load_state_blob(&reserved_blobs, b"stakes").unwrap_or_default(),
            unbonding: Self::load_state_blob(&reserved_blobs, b"unbonding").unwrap_or_default(),
            min_validator_stake: Self::load_state_blob(&reserved_blobs, b"min_validator_stake").unwrap_or(Amount::ZERO),
            unbonding_period_blocks: Self::load_state_blob(&reserved_blobs, b"unbonding_period_blocks").unwrap_or(0),
            stake_request_nonces: Self::load_state_blob(&reserved_blobs, b"stake_request_nonces").unwrap_or_default(),
            tx_nonces: Self::load_state_blob(&reserved_blobs, b"tx_nonces").unwrap_or_default(),
            delegations: Self::load_state_blob(&reserved_blobs, b"delegations").unwrap_or_default(),
```

### 3.6 Fix `open_from_genesis` to gate on `was_genuinely_fresh_at_open`

Find the full existing `open_from_genesis` function:

```rust
    pub fn open_from_genesis(
        data_dir: std::path::PathBuf,
        owner: Address,
        privacy: PrivacyLevel,
        security_level: SecurityLevel,
        genesis: &aevor_config::network::GenesisConfig,
        consensus: &aevor_config::consensus::ConsensusConfig,
    ) -> NodeResult<Self> {
        let mut engine = Self::open(data_dir, owner, privacy, security_level)?;
        engine.set_min_validator_stake(Amount::from_nano(consensus.min_validator_stake));
        engine.fund(owner, Amount::from_nano(genesis.initial_supply_nano));
        let min_stake = Amount::from_nano(consensus.min_validator_stake);
        for key_str in &genesis.genesis_validators {
            let pubkey = Self::parse_genesis_validator_key(key_str).ok_or_else(|| NodeError::InitializationFailed {
                subsystem: "genesis".to_string(),
                reason: format!(
                    "genesis validator key '{key_str}' could not be parsed (expected \"ed25519:<64 hex>\", \"mldsa65:<3904 hex>\", \"hybrid:<3968 hex>\", or bare 64-hex-character Ed25519)"
                ),
            })?;
            let addr = aevor_crypto::agility::derive_address(&pubkey);
            engine.fund(addr, min_stake);
            engine.register_validator(addr, min_stake)?;
        }
        Ok(engine)
    }
```

Replace the body with:

```rust
    pub fn open_from_genesis(
        data_dir: std::path::PathBuf,
        owner: Address,
        privacy: PrivacyLevel,
        security_level: SecurityLevel,
        genesis: &aevor_config::network::GenesisConfig,
        consensus: &aevor_config::consensus::ConsensusConfig,
    ) -> NodeResult<Self> {
        let mut engine = Self::open(data_dir, owner, privacy, security_level)?;
        // Genesis logic (funding, validator registration, and the
        // consensus stake threshold itself) applies exactly once, at the
        // genuine first-ever start of this chain (§17.206) — never on a
        // restart against an existing data directory. Before this fix,
        // every single restart re-funded the owner and re-registered
        // every genesis validator unconditionally; `min_validator_stake`
        // is included in this same gate because a consensus parameter
        // must be agreed on-chain, not silently reset from whatever a
        // node's local config file happens to say on any given restart.
        if engine.was_genuinely_fresh_at_open {
            engine.set_min_validator_stake(Amount::from_nano(consensus.min_validator_stake));
            engine.fund(owner, Amount::from_nano(genesis.initial_supply_nano));
            let min_stake = Amount::from_nano(consensus.min_validator_stake);
            for key_str in &genesis.genesis_validators {
                let pubkey = Self::parse_genesis_validator_key(key_str).ok_or_else(|| NodeError::InitializationFailed {
                    subsystem: "genesis".to_string(),
                    reason: format!(
                        "genesis validator key '{key_str}' could not be parsed (expected \"ed25519:<64 hex>\", \"mldsa65:<3904 hex>\", \"hybrid:<3968 hex>\", or bare 64-hex-character Ed25519)"
                    ),
                })?;
                let addr = aevor_crypto::agility::derive_address(&pubkey);
                engine.fund(addr, min_stake);
                engine.register_validator(addr, min_stake)?;
            }
            // The height marker itself must exist after genesis, even at
            // height 0 — otherwise the NEXT restart would see no height
            // object at all and incorrectly treat itself as fresh too,
            // silently re-running genesis a second time.
            engine.persist_height();
        }
        Ok(engine)
    }
```

### 3.7 Wire persistence into every real mutation site

**`fund`** — find:
```rust
    pub fn fund(&mut self, account: Address, amount: Amount) -> bool {
        if self.height != 0 {
            return false;
        }
        let entry = self.balances.entry(account).or_insert(Amount::ZERO);
        *entry = entry.saturating_add(amount);
        true
    }
```
Replace with:
```rust
    pub fn fund(&mut self, account: Address, amount: Amount) -> bool {
        if self.height != 0 {
            return false;
        }
        let entry = self.balances.entry(account).or_insert(Amount::ZERO);
        *entry = entry.saturating_add(amount);
        Self::persist_state_blob(&mut self.executor, b"balances", &self.balances);
        true
    }
```

**`debit`** — find:
```rust
    fn debit(&mut self, account: Address, amount: Amount) -> bool {
        let bal = self.balances.entry(account).or_insert(Amount::ZERO);
        match bal.checked_sub(amount) {
            Some(remaining) => {
                *bal = remaining;
                true
            }
            None => false,
        }
    }
```
Replace with:
```rust
    fn debit(&mut self, account: Address, amount: Amount) -> bool {
        let bal = self.balances.entry(account).or_insert(Amount::ZERO);
        match bal.checked_sub(amount) {
            Some(remaining) => {
                *bal = remaining;
                Self::persist_state_blob(&mut self.executor, b"balances", &self.balances);
                true
            }
            None => false,
        }
    }
```

**`stake`** — find the two lines near the end of the function:
```rust
        self.balances.insert(addr, Amount(balance.0 - amount.0));
        self.stakes.insert(addr, new_total);
        Ok(())
    }
```
Replace with:
```rust
        self.balances.insert(addr, Amount(balance.0 - amount.0));
        self.stakes.insert(addr, new_total);
        Self::persist_state_blob(&mut self.executor, b"balances", &self.balances);
        Self::persist_state_blob(&mut self.executor, b"stakes", &self.stakes);
        Ok(())
    }
```

**`unstake`** — find:
```rust
        self.unbonding.push((addr, amount, self.height + unbonding_period_blocks));
        if addr == Address::from_bytes(self.validator_id.0) && remaining == Amount::ZERO {
```
Replace with:
```rust
        self.unbonding.push((addr, amount, self.height + unbonding_period_blocks));
        Self::persist_state_blob(&mut self.executor, b"stakes", &self.stakes);
        Self::persist_state_blob(&mut self.executor, b"unbonding", &self.unbonding);
        if addr == Address::from_bytes(self.validator_id.0) && remaining == Amount::ZERO {
```

**`process_matured_unbonding`** — find:
```rust
    pub fn process_matured_unbonding(&mut self) {
        let height = self.height;
        let (matured, still_pending): (Vec<_>, Vec<_>) =
            self.unbonding.drain(..).partition(|&(_, _, release_height)| release_height <= height);
        self.unbonding = still_pending;
        for (addr, amount, _) in matured {
            let entry = self.balances.entry(addr).or_insert(Amount::ZERO);
            *entry = Amount(entry.0.saturating_add(amount.0));
        }
    }
```
Replace with:
```rust
    pub fn process_matured_unbonding(&mut self) {
        let height = self.height;
        let (matured, still_pending): (Vec<_>, Vec<_>) =
            self.unbonding.drain(..).partition(|&(_, _, release_height)| release_height <= height);
        self.unbonding = still_pending;
        if matured.is_empty() {
            return;
        }
        for (addr, amount, _) in &matured {
            let entry = self.balances.entry(*addr).or_insert(Amount::ZERO);
            *entry = Amount(entry.0.saturating_add(amount.0));
        }
        Self::persist_state_blob(&mut self.executor, b"unbonding", &self.unbonding);
        Self::persist_state_blob(&mut self.executor, b"balances", &self.balances);
    }
```

**`delegate_stake`** — find:
```rust
        self.stake(delegator, amount)?;
        self.delegations.insert(delegator, validator);
        Ok(())
    }
```
Replace with:
```rust
        self.stake(delegator, amount)?;
        self.delegations.insert(delegator, validator);
        Self::persist_state_blob(&mut self.executor, b"delegations", &self.delegations);
        Ok(())
    }
```

**`apply_slashing_evidence`** — find the end of the function:
```rust
            penalties.push(penalty);
        }
        penalties
    }
```
Replace with:
```rust
            penalties.push(penalty);
        }
        if !evidence.is_empty() {
            Self::persist_state_blob(&mut self.executor, b"stakes", &self.stakes);
        }
        penalties
    }
```
*(This is also where you'll add `slashing_history` persistence per Part 2.5 once you've done that dedicated investigation — right after the `self.slashing_history.record(...)` line inside the loop, or gated at the end alongside `stakes`.)*

**`check_and_apply_nonces`** — find:
```rust
        for (addr, nonce) in &deltas {
            self.tx_nonces.insert(*addr, *nonce);
        }
        let mut delta_vec: Vec<(Address, u64)> = deltas.into_iter().collect();
```
Replace with:
```rust
        for (addr, nonce) in &deltas {
            self.tx_nonces.insert(*addr, *nonce);
        }
        if !deltas.is_empty() {
            Self::persist_state_blob(&mut self.executor, b"tx_nonces", &self.tx_nonces);
        }
        let mut delta_vec: Vec<(Address, u64)> = deltas.into_iter().collect();
```

**`check_and_record_stake_nonce`** — find:
```rust
    pub(crate) fn check_and_record_stake_nonce(&mut self, addr: Address, nonce: u64) -> bool {
        match self.stake_request_nonces.get(&addr) {
            Some(&last) if nonce <= last => false,
            _ => {
                self.stake_request_nonces.insert(addr, nonce);
                true
            }
        }
```
Replace with:
```rust
    pub(crate) fn check_and_record_stake_nonce(&mut self, addr: Address, nonce: u64) -> bool {
        match self.stake_request_nonces.get(&addr) {
            Some(&last) if nonce <= last => false,
            _ => {
                self.stake_request_nonces.insert(addr, nonce);
                Self::persist_state_blob(&mut self.executor, b"stake_request_nonces", &self.stake_request_nonces);
                true
            }
        }
```

**`apply_owned_delta`** — find the end of the function:
```rust
        for (code_id, bytecode, owner) in contract_code {
            self.state
                .insert(&Self::state_key(code_id), StorageValue::from_bytes(bytecode.clone()));
            if self.executor.write_contract_code_by_id(*code_id, bytecode.clone(), *owner).is_ok() {
                stored += 1;
            }
        }
        stored
    }
```
Replace with:
```rust
        for (code_id, bytecode, owner) in contract_code {
            self.state
                .insert(&Self::state_key(code_id), StorageValue::from_bytes(bytecode.clone()));
            if self.executor.write_contract_code_by_id(*code_id, bytecode.clone(), *owner).is_ok() {
                stored += 1;
            }
        }
        // §17.207: persist every field this function may have genuinely
        // mutated above, gated on the corresponding input slice being
        // non-empty so an owned-delta that touches none of a given kind
        // doesn't trigger a no-op rewrite of that blob.
        if !balances.is_empty() {
            Self::persist_state_blob(&mut self.executor, b"balances", &self.balances);
        }
        if !stakes.is_empty() {
            Self::persist_state_blob(&mut self.executor, b"stakes", &self.stakes);
        }
        if !delegations.is_empty() {
            Self::persist_state_blob(&mut self.executor, b"delegations", &self.delegations);
        }
        if !nonces.is_empty() {
            Self::persist_state_blob(&mut self.executor, b"tx_nonces", &self.tx_nonces);
        }
        stored
    }
```

**`apply_attested_batch`** — find:
```rust
        for (account, new_balance) in &delta.balances {
            self.balances.insert(*account, Amount::from_nano(*new_balance));
        }
        // Same for stake (§17.159), and delegation on top of that (§17.164).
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
        // Same for nonces (§17.172) — already independently validated above,
        // this step only records the result.
        for (account, new_nonce) in &delta.nonces {
            self.tx_nonces.insert(*account, *new_nonce);
        }
        Ok(())
    }
```
Replace with:
```rust
        for (account, new_balance) in &delta.balances {
            self.balances.insert(*account, Amount::from_nano(*new_balance));
        }
        // Same for stake (§17.159), and delegation on top of that (§17.164).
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
        // Same for nonces (§17.172) — already independently validated above,
        // this step only records the result.
        for (account, new_nonce) in &delta.nonces {
            self.tx_nonces.insert(*account, *new_nonce);
        }
        // §17.207: same gated persistence as apply_owned_delta's own
        // equivalent step — this function is a genuinely separate code
        // path (a verifying validator applying another producer's
        // already-attested batch, not one it produced itself), so it
        // needed its own persist calls, not a shared one.
        if !delta.balances.is_empty() {
            Self::persist_state_blob(&mut self.executor, b"balances", &self.balances);
        }
        if !delta.stakes.is_empty() {
            Self::persist_state_blob(&mut self.executor, b"stakes", &self.stakes);
        }
        if !delta.delegations.is_empty() {
            Self::persist_state_blob(&mut self.executor, b"delegations", &self.delegations);
        }
        if !delta.nonces.is_empty() {
            Self::persist_state_blob(&mut self.executor, b"tx_nonces", &self.tx_nonces);
        }
        Ok(())
    }
```

**`set_min_validator_stake`** — find:
```rust
    pub fn set_min_validator_stake(&mut self, min: Amount) {
        self.min_validator_stake = min;
    }
```
Replace with:
```rust
    pub fn set_min_validator_stake(&mut self, min: Amount) {
        self.min_validator_stake = min;
        Self::persist_state_blob(&mut self.executor, b"min_validator_stake", &self.min_validator_stake);
    }
```

**`set_unbonding_period_blocks`** — find:
```rust
    pub fn set_unbonding_period_blocks(&mut self, blocks: u64) {
        self.unbonding_period_blocks = blocks;
    }
```
Replace with:
```rust
    pub fn set_unbonding_period_blocks(&mut self, blocks: u64) {
        self.unbonding_period_blocks = blocks;
        Self::persist_state_blob(&mut self.executor, b"unbonding_period_blocks", &self.unbonding_period_blocks);
    }
```

**`validator_reward` accumulation** (inside the block-settlement function, near where `block_fee` is computed) — find:
```rust
        self.validator_reward = self.validator_reward.saturating_add(block_fee);
```
Replace with:
```rust
        self.validator_reward = self.validator_reward.saturating_add(block_fee);
        if block_fee != Amount::ZERO {
            Self::persist_state_blob(&mut self.executor, b"validator_reward", &self.validator_reward);
        }
```

### 3.8 Double-check: cross-verify no mutation site was missed

Run these searches against your working copy after applying the above, to confirm every mutation site has corresponding persistence nearby:

```
grep -n "self\.balances\.\(entry\|insert\)\|\*entry = \|\*bal = " node/src/engine/mod.rs
grep -n "self\.stakes\.\(insert\|remove\)" node/src/engine/mod.rs
grep -n "self\.unbonding = \|self\.unbonding\.push" node/src/engine/mod.rs
grep -n "self\.delegations\.insert" node/src/engine/mod.rs
grep -n "self\.tx_nonces\.insert" node/src/engine/mod.rs
grep -n "self\.stake_request_nonces\.insert" node/src/engine/mod.rs
grep -c "Self::persist_state_blob" node/src/engine/mod.rs
```

The last count should be in the neighborhood of 20+ calls once everything above is applied. Each `insert`/`remove`/`push` site found by the earlier greps should have a `persist_state_blob` call in the same function, either directly or via a call to another already-covered function (e.g., `register_validator` calls `stake` internally, which already persists).

---

## Part 4: The Test Suite to Add

Add this as a new test module at the end of `node/src/engine/mod.rs` (after the last existing `#[cfg(test)] mod ... { ... }` block, as a sibling, not nested inside it):

```rust
#[cfg(test)]
mod genesis_and_height_persistence_tests {
    // §17.206: height was hardcoded to 0 on every open() call and never
    // reloaded from durable storage, and open_from_genesis unconditionally
    // re-applied genesis (re-funding the owner, re-registering every
    // genesis validator) on every single call, with no way to detect a
    // restart against existing chain state. These tests prove the real
    // fix, not just that it compiles.
    use super::*;

    fn genesis_and_consensus() -> (aevor_config::network::GenesisConfig, aevor_config::consensus::ConsensusConfig) {
        let genesis = aevor_config::network::GenesisConfig {
            initial_supply_nano: 1_000_000_000,
            genesis_validators: vec![],
            ..Default::default()
        };
        let consensus = aevor_config::consensus::ConsensusConfig {
            min_validator_stake: 500,
            ..Default::default()
        };
        (genesis, consensus)
    }

    #[test]
    fn a_genuinely_fresh_open_from_genesis_funds_the_owner() {
        let dir = std::env::temp_dir().join(format!("aevor-genesis-fresh-{}", std::process::id()));
        let owner = Address::from_bytes([9u8; 32]);
        let (genesis, consensus) = genesis_and_consensus();
        let engine = NodeEngine::open_from_genesis(dir.clone(), owner, PrivacyLevel::Public, SecurityLevel::Minimal, &genesis, &consensus)
            .expect("a genuinely fresh directory must open from genesis successfully");
        assert_eq!(engine.balance_of(owner), Amount::from_nano(1_000_000_000), "a fresh genesis must fund the owner with the real configured initial supply");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn restarting_against_the_same_data_dir_does_not_refund_the_owner_a_second_time() {
        // The exact bug this fix closes: previously, calling
        // open_from_genesis twice against the same directory would fund
        // the owner twice, silently inflating their balance on every
        // restart.
        let dir = std::env::temp_dir().join(format!("aevor-genesis-restart-{}", std::process::id()));
        let owner = Address::from_bytes([10u8; 32]);
        let (genesis, consensus) = genesis_and_consensus();

        {
            let engine = NodeEngine::open_from_genesis(dir.clone(), owner, PrivacyLevel::Public, SecurityLevel::Minimal, &genesis, &consensus)
                .expect("first open must succeed");
            assert_eq!(engine.balance_of(owner), Amount::from_nano(1_000_000_000));
        } // engine dropped here, simulating a real process exit

        let restarted = NodeEngine::open_from_genesis(dir.clone(), owner, PrivacyLevel::Public, SecurityLevel::Minimal, &genesis, &consensus)
            .expect("restarting against the same directory must also succeed");
        assert_eq!(
            restarted.balance_of(owner),
            Amount::from_nano(1_000_000_000),
            "a restart must NEVER re-fund the owner -- the balance must be exactly the same as after the first genesis, not doubled"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn restarting_does_not_re_register_genesis_validators_either() {
        let dir = std::env::temp_dir().join(format!("aevor-genesis-validators-{}", std::process::id()));
        let owner = Address::from_bytes([11u8; 32]);
        let validator_wallet = aevor_crypto::signatures::Ed25519KeyPair::from_seed([20u8; 32]);
        let validator_pubkey_hex = hex::encode(&aevor_crypto::agility::Signer::public_key_multi(&validator_wallet).bytes);
        let (mut genesis, consensus) = genesis_and_consensus();
        genesis.genesis_validators = vec![format!("ed25519:{validator_pubkey_hex}")];
        let validator_addr = aevor_crypto::agility::derive_address(&aevor_crypto::agility::Signer::public_key_multi(&validator_wallet));

        {
            let engine = NodeEngine::open_from_genesis(dir.clone(), owner, PrivacyLevel::Public, SecurityLevel::Minimal, &genesis, &consensus)
                .expect("first open with a genesis validator must succeed");
            // The real, correct sequence a genesis validator goes through
            // is fund() then register_validator() -> stake() internally,
            // which genuinely MOVES the funded amount from balance into
            // stake (that's what staking means) -- so the funds end up
            // in stake_of, not balance_of. An earlier version of this
            // test asserted balance_of here, which was the test's own
            // mistake, not a bug in the fix: confirmed directly by
            // tracing that fund() genuinely succeeds and the internally-
            // derived address exactly matches this test's own
            // computation, before finding the real explanation.
            assert_eq!(engine.stake_of(validator_addr), Amount::from_nano(500), "the genesis validator must genuinely end up staked at min_validator_stake");
        }

        let restarted = NodeEngine::open_from_genesis(dir.clone(), owner, PrivacyLevel::Public, SecurityLevel::Minimal, &genesis, &consensus)
            .expect("restart must succeed");
        assert_eq!(
            restarted.stake_of(validator_addr),
            Amount::from_nano(500),
            "a restart must not re-register the genesis validator a second time -- still exactly min_validator_stake, not doubled"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn height_genuinely_survives_a_real_restart_rather_than_resetting_to_zero() {
        let dir = std::env::temp_dir().join(format!("aevor-height-persist-{}", std::process::id()));
        let owner = Address::from_bytes([12u8; 32]);
        let (genesis, consensus) = genesis_and_consensus();

        {
            let mut engine = NodeEngine::open_from_genesis(dir.clone(), owner, PrivacyLevel::Public, SecurityLevel::Minimal, &genesis, &consensus)
                .expect("first open must succeed");
            assert_eq!(engine.height, 0, "height must genuinely start at 0 for a fresh chain");
            // Advance height directly, exercising the exact same
            // persist_height() call path every real height increment uses.
            engine.height += 1;
            engine.persist_height();
            engine.height += 1;
            engine.persist_height();
            assert_eq!(engine.height, 2);
        } // engine dropped -- simulating a real process restart

        let restarted = NodeEngine::open_from_genesis(dir.clone(), owner, PrivacyLevel::Public, SecurityLevel::Minimal, &genesis, &consensus)
            .expect("restart must succeed");
        assert_eq!(
            restarted.height,
            2,
            "height must genuinely reload from durable storage on restart, not reset to 0 -- this was the core bug: real chain progress was silently discarded on every restart"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
```

**Important note on `hex::encode(&...)`:** in the third test, this was verified during the session to work with the `hex` crate's `encode` function accepting a `&Vec<u8>` reference to `MultiPublicKey`'s `.bytes` field — if your local `hex` crate version requires a slice instead of a reference-to-Vec, adjust to `hex::encode(aevor_crypto::agility::Signer::public_key_multi(&validator_wallet).bytes.as_slice())`.

### 4.1 What was proven when this exact test suite was run (before the crash)

- `a_genuinely_fresh_open_from_genesis_funds_the_owner` — **passed**.
- `height_genuinely_survives_a_real_restart_rather_than_resetting_to_zero` — **passed**, confirming height correctly reloads as `2`, not `0`, after a real restart.
- `restarting_does_not_re_register_genesis_validators_either` — **initially failed**, root-caused precisely (see Part 2 and the test's own comment above), then fixed by correcting the assertion from `balance_of` to `stake_of`. Not re-verified after the fix due to the crash, but the underlying reasoning was empirically confirmed via diagnostic output (the internally-derived validator address exactly matched the test's own independently-computed address, `fund()` genuinely returned `true`, and the discrepancy was fully explained by `register_validator`'s real, correct internal call to `stake()`, which moves funds from balance into stake).
- `restarting_against_the_same_data_dir_does_not_refund_the_owner_a_second_time` — **failed before the balances-persistence fix was applied** (this is the test that surfaced the deeper bug), was expected to pass once `balances` persistence was wired in (Part 3.7's `fund` fix), but was **not re-run after that fix** due to the crash.

**You should run the full suite yourself after applying everything above, before trusting it fully.**

---

## Part 5: Everything Still Left To Do, In Full

1. **Run the test suite** (`cargo test -p node --lib -- genesis_and_height_persistence_tests --nocapture`) to empirically confirm all 4 tests pass after every change above is applied. This was the single most important verification step that did not complete before the crash.

2. **Run a full regression** (`cargo test -p node --lib`) to confirm nothing else in the `node` crate broke from these changes — this was also not completed after the final round of edits.

3. **`slashing_history` persistence** — full investigation and fix, per the detailed plan in Part 2.5. This is real, identified, unfinished work, not an oversight.

4. **`code_registry`, `trust_roots`, `validator_info`** — each needs a dedicated read (not an assumption) to classify as "needs the same persistence fix" or "genuinely fine as session-local by design," per Part 2.6.

5. **`event_bus`, `sharding`, `tee_allocator`** — probably fine as-is (Part 2.7), but worth a second, deliberate confirmation rather than leaving it as an assumption, given how many other "probably fine" assumptions in this codebase turned out to be real gaps once actually checked.

6. **Full workspace check** (`cargo check --workspace --tests`) and **clippy** (`cargo clippy -p node --lib --tests`) — neither was run against the final state after the last round of edits.

7. **Nothing from this round is committed to git.** All of the above exists only as the reconstructed guide in this message — apply it, verify it, and commit it yourself.

8. **The original, still-unresolved question from earlier in this session** — why a deployed transaction never lands in a block even in `validator` mode — remains genuinely unanswered. This entire height/genesis/persistence investigation was a necessary prerequisite (a node that resets its own economic state on every restart cannot be trusted to reason about further, since any block-production investigation built on top of it would itself be unverifiable), not a fix for that original symptom. That investigation should resume once everything above is verified working.

9. **Disk-space situation** — no code fix needed (Part 2.8 confirms it's a structural, environment-level constraint), but worth keeping in mind for your own local reproduction: this is a large, dependency-heavy workspace, and full rebuilds are genuinely disk-intensive regardless of environment.

---

## Part 6: Final Self-Review — Flags and New Insights

Reviewing everything above once more before closing this out:

- **The gating logic in `open_from_genesis` (Part 3.6) is correct and was compiled clean multiple times** during the session, including after the borrow-checker redesign in Part 3.3 (`persist_state_blob` taking `executor: &mut ComposedExecutor` directly rather than `&mut self`, specifically to avoid a whole-`self` borrow conflict when a caller needs to pass another field's value alongside it).

- **One genuine subtlety worth flagging explicitly**: in Part 3.4, the reload loop's `continue` for `CHAIN_HEIGHT_OBJECT_ID` and reserved blobs means these objects are deliberately **not** inserted into `state` (the authenticated Merkle state tree) — only into the in-memory reload variables. This was a deliberate design choice made during the session: height and the other engine-state blobs are chain-level metadata, kept separate from the authenticated object state tree meant for user/contract objects. If you want these values to also be part of consensus-verified state (rather than purely a local persistence convenience), that would be a different, larger design decision than what's implemented here — flagging this explicitly so it isn't mistaken for an oversight.

- **The `matured.is_empty()` early-return in `process_matured_unbonding`** (Part 3.7) is correct: if `matured` is empty, `still_pending` is structurally identical to the original `self.unbonding`, so skipping persistence in that case is genuinely safe — no state was lost, just an unnecessary write avoided.

- **The gating on input-slice-non-empty in `apply_owned_delta`/`apply_attested_batch`** is intentionally imprecise in one respect: it's possible for an input slice to be non-empty while every entry gets filtered out by an internal ownership/sharding check, causing an occasional harmless redundant persist (rewriting an unchanged blob). This was a deliberate, acknowledged trade-off during the session — perfect precision would require more invasive per-iteration tracking that wasn't judged worth the complexity, since the cost is a redundant write, not a correctness issue.

- **No new contradictions or red flags surfaced in this final review.** The one thing I'd flag for your own judgment, not as an error but as a design point worth a second opinion: the "whole-collection blob, rewritten wholesale on every change" approach (Part 3.3's documented trade-off) means every single `fund`/`stake`/`unstake`/etc. call re-serializes and rewrites the *entire* `balances`/`stakes`/etc. map, not just the one account that changed. For a small number of accounts this is fine; if this chain is expected to reach many thousands of active accounts, this cost grows linearly with account count on every single mutation, and a genuine per-account object scheme (with a separately-persisted index of known addresses) would scale better. This was explicitly deferred as a "correct now, revisit if profiling shows it matters" decision, not silently assumed to be fine forever.

This is everything from this round, in full, without omission.

# Addendum to the Modification Guide — Everything Else From This Session, Captured in Full

This addendum covers everything from earlier in the session that the previous modification guide didn't include: the block-production open question, the shared IR foundation, the test smart contract, the ISA expansion work underneath it, the 5-frontend plan, and every other finding and piece of unfinished work. Nothing here has been re-verified since the sandbox crash — this is a full, honest reconstruction from what was established and verified earlier in the session, presented so you can apply and re-verify it yourself.

---

## Part 7: The Original, Still-Unresolved Question — Block Production

### 7.1 What was confirmed

A real node (`aevor-node`, built from this workspace) and the real `aevor` CLI were both built and run genuinely — not simulated. A counter contract was deployed against a real running node via `aevor contract deploy`, and returned a real, deterministic 32-byte address and a real transaction hash. The transaction was confirmed **admitted to the mempool** (the CLI's own response says so explicitly). Checking `aevor status transaction <hash>` afterward, even after waiting, even in `validator` mode, returned `included_at_height: null`.

**This means: submission genuinely works. Inclusion into a block does not, or does not happen automatically from just running the binary solo.**

### 7.2 What was investigated, and what was ruled in as the likely explanation

While investigating this, the genesis/height persistence bugs described in the main guide were discovered as a **necessary prerequisite**, not a direct fix for this symptom: a node whose own economic and height state resets on every restart cannot be trusted to reason about block production correctly, since any conclusion drawn from testing it would itself be unverifiable until that was fixed first. That is why the session's time went into the persistence fix before returning to this question — it was a deliberate, reasoned prioritization, not a derailment.

**What was NOT yet done, and remains the actual next step for this specific question:** reading the real consensus/orchestrator code to find out what genuinely triggers a round/block to be produced. The working hypotheses that were named but not yet checked against the code:
- A minimum transaction count threshold before a round triggers.
- A specific timer/trigger condition in the round-production logic.
- Whether a single, solo validator can genuinely finalize alone at all, or whether the consensus algorithm as implemented structurally requires multiple participating validators to reach quorum, even in a devnet/single-operator context.

### 7.3 The concrete next step, exactly as it should be picked up

Read `node/src/orchestrator/mod.rs` and whatever consensus-round-production code it calls into (in `aevor-consensus`), specifically to answer: **what condition must be true for a produced block to actually be finalized and committed, given a single validator?** Do this by reading the real code path, not by trying longer sleeps or more waiting — the session had already ruled out "just wait longer" as insufficient (a wait was tried and still returned `null`).

**A directly relevant piece of context for this investigation**, surfaced in the genesis-persistence work: the real, correct way to register a validator at genesis is `fund()` then `register_validator()` → `stake()` internally, which moves funds from balance into stake. If block production requires a minimum staked amount or a minimum number of registered, staked validators before a round can be considered valid, this connects directly to whether the `genesis_validators` configuration surface (Part 3 of the main guide, and Part 8.2 below) was ever actually exercised in the real node run that was tested — if no `genesis_validators` were configured in that run (which is likely, since the config-surface fix was one of the very things being investigated), the node may have had **zero genuinely staked validators**, which would fully explain why no block was ever produced: not a bug, but the honest, correct behavior of a consensus mechanism refusing to finalize with no real validator set.

**This should be re-tested** once the `genesis_validators` configuration surface (Part 8.2 below) is in place: configure a real genesis validator with real stake, run the node, deploy, and check `included_at_height` again before concluding anything further about round-triggering logic.

### 7.4 The explicit constraint on how to fix this, once found

The user was explicit and this must be honored precisely: **do not special-case or work around solo-validator operation in a way that would break correctness for multi-validator networks.** Whatever the real trigger condition for block production turns out to be, the fix must be genuinely correct for both N=1 and N>1 validator sets — not an `if validator_count == 1, skip the check` shortcut. If the investigation reveals that the consensus algorithm as designed genuinely cannot finalize with a single validator (e.g., it requires a real quorum/supermajority calculation that is structurally meaningless at N=1), that is a finding to report honestly, not a bug to hack around — in which case genuine multi-validator testing (potentially requiring separate machines/processes, which the user offered to help provision) may be the only way to verify block production at all.

---

## Part 8: The Shared IR Foundation — What Was Built, Fully

Before any of the 5 language frontends were started, a real, shared intermediate representation was built and genuinely verified, in a new crate: **`aevor-ir`**.

### 8.1 Why this exists, and its real design

Per the project's own `m6`/`m20` priorities: every language frontend (Move, Rust eDSL, WASM, Solidity/EVM, an optional AEVOR-native language) is meant to lower to one shared IR before that IR is lowered again to the real `aevor-vm` bytecode. This is the LLVM-style architecture the project's own checklist calls for. The crate was built with three real modules:

- **`lib.rs`** — the core IR types: `IrNode` (an expression/statement tree — literals, local get/set, binary/unary ops, `If`/`While`/`Return`, object read/write, cross-contract calls, TEE primitives), `IrFunction` (carries a `required_privacy` declaration), `IrModule`, and a real four-word object-id representation matching exactly how `ObjRead`/`ObjWrite`/`CallContract` already encode a 256-bit id as four stack words.
- **`verify.rs`** — real, working checks: a function using `TeeEnter`/`TeeAttest` must declare at least `PrivacyLevel::Private` (checked against the real, derived `Ord` on `PrivacyLevel`, and proven to detect TEE use nested inside `If`/`While` bodies, not just at the top level); local-index bounds checking (including nested inside `ObjectWrite`); call-target bounds checking.
- **`lower.rs`** — the actual compiler backend: walks an `IrNode` tree and emits real `aevor-vm` instructions, including genuine control-flow lowering for `If`/`While`/`Return` using a two-pass forward-patch mechanism (emit a placeholder jump target, remember its position, resolve the real instruction index once the surrounding code is laid out, patch it in).

### 8.2 Real bugs found and fixed while building this — each one matters and should be understood, not just trusted

**Bug 1 — `Ret` does not transfer control at all.** Confirmed directly by reading the interpreter: `Ret` only decrements `call_depth`, nothing else. The IR's `Return` lowering had assumed `Ret` would stop execution the way a real function return does; it doesn't. Fixed by making `Return` genuinely jump to the function's single exit point via the same forward-patch mechanism `If`/`While` use.

**Bug 2 — jumping to `program.len()` itself is rejected.** The interpreter's own `to_index` helper requires `idx < program_len`, with no "one past the end means stop" allowance. Fixed by adding a real, valid trailing `Nop` instruction as the genuine landing target for early returns.

**Bug 3 — `Call`/`Ret` never implemented real same-program function calling at all.** Confirmed by reading the interpreter: `Call` only incremented a depth counter and checked overflow — it never actually jumped anywhere. This is a real fix to `aevor-vm` itself (not just `aevor-ir`): a genuine return-address stack (`return_stack: Vec<u64>`, separate from the data stack) was added to the `Interpreter` struct. `Call` now pops a target address (matching `Jmp`'s convention), pushes the real return address, and jumps. `Ret` now pops the most recent return address and jumps there if one exists, falling through harmlessly (as before) if the return stack is empty — preserving backward compatibility for `path_classifier`'s existing use of `Call`'s mere presence as a "slow path" signal, and for a function's own natural top-level exit. Two pre-existing tests (`call_depth_overflow`, `call_ret_balances_depth`) needed updating for the new calling convention, and were fixed to construct genuinely valid jump-based call sequences rather than the old no-operand form. A new test was added proving a called function can do genuine work and correctly return control with its result intact (multiplying a value by 2 across an actual jump-out-and-back, not just an empty function immediately returning).

**Bug 4 — `lower_module`'s cross-function concatenation only shifted call targets, not each function's own internal jump targets.** When multiple functions are lowered independently and then concatenated into one combined bytecode stream (required because `aevor-vm`'s `Call` targets an absolute position in the *currently executing* program — there is no separate "call into a different program" primitive), each function's own `If`/`While`/`Return` jump targets (already resolved to positions relative to that function's own isolated start at 0) were never being shifted to account for where that function actually landed in the combined stream. This caused a genuine "jump out of bounds" abort the moment a function wasn't first in a module. Fixed by tracking every internal jump-target position alongside the existing call-target patches, and shifting all of them by each function's real base offset during concatenation. Proven with two tests: a genuine cross-function call (one function sets a value, calls a second function that doubles it and returns — proven to produce 42 through the real interpreter), and a second test specifically proving a *non-first* function's own `If` still resolves correctly once shifted.

**Bug 5 — `ObjectWrite`'s push order was backwards.** Confirmed directly against the real interpreter's `ObjWrite` handler, which pops `w3, w2, w1, w0, value` in that exact order (value pushed first/deepest, id words pushed after). The IR's lowering originally pushed the id words first and the value last — backwards. `ObjectRead` and `CallContract` were checked and confirmed already correct (they have no extra value to reorder, only the four id words). Fixed by reordering `ObjectWrite`'s lowering to push the value before the id words. This was caught specifically because a real end-to-end test (the counter contract, see Part 9) was written and run against the real interpreter with real object storage before ever being deployed — not assumed correct because it compiled.

### 8.3 The ISA additions underneath all of this

Two real additions were made to `aevor-vm` itself, both necessary before the IR could work at all:

**`St`/`Ldm` — completing the memory model.** Found that `self.memory` (used by the pre-existing `St`/`Alloc`/`Free` instructions) was write-only — nothing anywhere in the interpreter ever read it back. `St` previously only ever appended to memory with no way to address a specific slot. Confirmed zero real callers existed anywhere before changing its behavior. Fixed: `St` now pops an index then a value, stores at that index (growing memory with zeros as needed, aborting past a sane bound with a real error code), and a new `Ldm` instruction was added (pops an index, pushes the value there, or 0 if never written — matching `ObjRead`'s own "0 if it doesn't exist" convention). This is what makes local variables (`IrNode::LocalGet`/`LocalSet`, lowering to `Ldm`/`St` at a memory index equal to the local's slot number) work at all. One pre-existing test that exercised the old, incomplete append-only behavior directly was updated to the new two-operand semantics and strengthened to verify a genuine round trip.

**11 new instructions for a genuinely usable contract ISA** — `Mod`, `And`, `Or`, `Xor`, `Shl`, `Shr`, `Eq`, `Lt`, `Gt`, `Not`, `Dup`, `Swap`. Comparisons are genuinely unsigned throughout, matching every existing arithmetic op's own `wrapping_*` semantics — proven with a test using `u64::MAX` specifically to confirm unsigned comparison, not accidentally-correct signed behavior. `Not` exists specifically so it combines with `Eq`/`Lt`/`Gt` to derive `!=`/`<=`/`>=` without three more dedicated opcodes — proven by a test that actually derives `!=` from `Eq`+`Not`, not just asserting `Not` works in isolation. Shift-amount masking behavior (a shift of 64 or more is well-defined, not a panic) is tested explicitly. A pre-existing test-suite gap was found and fixed while extending the codec's own "round trips all instruction kinds" test: it was quietly missing 4 real, pre-existing instructions (`ObjRead`/`ObjWrite`/`CallContract`/`CurrentHeight`) despite its own name promising "all" — fixed alongside the 11 new ones.

**If you are implementing any of this yourself from scratch** (rather than pulling from a working checkout), the order matters: the `St`/`Ldm` memory-model fix and the 11-instruction ISA expansion must exist in `aevor-vm` before `aevor-ir`'s `lower.rs` can work, and the `Call`/`Ret` real-function-calling fix must exist before `lower_module`'s cross-function calling can work. All of this was, at the point of the crash, genuinely built, compiling, and passing its own test suite (26 tests in `aevor-ir` plus the additional `aevor-vm` tests for the ISA and memory-model work) — but has not been re-verified since.

---

## Part 9: The Test Smart Contract — Built and Genuinely Proven, Then Genuinely Deployed

### 9.1 The reference contract itself

A minimal, real reference contract — a counter with a single `increment` function — was built directly through `aevor-ir` (no frontend exists yet, so this is hand-constructed `IrModule`/`IrFunction`/`IrNode` values, not source code in any language). It reads a fixed, known object id (four words: `0, 0, 0, 42`), adds 1 to whatever value is there (0 if it's never been written), writes the result back, and returns the new value.

This was built as a real `.rs` example binary in the `aevor-ir` crate (`aevor-ir/examples/counter_contract.rs`), which constructs the module, verifies it, lowers it to real bytecode, encodes it via `aevor_vm::bytecode::BytecodeCodec::encode`, and writes the result to a file — ready for `aevor contract deploy`. A second example (`aevor-ir/examples/invoke_contract.rs`) does the equivalent for *invoking* an already-deployed contract at a given real address, computing the four u64 words from a hex address via real byte-slicing rather than manual hex-splitting (which is error-prone by hand — this was specifically built to avoid that class of mistake after a hard-coded, stale address from a previous run was caught as a real error during testing).

### 9.2 What was proven, in order, before ever touching a real node

1. **A genuine, complete end-to-end test inside `aevor-ir` itself**, proving the counter contract's real logic against real object storage (a real `ObjectStore` backed by `MemoryBackend`, a real `GatedObjectStore`, a real declared `ReadWriteSet`, executed via `execute_with_objects`): three sequential invocations against the *same* store genuinely increment 1, then 2, then 3 — each call reading back exactly what the previous one wrote. This is what caught Bug 5 (`ObjectWrite`'s push order) before it ever reached a real deployment.

2. **A real node binary and a real CLI binary were built** (`aevor-node`, `aevor`), not simulated.

3. **A real node process was started**, confirmed alive, confirmed genuinely binding its real TCP listener (checked directly in `/proc/net/tcp`, not assumed).

4. **The real network/environment distinction was investigated and clarified**, per an explicit question: the default network, if unconfigured, is hardcoded to `"mainnet"` in `NodeConfig::default()`. There is **no `--network` CLI flag** on the `aevor-node` binary — network selection only happens via a real TOML config file passed to `--config`, and the actual differences between `mainnet`/`testnet`/`devnet`/`enterprise` are hardcoded in `aevor-config/src/defaults/mod.rs`'s `{network}_defaults()` functions (differing minimum validator stake, maximum validators in the active set, blocks per epoch, and TEE attestation mode — see Part 10 below for the attestation-mode finding specifically). `devnet` has the lowest stake requirement and smallest active-set cap, and is the right choice for solo/local testing — but the actual test run that reached the mempool used the default (`mainnet`) config, since the `--network`/config-file mechanism was investigated but not yet exercised in that specific run.

5. **The real counter contract was deployed** via `aevor contract deploy` against the real running node, with the keystore passphrase correctly supplied via `AEVOR_KEYSTORE_PASSPHRASE` (a real security requirement discovered directly from the CLI's own error message on the first attempt, not assumed in advance). This returned a real, deterministic 32-byte address (confirmed to be exactly 64 hex characters) and a real transaction hash — genuinely admitted to the mempool.

6. **A real invoke bytecode file was generated** for that exact, freshly-deployed address using the `invoke_contract` example.

7. **Checking transaction status afterward is where Part 7 (block production) becomes the open question** — the deploy transaction never showed a non-null `included_at_height`.

### 9.3 What is left to do for the test contract specifically

- Once block production is understood and fixed/confirmed (Part 7), re-run the full deploy → wait for inclusion → invoke → wait for inclusion → confirm the counter's value sequence, end to end, for real.
- There is currently no CLI/REST command to query an arbitrary object's raw value directly (this was checked — `aevor status` has no object-query subcommand, and no direct "get object by id" CLI command exists). Confirming the counter's actual on-chain value after invocation would currently require either building a small dedicated query example (using `aevor_client::transport::TcpNodeConnection`'s real `query_object` method directly, mirroring the `counter_contract`/`invoke_contract` examples' own pattern) or adding a real CLI command for it. Neither was done.
- Once the pipeline is proven working, this reference contract should be documented and kept as the canonical "does the whole pipeline work" sanity check going forward, run before any frontend's own output is trusted.

---

## Part 10: The `AttestationMode` and `max_validators` Findings — Full Detail, Not Yet Acted On

These were investigated per an explicit question about testnet/devnet/mainnet differences and were **not started as fixes** — reported as findings only.

### 10.1 `max_validators` — confirmed dead code

`max_validators` (in `aevor-config/src/consensus/mod.rs`, defaulting to `256`) is **never read anywhere in the real codebase** outside its own definition file and the config-defaults tests. `register_validator` does not check against it. It is, today, effectively already uncapped — not by deliberate design, but by omission. Whether a real cap *should* exist is a genuine open design question depending on the actual consensus algorithm's messaging complexity at scale (e.g., whether it's a BFT-style protocol with O(n²) messaging that would make very large validator sets genuinely impractical) — this was not resolved, and no recommendation was made with confidence.

**If you want to act on this:** either (a) wire a real enforcement check into `register_validator` (rejecting registration once the active set is full — a real, if simple, fix), or (b) remove the field honestly if an uncapped validator set is the actual intended design, rather than leaving a config value that silently does nothing. The user's own instinct in the conversation ("max validators should be uncapped") leans toward option (b) or a very high/no practical cap, but this was not committed to as a decision — it's presented here as the open question it is.

### 10.2 `AttestationMode` — confirmed genuinely unwired, and the user's forward-looking point about testnet/devnet requiring production attestation

`AttestationMode` (`Local`/`Remote`/`Simulation`/`CrossPlatform`, in `aevor-config/src/tee/mod.rs`) is set differently per network preset in `aevor-config/src/defaults/mod.rs` (mainnet: production-required; testnet/devnet: simulation). **It is never read anywhere in the real codebase outside a single trivial equality test** (`aevor-tee/src/attestation/mod.rs`'s own test asserting the enum variants are distinct from each other). The real attestation-generation code (`aevor_tee::evidence::detect_platform`) does something entirely separate and already sound on its own terms: it checks real OS-level interfaces per hardware platform (Nitro, SGX, SEV, Keystone, TrustZone in that order) and returns `None` if no real hardware is detected — it does not consult the `AttestationMode` config value at all.

**This means the honest answer to "review simulation vs production attestation and ensure they're wired together cleanly" is: there is currently nothing to reconcile, because the config-level simulation/production distinction was never connected to the real code path in the first place.** The real, working hardware-detection code already does the correct thing (use real hardware if present, otherwise honestly report no attestation is available) independent of this unwired config field.

**The user's explicit, forward-looking instruction, captured precisely so it isn't lost:** simulation-mode attestation being accepted on testnet/devnet is fine *for now*, but should not remain the permanent state — testnet and devnet should eventually also move to requiring full production attestation, not stay permanently on simulation while only mainnet is held to the real standard. Additionally, the user was explicit that the *simulation* attestation code itself is understood to be **older, prior work that predates more recent production-attestation work**, and needs its own dedicated review to confirm it is still accurate/up to date relative to whatever the current, real production attestation logic actually does — this review was not performed. This is real, explicit, unfinished work: a dedicated pass reading both the simulation-path code and the current production-path code side by side, confirming they represent a consistent, current understanding of the same underlying hardware/attestation model, is still owed.

**Recommended next steps, not yet started:**
1. Read the simulation-mode attestation code in full (likely in `aevor-tee`, wherever a non-hardware-backed attestation report is synthesized for testing) and compare it against the current, real `evidence::detect_platform`/production attestation path to confirm they're still mutually consistent, given the user's note that the simulation code may predate more recent production work.
2. Decide, and then implement, either: (a) genuinely wire `AttestationMode` into the real attestation code path so the config value does something (e.g., `detect_platform` or its caller checks the mode and refuses to fall back to simulation when `Local`/`Remote`/`CrossPlatform` is configured, only allowing the simulation fallback when `Simulation` is explicitly set) — this would also be the mechanism for eventually flipping testnet/devnet to require production attestation, as the user wants for the future; or (b) remove `AttestationMode` honestly if, after review, it's concluded that hardware detection alone should be the only real axis and a separate mode enum doesn't add genuine value.
3. Whichever is chosen, this connects directly to the user's stated future direction: testnet/devnet should eventually require production attestation too, not remain permanently on simulation.

---

## Part 11: The 5-Frontend Plan — What Was Decided and What Was Not Yet Started

### 11.1 The real, confirmed state of every planned frontend, established before any frontend work began

This was investigated thoroughly and is important context: **`aevor-move`'s existing compiler is entirely fake.** `MoveCompiler::parse`, `type_check`, and `verify` each unconditionally return `Ok(...)` with an empty `Vec::new()` payload regardless of input — there is no lexer, no parser, no type checker, no code generator anywhere in the crate, and no parsing-library dependency (`nom`, `pest`, or similar) at all. `parse`'s own doc comment falsely claims it "returns an error if the source contains syntax errors" — the implementation never checks for syntax at all. This had been marked `◐ built, off-path` in the project's own checklist, which was itself a wrong mark, not merely an optimistic one — it was corrected to reflect reality. The other two priority frontends (Rust eDSL, WASM path) have **no starting point whatsoever** — no crate, no scaffolding, nothing.

### 11.2 The decision on how to proceed, and why

Given this, and given the explicit standing rule against fake/placeholder work, the plan settled on was: build the real shared foundation first (Part 8 — done), prove it works with a real reference contract (Part 9 — done through the deploy stage), and **only then** build the frontends genuinely, one at a time, rather than attempting all 5 simultaneously in a way that would risk producing more scaffolding like `aevor-move`'s existing, fake compiler.

**Move was named as the first frontend to build**, per the project's own stated `m20` priority (which lists Move + Rust eDSL + WASM core as the first three, ahead of Solidity/EVM and an optional AEVOR-native language), with `aevor-move`'s existing fake crate as the real target to be replaced — not extended or patched around, but genuinely rebuilt with a real lexer/parser/type-checker/lowering pipeline connecting to the now-real, proven `aevor-ir` foundation.

### 11.3 What was NOT done — this is the honest, complete state

**No frontend work has actually started.** No lexer was written for Move. No parser. No type-checker. The `aevor-move` crate's fake `parse`/`type_check`/`verify` functions still exist exactly as described in 11.1 — they were identified and the checklist mark was corrected, but the functions themselves were not touched or replaced. Rust eDSL and WASM have no code at all. Solidity/EVM and the optional AEVOR-native frontend were not investigated further than the original scope-finding pass.

**This is the single largest piece of remaining work from the entire session.** Building even one real, minimal frontend — genuinely parsing a real (even if deliberately small) subset of a real language, type-checking it against that language's own rules, and lowering it to real `aevor-ir` — is substantial, multi-session work in its own right. It should not be attempted as a quick patch; it deserves the same "build the smallest real, honest thing, verify it thoroughly with real tests before claiming it works" discipline that every other piece of this guide followed.

### 11.4 Recommended starting point when this is picked back up

Given `aevor-ir`'s real, proven foundation now exists (Part 8), the concrete next step is: choose which frontend to build first (Move, per the project's own priority, though a case could be made for Rust eDSL being more tractable first since it could lean on an existing, real Rust-parsing crate like `syn` rather than needing a parser written entirely from scratch — this trade-off was not resolved and should be a starting decision, not an assumption), then build a genuinely minimal but real parser for a deliberately small subset of that language (e.g., function declarations, integer arithmetic, `if`/`while`, local variables, and calls to the object-read/write/cross-contract primitives `aevor-ir` already supports), type-check that subset against the source language's own real rules, lower to `aevor-ir`, and prove the whole pipeline — source text in, real bytecode out, executed correctly through the real interpreter — with the same rigor as the counter contract in Part 9, before calling any of it done.

---

## Part 12: Full Cross-Check — Confirming Nothing From the Session Was Missed

Re-reading the entire session once more against this addendum and the main guide:

- **Genesis/height/economic-state persistence** — fully covered in the main guide (Parts 1–6).
- **Block production / the original open question** — covered here in Part 7.
- **The shared IR foundation and the ISA/memory-model fixes underneath it** — covered here in Part 8.
- **The reference test contract, built and deployed** — covered here in Part 9.
- **`max_validators` and `AttestationMode`** — covered here in Part 10, including the user's explicit forward-looking instruction about testnet/devnet eventually requiring production attestation, and the explicit note that the simulation code needs review against more recent production work.
- **The 5-frontend plan** — covered here in Part 11, with an honest statement that no frontend code has actually been written yet.
- **`slashing_history`, `code_registry`, `trust_roots`, `validator_info`, and the disk-space investigation** — already covered in the main guide's Parts 2.5–2.8 and 5.
- **The Move CLI, node CLI, and general CLI work from earlier in the broader session** (deploy/invoke commands, balance queries, transaction-status queries) — these were built and working prior to this persistence investigation and are not part of what broke or needs re-verification; they are what was *used* to test the counter contract in Part 9, and remain real, working infrastructure.

Nothing else from the session's own record surfaces as missing from either document. This addendum, combined with the original modification guide, represents the complete, full state of everything found, fixed, tested, and left to do.

# Second Addendum — TEE-as-a-Service Wiring (`z12`), `aevor-storage`'s Full Role, and Smart-Contract Integration

This continues directly from the previous two documents. Nothing here has been re-verified since the crash — this is a full, honest reconstruction of what was established, so you can apply and re-check it yourself.

---

## Part 13: `z12` — Wiring `aevor-tee::service` Into node/api

### 13.1 What was found before any wiring began

`aevor-tee::service` is real, existing code — not scaffolding. It has `ServiceMeshCoordinator`, `TeeServiceAllocator`, `TeeServiceRequest`/`TeeServiceResponse`/`TeeServiceHandle`, and related types, with a real test suite already passing. But before wiring it into the node, `TeeServiceAllocator::allocate()` was read directly and found to have a genuine, structural bug: it hardcoded every allocation's handle id to the same constant (`Hash256([1u8; 32])`), meaning every allocation this allocator ever granted was indistinguishable from every other one, and it always reported `provider_validator: Hash256::ZERO` regardless of which provider was actually matched — not a lazy placeholder, but structural: `ServiceCapability` had no field to even record who a provider was.

### 13.2 The fix, made before any node-level wiring

`ServiceCapability` gained a real `provider: ValidatorId` field. `allocate()` was changed to take `&mut self` (needed for a genuine counter) and now generates a real, unique handle id via a monotonic sequence counter hashed together with the request and the matched provider (domain-separated, tamper-evident) — proven with a test that allocates twice for the identical request and confirms the two handles are genuinely different. The response now reports the real matched provider instead of the placeholder. This was checked for real callers first (confirmed zero existed anywhere in the workspace) before changing the signature, so it was safe to do.

### 13.3 The actual node/api wiring — built following the same ownership-proof standard as every other mutation in this codebase

A validator's capability declaration must be cryptographically proven, not claimed — matching how staking already works. `SignedTeeProviderRequest` was built, mirroring `SignedStakeRequest`'s exact pattern (a `MultiPublicKey`, the declared capability fields, a nonce, a signature, with `signing_bytes`/`sign`/`verify_and_derive_address` methods). `aevor-tee` was added as a dependency of `aevor-client` (needed for the request type to reference `aevor_tee::service` types) and confirmed already present in `node`.

Wired through the full stack:
- `NodeRequest::RegisterTeeProvider(SignedTeeProviderRequest)` / `NodeRequest::AllocateTeeService(TeeServiceRequest)` and their corresponding `NodeResponse` variants added to the wire protocol.
- Both dispatched through `process_write` (not `process_read`) — correctly, since both genuinely mutate state: registration adds a provider, allocation advances the real counter from 13.2.
- `register_tee_provider`/`allocate_tee_service` added to the `NodeConnection` trait and implemented for all 6 real implementors (`EngineConnection`, `TcpNodeConnection`, and 4 test fakes across the REST/gRPC/GraphQL layers).
- `NodeEngine` gained a real `tee_allocator: TeeServiceAllocator` field and `register_tee_provider`/`allocate_tee_service` methods that verify the signature (via `verify_and_derive_address`) before registering — a registration with a tampered signature is genuinely rejected, not silently accepted.
- REST routes: `POST /tee/register` and `POST /tee/allocate`, gated with `Write` scope (matching `/tx`'s own gating), plus `RestBridge::register_tee_provider`/`allocate_tee_service` and their async wrappers.
- CLI commands: `aevor tee register` and `aevor tee allocate`, with real string-to-enum parsing for service type (`compute`/`storage`/`edge-delivery`/`analytics`/`deployment`/`multi-party-computation`) and platform (`intel-sgx`/`amd-sev`/`arm-trustzone`/`riscv-keystone`/`aws-nitro`), tested against every real variant plus rejection of unknown values.

### 13.4 What was proven, not just compiled

A real test over an actual TCP connection: a provider registers with a genuine signature, a client allocates from it, and the response reports the real signer's address (not a placeholder) — proving the fix from 13.2 through the whole stack, not just the allocator in isolation, by allocating twice and confirming the handles differ. A separate test confirms a registration tampered with after signing is genuinely rejected. Real HTTP-level tests over `axum::Router::oneshot` for both routes. A real CLI-level test confirming an unrecognized service type is rejected locally before ever attempting to connect.

### 13.5 What is NOT done for `z12`

- No test exists proving a real dApp or smart contract can actually *invoke* an allocated TEE service and get real work done inside it — everything proven is registration and allocation (getting a handle), not exercising the handle to run something. This is the real remaining gap: **allocation gives you a handle; nothing yet uses that handle to actually dispatch work into a TEE-backed service and get a result back.**
- No investigation was done into how an allocated service's *handle* connects back to `aevor-vm`'s own `TeeEnter`/`TeeExit`/`TeeAttest` instructions (used by contracts, including in the `aevor-ir` work in Part 8) — whether a contract calling `TeeEnter` is meant to be the same TEE context as a `z12`-allocated service, a related-but-distinct context, or something not yet connected at all. This is a real, open architectural question, not something quietly assumed to be fine.
- No pricing/payment settlement was wired — `ServiceCapability.price_per_request_nano` exists and is populated, but nothing charges a requestor when a service is actually used (only allocation was built, not usage-based billing).
- `ServiceMeshCoordinator` (the broader multi-provider mesh coordination type mentioned as existing in `aevor-tee::service`) was not wired into anything — only the single-request `TeeServiceAllocator` path was connected to node/api.

---

## Part 14: `aevor-storage`'s Full Role — Consolidated

This draws together everything established about `aevor-storage` across the session, since it's now directly relevant to both the persistence fix (main guide) and to how TEE-as-a-Service and smart contracts should eventually use it.

### 14.1 What it genuinely is

Per the project's own README: "durable log-structured persistence and authenticated state (selective Merkle strategy)." This is the single foundational storage layer for the chain itself — validators, real objects, and (per the fix in the main guide) now also engine-level economic/consensus state (`balances`, `stakes`, etc., persisted as reserved-id blobs through the exact same `ObjectStore`/`LogBackend` mechanism).

### 14.2 What it is explicitly NOT

It is not the same thing as the dApp-facing "TEE Storage" product referenced elsewhere in the checklist (used by, e.g., a git-hosting dApp storing repos as encrypted objects, or a media-CDN dApp) — that is a separate, higher-level product built *on top of* this foundation via `aevor-tee`'s service layer (the same `z12` work in Part 13), not the same crate or same concern.

### 14.3 What was ruled out as NOT already solving the persistence problem, and why this matters going forward

Three candidate mechanisms inside `aevor-storage`/adjacent crates were checked and found not to be reusable, real mechanisms:
- `aevor-storage::snapshots` — genuinely non-functional scaffolding (no method to actually build or apply a snapshot from real state).
- `aevor-consensus::checkpoint` — solves a different problem (finality proofs, light-client fast sync), not restart persistence.
- `aevor-storage::versioned` — in-memory MVCC for concurrent transaction versions, not durable cross-restart storage.

**This is directly relevant to `z12` and future TEE-service work**: if `TeeServiceAllocator`'s own state (registered providers, allocation counters) needs to survive a node restart — and it very likely should, for the same reason `balances`/`stakes` did — it has the exact same in-memory-only problem as everything in the main guide, and has not been checked. **This was not investigated and is a real, open gap**, not something concluded to be fine.

### 14.4 What is left to investigate around `aevor-storage` specifically

1. **Does `TeeServiceAllocator`'s state (registered providers, the allocation sequence counter) survive a restart?** Based on the pattern found everywhere else in this session, the honest default assumption should be "probably not, until checked" — `TeeServiceAllocator` lives as a field on `NodeEngine` (`tee_allocator: TeeServiceAllocator`) alongside every other field that turned out to be unpersisted. This needs the exact same treatment as Part 3 of the main guide: check its real fields, determine if they're plain in-memory collections, and if so, extend the same reserved-blob persistence pattern to it.
2. **Whether `aevor-storage`'s real `ObjectStore` is the right, sole backing for TEE-as-a-Service's own data needs** (e.g., large binary blobs for a storage-service dApp), or whether the dApp-facing "TEE Storage" product (built on `aevor-tee`) is meant to have its own, separate backing that only *conceptually* sits on top of `aevor-storage` without literally routing through the same `ObjectStore` instance a validator's own economic state uses. This was not resolved — it's a real architectural question about resource isolation (should a dApp's storage-service usage share the same physical log/store as consensus-critical validator state, or should there be a deliberate separation for load-isolation or security reasons?).

---

## Part 15: What's Left for Smart Contracts to Actually Call TEE-as-a-Service — the Real, Open Integration Gap

This is the most direct answer to "what's left for smart contracts to call these TEE-as-a-service things," and the honest answer is: **the connection between contract-level TEE primitives and the `z12` service-allocation layer does not exist yet, and was not investigated.**

### 15.1 What exists on the contract/bytecode side

`aevor-vm`'s real instruction set (extended in Part 8 of the first addendum) includes `TeeEnter`, `TeeExit`, `TeeAttest` — real instructions a contract's bytecode can execute, and `aevor-ir`'s `IrNode` has corresponding `TeeEnter`/`TeeExit`/`TeeAttest` variants that lower directly to them. `aevor-ir`'s `verify.rs` enforces that a function using these must declare at least `PrivacyLevel::Private`.

### 15.2 What exists on the service-allocation side

`z12` (Part 13) gives a validator a way to register as a TEE service provider, and gives a caller a way to request an allocation and get back a real, signed-provider-backed handle (`TeeServiceHandle`).

### 15.3 The gap — these two things are not connected

Nothing was built or investigated connecting a contract's own `TeeEnter` (executed as part of that contract's own bytecode, inside the interpreter's own TEE-context tracking, i.e., `self.attested`/`tee_active` state on the `Interpreter`) to `z12`'s `TeeServiceHandle` (a token representing an allocated, *external* service from a registered provider). These appear to be two different notions of "TEE" in the current codebase:

- **Contract-level `TeeEnter`**: the contract's *own* execution enters a confidential/attested mode within the same interpreter instance running that contract — this is about the contract protecting its own execution/data.
- **`z12`'s allocated service**: a *separate* validator (the "provider") offers a TEE-backed service (compute, storage, edge delivery, analytics, deployment, or MPC) that some other party can request an allocation from — this is about delegating work to someone else's TEE infrastructure.

**Whether a contract should be able to, from inside its own bytecode, request a `z12` allocation and then dispatch work into it (i.e., a contract-level equivalent of `CallContract` but targeting an allocated TEE service handle instead of another deployed contract's address) was never designed, investigated, or built.** This is real, substantial, unstarted design and implementation work — not a small wiring gap. It would likely require:

1. A new IR node type and corresponding `aevor-vm` instruction (something like `CallTeeService`, parallel to how `CallContract` already works) that a contract could use to invoke a previously-allocated service handle.
2. A decision on how the handle itself gets into the contract's hands — is it passed as a transaction argument (the caller allocates first via the existing `z12` RPC/CLI path, then includes the resulting handle id in a subsequent contract call), or can a contract allocate one for itself mid-execution (which would mean `TeeServiceAllocator`'s `allocate()` — a mutating operation — being callable from inside contract execution, which has real implications for gas metering, determinism across validators re-executing the same transaction, and whether allocation itself needs to be deterministic/reproducible when multiple validators independently verify the same block).
3. Real settlement/billing (Part 13.5) so that a contract-triggered service call actually charges someone, since right now allocation has a price field that's populated but never charged.
4. Verification that **using an allocated service and getting a result back is itself deterministic across validators** — this is a genuinely hard, unresolved question: if a TEE-backed service produces a result (e.g., an edge-delivery confirmation, an analytics computation), every validator re-executing that transaction must arrive at the same result for consensus to hold, which likely means the *result* needs to be attested/proven in a way that's verifiable by validators who didn't themselves run the service, not just trusted from whichever validator happened to make the call. This determinism question was not investigated at all and is likely the single hardest remaining piece of this entire integration.

### 15.4 The honest summary for Part 15

This is not a "small amount left" situation. Registration and allocation (`z12`) are real and proven. Contract-level TEE execution primitives (`TeeEnter`/`TeeExit`/`TeeAttest`) are real and proven, separately. **The bridge between them — a contract actually calling into an allocated TEE service and consuming its result in a way that's safe, priced, and deterministic across a validator set — is entirely unbuilt and was not designed even at a conceptual level during this session.** This should be treated as its own, dedicated, multi-step piece of work, likely requiring the same level of care (find the real bug before building on top of assumptions, prove each piece with real tests before trusting the next) as everything else in this guide — not something to bolt on quickly.

---

## Part 16: Final Consolidated "Everything Left" List, Across All Three Documents

To avoid anything being lost across documents, here is every open item from the full session, gathered in one place:

1. Re-run and confirm the 4 genesis/height persistence tests, plus a full `node` regression, plus workspace check and clippy (main guide, Parts 4–5).
2. `slashing_history` persistence — full investigation and fix (main guide, Part 2.5).
3. `code_registry`, `trust_roots`, `validator_info` — classify each as needing the same fix or genuinely fine as-is (main guide, Part 2.6).
4. `event_bus`, `sharding`, `tee_allocator` (the `NodeEngine` field, not the `z12` allocator internals) — deliberate, confirmed second opinion, not just an assumption (main guide, Part 2.7).
5. Commit everything — nothing from the persistence work is in git yet.
6. Block production — read the real consensus/orchestrator round-trigger code; re-test with a real, staked `genesis_validators` configuration in place first, since a validator set with zero real stake may fully explain the `included_at_height: null` result on its own (first addendum, Part 7).
7. The `genesis_validators` configuration surface itself — add the real `NodeConfig` field / CLI flag now that genesis-gating makes it safe (main guide's own proposed step 3, referenced but not yet built as of the crash).
8. `max_validators` — decide and either enforce or honestly remove (first addendum, Part 10.1).
9. `AttestationMode` — wire it to something real or remove it; separately, review the simulation-mode attestation code against current production-attestation code for staleness, per the user's explicit forward-looking instruction that testnet/devnet should eventually require production attestation too (first addendum, Part 10.2).
10. The 5 language frontends — none started; Move (or possibly Rust eDSL first, given `syn` availability) is the recommended starting point now that `aevor-ir` is real and proven (first addendum, Part 11).
11. Query tooling for arbitrary object values (no CLI/REST command exists yet) — needed to actually confirm the counter contract's on-chain value once block production works (first addendum, Part 9.3).
12. `z12` — no test exists proving an allocated TEE service handle is actually usable for real work; no pricing/settlement; `ServiceMeshCoordinator` unwired (this document, Part 13.5).
13. `TeeServiceAllocator`'s own restart-persistence — never checked, likely has the same gap as everything in the main guide (this document, Part 14.4.1).
14. The architectural question of whether TEE-as-a-Service data should share `aevor-storage`'s `ObjectStore` with core validator state or be deliberately separated (this document, Part 14.4.2).
15. The contract-to-TEE-service bridge — entirely unbuilt, including the hard, unresolved determinism question about validators reproducing TEE-service results consistently (this document, Part 15).

This is everything, across all three documents, without omission.
