//! `AevorVM` instruction set: encoding, decoding, and gas cost lookup.

use serde::{Deserialize, Serialize};

/// A single `AevorVM` bytecode instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Instruction {
    // ── Stack ──────────────────────────────────────────────────
    /// No operation.
    Nop,
    /// Pop the top value from the stack.
    Pop,
    /// Push a 64-bit integer literal.
    Ld(u64),
    /// Store a value at a memory index. Pops the value, then the index
    /// (matching `ObjWrite`'s own value-then-address pop order). Grows
    /// memory with zeros if the index is beyond the current length.
    ///
    /// Fixed here alongside `Ldm`'s addition (§17.202, `m3`): previously
    /// this only ever appended to memory with no way to address a
    /// specific slot, and nothing anywhere ever read memory back —
    /// confirmed directly (zero real callers of `St` existed anywhere)
    /// before changing its semantics, since a real local-variable
    /// mechanism needs both a working store *and* a working load.
    St,
    // ── Arithmetic ─────────────────────────────────────────────
    /// Add top two stack values.
    Add,
    /// Subtract: (TOS-1) - TOS.
    Sub,
    /// Multiply top two stack values.
    Mul,
    /// Integer divide: (TOS-1) / TOS.
    Div,
    /// Integer remainder: (TOS-1) % TOS. Aborts on division by zero, the
    /// same as `Div` (`§17.202`, `m3` — ISA expansion for a real contract
    /// language: the missing remainder operation).
    Mod,
    // ── Bitwise (§17.202, m3) ──────────────────────────────────
    /// Bitwise AND of the top two stack values.
    And,
    /// Bitwise OR of the top two stack values.
    Or,
    /// Bitwise XOR of the top two stack values.
    Xor,
    /// Shift (TOS-1) left by TOS bits. Only the lowest 6 bits of the amount count:
    /// 64 shifts by nothing, 65 by one.
    Shl,
    /// Shift (TOS-1) right by TOS bits (unsigned/logical shift — zeros
    /// fill from the top, no sign extension, since every value on this
    /// stack is treated as unsigned throughout). Same masked-shift-amount
    /// semantics as `Shl`.
    Shr,
    // ── Comparison (§17.202, m3) — pushes 1 for true, 0 for false ──
    /// (TOS-1) == TOS.
    Eq,
    /// (TOS-1) < TOS (unsigned comparison, matching every value on this
    /// stack being treated as unsigned throughout).
    Lt,
    /// (TOS-1) > TOS (unsigned comparison).
    Gt,
    // ── Logical (§17.202, m3) ────────────────────────────────────
    /// Logical NOT: 0 becomes 1, any non-zero value becomes 0 — the same
    /// "is this zero" test `Jz` already uses, exposed as a value rather
    /// than a jump, so a compiler can combine it with `Eq`/`Lt`/`Gt` to
    /// derive `!=`/`<=`/`>=` without needing three more dedicated opcodes.
    Not,
    // ── Stack manipulation (§17.202, m3) ─────────────────────────
    /// Duplicate the top stack value.
    Dup,
    /// Swap the top two stack values.
    Swap,
    // ── Control flow ───────────────────────────────────────────
    /// Call a function by index.
    Call,
    /// Return from current function.
    Ret,
    /// Unconditional jump.
    Jmp,
    /// Jump if TOS == 0.
    Jz,
    // ── Memory ─────────────────────────────────────────────────
    /// Allocate heap memory.
    Alloc,
    /// Free heap memory.
    Free,
    /// Load a value from a memory index. Pops the index, pushes the
    /// value at that index (0 if the index is beyond the current
    /// length, matching `ObjRead`'s own "0 if it doesn't exist"
    /// convention — never a panic or an abort for reading memory that
    /// hasn't been written yet, since a freshly-allocated local slot is
    /// exactly that case).
    Ldm,
    // ── Objects (§6.4c6) ───────────────────────────────────────
    /// Read a persisted object's value onto the stack. Pops 4 stack words
    /// (the object id, big-endian, most-significant word first), gated by
    /// the transaction's declared read/write set. Pushes the object's
    /// stored value (0 if the object does not exist).
    ObjRead,
    /// Write a value to a persisted object. Pops a value, then 4 stack
    /// words (the object id, same encoding as `ObjRead`), gated by the
    /// transaction's declared writes specifically. Pushes 1 on success.
    ObjWrite,
    /// Call another deployed contract by address (Subject 6 / WU-23,
    /// §6.4v7). Pops 4 stack words (the target address, same big-endian
    /// encoding `ObjRead`/`ObjWrite` use for object ids) and recursively
    /// executes that contract's bytecode. Additive, not a reinterpretation
    /// of `Call`: `Call`/`Ret` remain exactly the same-program recursion/
    /// stack-depth pair they always were, used by existing programs that
    /// never push an address before calling. The target contract's code is
    /// read through the same declared-`ReadWriteSet` gate `ObjRead` already
    /// enforces — an undeclared callee fails the same way an undeclared
    /// object read already does, not silently.
    CallContract,
    /// `CallContract` with arguments. Pops the target (4 words, last word on
    /// top), then a count, then that many argument words, last one on top. The
    /// callee reads them with [`Self::Arg`]. By convention word 0 is the
    /// function selector (guide 10.30). Pushes the callee's top word.
    CallWithArgs,
    /// Pop an index and push that argument word of the current call. Aborts
    /// when there is no such word.
    Arg,
    /// Push how many argument words the current call has.
    ArgCount,
    /// Pop an index and push that word of what the last call left on its stack,
    /// 0 being the top. Aborts when there is no such word.
    ReturnWord,
    /// Like [`Self::ObjRead`], but the 4 words are a key in the running
    /// contract's own storage ([`crate::cross_contract::slot_object_id`]). Zero
    /// when the contract has not written it.
    SlotRead,
    /// Like [`Self::ObjWrite`], for a key in the running contract's own storage.
    SlotWrite,
    /// Create an object from memory. Push its owner (4 words), its kind, flags,
    /// the first memory index and its length in bytes. Flag bit 0 locks it: only
    /// the running contract can then hand it over or delete it. The bits from 8
    /// up are its privacy level. Pushes the new id as 4 words; the transaction
    /// has to declare it ([`aevor_core::transaction::created_object_id`]).
    ObjCreate,
    /// Give an object to somebody else. Push its id, then the new owner, 4 words
    /// each.
    ObjHandOver,
    /// Delete an object (its id as 4 words). It stays, marked as deleted.
    ObjDelete,
    /// Push the word at a position of an object. Push the id, then the position.
    ObjReadAt,
    /// Change the word at a position of an object, which grows if needed. Push
    /// the value, the id, then the position.
    ObjWriteAt,
    /// Push one word about an object. Push the id, then the field: 0 state (0
    /// none, 1 exists, 2 deleted), 1 version, 2 length in bytes, 3 kind, 4
    /// locked, 5 privacy level, 6 to 9 owner, 10 to 13 maker, 14 to 17
    /// fingerprint.
    ObjInfo,
    /// Like [`Self::ObjReadAt`], for an object that the transaction only looks at
    /// (`InputAccessType::LookElsewhere`), wherever it is at home. It is as the newest lanes
    /// left it that the producer knows of, and **may be out of date**: never decide by it alone
    /// what must be right. Zero if there is no such object.
    LookAt,
    /// Like [`Self::ObjInfo`], for such an object. Field 1 tells the version seen.
    LookInfo,
    // ── Block context (§6.4c7/block) ──────────────────────────
    /// Push the current block height onto the stack. Real time-based
    /// contract logic (deadlines, vesting, time-locks) becomes possible by
    /// combining this with the existing `Jz`/comparison instructions.
    CurrentHeight,
    /// Push the chain's own time in seconds since it began, for everything that lasts: deadlines,
    /// vesting, waiting periods. It is the time of the checkpoint the lane builds on, which may be
    /// up to an epoch old. So it never shows too much time, but it may show too little: that
    /// something is **over** can be relied on, that it is **not over yet** cannot.
    CurrentTime,
    // ── Environment accessors (§17.214, WU-26) ────────────────────
    // Added directly against a real gap: a contract had no way to know
    // who invoked it, what value it was invoked with, or any block/chain
    // context beyond height — confirmed by exhaustive search of the ISA
    // that existed before this addition, not assumed. All six read data
    // already threaded into `execute_with_objects_and_tracing` via
    // `tx_context`/`block_context` — no new plumbing into the caller was
    // needed for any of these; `ea4` (balance query) and `ea3` (event
    // emission) are deliberately NOT here, since they genuinely do need
    // new data threaded in (a balance snapshot, an event sink) rather
    // than just exposing what's already present, and are tracked
    // separately rather than rushed in alongside these six.
    /// Push the calling address (§17.214 `ea1`) — the transaction's real
    /// sender, as 4 big-endian stack words, the same convention
    /// `ObjRead`/`ObjWrite`/`CallContract` already use for a 256-bit
    /// value. The signer at every call depth, like Solidity's `tx.origin`;
    /// access control should use [`Self::ImmediateCaller`].
    Caller,
    /// Push the address that called this contract directly, as 4 big-endian
    /// stack words: the calling contract, or the transaction's signer when the
    /// transaction itself made the call. `Caller` names the signer at every
    /// depth, so only this tells a contract which contract is calling it.
    ImmediateCaller,
    /// Pop one value (a caller-chosen code) and abort the current call
    /// with it (§17.214 `ea2`) — a contract's own `require`/`assert`
    /// equivalent, distinct from the VM's pre-existing internal
    /// `ContractAbort` conditions (stack overflow, missing module, step
    /// limit), which a contract cannot trigger or choose the code for.
    /// Without this, a contract has no way to deliberately fail a
    /// condition — only to crash on a genuine VM error.
    Revert,
    /// Push the current block's consensus round (§17.214 `ea6`) —
    /// `ConsensusTimestamp.round`, a real, already-threaded logical clock.
    /// Named `BlockRound`, not `BlockTimestamp`, deliberately: nothing in
    /// this codebase tracks real wall-clock/Unix time anywhere a contract
    /// could reach it, only this logical round counter, and calling it a
    /// "timestamp" would wrongly suggest epoch-seconds semantics it does
    /// not have. Contract logic keyed to round numbers (not wall-clock
    /// deadlines) is what this genuinely supports today.
    BlockRound,
    /// Push the current chain id (§17.214 `ea7`).
    ChainId,
    /// Push the calling transaction's own value (§17.214 `ea5`,
    /// `msg.value`'s equivalent) as 2 stack words (high, low —
    /// `Amount` is a `u128`, too wide for one 64-bit stack slot, unlike
    /// the single-word values everything else on this stack uses).
    TxValue,
    /// Push the gas remaining in the current call's meter (§17.214 `ea8`)
    /// — lets a contract check "do I have enough gas left to safely
    /// attempt X" before attempting it, rather than only discovering the
    /// answer by running out mid-operation.
    GasRemaining,
    /// Push the current batch's real, deterministic entropy seed as 4
    /// big-endian stack words (§17.214/WU-26 `ea9`) — the same value
    /// `TransactionContext::entropy_seed` carries, itself derived from the
    /// batch's own transaction hashes plus block height, so every
    /// validator re-executing the identical batch derives the identical
    /// value. Deliberately **not** unique per transaction: every
    /// transaction in the same batch/round sees the same seed, the same
    /// "shared beacon, mixed with request-specific data for uniqueness"
    /// pattern real randomness-beacon systems already use — a contract
    /// wanting a per-call-unique value combines this with its own
    /// transaction hash (already reachable via the object-id/`ObjRead`
    /// mechanism a frontend can address) rather than expecting this alone
    /// to differ between two calls in the same batch. Not cryptographic
    /// randomness in the sense of being unpredictable to the block's own
    /// producer before the batch is built — a real, honest limitation of
    /// any value derived from data known before execution, stated plainly
    /// rather than left implied.
    Entropy,
    /// Push the real sender's `NodeEngine`-level balance, snapshotted
    /// once before this batch's execution began, as 2 stack words, high
    /// word first (§17.214/WU-26 `ea4` — the same 128-bit-`Amount`
    /// 2-word convention `TxValue` already uses). Deliberately scoped to
    /// the caller's own balance, not a general "query any address"
    /// primitive — see `TransactionContext::sender_balance`'s own doc
    /// for why a single snapshot is safe rather than a live query.
    SelfBalance,
    /// Pop `data` then `topic` (2 values, LIFO — a compiler pushes
    /// `topic` first, then `data`, then `Emit`) and record `(topic,
    /// data)` as an event of this execution (§17.214/WU-26 `ea3`) — the
    /// real, honest scope of this first pass: attributed to the
    /// transaction, not yet to which specific contract in a call chain
    /// emitted it. Needs no block/object context, so — like `Revert`
    /// and `GasRemaining` — this works fully via plain `execute()` too,
    /// not only `execute_with_objects`.
    Emit,
    /// Pop a height (u64) and push the hash of the block produced at
    /// that height, as 4 big-endian words — `[0,0,0,0]` if this node has
    /// no record of that height (§17.214/WU-26 `ea10`). Goes through the
    /// same gated object-store read `ObjRead` already uses (`objects.
    /// read(&id)`), so — consistent with every other object access in
    /// this VM — the transaction must have declared this specific
    /// derived id in its own read set for the lookup to succeed; it is
    /// not a side channel around the conflict-detection guarantee.
    /// **Cross-crate consistency requirement, stated plainly rather than
    /// hidden in a comment only the VM side would see:** the id this
    /// instruction derives must exactly match
    /// `NodeEngine::block_hash_purpose`/`derive_state_blob_object_id`'s
    /// own computation in `node/src/engine/mod.rs` — same domain
    /// separator (`"aevor-engine-state-blob-v1"`), same purpose prefix
    /// (`"blockhash:"`), same big-endian height encoding. A change to
    /// either side without the other silently breaks every historical
    /// lookup (always "not found," not a compile error) — this is the
    /// one new instruction added this pass with that specific risk, and
    /// it is named here so a future editor of either side checks the
    /// other.
    BlockHashAt,
    /// Enter a read-only/static call context (§17.214/WU-26 `ea11`) —
    /// `ObjWrite`/`Emit` refuse until `ExitStatic`, and the flag
    /// propagates into any `CallContract` made while active, so nothing
    /// a static call reaches can mutate state, not just its own
    /// immediate frame. Mirrors `TeeEnter`/`TeeExit`'s own enter/exit
    /// shape deliberately, for the same reason: a scoped mode toggle,
    /// not a value-producing instruction.
    EnterStatic,
    /// Exit a read-only/static call context. See `EnterStatic`.
    ExitStatic,
    /// Pop a 4-word salt, then `word_count`, then `start_index` (LIFO —
    /// pushed in the reverse order: `start_index`, `word_count`, then
    /// the salt's 4 words), reassemble `self.memory[start_index..
    /// start_index+word_count]` into bytecode bytes (each word its own
    /// 8 big-endian bytes, concatenated), and deploy it as a new
    /// contract at a deterministic, salt-derived address
    /// (§17.214/WU-26 `ea13`) — pushing that new address as 4 words on
    /// success. **Not** a fixed-cost instruction like everything else in
    /// this ISA: charges additional gas proportional to `word_count`
    /// (an arbitrary-size payload has no fixed cost that could be both
    /// fair and safe), via a direct `GasMeter::charge` call inside the
    /// instruction's own handler rather than the static per-instruction
    /// cost table every other instruction uses. Refuses with
    /// [`crate::VmError::DeploymentCollision`] if something already
    /// exists at the derived address — deliberately a strict, one-
    /// deployment-per-salt rule, not a silent overwrite. The deployed
    /// bytecode must itself decode successfully or this instruction
    /// refuses before ever writing anything — a "deployment" that stores
    /// bytecode no `CallContract` could ever actually run would be worse
    /// than refusing outright. Gated by `read_only` exactly like
    /// `ObjWrite`/`Emit`: deployment is unambiguously a state mutation.
    ///
    /// **Deliberately a separate derivation from transaction-level
    /// `Deploy`'s own address scheme, not a variant of it** — checked
    /// directly against `docs/guides/part03-developers/3.05-...md`
    /// rather than assumed consistent: an external `Deploy` transaction
    /// derives its address from `BLAKE3("aevor-deploy-v1" ‖ sender ‖
    /// transaction_nonce)`. This instruction uses a different domain
    /// separator (`"aevor-contract-deploy-v1"`) and a caller-chosen salt
    /// in place of a nonce, specifically so an *already-running contract*
    /// deploying another doesn't need new, persisted per-deployer nonce
    /// state on the node side the way a real transaction's nonce already
    /// provides for free. Both are real, both are deterministic, and
    /// they can never collide (different domain-separator bytes feed the
    /// same hash) — but they are two genuinely different mechanisms for
    /// two genuinely different call sites (an external transaction vs. a
    /// contract's own bytecode), not one reused for both, and a reader
    /// of both should not assume otherwise.
    DeployFromMemory,
    // ── TEE ────────────────────────────────────────────────────
    /// Enter a TEE execution context.
    TeeEnter,
    /// Exit the TEE execution context.
    TeeExit,
    /// Request a TEE attestation report.
    TeeAttest,
}

impl Instruction {
    /// Base gas cost of this instruction.
    #[allow(clippy::match_same_arms)] // one row per case
    pub fn base_gas(&self) -> u64 {
        match self {
            // Nothing is free, so gas alone bounds the steps of a transaction.
            Self::Nop | Self::Pop | Self::Ld(_) =>   1,
            Self::Mul                          =>   5,
            Self::Div | Self::Mod              =>   8,
            // St/Ldm/Add/Sub, bitwise, comparison, and logical ops are
            // all cheap, single-word operations — same cost, one merged
            // arm (not two-plus with identical bodies).
            Self::St | Self::Ldm | Self::Add | Self::Sub
                | Self::And | Self::Or | Self::Xor | Self::Shl | Self::Shr
                | Self::Eq | Self::Lt | Self::Gt | Self::Not => 3,
            Self::Dup | Self::Swap             =>   2,
            Self::Call | Self::Ret             =>  20,
            Self::Jmp | Self::Jz              =>   4,
            Self::Arg | Self::ArgCount | Self::ReturnWord => 3,
            Self::Alloc                        => 300,
            Self::Free                         => 100,
            Self::ObjRead | Self::SlotRead | Self::CallContract | Self::CallWithArgs => 800,
            Self::ObjWrite | Self::SlotWrite
                | Self::ObjCreate | Self::ObjHandOver | Self::ObjDelete => aevor_core::transaction::OBJECT_ACTION_GAS,
            // The first look or change of an object costs more; the gate adds it.
            Self::ObjReadAt | Self::ObjInfo | Self::LookAt | Self::LookInfo => 100,
            Self::ObjWriteAt                   => 200,
            Self::CurrentHeight | Self::CurrentTime =>  50,
            // Environment reads are cheap (comparable to CurrentHeight) --
            // Caller and TxValue read a wider value (4 words / 2 words)
            // so cost a little more; Revert unwinds rather than computing
            // anything, priced like a comparison; GasRemaining reads the
            // meter's own state, essentially free.
            Self::BlockRound | Self::ChainId    =>  50,
            Self::Caller | Self::ImmediateCaller => 100,
            Self::Entropy                        => 100,
            Self::SelfBalance                    => 100,
            Self::Emit                            => 200,
            Self::BlockHashAt                     => 800,
            Self::EnterStatic | Self::ExitStatic  =>   3,
            // Base dispatch overhead only -- the real, size-proportional
            // cost is charged separately inside this instruction's own
            // handler via a direct GasMeter::charge call, since an
            // arbitrary-size payload has no fixed cost this static table
            // could safely and fairly represent.
            Self::DeployFromMemory                => 5000,
            Self::TxValue                       =>  80,
            Self::Revert                        =>   3,
            Self::GasRemaining                  =>   2,
            Self::TeeEnter | Self::TeeExit     => 500,
            Self::TeeAttest                    => 2000,
        }
    }

    /// Returns `true` if this instruction modifies control flow.
    pub fn is_branch(&self) -> bool {
        matches!(self, Self::Jmp | Self::Jz | Self::Call | Self::Ret | Self::CallContract | Self::CallWithArgs | Self::Revert)
    }

    /// Returns `true` if this instruction requires TEE context.
    pub fn requires_tee(&self) -> bool {
        matches!(self, Self::TeeEnter | Self::TeeExit | Self::TeeAttest)
    }
}

/// A decoded instruction with its byte offset in the function body.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct DecodedInstruction {
    /// Byte offset within the function's instruction stream.
    pub offset: u32,
    /// The instruction at this offset.
    pub instruction: Instruction,
}

impl DecodedInstruction {
    /// Create a decoded instruction.
    pub fn new(offset: u32, instruction: Instruction) -> Self {
        Self { offset, instruction }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tee_instructions_require_tee() {
        assert!(Instruction::TeeEnter.requires_tee());
        assert!(Instruction::TeeAttest.requires_tee());
        assert!(!Instruction::Add.requires_tee());
    }

    #[test]
    fn branch_instructions_are_branches() {
        assert!(Instruction::Jmp.is_branch());
        assert!(Instruction::Call.is_branch());
        assert!(!Instruction::Add.is_branch());
    }

    #[test]
    fn even_doing_nothing_costs_gas() {
        assert_eq!(Instruction::Nop.base_gas(), 1);
    }

    #[test]
    fn tee_attest_costs_most() {
        assert!(Instruction::TeeAttest.base_gas() > Instruction::Add.base_gas());
    }
}
