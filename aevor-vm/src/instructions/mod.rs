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
    /// Shift (TOS-1) left by TOS bits (masked to 0..63 — a shift amount
    /// of 64+ is defined as producing 0, matching Rust's own
    /// `wrapping_shl` semantics, not a panic or platform-dependent
    /// result).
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
    // ── Block context (§6.4c7/block) ──────────────────────────
    /// Push the current block height onto the stack. Real time-based
    /// contract logic (deadlines, vesting, time-locks) becomes possible by
    /// combining this with the existing `Jz`/comparison instructions.
    CurrentHeight,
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
    pub fn base_gas(&self) -> u64 {
        match self {
            Self::Nop                          =>   0,
            Self::Pop | Self::Ld(_)            =>   1,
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
            Self::Alloc                        => 300,
            Self::Free                         => 100,
            Self::ObjRead | Self::CallContract        => 800,
            Self::ObjWrite                     => 5000,
            Self::CurrentHeight                =>  50,
            Self::TeeEnter | Self::TeeExit     => 500,
            Self::TeeAttest                    => 2000,
        }
    }

    /// Returns `true` if this instruction modifies control flow.
    pub fn is_branch(&self) -> bool {
        matches!(self, Self::Jmp | Self::Jz | Self::Call | Self::Ret | Self::CallContract)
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
    fn nop_costs_zero_gas() {
        assert_eq!(Instruction::Nop.base_gas(), 0);
    }

    #[test]
    fn tee_attest_costs_most() {
        assert!(Instruction::TeeAttest.base_gas() > Instruction::Add.base_gas());
    }
}
