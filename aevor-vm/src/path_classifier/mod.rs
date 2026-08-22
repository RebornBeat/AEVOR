//! Fast-path / slow-path classification for `ReadWriteSet` construction cost.
//!
//! # What this is, precisely (§17.116's refinement of §6.4v20)
//!
//! §17.116 proved, by exact cost model, that splitting **conflict detection**
//! into separate plain-vs-contract DAGs either costs the same (if kept sound)
//! or becomes unsound (if made cheaper) — so [`ConflictDetector`] stays a single
//! unified pass, permanently.
//!
//! The genuinely different cost sits one step earlier: **constructing** the
//! `ReadWriteSet` a transaction hands to that pass.
//!
//! - A transaction with no cross-contract calls has a read/write set that
//!   **is** its flat top-level declaration — free, already known.
//! - A transaction that calls into other contracts has a *true* read/write set
//!   that requires walking the call graph to discover everything its nested
//!   calls will touch — genuinely more expensive (§6.4v20's transitive-closure
//!   work), and a cost only that transaction should pay.
//!
//! This module is the **classifier**: a cheap, static check of a transaction's
//! bytecode that decides which path applies, *before* any expensive analysis
//! runs. It does not itself compute a transitive closure (that requires walking
//! a call graph against deployed contract bytecode, which needs the object/
//! contract-registry wiring tracked as §17.109 B3–B6 and is not yet built) — it
//! answers only "does this transaction need that work at all?"
//!
//! # Why this is buildable today, ahead of the object-access wiring
//!
//! Classification only needs to know whether the bytecode **contains** a call
//! instruction — it does not need to resolve what that call touches. A `Call`
//! instruction is a static, inspectable fact about the bytecode
//! (`aevor_vm::instructions::Instruction::Call`), so the classifier has no
//! dependency on storage, the object registry, or execution.

use aevor_core::primitives::TransactionHash;
use crate::instructions::Instruction;

/// Which cost path a transaction's `ReadWriteSet` construction takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConstructionPath {
    /// No cross-contract call in the bytecode: the declared top-level
    /// read/write set is the true one. O(declared size).
    Fast,
    /// At least one cross-contract call: the true read/write set requires
    /// walking the call graph (§6.4v20, not yet built) to discover everything
    /// the call chain touches. O(call graph).
    Slow,
}

impl ConstructionPath {
    /// Whether this path requires the (not-yet-built) transitive-closure walk.
    #[must_use]
    pub fn requires_transitive_closure(&self) -> bool {
        matches!(self, Self::Slow)
    }
}

/// Classifies a transaction's bytecode as fast-path or slow-path.
///
/// # Fails toward the safer, more expensive path
///
/// Any bytecode this classifier cannot fully account for — malformed,
/// truncated, or containing an instruction it does not recognise — is
/// classified **`Slow`**, never `Fast`. A misclassification toward `Fast` would
/// mean treating a transaction's declared read/write set as complete when it
/// is not, which is exactly the soundness gap `§17.114`'s Z6/Z7 warn against.
/// A misclassification toward `Slow` only costs performance, never soundness.
pub struct PathClassifier;

impl PathClassifier {
    /// Classify a transaction from its decoded bytecode.
    ///
    /// Checks for both `Call` (same-program recursion — not itself a
    /// cross-contract call, but conservatively treated as `Slow` since it
    /// shares the instruction family) and `CallContract` (a genuine
    /// cross-contract call, added by Subject 6 / WU-23 after this
    /// classifier was originally written — found and fixed together while
    /// reviewing WU-23 against this module, §17.181: the original check
    /// covered only `Call`, which would have misclassified a
    /// `CallContract`-only program as `Fast` — exactly the direction this
    /// module's own doc says must never happen).
    #[must_use]
    pub fn classify(bytecode: &[Instruction]) -> ConstructionPath {
        if bytecode
            .iter()
            .any(|i| matches!(i, Instruction::Call | Instruction::CallContract))
        {
            ConstructionPath::Slow
        } else {
            ConstructionPath::Fast
        }
    }

    /// Classify from raw (possibly malformed) bytecode, decoding defensively.
    ///
    /// `decode` is supplied by the caller (the canonical decoder lives in
    /// `aevor-vm`) rather than duplicated here. If decoding fails, the
    /// transaction is classified `Slow` — see the fails-safe rule above.
    #[must_use]
    pub fn classify_raw<F>(raw: &[u8], decode: F) -> ConstructionPath
    where
        F: FnOnce(&[u8]) -> Option<Vec<Instruction>>,
    {
        match decode(raw) {
            Some(instructions) => Self::classify(&instructions),
            None => ConstructionPath::Slow,
        }
    }
}

/// A classification result bound to the transaction it was computed for, so
/// downstream stages (metrics, scheduling) can distinguish batches without
/// re-decoding bytecode.
#[derive(Clone, Copy, Debug)]
pub struct ClassifiedTransaction {
    pub tx: TransactionHash,
    pub path: ConstructionPath,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(n: u8) -> TransactionHash {
        aevor_core::primitives::Hash256([n; 32])
    }

    // --- CAPABILITY ---

    #[test]
    fn bytecode_with_no_call_is_classified_fast() {
        let code = vec![Instruction::Ld(1), Instruction::Add, Instruction::Ret];
        assert_eq!(PathClassifier::classify(&code), ConstructionPath::Fast);
    }

    #[test]
    fn bytecode_with_a_call_is_classified_slow() {
        let code = vec![Instruction::Ld(1), Instruction::Call, Instruction::Ret];
        assert_eq!(PathClassifier::classify(&code), ConstructionPath::Slow);
    }

    #[test]
    fn bytecode_with_only_callcontract_and_no_call_is_still_classified_slow() {
        // The exact bug found and fixed while reviewing WU-23 against this
        // module: a program using ONLY the newer CallContract instruction
        // (a genuine cross-contract call), with zero same-program Call
        // instructions, must still be Slow — it was previously
        // misclassified Fast, exactly the direction this module's own doc
        // says must never happen.
        let code = vec![Instruction::Ld(1), Instruction::CallContract];
        assert_eq!(PathClassifier::classify(&code), ConstructionPath::Slow);
    }

    #[test]
    fn a_call_anywhere_in_the_program_forces_slow() {
        // Not just a leading or trailing call — anywhere in the sequence.
        let code = vec![
            Instruction::Ld(1),
            Instruction::Ld(2),
            Instruction::Add,
            Instruction::Call,
            Instruction::Ld(3),
            Instruction::Ret,
        ];
        assert_eq!(PathClassifier::classify(&code), ConstructionPath::Slow);
    }

    #[test]
    fn empty_bytecode_is_fast() {
        assert_eq!(PathClassifier::classify(&[]), ConstructionPath::Fast);
    }

    #[test]
    fn slow_path_reports_it_requires_the_transitive_closure() {
        assert!(ConstructionPath::Slow.requires_transitive_closure());
        assert!(!ConstructionPath::Fast.requires_transitive_closure());
    }

    #[test]
    fn classified_transaction_carries_its_tx_hash() {
        let c = ClassifiedTransaction { tx: h(1), path: ConstructionPath::Fast };
        assert_eq!(c.tx, h(1));
        assert_eq!(c.path, ConstructionPath::Fast);
    }

    // --- SECURITY / NEGATIVE: fail toward the safe (expensive) path ---

    #[test]
    fn undecodable_bytecode_classifies_slow_never_fast() {
        // A decoder that cannot parse the bytes must never cause a Fast
        // classification — that would treat an unknown read/write footprint as
        // "the declared set is complete", which is unsound.
        let result = PathClassifier::classify_raw(&[0xFF, 0xFF, 0xFF], |_| None);
        assert_eq!(result, ConstructionPath::Slow);
    }

    #[test]
    fn successfully_decoded_call_free_bytecode_still_classifies_fast() {
        let result = PathClassifier::classify_raw(&[0x01], |_| {
            Some(vec![Instruction::Ld(1), Instruction::Ret])
        });
        assert_eq!(result, ConstructionPath::Fast);
    }

    #[test]
    fn a_single_call_among_many_non_call_instructions_still_forces_slow() {
        // The classifier must not average or sample — one call anywhere in a
        // large program is sufficient to require the slow path.
        let mut code = vec![Instruction::Ld(1); 999];
        code.push(Instruction::Call);
        assert_eq!(PathClassifier::classify(&code), ConstructionPath::Slow);
    }

    #[test]
    fn fast_and_slow_paths_are_disjoint_and_exhaustive_for_this_classifier() {
        for code in [
            vec![],
            vec![Instruction::Ld(1)],
            vec![Instruction::Call],
            vec![Instruction::Ld(1), Instruction::Call],
        ] {
            let path = PathClassifier::classify(&code);
            assert_eq!(
                path.requires_transitive_closure(),
                code.iter().any(|i| matches!(i, Instruction::Call)),
                "classification must exactly track call presence, no drift"
            );
        }
    }
}
