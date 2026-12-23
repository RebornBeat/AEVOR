//! IR-level verification (`m7`–`m9`): the object model, privacy levels,
//! and TEE primitives are enforced *here*, once, rather than trusted to
//! each frontend individually — so no frontend can produce a module that
//! silently breaks consensus by, for example, using TEE primitives
//! without declaring a privacy level that requires them.

use crate::{FunctionIndex, IrError, IrFunction, IrModule, IrNode, IrResult, LocalIndex};
use aevor_core::privacy::PrivacyLevel;

/// Verify every real, checkable property of `module` before it is ever
/// lowered to bytecode.
///
/// # Errors
/// Returns the first [`IrError`] found — privacy/TEE mismatch, an
/// out-of-range local index, an out-of-range call target, or an empty
/// module.
pub fn verify_module(module: &IrModule) -> IrResult<()> {
    if module.functions.is_empty() {
        return Err(IrError::EmptyModule);
    }
    for function in &module.functions {
        verify_privacy(function)?;
        verify_locals(function)?;
        verify_calls(function, module.functions.len())?;
    }
    Ok(())
}

/// `m8`: a function using `TeeEnter`/`TeeAttest` anywhere in its body
/// must declare `required_privacy >= Private`. Confirmed directly against
/// `aevor-vm`'s own real gating (`Instruction::requires_tee`,
/// `aevor_vm::objects::GatedObjectStore`'s TEE-requirement check) rather
/// than invented independently — this is the same real requirement the
/// interpreter itself already enforces at the object-access level;
/// checking it here too means a frontend gets a clear compile-time error
/// instead of the transaction merely failing at execution time.
///
/// # Errors
/// Returns [`IrError::InsufficientPrivacyForTee`] if the function uses a
/// TEE primitive without declaring sufficient privacy.
pub fn verify_privacy(function: &IrFunction) -> IrResult<()> {
    if function.required_privacy < PrivacyLevel::Private && uses_tee(&function.body) {
        return Err(IrError::InsufficientPrivacyForTee {
            function: function.name.clone(),
            declared: function.required_privacy,
        });
    }
    Ok(())
}

fn uses_tee(body: &[IrNode]) -> bool {
    body.iter().any(node_uses_tee)
}

fn node_uses_tee(node: &IrNode) -> bool {
    match node {
        IrNode::TeeEnter | IrNode::TeeExit | IrNode::TeeAttest => true,
        IrNode::LocalSet(_, inner) | IrNode::UnOp(_, inner) | IrNode::Discard(inner) | IrNode::Revert(inner) | IrNode::BlockHashAt(inner) => node_uses_tee(inner),
        IrNode::BinOp(_, a, b) | IrNode::Emit(a, b) => node_uses_tee(a) || node_uses_tee(b),
        IrNode::If { cond, then_branch, else_branch } => {
            node_uses_tee(cond) || uses_tee(then_branch) || uses_tee(else_branch)
        }
        IrNode::While { cond, body } => node_uses_tee(cond) || uses_tee(body),
        IrNode::Return(Some(inner)) => node_uses_tee(inner),
        IrNode::ObjectWrite { value, .. } | IrNode::SlotWrite { value, .. } => node_uses_tee(value),
        IrNode::CallWithArgs { args, .. } => uses_tee(args),
        IrNode::Arg(inner) | IrNode::ReturnWord(inner) => node_uses_tee(inner),
        IrNode::ArgCount => false,
        IrNode::DeployFromMemory { start_index, word_count, .. } => node_uses_tee(start_index) || node_uses_tee(word_count),
        IrNode::IntLiteral(_)
        | IrNode::LocalGet(_)
        | IrNode::Return(None)
        | IrNode::ObjectRead(_)
        | IrNode::SlotRead(_)
        | IrNode::CallContract(_)
        | IrNode::Call(_)
        | IrNode::CurrentHeight
        | IrNode::Caller
        | IrNode::ImmediateCaller
        | IrNode::BlockRound
        | IrNode::ChainId
        | IrNode::TxValue
        | IrNode::GasRemaining
        | IrNode::Entropy
        | IrNode::SelfBalance
        | IrNode::EnterStatic
        | IrNode::ExitStatic => false,
    }
}

/// Every `LocalGet`/`LocalSet` in `function`'s body must reference a slot
/// within its own declared `local_count` — a real, checkable structural
/// property, not left to fail unpredictably during lowering or execution.
///
/// # Errors
/// Returns [`IrError::LocalIndexOutOfRange`] if any local reference is
/// out of range.
pub fn verify_locals(function: &IrFunction) -> IrResult<()> {
    for node in &function.body {
        check_locals_in_node(node, function.local_count, &function.name)?;
    }
    Ok(())
}

fn check_locals_in_node(node: &IrNode, local_count: u32, function_name: &str) -> IrResult<()> {
    let check = |slot: LocalIndex| -> IrResult<()> {
        if slot >= local_count {
            return Err(IrError::LocalIndexOutOfRange { function: function_name.to_string(), slot, local_count });
        }
        Ok(())
    };
    match node {
        IrNode::LocalGet(slot) => check(*slot),
        IrNode::LocalSet(slot, inner) => {
            check(*slot)?;
            check_locals_in_node(inner, local_count, function_name)
        }
        IrNode::UnOp(_, inner) | IrNode::Discard(inner) | IrNode::Revert(inner) | IrNode::BlockHashAt(inner) => check_locals_in_node(inner, local_count, function_name),
        IrNode::BinOp(_, a, b) | IrNode::Emit(a, b) => {
            check_locals_in_node(a, local_count, function_name)?;
            check_locals_in_node(b, local_count, function_name)
        }
        IrNode::If { cond, then_branch, else_branch } => {
            check_locals_in_node(cond, local_count, function_name)?;
            for n in then_branch {
                check_locals_in_node(n, local_count, function_name)?;
            }
            for n in else_branch {
                check_locals_in_node(n, local_count, function_name)?;
            }
            Ok(())
        }
        IrNode::While { cond, body } => {
            check_locals_in_node(cond, local_count, function_name)?;
            for n in body {
                check_locals_in_node(n, local_count, function_name)?;
            }
            Ok(())
        }
        IrNode::Return(Some(inner)) => check_locals_in_node(inner, local_count, function_name),
        IrNode::ObjectWrite { value, .. } | IrNode::SlotWrite { value, .. } => check_locals_in_node(value, local_count, function_name),
        IrNode::CallWithArgs { args, .. } => args.iter().try_for_each(|n| check_locals_in_node(n, local_count, function_name)),
        IrNode::Arg(inner) | IrNode::ReturnWord(inner) => check_locals_in_node(inner, local_count, function_name),
        IrNode::ArgCount => Ok(()),
        IrNode::DeployFromMemory { start_index, word_count, .. } => {
            check_locals_in_node(start_index, local_count, function_name)?;
            check_locals_in_node(word_count, local_count, function_name)
        }
        IrNode::IntLiteral(_)
        | IrNode::Return(None)
        | IrNode::ObjectRead(_)
        | IrNode::SlotRead(_)
        | IrNode::CallContract(_)
        | IrNode::Call(_)
        | IrNode::CurrentHeight
        | IrNode::Caller
        | IrNode::ImmediateCaller
        | IrNode::BlockRound
        | IrNode::ChainId
        | IrNode::TxValue
        | IrNode::GasRemaining
        | IrNode::Entropy
        | IrNode::SelfBalance
        | IrNode::EnterStatic
        | IrNode::ExitStatic
        | IrNode::TeeEnter
        | IrNode::TeeExit
        | IrNode::TeeAttest => Ok(()),
    }
}

/// Every same-module `Call` in `function`'s body must reference a
/// function index within `total_functions`.
///
/// # Errors
/// Returns [`IrError::CallTargetOutOfRange`] if any call target is out of
/// range.
pub fn verify_calls(function: &IrFunction, total_functions: usize) -> IrResult<()> {
    for node in &function.body {
        check_calls_in_node(node, total_functions, &function.name)?;
    }
    Ok(())
}

fn check_calls_in_node(node: &IrNode, total_functions: usize, function_name: &str) -> IrResult<()> {
    let check = |index: FunctionIndex| -> IrResult<()> {
        if index as usize >= total_functions {
            return Err(IrError::CallTargetOutOfRange { function: function_name.to_string(), index });
        }
        Ok(())
    };
    match node {
        IrNode::Call(index) => check(*index),
        IrNode::LocalSet(_, inner) | IrNode::UnOp(_, inner) | IrNode::Discard(inner) | IrNode::Revert(inner) | IrNode::BlockHashAt(inner) => {
            check_calls_in_node(inner, total_functions, function_name)
        }
        IrNode::BinOp(_, a, b) | IrNode::Emit(a, b) => {
            check_calls_in_node(a, total_functions, function_name)?;
            check_calls_in_node(b, total_functions, function_name)
        }
        IrNode::If { cond, then_branch, else_branch } => {
            check_calls_in_node(cond, total_functions, function_name)?;
            for n in then_branch {
                check_calls_in_node(n, total_functions, function_name)?;
            }
            for n in else_branch {
                check_calls_in_node(n, total_functions, function_name)?;
            }
            Ok(())
        }
        IrNode::While { cond, body } => {
            check_calls_in_node(cond, total_functions, function_name)?;
            for n in body {
                check_calls_in_node(n, total_functions, function_name)?;
            }
            Ok(())
        }
        IrNode::Return(Some(inner)) => check_calls_in_node(inner, total_functions, function_name),
        IrNode::ObjectWrite { value, .. } | IrNode::SlotWrite { value, .. } => check_calls_in_node(value, total_functions, function_name),
        IrNode::CallWithArgs { args, .. } => args.iter().try_for_each(|n| check_calls_in_node(n, total_functions, function_name)),
        IrNode::Arg(inner) | IrNode::ReturnWord(inner) => check_calls_in_node(inner, total_functions, function_name),
        IrNode::ArgCount => Ok(()),
        IrNode::DeployFromMemory { start_index, word_count, .. } => {
            check_calls_in_node(start_index, total_functions, function_name)?;
            check_calls_in_node(word_count, total_functions, function_name)
        }
        IrNode::IntLiteral(_)
        | IrNode::LocalGet(_)
        | IrNode::Return(None)
        | IrNode::ObjectRead(_)
        | IrNode::SlotRead(_)
        | IrNode::CallContract(_)
        | IrNode::CurrentHeight
        | IrNode::Caller
        | IrNode::ImmediateCaller
        | IrNode::BlockRound
        | IrNode::ChainId
        | IrNode::TxValue
        | IrNode::GasRemaining
        | IrNode::Entropy
        | IrNode::SelfBalance
        | IrNode::EnterStatic
        | IrNode::ExitStatic
        | IrNode::TeeEnter
        | IrNode::TeeExit
        | IrNode::TeeAttest => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{IrModule, IrObjectId};

    fn word(n: u64) -> Box<IrNode> {
        Box::new(IrNode::IntLiteral(n))
    }

    fn simple_id() -> IrObjectId {
        IrObjectId { words: [word(1), word(2), word(3), word(4)] }
    }

    fn func(name: &str, local_count: u32, privacy: PrivacyLevel, body: Vec<IrNode>) -> IrFunction {
        IrFunction { name: name.into(), local_count, param_count: 0, required_privacy: privacy, body }
    }

    #[test]
    fn empty_module_is_rejected() {
        let module = IrModule { name: "empty".into(), functions: vec![] };
        assert_eq!(verify_module(&module), Err(IrError::EmptyModule));
    }

    #[test]
    fn a_function_using_tee_enter_with_public_privacy_is_rejected() {
        let f = func("f", 1, PrivacyLevel::Public, vec![IrNode::TeeEnter]);
        let err = verify_privacy(&f).unwrap_err();
        assert_eq!(err, IrError::InsufficientPrivacyForTee { function: "f".into(), declared: PrivacyLevel::Public });
    }

    #[test]
    fn a_function_using_tee_attest_with_protected_privacy_is_still_rejected() {
        // Protected (1) is still below Private (2) -- confirmed the real
        // ordering is used, not just "is it exactly Public".
        let f = func("f", 1, PrivacyLevel::Protected, vec![IrNode::TeeAttest]);
        assert!(verify_privacy(&f).is_err());
    }

    #[test]
    fn a_function_using_tee_with_private_or_higher_is_accepted() {
        assert!(verify_privacy(&func("f", 1, PrivacyLevel::Private, vec![IrNode::TeeEnter])).is_ok());
        assert!(verify_privacy(&func("f", 1, PrivacyLevel::Confidential, vec![IrNode::TeeAttest])).is_ok());
    }

    #[test]
    fn a_function_never_using_tee_is_accepted_at_any_privacy_level() {
        assert!(verify_privacy(&func("f", 1, PrivacyLevel::Public, vec![IrNode::IntLiteral(1)])).is_ok());
    }

    #[test]
    fn tee_use_nested_inside_if_and_while_is_genuinely_detected() {
        // The real point of walking the whole tree recursively, not just
        // top-level nodes: TEE use buried inside control flow must still
        // be caught, not silently missed.
        let nested_in_if = func(
            "f",
            1,
            PrivacyLevel::Public,
            vec![IrNode::If { cond: word(1), then_branch: vec![IrNode::TeeEnter], else_branch: vec![] }],
        );
        assert!(verify_privacy(&nested_in_if).is_err(), "TEE use nested inside an If's then-branch must be detected");

        let nested_in_while = func(
            "f",
            1,
            PrivacyLevel::Public,
            vec![IrNode::While { cond: word(1), body: vec![IrNode::TeeAttest] }],
        );
        assert!(verify_privacy(&nested_in_while).is_err(), "TEE use nested inside a While's body must be detected");
    }

    #[test]
    fn local_index_within_range_is_accepted() {
        let f = func("f", 2, PrivacyLevel::Public, vec![IrNode::LocalGet(1)]);
        assert!(verify_locals(&f).is_ok());
    }

    #[test]
    fn local_index_out_of_range_is_genuinely_caught() {
        let f = func("f", 2, PrivacyLevel::Public, vec![IrNode::LocalGet(5)]);
        let err = verify_locals(&f).unwrap_err();
        assert_eq!(err, IrError::LocalIndexOutOfRange { function: "f".into(), slot: 5, local_count: 2 });
    }

    #[test]
    fn local_index_out_of_range_nested_inside_object_write_is_caught() {
        let f = func(
            "f",
            1,
            PrivacyLevel::Public,
            vec![IrNode::ObjectWrite { id: simple_id(), value: Box::new(IrNode::LocalGet(9)) }],
        );
        assert!(verify_locals(&f).is_err(), "a local reference buried inside an ObjectWrite's value must still be caught");
    }

    #[test]
    fn call_target_within_range_is_accepted() {
        let f = func("f", 1, PrivacyLevel::Public, vec![IrNode::Call(1)]);
        assert!(verify_calls(&f, 3).is_ok());
    }

    #[test]
    fn call_target_out_of_range_is_genuinely_caught() {
        let f = func("f", 1, PrivacyLevel::Public, vec![IrNode::Call(10)]);
        let err = verify_calls(&f, 3).unwrap_err();
        assert_eq!(err, IrError::CallTargetOutOfRange { function: "f".into(), index: 10 });
    }

    #[test]
    fn a_genuinely_valid_module_passes_verification_completely() {
        let module = IrModule {
            name: "valid".into(),
            functions: vec![func("main", 2, PrivacyLevel::Public, vec![IrNode::Return(Some(word(42)))])],
        };
        assert!(verify_module(&module).is_ok());
    }

    #[test]
    fn verify_module_reports_the_first_real_problem_across_multiple_functions() {
        let module = IrModule {
            name: "m".into(),
            functions: vec![
                func("ok", 1, PrivacyLevel::Public, vec![IrNode::IntLiteral(1)]),
                func("bad", 1, PrivacyLevel::Public, vec![IrNode::LocalGet(9)]),
            ],
        };
        assert!(verify_module(&module).is_err(), "a problem in the second function must still fail the whole module");
    }
}
