//! IR-level verification (`m7`–`m9`): the object model, privacy levels,
//! and TEE primitives are enforced *here*, once, rather than trusted to
//! each frontend individually — so no frontend can produce a module that
//! silently breaks consensus by, for example, using TEE primitives
//! without declaring a privacy level that requires them.

use crate::{IrError, IrFunction, IrModule, IrNode, IrResult};
use aevor_core::privacy::PrivacyLevel;

/// Verify every real, checkable property of `module` before it is lowered to
/// bytecode. [`crate::lower::lower_module`] does this itself.
///
/// # Errors
/// Returns the first [`IrError`] found.
pub fn verify_module(module: &IrModule) -> IrResult<()> {
    if module.functions.is_empty() {
        return Err(IrError::EmptyModule);
    }
    for function in &module.functions {
        verify_privacy(function)?;
        verify_locals(function)?;
        verify_calls(function, module.functions.len())?;
    }
    // Only now is every call known to have a target.
    for function in &module.functions {
        verify_words(module, function)?;
    }
    verify_entry(module)
}

/// Every node inside `body`, at any depth.
fn all_nodes(body: &[IrNode]) -> Vec<&IrNode> {
    let mut found: Vec<&IrNode> = body.iter().collect();
    let mut next = 0;
    while next < found.len() {
        let inside = found[next].children();
        found.extend(inside);
        next += 1;
    }
    found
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
    all_nodes(body).iter().any(|node| matches!(node, IrNode::TeeEnter | IrNode::TeeExit | IrNode::TeeAttest))
}

/// Every `LocalGet`/`LocalSet` in `function`'s body must reference a slot
/// within its own declared `local_count`, and its parameters must fit there.
///
/// # Errors
/// [`IrError::LocalIndexOutOfRange`] or [`IrError::ParametersOutsideLocals`].
pub fn verify_locals(function: &IrFunction) -> IrResult<()> {
    let local_count = function.local_count;
    if function.param_count > local_count {
        return Err(IrError::ParametersOutsideLocals {
            function: function.name.clone(),
            params: function.param_count,
            local_count,
        });
    }
    for node in all_nodes(&function.body) {
        if let IrNode::LocalGet(slot) | IrNode::LocalSet(slot, _) = node {
            if *slot >= local_count {
                return Err(IrError::LocalIndexOutOfRange { function: function.name.clone(), slot: *slot, local_count });
            }
        }
    }
    Ok(())
}

/// Every same-module `Call` in `function`'s body must reference a
/// function index within `total_functions`.
///
/// # Errors
/// Returns [`IrError::CallTargetOutOfRange`] if any call target is out of
/// range.
pub fn verify_calls(function: &IrFunction, total_functions: usize) -> IrResult<()> {
    for node in all_nodes(&function.body) {
        if let IrNode::Call { function: index, .. } = node {
            if *index as usize >= total_functions {
                return Err(IrError::CallTargetOutOfRange { function: function.name.clone(), index: *index });
            }
        }
    }
    Ok(())
}

/// Wherever a fixed number of words is needed, the node there must yield just
/// that many. One word too many or too few would shift every later value.
///
/// # Errors
/// Returns [`IrError::WrongWordCount`].
pub fn verify_words(module: &IrModule, function: &IrFunction) -> IrResult<()> {
    let compare = |found: Option<u32>, expected: u32| match found {
        Some(found) if found != expected => {
            Err(IrError::WrongWordCount { function: function.name.clone(), expected, found })
        }
        _ => Ok(()),
    };
    let need = |node: &IrNode, expected: u32| compare(module.words(node), expected);
    for node in all_nodes(&function.body) {
        match node {
            // Any number of words is fine for these.
            IrNode::Discard(_) => {}
            IrNode::CallWithArgs { address, .. } => address.nodes().try_for_each(|word| need(word, 1))?,
            IrNode::Return(value) => value.iter().try_for_each(|value| need(value, function.return_count))?,
            IrNode::Call { function: index, args } => {
                let given: Option<u32> = args.iter().map(|arg| module.words(arg)).sum();
                compare(given, module.functions[*index as usize].param_count)?;
            }
            IrNode::If { cond, then_branch, else_branch } => {
                need(cond, 1)?;
                if let Some(words) = module.block_words(then_branch) {
                    compare(module.block_words(else_branch), words)?;
                }
            }
            IrNode::While { cond, .. } => need(cond, 1)?,
            _ => node.children().into_iter().try_for_each(|child| need(child, 1))?,
        }
    }
    Ok(())
}

/// A call from outside must reach exactly one function, with its parameters.
fn verify_entry(module: &IrModule) -> IrResult<()> {
    let public: Vec<(&IrFunction, &str)> =
        module.functions.iter().filter_map(|f| Some((f, f.signature.as_deref()?))).collect();
    let first = &module.functions[0];
    if public.is_empty() && first.param_count > 0 {
        return Err(IrError::EntryWithParameters { function: first.name.clone() });
    }
    for (i, (function, signature)) in public.iter().enumerate() {
        if fixed_words(signature) != Some(function.param_count) {
            return Err(IrError::BadSignature {
                function: function.name.clone(),
                signature: (*signature).to_string(),
                params: function.param_count,
            });
        }
        let selector = aevor_vm::abi::selector(signature);
        if let Some((earlier, _)) = public[..i].iter().find(|(_, other)| aevor_vm::abi::selector(other) == selector) {
            return Err(IrError::SameSelector { first: earlier.name.clone(), second: function.name.clone() });
        }
    }
    Ok(())
}

/// Words of the arguments in front of the first `bytes` (guide 10.30 §2), or
/// `None` if this is not a canonical signature.
fn fixed_words(signature: &str) -> Option<u32> {
    let (name, types) = signature.strip_suffix(')')?.split_once('(')?;
    if name.is_empty() || signature.contains(char::is_whitespace) {
        return None;
    }
    let mut words = 0;
    let mut fixed = true;
    for kind in types.split(',').filter(|_| !types.is_empty()) {
        let size = match kind {
            "u64" | "bool" => 1,
            "u128" => 2,
            "address" => 4,
            "bytes" => {
                fixed = false;
                0
            }
            _ => return None,
        };
        words += if fixed { size } else { 0 };
    }
    Some(words)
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
        IrFunction { name: name.into(), signature: None, local_count, param_count: 0, return_count: 1, required_privacy: privacy, body }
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
        let f = func("f", 1, PrivacyLevel::Public, vec![IrNode::Call { function: 1, args: vec![] }]);
        assert!(verify_calls(&f, 3).is_ok());
    }

    #[test]
    fn call_target_out_of_range_is_genuinely_caught() {
        let f = func("f", 1, PrivacyLevel::Public, vec![IrNode::Call { function: 10, args: vec![] }]);
        let err = verify_calls(&f, 3).unwrap_err();
        assert_eq!(err, IrError::CallTargetOutOfRange { function: "f".into(), index: 10 });
    }

    #[test]
    fn nodes_inside_object_ids_are_checked_too() {
        let id = |node: IrNode| IrObjectId { words: [word(1), word(2), word(3), Box::new(node)] };
        let in_all = |node: IrNode| {
            [
                IrNode::ObjectRead(id(node.clone())),
                IrNode::SlotWrite { key: id(node.clone()), value: word(1) },
                IrNode::CallWithArgs { address: id(node.clone()), args: vec![] },
                IrNode::DeployFromMemory { start_index: word(0), word_count: word(1), salt: id(node) },
            ]
        };
        for f in in_all(IrNode::LocalGet(9)).map(|n| func("f", 1, PrivacyLevel::Public, vec![n])) {
            assert!(matches!(verify_locals(&f), Err(IrError::LocalIndexOutOfRange { .. })));
        }
        for f in in_all(IrNode::Call { function: 9, args: vec![] }).map(|n| func("f", 1, PrivacyLevel::Public, vec![n])) {
            assert!(matches!(verify_calls(&f, 2), Err(IrError::CallTargetOutOfRange { .. })));
        }
        for f in in_all(IrNode::TeeAttest).map(|n| func("f", 1, PrivacyLevel::Public, vec![n])) {
            assert!(verify_privacy(&f).is_err());
        }
    }

    fn module_of(functions: Vec<IrFunction>) -> IrModule {
        IrModule { name: "m".into(), functions }
    }

    #[test]
    fn a_value_of_the_wrong_size_is_refused_wherever_it_stands() {
        let caller = || Box::new(IrNode::Caller);
        for node in [
            IrNode::LocalSet(0, caller()),
            IrNode::BinOp(crate::IrBinOp::Add, word(1), caller()),
            IrNode::ObjectRead(IrObjectId { words: [word(1), word(2), word(3), caller()] }),
            IrNode::If { cond: caller(), then_branch: vec![], else_branch: vec![] },
            IrNode::If { cond: word(1), then_branch: vec![IrNode::Caller], else_branch: vec![] },
            IrNode::While { cond: caller(), body: vec![] },
            IrNode::Return(Some(caller())),
            IrNode::Emit(word(1), caller()),
            IrNode::Call { function: 0, args: vec![IrNode::IntLiteral(1)] },
        ] {
            let module = module_of(vec![func("f", 1, PrivacyLevel::Public, vec![node.clone()])]);
            assert!(matches!(verify_module(&module), Err(IrError::WrongWordCount { .. })), "{node:?}");
        }
        // A branch that returns may stand next to one of any size.
        let node = IrNode::If { cond: word(1), then_branch: vec![IrNode::Caller], else_branch: vec![IrNode::Return(None)] };
        assert!(verify_module(&module_of(vec![func("f", 1, PrivacyLevel::Public, vec![node])])).is_ok());
    }

    #[test]
    fn functions_callable_from_outside_need_a_matching_unique_signature() {
        let public = |signature: &str, params: u32| IrFunction {
            signature: Some(signature.into()),
            param_count: params,
            ..func(signature, 8, PrivacyLevel::Public, vec![])
        };
        for (signature, params) in [("f()", 0), ("f(address,u64)", 5), ("f(u128,bool,bytes,u64)", 3)] {
            assert_eq!(verify_module(&module_of(vec![public(signature, params)])), Ok(()), "{signature}");
        }
        for (signature, params) in [("f(u64)", 0), ("f(u32)", 1), ("f(u64, u64)", 2), ("f", 0), ("(u64)", 1), ("f(u64,)", 1)] {
            let result = verify_module(&module_of(vec![public(signature, params)]));
            assert!(matches!(result, Err(IrError::BadSignature { .. })), "{signature}");
        }
        let twice = module_of(vec![public("f()", 0), public("f()", 0)]);
        assert!(matches!(verify_module(&twice), Err(IrError::SameSelector { .. })));
        let mut entry = func("f", 1, PrivacyLevel::Public, vec![]);
        entry.param_count = 1;
        assert!(matches!(verify_module(&module_of(vec![entry.clone()])), Err(IrError::EntryWithParameters { .. })));
        entry.param_count = 2;
        assert!(matches!(verify_module(&module_of(vec![entry])), Err(IrError::ParametersOutsideLocals { .. })));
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
