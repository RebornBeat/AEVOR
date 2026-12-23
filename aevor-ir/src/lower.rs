//! IR-to-bytecode lowering — the one real compiler backend every frontend
//! shares (`m6`). This is what makes "equivalent programs in any language
//! produce equivalent bytecode behaviour" (`m19`) achievable: there is
//! exactly one place a `while` loop, an `if`, or a local variable becomes
//! real `aevor-vm` instructions, so no frontend can silently diverge from
//! another's control-flow semantics.
//!
//! **Local variables → memory slots.** Each function's local slot `n`
//! (`IrNode::LocalGet`/`LocalSet`) maps directly to memory index `n`
//! (`Instruction::Ldm`/`St`) — simple and direct, made possible by this
//! session's own fix completing the memory model (§17.202, `m3`): before
//! that fix, `St` only ever appended and nothing ever read memory back,
//! so local variables genuinely could not have been lowered at all.
//!
//! **Control flow → forward-patched jumps.** `If`/`While` need to jump to
//! a target whose absolute instruction index isn't known until the
//! branch/body code after it has already been emitted — the classic
//! forward-reference problem every compiler backend solves the same way:
//! emit a placeholder, remember where it is, compute the real target once
//! everything is laid out, then patch the placeholder in place.

use crate::{FunctionIndex, IrFunction, IrModule, IrNode};
use aevor_vm::instructions::Instruction;

/// Lower a verified [`IrModule`] to a single, combined `aevor-vm`
/// instruction stream — every function's bytecode concatenated, with
/// every same-module [`IrNode::Call`] resolved to the real, absolute
/// position its target function actually starts at.
///
/// **Why one combined stream, not `Vec<Vec<Instruction>>` per function.**
/// `aevor-vm`'s own `Call` targets an absolute position within *the
/// program currently executing* — there is no separate "call into a
/// different program" primitive. A same-module call can only genuinely
/// work if every function's code lives in the one stream the interpreter
/// is running, at a real, known offset. Deploying a multi-function
/// module therefore deploys this single combined stream as the
/// contract's bytecode, not one bytecode blob per function.
///
/// Callers are expected to run [`crate::verify::verify_module`] first —
/// this function does not re-check privacy/local/call-target validity
/// itself, since that would mean either duplicating verification here or
/// silently trusting unverified input; requiring verification as a
/// separate, explicit step keeps the two concerns apart and makes it
/// impossible to lower a module no one checked.
/// One function's lowered code, its cross-function call patches
/// (position, target function index), and every internal jump-target
/// position that will need shifting once concatenated after another
/// function's code (see [`lower_module`]'s own doc for why both kinds
/// of patch exist and are handled differently).
type FunctionLowering = (Vec<Instruction>, Vec<(usize, FunctionIndex)>, Vec<usize>);

/// D-15: the net number of values an `IrNode` leaves on the stack after
/// `lower_node` emits its instructions. The function-body loop and
/// `lower_block` both discard non-final statement values by emitting
/// `Pop`s — but they previously assumed every node nets exactly +1.
/// Multi-word accessors push more: `Caller`/`Entropy`/`DeployFromMemory`
/// push 4 words, `BlockHashAt` pushes 3 net (pops 1 height, pushes 4 hash
/// words), `TxValue`/`SelfBalance` push 2. Without tracking this, the
/// single `Pop` after each statement leaves orphaned words that silently
/// corrupt the stack for every subsequent statement.
#[must_use]
pub fn net_stack_effect(node: &IrNode) -> usize {
    match node {
        IrNode::Caller | IrNode::ImmediateCaller | IrNode::Entropy | IrNode::DeployFromMemory { .. } => 4,
        IrNode::BlockHashAt(_) => 4,
        IrNode::TxValue | IrNode::SelfBalance => 2,
        _ => 1,
    }
}

#[must_use]
pub fn lower_module(module: &IrModule) -> Vec<Instruction> {
    // Pass 1: lower each function independently, keeping each one's own
    // call_patches (still referencing function *indices*, not yet real
    // positions) and internal_jump_positions (already resolved to real
    // positions, but relative to this function's own isolated start at
    // 0 — not yet correct once concatenated after another function).
    let per_function: Vec<FunctionLowering> =
        module.functions.iter().map(lower_function_with_call_patches).collect();

    // Compute each function's real, absolute start offset within the
    // combined stream.
    let mut function_starts = Vec::with_capacity(per_function.len());
    let mut cursor = 0usize;
    for (code, _, _) in &per_function {
        function_starts.push(cursor);
        cursor += code.len();
    }

    // Pass 2: concatenate every function's code. Two distinct kinds of
    // patching happen here, not one (§17.204, found by a real failing
    // test, not assumed correct from a clean compile):
    //   - call_patches: resolve a function-index placeholder to the
    //     real absolute start position of the *target* function.
    //   - internal_jump_positions: shift an already-resolved, function-
    //     local jump target (from this function's own If/While/Return)
    //     by this function's own base offset, so it remains correct
    //     once this function's code no longer starts at position 0.
    let mut combined = Vec::with_capacity(cursor);
    for (function_offset, (code, call_patches, internal_jump_positions)) in function_starts.iter().zip(per_function.iter()) {
        let base = combined.len();
        debug_assert_eq!(base, *function_offset, "function_starts must match the real concatenation offset exactly");
        combined.extend_from_slice(code);
        for local_position in internal_jump_positions {
            let real_position = base + local_position;
            if let Instruction::Ld(local_target) = combined[real_position] {
                combined[real_position] = Instruction::Ld(local_target + u64::try_from(base).unwrap_or(0));
            }
        }
        for (local_position, target_index) in call_patches {
            let real_position = base + local_position;
            let target_start = function_starts.get(*target_index as usize).copied().unwrap_or(0);
            combined[real_position] = Instruction::Ld(u64::try_from(target_start).unwrap_or(0));
        }
    }
    combined
}

/// Lower a single [`IrFunction`] in isolation, for a module with exactly
/// one function (the common case for a first, minimal frontend) or for
/// direct testing of one function's own control flow. Any
/// [`IrNode::Call`] in `function`'s body is **not** resolved to a real
/// target by this function — a same-module call genuinely requires
/// knowing where every function in the module starts (see
/// [`lower_module`]'s own doc for why), which a single function lowered
/// in isolation cannot know. Use [`lower_module`] for any module that
/// contains a real `Call`.
#[must_use]
pub fn lower_function(function: &IrFunction) -> Vec<Instruction> {
    lower_function_with_call_patches(function).0
}

fn lower_function_with_call_patches(function: &IrFunction) -> FunctionLowering {
    let mut ctx = LowerCtx { out: Vec::new(), patches: Vec::new(), return_patches: Vec::new(), call_patches: Vec::new() };
    for node in &function.body {
        ctx.lower_node(node);
        // D-15: multi-word accessors leave MORE than one value — emit
        // one Pop per yielded value, not one per statement.
        for _ in 0..net_stack_effect(node) {
            ctx.out.push(Instruction::Pop);
        }
    }
    // A function that falls off its own end without an explicit Return
    // returns 0.
    ctx.out.push(Instruction::Ld(0));
    ctx.out.push(Instruction::Ret);
    // Every early Return jumps past this epilogue to a real, valid
    // landing instruction — not to ctx.out.len() itself, which the
    // interpreter's own to_index rejects as out-of-bounds (confirmed
    // directly: it requires idx < program_len, with no "one past the
    // end means stop" allowance). A trailing Nop is a genuine, in-bounds
    // target that does nothing and is the last instruction, so the
    // program then ends normally with the early return's own value
    // intact on the stack.
    let exit_point = ctx.out.len();
    ctx.out.push(Instruction::Nop);
    // Every position whose Ld value is an internal jump target — from
    // If/While (ctx.patches) and from every Return (ctx.return_patches)
    // — collected *before* resolving them, so lower_module can shift
    // each one by this function's own offset once concatenated (§17.204,
    // found by writing a real cross-function-call test: these were
    // already resolved to positions relative to this function's own
    // isolated start at 0, and were never being shifted when placed
    // after another function's code — only call_patches were).
    let internal_jump_positions: Vec<usize> = ctx.patches.iter().map(|p| p.position).chain(ctx.return_patches.iter().copied()).collect();
    for position in &ctx.return_patches {
        ctx.out[*position] = Instruction::Ld(u64::try_from(exit_point).unwrap_or(0));
    }
    ctx.resolve_patches();
    (ctx.out, ctx.call_patches, internal_jump_positions)
}

/// A pending forward jump-target patch: `Ld(0)` was emitted at `position`
/// as a placeholder; once the real target index is known, `position` gets
/// overwritten with `Ld(real_target)`.
struct Patch {
    position: usize,
    target: JumpTarget,
}

/// What a patch's real value should resolve to once known — computed
/// after the code around it has been emitted, never before.
enum JumpTarget {
    /// Resolved immediately after emitting the marked position's
    /// surrounding code (used for "jump past the branch I just emitted").
    AbsoluteLater(std::rc::Rc<std::cell::Cell<Option<usize>>>),
}

struct LowerCtx {
    out: Vec<Instruction>,
    patches: Vec<Patch>,
    /// Positions of every `Return`'s jump-to-end placeholder (§17.203 —
    /// `Ret` does not actually transfer control, confirmed directly
    /// against the real interpreter: it only decrements `call_depth`,
    /// nothing else. An early return must genuinely jump to the
    /// function's single exit point instead, the same way a real
    /// compiler backend handles it — resolved once the true end position
    /// is known, exactly like `If`/`While`'s own forward jump targets.
    return_patches: Vec<usize>,
    /// Positions of every same-module `Call`'s placeholder, paired with
    /// which function index it should eventually resolve to — `Call`
    /// pushes an *absolute bytecode position* as its target (confirmed
    /// directly against the real interpreter), not a function index, so
    /// a function-index placeholder here is not yet the real value;
    /// [`lower_module`] resolves every entry once it knows where each
    /// function actually starts in the combined, flat instruction
    /// stream every function in a module shares.
    call_patches: Vec<(usize, FunctionIndex)>,
}

impl LowerCtx {
    /// Lower `node`, leaving exactly one value on the stack — every
    /// `IrNode` variant yields a value, matching the IR's own design (see
    /// `aevor-ir`'s crate-level doc for why the IR does not distinguish
    /// expressions from statements).
    fn lower_node(&mut self, node: &IrNode) {
        match node {
            IrNode::IntLiteral(v) => self.out.push(Instruction::Ld(*v)),
            IrNode::LocalGet(slot) => {
                self.out.push(Instruction::Ld(u64::from(*slot)));
                self.out.push(Instruction::Ldm);
            }
            IrNode::LocalSet(slot, value) => {
                self.lower_node(value);
                self.out.push(Instruction::Dup);
                self.out.push(Instruction::Ld(u64::from(*slot)));
                self.out.push(Instruction::St);
            }
            IrNode::BinOp(op, a, b) => {
                self.lower_node(a);
                self.lower_node(b);
                self.out.push(binop_instruction(*op));
            }
            IrNode::UnOp(crate::IrUnOp::Not, a) => {
                self.lower_node(a);
                self.out.push(Instruction::Not);
            }
            IrNode::If { cond, then_branch, else_branch } => self.lower_if(cond, then_branch, else_branch),
            IrNode::While { cond, body } => self.lower_while(cond, body),
            IrNode::Return(value) => {
                match value {
                    Some(v) => self.lower_node(v),
                    None => self.out.push(Instruction::Ld(0)),
                }
                // Jump to the function's single exit point — Ret itself
                // does not transfer control (confirmed directly against
                // the real interpreter: it only decrements call_depth),
                // so an early return must genuinely jump past any
                // remaining code in this function, resolved once
                // lower_function knows the real exit position, the same
                // forward-patch mechanism If/While already use.
                self.return_patches.push(self.out.len());
                self.out.push(Instruction::Ld(0)); // placeholder, patched in lower_function
                self.out.push(Instruction::Jmp);
                // The IR still expects this node to "yield a value"
                // structurally for whatever lowered it (e.g. an If
                // branch ending in Return). This Ld(0) is dead code at
                // runtime — the Jmp above always skips past it — but
                // keeps the one-value-per-node invariant holding
                // structurally for the lowering logic itself.
                self.out.push(Instruction::Ld(0));
            }
            IrNode::SlotRead(key) => {
                self.lower_object_id(key);
                self.out.push(Instruction::SlotRead);
            }
            IrNode::SlotWrite { key, value } => {
                self.lower_node(value);
                self.lower_object_id(key);
                self.out.push(Instruction::SlotWrite);
            }
            IrNode::ObjectRead(id) => {
                self.lower_object_id(id);
                self.out.push(Instruction::ObjRead);
            }
            IrNode::ObjectWrite { id, value } => {
                // Value must be pushed BEFORE the id words, not after —
                // confirmed directly against the real interpreter's own
                // ObjWrite handler, which pops w3,w2,w1,w0,value in that
                // order (value last/deepest), not value-on-top as this
                // lowering originally, incorrectly, produced (§17.205,
                // found while building the first real reference
                // contract, before it was ever deployed).
                self.lower_node(value);
                self.lower_object_id(id);
                self.out.push(Instruction::ObjWrite);
            }
            IrNode::CallContract(address) => {
                self.lower_object_id(address);
                self.out.push(Instruction::CallContract);
            }
            IrNode::CallWithArgs { address, args } => {
                for arg in args {
                    self.lower_node(arg);
                }
                self.out.push(Instruction::Ld(args.iter().map(net_stack_effect).sum::<usize>() as u64));
                self.lower_object_id(address);
                self.out.push(Instruction::CallWithArgs);
            }
            IrNode::Arg(index) | IrNode::ReturnWord(index) => {
                self.lower_node(index);
                self.out.push(if matches!(node, IrNode::Arg(_)) { Instruction::Arg } else { Instruction::ReturnWord });
            }
            IrNode::ArgCount => self.out.push(Instruction::ArgCount),
            IrNode::Call(index) => {
                // Call pops an absolute bytecode position, not a
                // function index — the real value is patched in by
                // lower_module once every function's actual start
                // position in the combined stream is known.
                self.call_patches.push((self.out.len(), *index));
                self.out.push(Instruction::Ld(0)); // placeholder, patched in lower_module
                self.out.push(Instruction::Call);
            }
            IrNode::CurrentHeight => self.out.push(Instruction::CurrentHeight),
            IrNode::Caller => self.out.push(Instruction::Caller),
            IrNode::ImmediateCaller => self.out.push(Instruction::ImmediateCaller),
            IrNode::Revert(code) => {
                self.lower_node(code);
                self.out.push(Instruction::Revert);
                // Revert never returns control here -- the instruction
                // unwinds the call. Push a real 0 anyway, the same
                // "keeps the one-value-per-node invariant holding
                // structurally" reasoning the dead-code path after an
                // unconditional Jmp already uses just above: whatever
                // lowered this node still expects lower_node to leave
                // exactly one value behind, even though this specific
                // value can never actually be read.
                self.out.push(Instruction::Ld(0));
            }
            IrNode::BlockRound => self.out.push(Instruction::BlockRound),
            IrNode::ChainId => self.out.push(Instruction::ChainId),
            IrNode::TxValue => self.out.push(Instruction::TxValue),
            IrNode::GasRemaining => self.out.push(Instruction::GasRemaining),
            IrNode::Entropy => self.out.push(Instruction::Entropy),
            IrNode::SelfBalance => self.out.push(Instruction::SelfBalance),
            IrNode::Emit(topic, data) => {
                self.lower_node(topic);
                self.lower_node(data);
                self.out.push(Instruction::Emit);
                // A real bug, found by actually running the first
                // reference contract to use Emit (not caught by review
                // alone): Instruction::Emit's own real effect pops both
                // operands and pushes nothing back, net-zero -- unlike
                // every other value-producing IrNode, which nets to +1.
                // lower_function_with_call_patches appends an
                // unconditional Pop after every top-level body
                // statement, assuming that +1 convention; with Emit
                // used bare (an earlier "fix" removed its Discard
                // wrapper on the theory that Discard's own Pop was the
                // problem, which was only half right) that Pop had
                // nothing left to consume -- a genuine stack underflow,
                // not a hypothetical one. Fixed at the one place that
                // can't ripple into aevor-vm's own, already-proven
                // Instruction::Emit: push a real, inert 0 here so
                // IrNode::Emit's lowering nets to +1 like everything
                // else, leaving the raw instruction itself untouched.
                self.out.push(Instruction::Ld(0));
            }
            IrNode::BlockHashAt(height) => {
                self.lower_node(height);
                self.out.push(Instruction::BlockHashAt);
            }
            IrNode::EnterStatic => self.out.push(Instruction::EnterStatic),
            IrNode::ExitStatic => self.out.push(Instruction::ExitStatic),
            IrNode::DeployFromMemory { start_index, word_count, salt } => {
                self.lower_node(start_index);
                self.lower_node(word_count);
                self.lower_object_id(salt);
                self.out.push(Instruction::DeployFromMemory);
            }
            IrNode::TeeEnter => self.out.push(Instruction::TeeEnter),
            IrNode::TeeExit => self.out.push(Instruction::TeeExit),
            IrNode::TeeAttest => self.out.push(Instruction::TeeAttest),
            IrNode::Discard(inner) => {
                self.lower_node(inner);
                self.out.push(Instruction::Pop);
                // Discard's own contract is "yields nothing useful";
                // push a real 0 so the one-value-per-node invariant
                // still holds for whatever lowered this Discard.
                self.out.push(Instruction::Ld(0));
            }
        }
    }

    /// Lower a block (`Vec<IrNode>`) where only the last node's value
    /// matters — every earlier node's yielded value is discarded, the
    /// same convention `lower_function`'s own top level uses.
    fn lower_block(&mut self, block: &[IrNode]) {
        match block.split_last() {
            None => self.out.push(Instruction::Ld(0)), // an empty branch yields 0
            Some((last, rest)) => {
            for node in rest {
                self.lower_node(node);
                // D-15: one Pop per yielded value, not one per statement.
                for _ in 0..net_stack_effect(node) {
                    self.out.push(Instruction::Pop);
                }
            }
                self.lower_node(last);
            }
        }
    }

    fn lower_object_id(&mut self, id: &crate::IrObjectId) {
        for word in &id.words {
            self.lower_node(word);
        }
    }

    /// `if cond { then_branch } else { else_branch }`. `Jz` pops
    /// condition then target (confirmed directly against the real
    /// interpreter, not assumed) — so the target must be pushed *before*
    /// the condition-computing code.
    fn lower_if(&mut self, cond: &IrNode, then_branch: &[IrNode], else_branch: &[IrNode]) {
        let else_target = std::rc::Rc::new(std::cell::Cell::new(None));
        let end_target = std::rc::Rc::new(std::cell::Cell::new(None));

        self.emit_patch(JumpTarget::AbsoluteLater(std::rc::Rc::clone(&else_target)));
        self.lower_node(cond);
        self.out.push(Instruction::Jz);

        self.lower_block(then_branch);
        self.emit_patch(JumpTarget::AbsoluteLater(std::rc::Rc::clone(&end_target)));
        self.out.push(Instruction::Jmp);

        else_target.set(Some(self.out.len()));
        self.lower_block(else_branch);

        end_target.set(Some(self.out.len()));
    }

    /// `while cond { body }`. Same `Jz` push-order requirement as `If`.
    fn lower_while(&mut self, cond: &IrNode, body: &[IrNode]) {
        let loop_start = self.out.len();
        let end_target = std::rc::Rc::new(std::cell::Cell::new(None));

        self.emit_patch(JumpTarget::AbsoluteLater(std::rc::Rc::clone(&end_target)));
        self.lower_node(cond);
        self.out.push(Instruction::Jz);

        for node in body {
            self.lower_node(node);
            self.out.push(Instruction::Pop);
        }
        self.out.push(Instruction::Ld(u64::try_from(loop_start).unwrap_or(0)));
        self.out.push(Instruction::Jmp);

        end_target.set(Some(self.out.len()));
        // While's own contract (see IrNode::While's doc): yields 0.
        self.out.push(Instruction::Ld(0));
    }

    fn emit_patch(&mut self, target: JumpTarget) {
        self.patches.push(Patch { position: self.out.len(), target });
        self.out.push(Instruction::Ld(0)); // placeholder, patched in resolve_patches
    }

    fn resolve_patches(&mut self) {
        for patch in &self.patches {
            let JumpTarget::AbsoluteLater(cell) = &patch.target;
            let real_target = cell.get().unwrap_or(0);
            self.out[patch.position] = Instruction::Ld(u64::try_from(real_target).unwrap_or(0));
        }
    }
}

fn binop_instruction(op: crate::IrBinOp) -> Instruction {
    use crate::IrBinOp;
    match op {
        IrBinOp::Add => Instruction::Add,
        IrBinOp::Sub => Instruction::Sub,
        IrBinOp::Mul => Instruction::Mul,
        IrBinOp::Div => Instruction::Div,
        IrBinOp::Mod => Instruction::Mod,
        IrBinOp::And => Instruction::And,
        IrBinOp::Or => Instruction::Or,
        IrBinOp::Xor => Instruction::Xor,
        IrBinOp::Shl => Instruction::Shl,
        IrBinOp::Shr => Instruction::Shr,
        IrBinOp::Eq => Instruction::Eq,
        IrBinOp::Lt => Instruction::Lt,
        IrBinOp::Gt => Instruction::Gt,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{IrBinOp, IrUnOp, IrObjectId, verify};
    use aevor_core::primitives::GasAmount;
    use aevor_vm::interpreter::Interpreter;

    fn run(nodes: Vec<IrNode>) -> u64 {
        let func = IrFunction {
            name: "test".into(),
            local_count: 8,
            param_count: 0,
            required_privacy: aevor_core::privacy::PrivacyLevel::Public,
            body: nodes,
        };
        let bytecode = lower_function(&func);
        let outcome = Interpreter::new(GasAmount(1_000_000), 16)
            .execute(&bytecode)
            .unwrap_or_else(|e| panic!("lowered bytecode must genuinely execute, not abort: {e:?}\nbytecode: {bytecode:?}"));
        outcome.return_value
    }

    fn run_module(module: &IrModule) -> u64 {
        let bytecode = lower_module(module);
        let outcome = Interpreter::new(GasAmount(1_000_000), 16)
            .execute(&bytecode)
            .unwrap_or_else(|e| panic!("lowered module bytecode must genuinely execute, not abort: {e:?}\nbytecode: {bytecode:?}"));
        outcome.return_value
    }

    #[test]
    fn lower_module_resolves_a_genuine_cross_function_call_to_a_real_position() {
        // Function 0 ("main"): store 21 into local slot 0, call function
        // 1, return whatever it leaves on the stack.
        // Function 1 ("double"): read local slot 0 (the shared-memory
        // argument-passing convention this design currently uses --
        // memory is not per-call-frame isolated), multiply by 2, return.
        let main = IrFunction {
            name: "main".into(),
            local_count: 1,
            param_count: 0,
            required_privacy: aevor_core::privacy::PrivacyLevel::Public,
            body: vec![
                IrNode::Discard(Box::new(IrNode::LocalSet(0, Box::new(IrNode::IntLiteral(21))))),
                IrNode::Return(Some(Box::new(IrNode::Call(1)))),
            ],
        };
        let double = IrFunction {
            name: "double".into(),
            local_count: 1,
            param_count: 0,
            required_privacy: aevor_core::privacy::PrivacyLevel::Public,
            body: vec![IrNode::Return(Some(Box::new(IrNode::BinOp(
                IrBinOp::Mul,
                Box::new(IrNode::LocalGet(0)),
                Box::new(IrNode::IntLiteral(2)),
            ))))],
        };
        let module = IrModule { name: "m".into(), functions: vec![main, double] };
        let result = run_module(&module);
        assert_eq!(result, 42, "a genuine cross-function call, lowered through lower_module and executed via the real interpreter, must produce the called function's real result (21 * 2)");
    }

    #[test]
    fn lower_module_shifts_a_non_first_functions_own_if_branch_correctly() {
        // The real, broader proof behind §17.204's fix: not just Return
        // patches (the first test that caught the bug), but If/While's
        // own internal jump targets in a function that ISN'T first in
        // the module must also be shifted correctly once concatenated
        // after another function's code.
        let first = IrFunction {
            name: "first".into(),
            local_count: 0,
            param_count: 0,
            required_privacy: aevor_core::privacy::PrivacyLevel::Public,
            body: vec![IrNode::Return(Some(Box::new(IrNode::Call(1))))],
        };
        let second = IrFunction {
            name: "second".into(),
            local_count: 0,
            param_count: 0,
            required_privacy: aevor_core::privacy::PrivacyLevel::Public,
            body: vec![IrNode::Return(Some(Box::new(IrNode::If {
                cond: Box::new(IrNode::IntLiteral(1)),
                then_branch: vec![IrNode::IntLiteral(777)],
                else_branch: vec![IrNode::IntLiteral(888)],
            })))],
        };
        let module = IrModule { name: "m".into(), functions: vec![first, second] };
        let result = run_module(&module);
        assert_eq!(result, 777, "the second function's own If, with jump targets computed relative to its own isolated start at 0, must still resolve correctly once shifted after the first function's code");
    }

    #[test]
    fn lowers_int_literal_and_returns_it() {
        let result = run(vec![IrNode::Return(Some(Box::new(IrNode::IntLiteral(42))))]);
        assert_eq!(result, 42);
    }

    #[test]
    fn lowers_arithmetic() {
        // (2 + 3) * 4 = 20
        let expr = IrNode::BinOp(
            IrBinOp::Mul,
            Box::new(IrNode::BinOp(IrBinOp::Add, Box::new(IrNode::IntLiteral(2)), Box::new(IrNode::IntLiteral(3)))),
            Box::new(IrNode::IntLiteral(4)),
        );
        let result = run(vec![IrNode::Return(Some(Box::new(expr)))]);
        assert_eq!(result, 20);
    }

    #[test]
    fn local_variable_genuinely_round_trips_through_real_memory() {
        // let x = 7; return x; -- proves LocalSet/LocalGet lower to
        // genuinely working St/Ldm, not just "compiles".
        let result = run(vec![
            IrNode::Discard(Box::new(IrNode::LocalSet(0, Box::new(IrNode::IntLiteral(7))))),
            IrNode::Return(Some(Box::new(IrNode::LocalGet(0)))),
        ]);
        assert_eq!(result, 7);
    }

    #[test]
    fn local_set_yields_the_assigned_value_per_its_own_documented_contract() {
        // return (x = 9) + 1 -- LocalSet's doc promises it yields the
        // value it stored, not just that the store happens.
        let expr = IrNode::BinOp(
            IrBinOp::Add,
            Box::new(IrNode::LocalSet(0, Box::new(IrNode::IntLiteral(9)))),
            Box::new(IrNode::IntLiteral(1)),
        );
        let result = run(vec![IrNode::Return(Some(Box::new(expr)))]);
        assert_eq!(result, 10);
    }

    #[test]
    fn if_true_branch_is_genuinely_taken() {
        let expr = IrNode::If {
            cond: Box::new(IrNode::IntLiteral(1)),
            then_branch: vec![IrNode::IntLiteral(100)],
            else_branch: vec![IrNode::IntLiteral(200)],
        };
        let result = run(vec![IrNode::Return(Some(Box::new(expr)))]);
        assert_eq!(result, 100, "a non-zero condition must genuinely take the then branch, not fall through to else");
    }

    #[test]
    fn if_false_branch_is_genuinely_taken() {
        let expr = IrNode::If {
            cond: Box::new(IrNode::IntLiteral(0)),
            then_branch: vec![IrNode::IntLiteral(100)],
            else_branch: vec![IrNode::IntLiteral(200)],
        };
        let result = run(vec![IrNode::Return(Some(Box::new(expr)))]);
        assert_eq!(result, 200, "a zero condition must genuinely take the else branch");
    }

    #[test]
    fn nested_if_genuinely_resolves_both_levels_of_jump_targets() {
        // The real reason this matters: a single If proves the patch
        // mechanism works once; nesting proves the patch positions for
        // the outer If aren't corrupted by the inner If's own patches
        // being emitted in between them.
        let inner = IrNode::If {
            cond: Box::new(IrNode::IntLiteral(1)),
            then_branch: vec![IrNode::IntLiteral(11)],
            else_branch: vec![IrNode::IntLiteral(22)],
        };
        let outer = IrNode::If {
            cond: Box::new(IrNode::IntLiteral(0)),
            then_branch: vec![IrNode::IntLiteral(99)],
            else_branch: vec![inner],
        };
        let result = run(vec![IrNode::Return(Some(Box::new(outer)))]);
        assert_eq!(result, 11, "outer condition false -> else (inner If) -> inner condition true -> 11");
    }

    fn counter_object_id() -> IrObjectId {
        IrObjectId {
            words: [
                Box::new(IrNode::IntLiteral(0)),
                Box::new(IrNode::IntLiteral(0)),
                Box::new(IrNode::IntLiteral(0)),
                Box::new(IrNode::IntLiteral(42)),
            ],
        }
    }

    fn build_counter_module() -> IrModule {
        let increment = IrFunction {
            name: "increment".into(),
            local_count: 1,
            param_count: 0,
            required_privacy: aevor_core::privacy::PrivacyLevel::Public,
            body: vec![
                IrNode::Discard(Box::new(IrNode::LocalSet(
                    0,
                    Box::new(IrNode::BinOp(
                        IrBinOp::Add,
                        Box::new(IrNode::ObjectRead(counter_object_id())),
                        Box::new(IrNode::IntLiteral(1)),
                    )),
                ))),
                IrNode::Discard(Box::new(IrNode::ObjectWrite {
                    id: counter_object_id(),
                    value: Box::new(IrNode::LocalGet(0)),
                })),
                IrNode::Return(Some(Box::new(IrNode::LocalGet(0)))),
            ],
        };
        IrModule { name: "counter".into(), functions: vec![increment] }
    }

    /// Run `bytecode` through the real `execute_with_objects` path, with
    /// a real in-memory backend and a real declared read/write set
    /// covering exactly the counter's own object id — reused across
    /// calls within one test so successive invocations genuinely see
    /// each other's writes, the same way separate real transactions
    /// against a real deployed contract would.
    fn run_against_real_objects(
        bytecode: &[Instruction],
        store: &mut aevor_storage::objects::ObjectStore,
    ) -> u64 {
        let counter_id = aevor_core::primitives::ObjectId(aevor_core::primitives::Hash256({
            let mut b = [0u8; 32];
            b[24..32].copy_from_slice(&42u64.to_be_bytes());
            b
        }));
        let declared = aevor_dag::dependency::ReadWriteSet {
            transaction: aevor_core::primitives::Hash256([1u8; 32]),
            reads: vec![counter_id],
            writes: vec![counter_id],
        };
        let mut gate = aevor_vm::objects::GatedObjectStore::new(store, &declared);
        let tx_context = aevor_vm::context::TransactionContext {
            sender: aevor_core::primitives::Address([7u8; 32]),
            nonce: aevor_core::primitives::Nonce(0),
            gas_limit: GasAmount(1_000_000),
            value: aevor_core::primitives::Amount::ZERO,
            entropy_seed: [0u8; 32],
            sender_balance: aevor_core::primitives::Amount::ZERO,
        };
        let heap = aevor_vm::memory::PrivateHeap::new(4096);
        let block_context = aevor_vm::context::BlockContext {
            height: aevor_core::primitives::BlockHeight(1),
            timestamp: aevor_core::consensus::ConsensusTimestamp { round: 0, sequence: 0, block_height: 1 },
            chain_id: aevor_core::primitives::ChainId(1),
        };
        let outcome = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(bytecode, &mut gate, &tx_context, &heap, &block_context)
            .unwrap_or_else(|e| panic!("the real reference counter contract must genuinely execute against real object storage, not abort: {e:?}"));
        // ep1: writes are BUFFERED in the gate, never applied directly — so
        // this helper must apply this transaction's writes exactly as the
        // executor's sequential pass does before returning. Each call here
        // models one transaction against the shared store; without this
        // drain the next call reads the stale prior state and the counter
        // never advances past 1. (This fix point was applied once before
        // and lost when the IR-expansion work rebuilt this test area —
        // recorded so it is not re-derived a third time.)
        for record in gate.into_writes() {
            store.put(&record).expect("applying a buffered write to the real store must succeed");
        }
        outcome.return_value
    }

    #[test]
    fn the_real_reference_counter_contract_genuinely_increments_across_real_calls() {
        // This is the exact module about to be deployed via the real
        // CLI against a real running node — proven here first, against
        // real object storage, before it's ever handed to a live
        // process. The bug this test exists to catch already existed
        // once (§17.205): ObjectWrite's push order was backwards
        // (id-then-value instead of value-then-id), found by reading the
        // real interpreter's own pop order directly rather than assuming
        // the lowering was correct because it compiled.
        let module = build_counter_module();
        verify::verify_module(&module).expect("the reference counter module must pass real verification");
        let bytecode = lower_module(&module);

        let mut store = aevor_storage::objects::ObjectStore::new(Box::new(aevor_storage::backend::MemoryBackend::new()));

        let first = run_against_real_objects(&bytecode, &mut store);
        assert_eq!(first, 1, "the first increment, against a never-before-written counter, must read 0 and write 1");

        let second = run_against_real_objects(&bytecode, &mut store);
        assert_eq!(second, 2, "the second increment, against the SAME store, must genuinely read back the 1 the first call wrote, not start over from 0");

        let third = run_against_real_objects(&bytecode, &mut store);
        assert_eq!(third, 3, "a third call must continue the real sequence, proving this isn't a coincidental pass at count=2");
    }

    /// A second reference contract (§17.214/WU-26): proves `IrNode::Revert`
    /// composes correctly with `If`/`ObjectRead`/comparison through the
    /// full real pipeline — lowering, verification, and the real
    /// interpreter — not merely that the raw `Revert` instruction works in
    /// isolation (already proven separately in `aevor-vm`). Increments a
    /// counter capped at 3; the 4th call must genuinely revert rather than
    /// silently keep incrementing or panic some other way.
    fn build_capped_counter_module() -> IrModule {
        let cap = 3u64;
        let restricted_increment = IrFunction {
            name: "restricted_increment".into(),
            local_count: 1,
            param_count: 0,
            required_privacy: aevor_core::privacy::PrivacyLevel::Public,
            body: vec![IrNode::Discard(Box::new(IrNode::LocalSet(0, Box::new(IrNode::ObjectRead(counter_object_id()))))), IrNode::If {
                cond: Box::new(IrNode::BinOp(IrBinOp::Lt, Box::new(IrNode::LocalGet(0)), Box::new(IrNode::IntLiteral(cap)))),
                then_branch: vec![
                    IrNode::Discard(Box::new(IrNode::ObjectWrite {
                        id: counter_object_id(),
                        value: Box::new(IrNode::BinOp(IrBinOp::Add, Box::new(IrNode::LocalGet(0)), Box::new(IrNode::IntLiteral(1)))),
                    })),
                    IrNode::Return(Some(Box::new(IrNode::BinOp(IrBinOp::Add, Box::new(IrNode::LocalGet(0)), Box::new(IrNode::IntLiteral(1)))))),
                ],
                // 1 is an application-chosen code (this contract's own
                // convention, not a VM-internal one) -- proving the whole
                // point of Revert over a bare VM abort: the contract
                // picked this code, not the interpreter.
                else_branch: vec![IrNode::Revert(Box::new(IrNode::IntLiteral(1)))],
            }],
        };
        IrModule { name: "capped_counter".into(), functions: vec![restricted_increment] }
    }

    /// A third reference contract (§17.214/WU-26): proves `IrNode::Emit`
    /// composes cleanly through the real pipeline — unlike `Caller`
    /// (`ea1`) or `SelfBalance`/`DeployFromMemory`'s outputs, `Emit`
    /// takes two ordinary scalar expressions, not a multi-word value, so
    /// it needs none of the raw-bytecode workaround
    /// `ownership_check_genuinely_composes_caller_and_revert` (in
    /// `aevor-vm`) required. A realistic pattern: increment the counter,
    /// then emit a real event carrying the new value, the same
    /// "notify observers of the new state" shape any real dApp's
    /// off-chain indexer would depend on.
    fn build_emitting_counter_module() -> IrModule {
        let emit_on_increment = IrFunction {
            name: "emit_on_increment".into(),
            local_count: 1,
            param_count: 0,
            required_privacy: aevor_core::privacy::PrivacyLevel::Public,
            body: vec![
                IrNode::Discard(Box::new(IrNode::LocalSet(
                    0,
                    Box::new(IrNode::BinOp(IrBinOp::Add, Box::new(IrNode::ObjectRead(counter_object_id())), Box::new(IrNode::IntLiteral(1)))),
                ))),
                IrNode::Discard(Box::new(IrNode::ObjectWrite { id: counter_object_id(), value: Box::new(IrNode::LocalGet(0)) })),
                // topic=1 is this contract's own chosen convention for
                // "counter incremented" -- an off-chain indexer watching
                // for topic=1 events knows exactly what data to expect,
                // the same way a real event ABI would document it.
                //
                // Deliberately NOT wrapped in Discard, unlike the
                // ObjectWrite above it -- a real bug, caught here before
                // ever compiling, not left in: Emit's own lowering pops
                // both its operands and pushes nothing back (net-zero
                // stack effect), unlike every other value-producing node
                // Discard exists to clean up after (which all net to
                // +1). Discard(Emit(...)) would have its own Pop reach
                // back past Emit's genuinely-empty contribution and
                // remove whatever this ObjectWrite statement actually
                // left behind instead, corrupting the program's real
                // state one statement early.
                IrNode::Emit(Box::new(IrNode::IntLiteral(1)), Box::new(IrNode::LocalGet(0))),
                IrNode::Return(Some(Box::new(IrNode::LocalGet(0)))),
            ],
        };
        IrModule { name: "emitting_counter".into(), functions: vec![emit_on_increment] }
    }

    #[test]
    fn the_emitting_counter_increments_and_emits_a_real_event_with_the_new_value() {
        let module = build_emitting_counter_module();
        verify::verify_module(&module).expect("the emitting-counter module must pass real verification");
        let bytecode = lower_module(&module);
        let counter_id = aevor_core::primitives::ObjectId(aevor_core::primitives::Hash256({
            let mut b = [0u8; 32];
            b[24..32].copy_from_slice(&42u64.to_be_bytes());
            b
        }));
        let declared = aevor_dag::dependency::ReadWriteSet {
            transaction: aevor_core::primitives::Hash256([1u8; 32]),
            reads: vec![counter_id],
            writes: vec![counter_id],
        };
        let tx_context = aevor_vm::context::TransactionContext {
            sender: aevor_core::primitives::Address([7u8; 32]),
            nonce: aevor_core::primitives::Nonce(0),
            gas_limit: GasAmount(1_000_000),
            value: aevor_core::primitives::Amount::ZERO,
            entropy_seed: [0u8; 32],
            sender_balance: aevor_core::primitives::Amount::ZERO,
        };
        let heap = aevor_vm::memory::PrivateHeap::new(4096);
        let block_context = aevor_vm::context::BlockContext {
            height: aevor_core::primitives::BlockHeight(1),
            timestamp: aevor_core::consensus::ConsensusTimestamp { round: 0, sequence: 0, block_height: 1 },
            chain_id: aevor_core::primitives::ChainId(1),
        };
        let mut store = aevor_storage::objects::ObjectStore::new(Box::new(aevor_storage::backend::MemoryBackend::new()));

        // First call: 0 -> 1, must emit (topic=1, data=1).
        let mut gate1 = aevor_vm::objects::GatedObjectStore::new(&mut store, &declared);
        let out1 = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&bytecode, &mut gate1, &tx_context, &heap, &block_context)
            .expect("first call must succeed");
        assert_eq!(out1.return_value, 1, "the counter's real new value after the first increment");
        assert_eq!(out1.events, vec![(1, 1)], "must emit exactly (topic=1, data=the real new value), not a stale or placeholder one");
        // ep1: the first call's writes are buffered in its gate — apply them
        // exactly as the executor's sequential pass does before the second
        // call, or gate2 reads stale state and the counter never advances.
        for record in gate1.into_writes() {
            store.put(&record).expect("applying a buffered write to the real store must succeed");
        }

        // Second call: 1 -> 2, must emit (topic=1, data=2) -- proves the
        // emitted data genuinely tracks the real, changing state on each
        // call, not a value baked in once.
        let mut gate2 = aevor_vm::objects::GatedObjectStore::new(&mut store, &declared);
        let out2 = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&bytecode, &mut gate2, &tx_context, &heap, &block_context)
            .expect("second call must succeed");
        assert_eq!(out2.return_value, 2);
        assert_eq!(out2.events, vec![(1, 2)], "the second call's emitted data must reflect the real, now-different counter value");
    }

    #[test]
    fn the_capped_counter_increments_normally_under_the_cap_and_genuinely_reverts_once_it_is_reached() {
        let module = build_capped_counter_module();
        verify::verify_module(&module).expect("the capped-counter module must pass real verification");
        let bytecode = lower_module(&module);
        let mut store = aevor_storage::objects::ObjectStore::new(Box::new(aevor_storage::backend::MemoryBackend::new()));

        assert_eq!(run_against_real_objects(&bytecode, &mut store), 1, "1st call: 0 < 3, increments to 1");
        assert_eq!(run_against_real_objects(&bytecode, &mut store), 2, "2nd call: 1 < 3, increments to 2");
        assert_eq!(run_against_real_objects(&bytecode, &mut store), 3, "3rd call: 2 < 3, increments to 3");

        // The 4th call: 3 is not < 3, so this must genuinely revert with
        // this contract's own chosen code (1) -- not silently increment
        // to 4, not panic, not a VM-internal ContractAbort code.
        let counter_id = aevor_core::primitives::ObjectId(aevor_core::primitives::Hash256({
            let mut b = [0u8; 32];
            b[24..32].copy_from_slice(&42u64.to_be_bytes());
            b
        }));
        let declared = aevor_dag::dependency::ReadWriteSet {
            transaction: aevor_core::primitives::Hash256([1u8; 32]),
            reads: vec![counter_id],
            writes: vec![counter_id],
        };
        let mut gate = aevor_vm::objects::GatedObjectStore::new(&mut store, &declared);
        let tx_context = aevor_vm::context::TransactionContext {
            sender: aevor_core::primitives::Address([7u8; 32]),
            nonce: aevor_core::primitives::Nonce(0),
            gas_limit: GasAmount(1_000_000),
            value: aevor_core::primitives::Amount::ZERO,
            entropy_seed: [0u8; 32],
            sender_balance: aevor_core::primitives::Amount::ZERO,
        };
        let heap = aevor_vm::memory::PrivateHeap::new(4096);
        let block_context = aevor_vm::context::BlockContext {
            height: aevor_core::primitives::BlockHeight(1),
            timestamp: aevor_core::consensus::ConsensusTimestamp { round: 0, sequence: 0, block_height: 1 },
            chain_id: aevor_core::primitives::ChainId(1),
        };
        let result = Interpreter::new(GasAmount(1_000_000), 16).execute_with_objects(&bytecode, &mut gate, &tx_context, &heap, &block_context);
        assert!(
            matches!(result, Err(aevor_vm::VmError::Reverted { code: 1 })),
            "the 4th call must genuinely revert with this contract's own code (1), not silently succeed or abort some other way: {result:?}"
        );

        // And the object itself must be genuinely unchanged by the
        // reverted call -- still 3, not corrupted or advanced to 4. A
        // minimal, separate read-only program (push the object id's four
        // words, then ObjRead) rather than the increment bytecode, so
        // this check can't accidentally re-trigger the same revert path
        // and mask a real corruption.
        let read_only = vec![
            Instruction::Ld(0), Instruction::Ld(0), Instruction::Ld(0), Instruction::Ld(42), Instruction::ObjRead,
        ];
        assert_eq!(
            run_against_real_objects(&read_only, &mut store),
            3,
            "the counter must still read back exactly 3 after the reverted call -- the revert must not have partially applied"
        );
    }

    #[test]
    fn while_loop_genuinely_iterates_and_sums_correctly() {
        // The real "small contract" proof: sum 1..=5 using a while loop
        // with two locals (counter in slot 0, accumulator in slot 1) --
        // not a single expression, a genuine small program.
        // local[0] = 1; local[1] = 0;
        // while (local[0] <= 5 via Not(Gt(local0,5))) { local[1] += local[0]; local[0] += 1; }
        // return local[1];
        let body = vec![
            IrNode::Discard(Box::new(IrNode::LocalSet(0, Box::new(IrNode::IntLiteral(1))))),
            IrNode::Discard(Box::new(IrNode::LocalSet(1, Box::new(IrNode::IntLiteral(0))))),
            IrNode::While {
                cond: Box::new(IrNode::UnOp(
                    IrUnOp::Not,
                    Box::new(IrNode::BinOp(IrBinOp::Gt, Box::new(IrNode::LocalGet(0)), Box::new(IrNode::IntLiteral(5)))),
                )),
                body: vec![
                    IrNode::Discard(Box::new(IrNode::LocalSet(
                        1,
                        Box::new(IrNode::BinOp(IrBinOp::Add, Box::new(IrNode::LocalGet(1)), Box::new(IrNode::LocalGet(0)))),
                    ))),
                    IrNode::Discard(Box::new(IrNode::LocalSet(
                        0,
                        Box::new(IrNode::BinOp(IrBinOp::Add, Box::new(IrNode::LocalGet(0)), Box::new(IrNode::IntLiteral(1)))),
                    ))),
                ],
            },
            IrNode::Return(Some(Box::new(IrNode::LocalGet(1)))),
        ];
        let result = run(body);
        assert_eq!(result, 15, "1+2+3+4+5 = 15 -- proves the loop genuinely iterates the real number of times, not once, not infinitely");
    }

    #[test]
    fn while_loop_with_a_false_condition_never_executes_its_body() {
        let body = vec![
            IrNode::Discard(Box::new(IrNode::LocalSet(0, Box::new(IrNode::IntLiteral(0))))),
            IrNode::While {
                cond: Box::new(IrNode::IntLiteral(0)), // always false
                body: vec![IrNode::Discard(Box::new(IrNode::LocalSet(0, Box::new(IrNode::IntLiteral(999)))))],
            },
            IrNode::Return(Some(Box::new(IrNode::LocalGet(0)))),
        ];
        let result = run(body);
        assert_eq!(result, 0, "a loop whose condition is false from the start must never run its body even once");
    }

    #[test]
    fn function_falling_off_its_own_end_returns_zero() {
        // No explicit Return at all.
        let result = run(vec![IrNode::Discard(Box::new(IrNode::IntLiteral(5)))]);
        assert_eq!(result, 0);
    }

    #[test]
    fn comparison_and_logical_ops_lower_correctly() {
        let expr = IrNode::UnOp(
            IrUnOp::Not,
            Box::new(IrNode::BinOp(IrBinOp::Eq, Box::new(IrNode::IntLiteral(3)), Box::new(IrNode::IntLiteral(3)))),
        );
        let result = run(vec![IrNode::Return(Some(Box::new(expr)))]);
        assert_eq!(result, 0, "3 == 3 is true (1), Not(1) is 0");
    }
}
