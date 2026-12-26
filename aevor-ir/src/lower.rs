//! IR-to-bytecode lowering — the one real compiler backend every frontend
//! shares (`m6`). This is what makes "equivalent programs in any language
//! produce equivalent bytecode behaviour" (`m19`) achievable: there is
//! exactly one place a `while` loop, an `if`, or a local variable becomes
//! real `aevor-vm` instructions, so no frontend can silently diverge from
//! another's control-flow semantics.
//!
//! **One stream.** `aevor-vm`'s `Call` jumps to a position of the running
//! program, so all functions of a module are laid out one after the other. The
//! program begins with an entry that picks the function by its selector (guide
//! 10.30 §3). If none has a signature, the first one runs, but only for a call
//! without any arguments.
//!
//! **Calls.** The caller leaves the argument words on the stack. The function
//! moves them into its parameters, clears its other locals, and leaves its
//! result words on the stack when it returns.
//!
//! **Locals → memory.** Every function has memory of its own, followed by a few
//! spare words for moving values. A call that can lead back into the calling
//! function first puts that function's locals on the stack, and takes them back
//! afterwards; only recursion pays for that.
//!
//! **Jumps.** A target is a label; once everything is laid out, each place that
//! names a label gets its position.

use crate::{FunctionIndex, IrFunction, IrModule, IrNode, IrResult};
use aevor_vm::instructions::Instruction;

/// What a contract reverts with when it has no function with the selector it
/// was called with (guide 10.30 §3).
pub const UNKNOWN_FUNCTION: u64 = u64::MAX;

/// Lower a module to the instruction stream that is deployed as its bytecode.
///
/// # Errors
/// The module does not pass [`crate::verify::verify_module`].
pub fn lower_module(module: &IrModule) -> IrResult<Vec<Instruction>> {
    crate::verify::verify_module(module)?;
    let mut lowering = Lowering::new(module);
    let end = lowering.new_label();
    lowering.entry(end);
    for index in 0..module.functions.len() {
        lowering.function(index);
    }
    lowering.set(end);
    lowering.out.push(Instruction::Nop); // a jump must land inside the program
    Ok(lowering.finish())
}

type Label = usize;

struct Lowering<'m> {
    module: &'m IrModule,
    out: Vec<Instruction>,
    /// Position of each label. Label `n` is the start of function `n`.
    labels: Vec<usize>,
    /// Places in `out` that hold the position of a label.
    uses: Vec<(usize, Label)>,
    /// First memory word of each function.
    frames: Vec<u64>,
    /// Spare words at the end of each function's memory.
    spare: u32,
    /// `leads_to[f]`: the functions a call of `f` may run.
    leads_to: Vec<Vec<bool>>,
    /// The function being lowered, and the words it has on the stack.
    current: usize,
    depth: u32,
}

impl<'m> Lowering<'m> {
    fn new(module: &'m IrModule) -> Self {
        let functions = &module.functions;
        let spare = functions.iter().map(|f| f.param_count.max(f.return_count)).max().unwrap_or(0);
        let mut next = 0u64;
        let frames = functions
            .iter()
            .map(|f| {
                let start = next;
                next += u64::from(f.local_count) + u64::from(spare);
                start
            })
            .collect();
        Self {
            module,
            out: Vec::new(),
            labels: vec![0; functions.len()],
            uses: Vec::new(),
            frames,
            spare,
            leads_to: leads_to(module),
            current: 0,
            depth: 0,
        }
    }

    fn new_label(&mut self) -> Label {
        self.labels.push(0);
        self.labels.len() - 1
    }

    fn set(&mut self, label: Label) {
        self.labels[label] = self.out.len();
    }

    /// Push the position of a label.
    fn load_label(&mut self, label: Label) {
        self.uses.push((self.out.len(), label));
        self.load(0);
    }

    fn jump(&mut self, label: Label) {
        self.load_label(label);
        self.out.push(Instruction::Jmp);
    }

    fn finish(mut self) -> Vec<Instruction> {
        for (at, label) in self.uses {
            self.out[at] = Instruction::Ld(self.labels[label] as u64);
        }
        self.out
    }

    fn load(&mut self, value: u64) {
        self.out.push(Instruction::Ld(value));
    }

    fn pop(&mut self, words: u32) {
        self.out.extend((0..words).map(|_| Instruction::Pop));
    }

    /// Push `count` memory words, beginning at `start`.
    fn load_words(&mut self, start: u64, count: u32) {
        for at in 0..u64::from(count) {
            self.out.extend([Instruction::Ld(start + at), Instruction::Ldm]);
        }
    }

    /// The reverse of [`Self::load_words`].
    fn store_words(&mut self, start: u64, count: u32) {
        for at in (0..u64::from(count)).rev() {
            self.out.extend([Instruction::Ld(start + at), Instruction::St]);
        }
    }

    fn here(&self) -> &'m IrFunction {
        &self.module.functions[self.current]
    }

    fn frame(&self) -> u64 {
        self.frames[self.current]
    }

    fn spare_start(&self) -> u64 {
        self.frame() + u64::from(self.here().local_count)
    }

    fn entry(&mut self, end: Label) {
        let module = self.module;
        let mut public = false;
        for (index, function) in module.functions.iter().enumerate() {
            let Some(signature) = &function.signature else { continue };
            public = true;
            let next = self.new_label();
            self.load_label(next); // `Jz` takes the condition first, then this
            self.out.extend([Instruction::Ld(0), Instruction::Arg]);
            self.load(u64::from(u32::from_be_bytes(aevor_vm::abi::selector(signature))));
            self.out.extend([Instruction::Eq, Instruction::Jz]);
            for param in 1..=u64::from(function.param_count) {
                self.out.extend([Instruction::Ld(param), Instruction::Arg]);
            }
            self.load_label(index);
            self.out.push(Instruction::Call);
            self.jump(end);
            self.set(next);
        }
        if public {
            self.out.extend([Instruction::Ld(UNKNOWN_FUNCTION), Instruction::Revert]);
        } else {
            // Without signatures there is nothing to choose by. Running the first
            // function for a call that names another one would do the wrong
            // thing silently, so it runs only when called with nothing at all.
            let run = self.new_label();
            self.load_label(run);
            self.out.extend([Instruction::ArgCount, Instruction::Jz]);
            self.out.extend([Instruction::Ld(UNKNOWN_FUNCTION), Instruction::Revert]);
            self.set(run);
            self.load_label(0);
            self.out.push(Instruction::Call);
            self.jump(end);
        }
    }

    fn function(&mut self, index: usize) {
        (self.current, self.depth) = (index, 0);
        self.set(index);
        let function = self.here();
        self.store_words(self.frame(), function.param_count);
        // Memory is still empty at the first run, not when called again.
        if self.leads_to.iter().any(|targets| targets[index]) {
            for slot in function.param_count..function.local_count {
                self.out.extend([Instruction::Ld(0), Instruction::Ld(self.frame() + u64::from(slot)), Instruction::St]);
            }
        }
        self.statements(&function.body);
        // One that reaches its end returns 0.
        for _ in 0..function.return_count {
            self.load(0);
        }
        self.out.push(Instruction::Ret);
    }

    /// Lower nodes whose words nobody uses.
    fn statements(&mut self, nodes: &[IrNode]) {
        for node in nodes {
            self.node(node);
            let words = self.module.words(node).unwrap_or(0);
            self.pop(words);
            self.depth -= words;
        }
    }

    /// Lower a branch: only the words of its last node stay.
    fn block(&mut self, block: &[IrNode]) {
        match block.split_last() {
            None => self.load(0),
            Some((last, rest)) => {
                self.statements(rest);
                self.node(last);
            }
        }
    }

    /// Lower `node`, which leaves [`IrModule::words`] words on the stack.
    fn node(&mut self, node: &IrNode) {
        let before = self.depth;
        self.instructions(node);
        self.depth = before + self.module.words(node).unwrap_or(0);
    }

    fn nodes<'n>(&mut self, nodes: impl IntoIterator<Item = &'n IrNode>) {
        nodes.into_iter().for_each(|node| self.node(node));
    }

    fn instructions(&mut self, node: &IrNode) {
        match node {
            IrNode::IntLiteral(value) => self.load(*value),
            IrNode::LocalGet(slot) => self.load_words(self.frame() + u64::from(*slot), 1),
            IrNode::LocalSet(slot, value) => {
                self.node(value);
                self.out.push(Instruction::Dup);
                self.store_words(self.frame() + u64::from(*slot), 1);
            }
            IrNode::If { cond, then_branch, else_branch } => self.if_else(cond, then_branch, else_branch),
            IrNode::While { cond, body } => self.while_loop(cond, body),
            IrNode::Return(value) => self.return_from_function(value.as_deref()),
            IrNode::Call { function, args } => self.call(*function, args),
            IrNode::CallWithArgs { address, args } => {
                self.nodes(args);
                let words: u32 = args.iter().filter_map(|arg| self.module.words(arg)).sum();
                self.load(u64::from(words));
                self.depth += 1;
                self.nodes(address.nodes());
                self.out.push(Instruction::CallWithArgs);
            }
            IrNode::DeployFromMemory { start_index, word_count, salt } => {
                self.node(start_index);
                // A slot of this function, wherever its memory lies.
                self.out.extend([Instruction::Ld(self.frame()), Instruction::Add]);
                self.node(word_count);
                self.nodes(salt.nodes());
                self.out.push(Instruction::DeployFromMemory);
            }
            IrNode::ObjectCreate { owner, kind, flags, start_index, bytes } => {
                self.nodes(owner.nodes());
                self.node(kind);
                self.node(flags);
                self.node(start_index);
                self.out.extend([Instruction::Ld(self.frame()), Instruction::Add]);
                self.node(bytes);
                self.out.push(Instruction::ObjCreate);
            }
            IrNode::Discard(value) => {
                self.node(value);
                self.pop(self.module.words(value).unwrap_or(0));
                self.load(0);
            }
            // Operands in the order they are evaluated, then one instruction.
            _ => {
                self.nodes(node.children());
                let (instruction, yields) = simple_instruction(node);
                self.out.push(instruction);
                if !yields {
                    self.load(0); // every node leaves a word
                }
            }
        }
    }

    /// `Jz` takes the condition first and then the target, so the target is
    /// pushed before the condition is worked out.
    fn jump_if_zero(&mut self, cond: &IrNode, target: Label) {
        self.load_label(target);
        self.depth += 1;
        self.node(cond);
        self.out.push(Instruction::Jz);
        self.depth -= 1 + self.module.words(cond).unwrap_or(0);
    }

    fn if_else(&mut self, cond: &IrNode, then_branch: &[IrNode], else_branch: &[IrNode]) {
        let (otherwise, end) = (self.new_label(), self.new_label());
        let before = self.depth;
        self.jump_if_zero(cond, otherwise);
        self.block(then_branch);
        self.jump(end);
        self.set(otherwise);
        self.depth = before;
        self.block(else_branch);
        self.set(end);
    }

    fn while_loop(&mut self, cond: &IrNode, body: &[IrNode]) {
        let (again, end) = (self.new_label(), self.new_label());
        self.set(again);
        self.jump_if_zero(cond, end);
        self.statements(body);
        self.jump(again);
        self.set(end);
        self.load(0); // a loop yields 0
    }

    fn return_from_function(&mut self, value: Option<&IrNode>) {
        let unfinished = self.depth;
        let words = self.here().return_count;
        match value {
            Some(value) => self.node(value),
            None => (0..words).for_each(|_| self.load(0)),
        }
        // `1 + { return 5 }`: the 1 must not stay on the caller's stack.
        if unfinished > 0 {
            self.store_words(self.spare_start(), words);
            self.pop(unfinished);
            self.load_words(self.spare_start(), words);
        }
        self.out.push(Instruction::Ret);
    }

    fn call(&mut self, function: FunctionIndex, args: &[IrNode]) {
        self.nodes(args);
        let target = function as usize;
        let callee = &self.module.functions[target];
        let locals = self.here().local_count;
        let recursive = target == self.current || self.leads_to[target][self.current];
        debug_assert!(callee.param_count.max(callee.return_count) <= self.spare);
        if recursive {
            // The locals go below the arguments.
            self.store_words(self.spare_start(), callee.param_count);
            self.load_words(self.frame(), locals);
            self.load_words(self.spare_start(), callee.param_count);
        }
        self.load_label(target);
        self.out.push(Instruction::Call);
        if recursive {
            self.store_words(self.spare_start(), callee.return_count);
            self.store_words(self.frame(), locals);
            self.load_words(self.spare_start(), callee.return_count);
        }
    }
}

/// For each function, which functions a call of it may run.
fn leads_to(module: &IrModule) -> Vec<Vec<bool>> {
    fn calls(node: &IrNode, found: &mut Vec<usize>) {
        if let IrNode::Call { function, .. } = node {
            found.push(*function as usize);
        }
        node.children().into_iter().for_each(|child| calls(child, found));
    }
    let direct: Vec<Vec<usize>> = module
        .functions
        .iter()
        .map(|function| {
            let mut found = Vec::new();
            function.body.iter().for_each(|node| calls(node, &mut found));
            found
        })
        .collect();
    (0..direct.len())
        .map(|start| {
            let mut reached = vec![false; direct.len()];
            let mut open = direct[start].clone();
            while let Some(function) = open.pop() {
                if !std::mem::replace(&mut reached[function], true) {
                    open.extend(&direct[function]);
                }
            }
            reached
        })
        .collect()
}

/// The instruction of a node that is its operands followed by one instruction,
/// and whether that instruction leaves a value.
fn simple_instruction(node: &IrNode) -> (Instruction, bool) {
    let instruction = match node {
        IrNode::BinOp(op, ..) => binop_instruction(*op),
        IrNode::UnOp(crate::IrUnOp::Not, _) => Instruction::Not,
        IrNode::SlotRead(_) => Instruction::SlotRead,
        IrNode::SlotWrite { .. } => Instruction::SlotWrite,
        IrNode::ObjectRead(_) => Instruction::ObjRead,
        IrNode::ObjectWrite { .. } => Instruction::ObjWrite,
        IrNode::ObjectReadAt { .. } => Instruction::ObjReadAt,
        IrNode::ObjectInfo { .. } => Instruction::ObjInfo,
        IrNode::ObjectLookAt { .. } => Instruction::LookAt,
        IrNode::ObjectLookInfo { .. } => Instruction::LookInfo,
        IrNode::ObjectWriteAt { .. } => return (Instruction::ObjWriteAt, false),
        IrNode::ObjectHandOver { .. } => return (Instruction::ObjHandOver, false),
        IrNode::ObjectDelete(_) => return (Instruction::ObjDelete, false),
        IrNode::CallContract(_) => Instruction::CallContract,
        IrNode::Arg(_) => Instruction::Arg,
        IrNode::ReturnWord(_) => Instruction::ReturnWord,
        IrNode::ArgCount => Instruction::ArgCount,
        IrNode::CurrentHeight => Instruction::CurrentHeight,
        IrNode::CurrentTime => Instruction::CurrentTime,
        IrNode::Caller => Instruction::Caller,
        IrNode::ImmediateCaller => Instruction::ImmediateCaller,
        IrNode::BlockRound => Instruction::BlockRound,
        IrNode::ChainId => Instruction::ChainId,
        IrNode::TxValue => Instruction::TxValue,
        IrNode::GasRemaining => Instruction::GasRemaining,
        IrNode::Entropy => Instruction::Entropy,
        IrNode::SelfBalance => Instruction::SelfBalance,
        IrNode::BlockHashAt(_) => Instruction::BlockHashAt,
        IrNode::Emit(..) => return (Instruction::Emit, false),
        IrNode::Revert(_) => return (Instruction::Revert, true),
        IrNode::EnterStatic => return (Instruction::EnterStatic, false),
        IrNode::ExitStatic => return (Instruction::ExitStatic, false),
        IrNode::TeeEnter => return (Instruction::TeeEnter, false),
        IrNode::TeeExit => return (Instruction::TeeExit, false),
        IrNode::TeeAttest => return (Instruction::TeeAttest, false),
        IrNode::IntLiteral(_)
        | IrNode::LocalGet(_)
        | IrNode::LocalSet(..)
        | IrNode::If { .. }
        | IrNode::While { .. }
        | IrNode::Return(_)
        | IrNode::Call { .. }
        | IrNode::CallWithArgs { .. }
        | IrNode::DeployFromMemory { .. }
        | IrNode::ObjectCreate { .. }
        | IrNode::Discard(_) => unreachable!("lowered in `instructions`"),
    };
    (instruction, true)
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
            return_count: 1,
            signature: None,
            required_privacy: aevor_core::privacy::PrivacyLevel::Public,
            body: nodes,
        };
        let bytecode = lower_module(&IrModule { name: "m".into(), functions: vec![func] }).unwrap();
        Interpreter::new(GasAmount(1_000_000), 16).execute_code(&bytecode).expect("no revert")
    }

    fn run_module(module: &IrModule) -> u64 {
        let bytecode = lower_module(module).unwrap();
        Interpreter::new(GasAmount(1_000_000), 16).execute_code(&bytecode).expect("no revert")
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
            return_count: 1,
            signature: None,
            required_privacy: aevor_core::privacy::PrivacyLevel::Public,
            body: vec![IrNode::Return(Some(Box::new(IrNode::Call { function: 1, args: vec![] })))],
        };
        let second = IrFunction {
            name: "second".into(),
            local_count: 0,
            param_count: 0,
            return_count: 1,
            signature: None,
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
            return_count: 1,
            signature: None,
            required_privacy: aevor_core::privacy::PrivacyLevel::Public,
            body: vec![
                IrNode::Discard(Box::new(IrNode::LocalSet(
                    0,
                    Box::new(IrNode::BinOp(
                        IrBinOp::Add,
                        Box::new(IrNode::SlotRead(counter_object_id())),
                        Box::new(IrNode::IntLiteral(1)),
                    )),
                ))),
                IrNode::Discard(Box::new(IrNode::SlotWrite {
                    key: counter_object_id(),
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
        let mut key = [0u8; 32];
        key[24..32].copy_from_slice(&42u64.to_be_bytes());
        let counter_id = aevor_vm::cross_contract::slot_object_id(&aevor_core::primitives::Address([7u8; 32]), &key);
        let declared = aevor_dag::dependency::ReadWriteSet {
            transaction: aevor_core::primitives::Hash256([1u8; 32]),
            reads: vec![counter_id],
            writes: vec![counter_id],
            ..Default::default()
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
            time: 0,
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
        let bytecode = lower_module(&module).unwrap();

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
            return_count: 1,
            signature: None,
            required_privacy: aevor_core::privacy::PrivacyLevel::Public,
            body: vec![IrNode::Discard(Box::new(IrNode::LocalSet(0, Box::new(IrNode::SlotRead(counter_object_id()))))), IrNode::If {
                cond: Box::new(IrNode::BinOp(IrBinOp::Lt, Box::new(IrNode::LocalGet(0)), Box::new(IrNode::IntLiteral(cap)))),
                then_branch: vec![
                    IrNode::Discard(Box::new(IrNode::SlotWrite {
                        key: counter_object_id(),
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
            return_count: 1,
            signature: None,
            required_privacy: aevor_core::privacy::PrivacyLevel::Public,
            body: vec![
                IrNode::Discard(Box::new(IrNode::LocalSet(
                    0,
                    Box::new(IrNode::BinOp(IrBinOp::Add, Box::new(IrNode::SlotRead(counter_object_id())), Box::new(IrNode::IntLiteral(1)))),
                ))),
                IrNode::Discard(Box::new(IrNode::SlotWrite { key: counter_object_id(), value: Box::new(IrNode::LocalGet(0)) })),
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
        let bytecode = lower_module(&module).unwrap();
        let mut key = [0u8; 32];
        key[24..32].copy_from_slice(&42u64.to_be_bytes());
        let counter_id = aevor_vm::cross_contract::slot_object_id(&aevor_core::primitives::Address([7u8; 32]), &key);
        let declared = aevor_dag::dependency::ReadWriteSet {
            transaction: aevor_core::primitives::Hash256([1u8; 32]),
            reads: vec![counter_id],
            writes: vec![counter_id],
            ..Default::default()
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
            time: 0,
            timestamp: aevor_core::consensus::ConsensusTimestamp { round: 0, sequence: 0, block_height: 1 },
            chain_id: aevor_core::primitives::ChainId(1),
        };
        let mut store = aevor_storage::objects::ObjectStore::new(Box::new(aevor_storage::backend::MemoryBackend::new()));

        // First call: 0 -> 1, must emit (topic=1, data=1).
        let mut gate1 = aevor_vm::objects::GatedObjectStore::new(&store, &declared);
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
        let mut gate2 = aevor_vm::objects::GatedObjectStore::new(&store, &declared);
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
        let bytecode = lower_module(&module).unwrap();
        let mut store = aevor_storage::objects::ObjectStore::new(Box::new(aevor_storage::backend::MemoryBackend::new()));

        assert_eq!(run_against_real_objects(&bytecode, &mut store), 1, "1st call: 0 < 3, increments to 1");
        assert_eq!(run_against_real_objects(&bytecode, &mut store), 2, "2nd call: 1 < 3, increments to 2");
        assert_eq!(run_against_real_objects(&bytecode, &mut store), 3, "3rd call: 2 < 3, increments to 3");

        // The 4th call: 3 is not < 3, so this must genuinely revert with
        // this contract's own chosen code (1) -- not silently increment
        // to 4, not panic, not a VM-internal ContractAbort code.
        let mut key = [0u8; 32];
        key[24..32].copy_from_slice(&42u64.to_be_bytes());
        let counter_id = aevor_vm::cross_contract::slot_object_id(&aevor_core::primitives::Address([7u8; 32]), &key);
        let declared = aevor_dag::dependency::ReadWriteSet {
            transaction: aevor_core::primitives::Hash256([1u8; 32]),
            reads: vec![counter_id],
            writes: vec![counter_id],
            ..Default::default()
        };
        let mut gate = aevor_vm::objects::GatedObjectStore::new(&store, &declared);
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
            time: 0,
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
            Instruction::Ld(0), Instruction::Ld(0), Instruction::Ld(0), Instruction::Ld(42), Instruction::SlotRead,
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

    // ── Several functions (R-114) ─────────────────────────────

    fn lit(value: u64) -> IrNode {
        IrNode::IntLiteral(value)
    }

    fn get(slot: u32) -> IrNode {
        IrNode::LocalGet(slot)
    }

    fn set(slot: u32, value: IrNode) -> IrNode {
        IrNode::LocalSet(slot, Box::new(value))
    }

    fn op(op: IrBinOp, a: IrNode, b: IrNode) -> IrNode {
        IrNode::BinOp(op, Box::new(a), Box::new(b))
    }

    fn give(value: IrNode) -> IrNode {
        IrNode::Return(Some(Box::new(value)))
    }

    fn when(cond: IrNode, then_branch: Vec<IrNode>) -> IrNode {
        IrNode::If { cond: Box::new(cond), then_branch, else_branch: vec![] }
    }

    fn call(function: u32, args: Vec<IrNode>) -> IrNode {
        IrNode::Call { function, args }
    }

    fn function(param_count: u32, local_count: u32, body: Vec<IrNode>) -> IrFunction {
        IrFunction {
            name: "f".into(),
            signature: None,
            local_count,
            param_count,
            return_count: 1,
            required_privacy: aevor_core::privacy::PrivacyLevel::Public,
            body,
        }
    }

    fn module(functions: Vec<IrFunction>) -> IrModule {
        IrModule { name: "m".into(), functions }
    }

    #[test]
    fn a_function_returns_to_its_caller_wherever_it_stands() {
        let forty_two = || function(0, 0, vec![give(lit(42))]);
        let nine = || function(0, 0, vec![give(lit(9))]);
        let main = |target| function(0, 0, vec![give(op(IrBinOp::Add, call(target, vec![]), lit(1)))]);
        assert_eq!(run_module(&module(vec![main(1), forty_two()])), 43);
        assert_eq!(run_module(&module(vec![main(1), forty_two(), nine()])), 43, "the called one is not the last");
        assert_eq!(run_module(&module(vec![main(2), nine(), forty_two(), nine()])), 43);
        assert_eq!(run_module(&module(vec![function(0, 0, vec![give(lit(5))]), nine()])), 5);
    }

    #[test]
    fn every_function_has_its_own_locals_and_gets_its_parameters_in_order() {
        let main = function(0, 1, vec![set(0, lit(7)), call(1, vec![lit(1), lit(2)]), give(get(0))]);
        let clobber = function(2, 3, vec![set(0, lit(0)), set(1, lit(0)), set(2, lit(0))]);
        assert_eq!(run_module(&module(vec![main, clobber])), 7);
        let main = function(0, 0, vec![give(call(1, vec![lit(50), lit(8)]))]);
        assert_eq!(run_module(&module(vec![main, function(2, 2, vec![give(op(IrBinOp::Sub, get(0), get(1)))])])), 42);
    }

    #[test]
    fn locals_start_at_zero_at_every_call() {
        // Adds 1 to a local it never set: must be 1 both times.
        let main = function(0, 0, vec![give(op(IrBinOp::Add, op(IrBinOp::Mul, call(1, vec![]), lit(10)), call(1, vec![])))]);
        let bump = function(0, 1, vec![give(set(0, op(IrBinOp::Add, get(0), lit(1))))]);
        assert_eq!(run_module(&module(vec![main, bump])), 11);
    }

    #[test]
    fn functions_may_call_themselves_and_each_other() {
        // fib(n) = n < 2 ? n : fib(n-1) + fib(n-2), with the first result kept
        // in a local across the second call.
        let minus = |n| op(IrBinOp::Sub, get(0), lit(n));
        let fib = function(1, 2, vec![
            when(op(IrBinOp::Lt, get(0), lit(2)), vec![give(get(0))]),
            set(1, call(1, vec![minus(1)])),
            give(op(IrBinOp::Add, call(1, vec![minus(2)]), get(1))),
        ]);
        let main = function(0, 0, vec![give(call(1, vec![lit(12)]))]);
        assert_eq!(run_module(&module(vec![main, fib])), 144);
        // even(n) = n == 0 ? 1 : odd(n-1), and the other way round.
        let main = |n| function(0, 0, vec![give(call(1, vec![lit(n)]))]);
        let even = function(1, 1, vec![when(op(IrBinOp::Eq, get(0), lit(0)), vec![give(lit(1))]), give(call(2, vec![minus(1)]))]);
        let odd = function(1, 1, vec![when(op(IrBinOp::Eq, get(0), lit(0)), vec![give(lit(0))]), give(call(1, vec![minus(1)]))]);
        for n in [6, 7] {
            assert_eq!(run_module(&module(vec![main(n), even.clone(), odd.clone()])), u64::from(n % 2 == 0), "{n}");
        }
    }

    #[test]
    fn returning_from_inside_an_expression_leaves_nothing_behind() {
        // f() = 5 + { return 1 }, and the caller computes 100 - f().
        let early = function(0, 0, vec![op(IrBinOp::Add, lit(5), when(lit(1), vec![give(lit(1))]))]);
        let main = function(0, 0, vec![give(op(IrBinOp::Sub, lit(100), call(1, vec![])))]);
        assert_eq!(run_module(&module(vec![main, early])), 99);
    }

    #[test]
    fn values_of_several_words_can_be_returned_and_thrown_away() {
        let mut pair = function(0, 0, vec![give(IrNode::TxValue)]);
        pair.return_count = 2;
        // `TxValue` needs a transaction; check the shape by the code instead.
        let main = function(0, 1, vec![IrNode::Discard(Box::new(call(1, vec![]))), give(lit(3))]);
        assert!(lower_module(&module(vec![main, pair])).is_ok());
        // In a loop body, where one word used to be removed whatever it was.
        let body = vec![call(1, vec![]), set(0, op(IrBinOp::Add, get(0), lit(1)))];
        let looping = |target_words: u32| {
            let mut wide = function(0, 0, vec![]);
            wide.return_count = target_words;
            let cond = Box::new(op(IrBinOp::Lt, get(0), lit(5)));
            module(vec![
                function(0, 1, vec![give(op(IrBinOp::Add, lit(30), IrNode::While { cond, body: body.clone() })), ]),
                wide,
            ])
        };
        for words in [0, 1, 4] {
            assert_eq!(run_module(&looping(words)), 30, "{words} words");
        }
    }

    #[test]
    fn tee_and_static_mode_work_as_statements() {
        let mut main = function(0, 0, vec![
            IrNode::TeeEnter,
            IrNode::TeeAttest,
            IrNode::TeeExit,
            IrNode::EnterStatic,
            IrNode::ExitStatic,
            give(op(IrBinOp::Add, lit(1), lit(2))),
        ]);
        main.required_privacy = aevor_core::privacy::PrivacyLevel::Private;
        assert_eq!(run_module(&module(vec![main])), 3);
    }

    #[test]
    fn a_call_from_outside_reaches_the_function_with_its_selector() {
        let public = |signature: &str, params, body| IrFunction {
            signature: Some(signature.into()),
            ..function(params, params, body)
        };
        let contract = module(vec![
            // Not public, and first: must not be reachable.
            function(1, 1, vec![give(op(IrBinOp::Mul, get(0), lit(2)))]),
            public("twice(u64)", 1, vec![give(call(0, vec![get(0)]))]),
            public("minus(u64,u64)", 2, vec![give(op(IrBinOp::Sub, get(0), get(1)))]),
            public("last_byte(address)", 4, vec![give(op(IrBinOp::And, get(3), lit(255)))]),
        ]);
        let code = lower_module(&contract).unwrap();
        let run = |signature: &str, args: &[&str]| {
            use aevor_vm::abi::{encode_call, parse_arguments, program_of};
            // The words a real call payload stands for: selector, then arguments.
            let args: Vec<String> = args.iter().map(ToString::to_string).collect();
            let values = parse_arguments(signature, &args).unwrap();
            let payload = encode_call(&aevor_core::primitives::Address([0; 32]), signature, &values);
            let program = program_of(&payload).unwrap();
            let words = program[..program.len() - 6]
                .iter()
                .map(|i| if let Instruction::Ld(word) = i { *word } else { panic!("{i:?}") })
                .collect();
            Interpreter::new(GasAmount(100_000), 16).with_call_data(words).execute_code(&code)
        };
        assert_eq!(run("twice(u64)", &["21"]).unwrap(), 42);
        assert_eq!(run("minus(u64,u64)", &["9", "4"]).unwrap(), 5);
        assert_eq!(run("last_byte(address)", &[&format!("{}2a", "00".repeat(31))]).unwrap(), 42);
        for unknown in ["f(u64)", "twice(bool)"] {
            assert_eq!(run(unknown, &["1"].map(|v| if unknown == "f(u64)" { v } else { "true" })), Err(Some(UNKNOWN_FUNCTION)));
        }
    }

    #[test]
    fn a_contract_without_public_functions_runs_only_when_called_with_nothing() {
        let code = lower_module(&module(vec![function(0, 0, vec![give(lit(5))])])).unwrap();
        let run = |words: Vec<u64>| Interpreter::new(GasAmount(1_000), 16).with_call_data(words).execute_code(&code);
        assert_eq!(run(vec![]), Ok(5));
        assert_eq!(run(vec![123]), Err(Some(UNKNOWN_FUNCTION)), "a selector it does not have");
        assert_eq!(run(vec![123, 1]), Err(Some(UNKNOWN_FUNCTION)));
    }

    /// Runs contract code as a called contract does, with arguments.
    trait ExecuteCode {
        fn execute_code(self, code: &[Instruction]) -> Result<u64, Option<u64>>;
    }

    impl ExecuteCode for Interpreter {
        fn execute_code(mut self, code: &[Instruction]) -> Result<u64, Option<u64>> {
            let store = aevor_storage::objects::ObjectStore::new(Box::new(aevor_storage::backend::MemoryBackend::new()));
            let declared = aevor_dag::dependency::ReadWriteSet {
                transaction: aevor_core::primitives::Hash256([1; 32]),
                reads: vec![],
                writes: vec![],
                ..Default::default()
            };
            let mut gate = aevor_vm::objects::GatedObjectStore::new(&store, &declared);
            let tx = aevor_vm::context::TransactionContext {
                sender: aevor_core::primitives::Address([7; 32]),
                nonce: aevor_core::primitives::Nonce(0),
                gas_limit: GasAmount(100_000),
                value: aevor_core::primitives::Amount::ZERO,
                entropy_seed: [0; 32],
                sender_balance: aevor_core::primitives::Amount::ZERO,
            };
            let block = aevor_vm::context::BlockContext {
                height: aevor_core::primitives::BlockHeight(1),
                time: 0,
                timestamp: aevor_core::consensus::ConsensusTimestamp { round: 0, sequence: 0, block_height: 1 },
                chain_id: aevor_core::primitives::ChainId(1),
            };
            let heap = aevor_vm::memory::PrivateHeap::new(1 << 20);
            self.execute_with_objects(code, &mut gate, &tx, &heap, &block).map(|out| out.return_value).map_err(|e| match e {
                aevor_vm::VmError::Reverted { code } => Some(code),
                other => panic!("{other:?}"),
            })
        }
    }

    // ── Random programs against a second, simple implementation ──

    struct Random(u64);

    impl Random {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % n
        }

        fn small(&mut self, n: u32) -> u32 {
            u32::try_from(self.below(u64::from(n))).unwrap()
        }

        /// A node of one word.
        fn node(&mut self, functions: &[IrFunction], locals: u32, size: u32) -> IrNode {
            let n = |r: &mut Self| r.node(functions, locals, size - 1);
            match if size == 0 { self.below(2) } else { self.below(9) } {
                0 => lit(self.below(5)),
                1 => get(self.small(locals)),
                2 => {
                    let slot = self.small(locals);
                    set(slot, n(self))
                }
                3 | 4 => {
                    let kind = [IrBinOp::Add, IrBinOp::Sub, IrBinOp::Mul, IrBinOp::Xor, IrBinOp::Lt, IrBinOp::Eq][self.small(6) as usize];
                    let a = n(self);
                    op(kind, a, n(self))
                }
                5 => {
                    let cond = Box::new(n(self));
                    let then_branch = self.block(functions, locals, size - 1);
                    IrNode::If { cond, then_branch, else_branch: self.block(functions, locals, size - 1) }
                }
                6 => give(n(self)),
                7 => {
                    // At most three rounds, counted in the last local.
                    let counter = locals - 1;
                    let mut body = self.block(functions, locals, size - 1);
                    body.push(set(counter, op(IrBinOp::Add, get(counter), lit(1))));
                    IrNode::While { cond: Box::new(op(IrBinOp::Lt, get(counter), lit(3))), body }
                }
                _ => {
                    let target = self.small(u32::try_from(functions.len()).unwrap());
                    let mut args: Vec<IrNode> =
                        (0..functions[target as usize].param_count).map(|_| n(self)).collect();
                    // Counting up in the first local lets recursion end.
                    if let Some(first) = args.first_mut() {
                        *first = op(IrBinOp::Add, get(0), lit(1));
                        return when(op(IrBinOp::Lt, get(0), lit(3)), vec![call(target, args)]);
                    }
                    call(target, args)
                }
            }
        }

        fn block(&mut self, functions: &[IrFunction], locals: u32, size: u32) -> Vec<IrNode> {
            (0..self.below(3)).map(|_| self.node(functions, locals, size)).collect()
        }

        fn program(&mut self) -> IrModule {
            let mut functions: Vec<IrFunction> = (0..=self.below(4))
                .map(|i| {
                    let params = if i == 0 { 0 } else { self.small(4) };
                    function(params, params + 1 + self.small(3), vec![])
                })
                .collect();
            for i in 0..functions.len() {
                let locals = functions[i].local_count;
                let mut body = Vec::new();
                for _ in 0..=self.below(3) {
                    body.push(self.node(&functions, locals, 4));
                }
                functions[i].body = body;
            }
            module(functions)
        }
    }

    /// Runs the tree itself. `Err(Some(v))` is a return on its way out,
    /// `Err(None)` a program that runs too long to compare.
    struct Reference<'a> {
        module: &'a IrModule,
        left: u32,
        calls: u32,
    }

    impl Reference<'_> {
        fn call(&mut self, function: u32, args: &[u64]) -> Result<u64, Option<u64>> {
            self.calls += 1;
            if self.calls > 14 {
                return Err(None);
            }
            let function = &self.module.functions[function as usize];
            let mut locals = args.to_vec();
            locals.resize(function.local_count as usize, 0);
            let result = function.body.iter().try_for_each(|node| self.node(node, &mut locals).map(drop));
            self.calls -= 1;
            match result {
                Ok(()) => Ok(0),
                Err(Some(value)) => Ok(value),
                Err(None) => Err(None),
            }
        }

        fn block(&mut self, block: &[IrNode], locals: &mut Vec<u64>) -> Result<u64, Option<u64>> {
            block.iter().try_fold(0, |_, node| self.node(node, locals))
        }

        fn node(&mut self, node: &IrNode, locals: &mut Vec<u64>) -> Result<u64, Option<u64>> {
            self.left = self.left.checked_sub(1).ok_or(None)?;
            Ok(match node {
                IrNode::IntLiteral(value) => *value,
                IrNode::LocalGet(slot) => locals[*slot as usize],
                IrNode::LocalSet(slot, value) => {
                    let value = self.node(value, locals)?;
                    locals[*slot as usize] = value;
                    value
                }
                IrNode::BinOp(op, a, b) => {
                    let (a, b) = (self.node(a, locals)?, self.node(b, locals)?);
                    match op {
                        IrBinOp::Add => a.wrapping_add(b),
                        IrBinOp::Sub => a.wrapping_sub(b),
                        IrBinOp::Mul => a.wrapping_mul(b),
                        IrBinOp::Xor => a ^ b,
                        IrBinOp::Lt => u64::from(a < b),
                        _ => u64::from(a == b),
                    }
                }
                IrNode::If { cond, then_branch, else_branch } => {
                    let branch = if self.node(cond, locals)? == 0 { else_branch } else { then_branch };
                    self.block(branch, locals)?
                }
                IrNode::While { cond, body } => {
                    while self.node(cond, locals)? != 0 {
                        self.block(body, locals)?;
                    }
                    0
                }
                IrNode::Return(Some(value)) => return Err(Some(self.node(value, locals)?)),
                IrNode::Call { function, args } => {
                    let args = args.iter().map(|arg| self.node(arg, locals)).collect::<Result<Vec<_>, _>>()?;
                    self.call(*function, &args)?
                }
                other => unreachable!("{other:?}"),
            })
        }
    }

    #[test]
    fn random_programs_give_the_result_their_meaning_demands() {
        let (mut compared, mut with_calls) = (0, 0);
        for seed in 1..=20_000u64 {
            let program = Random(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15)).program();
            let mut reference = Reference { module: &program, left: 3_000, calls: 0 };
            let Ok(expected) = reference.call(0, &[]) else { continue };
            let code = lower_module(&program).unwrap();
            let out = Interpreter::new(GasAmount(10_000_000), 64)
                .execute_code(&code)
                .unwrap_or_else(|e| panic!("seed {seed}: {e:?}\n{program:#?}"));
            assert_eq!(out, expected, "seed {seed}\n{program:#?}");
            compared += 1;
            with_calls += u32::from(code.iter().filter(|i| **i == Instruction::Call).count() > 1);
        }
        assert!(compared > 10_000 && with_calls > 3_000, "{compared} compared, {with_calls} with calls");
    }
}
