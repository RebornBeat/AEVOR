//! Bytecode interpreter for the AevorVM instruction set.
//!
//! Executes a slice of [`Instruction`]s **deterministically** with real gas
//! metering ([`GasMeter`]), a value stack, a simple linear memory, and
//! TEE-context tracking. Determinism and cross-platform consistency are core
//! AevorVM properties: identical input yields identical output *and* identical
//! gas cost on any platform.
//!
//! Termination is guaranteed: every instruction charges gas against a finite
//! limit, and an independent step bound backstops pathological jump loops.
//!
//! Control-flow opcodes in this instruction set carry no inline operand, so
//! they take their target/condition from the stack (documented per-opcode
//! below). This is the interpreter that the rest of the VM (contract deploy /
//! lookup) and the execution pipeline build on.

use crate::gas::GasMeter;
use crate::instructions::Instruction;
use crate::vm::VmState;
use crate::{VmError, VmResult};
use aevor_core::primitives::GasAmount;

/// Outcome of executing a program to completion.
#[derive(Clone, Debug)]
pub struct ExecutionOutcome {
    /// Value left on top of the stack at completion (0 if the stack is empty).
    pub return_value: u64,
    /// Total gas consumed.
    pub gas_used: GasAmount,
    /// Whether a TEE attestation was produced (`TeeAttest`) during execution.
    pub tee_attested: bool,
    /// Final VM state (gas used, call depth, TEE-active flag).
    pub final_state: VmState,
    /// Object ids genuinely written via `Instruction::ObjWrite` during this
    /// execution — including by any nested nested `CallContract` callee,
    /// whose own writes are folded in here too. Precise, not a whole-
    /// transaction flag: lets a caller distinguish "the VM itself already
    /// persisted this specific object" from "this object was only declared,
    /// never actually touched by bytecode" (Subject 6 / WU-23 fix — see
    /// `ComposedExecutor::process_program_batch_and_trace`'s own doc for
    /// why the distinction matters).
    pub written_objects: Vec<aevor_core::primitives::ObjectId>,
}

/// A deterministic interpreter for the `AevorVM` instruction set.
pub struct Interpreter {
    stack: Vec<u64>,
    memory: Vec<u64>,
    /// Return addresses for genuine same-program function calls
    /// (§17.203, `m6`) — separate from the data `stack` deliberately, so
    /// a return address can never be confused with or corrupted by
    /// ordinary computation values. `Call` pushes the instruction to
    /// resume at once the target function completes; `Ret` pops it. A
    /// `Ret` with nothing here (e.g. a function's own natural top-level
    /// exit, never reached via `Call`) falls through normally rather
    /// than erroring — this preserves `Ret`'s original, narrower
    /// "harmless bookkeeping" behavior for that case, which real,
    /// pre-existing code (`aevor_vm::path_classifier`'s own tests,
    /// `aevor-ir`'s own function epilogue) already depends on.
    return_stack: Vec<u64>,
    meter: GasMeter,
    state: VmState,
    attested: bool,
    max_call_depth: u32,
    max_steps: u64,
}

impl Interpreter {
    /// Create an interpreter with a gas limit and a maximum call depth.
    #[must_use]
    pub fn new(gas_limit: GasAmount, max_call_depth: u32) -> Self {
        Self {
            stack: Vec::new(),
            memory: Vec::new(),
            return_stack: Vec::new(),
            meter: GasMeter::system(gas_limit),
            state: VmState {
                gas_used: GasAmount::ZERO,
                call_depth: 0,
                tee_active: false,
            },
            attested: false,
            max_call_depth,
            // Backstop against jump loops that never exhaust gas in tests.
            max_steps: 1_000_000,
        }
    }

    fn pop(&mut self) -> VmResult<u64> {
        self.stack.pop().ok_or(VmError::ContractAbort {
            code: 1,
            message: "stack underflow".into(),
        })
    }

    fn to_index(value: u64, program_len: usize) -> VmResult<usize> {
        let idx = usize::try_from(value).map_err(|_| VmError::ContractAbort {
            code: 4,
            message: "jump target too large".into(),
        })?;
        if idx >= program_len {
            return Err(VmError::ContractAbort {
                code: 4,
                message: "jump out of bounds".into(),
            });
        }
        Ok(idx)
    }

    /// Execute `program` to completion.
    ///
    /// # Errors
    /// Returns:
    /// - [`VmError::OutOfGas`] when the gas limit is exhausted,
    /// - [`VmError::ContractAbort`] for stack underflow, division by zero, an
    ///   out-of-bounds jump, or exceeding the step bound,
    /// - [`VmError::StackOverflow`] when call depth exceeds the configured max,
    /// - [`VmError::TeeUnavailable`] for `TeeAttest` outside a TEE context.
    // A bytecode dispatch loop is inherently one large match; splitting it would
    // reduce clarity without benefit.
    #[allow(clippy::too_many_lines)]
    pub fn execute(&mut self, program: &[Instruction]) -> VmResult<ExecutionOutcome> {
        let mut pc = 0usize;
        let mut steps = 0u64;

        while pc < program.len() {
            steps += 1;
            if steps > self.max_steps {
                return Err(VmError::ContractAbort {
                    code: 2,
                    message: "step limit exceeded".into(),
                });
            }

            let instr = program[pc];
            // Real gas metering: charge before executing; halts on OutOfGas.
            self.meter.charge(GasAmount(instr.base_gas()))?;

            // Pop and Free share an implementation today (both discard the top
            // of stack) but are kept as distinct arms: Free releases an
            // allocation handle and will diverge once real heap tracking lands.
            #[allow(clippy::match_same_arms)]
            match instr {
                Instruction::Nop => {}
                Instruction::Pop => {
                    self.pop()?;
                }
                Instruction::Ld(v) => self.stack.push(v),
                Instruction::St => {
                    let index = self.pop()?;
                    let value = self.pop()?;
                    let idx = usize::try_from(index).unwrap_or(usize::MAX);
                    if idx >= self.memory.len() {
                        if idx > 1_000_000 {
                            return Err(VmError::ContractAbort {
                                code: 9,
                                message: "memory index too large".into(),
                            });
                        }
                        self.memory.resize(idx + 1, 0);
                    }
                    self.memory[idx] = value;
                }
                Instruction::Ldm => {
                    let index = self.pop()?;
                    let idx = usize::try_from(index).unwrap_or(usize::MAX);
                    self.stack.push(self.memory.get(idx).copied().unwrap_or(0));
                }
                Instruction::Add => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    self.stack.push(a.wrapping_add(b));
                }
                Instruction::Sub => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    self.stack.push(a.wrapping_sub(b));
                }
                Instruction::Mul => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    self.stack.push(a.wrapping_mul(b));
                }
                Instruction::Div => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    if b == 0 {
                        return Err(VmError::ContractAbort {
                            code: 3,
                            message: "division by zero".into(),
                        });
                    }
                    self.stack.push(a / b);
                }
                Instruction::Mod => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    if b == 0 {
                        return Err(VmError::ContractAbort {
                            code: 3,
                            message: "modulo by zero".into(),
                        });
                    }
                    self.stack.push(a % b);
                }
                Instruction::And => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    self.stack.push(a & b);
                }
                Instruction::Or => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    self.stack.push(a | b);
                }
                Instruction::Xor => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    self.stack.push(a ^ b);
                }
                Instruction::Shl => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    // Truncation is intended, not a bug: wrapping_shl
                    // masks its u32 argument to the bit width internally
                    // anyway, so any value beyond u32::MAX collapses to
                    // the same masked result a smaller one would.
                    #[allow(clippy::cast_possible_truncation)]
                    let shift = b as u32;
                    self.stack.push(a.wrapping_shl(shift));
                }
                Instruction::Shr => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    #[allow(clippy::cast_possible_truncation)]
                    let shift = b as u32;
                    self.stack.push(a.wrapping_shr(shift));
                }
                Instruction::Eq => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    self.stack.push(u64::from(a == b));
                }
                Instruction::Lt => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    self.stack.push(u64::from(a < b));
                }
                Instruction::Gt => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    self.stack.push(u64::from(a > b));
                }
                Instruction::Not => {
                    let a = self.pop()?;
                    self.stack.push(u64::from(a == 0));
                }
                Instruction::Dup => {
                    let a = self.pop()?;
                    self.stack.push(a);
                    self.stack.push(a);
                }
                Instruction::Swap => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    self.stack.push(b);
                    self.stack.push(a);
                }
                // Jmp: pop target address from the stack and jump there.
                Instruction::Jmp => {
                    let target = Self::to_index(self.pop()?, program.len())?;
                    pc = target;
                    continue;
                }
                // Jz: pop condition, then target; jump if condition == 0.
                Instruction::Jz => {
                    let cond = self.pop()?;
                    let target = self.pop()?;
                    if cond == 0 {
                        pc = Self::to_index(target, program.len())?;
                        continue;
                    }
                }
                // Call: pop a target address (same convention as Jmp),
                // remember the return address (the instruction right
                // after this Call), then jump to the target -- a real
                // same-program function call, not just depth bookkeeping
                // (§17.203, m6: found and fixed while confirming
                // aevor-ir's multi-function modules could genuinely work
                // -- previously Call never jumped anywhere at all).
                Instruction::Call => {
                    let target = self.pop()?;
                    self.state.call_depth += 1;
                    if self.state.call_depth > self.max_call_depth {
                        return Err(VmError::StackOverflow {
                            depth: self.state.call_depth,
                        });
                    }
                    self.return_stack.push(u64::try_from(pc + 1).unwrap_or(0));
                    pc = Self::to_index(target, program.len())?;
                    continue;
                }
                // Ret: pop the most recent return address, if any, and
                // jump there. A Ret with nothing on the return stack --
                // a function's own natural top-level exit, never reached
                // via Call -- falls through normally, preserving this
                // instruction's original, narrower bookkeeping-only
                // behavior for that specific case.
                Instruction::Ret => {
                    self.state.call_depth = self.state.call_depth.saturating_sub(1);
                    if let Some(return_pc) = self.return_stack.pop() {
                        pc = Self::to_index(return_pc, program.len())?;
                        continue;
                    }
                }
                Instruction::CallContract => {
                    return Err(VmError::ContractAbort {
                        code: 7,
                        message: "CallContract requires execute_with_objects".into(),
                    });
                }
                // Alloc: grow linear memory by one slot; push its handle (index).
                Instruction::Alloc => {
                    let handle = u64::try_from(self.memory.len()).unwrap_or(u64::MAX);
                    self.memory.push(0);
                    self.stack.push(handle);
                }
                Instruction::Free => {
                    self.pop()?;
                }
                Instruction::ObjRead | Instruction::ObjWrite => {
                    return Err(VmError::ContractAbort {
                        code: 5,
                        message: "object access requires execute_with_objects".into(),
                    });
                }
                Instruction::CurrentHeight => {
                    return Err(VmError::ContractAbort {
                        code: 6,
                        message: "CurrentHeight requires execute_with_objects".into(),
                    });
                }
                // §17.214/WU-26: Revert and GasRemaining need no object or
                // block context at all -- self.meter and the stack are
                // always available, so both work fully here, not just in
                // execute_with_objects. Caller/BlockRound/ChainId/TxValue
                // genuinely do need tx_context/block_context, which this
                // plain path has none of.
                Instruction::Revert => {
                    let code = self.pop()?;
                    return Err(VmError::Reverted { code });
                }
                Instruction::GasRemaining => {
                    self.stack.push(self.meter.remaining().as_u64());
                }
                Instruction::Caller | Instruction::BlockRound | Instruction::ChainId | Instruction::TxValue | Instruction::Entropy => {
                    return Err(VmError::ContractAbort {
                        code: 10,
                        message: "environment accessor requires execute_with_objects".into(),
                    });
                }
                Instruction::TeeEnter => self.state.tee_active = true,
                Instruction::TeeExit => self.state.tee_active = false,
                Instruction::TeeAttest => {
                    if !self.state.tee_active {
                        return Err(VmError::TeeUnavailable {
                            reason: "TeeAttest outside a TEE context".into(),
                        });
                    }
                    self.attested = true;
                }
            }

            pc += 1;
        }

        self.state.gas_used = self.meter.consumed();
        Ok(ExecutionOutcome {
            return_value: self.stack.last().copied().unwrap_or(0),
            gas_used: self.meter.consumed(),
            tee_attested: self.attested,
            final_state: self.state.clone(),
            written_objects: Vec::new(),
        })
    }

    /// Execute `program` to completion **with a gated connection to persisted
    /// objects** (`ObjRead`/`ObjWrite`), the other instructions behaving
    /// identically to [`Self::execute`].
    ///
    /// # Why this is a separate method rather than a shared loop with `execute`
    ///
    /// Duplicating the dispatch loop is a conscious, documented tradeoff, not
    /// an oversight: this 20-instruction ISA is explicitly bridging code
    /// ahead of WU-12's real contract ISA (`CHECKLIST.md` §6.4m3 — "design
    /// the 18-instr ISA into a real contract ISA"). Building a generalized
    /// shared-stepping abstraction now, for an instruction set about to be
    /// redesigned, would be effort spent on the wrong layer. `execute` is
    /// left completely untouched — every existing caller (and there are many)
    /// is unaffected by this addition.
    ///
    /// # The ID encoding (`ObjRead`/`ObjWrite`)
    ///
    /// An object id (32 bytes) is 4 stack words, **pushed most-significant
    /// word first** — so a correct caller pushes `w0, w1, w2, w3` and this
    /// method pops them back out as `w3, w2, w1, w0`, reconstructing the
    /// original order. `ObjWrite` additionally pops a `value: u64` pushed
    /// *before* the id words (i.e. deepest on the stack), matching the
    /// natural "push what you're writing, then push where" contract-call
    /// convention already used by `Jz`'s condition/target ordering above.
    ///
    /// # The owner-assignment gap this closes (§6.4c7)
    ///
    /// A prior version of this method had no sender/owner context at all —
    /// new objects were created with a placeholder zero owner, documented
    /// plainly as a known limitation rather than silently wrong. `tx_context`
    /// closes it: **a newly-created object's owner is `tx_context.sender`**,
    /// the real transaction sender, not a placeholder. **Writing to an
    /// object that already exists still preserves its existing owner and
    /// privacy level** rather than reassigning them — a re-write is not a
    /// transfer, and must not silently change who owns the object.
    ///
    /// # Why `ObjWrite` needs a read gate too, not only a write gate
    ///
    /// Preserving an existing object's owner (above) requires reading it
    /// first. Consequence, confirmed by test: **a transaction that declares
    /// only `writes` but no `reads` for an object cannot actually write it**
    /// — the internal pre-read fails first. This is not a bug to work around;
    /// it reflects a real requirement (`GatedObjectStore::read`'s own design,
    /// already: a write-declared object is readable) — a correct declaration
    /// for "I will write object X" should, and in practice must, also cover
    /// reading X.
    ///
    /// # The memory-capacity gate this closes (§6.4c8)
    ///
    /// A prior version of `Alloc` grew an unbounded `Vec<u64>` with no
    /// capacity limit at all — gas metering bounds the *number* of
    /// instructions a contract can execute, but nothing previously bounded
    /// how much heap a single allocation-heavy contract could claim short of
    /// that gas limit. `private_heap` closes it: `Alloc` is refused with
    /// [`VmError::MemoryCapacityExceeded`] once the configured capacity would
    /// be exceeded, rather than growing without bound.
    ///
    /// # What this does not yet do
    ///
    /// `PrivateHeap` vs `PublicHeap` separation, and TEE-protected region
    /// isolation (`MemoryIsolation`), are not enforced here — only the
    /// private heap's raw capacity limit is. Bytecode has no way yet to
    /// target the public heap specifically, or to request TEE-protected
    /// memory. Stated plainly as remaining scope, not implied complete.
    ///
    /// # `CurrentHeight` (§6.4c-block)
    ///
    /// Pushes `block_context.height.0` onto the stack — the first real
    /// consumer of block context in this interpreter. Combined with the
    /// existing `Jz`/comparison instructions, this makes genuine time-based
    /// contract logic possible: deadlines, vesting schedules, and time-locked
    /// objects can now be expressed in bytecode, not just declared as a data
    /// type with nothing reading it.
    ///
    /// # Errors
    /// All of [`Self::execute`]'s error conditions, plus
    /// [`VmError::UndeclaredObjectAccess`] / [`VmError::ObjectStorageError`]
    /// (object access, §6.4c6), [`VmError::MemoryCapacityExceeded`] (§6.4c8),
    /// and [`VmError::PrivacyViolation`] if a privacy-requiring object is
    /// accessed outside an active TEE context.
    ///
    /// Thin wrapper: identical to calling
    /// [`Self::execute_with_objects_and_tracing`] with `cross_call: None` —
    /// no cross-contract call tracking, `Instruction::CallContract` fails
    /// exactly as it does in [`Self::execute`] (needs an object store, and
    /// this call site has one, but not the cross-call state that tracks
    /// depth/tracing across a chain of calls). Kept unchanged so every
    /// existing caller of this method keeps working exactly as before
    /// (Subject 6 / WU-23 — additive, not a breaking signature change).
    pub fn execute_with_objects(
        &mut self,
        program: &[Instruction],
        objects: &mut crate::objects::GatedObjectStore<'_>,
        tx_context: &crate::context::TransactionContext,
        private_heap: &crate::memory::PrivateHeap,
        block_context: &crate::context::BlockContext,
    ) -> VmResult<ExecutionOutcome> {
        self.execute_with_objects_and_tracing(program, objects, tx_context, private_heap, block_context, None)
    }

    /// Same as [`Self::execute_with_objects`], with an additional, optional
    /// [`crate::cross_contract::CrossCallState`] that makes
    /// `Instruction::CallContract` a real, working cross-contract call
    /// instead of an error: looks the callee's code up through the *same*
    /// gated `objects` store (an undeclared callee fails exactly like an
    /// undeclared `ObjRead` already does — [`VmError::UndeclaredObjectAccess`],
    /// not silently), recursively executes it with the remaining gas budget,
    /// and — if `cross_call.tracer` is `Some` — records the call in the
    /// Execution DAG via [`crate::cross_contract::CrossContractTracer::
    /// record_call`], the one and only place that call happens automatically
    /// today (Subject 6 / WU-23, closing §17.109 A1–A5 for real).
    ///
    /// # Errors
    /// Everything [`Self::execute_with_objects`] can return, plus
    /// [`VmError::ModuleNotFound`] if the callee address has no deployed
    /// code, and [`VmError::StackOverflow`] if the cross-contract call
    /// chain (tracked independently of same-program `Call`/`Ret` depth via
    /// `cross_call.depth_guard`) exceeds its configured limit.
    #[allow(clippy::too_many_lines)]
    pub fn execute_with_objects_and_tracing(
        &mut self,
        program: &[Instruction],
        objects: &mut crate::objects::GatedObjectStore<'_>,
        tx_context: &crate::context::TransactionContext,
        private_heap: &crate::memory::PrivateHeap,
        block_context: &crate::context::BlockContext,
        mut cross_call: Option<crate::cross_contract::CrossCallState<'_>>,
    ) -> VmResult<ExecutionOutcome> {
        let mut pc = 0usize;
        let mut steps = 0u64;
        let mut written_objects: Vec<aevor_core::primitives::ObjectId> = Vec::new();

        while pc < program.len() {
            steps += 1;
            if steps > self.max_steps {
                return Err(VmError::ContractAbort {
                    code: 2,
                    message: "step limit exceeded".into(),
                });
            }

            let instr = program[pc];
            self.meter.charge(GasAmount(instr.base_gas()))?;

            #[allow(clippy::match_same_arms)]
            match instr {
                Instruction::Nop => {}
                Instruction::Pop => {
                    self.pop()?;
                }
                Instruction::Ld(v) => self.stack.push(v),
                Instruction::St => {
                    let index = self.pop()?;
                    let value = self.pop()?;
                    let idx = usize::try_from(index).unwrap_or(usize::MAX);
                    if idx >= self.memory.len() {
                        if idx > 1_000_000 {
                            return Err(VmError::ContractAbort {
                                code: 9,
                                message: "memory index too large".into(),
                            });
                        }
                        self.memory.resize(idx + 1, 0);
                    }
                    self.memory[idx] = value;
                }
                Instruction::Ldm => {
                    let index = self.pop()?;
                    let idx = usize::try_from(index).unwrap_or(usize::MAX);
                    self.stack.push(self.memory.get(idx).copied().unwrap_or(0));
                }
                Instruction::Add => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    self.stack.push(a.wrapping_add(b));
                }
                Instruction::Sub => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    self.stack.push(a.wrapping_sub(b));
                }
                Instruction::Mul => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    self.stack.push(a.wrapping_mul(b));
                }
                Instruction::Div => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    if b == 0 {
                        return Err(VmError::ContractAbort {
                            code: 3,
                            message: "division by zero".into(),
                        });
                    }
                    self.stack.push(a / b);
                }
                Instruction::Mod => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    if b == 0 {
                        return Err(VmError::ContractAbort {
                            code: 3,
                            message: "modulo by zero".into(),
                        });
                    }
                    self.stack.push(a % b);
                }
                Instruction::And => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    self.stack.push(a & b);
                }
                Instruction::Or => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    self.stack.push(a | b);
                }
                Instruction::Xor => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    self.stack.push(a ^ b);
                }
                Instruction::Shl => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    // Truncation is intended, not a bug: wrapping_shl
                    // masks its u32 argument to the bit width internally
                    // anyway, so any value beyond u32::MAX collapses to
                    // the same masked result a smaller one would.
                    #[allow(clippy::cast_possible_truncation)]
                    let shift = b as u32;
                    self.stack.push(a.wrapping_shl(shift));
                }
                Instruction::Shr => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    #[allow(clippy::cast_possible_truncation)]
                    let shift = b as u32;
                    self.stack.push(a.wrapping_shr(shift));
                }
                Instruction::Eq => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    self.stack.push(u64::from(a == b));
                }
                Instruction::Lt => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    self.stack.push(u64::from(a < b));
                }
                Instruction::Gt => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    self.stack.push(u64::from(a > b));
                }
                Instruction::Not => {
                    let a = self.pop()?;
                    self.stack.push(u64::from(a == 0));
                }
                Instruction::Dup => {
                    let a = self.pop()?;
                    self.stack.push(a);
                    self.stack.push(a);
                }
                Instruction::Swap => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    self.stack.push(b);
                    self.stack.push(a);
                }
                Instruction::Jmp => {
                    let target = Self::to_index(self.pop()?, program.len())?;
                    pc = target;
                    continue;
                }
                Instruction::Jz => {
                    let cond = self.pop()?;
                    let target = self.pop()?;
                    if cond == 0 {
                        pc = Self::to_index(target, program.len())?;
                        continue;
                    }
                }
                // Call: pop a target address (same convention as Jmp),
                // remember the return address (the instruction right
                // after this Call), then jump to the target -- a real
                // same-program function call, not just depth bookkeeping
                // (§17.203, m6: found and fixed while confirming
                // aevor-ir's multi-function modules could genuinely work
                // -- previously Call never jumped anywhere at all).
                Instruction::Call => {
                    let target = self.pop()?;
                    self.state.call_depth += 1;
                    if self.state.call_depth > self.max_call_depth {
                        return Err(VmError::StackOverflow {
                            depth: self.state.call_depth,
                        });
                    }
                    self.return_stack.push(u64::try_from(pc + 1).unwrap_or(0));
                    pc = Self::to_index(target, program.len())?;
                    continue;
                }
                // Ret: pop the most recent return address, if any, and
                // jump there. A Ret with nothing on the return stack --
                // a function's own natural top-level exit, never reached
                // via Call -- falls through normally, preserving this
                // instruction's original, narrower bookkeeping-only
                // behavior for that specific case.
                Instruction::Ret => {
                    self.state.call_depth = self.state.call_depth.saturating_sub(1);
                    if let Some(return_pc) = self.return_stack.pop() {
                        pc = Self::to_index(return_pc, program.len())?;
                        continue;
                    }
                }
                Instruction::Alloc => {
                    // §6.4c8: refuse rather than grow without bound. Each
                    // slot is 8 bytes (one u64); capacity is configured in
                    // bytes, so the slot ceiling is capacity / 8.
                    let capacity_slots = (private_heap.capacity() / 8) as u64;
                    let requested = self.memory.len() as u64 + 1;
                    if requested > capacity_slots {
                        return Err(VmError::MemoryCapacityExceeded {
                            requested,
                            capacity: capacity_slots,
                        });
                    }
                    let handle = u64::try_from(self.memory.len()).unwrap_or(u64::MAX);
                    self.memory.push(0);
                    self.stack.push(handle);
                }
                Instruction::Free => {
                    self.pop()?;
                }
                Instruction::ObjRead => {
                    let w3 = self.pop()?;
                    let w2 = self.pop()?;
                    let w1 = self.pop()?;
                    let w0 = self.pop()?;
                    let id = Self::words_to_object_id(w0, w1, w2, w3);
                    let value = match objects.read(&id)? {
                        Some(record) => {
                            Self::check_privacy_gate(&record, self.state.tee_active)?;
                            Self::leading_u64(&record.data)
                        }
                        None => 0,
                    };
                    self.stack.push(value);
                }
                Instruction::ObjWrite => {
                    let w3 = self.pop()?;
                    let w2 = self.pop()?;
                    let w1 = self.pop()?;
                    let w0 = self.pop()?;
                    let value = self.pop()?;
                    let id = Self::words_to_object_id(w0, w1, w2, w3);
                    // Preserve real owner/privacy/version if the object
                    // already exists (see the "known limitation" doc above) —
                    // reading here is covered by the same declared-reads gate
                    // ObjRead itself uses, via `objects.read`.
                    let existing = objects.read(&id)?;
                    if let Some(prev) = &existing {
                        Self::check_privacy_gate(prev, self.state.tee_active)?;
                    }
                    let data = value.to_be_bytes().to_vec();
                    let content_hash = aevor_core::primitives::Hash256(
                        *blake3::hash(&data).as_bytes(),
                    );
                    let metadata = match &existing {
                        Some(prev) => aevor_storage::objects::ObjectMetadata {
                            id,
                            owner: prev.metadata.owner,
                            privacy_level: prev.metadata.privacy_level,
                            version: prev.metadata.version.saturating_add(1),
                            content_hash,
                            size_bytes: data.len(),
                        },
                        None => aevor_storage::objects::ObjectMetadata {
                            id,
                            // The real transaction sender (§6.4c7) — no
                            // longer a placeholder.
                            owner: tx_context.sender,
                            privacy_level: aevor_core::privacy::PrivacyLevel::Public,
                            version: 0,
                            content_hash,
                            size_bytes: data.len(),
                        },
                    };
                    objects.write(&aevor_storage::objects::ObjectRecord { metadata, data })?;
                    written_objects.push(id);
                    self.stack.push(1);
                }
                Instruction::CallContract => {
                    let w3 = self.pop()?;
                    let w2 = self.pop()?;
                    let w1 = self.pop()?;
                    let w0 = self.pop()?;
                    let callee_id = Self::words_to_object_id(w0, w1, w2, w3);
                    let callee = aevor_core::primitives::Address(callee_id.0 .0);

                    let Some(state) = cross_call.as_mut() else {
                        // No cross-call state at all -- CallContract needs
                        // somewhere to track cross-contract depth
                        // independently of same-program Call/Ret depth,
                        // even when tracing itself is off (a caller that
                        // wants CallContract to work must go through
                        // execute_with_objects_and_tracing, not the plain
                        // wrapper -- refused cleanly rather than dispatched
                        // with no depth bound at all).
                        return Err(VmError::ContractAbort {
                            code: 8,
                            message: "CallContract requires execute_with_objects_and_tracing (cross-call state), not execute_with_objects".into(),
                        });
                    };

                    if !state.depth_guard.enter() {
                        if let Some(tracer) = state.tracer.as_deref_mut() {
                            tracer.record_depth_rejection();
                        }
                        return Err(VmError::StackOverflow {
                            depth: state.depth_guard.current_depth,
                        });
                    }

                    let code_id = crate::cross_contract::contract_code_object_id(&callee);
                    let record = match objects.read(&code_id) {
                        Ok(r) => r,
                        Err(e) => {
                            state.depth_guard.exit();
                            return Err(e);
                        }
                    };
                    let Some(record) = record else {
                        state.depth_guard.exit();
                        return Err(VmError::ModuleNotFound {
                            module_id: format!("{callee:?}"),
                        });
                    };
                    let callee_program = match crate::bytecode::BytecodeCodec::decode(&record.data) {
                        Ok(p) => p,
                        Err(e) => {
                            state.depth_guard.exit();
                            return Err(e);
                        }
                    };

                    // Deterministically identify this call before running
                    // it, so the hash reflects what was *attempted*
                    // consistently regardless of outcome. Advancing the
                    // shared index now (not just on success) also means a
                    // depth-rejected or failed call can never accidentally
                    // reuse an index a later, different call also uses.
                    let call_index = *state.next_call_index;
                    *state.next_call_index += 1;
                    let call_hash = crate::cross_contract::CrossCallState::call_hash(
                        state.current_contract,
                        callee,
                        call_index,
                    );
                    let this_call_parent = state.parent;

                    let remaining_gas = self.meter.remaining();
                    let mut nested = Self::new(remaining_gas, self.max_call_depth);
                    let nested_result = {
                        // The callee's own recursive record_call chain
                        // treats *this* call's hash as its parent, and its
                        // own address becomes `current_contract` for
                        // whatever it calls next.
                        let nested_cross_call = crate::cross_contract::CrossCallState {
                            current_contract: Some(callee),
                            depth_guard: state.depth_guard,
                            parent: call_hash,
                            next_call_index: state.next_call_index,
                            tracer: state.tracer.as_deref_mut(),
                        };
                        nested.execute_with_objects_and_tracing(
                            &callee_program,
                            objects,
                            tx_context,
                            private_heap,
                            block_context,
                            Some(nested_cross_call),
                        )
                    };
                    state.depth_guard.exit();

                    // Charge the caller for whatever the callee actually
                    // consumed -- the callee's meter was seeded with the
                    // caller's *remaining* budget, not a fresh one, so this
                    // reflects real, shared gas accounting across the whole
                    // call chain rather than each level getting its own
                    // independent allowance.
                    self.meter.charge(nested.meter.consumed())?;

                    let outcome = nested_result?;
                    if let Some(tracer) = state.tracer.as_deref_mut() {
                        tracer.record_call(this_call_parent, call_hash);
                    }
                    written_objects.extend(outcome.written_objects);
                    self.stack.push(outcome.return_value);
                }
                Instruction::CurrentHeight => {
                    self.stack.push(block_context.height.0);
                }
                // §17.214/WU-26: the real implementations. Caller pushes
                // the same 4-big-endian-word encoding ObjRead/ObjWrite/
                // CallContract already use for a 256-bit value, so a
                // compiler comparing it against another address (e.g. a
                // stored owner) uses the exact same word-by-word Eq
                // sequence it already would for any other 256-bit
                // comparison. TxValue does the analogous 2-word split for
                // a 128-bit Amount (high word first, then low).
                Instruction::Caller => {
                    let bytes = tx_context.sender.0;
                    self.stack.push(u64::from_be_bytes(bytes[0..8].try_into().unwrap_or_default()));
                    self.stack.push(u64::from_be_bytes(bytes[8..16].try_into().unwrap_or_default()));
                    self.stack.push(u64::from_be_bytes(bytes[16..24].try_into().unwrap_or_default()));
                    self.stack.push(u64::from_be_bytes(bytes[24..32].try_into().unwrap_or_default()));
                }
                Instruction::Entropy => {
                    let bytes = tx_context.entropy_seed;
                    self.stack.push(u64::from_be_bytes(bytes[0..8].try_into().unwrap_or_default()));
                    self.stack.push(u64::from_be_bytes(bytes[8..16].try_into().unwrap_or_default()));
                    self.stack.push(u64::from_be_bytes(bytes[16..24].try_into().unwrap_or_default()));
                    self.stack.push(u64::from_be_bytes(bytes[24..32].try_into().unwrap_or_default()));
                }
                Instruction::Revert => {
                    let code = self.pop()?;
                    return Err(VmError::Reverted { code });
                }
                Instruction::BlockRound => {
                    self.stack.push(block_context.timestamp.round);
                }
                Instruction::ChainId => {
                    self.stack.push(block_context.chain_id.0);
                }
                Instruction::TxValue => {
                    let hi = u64::try_from(tx_context.value.0 >> 64).unwrap_or(u64::MAX);
                    let lo = u64::try_from(tx_context.value.0 & u128::from(u64::MAX)).unwrap_or(u64::MAX);
                    self.stack.push(hi);
                    self.stack.push(lo);
                }
                Instruction::GasRemaining => {
                    self.stack.push(self.meter.remaining().as_u64());
                }
                Instruction::TeeEnter => self.state.tee_active = true,
                Instruction::TeeExit => self.state.tee_active = false,
                Instruction::TeeAttest => {
                    if !self.state.tee_active {
                        return Err(VmError::TeeUnavailable {
                            reason: "TeeAttest outside a TEE context".into(),
                        });
                    }
                    self.attested = true;
                }
            }

            pc += 1;
        }

        self.state.gas_used = self.meter.consumed();
        Ok(ExecutionOutcome {
            return_value: self.stack.last().copied().unwrap_or(0),
            gas_used: self.meter.consumed(),
            tee_attested: self.attested,
            final_state: self.state.clone(),
            written_objects,
        })
    }

    /// Reconstruct a 32-byte object id from 4 stack words, most-significant
    /// word first — see [`Self::execute_with_objects`]'s doc for the
    /// encoding contract.
    fn words_to_object_id(
        w0: u64,
        w1: u64,
        w2: u64,
        w3: u64,
    ) -> aevor_core::primitives::ObjectId {
        let mut bytes = [0u8; 32];
        bytes[0..8].copy_from_slice(&w0.to_be_bytes());
        bytes[8..16].copy_from_slice(&w1.to_be_bytes());
        bytes[16..24].copy_from_slice(&w2.to_be_bytes());
        bytes[24..32].copy_from_slice(&w3.to_be_bytes());
        aevor_core::primitives::ObjectId(aevor_core::primitives::Hash256(bytes))
    }

    /// The first 8 bytes of `data` as a big-endian `u64` (0-padded if
    /// shorter) — the minimal single-slot value model `ObjRead`/`ObjWrite`
    /// use.
    fn leading_u64(data: &[u8]) -> u64 {
        let mut buf = [0u8; 8];
        let n = data.len().min(8);
        buf[..n].copy_from_slice(&data[..n]);
        u64::from_be_bytes(buf)
    }

    /// Refuse access to an object whose privacy level requires a TEE context
    /// (§6.4c7/privacy: `Private`, `Confidential`, `SecretShared` per
    /// [`aevor_core::privacy::PrivacyLevel::requires_tee`]) when the
    /// interpreter is not currently inside one (`TeeEnter` not yet called, or
    /// already exited via `TeeExit`).
    ///
    /// This closes a real gap: [`crate::objects::GatedObjectStore`] enforces
    /// the declared `ReadWriteSet` — *whether* a transaction may touch an
    /// object at all — but nothing previously checked *how* that access
    /// happens once permitted. A `Confidential` object was, until this,
    /// readable and writable from plain non-TEE execution exactly like a
    /// `Public` one.
    ///
    /// # Errors
    /// [`VmError::PrivacyViolation`] if `record`'s privacy level requires a
    /// TEE context and `tee_active` is `false`.
    fn check_privacy_gate(
        record: &aevor_storage::objects::ObjectRecord,
        tee_active: bool,
    ) -> VmResult<()> {
        // `SecretShared` is refused outright, regardless of `tee_active` —
        // corrected from an earlier version of this gate that treated it the
        // same as `Private`/`Confidential` (any single active TEE admits
        // them). That was wrong specifically for `SecretShared`: its entire
        // security model (§6.4h, `SecretSharedOwnership`) is that **no single
        // party — including a single TEE — ever holds the reconstructed
        // plaintext alone**. A lone active TEE is still one party. This layer
        // has no mechanism to verify a genuine multi-party threshold
        // reconstruction (that lives in `aevor-zk::mpc`), so it must fail
        // closed rather than under-enforce by reusing the single-enclave
        // check that is correct for the other levels.
        if record.metadata.privacy_level.requires_secret_sharing() {
            return Err(VmError::PrivacyViolation {
                description: format!(
                    "object requires secret-sharing reconstruction ({:?}), which this layer cannot verify — refused, not admitted via a single TEE context",
                    record.metadata.privacy_level
                ),
            });
        }
        if record.metadata.privacy_level.requires_tee() && !tee_active {
            return Err(VmError::PrivacyViolation {
                description: format!(
                    "object requires a TEE context ({:?}) but none is active",
                    record.metadata.privacy_level
                ),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::instructions::Instruction::{
        Add, Alloc, And, BlockRound, Call, CallContract, Caller, ChainId, CurrentHeight, Div, Dup, Entropy, Eq,
        Free, GasRemaining, Gt, Jmp, Jz, Ld, Ldm, Lt, Mod, Mul, Nop, Not, ObjRead, ObjWrite, Or, Pop, Ret,
        Revert, St, Shl, Shr, Sub, Swap, TeeAttest, TeeEnter, TeeExit, TxValue, Xor,
    };
    use aevor_dag::dependency::ReadWriteSet;
    use aevor_storage::backend::MemoryBackend;
    use aevor_storage::objects::ObjectStore;

    fn run(program: &[Instruction], gas: u64) -> VmResult<ExecutionOutcome> {
        Interpreter::new(GasAmount(gas), 16).execute(program)
    }

    #[test]
    fn arithmetic_add_mul() {
        // (2 + 3) * 4 = 20
        let out = run(&[Ld(2), Ld(3), Add, Ld(4), Mul], 1000).unwrap();
        assert_eq!(out.return_value, 20);
    }

    #[test]
    fn subtraction_order_is_tos1_minus_tos() {
        // 10 - 4 = 6
        let out = run(&[Ld(10), Ld(4), Sub], 1000).unwrap();
        assert_eq!(out.return_value, 6);
    }

    #[test]
    fn division_by_zero_aborts() {
        let err = run(&[Ld(10), Ld(0), Div], 1000).unwrap_err();
        assert!(matches!(err, VmError::ContractAbort { code: 3, .. }));
    }

    #[test]
    fn division_works() {
        let out = run(&[Ld(20), Ld(4), Div], 1000).unwrap();
        assert_eq!(out.return_value, 5);
    }

    // ── ISA expansion (§17.202, m3): Mod, bitwise, comparison, logical, stack ──

    #[test]
    fn modulo_by_zero_aborts() {
        let err = run(&[Ld(10), Ld(0), Mod], 1000).unwrap_err();
        assert!(matches!(err, VmError::ContractAbort { code: 3, .. }));
    }

    #[test]
    fn modulo_works() {
        // 17 % 5 = 2
        let out = run(&[Ld(17), Ld(5), Mod], 1000).unwrap();
        assert_eq!(out.return_value, 2);
    }

    #[test]
    fn bitwise_and_or_xor() {
        assert_eq!(run(&[Ld(0b1100), Ld(0b1010), And], 1000).unwrap().return_value, 0b1000);
        assert_eq!(run(&[Ld(0b1100), Ld(0b1010), Or], 1000).unwrap().return_value, 0b1110);
        assert_eq!(run(&[Ld(0b1100), Ld(0b1010), Xor], 1000).unwrap().return_value, 0b0110);
    }

    #[test]
    fn shift_left_and_right() {
        assert_eq!(run(&[Ld(1), Ld(4), Shl], 1000).unwrap().return_value, 16);
        assert_eq!(run(&[Ld(16), Ld(4), Shr], 1000).unwrap().return_value, 1);
    }

    #[test]
    fn shift_by_64_or_more_is_defined_not_a_panic() {
        // Real ISA requirement, not an incidental behavior: a shift amount
        // >= the value's bit width must be well-defined, matching the doc
        // comment's own promise, not platform-dependent or a panic.
        let out = run(&[Ld(1), Ld(64), Shl], 1000).unwrap();
        assert_eq!(out.return_value, 1, "wrapping_shl masks the shift amount to 0..63, so shl by 64 is shl by 0");
        let out2 = run(&[Ld(1), Ld(200), Shr], 1000).unwrap();
        assert_eq!(out2.return_value, 0, "200 masked to 0..63 is 8 (200 % 64), and 1 >> 8 == 0");
    }

    #[test]
    fn comparison_eq_lt_gt() {
        assert_eq!(run(&[Ld(5), Ld(5), Eq], 1000).unwrap().return_value, 1);
        assert_eq!(run(&[Ld(5), Ld(6), Eq], 1000).unwrap().return_value, 0);
        assert_eq!(run(&[Ld(3), Ld(5), Lt], 1000).unwrap().return_value, 1, "TOS-1 (3) < TOS (5)");
        assert_eq!(run(&[Ld(5), Ld(3), Lt], 1000).unwrap().return_value, 0);
        assert_eq!(run(&[Ld(5), Ld(3), Gt], 1000).unwrap().return_value, 1, "TOS-1 (5) > TOS (3)");
        assert_eq!(run(&[Ld(3), Ld(5), Gt], 1000).unwrap().return_value, 0);
    }

    #[test]
    fn comparisons_are_genuinely_unsigned() {
        // A real ISA correctness requirement, not incidental: every value
        // on this stack is unsigned throughout (matching wrapping_add/sub/
        // mul already being unsigned), so a "negative" value is actually
        // a very large u64, and Lt/Gt must treat it that way consistently.
        let large = u64::MAX; // what a signed -1 would wrap to
        let out = run(&[Ld(large), Ld(1), Gt], 1000).unwrap();
        assert_eq!(out.return_value, 1, "u64::MAX must compare as genuinely greater than 1 (unsigned), not as -1 (which would be less than 1 if signed)");
    }

    #[test]
    fn logical_not() {
        assert_eq!(run(&[Ld(0), Not], 1000).unwrap().return_value, 1);
        assert_eq!(run(&[Ld(1), Not], 1000).unwrap().return_value, 0);
        assert_eq!(run(&[Ld(42), Not], 1000).unwrap().return_value, 0, "any non-zero value, not just 1, must NOT to 0");
    }

    #[test]
    fn not_combines_with_eq_to_derive_not_equal() {
        // The real reason Not exists rather than a dedicated Ne opcode:
        // confirm the derivation genuinely works, not just that Not works
        // in isolation.
        let out = run(&[Ld(5), Ld(5), Eq, Not], 1000).unwrap();
        assert_eq!(out.return_value, 0, "5 != 5 is false");
        let out2 = run(&[Ld(5), Ld(6), Eq, Not], 1000).unwrap();
        assert_eq!(out2.return_value, 1, "5 != 6 is true");
    }

    #[test]
    fn dup_duplicates_without_consuming_the_original() {
        // 7 dup + = 14 -- if Dup didn't genuinely duplicate, this would
        // either underflow or produce a different result.
        let out = run(&[Ld(7), Dup, Add], 1000).unwrap();
        assert_eq!(out.return_value, 14);
    }

    #[test]
    fn swap_genuinely_reorders_the_top_two() {
        // 10 - (20 swapped) => without Swap this would compute 20 - 10 = 10;
        // with Swap it must compute 10 - 20 (wrapping).
        let out = run(&[Ld(20), Ld(10), Swap, Sub], 1000).unwrap();
        // Stack after Ld(20), Ld(10): [20, 10] (10 on top). Swap -> [10, 20].
        // Sub is (TOS-1) - TOS = 10 - 20, wrapping.
        assert_eq!(out.return_value, 10u64.wrapping_sub(20));
    }

    // ── St/Ldm memory model fix (§17.202, m3) ────────────────────────────

    #[test]
    fn store_then_load_reads_back_the_genuine_value() {
        // value=99, index=0: push value, push index, St; then push index,
        // Ldm to read it back.
        let out = run(&[Ld(99), Ld(0), St, Ld(0), Ldm], 1000).unwrap();
        assert_eq!(out.return_value, 99, "St then Ldm at the same index must genuinely round-trip the value, proving memory is no longer write-only");
    }

    #[test]
    fn load_from_never_written_memory_reads_zero_not_a_panic() {
        // Matches ObjRead's own "0 if it doesn't exist" convention.
        let out = run(&[Ld(500), Ldm], 1000).unwrap();
        assert_eq!(out.return_value, 0);
    }

    #[test]
    fn store_at_a_growing_index_extends_memory_with_zeros() {
        // Store at index 5 without ever touching indices 0-4 -- they must
        // read back as genuine zeros, not garbage or an error.
        let out = run(&[Ld(77), Ld(5), St, Ld(2), Ldm], 1000).unwrap();
        assert_eq!(out.return_value, 0, "an untouched index within the grown range must read back as zero");
        let out2 = run(&[Ld(77), Ld(5), St, Ld(5), Ldm], 1000).unwrap();
        assert_eq!(out2.return_value, 77, "the actually-written index must read back correctly");
    }

    #[test]
    fn store_can_genuinely_overwrite_an_existing_index() {
        // The real bug this fix closes: St previously only ever appended,
        // so a second store could never update what a first store wrote.
        let out = run(&[Ld(1), Ld(0), St, Ld(2), Ld(0), St, Ld(0), Ldm], 1000).unwrap();
        assert_eq!(out.return_value, 2, "a second store to the same index must genuinely overwrite the first, not append alongside it");
    }

    #[test]
    fn store_at_an_absurd_index_aborts_rather_than_allocating_unboundedly() {
        let err = run(&[Ld(1), Ld(2_000_000), St], 1000).unwrap_err();
        assert!(matches!(err, VmError::ContractAbort { code: 9, .. }));
    }

    #[test]
    fn stack_underflow_aborts() {
        let err = run(&[Add], 1000).unwrap_err();
        assert!(matches!(err, VmError::ContractAbort { code: 1, .. }));
    }

    #[test]
    fn out_of_gas_halts() {
        // Alloc costs 300; a tiny limit cannot afford it.
        let err = run(&[Alloc], 10).unwrap_err();
        assert!(matches!(err, VmError::OutOfGas { .. }));
    }

    #[test]
    fn gas_is_metered_deterministically() {
        // Ld(1) + Ld(1) + Add = 1 + 1 + 3 = 5 gas.
        let out = run(&[Ld(1), Ld(1), Add], 1000).unwrap();
        assert_eq!(out.gas_used, GasAmount(5));
    }

    #[test]
    fn nop_and_pop_behave() {
        let out = run(&[Ld(7), Nop, Ld(9), Pop], 1000).unwrap();
        assert_eq!(out.return_value, 7);
    }

    #[test]
    fn unconditional_jump_skips_code() {
        // Ld(target=4), Jmp -> pc=4 (Ld 99), skipping the Ld(1) at index 2..3.
        // layout: 0:Ld(4) 1:Jmp 2:Ld(1) 3:Nop 4:Ld(99)
        let out = run(&[Ld(4), Jmp, Ld(1), Nop, Ld(99)], 1000).unwrap();
        assert_eq!(out.return_value, 99);
    }

    #[test]
    fn conditional_jump_taken_when_zero() {
        // target=5, cond=0 -> jump to index 5 (Ld 42)
        // 0:Ld(5) 1:Ld(0) 2:Jz 3:Ld(1) 4:Nop 5:Ld(42)
        let out = run(&[Ld(5), Ld(0), Jz, Ld(1), Nop, Ld(42)], 1000).unwrap();
        assert_eq!(out.return_value, 42);
    }

    #[test]
    fn conditional_jump_not_taken_when_nonzero() {
        // cond=1 -> fall through, execute Ld(7)
        let out = run(&[Ld(5), Ld(1), Jz, Ld(7)], 1000).unwrap();
        assert_eq!(out.return_value, 7);
    }

    #[test]
    fn jump_out_of_bounds_aborts() {
        let err = run(&[Ld(99), Jmp], 1000).unwrap_err();
        assert!(matches!(err, VmError::ContractAbort { code: 4, .. }));
    }

    #[test]
    fn call_depth_overflow() {
        // Each Call now genuinely jumps (§17.203) -- 17 consecutive
        // self-recursive calls (jump back to position 0 each time) must
        // still exceed max_call_depth = 16; the overflow check happens
        // before the jump itself, so this remains a valid, terminating
        // test even though position 0 would otherwise loop forever.
        let mut program: Vec<Instruction> = Vec::new();
        for _ in 0..17 {
            program.push(Ld(0));
            program.push(Call);
        }
        let err = Interpreter::new(GasAmount(100_000), 16)
            .execute(&program)
            .unwrap_err();
        assert!(matches!(err, VmError::StackOverflow { depth } if depth == 17));
    }

    #[test]
    fn call_ret_balances_depth() {
        // Two genuine, sequential (not nested) calls to a trivial
        // "return immediately" function at position 5, proving real
        // Call/Ret now correctly jump and return while still balancing
        // depth back to 0 -- not just incrementing/decrementing a
        // counter with no actual control transfer.
        let program = vec![Ld(5), Call, Ld(5), Call, Ld(0), Ret];
        let out = run(&program, 1000).unwrap();
        assert_eq!(out.final_state.call_depth, 0);
        assert_eq!(out.return_value, 0, "execution must genuinely return to each call site and continue, landing on the real Ld(0) after both calls complete");
    }

    #[test]
    fn a_called_function_does_genuine_work_and_control_correctly_returns_with_its_result() {
        // A real "double" function: expects a value on the stack, pushes
        // 2, multiplies, returns -- the caller pushes 21, calls it, and
        // must genuinely receive 42 back, proving real work inside a
        // called function survives the jump-out-and-back, not just an
        // empty function immediately returning.
        //
        // Layout (function body placed before the caller, which jumps
        // over it to its own entry point -- the same pattern a real
        // compiler uses for forward-declared functions):
        //   0: Ld(7)   -- skip-target: caller's own entry is at 7
        //   1: Jmp
        //   2: Ld(2)   -- function "double": push 2
        //   3: Mul     -- N * 2
        //   4: Ret     -- return to whichever call site invoked this
        //   5: Nop     -- padding
        //   6: Nop     -- padding
        //   7: Ld(21)  -- caller: push 21 (the value to double)
        //   8: Ld(2)   -- target = 2 (the function)
        //   9: Call    -- call (return address = 10), jump to 2
        //  10: Nop     -- landing pad after return; program ends right after
        let program = vec![Ld(7), Jmp, Ld(2), Mul, Ret, Nop, Nop, Ld(21), Ld(2), Call, Nop];
        let out = run(&program, 1000).unwrap();
        assert_eq!(out.return_value, 42, "the called function's real work (21 * 2) must genuinely produce 42, proving control returned correctly with the function's own result intact");
        assert_eq!(out.final_state.call_depth, 0);
    }

    #[test]
    fn alloc_pushes_handle_and_free_pops() {
        let out = run(&[Alloc, Free], 1000).unwrap();
        // handle 0 was pushed then freed; stack empty -> return 0
        assert_eq!(out.return_value, 0);
    }

    #[test]
    fn store_at_index_zero_and_stack_is_empty_afterward() {
        // St's real semantics changed (§17.202, m3): it now pops value
        // then index, not just a bare value. Updated from this test's
        // earlier form, which tested the old, incomplete append-only
        // behavior directly (confirmed to have zero real callers before
        // the change) — not left in place testing behavior that no
        // longer exists.
        let out = run(&[Ld(5), Ld(0), St, Ld(0), Ldm], 1000).unwrap();
        assert_eq!(out.return_value, 5, "the store must genuinely be readable back, not merely 'not crash'");
    }

    #[test]
    fn tee_attest_requires_active_context() {
        let err = run(&[TeeAttest], 100_000).unwrap_err();
        assert!(matches!(err, VmError::TeeUnavailable { .. }));
    }

    #[test]
    fn tee_enter_attest_exit_flow() {
        let out = run(&[TeeEnter, TeeAttest, TeeExit], 100_000).unwrap();
        assert!(out.tee_attested);
        assert!(!out.final_state.tee_active);
    }

    // ===== §6.4c6: ObjRead/ObjWrite — the interpreter's real connection =====

    fn oid_words(n: u8) -> [Instruction; 4] {
        // Pushes a 32-byte id (all bytes = n) as 4 words, most-significant
        // first, matching execute_with_objects's documented encoding.
        [Ld(u64::from_be_bytes([n; 8])); 4]
    }

    fn fresh_gated<'a>(
        store: &'a mut ObjectStore,
        declared: &'a ReadWriteSet,
    ) -> crate::objects::GatedObjectStore<'a> {
        crate::objects::GatedObjectStore::new(store, declared)
    }

    fn rw(reads: Vec<aevor_core::primitives::ObjectId>, writes: Vec<aevor_core::primitives::ObjectId>) -> ReadWriteSet {
        ReadWriteSet {
            transaction: aevor_core::primitives::Hash256([0xAB; 32]),
            reads,
            writes,
        }
    }

    fn oid(n: u8) -> aevor_core::primitives::ObjectId {
        aevor_core::primitives::ObjectId(aevor_core::primitives::Hash256([n; 32]))
    }

    fn sender_ctx(sender_byte: u8) -> crate::context::TransactionContext {
        crate::context::TransactionContext {
            sender: aevor_core::primitives::Address([sender_byte; 32]),
            nonce: aevor_core::primitives::Nonce(0),
            gas_limit: aevor_core::primitives::GasAmount::from_u64(21_000),
            value: aevor_core::primitives::Amount::ZERO,
            entropy_seed: [0u8; 32],
        }
    }

    fn generous_heap() -> crate::memory::PrivateHeap {
        crate::memory::PrivateHeap::new(1024 * 1024) // 1 MiB, plenty for existing tests
    }

    fn block_ctx(height: u64) -> crate::context::BlockContext {
        crate::context::BlockContext {
            height: aevor_core::primitives::BlockHeight(height),
            timestamp: aevor_core::consensus::ConsensusTimestamp {
                round: height,
                sequence: 0,
                block_height: height,
            },
            chain_id: aevor_core::primitives::ChainId::MAINNET,
        }
    }

    // --- CAPABILITY ---

    fn confidential_record(id: aevor_core::primitives::ObjectId, value: u64) -> aevor_storage::objects::ObjectRecord {
        aevor_storage::objects::ObjectRecord {
            metadata: aevor_storage::objects::ObjectMetadata {
                id,
                owner: aevor_core::primitives::Address([9u8; 32]),
                privacy_level: aevor_core::privacy::PrivacyLevel::Confidential,
                version: 0,
                content_hash: aevor_core::primitives::Hash256(
                    *blake3::hash(&value.to_be_bytes()).as_bytes(),
                ),
                size_bytes: 8,
            },
            data: value.to_be_bytes().to_vec(),
        }
    }

    fn secret_shared_record(id: aevor_core::primitives::ObjectId, value: u64) -> aevor_storage::objects::ObjectRecord {
        aevor_storage::objects::ObjectRecord {
            metadata: aevor_storage::objects::ObjectMetadata {
                id,
                owner: aevor_core::primitives::Address([9u8; 32]),
                privacy_level: aevor_core::privacy::PrivacyLevel::SecretShared,
                version: 0,
                content_hash: aevor_core::primitives::Hash256(
                    *blake3::hash(&value.to_be_bytes()).as_bytes(),
                ),
                size_bytes: 8,
            },
            data: value.to_be_bytes().to_vec(),
        }
    }

    #[test]
    fn a_secret_shared_object_is_refused_even_with_an_active_tee_context() {
        // THE property this fix exists for: a corrected earlier version of
        // this gate would have admitted this (SecretShared satisfies
        // requires_tee() too). A single active TEE is still a single party —
        // SecretShared's whole point is that no single party ever holds the
        // reconstructed plaintext, so it must be refused here regardless.
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        store.put(&secret_shared_record(oid(40), 1)).unwrap();
        let declared = rw(vec![oid(40)], vec![]);
        let mut gate = fresh_gated(&mut store, &declared);
        let mut prog = vec![TeeEnter]; // active TEE context — must NOT be sufficient
        prog.extend(oid_words(40));
        prog.push(ObjRead);
        let result = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&prog, &mut gate, &sender_ctx(0xAA), &generous_heap(), &block_ctx(100));
        assert!(
            matches!(result, Err(VmError::PrivacyViolation { .. })),
            "a SecretShared object must be refused even inside an active TEE context, got {result:?}"
        );
    }

    #[test]
    fn a_secret_shared_object_is_refused_for_writes_too() {
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        store.put(&secret_shared_record(oid(41), 1)).unwrap();
        let declared = rw(vec![], vec![oid(41)]);
        let mut gate = fresh_gated(&mut store, &declared);
        let mut prog = vec![TeeEnter, Ld(2)];
        prog.extend(oid_words(41));
        prog.push(ObjWrite);
        let result = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&prog, &mut gate, &sender_ctx(0xAA), &generous_heap(), &block_ctx(100));
        assert!(matches!(result, Err(VmError::PrivacyViolation { .. })));
    }

    #[test]
    fn a_confidential_object_is_unaffected_by_the_secret_shared_specific_refusal() {
        // Regression guard: fixing SecretShared's stricter handling must not
        // accidentally over-restrict Confidential, which genuinely is
        // satisfied by a single active TEE.
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        store.put(&confidential_record(oid(42), 5)).unwrap();
        let declared = rw(vec![oid(42)], vec![]);
        let mut gate = fresh_gated(&mut store, &declared);
        let mut prog = vec![TeeEnter];
        prog.extend(oid_words(42));
        prog.push(ObjRead);
        let out = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&prog, &mut gate, &sender_ctx(0xAA), &generous_heap(), &block_ctx(100))
            .expect("Confidential must still be admitted by a single active TEE");
        assert_eq!(out.return_value, 5);
    }

    #[test]
    fn current_height_pushes_the_real_configured_height() {
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = rw(vec![], vec![]);
        let mut gate = fresh_gated(&mut store, &declared);
        let out = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(
                &[CurrentHeight],
                &mut gate,
                &sender_ctx(0xAA),
                &generous_heap(),
                &block_ctx(42_000),
            )
            .expect("CurrentHeight should succeed");
        assert_eq!(out.return_value, 42_000);
    }

    #[test]
    fn current_height_reflects_a_different_configured_height_not_a_constant() {
        // Guards against a hardcoded/stale value — two different heights
        // through the identical program must produce different results.
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = rw(vec![], vec![]);
        let declared2 = declared.clone();
        let mut gate1 = fresh_gated(&mut store, &declared);
        let out1 = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&[CurrentHeight], &mut gate1, &sender_ctx(0xAA), &generous_heap(), &block_ctx(1))
            .unwrap();
        let mut gate2 = fresh_gated(&mut store, &declared2);
        let out2 = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&[CurrentHeight], &mut gate2, &sender_ctx(0xAA), &generous_heap(), &block_ctx(999_999))
            .unwrap();
        assert_eq!(out1.return_value, 1);
        assert_eq!(out2.return_value, 999_999);
        assert_ne!(out1.return_value, out2.return_value);
    }

    #[test]
    fn a_vesting_style_computation_combines_current_height_with_real_arithmetic() {
        // The actual motivating use case: how many blocks remain until an
        // unlock height, computed genuinely from real block context rather
        // than a placeholder — the same non-placeholder principle m81/m83
        // established for ownership and privacy level.
        let unlock_height = 50_000u64;
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = rw(vec![], vec![]);
        let mut gate = fresh_gated(&mut store, &declared);
        // blocks_remaining = unlock_height - current_height (at height 48,000)
        let prog = vec![Ld(unlock_height), CurrentHeight, Sub];
        let out = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&prog, &mut gate, &sender_ctx(0xAA), &generous_heap(), &block_ctx(48_000))
            .expect("vesting computation should succeed");
        assert_eq!(out.return_value, 2_000, "50,000 - 48,000 = 2,000 blocks remaining");
    }

    #[test]
    fn current_height_via_plain_execute_fails_closed() {
        let result = run(&[CurrentHeight], 100_000);
        assert!(
            matches!(result, Err(VmError::ContractAbort { code: 6, .. })),
            "CurrentHeight through plain execute() must fail closed with a clear error"
        );
    }

    // §17.214/WU-26 — environment accessors.

    #[test]
    fn caller_pushes_the_real_transaction_sender_as_four_big_endian_words() {
        // Distinct, recognizable bytes per word so a wrong word order or a
        // dropped word is caught, not just "some value came back."
        let mut sender_bytes = [0u8; 32];
        sender_bytes[0..8].copy_from_slice(&[0xAA; 8]);
        sender_bytes[8..16].copy_from_slice(&[0xBB; 8]);
        sender_bytes[16..24].copy_from_slice(&[0xCC; 8]);
        sender_bytes[24..32].copy_from_slice(&[0xDD; 8]);
        let ctx = crate::context::TransactionContext {
            sender: aevor_core::primitives::Address(sender_bytes),
            nonce: aevor_core::primitives::Nonce(0),
            gas_limit: aevor_core::primitives::GasAmount::from_u64(21_000),
            value: aevor_core::primitives::Amount::ZERO,
            entropy_seed: [0u8; 32],
        };
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = rw(vec![], vec![]);
        let mut gate = fresh_gated(&mut store, &declared);
        // w3 (the last-pushed word) is on top without popping anything.
        let out = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&[Caller], &mut gate, &ctx, &generous_heap(), &block_ctx(1))
            .expect("Caller should succeed");
        assert_eq!(out.return_value, 0xDDDD_DDDD_DDDD_DDDD, "w3 (pushed last) must be on top");

        // Popping the top three leaves w0 -- proves the push order is
        // genuinely w0, w1, w2, w3 (matching ObjRead/ObjWrite/CallContract's
        // own documented convention), not reversed or scrambled.
        let mut gate2 = fresh_gated(&mut store, &declared);
        let out2 = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&[Caller, Pop, Pop, Pop], &mut gate2, &ctx, &generous_heap(), &block_ctx(1))
            .expect("Caller + 3 pops should succeed");
        assert_eq!(out2.return_value, 0xAAAA_AAAA_AAAA_AAAA, "w0 (pushed first) must emerge after popping w3, w2, w1");
    }

    #[test]
    fn caller_via_plain_execute_fails_closed() {
        let result = run(&[Caller], 100_000);
        assert!(
            matches!(result, Err(VmError::ContractAbort { code: 10, .. })),
            "Caller through plain execute() must fail closed, not silently push a placeholder"
        );
    }

    #[test]
    fn revert_aborts_with_the_callers_own_chosen_code_not_a_vm_internal_one() {
        let result = run(&[Ld(777), Revert], 100_000);
        assert!(
            matches!(result, Err(VmError::Reverted { code: 777 })),
            "Revert must fail with the exact code the contract pushed, not a VM-internal ContractAbort code"
        );
    }

    #[test]
    fn revert_works_via_plain_execute_since_it_needs_no_block_or_object_context() {
        // Unlike Caller/BlockRound/ChainId/TxValue, Revert needs only the
        // stack -- confirming it is NOT gated behind execute_with_objects,
        // since a pure-computation contract with no object access should
        // still be able to fail a condition.
        let result = run(&[Ld(1), Ld(2), Eq, Revert], 100_000);
        assert!(matches!(result, Err(VmError::Reverted { code: 0 })), "1 == 2 is false (0); reverting with that code");
    }

    #[test]
    fn block_round_reflects_the_real_configured_round_not_a_constant() {
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = rw(vec![], vec![]);
        let mut gate1 = fresh_gated(&mut store, &declared);
        let out1 = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&[BlockRound], &mut gate1, &sender_ctx(0xAA), &generous_heap(), &block_ctx(7))
            .expect("BlockRound should succeed");
        let mut gate2 = fresh_gated(&mut store, &declared);
        let out2 = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&[BlockRound], &mut gate2, &sender_ctx(0xAA), &generous_heap(), &block_ctx(999))
            .expect("BlockRound should succeed");
        assert_eq!(out1.return_value, 7);
        assert_eq!(out2.return_value, 999);
    }

    #[test]
    fn chain_id_reflects_the_real_configured_chain() {
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = rw(vec![], vec![]);
        let mut gate = fresh_gated(&mut store, &declared);
        let out = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&[ChainId], &mut gate, &sender_ctx(0xAA), &generous_heap(), &block_ctx(1))
            .expect("ChainId should succeed");
        assert_eq!(out.return_value, aevor_core::primitives::ChainId::MAINNET.0);
    }

    #[test]
    fn tx_value_pushes_the_real_amount_as_two_words_high_then_low() {
        let big_value = (7u128 << 64) | 42u128; // hi=7, lo=42 -- both nonzero, both distinguishable
        let ctx = crate::context::TransactionContext {
            sender: aevor_core::primitives::Address([0xAA; 32]),
            nonce: aevor_core::primitives::Nonce(0),
            gas_limit: aevor_core::primitives::GasAmount::from_u64(21_000),
            value: aevor_core::primitives::Amount(big_value),
            entropy_seed: [0u8; 32],
        };
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = rw(vec![], vec![]);
        let mut gate = fresh_gated(&mut store, &declared);
        // lo is on top without popping.
        let out = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&[TxValue], &mut gate, &ctx, &generous_heap(), &block_ctx(1))
            .expect("TxValue should succeed");
        assert_eq!(out.return_value, 42, "low word must be on top");
        let mut gate2 = fresh_gated(&mut store, &declared);
        let out2 = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&[TxValue, Pop], &mut gate2, &ctx, &generous_heap(), &block_ctx(1))
            .expect("TxValue + pop should succeed");
        assert_eq!(out2.return_value, 7, "high word must emerge after popping the low word");
    }

    #[test]
    fn gas_remaining_genuinely_decreases_as_real_gas_is_consumed() {
        // Not a placeholder/constant: two calls to GasRemaining, with real
        // gas-consuming work between them, must show real consumption.
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = rw(vec![], vec![]);
        let mut gate = fresh_gated(&mut store, &declared);
        let prog = vec![
            GasRemaining, // first reading
            Pop,
            Ld(1), Ld(2), Add, Pop, // real, gas-costing work
            GasRemaining, // second reading
        ];
        let out = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&prog, &mut gate, &sender_ctx(0xAA), &generous_heap(), &block_ctx(1))
            .expect("GasRemaining should succeed");
        assert!(out.return_value < 1_000_000, "gas remaining after real work must be less than the starting budget");
    }

    #[test]
    fn gas_remaining_works_via_plain_execute_since_it_needs_no_block_or_object_context() {
        let result = run(&[GasRemaining], 100_000).expect("GasRemaining should succeed via plain execute");
        assert!(result.return_value < 100_000, "must reflect real consumption of the GasRemaining instruction's own cost, not the full untouched budget");
    }

    #[test]
    fn entropy_pushes_the_real_seed_as_four_big_endian_words_not_a_constant() {
        let mut seed_bytes = [0u8; 32];
        seed_bytes[0..8].copy_from_slice(&[0x11; 8]);
        seed_bytes[8..16].copy_from_slice(&[0x22; 8]);
        seed_bytes[16..24].copy_from_slice(&[0x33; 8]);
        seed_bytes[24..32].copy_from_slice(&[0x44; 8]);
        let ctx = crate::context::TransactionContext {
            sender: aevor_core::primitives::Address([0xAA; 32]),
            nonce: aevor_core::primitives::Nonce(0),
            gas_limit: aevor_core::primitives::GasAmount::from_u64(21_000),
            value: aevor_core::primitives::Amount::ZERO,
            entropy_seed: seed_bytes,
        };
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = rw(vec![], vec![]);
        let mut gate = fresh_gated(&mut store, &declared);
        let out = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&[Entropy], &mut gate, &ctx, &generous_heap(), &block_ctx(1))
            .expect("Entropy should succeed");
        assert_eq!(out.return_value, 0x4444_4444_4444_4444, "w3 (pushed last) must be on top");

        let mut gate2 = fresh_gated(&mut store, &declared);
        let out2 = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&[Entropy, Pop, Pop, Pop], &mut gate2, &ctx, &generous_heap(), &block_ctx(1))
            .expect("Entropy + 3 pops should succeed");
        assert_eq!(out2.return_value, 0x1111_1111_1111_1111, "w0 (pushed first) must emerge after popping w3, w2, w1");
    }

    #[test]
    fn entropy_via_plain_execute_fails_closed() {
        let result = run(&[Entropy], 100_000);
        assert!(
            matches!(result, Err(VmError::ContractAbort { code: 10, .. })),
            "Entropy through plain execute() must fail closed, not silently push zeros"
        );
    }

    #[test]
    fn a_confidential_object_is_readable_inside_an_active_tee_context() {
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        store.put(&confidential_record(oid(30), 77)).unwrap();
        let declared = rw(vec![oid(30)], vec![]);
        let mut gate = fresh_gated(&mut store, &declared);
        let mut prog = vec![TeeEnter];
        prog.extend(oid_words(30));
        prog.push(ObjRead);
        let out = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&prog, &mut gate, &sender_ctx(0xAA), &generous_heap(), &block_ctx(100))
            .expect("reading a Confidential object inside an active TEE context must succeed");
        assert_eq!(out.return_value, 77);
    }

    #[test]
    fn alloc_under_capacity_succeeds() {
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = rw(vec![], vec![]);
        let mut gate = fresh_gated(&mut store, &declared);
        let heap = crate::memory::PrivateHeap::new(80); // 10 slots (80 / 8)
        let out = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&[Alloc, Alloc, Alloc], &mut gate, &sender_ctx(0xAA), &heap, &block_ctx(100))
            .expect("3 allocations under a 10-slot capacity must succeed");
        assert_eq!(out.return_value, 2, "3rd Alloc's handle is index 2");
    }

    // --- SECURITY / NEGATIVE ---

    #[test]
    fn alloc_beyond_capacity_is_refused_not_silently_capped() {
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = rw(vec![], vec![]);
        let mut gate = fresh_gated(&mut store, &declared);
        let heap = crate::memory::PrivateHeap::new(16); // 2 slots
        let result = Interpreter::new(GasAmount(1_000_000), 16).execute_with_objects(
            &[Alloc, Alloc, Alloc], // 3rd allocation exceeds the 2-slot capacity
            &mut gate,
            &sender_ctx(0xAA),
            &heap,
            &block_ctx(100),
        );
        assert!(
            matches!(
                result,
                Err(VmError::MemoryCapacityExceeded { requested: 3, capacity: 2 })
            ),
            "the 3rd allocation must be refused with the exact requested/capacity figures, got {result:?}"
        );
    }

    #[test]
    fn a_refused_allocation_does_not_partially_grow_memory() {
        // The refused allocation must leave state exactly as it was before
        // the attempt — no partial growth, no off-by-one leak.
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = rw(vec![], vec![]);
        let mut gate = fresh_gated(&mut store, &declared);
        let heap = crate::memory::PrivateHeap::new(8); // 1 slot
        let mut interp = Interpreter::new(GasAmount(1_000_000), 16);
        // First Alloc succeeds (fills the 1 slot); second must be refused.
        let mut prog = vec![Alloc];
        interp
            .execute_with_objects(&prog, &mut gate, &sender_ctx(0xAA), &heap, &block_ctx(100))
            .expect("first alloc fits exactly");
        prog.push(Alloc);
        let result = interp.execute_with_objects(&prog, &mut gate, &sender_ctx(0xAA), &heap, &block_ctx(100));
        assert!(matches!(result, Err(VmError::MemoryCapacityExceeded { .. })));
    }

    #[test]
    fn zero_capacity_refuses_every_allocation() {
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = rw(vec![], vec![]);
        let mut gate = fresh_gated(&mut store, &declared);
        let heap = crate::memory::PrivateHeap::new(0);
        let result = Interpreter::new(GasAmount(1_000_000), 16).execute_with_objects(
            &[Alloc],
            &mut gate,
            &sender_ctx(0xAA),
            &heap,
            &block_ctx(100),
        );
        assert!(matches!(
            result,
            Err(VmError::MemoryCapacityExceeded { requested: 1, capacity: 0 })
        ));
    }

    #[test]
    fn a_confidential_object_cannot_be_read_without_an_active_tee_context() {
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        store.put(&confidential_record(oid(31), 55)).unwrap();
        let declared = rw(vec![oid(31)], vec![]);
        let mut gate = fresh_gated(&mut store, &declared);
        let mut prog = oid_words(31).to_vec(); // NO TeeEnter
        prog.push(ObjRead);
        let result = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&prog, &mut gate, &sender_ctx(0xAA), &generous_heap(), &block_ctx(100));
        assert!(
            matches!(result, Err(VmError::PrivacyViolation { .. })),
            "a Confidential object must be refused outside an active TEE context, got {result:?}"
        );
    }

    #[test]
    fn exiting_the_tee_context_before_the_read_still_refuses_access() {
        // TeeEnter then TeeExit then ObjRead — the context must be ACTIVE at
        // the moment of access, not merely entered at some earlier point.
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        store.put(&confidential_record(oid(32), 1)).unwrap();
        let declared = rw(vec![oid(32)], vec![]);
        let mut gate = fresh_gated(&mut store, &declared);
        let mut prog = vec![TeeEnter, TeeExit];
        prog.extend(oid_words(32));
        prog.push(ObjRead);
        let result = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&prog, &mut gate, &sender_ctx(0xAA), &generous_heap(), &block_ctx(100));
        assert!(matches!(result, Err(VmError::PrivacyViolation { .. })));
    }

    #[test]
    fn a_confidential_object_cannot_be_rewritten_without_an_active_tee_context() {
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        store.put(&confidential_record(oid(33), 1)).unwrap();
        let declared = rw(vec![], vec![oid(33)]);
        let mut gate = fresh_gated(&mut store, &declared);
        let mut prog = vec![Ld(2)]; // NO TeeEnter
        prog.extend(oid_words(33));
        prog.push(ObjWrite);
        let result = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&prog, &mut gate, &sender_ctx(0xAA), &generous_heap(), &block_ctx(100));
        assert!(matches!(result, Err(VmError::PrivacyViolation { .. })));
        drop(gate);
        // Confirm the refused write never actually changed the stored value.
        let record = store.get(&oid(33)).unwrap().unwrap();
        assert_eq!(record.data, 1u64.to_be_bytes().to_vec(), "refused write must not have applied");
    }

    #[test]
    fn a_public_object_is_completely_unaffected_by_the_privacy_gate() {
        // The gate must not become a blanket TEE requirement for everything —
        // ordinary Public objects (the only kind ObjWrite can currently
        // create) must keep working exactly as m80 established.
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = rw(vec![], vec![oid(34)]);
        let mut gate = fresh_gated(&mut store, &declared);
        let mut prog = vec![Ld(9)]; // NO TeeEnter
        prog.extend(oid_words(34));
        prog.push(ObjWrite);
        let out = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&prog, &mut gate, &sender_ctx(0xAA), &generous_heap(), &block_ctx(100))
            .expect("a Public object must be writable without any TEE context");
        assert_eq!(out.return_value, 1);
    }

    #[test]
    fn rewriting_a_confidential_object_inside_tee_preserves_its_privacy_level() {
        // A re-write must not silently downgrade privacy any more than it
        // silently reassigns ownership (m81's property, same principle).
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        store.put(&confidential_record(oid(35), 1)).unwrap();
        let declared = rw(vec![], vec![oid(35)]);
        let mut gate = fresh_gated(&mut store, &declared);
        let mut prog = vec![TeeEnter, Ld(2)];
        prog.extend(oid_words(35));
        prog.push(ObjWrite);
        Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&prog, &mut gate, &sender_ctx(0xAA), &generous_heap(), &block_ctx(100))
            .expect("write inside TEE context must succeed");
        drop(gate);
        let record = store.get(&oid(35)).unwrap().unwrap();
        assert_eq!(
            record.metadata.privacy_level,
            aevor_core::privacy::PrivacyLevel::Confidential,
            "privacy level must be preserved across a re-write, not silently downgraded to Public"
        );
    }

    #[test]
    fn a_new_objects_owner_is_the_real_sender_not_a_placeholder() {
        // The actual property §6.4c7 exists to prove — a prior version used
        // Address([0u8; 32]) unconditionally; this must now be the real
        // sender from tx_context, and different senders must produce
        // different owners (not a single hardcoded value that happens to
        // not be zero).
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = rw(vec![], vec![oid(20)]);
        let mut gate = fresh_gated(&mut store, &declared);
        let mut prog = vec![Ld(1)];
        prog.extend(oid_words(20));
        prog.push(ObjWrite);
        Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&prog, &mut gate, &sender_ctx(0xCC), &generous_heap(), &block_ctx(100))
            .expect("write should succeed");
        drop(gate);
        let owner = store.get(&oid(20)).unwrap().unwrap().metadata.owner;
        assert_eq!(
            owner,
            aevor_core::primitives::Address([0xCC; 32]),
            "a new object's owner must be the real transaction sender"
        );
        assert_ne!(
            owner,
            aevor_core::primitives::Address([0u8; 32]),
            "must not be the old zero placeholder"
        );
    }

    #[test]
    fn a_new_object_can_be_written_then_read_back() {
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = rw(vec![], vec![oid(7)]);
        let mut gate = fresh_gated(&mut store, &declared);

        // Write 42 to object 7: value, then 4 id words, then ObjWrite.
        let mut prog = vec![Ld(42)];
        prog.extend(oid_words(7));
        prog.push(ObjWrite);
        let out = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&prog, &mut gate, &sender_ctx(0xAA), &generous_heap(), &block_ctx(100))
            .expect("write should succeed");
        assert_eq!(out.return_value, 1, "ObjWrite pushes 1 on success");

        // Now read it back (needs read declared too — re-declare read+write).
        let declared2 = rw(vec![oid(7)], vec![]);
        let mut gate2 = fresh_gated(&mut store, &declared2);
        let mut read_prog = oid_words(7).to_vec();
        read_prog.push(ObjRead);
        let out2 = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&read_prog, &mut gate2, &sender_ctx(0xAA), &generous_heap(), &block_ctx(100))
            .expect("read should succeed");
        assert_eq!(out2.return_value, 42, "the value written must be the value read back");
    }

    #[test]
    fn reading_a_nonexistent_object_returns_zero_not_an_error() {
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = rw(vec![oid(9)], vec![]);
        let mut gate = fresh_gated(&mut store, &declared);
        let mut prog = oid_words(9).to_vec();
        prog.push(ObjRead);
        let out = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&prog, &mut gate, &sender_ctx(0xAA), &generous_heap(), &block_ctx(100))
            .expect("reading a never-written declared object is not an error");
        assert_eq!(out.return_value, 0);
    }

    #[test]
    fn writing_to_an_existing_object_preserves_its_owner() {
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = rw(vec![], vec![oid(3)]);

        let mut gate1 = fresh_gated(&mut store, &declared);
        let mut prog1 = vec![Ld(10)];
        prog1.extend(oid_words(3));
        prog1.push(ObjWrite);
        Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&prog1, &mut gate1, &sender_ctx(0xAA), &generous_heap(), &block_ctx(100))
            .unwrap();
        drop(gate1);
        let first_owner = store.get(&oid(3)).unwrap().unwrap().metadata.owner;

        // Second write to the SAME object — owner must be preserved, not reset.
        // Written by a DIFFERENT real sender (0xBB) — proves a re-writer does
        // not silently become the owner, now that ownership is real rather
        // than a shared placeholder.
        let mut gate2 = fresh_gated(&mut store, &declared);
        let mut prog2 = vec![Ld(20)];
        prog2.extend(oid_words(3));
        prog2.push(ObjWrite);
        Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&prog2, &mut gate2, &sender_ctx(0xBB), &generous_heap(), &block_ctx(100))
            .unwrap();
        drop(gate2);
        let record = store.get(&oid(3)).unwrap().unwrap();
        assert_eq!(record.metadata.owner, first_owner, "owner must be preserved across a re-write");
        assert_eq!(record.metadata.version, 1, "version must advance on the second write");
    }

    // --- SECURITY / NEGATIVE ---

    #[test]
    fn obj_read_via_plain_execute_fails_closed() {
        // The plain execute() has no object store at all — it must refuse
        // ObjRead/ObjWrite outright, never silently no-op or panic.
        let mut prog = oid_words(1).to_vec();
        prog.push(ObjRead);
        let result = run(&prog, 100_000);
        assert!(
            matches!(result, Err(VmError::ContractAbort { code: 5, .. })),
            "ObjRead through plain execute() must fail closed with a clear error"
        );
    }

    #[test]
    fn obj_write_via_plain_execute_fails_closed() {
        let mut prog = vec![Ld(1)];
        prog.extend(oid_words(2));
        prog.push(ObjWrite);
        let result = run(&prog, 100_000);
        assert!(matches!(result, Err(VmError::ContractAbort { code: 5, .. })));
    }

    #[test]
    fn an_undeclared_object_read_propagates_as_a_real_error_not_zero() {
        // This must NOT be confused with "object doesn't exist" (which
        // legitimately returns 0) — an undeclared access is refused outright.
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = rw(vec![], vec![]); // declares nothing
        let mut gate = fresh_gated(&mut store, &declared);
        let mut prog = oid_words(4).to_vec();
        prog.push(ObjRead);
        let result = Interpreter::new(GasAmount(1_000_000), 16).execute_with_objects(&prog, &mut gate, &sender_ctx(0xAA), &generous_heap(), &block_ctx(100));
        assert!(
            matches!(result, Err(VmError::UndeclaredObjectAccess { access: "read", .. })),
            "an undeclared read must surface as UndeclaredObjectAccess, distinct from a legitimate zero"
        );
    }

    #[test]
    fn an_undeclared_object_write_never_reaches_storage() {
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = rw(vec![], vec![]); // declares nothing
        let mut gate = fresh_gated(&mut store, &declared);
        let mut prog = vec![Ld(99)];
        prog.extend(oid_words(5));
        prog.push(ObjWrite);
        let result = Interpreter::new(GasAmount(1_000_000), 16).execute_with_objects(&prog, &mut gate, &sender_ctx(0xAA), &generous_heap(), &block_ctx(100));
        // ObjWrite internally reads first (to preserve owner/version on an
        // existing object — see execute_with_objects's doc comment), so with
        // NOTHING declared the read-gate fires before the write-gate is ever
        // reached. Both are UndeclaredObjectAccess; which specific `access`
        // reason surfaces is an implementation detail of gate ordering, not
        // the property under test — what matters is that it's refused AND
        // storage is never touched.
        assert!(matches!(result, Err(VmError::UndeclaredObjectAccess { .. })));
        drop(gate);
        assert!(!store.exists(&oid(5)).unwrap(), "a refused write must never reach the backend");
    }

    #[test]
    fn a_read_only_declared_object_cannot_be_written_through_the_interpreter() {
        // Re-proves GatedObjectStore's core property end-to-end through real
        // bytecode, not just the gate's own unit tests.
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = rw(vec![oid(6)], vec![]); // READ only
        let mut gate = fresh_gated(&mut store, &declared);
        let mut prog = vec![Ld(1)];
        prog.extend(oid_words(6));
        prog.push(ObjWrite);
        let result = Interpreter::new(GasAmount(1_000_000), 16).execute_with_objects(&prog, &mut gate, &sender_ctx(0xAA), &generous_heap(), &block_ctx(100));
        assert!(matches!(result, Err(VmError::UndeclaredObjectAccess { access: "write", .. })));
    }

    #[test]
    fn obj_write_charges_more_gas_than_obj_read() {
        // Storage writes are real, costlier operations — the gas schedule
        // must reflect that, not treat all object access as uniform.
        assert!(ObjWrite.base_gas() > ObjRead.base_gas());
        assert!(ObjRead.base_gas() > Add.base_gas());
    }

    #[test]
    fn bytecode_roundtrip_preserves_obj_instructions() {
        // The codec must correctly encode/decode the new opcodes — a real
        // regression risk given TEE opcodes were renumbered to make room.
        let mut prog = oid_words(1).to_vec();
        prog.push(ObjRead);
        prog.push(Ld(1));
        prog.extend(oid_words(2));
        prog.push(ObjWrite);
        prog.push(CurrentHeight); // renumbered a second time
        prog.extend([TeeEnter, TeeAttest, TeeExit]); // renumbered opcodes too
        let bytes = crate::bytecode::BytecodeCodec::encode(&prog);
        let decoded = crate::bytecode::BytecodeCodec::decode(&bytes).unwrap();
        assert_eq!(decoded, prog, "roundtrip must be exact after the opcode renumbering");
    }

    // ===== Subject 6 / WU-23: CallContract — a genuine cross-contract call,
    // not just a same-program depth counter. =====

    fn addr_words(n: u8) -> [Instruction; 4] {
        // Same encoding oid_words uses — Address and ObjectId are both
        // structurally [u8; 32], and CallContract pops its target the exact
        // same big-endian, most-significant-word-first way ObjRead/ObjWrite
        // already do.
        oid_words(n)
    }

    fn deploy_bytecode(store: &mut ObjectStore, address: aevor_core::primitives::Address, program: &[Instruction]) {
        let code_id = crate::cross_contract::contract_code_object_id(&address);
        let data = crate::bytecode::BytecodeCodec::encode(program);
        store.put(&aevor_storage::objects::ObjectRecord {
            metadata: aevor_storage::objects::ObjectMetadata {
                id: code_id,
                owner: address,
                privacy_level: aevor_core::privacy::PrivacyLevel::Public,
                version: 0,
                content_hash: aevor_core::primitives::Hash256(*blake3::hash(&data).as_bytes()),
                size_bytes: data.len(),
            },
            data,
        }).unwrap();
    }

    #[test]
    fn a_deployed_contract_is_genuinely_called_and_its_own_bytecode_runs() {
        let callee = aevor_core::primitives::Address([7u8; 32]);
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        // Callee: push 42, return it — genuinely different from anything
        // the caller itself pushes, so a passing test proves the callee's
        // OWN bytecode actually ran, not just that CallContract no-opped.
        deploy_bytecode(&mut store, callee, &[Ld(42)]);

        let declared = rw(vec![], vec![]); // reads only needs .reads OR .writes; use reads below
        let declared = ReadWriteSet { transaction: declared.transaction, reads: vec![crate::cross_contract::contract_code_object_id(&callee)], writes: vec![] };
        let mut gate = fresh_gated(&mut store, &declared);
        let mut depth_guard = crate::cross_contract::CallDepthGuard::new(8);
        let mut next_call_index = 0u64;
        let cross_call = crate::cross_contract::CrossCallState {
            current_contract: None,
            depth_guard: &mut depth_guard,
            parent: aevor_core::primitives::Hash256([1u8; 32]),
            next_call_index: &mut next_call_index,
            tracer: None,
        };
        let mut program = addr_words(7).to_vec();
        program.push(CallContract);
        let mut interp = Interpreter::new(aevor_core::primitives::GasAmount::from_u64(1_000_000), 64);
        let out = interp
            .execute_with_objects_and_tracing(&program, &mut gate, &sender_ctx(1), &generous_heap(), &block_ctx(1), Some(cross_call))
            .unwrap();
        assert_eq!(out.return_value, 42, "the callee's own bytecode must have genuinely run and pushed its own value");
    }

    #[test]
    fn calling_an_undeclared_contract_is_rejected_not_silently_skipped() {
        let callee = aevor_core::primitives::Address([8u8; 32]);
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        deploy_bytecode(&mut store, callee, &[Ld(99)]);

        // Deliberately does NOT declare the callee's code object.
        let declared = rw(vec![], vec![]);
        let mut gate = fresh_gated(&mut store, &declared);
        let mut depth_guard = crate::cross_contract::CallDepthGuard::new(8);
        let mut next_call_index = 0u64;
        let cross_call = crate::cross_contract::CrossCallState {
            current_contract: None,
            depth_guard: &mut depth_guard,
            parent: aevor_core::primitives::Hash256([1u8; 32]),
            next_call_index: &mut next_call_index,
            tracer: None,
        };
        let mut program = addr_words(8).to_vec();
        program.push(CallContract);
        let mut interp = Interpreter::new(aevor_core::primitives::GasAmount::from_u64(1_000_000), 64);
        let err = interp
            .execute_with_objects_and_tracing(&program, &mut gate, &sender_ctx(1), &generous_heap(), &block_ctx(1), Some(cross_call))
            .unwrap_err();
        assert!(matches!(err, VmError::UndeclaredObjectAccess { .. }), "an undeclared callee must fail exactly like an undeclared ObjRead, not silently skip the call: {err:?}");
    }

    #[test]
    fn calling_a_nonexistent_contract_is_a_real_named_error() {
        let never_deployed = aevor_core::primitives::Address([9u8; 32]);
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = ReadWriteSet { transaction: aevor_core::primitives::Hash256([0xAB; 32]), reads: vec![crate::cross_contract::contract_code_object_id(&never_deployed)], writes: vec![] };
        let mut gate = fresh_gated(&mut store, &declared);
        let mut depth_guard = crate::cross_contract::CallDepthGuard::new(8);
        let mut next_call_index = 0u64;
        let cross_call = crate::cross_contract::CrossCallState {
            current_contract: None,
            depth_guard: &mut depth_guard,
            parent: aevor_core::primitives::Hash256([1u8; 32]),
            next_call_index: &mut next_call_index,
            tracer: None,
        };
        let mut program = addr_words(9).to_vec();
        program.push(CallContract);
        let mut interp = Interpreter::new(aevor_core::primitives::GasAmount::from_u64(1_000_000), 64);
        let err = interp
            .execute_with_objects_and_tracing(&program, &mut gate, &sender_ctx(1), &generous_heap(), &block_ctx(1), Some(cross_call))
            .unwrap_err();
        assert!(matches!(err, VmError::ModuleNotFound { .. }), "calling an address with no deployed code must be a real, named error: {err:?}");
    }

    #[test]
    fn cross_contract_call_depth_respects_its_own_limit_independent_of_call_ret() {
        // A -> B -> C, each just calling the next; depth guard max = 2 must
        // reject the third (C).
        let a = aevor_core::primitives::Address([10u8; 32]);
        let b = aevor_core::primitives::Address([11u8; 32]);
        let c = aevor_core::primitives::Address([12u8; 32]);
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let mut prog_b = addr_words(12).to_vec(); // B calls C
        prog_b.push(CallContract);
        deploy_bytecode(&mut store, b, &prog_b);
        deploy_bytecode(&mut store, c, &[Ld(1)]); // C would just return 1 if ever reached

        let all_ids: Vec<_> = [a, b, c].iter().map(crate::cross_contract::contract_code_object_id).collect();
        let declared = ReadWriteSet { transaction: aevor_core::primitives::Hash256([0xAB; 32]), reads: all_ids, writes: vec![] };
        let mut gate = fresh_gated(&mut store, &declared);
        let mut depth_guard = crate::cross_contract::CallDepthGuard::new(1); // only 1 cross-contract hop allowed
        let mut next_call_index = 0u64;
        let cross_call = crate::cross_contract::CrossCallState {
            current_contract: None,
            depth_guard: &mut depth_guard,
            parent: aevor_core::primitives::Hash256([1u8; 32]),
            next_call_index: &mut next_call_index,
            tracer: None,
        };
        let mut program = addr_words(11).to_vec(); // top level calls B
        program.push(CallContract);
        let mut interp = Interpreter::new(aevor_core::primitives::GasAmount::from_u64(1_000_000), 64);
        let err = interp
            .execute_with_objects_and_tracing(&program, &mut gate, &sender_ctx(1), &generous_heap(), &block_ctx(1), Some(cross_call))
            .unwrap_err();
        assert!(matches!(err, VmError::StackOverflow { .. }), "B calling C must be rejected once the cross-contract depth guard's own limit (1) is exceeded: {err:?}");
    }

    #[test]
    fn a_real_cross_contract_call_is_recorded_in_the_execution_dag_and_replay_matches() {
        let callee = aevor_core::primitives::Address([13u8; 32]);
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        deploy_bytecode(&mut store, callee, &[Ld(5)]);
        let declared = ReadWriteSet { transaction: aevor_core::primitives::Hash256([0xAB; 32]), reads: vec![crate::cross_contract::contract_code_object_id(&callee)], writes: vec![] };

        let run_once = || {
            let mut store2 = ObjectStore::new(Box::new(MemoryBackend::default()));
            deploy_bytecode(&mut store2, callee, &[Ld(5)]);
            let mut gate = fresh_gated(&mut store2, &declared);
            let mut depth_guard = crate::cross_contract::CallDepthGuard::new(8);
            let mut next_call_index = 0u64;
            let mut tracer = crate::cross_contract::CrossContractTracer::new();
            let tx_hash = aevor_core::primitives::Hash256([0x42u8; 32]);
            tracer.begin_transaction(tx_hash);
            let cross_call = crate::cross_contract::CrossCallState {
                current_contract: None,
                depth_guard: &mut depth_guard,
                parent: tx_hash,
                next_call_index: &mut next_call_index,
                tracer: Some(&mut tracer),
            };
            let mut program = addr_words(13).to_vec();
            program.push(CallContract);
            let mut interp = Interpreter::new(aevor_core::primitives::GasAmount::from_u64(1_000_000), 64);
            interp.execute_with_objects_and_tracing(&program, &mut gate, &sender_ctx(1), &generous_heap(), &block_ctx(1), Some(cross_call)).unwrap();
            tracer.commitment()
        };

        let commitment_a = run_once();
        let commitment_b = run_once();
        assert_eq!(commitment_a, commitment_b, "the same real call, run independently twice (producer + verifier), must produce the identical commitment");
        assert_ne!(commitment_a, crate::cross_contract::CrossContractTracer::new().commitment(), "a genuine call must produce a commitment different from a tracer that recorded nothing");
    }

    #[test]
    fn a_transaction_that_never_calls_another_contract_produces_the_well_defined_empty_commitment() {
        let mut tracer = crate::cross_contract::CrossContractTracer::new();
        tracer.begin_transaction(aevor_core::primitives::Hash256([0x42u8; 32]));
        // No CallContract in this program at all -- begin_transaction alone
        // must not commit anything (lazy registration, §17.127 Finding 2).
        let out = run(&[Ld(1), Ld(2), Add], 1000).unwrap();
        assert_eq!(out.return_value, 3);
        assert_eq!(tracer.commitment(), crate::cross_contract::CrossContractTracer::new().commitment(), "a transaction that never calls another contract must contribute nothing whatsoever to the flow commitment, matching CrossContractTracer's own documented lazy-registration guarantee");
    }
}
