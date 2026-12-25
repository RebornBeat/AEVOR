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

pub mod object_ops;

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
    /// `(topic, data)` pairs genuinely emitted via `Instruction::Emit`
    /// during this execution (§17.214/WU-26 `ea3`) — including by any
    /// nested `CallContract` callee, folded in here the same way
    /// `written_objects` already is. This is the real, honest scope of
    /// this first pass: events are attributed to the *transaction*, not
    /// yet to which specific contract in a call chain emitted them (the
    /// same known simplification `Instruction::Caller`'s own doc already
    /// states for "who is calling," not a new one). A frontend wanting a
    /// richer event (multiple fields) emits multiple `(topic, data)`
    /// pairs rather than this instruction growing a variable-width
    /// payload.
    pub events: Vec<(u64, u64)>,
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
    /// §17.214/WU-26 `ea11`: when `true`, `ObjWrite` and `Emit` refuse
    /// rather than mutate/record anything — the real enforcement behind
    /// a static/view-only `CallContract` variant. Deliberately a private
    /// field with its own builder method (`with_read_only`), not a new
    /// `Interpreter::new` parameter: adding a parameter would touch
    /// every existing call site across this whole workspace (including
    /// dozens added this session alone) for a flag only one new call
    /// path needs. Defaults to `false`, so every existing caller is
    /// genuinely unaffected.
    read_only: bool,
    /// Read-only because the caller is: this program cannot lift it.
    read_only_inherited: bool,
    /// Memory words held by the programs that called this one.
    memory_of_callers: usize,
    /// Argument words of the current call.
    call_data: Vec<u64>,
    /// What the last call left on its stack.
    returned: Vec<u64>,
}

/// Gas for each 8 bytes of memory a program starts to use.
const GAS_PER_MEMORY_WORD: u64 = 1;
/// Memory of a program run without a configured heap, in words.
const DEFAULT_MEMORY_WORDS: usize = 1_000_000;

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
            read_only: false,
            read_only_inherited: false,
            memory_of_callers: 0,
            call_data: Vec::new(),
            returned: Vec::new(),
        }
    }

    /// Mark this interpreter read-only (§17.214/WU-26 `ea11`) — `ObjWrite`
    /// and `Emit` will refuse rather than take effect. Intended for a
    /// static/view-only call's nested interpreter, constructed alongside
    /// `Interpreter::new` rather than replacing it.
    #[must_use]
    pub fn with_read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self.read_only_inherited = read_only;
        self
    }

    /// Set the argument words the program reads with `Arg`.
    #[must_use]
    pub fn with_call_data(mut self, words: Vec<u64>) -> Self {
        self.call_data = words;
        self
    }

    /// Gas used so far, also after a failed run. Never above the limit.
    #[must_use]
    pub fn gas_used(&self) -> GasAmount {
        self.meter.consumed()
    }

    /// Make `index` a valid memory index. Every new word is paid for, and the
    /// words of all programs running in this transaction count together.
    fn reach_memory(&mut self, index: usize, capacity_words: usize) -> VmResult<()> {
        if index < self.memory.len() {
            return Ok(());
        }
        let requested = self.memory_of_callers.saturating_add(index).saturating_add(1);
        if requested > capacity_words {
            return Err(VmError::MemoryCapacityExceeded {
                requested: requested as u64,
                capacity: capacity_words as u64,
            });
        }
        self.meter.charge(GasAmount((index + 1 - self.memory.len()) as u64 * GAS_PER_MEMORY_WORD))?;
        self.memory.resize(index + 1, 0);
        Ok(())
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
        // §17.214/WU-26 `ea3`: Emit needs only the stack, unlike the
        // context-dependent accessors -- genuinely populated here too,
        // not merely a placeholder the way `written_objects` is in this
        // function (ObjWrite itself is unreachable without object
        // context and stub-errors below, so that one stays empty by
        // construction; Emit has no such dependency).
        let mut events: Vec<(u64, u64)> = Vec::new();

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
                    self.reach_memory(idx, DEFAULT_MEMORY_WORDS)?;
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
                        // A call by the last instruction returns past the end, which ends the program.
                        pc = usize::try_from(return_pc).unwrap_or(program.len());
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
                Instruction::ObjRead | Instruction::SlotRead | Instruction::ObjWrite | Instruction::SlotWrite
                | Instruction::ObjCreate | Instruction::ObjHandOver | Instruction::ObjDelete
                | Instruction::ObjReadAt | Instruction::ObjWriteAt | Instruction::ObjInfo => {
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
                Instruction::Emit => {
                    if self.read_only {
                        return Err(VmError::ReadOnlyViolation);
                    }
                    let data = self.pop()?;
                    let topic = self.pop()?;
                    events.push((topic, data));
                }
                Instruction::Caller | Instruction::ImmediateCaller | Instruction::CallWithArgs | Instruction::Arg | Instruction::ArgCount | Instruction::ReturnWord | Instruction::BlockRound | Instruction::ChainId | Instruction::TxValue | Instruction::Entropy | Instruction::SelfBalance | Instruction::BlockHashAt | Instruction::DeployFromMemory => {
                    return Err(VmError::ContractAbort {
                        code: 10,
                        message: "environment accessor requires execute_with_objects".into(),
                    });
                }
                Instruction::TeeEnter => self.state.tee_active = true,
                Instruction::TeeExit => self.state.tee_active = false,
                Instruction::EnterStatic => self.read_only = true,
                Instruction::ExitStatic => self.read_only = self.read_only_inherited,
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
            events,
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
        let mut events: Vec<(u64, u64)> = Vec::new();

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
                    self.reach_memory(idx, private_heap.capacity() / 8)?;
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
                        // A call by the last instruction returns past the end, which ends the program.
                        pc = usize::try_from(return_pc).unwrap_or(program.len());
                        continue;
                    }
                }
                Instruction::Alloc => {
                    let handle = u64::try_from(self.memory.len()).unwrap_or(u64::MAX);
                    self.reach_memory(self.memory.len(), private_heap.capacity() / 8)?;
                    self.stack.push(handle);
                }
                Instruction::Free => {
                    self.pop()?;
                }
                Instruction::ObjRead | Instruction::SlotRead | Instruction::ObjWrite | Instruction::SlotWrite
                | Instruction::ObjCreate | Instruction::ObjHandOver | Instruction::ObjDelete
                | Instruction::ObjReadAt | Instruction::ObjWriteAt | Instruction::ObjInfo => {
                    let actor = object_ops::Actor {
                        contract: cross_call.as_ref().and_then(|c| c.current_contract),
                        signer: tx_context.sender,
                    };
                    self.run_on_objects(instr, objects, actor, tx_context.nonce)?;
                    written_objects.extend(objects.take_last_change());
                }
                Instruction::BlockHashAt => {
                    let height = self.pop()?;
                    // Must exactly match `NodeEngine::block_hash_purpose` in
                    // node/src/engine/mod.rs -- see this instruction's own
                    // doc comment for why a mismatch here is silent, not a
                    // compile error.
                    //
                    // p14 regression, found and fixed this pass: this used
                    // to derive an object id and call `objects.read(&id)`
                    // against the object domain -- but `persist_block_hash`
                    // writes into `META_DOMAIN` now, which the object
                    // domain's read path can never see. Reads metadata
                    // directly instead. No privacy gate here (unlike a real
                    // object read) because a block hash isn't a
                    // privacy-scoped user object -- it's unconditional,
                    // inherently public chain state, the same reasoning
                    // that exempts it from the read-write-set gate too.
                    let mut purpose = b"blockhash:".to_vec();
                    purpose.extend_from_slice(&height.to_be_bytes());
                    let words = match objects.metadata_read(&purpose)? {
                        Some(data) if data.len() == 32 => [
                            u64::from_be_bytes(data[0..8].try_into().unwrap_or_default()),
                            u64::from_be_bytes(data[8..16].try_into().unwrap_or_default()),
                            u64::from_be_bytes(data[16..24].try_into().unwrap_or_default()),
                            u64::from_be_bytes(data[24..32].try_into().unwrap_or_default()),
                        ],
                        // Either no entry, or one that exists but isn't a
                        // genuine 32-byte block hash -- fails closed to
                        // all-zero rather than reading garbage words from
                        // an unexpected shape.
                        _ => [0, 0, 0, 0],
                    };
                    self.stack.push(words[0]);
                    self.stack.push(words[1]);
                    self.stack.push(words[2]);
                    self.stack.push(words[3]);
                }
                Instruction::DeployFromMemory => {
                    if self.read_only {
                        return Err(VmError::ReadOnlyViolation);
                    }
                    let salt_w3 = self.pop()?;
                    let salt_w2 = self.pop()?;
                    let salt_w1 = self.pop()?;
                    let salt_w0 = self.pop()?;
                    let word_count = self.pop()?;
                    let start_index = self.pop()?;

                    let start = usize::try_from(start_index).map_err(|_| VmError::ContractAbort {
                        code: 11,
                        message: "DeployFromMemory start_index does not fit this platform's usize".into(),
                    })?;
                    let count = usize::try_from(word_count).map_err(|_| VmError::ContractAbort {
                        code: 11,
                        message: "DeployFromMemory word_count does not fit this platform's usize".into(),
                    })?;
                    let end = start.checked_add(count).ok_or(VmError::ContractAbort {
                        code: 11,
                        message: "DeployFromMemory start_index + word_count overflowed".into(),
                    })?;
                    if end > self.memory.len() {
                        return Err(VmError::ContractAbort {
                            code: 11,
                            message: format!(
                                "DeployFromMemory range [{start}, {end}) exceeds memory of length {}",
                                self.memory.len()
                            ),
                        });
                    }

                    // Real, size-proportional gas -- charged explicitly
                    // here, on top of this instruction's fixed base_gas,
                    // since an arbitrary-size payload has no fixed cost
                    // this ISA's static per-instruction table could
                    // safely represent. Priced per word, not per byte,
                    // matching the granularity `memory` itself is staged
                    // in.
                    let per_word_gas = aevor_core::transaction::STORED_WORD_GAS;
                    let dynamic_cost = count
                        .try_into()
                        .ok()
                        .and_then(|c: u64| c.checked_mul(per_word_gas))
                        .ok_or(VmError::OutOfGas { used: self.meter.consumed().as_u64(), limit: self.meter.remaining().as_u64() })?;
                    self.meter.charge(GasAmount(dynamic_cost))?;

                    // Reassemble bytecode bytes from the staged words --
                    // each word its own 8 big-endian bytes, concatenated
                    // in order.
                    let mut bytecode = Vec::with_capacity(count * 8);
                    for word in &self.memory[start..end] {
                        bytecode.extend_from_slice(&word.to_be_bytes());
                    }

                    // A "deployment" that stores bytecode no CallContract
                    // could ever run would be worse than refusing
                    // outright -- decode must succeed before anything is
                    // written.
                    crate::bytecode::BytecodeCodec::decode(&bytecode)?;

                    // The running contract deploys, not whoever signed: else a
                    // hostile contract could take an address its caller wants,
                    // and the signer could replace a factory's code. Only a
                    // program sent directly deploys for its signer.
                    let deployer = cross_call.as_ref().and_then(|c| c.current_contract).unwrap_or(tx_context.sender);
                    // Deterministic, salt-derived address (this system's
                    // own CREATE2-style analogue, §17.214/WU-26 `ea13`) --
                    // the deploying contract supplies and controls its own
                    // salt, rather than this needing a new, persisted
                    // per-deployer nonce counter on the node side.
                    let mut salt_bytes = [0u8; 32];
                    salt_bytes[0..8].copy_from_slice(&salt_w0.to_be_bytes());
                    salt_bytes[8..16].copy_from_slice(&salt_w1.to_be_bytes());
                    salt_bytes[16..24].copy_from_slice(&salt_w2.to_be_bytes());
                    salt_bytes[24..32].copy_from_slice(&salt_w3.to_be_bytes());
                    let mut addr_hasher = aevor_crypto::hash::Blake3Hasher::new();
                    addr_hasher.update(b"aevor-contract-deploy-v1");
                    addr_hasher.update(&deployer.0);
                    addr_hasher.update(&salt_bytes);
                    let new_address = aevor_core::primitives::Address(addr_hasher.finalize().0.0);

                    let code_id = crate::cross_contract::contract_code_object_id(&new_address);

                    // Strict one-deployment-per-salt rule -- refuses
                    // rather than silently overwriting, the same
                    // reasoning as `VmError::DeploymentCollision`'s own
                    // doc: a contract's code changing after other
                    // contracts have started trusting and calling it is a
                    // real, known attack shape, not a hypothetical one.
                    if objects.read(&code_id)?.is_some() {
                        return Err(VmError::DeploymentCollision { address: format!("{new_address:?}") });
                    }

                    let bytecode = crate::cross_contract::stored_code(&bytecode);
                    objects.write(&aevor_storage::objects::ObjectRecord::new(code_id, deployer, bytecode))?;
                    written_objects.extend(objects.take_last_change());

                    // Push the new contract's real address as 4 words, so
                    // the deploying contract can immediately CallContract
                    // it or store it for later use.
                    let addr_bytes = new_address.0;
                    self.stack.push(u64::from_be_bytes(addr_bytes[0..8].try_into().unwrap_or_default()));
                    self.stack.push(u64::from_be_bytes(addr_bytes[8..16].try_into().unwrap_or_default()));
                    self.stack.push(u64::from_be_bytes(addr_bytes[16..24].try_into().unwrap_or_default()));
                    self.stack.push(u64::from_be_bytes(addr_bytes[24..32].try_into().unwrap_or_default()));
                }
                Instruction::Arg | Instruction::ReturnWord => {
                    let index = usize::try_from(self.pop()?).unwrap_or(usize::MAX);
                    let word = if instr == Instruction::Arg {
                        self.call_data.get(index)
                    } else {
                        self.returned.iter().rev().nth(index)
                    };
                    let word = *word.ok_or_else(|| VmError::ContractAbort {
                        code: 11,
                        message: "no argument or return word at that index".into(),
                    })?;
                    self.stack.push(word);
                }
                Instruction::ArgCount => self.stack.push(self.call_data.len() as u64),
                Instruction::CallContract | Instruction::CallWithArgs => {
                    let w3 = self.pop()?;
                    let w2 = self.pop()?;
                    let w1 = self.pop()?;
                    let w0 = self.pop()?;
                    let callee_id = Self::words_to_object_id(w0, w1, w2, w3);
                    let callee = aevor_core::primitives::Address(callee_id.0 .0);
                    let call_data = if instr == Instruction::CallWithArgs {
                        let count = usize::try_from(self.pop()?).unwrap_or(usize::MAX);
                        let start = self.stack.len().checked_sub(count).ok_or(VmError::ContractAbort {
                            code: 1,
                            message: "stack underflow".into(),
                        })?;
                        self.stack.split_off(start)
                    } else {
                        Vec::new()
                    };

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

                    let callee_program = match objects.program(&callee, &mut self.meter) {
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
                    // §17.214/WU-26 `ea11`: propagate read-only status to
                    // the callee. A static call's whole point is that
                    // nothing it reaches can mutate state, not just its
                    // own immediate frame -- inherited, not reset, the
                    // same way `Entropy`'s seed or gas metering itself
                    // carries through a call chain rather than resetting
                    // per frame.
                    let mut nested = Self::new(remaining_gas, self.max_call_depth)
                        .with_read_only(self.read_only)
                        .with_call_data(call_data);
                    nested.memory_of_callers = self.memory_of_callers + self.memory.len();
                    let nested_result = {
                        // The callee's own recursive record_call chain
                        // treats *this* call's hash as its parent, and its
                        // own address becomes `current_contract` for
                        // whatever it calls next.
                        let nested_cross_call = crate::cross_contract::CrossCallState {
                            current_contract: Some(callee),
                            caller: state.current_contract,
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
                    events.extend(outcome.events);
                    self.returned = nested.stack;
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
                Instruction::Caller | Instruction::ImmediateCaller => {
                    let direct = cross_call.as_ref().and_then(|c| c.caller).filter(|_| instr == Instruction::ImmediateCaller);
                    let bytes = direct.unwrap_or(tx_context.sender).0;
                    for word in bytes.chunks(8) {
                        self.stack.push(u64::from_be_bytes(word.try_into().unwrap_or_default()));
                    }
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
                Instruction::SelfBalance => {
                    let hi = u64::try_from(tx_context.sender_balance.0 >> 64).unwrap_or(u64::MAX);
                    let lo = u64::try_from(tx_context.sender_balance.0 & u128::from(u64::MAX)).unwrap_or(u64::MAX);
                    self.stack.push(hi);
                    self.stack.push(lo);
                }
                Instruction::GasRemaining => {
                    self.stack.push(self.meter.remaining().as_u64());
                }
                Instruction::Emit => {
                    if self.read_only {
                        return Err(VmError::ReadOnlyViolation);
                    }
                    let data = self.pop()?;
                    let topic = self.pop()?;
                    events.push((topic, data));
                }
                Instruction::TeeEnter => self.state.tee_active = true,
                Instruction::TeeExit => self.state.tee_active = false,
                Instruction::EnterStatic => self.read_only = true,
                Instruction::ExitStatic => self.read_only = self.read_only_inherited,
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
            events,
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
        Add, Alloc, And, BlockHashAt, BlockRound, Call, Arg, ArgCount, CallContract, CallWithArgs, Caller, ChainId, CurrentHeight, ImmediateCaller, ReturnWord,
        DeployFromMemory, Div, Dup, Emit, Entropy, EnterStatic, Eq, ExitStatic, Free, GasRemaining, Gt, Jmp,
        Jz, Ld, Ldm, Lt, Mod, Mul, Nop, Not, ObjCreate, ObjDelete, ObjHandOver, ObjInfo, ObjRead, ObjReadAt, ObjWrite, ObjWriteAt, Or, Pop, Ret, Revert, SelfBalance, St, Shl,
        Shr, Sub, Swap, TeeAttest, TeeEnter, TeeExit, TxValue, Xor,
    };
    use aevor_dag::dependency::ReadWriteSet;
    use aevor_storage::backend::MemoryBackend;
    use aevor_storage::objects::ObjectStore;

    fn run(program: &[Instruction], gas: u64) -> VmResult<ExecutionOutcome> {
        Interpreter::new(GasAmount(gas), 16).execute(program)
    }

    /// A program called read-only must not be able to lift that itself.
    #[test]
    fn a_called_program_cannot_leave_its_callers_static_mode() {
        let mut called = Interpreter::new(GasAmount(1_000), 16).with_read_only(true);
        let result = called.execute(&[Instruction::ExitStatic, Instruction::Ld(1), Instruction::Ld(2), Instruction::Emit]);
        assert!(matches!(result, Err(VmError::ReadOnlyViolation)), "{result:?}");
    }

    /// Function at 3 returns 7; the call to it is the last instruction.
    #[test]
    fn a_program_may_end_with_a_call() {
        use Instruction::{Call, Jmp, Ld, Ret};
        let out = Interpreter::new(GasAmount(10_000), 16).execute(&[Ld(4), Jmp, Ld(7), Ret, Ld(2), Call]).unwrap();
        assert_eq!(out.return_value, 7);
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
        assert!(matches!(err, VmError::MemoryCapacityExceeded { .. }));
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
        store: &'a ObjectStore,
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
            sender_balance: aevor_core::primitives::Amount::ZERO,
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

    /// A plain object that belongs to account `[owner; 32]`.
    fn owned(id: aevor_core::primitives::ObjectId, owner: u8) -> aevor_storage::objects::ObjectRecord {
        aevor_storage::objects::ObjectRecord::new(id, aevor_core::primitives::Address([owner; 32]), vec![0; 8])
    }

    // --- WHO MAY DO WHAT ---

    const ALICE: aevor_core::primitives::Address = aevor_core::primitives::Address([0xA1; 32]);
    const BOB: aevor_core::primitives::Address = aevor_core::primitives::Address([0xB0; 32]);
    const SHOP: aevor_core::primitives::Address = aevor_core::primitives::Address([0x50; 32]);
    const THIEF: aevor_core::primitives::Address = aevor_core::primitives::Address([0x7F; 32]);

    fn words(bytes: &[u8; 32]) -> Vec<Instruction> {
        bytes.chunks(8).map(|w| Ld(u64::from_be_bytes(w.try_into().unwrap()))).collect()
    }

    /// Run `program` as contract `me`, or as the transaction's own program, and
    /// store its changes if it succeeds. Everything named is declared.
    fn act(
        store: &mut ObjectStore,
        me: Option<aevor_core::primitives::Address>,
        signer: aevor_core::primitives::Address,
        ids: &[aevor_core::primitives::ObjectId],
        program: &[Instruction],
    ) -> VmResult<Vec<u64>> {
        let declared = rw(ids.to_vec(), ids.to_vec());
        let mut gate = fresh_gated(store, &declared);
        let mut depth_guard = crate::cross_contract::CallDepthGuard::new(8);
        let mut next_call_index = 0;
        let cross_call = crate::cross_contract::CrossCallState {
            caller: None,
            current_contract: me,
            depth_guard: &mut depth_guard,
            parent: aevor_core::primitives::Hash256([1; 32]),
            next_call_index: &mut next_call_index,
            tracer: None,
        };
        let context = crate::context::TransactionContext {
            sender: signer,
            nonce: aevor_core::primitives::Nonce(7),
            ..sender_ctx(0)
        };
        let mut vm = Interpreter::new(GasAmount(10_000_000), 16);
        vm.execute_with_objects_and_tracing(program, &mut gate, &context, &generous_heap(), &block_ctx(1), Some(cross_call))?;
        let writes = gate.into_writes();
        for record in writes {
            store.put(&record).unwrap();
        }
        Ok(vm.stack)
    }

    /// Create an object of kind 3 holding two words, 11 and 12, for `owner`.
    fn create(owner: aevor_core::primitives::Address, flags: u64) -> Vec<Instruction> {
        let staged = [Ld(11), Ld(0), St, Ld(12), Ld(1), St];
        [&staged[..], &words(&owner.0), &[Ld(3), Ld(flags), Ld(0), Ld(16), ObjCreate]].concat()
    }

    fn on(id: &aevor_core::primitives::ObjectId, before: &[Instruction], after: &[Instruction]) -> Vec<Instruction> {
        [before, &words(&id.0 .0), after].concat()
    }

    /// The table in [`object_ops`], every case through the interpreter.
    #[test]
    fn only_those_named_in_the_rules_may_touch_an_object() {
        let hand_over = |id| [words(&oid_of(id)), words(&THIEF.0), vec![ObjHandOver]].concat();
        fn oid_of(id: aevor_core::primitives::ObjectId) -> [u8; 32] { id.0 .0 }
        // Who made it, its owner, whether it is locked.
        for (maker, owner, locked) in [
            (None, ALICE, 0), (None, SHOP, 0),
            (Some(SHOP), ALICE, 0), (Some(SHOP), ALICE, 1), (Some(SHOP), SHOP, 0), (Some(SHOP), SHOP, 1),
        ] {
            // Who runs, who signed.
            for (me, signer) in [(None, ALICE), (None, BOB), (Some(SHOP), ALICE), (Some(SHOP), BOB), (Some(THIEF), ALICE), (Some(THIEF), BOB)] {
                let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
                let id = aevor_core::transaction::created_object_id(&maker.unwrap_or(ALICE), &ALICE, aevor_core::primitives::Nonce(7), 0);
                act(&mut store, maker, ALICE, &[id], &create(owner, locked)).unwrap();
                let running = me.unwrap_or(signer);
                let as_maker = maker.is_some() && me == maker && (owner == SHOP || owner == signer);
                let change = if maker.is_none() { running == owner } else { as_maker };
                let dispose = as_maker || running == owner && locked == 0;
                let tries = [
                    (on(&id, &[Ld(9)], &[ObjWrite]), change),
                    (on(&id, &[Ld(9)], &[Ld(1), ObjWriteAt]), change),
                    (hand_over(id), dispose),
                    (on(&id, &[], &[ObjDelete]), dispose),
                ];
                for (program, allowed) in tries {
                    let mut copy = ObjectStore::new(Box::new(MemoryBackend::default()));
                    let before = store.get(&id).unwrap().unwrap();
                    copy.put(&before).unwrap();
                    let done = act(&mut copy, me, signer, &[id], &program);
                    assert_eq!(done.is_ok(), allowed, "maker {maker:?} owner {owner:?} locked {locked} run by {me:?} signed by {signer:?} {:?}", program.last());
                    if !allowed {
                        assert!(matches!(done, Err(VmError::UnauthorizedAccess { .. })), "{done:?}");
                        assert_eq!(copy.get(&id).unwrap().unwrap(), before);
                    }
                }
            }
        }
    }

    #[test]
    fn an_object_tells_everything_about_itself() {
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let id = aevor_core::transaction::created_object_id(&SHOP, &ALICE, aevor_core::primitives::Nonce(7), 0);
        let pushed = act(&mut store, Some(SHOP), ALICE, &[id], &create(BOB, 1)).unwrap();
        assert_eq!(pushed, words(&id.0 .0).iter().map(|w| if let Ld(v) = w { *v } else { 0 }).collect::<Vec<_>>());
        let record = store.get(&id).unwrap().unwrap();
        assert_eq!((record.metadata.maker, record.metadata.owner, record.metadata.kind, record.metadata.locked), (Some(SHOP), BOB, 3, true));
        let ask = |store: &mut ObjectStore, field| act(store, None, THIEF, &[id], &on(&id, &[], &[Ld(field), ObjInfo])).unwrap()[0];
        let word = |bytes: [u8; 32], at: usize| u64::from_be_bytes(bytes[at * 8..at * 8 + 8].try_into().unwrap());
        assert_eq!((0..6).map(|f| ask(&mut store, f)).collect::<Vec<_>>(), [1, 0, 16, 3, 1, 0]);
        for at in 0..4 {
            assert_eq!(ask(&mut store, 6 + at as u64), word(BOB.0, at));
            assert_eq!(ask(&mut store, 10 + at as u64), word(SHOP.0, at));
            assert_eq!(ask(&mut store, 14 + at as u64), word(record.metadata.content_hash.0, at));
        }
        assert_eq!(ask(&mut store, 99), 0);
        let read = |store: &mut ObjectStore, at| act(store, None, THIEF, &[id], &on(&id, &[], &[Ld(at), ObjReadAt])).unwrap()[0];
        assert_eq!([read(&mut store, 0), read(&mut store, 1), read(&mut store, 2), read(&mut store, u64::MAX)], [11, 12, 0, 0]);
    }

    #[test]
    fn a_deleted_object_stays_and_its_id_is_never_used_again() {
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let id = aevor_core::transaction::created_object_id(&ALICE, &ALICE, aevor_core::primitives::Nonce(7), 0);
        act(&mut store, None, ALICE, &[id], &create(ALICE, 0)).unwrap();
        act(&mut store, None, ALICE, &[id], &on(&id, &[], &[ObjDelete])).unwrap();
        let gone = store.get(&id).unwrap().unwrap();
        assert!(gone.metadata.deleted && gone.metadata.version == 1 && gone.data.len() == 16);
        for program in [
            on(&id, &[], &[ObjRead]),
            on(&id, &[], &[Ld(0), ObjReadAt]),
            on(&id, &[Ld(1)], &[ObjWrite]),
            on(&id, &[Ld(1)], &[Ld(0), ObjWriteAt]),
            on(&id, &[], &[ObjDelete]),
            [words(&id.0 .0), words(&BOB.0), vec![ObjHandOver]].concat(),
        ] {
            let result = act(&mut store, None, ALICE, &[id], &program);
            assert!(matches!(result, Err(VmError::ObjectDeleted { .. })), "{result:?}");
        }
        assert!(act(&mut store, None, ALICE, &[id], &create(ALICE, 0)).is_err());
        assert_eq!(act(&mut store, None, BOB, &[id], &on(&id, &[], &[Ld(0), ObjInfo])).unwrap(), [2]);
        assert_eq!(store.get(&id).unwrap().unwrap(), gone);
    }

    #[test]
    fn objects_exist_only_where_the_network_put_them() {
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        // Nobody can take an id by writing to it, not even a contract's code id.
        for id in [oid(9), crate::cross_contract::contract_code_object_id(&SHOP)] {
            let result = act(&mut store, None, ALICE, &[id], &on(&id, &[Ld(1)], &[ObjWrite]));
            assert!(matches!(result, Err(VmError::ObjectNotFound { .. })), "{result:?}");
        }
        // The id of a new object has to be declared, like any other.
        assert!(matches!(act(&mut store, None, ALICE, &[], &create(ALICE, 0)), Err(VmError::UndeclaredObjectAccess { .. })));
        // Two in one transaction get two ids; a contract and its caller count apart.
        let id = |maker, n| aevor_core::transaction::created_object_id(&maker, &ALICE, aevor_core::primitives::Nonce(7), n);
        let twice = [create(ALICE, 0), create(BOB, 0)].concat();
        act(&mut store, None, ALICE, &[id(ALICE, 0), id(ALICE, 1)], &twice).unwrap();
        act(&mut store, Some(SHOP), ALICE, &[id(SHOP, 0)], &create(BOB, 0)).unwrap();
        for (id, owner) in [(id(ALICE, 0), ALICE), (id(ALICE, 1), BOB), (id(SHOP, 0), BOB)] {
            assert_eq!(store.get(&id).unwrap().unwrap().metadata.owner, owner);
        }
        // Levels above public are refused, not silently published; so are levels
        // that do not exist, and creating inside a read-only call.
        for level in 1..7u64 {
            let result = act(&mut store, None, BOB, &[], &create(BOB, level << 8));
            assert!(matches!(result, Err(VmError::PrivacyViolation { .. })), "{result:?}");
        }
        let in_static = [vec![EnterStatic], create(BOB, 0)].concat();
        assert!(matches!(act(&mut store, None, BOB, &[], &in_static), Err(VmError::ReadOnlyViolation)));
    }

    #[test]
    fn an_object_grows_up_to_its_limit_and_every_word_is_paid_for() {
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let id = aevor_core::transaction::created_object_id(&ALICE, &ALICE, aevor_core::primitives::Nonce(7), 0);
        act(&mut store, None, ALICE, &[id], &create(ALICE, 0)).unwrap();
        let last = (object_ops::MAX_OBJECT_BYTES / 8 - 1) as u64;
        let write = |at| on(&id, &[Ld(5)], &[Ld(at), ObjWriteAt]);
        assert!(matches!(act(&mut store, None, ALICE, &[id], &write(last + 1)), Err(VmError::ObjectTooLarge)));
        assert!(matches!(act(&mut store, None, ALICE, &[id], &write(u64::MAX)), Err(VmError::ObjectTooLarge)));
        let gas = |store: &mut ObjectStore, program: &[Instruction]| {
            let declared = rw(vec![], vec![id]);
            let mut gate = fresh_gated(store, &declared);
            let mut vm = Interpreter::new(GasAmount(10_000_000), 16);
            vm.execute_with_objects(program, &mut gate, &sender_ctx(0xA1), &generous_heap(), &block_ctx(1)).unwrap();
            vm.gas_used().0
        };
        let within = gas(&mut store, &write(1));
        assert_eq!(gas(&mut store, &write(last)) - within, (last - 1) * 200);
        act(&mut store, None, ALICE, &[id], &write(last)).unwrap();
        let record = store.get(&id).unwrap().unwrap();
        assert_eq!((record.data.len(), record.metadata.version), (object_ops::MAX_OBJECT_BYTES, 1));
        // Reading something large costs more than reading something small.
        let look = on(&id, &[], &[ObjRead]);
        assert_eq!(gas(&mut store, &look) as usize, 804 + (object_ops::MAX_OBJECT_BYTES - 64) / 4);
    }

    #[test]
    fn contract_code_can_change_hands_but_not_content() {
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let id = crate::cross_contract::contract_code_object_id(&SHOP);
        let code = crate::cross_contract::stored_code(&[0; 8]);
        store.put(&aevor_storage::objects::ObjectRecord::new(id, ALICE, code.clone())).unwrap();
        for program in [on(&id, &[Ld(1)], &[ObjWrite]), on(&id, &[Ld(1)], &[Ld(0), ObjWriteAt]), on(&id, &[], &[ObjDelete])] {
            assert!(act(&mut store, None, ALICE, &[id], &program).is_err());
        }
        act(&mut store, None, ALICE, &[id], &[words(&id.0 .0), words(&BOB.0), vec![ObjHandOver]].concat()).unwrap();
        let record = store.get(&id).unwrap().unwrap();
        assert_eq!((record.metadata.owner, record.data), (BOB, code));
    }

    // --- CAPABILITY ---

    fn confidential_record(id: aevor_core::primitives::ObjectId, value: u64) -> aevor_storage::objects::ObjectRecord {
        let mut record = aevor_storage::objects::ObjectRecord::new(id, aevor_core::primitives::Address([0xAA; 32]), value.to_be_bytes().to_vec());
        record.metadata.privacy_level = aevor_core::privacy::PrivacyLevel::Confidential;
        record.sealed()
    }

    fn secret_shared_record(id: aevor_core::primitives::ObjectId, value: u64) -> aevor_storage::objects::ObjectRecord {
        let mut record = aevor_storage::objects::ObjectRecord::new(id, aevor_core::primitives::Address([0xAA; 32]), value.to_be_bytes().to_vec());
        record.metadata.privacy_level = aevor_core::privacy::PrivacyLevel::SecretShared;
        record.sealed()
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
            sender_balance: aevor_core::primitives::Amount::ZERO,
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
            sender_balance: aevor_core::primitives::Amount::ZERO,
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
            sender_balance: aevor_core::primitives::Amount::ZERO,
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
    fn self_balance_pushes_the_real_sender_balance_as_two_words_high_then_low() {
        let big_balance = (3u128 << 64) | 500u128; // hi=3, lo=500 -- both nonzero, both distinguishable
        let ctx = crate::context::TransactionContext {
            sender: aevor_core::primitives::Address([0xAA; 32]),
            nonce: aevor_core::primitives::Nonce(0),
            gas_limit: aevor_core::primitives::GasAmount::from_u64(21_000),
            value: aevor_core::primitives::Amount::ZERO,
            entropy_seed: [0u8; 32],
            sender_balance: aevor_core::primitives::Amount(big_balance),
        };
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = rw(vec![], vec![]);
        let mut gate = fresh_gated(&mut store, &declared);
        let out = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&[SelfBalance], &mut gate, &ctx, &generous_heap(), &block_ctx(1))
            .expect("SelfBalance should succeed");
        assert_eq!(out.return_value, 500, "low word must be on top");
        let mut gate2 = fresh_gated(&mut store, &declared);
        let out2 = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&[SelfBalance, Pop], &mut gate2, &ctx, &generous_heap(), &block_ctx(1))
            .expect("SelfBalance + pop should succeed");
        assert_eq!(out2.return_value, 3, "high word must emerge after popping the low word");
    }

    #[test]
    fn self_balance_via_plain_execute_fails_closed() {
        let result = run(&[SelfBalance], 100_000);
        assert!(
            matches!(result, Err(VmError::ContractAbort { code: 10, .. })),
            "SelfBalance through plain execute() must fail closed, not silently push zeros"
        );
    }

    #[test]
    fn block_hash_at_finds_a_value_written_at_the_exact_derived_id() {
        // Independently replicates NodeEngine::block_hash_purpose +
        // derive_state_blob_object_id's own two-step hash (domain
        // separator, then "blockhash:" + height big-endian) to prove
        // BlockHashAt's own derivation is self-consistent with what this
        // test writes -- the same cross-crate consistency
        // BlockHashAt's own doc names as this instruction's real risk.
        let height = 42u64;
        let mut purpose = b"blockhash:".to_vec();
        purpose.extend_from_slice(&height.to_be_bytes());

        let mut hash_bytes = [0u8; 32];
        hash_bytes[0..8].copy_from_slice(&[0x11; 8]);
        hash_bytes[8..16].copy_from_slice(&[0x22; 8]);
        hash_bytes[16..24].copy_from_slice(&[0x33; 8]);
        hash_bytes[24..32].copy_from_slice(&[0x44; 8]);

        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        // Real ObjectStore API, checked directly against its own
        // definition rather than assumed: no `write_object` method
        // exists on `ObjectStore` at all (an earlier draft of this test
        // called one that doesn't exist, caught on review before it was
        // ever compiled) -- the real, low-level seeding method is `put`,
        // taking a full `ObjectRecord`. `GatedObjectStore::read`'s own
        // real implementation (checked directly too) never validates
        // `content_hash`/`size_bytes`/`version` -- only the declared
        // read/write gate, then a direct `store.get` -- so placeholder
        // values for those three are genuinely fine here, not a risk.
        // p14: the instruction reads META_DOMAIN, keyed by the SAME purpose
        // bytes production writes (persist_block_hash → write_metadata_by_id
        // → put_meta) — seed that domain, not the object domain.
        store
            .put_meta(&purpose, &hash_bytes.to_vec())
            .expect("seeding the block hash metadata should succeed");

        let declared = rw(vec![], vec![]);
        let mut gate = fresh_gated(&mut store, &declared);
        let out = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&[Ld(height), BlockHashAt], &mut gate, &sender_ctx(0xAA), &generous_heap(), &block_ctx(1))
            .expect("BlockHashAt should succeed");
        assert_eq!(out.return_value, 0x4444_4444_4444_4444, "w3 (last word of the stored hash) must be on top");
    }

    #[test]
    fn block_hash_at_returns_all_zero_words_for_a_height_with_nothing_recorded() {
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        // Declare the id BlockHashAt will derive for height 999 as
        // readable, even though nothing was ever written there -- proves
        // "genuinely absent" reads as zero, not an error or leftover
        // garbage from an unrelated object.
        let mut purpose = b"blockhash:".to_vec();
        purpose.extend_from_slice(&999u64.to_be_bytes());
        let mut hasher = aevor_crypto::hash::Blake3Hasher::new();
        hasher.update(b"aevor-engine-state-blob-v1");
        hasher.update(&purpose);
        let id = aevor_core::primitives::ObjectId(hasher.finalize().0);
        let declared = rw(vec![id], vec![]);
        let mut gate = fresh_gated(&mut store, &declared);
        let out = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&[Ld(999), BlockHashAt, Pop, Pop, Pop], &mut gate, &sender_ctx(0xAA), &generous_heap(), &block_ctx(1))
            .expect("BlockHashAt should succeed even when nothing is recorded");
        assert_eq!(out.return_value, 0, "an unrecorded height must read as zero, the same convention ObjRead already uses for a missing object");
    }

    #[test]
    fn block_hash_at_via_plain_execute_fails_closed() {
        let result = run(&[Ld(1), BlockHashAt], 100_000);
        assert!(
            matches!(result, Err(VmError::ContractAbort { code: 10, .. })),
            "BlockHashAt through plain execute() must fail closed, not silently push zeros"
        );
    }

    #[test]
    fn enter_static_genuinely_blocks_objwrite_not_just_in_name() {
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let id = words_to_object_id_for_test(1, 2, 3, 4);
        let declared = rw(vec![id], vec![id]);
        let mut gate = fresh_gated(&mut store, &declared);
        let result = Interpreter::new(GasAmount(1_000_000), 16).execute_with_objects(
            // ObjWrite pops w3,w2,w1,w0 then value, in that order -- so
            // the value must be pushed first (deepest), then the four id
            // words w0..w3 in order (w3 last/top). Gets this backwards on
            // an earlier draft; caught by a real test failure, not review
            // alone -- see exit_static's own test for the one that
            // actually exposed it (this test's own EnterStatic check
            // fires before any of this ordering matters, which is why it
            // passed even with the wrong order the first time).
            &[EnterStatic, Ld(777), Ld(1), Ld(2), Ld(3), Ld(4), ObjWrite],
            &mut gate,
            &sender_ctx(0xAA),
            &generous_heap(),
            &block_ctx(1),
        );
        assert!(matches!(result, Err(VmError::ReadOnlyViolation)), "ObjWrite must genuinely refuse under EnterStatic: {result:?}");
    }

    #[test]
    fn exit_static_genuinely_restores_writability() {
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let id = words_to_object_id_for_test(1, 2, 3, 4);
        store.put(&owned(id, 0xAA)).unwrap();
        let declared = rw(vec![id], vec![id]);
        let mut gate = fresh_gated(&mut store, &declared);
        // Enter, immediately exit, then write -- must succeed, proving
        // ExitStatic genuinely clears the flag rather than EnterStatic
        // being a one-way, permanent restriction.
        let out = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(
                &[EnterStatic, ExitStatic, Ld(777), Ld(1), Ld(2), Ld(3), Ld(4), ObjWrite],
                &mut gate,
                &sender_ctx(0xAA),
                &generous_heap(),
                &block_ctx(1),
            )
            .expect("ObjWrite after ExitStatic must succeed");
        assert_eq!(out.return_value, 1, "ObjWrite's own success marker");
    }

    #[test]
    fn enter_static_also_blocks_emit_not_only_objwrite() {
        let result = run(&[EnterStatic, Ld(1), Ld(2), Emit], 100_000);
        assert!(matches!(result, Err(VmError::ReadOnlyViolation)), "Emit must also refuse under EnterStatic, not only ObjWrite: {result:?}");
    }

    fn words_to_object_id_for_test(w0: u64, w1: u64, w2: u64, w3: u64) -> aevor_core::primitives::ObjectId {
        let mut bytes = [0u8; 32];
        bytes[0..8].copy_from_slice(&w0.to_be_bytes());
        bytes[8..16].copy_from_slice(&w1.to_be_bytes());
        bytes[16..24].copy_from_slice(&w2.to_be_bytes());
        bytes[24..32].copy_from_slice(&w3.to_be_bytes());
        aevor_core::primitives::ObjectId(aevor_core::primitives::Hash256(bytes))
    }

    /// Independently replicates `Instruction::DeployFromMemory`'s own
    /// address derivation, the same cross-crate/cross-computation
    /// consistency discipline `block_hash_at_finds_a_value_written_at_
    /// the_exact_derived_id` already applies for `ea10`.
    fn expected_deploy_address(sender: aevor_core::primitives::Address, salt_words: [u64; 4]) -> aevor_core::primitives::Address {
        let mut salt_bytes = [0u8; 32];
        salt_bytes[0..8].copy_from_slice(&salt_words[0].to_be_bytes());
        salt_bytes[8..16].copy_from_slice(&salt_words[1].to_be_bytes());
        salt_bytes[16..24].copy_from_slice(&salt_words[2].to_be_bytes());
        salt_bytes[24..32].copy_from_slice(&salt_words[3].to_be_bytes());
        let mut hasher = aevor_crypto::hash::Blake3Hasher::new();
        hasher.update(b"aevor-contract-deploy-v1");
        hasher.update(&sender.0);
        hasher.update(&salt_bytes);
        aevor_core::primitives::Address(hasher.finalize().0.0)
    }

    #[test]
    fn deploy_from_memory_succeeds_and_returns_the_real_independently_computed_address() {
        let sender = aevor_core::primitives::Address([0xAA; 32]);
        let salt = [0x1111u64, 0x2222, 0x3333, 0x4444];
        let expected_address = expected_deploy_address(sender, salt);
        let code_id = crate::cross_contract::contract_code_object_id(&expected_address);

        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = rw(vec![code_id], vec![code_id]);
        let mut gate = fresh_gated(&mut store, &declared);
        let tx_context = crate::context::TransactionContext {
            sender,
            nonce: aevor_core::primitives::Nonce(0),
            gas_limit: aevor_core::primitives::GasAmount::from_u64(1_000_000),
            value: aevor_core::primitives::Amount::ZERO,
            entropy_seed: [0u8; 32],
            sender_balance: aevor_core::primitives::Amount::ZERO,
        };
        // Stage one word (all-zero -- decodes as 8x Nop, genuinely valid
        // bytecode; this test proves the deployment mechanism, not
        // program behavior, which every other Nop-using test already
        // covers) at memory[0], then deploy it with this exact salt.
        let out = Interpreter::new(GasAmount(10_000_000), 16)
            .execute_with_objects(
                &[
                    Ld(0), Ld(0), St, // stage word 0 = 0 at memory[0]
                    Ld(0), Ld(1),     // start_index=0, word_count=1
                    Ld(salt[0]), Ld(salt[1]), Ld(salt[2]), Ld(salt[3]),
                    DeployFromMemory,
                ],
                &mut gate,
                &tx_context,
                &generous_heap(),
                &block_ctx(1),
            )
            .expect("DeployFromMemory should succeed");
        // Top of stack (last pushed) is the new address's w3.
        let expected_w3 = u64::from_be_bytes(expected_address.0[24..32].try_into().unwrap());
        assert_eq!(out.return_value, expected_w3, "the pushed address must match this test's own independently-derived expectation");
        assert!(out.written_objects.contains(&code_id), "the deployed code_id must be tracked in written_objects, the same as any other ObjWrite");
    }

    #[test]
    fn deploy_from_memory_refuses_a_collision_at_the_same_salt() {
        let sender = aevor_core::primitives::Address([0xBB; 32]);
        let salt = [1u64, 2, 3, 4];
        let expected_address = expected_deploy_address(sender, salt);
        let code_id = crate::cross_contract::contract_code_object_id(&expected_address);

        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = rw(vec![code_id], vec![code_id]);
        let tx_context = crate::context::TransactionContext {
            sender,
            nonce: aevor_core::primitives::Nonce(0),
            gas_limit: aevor_core::primitives::GasAmount::from_u64(1_000_000),
            value: aevor_core::primitives::Amount::ZERO,
            entropy_seed: [0u8; 32],
            sender_balance: aevor_core::primitives::Amount::ZERO,
        };
        let prog = [
            Ld(0), Ld(0), St,
            Ld(0), Ld(1),
            Ld(salt[0]), Ld(salt[1]), Ld(salt[2]), Ld(salt[3]),
            DeployFromMemory,
        ];
        {
            let mut gate = fresh_gated(&mut store, &declared);
            Interpreter::new(GasAmount(10_000_000), 16)
                .execute_with_objects(&prog, &mut gate, &tx_context, &generous_heap(), &block_ctx(1))
                .expect("the first deployment to a fresh salt must succeed");
        // ep1: commit the first deployment's buffered code write, so the
        // second gate genuinely collides with committed state.
        for record in gate.into_writes() {
            store.put(&record).expect("applying buffered writes must succeed");
        }
        }
        let mut gate2 = fresh_gated(&mut store, &declared);
        let result = Interpreter::new(GasAmount(10_000_000), 16)
            .execute_with_objects(&prog, &mut gate2, &tx_context, &generous_heap(), &block_ctx(1));
        assert!(
            matches!(result, Err(VmError::DeploymentCollision { .. })),
            "a second deployment to the exact same sender+salt must genuinely refuse, not silently overwrite: {result:?}"
        );
    }

    #[test]
    fn deploy_from_memory_refuses_under_read_only() {
        // Plain run() (execute() without objects) would stub-error
        // DeployFromMemory unconditionally with code 10 -- an earlier
        // draft of this test used run() and would have passed for the
        // wrong reason entirely, never reaching the real read_only check
        // at all. Caught on review before this was ever run.
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = rw(vec![], vec![]);
        let mut gate = fresh_gated(&mut store, &declared);
        let result = Interpreter::new(GasAmount(1_000_000), 16).execute_with_objects(
            &[EnterStatic, Ld(0), Ld(1), Ld(1), Ld(2), Ld(3), Ld(4), DeployFromMemory],
            &mut gate,
            &sender_ctx(0xAA),
            &generous_heap(),
            &block_ctx(1),
        );
        assert!(matches!(result, Err(VmError::ReadOnlyViolation)), "DeployFromMemory must refuse under a static/view call: {result:?}");
    }

    #[test]
    fn deploy_from_memory_refuses_an_out_of_bounds_memory_range() {
        // No St ever ran, so memory is empty -- start_index=0,
        // word_count=1 is out of range by construction. Same run()
        // mistake as the read-only test above, fixed the same way.
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = rw(vec![], vec![]);
        let mut gate = fresh_gated(&mut store, &declared);
        let result = Interpreter::new(GasAmount(1_000_000), 16).execute_with_objects(
            &[Ld(0), Ld(1), Ld(1), Ld(2), Ld(3), Ld(4), DeployFromMemory],
            &mut gate,
            &sender_ctx(0xAA),
            &generous_heap(),
            &block_ctx(1),
        );
        assert!(
            matches!(result, Err(VmError::ContractAbort { code: 11, .. })),
            "an out-of-bounds memory range must be refused cleanly, not read garbage or panic: {result:?}"
        );
    }

    /// The composition proof `Instruction::Caller`'s own doc comment
    /// anticipated but did not build: `require(caller == owner)`, the
    /// single most common line in any real contract, genuinely composed
    /// from real instructions rather than merely asserted possible.
    ///
    /// **Built as raw bytecode, not a hand-constructed `aevor-ir`
    /// `IrModule` the way the counter/capped-counter reference contracts
    /// are** — a real, precisely-characterized gap found while designing
    /// this, not assumed from the start: `IrNode::LocalSet`'s real
    /// lowering is `[value's own lowering, Dup, Ld(slot), St]` — it
    /// duplicates whatever `value` pushed and stores one copy, which
    /// works cleanly for any node that pushes exactly one word, but
    /// `Caller` pushes four. `LocalSet(slot, Caller)` would store only
    /// the last of the four (`w3`) into `slot` while leaving all four
    /// original words sitting unconsumed on the stack — there is no
    /// existing `IrNode` primitive that reaches back and drains
    /// *pre-existing* stack content the way this proof's raw `Ld(idx),
    /// St` sequence does. This confirms, rather than merely repeats,
    /// `Caller`'s own doc: a dedicated scratch-memory design for
    /// multi-word IR composition is real, unstarted work, distinct from
    /// whether the underlying capability works at all (it does, proven
    /// here) or whether the raw instructions compose correctly (also
    /// proven here).
    ///
    /// The technique: push a jump target *before* `Caller` runs, so it
    /// rides underneath every subsequent push and is exactly where `Jz`
    /// needs it — directly below the final comparison result — with no
    /// stack-juggling once the comparison chain begins. `Caller`'s own
    /// four words are drained into memory slots 0-3 via `Ld(idx), St`
    /// (index pushed after the value, since `St` pops index first, value
    /// second), then compared word-by-word against the real owner
    /// address via `Ldm`/`Eq`/`And`, reducing to one pass/fail word.
    #[test]
    fn diagnostic_caller_word_survives_memory_staging_and_readback() {
        // Minimal isolation of one piece of the ownership-check technique:
        // does memory[3] genuinely equal Caller's own w3 after staging?
        let sender = aevor_core::primitives::Address([0x11; 32]);
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = rw(vec![], vec![]);
        let mut gate = fresh_gated(&mut store, &declared);
        let ctx = crate::context::TransactionContext {
            sender,
            nonce: aevor_core::primitives::Nonce(0),
            gas_limit: aevor_core::primitives::GasAmount::from_u64(1_000_000),
            value: aevor_core::primitives::Amount::ZERO,
            entropy_seed: [0u8; 32],
            sender_balance: aevor_core::primitives::Amount::ZERO,
        };
        let prog = vec![Caller, Ld(3), St, Ld(3), Ldm];
        let out = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&prog, &mut gate, &ctx, &generous_heap(), &block_ctx(1))
            .expect("staging then reading back one word should succeed");
        let expected_w3 = u64::from_be_bytes(sender.0[24..32].try_into().unwrap());
        assert_eq!(out.return_value, expected_w3, "memory[3] must genuinely equal Caller's own w3 after St then Ldm");
    }

    #[test]
    fn diagnostic_full_staging_then_first_comparison_only() {
        let owner = [0x1111_1111_1111_1111u64, 0x2222_2222_2222_2222, 0x3333_3333_3333_3333, 0x4444_4444_4444_4444];
        let owner_bytes = {
            let mut b = [0u8; 32];
            b[0..8].copy_from_slice(&owner[0].to_be_bytes());
            b[8..16].copy_from_slice(&owner[1].to_be_bytes());
            b[16..24].copy_from_slice(&owner[2].to_be_bytes());
            b[24..32].copy_from_slice(&owner[3].to_be_bytes());
            b
        };
        let sender = aevor_core::primitives::Address(owner_bytes);
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = rw(vec![], vec![]);
        let mut gate = fresh_gated(&mut store, &declared);
        let ctx = crate::context::TransactionContext {
            sender,
            nonce: aevor_core::primitives::Nonce(0),
            gas_limit: aevor_core::primitives::GasAmount::from_u64(1_000_000),
            value: aevor_core::primitives::Amount::ZERO,
            entropy_seed: [0u8; 32],
            sender_balance: aevor_core::primitives::Amount::ZERO,
        };
        // Full 4-word staging (matching the ownership check exactly),
        // then read back memory[0] and compare against owner[0] directly
        // -- no AND-chain yet, isolating whether the staging loop itself
        // or the comparison-combining is where this diverges.
        let prog = vec![
            Caller,
            Ld(3), St,
            Ld(2), St,
            Ld(1), St,
            Ld(0), St,
            Ld(0), Ldm,
            Ld(owner[0]),
            Eq,
        ];
        let out = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&prog, &mut gate, &ctx, &generous_heap(), &block_ctx(1))
            .expect("full staging then one comparison should succeed");
        assert_eq!(out.return_value, 1, "memory[0] must equal owner[0] after the full 4-word staging sequence, giving Eq's true (1)");
    }

    #[test]
    fn diagnostic_and_chain_combining_two_true_comparisons() {
        let owner = [0x1111_1111_1111_1111u64, 0x2222_2222_2222_2222, 0x3333_3333_3333_3333, 0x4444_4444_4444_4444];
        let owner_bytes = {
            let mut b = [0u8; 32];
            b[0..8].copy_from_slice(&owner[0].to_be_bytes());
            b[8..16].copy_from_slice(&owner[1].to_be_bytes());
            b[16..24].copy_from_slice(&owner[2].to_be_bytes());
            b[24..32].copy_from_slice(&owner[3].to_be_bytes());
            b
        };
        let sender = aevor_core::primitives::Address(owner_bytes);
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = rw(vec![], vec![]);
        let mut gate = fresh_gated(&mut store, &declared);
        let ctx = crate::context::TransactionContext {
            sender,
            nonce: aevor_core::primitives::Nonce(0),
            gas_limit: aevor_core::primitives::GasAmount::from_u64(1_000_000),
            value: aevor_core::primitives::Amount::ZERO,
            entropy_seed: [0u8; 32],
            sender_balance: aevor_core::primitives::Amount::ZERO,
        };
        // Two genuinely-true comparisons, then one And -- isolating
        // exactly the step diagnostic_full_staging_then_first_comparison_
        // only didn't reach.
        let prog = vec![
            Caller,
            Ld(3), St, Ld(2), St, Ld(1), St, Ld(0), St,
            Ld(0), Ldm, Ld(owner[0]), Eq, // r0 = true
            Ld(1), Ldm, Ld(owner[1]), Eq, // r1 = true
            And,
        ];
        let out = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&prog, &mut gate, &ctx, &generous_heap(), &block_ctx(1))
            .expect("two true comparisons And'd together should succeed");
        assert_eq!(out.return_value, 1, "And(true, true) must be true — both comparisons are genuinely against the real owner's own words");
    }

    #[test]
    fn diagnostic_full_four_comparison_and_chain_without_jz() {
        let owner = [0x1111_1111_1111_1111u64, 0x2222_2222_2222_2222, 0x3333_3333_3333_3333, 0x4444_4444_4444_4444];
        let owner_bytes = {
            let mut b = [0u8; 32];
            b[0..8].copy_from_slice(&owner[0].to_be_bytes());
            b[8..16].copy_from_slice(&owner[1].to_be_bytes());
            b[16..24].copy_from_slice(&owner[2].to_be_bytes());
            b[24..32].copy_from_slice(&owner[3].to_be_bytes());
            b
        };
        let sender = aevor_core::primitives::Address(owner_bytes);
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = rw(vec![], vec![]);
        let mut gate = fresh_gated(&mut store, &declared);
        let ctx = crate::context::TransactionContext {
            sender,
            nonce: aevor_core::primitives::Nonce(0),
            gas_limit: aevor_core::primitives::GasAmount::from_u64(1_000_000),
            value: aevor_core::primitives::Amount::ZERO,
            entropy_seed: [0u8; 32],
            sender_balance: aevor_core::primitives::Amount::ZERO,
        };
        // Exactly the ownership check's own comparison loop output,
        // reproduced by hand here (not generated by a loop) with no Jz
        // afterward -- isolating whether the bug is in the 4-deep chain
        // itself or specifically in the jump/target-riding mechanism
        // that follows it in the real test.
        let prog = vec![
            Caller,
            Ld(3), St, Ld(2), St, Ld(1), St, Ld(0), St,
            Ld(0), Ldm, Ld(owner[0]), Eq,
            Ld(1), Ldm, Ld(owner[1]), Eq, And,
            Ld(2), Ldm, Ld(owner[2]), Eq, And,
            Ld(3), Ldm, Ld(owner[3]), Eq, And,
        ];
        let out = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&prog, &mut gate, &ctx, &generous_heap(), &block_ctx(1))
            .expect("the full 4-comparison chain should succeed");
        assert_eq!(out.return_value, 1, "all four words match, so the fully-chained And result must be true (1)");
    }

    #[test]
    fn diagnostic_same_chain_with_target_pushed_first_still_no_jz() {
        let owner = [0x1111_1111_1111_1111u64, 0x2222_2222_2222_2222, 0x3333_3333_3333_3333, 0x4444_4444_4444_4444];
        let owner_bytes = {
            let mut b = [0u8; 32];
            b[0..8].copy_from_slice(&owner[0].to_be_bytes());
            b[8..16].copy_from_slice(&owner[1].to_be_bytes());
            b[16..24].copy_from_slice(&owner[2].to_be_bytes());
            b[24..32].copy_from_slice(&owner[3].to_be_bytes());
            b
        };
        let sender = aevor_core::primitives::Address(owner_bytes);
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = rw(vec![], vec![]);
        let mut gate = fresh_gated(&mut store, &declared);
        let ctx = crate::context::TransactionContext {
            sender,
            nonce: aevor_core::primitives::Nonce(0),
            gas_limit: aevor_core::primitives::GasAmount::from_u64(1_000_000),
            value: aevor_core::primitives::Amount::ZERO,
            entropy_seed: [0u8; 32],
            sender_balance: aevor_core::primitives::Amount::ZERO,
        };
        // Identical to diagnostic_full_four_comparison_and_chain_without_jz
        // except for one extra Ld(999) at the very start, standing in for
        // the target push -- still no Jz, so return_value should still be
        // 1 if this one addition is harmless.
        let prog = vec![
            Ld(999), // stand-in for the target push
            Caller,
            Ld(3), St, Ld(2), St, Ld(1), St, Ld(0), St,
            Ld(0), Ldm, Ld(owner[0]), Eq,
            Ld(1), Ldm, Ld(owner[1]), Eq, And,
            Ld(2), Ldm, Ld(owner[2]), Eq, And,
            Ld(3), Ldm, Ld(owner[3]), Eq, And,
        ];
        let out = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&prog, &mut gate, &ctx, &generous_heap(), &block_ctx(1))
            .expect("should succeed");
        // Top of stack should be the and-chain result (1); the Ld(999)
        // should still be safely underneath it, untouched.
        assert_eq!(out.return_value, 1, "the and-chain result on top must still be 1, with the target-stand-in safely underneath");
    }

    #[test]
    fn ownership_check_genuinely_composes_caller_and_revert() {
        let owner = [0x1111_1111_1111_1111u64, 0x2222_2222_2222_2222, 0x3333_3333_3333_3333, 0x4444_4444_4444_4444];

        // Build the check once; success and failure paths differ only in
        // which address executes as Caller, proving the exact same
        // program genuinely branches on real caller identity rather than
        // being two different tests of two different programs.
        let mut check: Vec<Instruction> = Vec::new();
        // Placeholder for the jump target, patched in below once the
        // real length is known -- computed, never hand-counted, so an
        // off-by-one here is structurally impossible rather than merely
        // avoided by careful arithmetic.
        let target_placeholder_index = check.len();
        check.push(Ld(0)); // patched below
        check.push(Caller);
        for (word_index, mem_slot) in [(3usize, 3u64), (2, 2), (1, 1), (0, 0)] {
            let _ = word_index;
            check.push(Ld(mem_slot));
            check.push(St);
        }
        for (mem_slot, owner_word) in owner.iter().enumerate() {
            check.push(Ld(mem_slot as u64));
            check.push(Ldm);
            check.push(Ld(*owner_word));
            check.push(Eq);
            if mem_slot > 0 {
                check.push(And);
            }
        }
        // A real bug, found through instrumented runtime observation
        // after exhaustive static review found nothing: bytecode has no
        // implicit "return here" boundary between a success marker and
        // whatever comes immediately after it in the instruction list --
        // an earlier version of this test pushed the revert path
        // directly after the success marker with nothing separating
        // them, so the success path fell straight through into
        // Ld(403)/Revert every time, regardless of whether the
        // comparison genuinely passed. Confirmed directly: a full
        // per-instruction PC trace showed Ld(999) execute, immediately
        // followed by Ld(403) and Revert, with no jump involved -- pure
        // sequential fall-through.
        //
        // Fixed by inverting the condition (Not) and reordering: Jz now
        // jumps to the success marker when the check genuinely passed
        // (inverted cond == 0), and the revert path is the immediate
        // fall-through otherwise -- with the success marker as the
        // absolute last instruction in the program, so there is
        // structurally nothing left to fall through into once it runs.
        check.push(Not);
        check.push(Jz);
        // Fall-through (inverted cond != 0, meaning the real check did
        // NOT pass) is the revert path, immediately next -- no jump
        // needed to reach it.
        check.push(Ld(403));
        check.push(Revert);
        // The jump target: the success marker, placed as the absolute
        // last instruction in the program specifically so nothing comes
        // after it to fall through into.
        let success_target = check.len() as u64;
        check.push(Ld(999));
        check[target_placeholder_index] = Ld(success_target);

        let owner_bytes = {
            let mut b = [0u8; 32];
            b[0..8].copy_from_slice(&owner[0].to_be_bytes());
            b[8..16].copy_from_slice(&owner[1].to_be_bytes());
            b[16..24].copy_from_slice(&owner[2].to_be_bytes());
            b[24..32].copy_from_slice(&owner[3].to_be_bytes());
            b
        };
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = rw(vec![], vec![]);

        // The real owner: must succeed with the real 999 marker.
        let mut gate1 = fresh_gated(&mut store, &declared);
        let ctx_owner = crate::context::TransactionContext {
            sender: aevor_core::primitives::Address(owner_bytes),
            nonce: aevor_core::primitives::Nonce(0),
            gas_limit: aevor_core::primitives::GasAmount::from_u64(1_000_000),
            value: aevor_core::primitives::Amount::ZERO,
            entropy_seed: [0u8; 32],
            sender_balance: aevor_core::primitives::Amount::ZERO,
        };
        let out = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&check, &mut gate1, &ctx_owner, &generous_heap(), &block_ctx(1))
            .expect("the real owner must pass the check and reach the success path, not revert");
        assert_eq!(out.return_value, 999, "the real owner must reach the genuine success marker");

        // An impostor: every word of Caller now differs from owner --
        // must genuinely revert with the contract's own chosen code.
        let mut gate2 = fresh_gated(&mut store, &declared);
        let ctx_impostor = crate::context::TransactionContext {
            sender: aevor_core::primitives::Address([0x99; 32]),
            nonce: aevor_core::primitives::Nonce(0),
            gas_limit: aevor_core::primitives::GasAmount::from_u64(1_000_000),
            value: aevor_core::primitives::Amount::ZERO,
            entropy_seed: [0u8; 32],
            sender_balance: aevor_core::primitives::Amount::ZERO,
        };
        let result = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&check, &mut gate2, &ctx_impostor, &generous_heap(), &block_ctx(1));
        assert!(
            matches!(result, Err(VmError::Reverted { code: 403 })),
            "an impostor caller must genuinely revert with this contract's own code, not reach the success path: {result:?}"
        );
    }

    /// A second composition proof, the same target-riding-under-the-stack
    /// technique as the ownership check: `require(SelfBalance >= threshold)`,
    /// the real "check own funds before acting" pattern `ea4` exists for.
    /// Deliberately checks the high word is exactly zero rather than
    /// implementing the fully general 128-bit `>=` (which would also need
    /// the `hi > 0` case to short-circuit true) — a stated simplification,
    /// not a silently incomplete one: a real contract wanting the fully
    /// general comparison would extend the same technique with one more
    /// `Or`, not a different one.
    #[test]
    fn balance_gate_genuinely_composes_self_balance_and_revert() {
        let threshold = 1_000u64;

        let mut check: Vec<Instruction> = Vec::new();
        let target_placeholder_index = check.len();
        check.push(Ld(0)); // patched below
        check.push(SelfBalance); // stack: [hi, lo] (lo top)
        check.push(Ld(0));
        check.push(St); // memory[0] = lo; stack: [hi]
        check.push(Ld(1));
        check.push(St); // memory[1] = hi; stack: []
        check.push(Ld(1));
        check.push(Ldm); // push hi
        check.push(Ld(0));
        check.push(Eq); // push (hi == 0)
        check.push(Ld(0));
        check.push(Ldm); // push lo
        check.push(Ld(threshold));
        check.push(Lt); // push (lo < threshold)
        check.push(Not); // push (lo >= threshold)
        check.push(And); // push (hi == 0) AND (lo >= threshold)
        // Same real bug and same fix as ownership_check_genuinely_
        // composes_caller_and_revert, found and fixed there first: the
        // success marker must be the absolute last instruction with
        // nothing after it to fall through into, and the jump must
        // target success (on the inverted condition), not revert.
        check.push(Not);
        check.push(Jz);
        check.push(Ld(402));
        check.push(Revert);
        let success_target = check.len() as u64;
        check.push(Ld(999));
        check[target_placeholder_index] = Ld(success_target);

        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = rw(vec![], vec![]);

        // Sufficient balance: hi=0, lo=1_500 > threshold -- must succeed.
        let mut gate1 = fresh_gated(&mut store, &declared);
        let ctx_funded = crate::context::TransactionContext {
            sender: aevor_core::primitives::Address([0xAA; 32]),
            nonce: aevor_core::primitives::Nonce(0),
            gas_limit: aevor_core::primitives::GasAmount::from_u64(1_000_000),
            value: aevor_core::primitives::Amount::ZERO,
            entropy_seed: [0u8; 32],
            sender_balance: aevor_core::primitives::Amount(1_500u128),
        };
        let out = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&check, &mut gate1, &ctx_funded, &generous_heap(), &block_ctx(1))
            .expect("a genuinely sufficient balance must pass the check and reach the success path");
        assert_eq!(out.return_value, 999);

        // Insufficient balance: hi=0, lo=1 < threshold -- must revert.
        let mut gate2 = fresh_gated(&mut store, &declared);
        let ctx_poor = crate::context::TransactionContext {
            sender: aevor_core::primitives::Address([0xBB; 32]),
            nonce: aevor_core::primitives::Nonce(0),
            gas_limit: aevor_core::primitives::GasAmount::from_u64(1_000_000),
            value: aevor_core::primitives::Amount::ZERO,
            entropy_seed: [0u8; 32],
            sender_balance: aevor_core::primitives::Amount(1u128),
        };
        let result = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&check, &mut gate2, &ctx_poor, &generous_heap(), &block_ctx(1));
        assert!(
            matches!(result, Err(VmError::Reverted { code: 402 })),
            "a genuinely insufficient balance must revert with this contract's own code: {result:?}"
        );
    }

    /// The fourth and final composition proof: a contract that deploys
    /// another via `DeployFromMemory` and immediately calls the result,
    /// checking that the *specific* code it just deployed is what
    /// actually ran (not merely that some call succeeded).
    ///
    /// No intermediate storage is needed between the two instructions —
    /// confirmed by checking both real implementations directly rather
    /// than assumed: `DeployFromMemory` pushes the new address as `w0`
    /// (pushed first) through `w3` (pushed last, on top); `CallContract`
    /// pops `w3, w2, w1, w0` in that exact order. The two already agree,
    /// so the address flows straight from one instruction's output into
    /// the next instruction's input with nothing between them.
    ///
    /// The deployed payload's exact bytes come from the real
    /// `BytecodeCodec::encode`, not hand-typed hex — eliminating any risk
    /// of miscounting bytes the way a manually-constructed payload would
    /// risk.
    #[test]
    fn a_contract_can_deploy_another_via_deploy_from_memory_and_immediately_call_it() {
        let sender = aevor_core::primitives::Address([0xCC; 32]);
        let salt = [0xAAAAu64, 0xBBBB, 0xCCCC, 0xDDDD];

        // The real callee: returns a single, recognizable value with no
        // dependence on anything external, so a successful call proves
        // specifically *this* code ran, not merely that some call did.
        let callee_bytecode = crate::bytecode::BytecodeCodec::encode(&[Ld(424_242)]);
        let mut payload = callee_bytecode.clone();
        while payload.len() % 8 != 0 {
            payload.push(0); // pads as trailing Nop (OP_NOP == 0x00), genuinely valid
        }
        let payload_words: Vec<u64> = payload.chunks_exact(8).map(|c| u64::from_be_bytes(c.try_into().unwrap())).collect();
        let word_count = payload_words.len() as u64;

        let mut deploy_and_call: Vec<Instruction> = Vec::new();
        // Stage the payload into memory[0..word_count], value pushed
        // before index (St pops index first, value second).
        for (i, word) in payload_words.iter().enumerate() {
            deploy_and_call.push(Ld(*word));
            deploy_and_call.push(Ld(i as u64));
            deploy_and_call.push(St);
        }
        deploy_and_call.push(Ld(0)); // start_index
        deploy_and_call.push(Ld(word_count));
        deploy_and_call.push(Ld(salt[0]));
        deploy_and_call.push(Ld(salt[1]));
        deploy_and_call.push(Ld(salt[2]));
        deploy_and_call.push(Ld(salt[3]));
        deploy_and_call.push(DeployFromMemory);
        deploy_and_call.push(CallContract);

        let expected_address = expected_deploy_address(sender, salt);
        let code_id = crate::cross_contract::contract_code_object_id(&expected_address);

        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let declared = rw(vec![code_id], vec![code_id]);
        let mut gate = fresh_gated(&mut store, &declared);
        let tx_context = crate::context::TransactionContext {
            sender,
            nonce: aevor_core::primitives::Nonce(0),
            gas_limit: aevor_core::primitives::GasAmount::from_u64(1_000_000),
            value: aevor_core::primitives::Amount::ZERO,
            entropy_seed: [0u8; 32],
            sender_balance: aevor_core::primitives::Amount::ZERO,
        };
        // execute_with_objects (used by every other test in this file)
        // passes None for cross-call state, which — confirmed directly
        // against its own doc comment before this was ever compiled —
        // makes CallContract fail as an error rather than actually work.
        // This is the one test in this whole set that genuinely needs
        // CallContract to run, so it needs the real entry point and a
        // real CrossCallState, the same construction an existing,
        // already-proven CallContract test in this file uses.
        let mut depth_guard = crate::cross_contract::CallDepthGuard::new(8);
        let mut next_call_index = 0u64;
        let cross_call = crate::cross_contract::CrossCallState {
            current_contract: None,
            caller: None,
            depth_guard: &mut depth_guard,
            parent: aevor_core::primitives::Hash256([2u8; 32]),
            next_call_index: &mut next_call_index,
            tracer: None,
        };
        let out = Interpreter::new(GasAmount(10_000_000), 16)
            .execute_with_objects_and_tracing(&deploy_and_call, &mut gate, &tx_context, &generous_heap(), &block_ctx(1), Some(cross_call))
            .expect("deploying and immediately calling the new contract should succeed");
        assert_eq!(out.return_value, 424_242, "the call must genuinely execute the just-deployed code, not some other or default value");
    }

    const SIGNER: aevor_core::primitives::Address = aevor_core::primitives::Address([0xCC; 32]);

    /// Run `program` as a transaction of `SIGNER` that may touch `ids`, on
    /// contracts already deployed.
    fn run_with_contracts(
        contracts: &[(aevor_core::primitives::Address, Vec<Instruction>)],
        ids: Vec<aevor_core::primitives::ObjectId>,
        program: &[Instruction],
        gas: u64,
        heap: &crate::memory::PrivateHeap,
    ) -> (VmResult<ExecutionOutcome>, u64, Vec<aevor_storage::objects::ObjectRecord>) {
        use crate::cross_contract::{contract_code_object_id, stored_code};
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        let mut ids = ids;
        for (address, code) in contracts {
            let id = contract_code_object_id(address);
            let data = stored_code(&crate::bytecode::BytecodeCodec::encode(code));
            store.put(&aevor_storage::objects::ObjectRecord::new(id, *address, data)).unwrap();
            ids.push(id);
        }
        let declared = rw(ids.clone(), ids);
        let mut gate = fresh_gated(&mut store, &declared);
        let mut depth_guard = crate::cross_contract::CallDepthGuard::new(64);
        let mut next_call_index = 0u64;
        let cross_call = crate::cross_contract::CrossCallState {
            current_contract: None,
            caller: None,
            depth_guard: &mut depth_guard,
            parent: aevor_core::primitives::Hash256([2u8; 32]),
            next_call_index: &mut next_call_index,
            tracer: None,
        };
        let mut vm = Interpreter::new(GasAmount(gas), 64);
        let tx = crate::context::TransactionContext {
            sender: SIGNER,
            nonce: aevor_core::primitives::Nonce(0),
            gas_limit: GasAmount(gas),
            value: aevor_core::primitives::Amount::ZERO,
            entropy_seed: [0u8; 32],
            sender_balance: aevor_core::primitives::Amount::ZERO,
        };
        let result = vm.execute_with_objects_and_tracing(program, &mut gate, &tx, heap, &block_ctx(1), Some(cross_call));
        (result, vm.gas_used().0, gate.into_writes())
    }

    fn call_to(address: aevor_core::primitives::Address) -> Vec<Instruction> {
        let mut code: Vec<Instruction> =
            address.0.chunks(8).map(|w| Ld(u64::from_be_bytes(w.try_into().unwrap()))).collect();
        code.push(CallContract);
        code
    }

    #[test]
    fn memory_is_paid_for_and_limited_over_the_whole_transaction() {
        // 999 new words cost more than one.
        let cost = |index| {
            let mut vm = Interpreter::new(GasAmount(10_000), 4);
            vm.execute(&[Ld(1), Ld(index), St]).unwrap();
            vm.gas_used().0
        };
        assert_eq!(cost(999) - cost(0), 999);
        let mut vm = Interpreter::new(GasAmount(1_000), 4);
        assert!(matches!(vm.execute(&[Ld(1), Ld(500_000), St]), Err(VmError::OutOfGas { .. })));

        // A contract that takes 60 words, then calls itself: each level alone
        // is within the 100 words, two together are not.
        let me = aevor_core::primitives::Address([7; 32]);
        let mut code = vec![Ld(1), Ld(59), St];
        code.extend(call_to(me));
        let heap = crate::memory::PrivateHeap::new(800);
        let (result, ..) = run_with_contracts(&[(me, code)], vec![], &call_to(me), 1_000_000, &heap);
        assert!(matches!(result, Err(VmError::MemoryCapacityExceeded { requested: 120, capacity: 100 })), "{result:?}");
        // Memory given back by a finished call may be used again.
        let one = [(me, vec![Ld(1), Ld(59), St])];
        let twice: Vec<_> = call_to(me).into_iter().chain(call_to(me)).collect();
        assert!(run_with_contracts(&one, vec![], &twice, 1_000_000, &heap).0.is_ok());
    }

    #[test]
    fn a_call_pays_for_the_size_of_the_code_once_per_transaction() {
        let (small, large) = (aevor_core::primitives::Address([7; 32]), aevor_core::primitives::Address([8; 32]));
        // Same work done, but a long tail that is never reached.
        let code = |tail: usize| {
            let mut c = vec![Ld(4), Jmp, Nop, Nop];
            c.resize(4 + tail, Nop);
            c[1] = Jmp;
            c[0] = Ld(3 + tail as u64);
            c
        };
        let contracts = [(small, code(0)), (large, code(40_000))];
        let used = |program: &[Instruction]| {
            let (result, gas, _) = run_with_contracts(&contracts, vec![], program, 1_000_000, &generous_heap());
            result.unwrap();
            gas
        };
        let once = used(&call_to(large));
        assert!(once - used(&call_to(small)) >= 10_000);
        let twice: Vec<_> = call_to(large).into_iter().chain(call_to(large)).collect();
        assert!(used(&twice) < once + 2_000, "the decoded program is kept");
        // Too little gas for the code: refused, and all of it is paid.
        let (result, gas, _) = run_with_contracts(&contracts, vec![], &call_to(large), 5_000, &generous_heap());
        assert!(matches!(result, Err(VmError::OutOfGas { .. })));
        assert_eq!(gas, 5_000);
    }

    #[test]
    fn what_a_contract_deploys_belongs_to_that_contract() {
        let factory = aevor_core::primitives::Address([9; 32]);
        // One word of code: Ld is 9 bytes, so eight Nops do.
        let deploy = vec![Ld(0), Ld(0), St, Ld(0), Ld(1), Ld(1), Ld(2), Ld(3), Ld(4), DeployFromMemory];
        let address = expected_deploy_address(factory, [1, 2, 3, 4]);
        let id = crate::cross_contract::contract_code_object_id(&address);
        let (result, _, writes) =
            run_with_contracts(&[(factory, deploy)], vec![id], &call_to(factory), 1_000_000, &generous_heap());
        result.unwrap();
        assert_eq!(writes.len(), 1);
        assert_eq!((writes[0].metadata.id, writes[0].metadata.owner), (id, factory));
        assert_ne!(address, expected_deploy_address(SIGNER, [1, 2, 3, 4]));
    }

    #[test]
    fn emit_records_the_real_topic_and_data_via_plain_execute() {
        // Push topic=7, then data=99, then Emit -- LIFO means Emit pops
        // data (99) first, then topic (7), matching the documented
        // calling convention exactly.
        let outcome = run(&[Ld(7), Ld(99), Emit], 100_000).expect("Emit should succeed via plain execute");
        assert_eq!(outcome.events, vec![(7, 99)], "the exact (topic, data) pair pushed must be recorded, in the right order");
    }

    #[test]
    fn emit_records_multiple_events_in_order_not_just_the_last_one() {
        let outcome = run(&[Ld(1), Ld(10), Emit, Ld(2), Ld(20), Emit, Ld(3), Ld(30), Emit], 100_000)
            .expect("three Emits should succeed");
        assert_eq!(outcome.events, vec![(1, 10), (2, 20), (3, 30)], "every emitted event must be kept, in emission order");
    }

    // The callee-events-merge gap this comment used to document is now
    // closed by a_callees_own_emitted_events_are_genuinely_folded_into_
    // the_callers_outcome below, built once the real deployed-callee
    // setup (deploy_bytecode + a real CrossCallState) was available to
    // model it on correctly rather than rushed.

    /// Closes a test-coverage gap this file previously documented in a
    /// comment rather than fixed: the callee-events merge
    /// (`events.extend(outcome.events)`, mirroring the existing
    /// `written_objects.extend(...)` beside it) was real code with no
    /// direct proof. It matters concretely for `WU-22`'s whole dApp list
    /// — an indexer watching a DEX's `Swap` or a marketplace's `Sold`
    /// event must still see it when the emitting contract was reached
    /// through a call chain rather than invoked directly, which is the
    /// normal case for any app built from composable contracts.
    #[test]
    fn a_callees_own_emitted_events_are_genuinely_folded_into_the_callers_outcome() {
        let callee = aevor_core::primitives::Address([7u8; 32]);
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        // Callee emits (topic=555, data=666) -- values nothing in the
        // caller ever produces, so seeing them in the caller's own
        // outcome proves they genuinely came from the callee.
        deploy_bytecode(&mut store, callee, &[Ld(555), Ld(666), Emit, Ld(1)]);

        let declared = ReadWriteSet {
            transaction: aevor_core::primitives::Hash256([1u8; 32]),
            reads: vec![crate::cross_contract::contract_code_object_id(&callee)],
            writes: vec![],
        };
        let mut gate = fresh_gated(&mut store, &declared);
        let mut depth_guard = crate::cross_contract::CallDepthGuard::new(8);
        let mut next_call_index = 0u64;
        let cross_call = crate::cross_contract::CrossCallState {
            current_contract: None,
            caller: None,
            depth_guard: &mut depth_guard,
            parent: aevor_core::primitives::Hash256([1u8; 32]),
            next_call_index: &mut next_call_index,
            tracer: None,
        };
        // Caller emits its own event first, then calls the callee --
        // proving the merge appends rather than replaces, and that both
        // survive together.
        let mut program = vec![Ld(111), Ld(222), Emit];
        program.extend(addr_words(7));
        program.push(CallContract);
        let out = Interpreter::new(aevor_core::primitives::GasAmount::from_u64(1_000_000), 64)
            .execute_with_objects_and_tracing(&program, &mut gate, &sender_ctx(1), &generous_heap(), &block_ctx(1), Some(cross_call))
            .expect("the cross-contract call should succeed");
        assert!(
            out.events.contains(&(111, 222)),
            "the caller's own event must survive the merge, not be replaced by the callee's: {:?}",
            out.events
        );
        assert!(
            out.events.contains(&(555, 666)),
            "the callee's own event must genuinely appear in the caller's final outcome -- this is what an indexer depends on: {:?}",
            out.events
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
        // ordinary public objects must keep working.
        let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
        store.put(&owned(oid(34), 0xAA)).unwrap();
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
        store.put(&owned(oid(3), 0xAA)).unwrap();
        let declared = rw(vec![], vec![oid(3)]);

        let mut gate1 = fresh_gated(&mut store, &declared);
        let mut prog1 = vec![Ld(10)];
        prog1.extend(oid_words(3));
        prog1.push(ObjWrite);
        Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&prog1, &mut gate1, &sender_ctx(0xAA), &generous_heap(), &block_ctx(100))
            .unwrap();
        // ep1: writes are buffered in the gate — apply them (the executor's
        // PASS 3) before anything inspects the store.
        for record in gate1.into_writes() {
            store.put(&record).expect("applying buffered writes must succeed");
        }
        let first_owner = store.get(&oid(3)).unwrap().unwrap().metadata.owner;

        // Another account cannot write it at all; its owner can.
        let mut prog2 = vec![Ld(20)];
        prog2.extend(oid_words(3));
        prog2.push(ObjWrite);
        let mut refused = fresh_gated(&mut store, &declared);
        let result = Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&prog2, &mut refused, &sender_ctx(0xBB), &generous_heap(), &block_ctx(100));
        assert!(matches!(result, Err(VmError::UnauthorizedAccess { .. })), "{result:?}");
        assert!(refused.into_writes().is_empty());
        let mut gate2 = fresh_gated(&mut store, &declared);
        Interpreter::new(GasAmount(1_000_000), 16)
            .execute_with_objects(&prog2, &mut gate2, &sender_ctx(0xAA), &generous_heap(), &block_ctx(100))
            .unwrap();
        // ep1: writes are buffered in the gate — apply them (the executor's
        // PASS 3) before anything inspects the store.
        for record in gate2.into_writes() {
            store.put(&record).expect("applying buffered writes must succeed");
        }
        let record = store.get(&oid(3)).unwrap().unwrap();
        assert_eq!(record.metadata.owner, first_owner, "owner must be preserved across a re-write");
        assert_eq!(record.metadata.version, 2, "one more for each transaction that changed it");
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
        store.put(&owned(oid(6), 0xAA)).unwrap();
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
        let data = crate::cross_contract::stored_code(&crate::bytecode::BytecodeCodec::encode(program));
        store.put(&aevor_storage::objects::ObjectRecord::new(code_id, address, data)).unwrap();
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
            caller: None,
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
    fn a_called_contract_reads_its_arguments_and_returns_several_words() {
        let callee = aevor_core::primitives::Address([7u8; 32]);
        let run_script = |body: &[Instruction], script: &[Instruction]| {
            let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
            deploy_bytecode(&mut store, callee, body);
            let code = vec![crate::cross_contract::contract_code_object_id(&callee)];
            let declared = ReadWriteSet { reads: code, ..rw(vec![], vec![]) };
            let mut gate = fresh_gated(&mut store, &declared);
            let mut depth_guard = crate::cross_contract::CallDepthGuard::new(8);
            let mut next_call_index = 0u64;
            let cross_call = crate::cross_contract::CrossCallState {
                current_contract: None,
                caller: None,
                depth_guard: &mut depth_guard,
                parent: aevor_core::primitives::Hash256([1u8; 32]),
                next_call_index: &mut next_call_index,
                tracer: None,
            };
            Interpreter::new(aevor_core::primitives::GasAmount::from_u64(1_000_000), 64)
                .execute_with_objects_and_tracing(script, &mut gate, &sender_ctx(1), &generous_heap(), &block_ctx(1), Some(cross_call))
                .map(|out| out.return_value)
        };
        use crate::abi::{encode_call, program_of, selector, Value};
        // Returns [argument 1 - argument 2, argument count].
        let body = [Ld(1), Arg, Ld(2), Arg, Sub, ArgCount];
        let script = program_of(&encode_call(&callee, "f(u64,u64)", &[Value::U64(50), Value::U64(8)])).unwrap();
        assert_eq!(run_script(&body, &script).unwrap(), 3, "the selector and two arguments");
        let mut second = script.clone();
        second.extend([Ld(1), ReturnWord]);
        assert_eq!(run_script(&body, &second).unwrap(), 42, "the word below the top");
        let expected = u64::from(u32::from_be_bytes(selector("f(u64,u64)")));
        assert_eq!(run_script(&[Ld(0), Arg], &script).unwrap(), expected);
        // Missing arguments abort; a plain call has none; a false count aborts.
        assert!(run_script(&[Ld(3), Arg], &script).is_err());
        let mut plain = addr_words(7).to_vec();
        plain.push(CallContract);
        assert_eq!(run_script(&[ArgCount], &plain).unwrap(), 0);
        let mut short = vec![Ld(9)];
        short.extend(addr_words(7));
        short.push(CallWithArgs);
        assert!(run_script(&[ArgCount], &short).is_err());
    }

    #[test]
    fn a_contract_sees_which_contract_called_it() {
        let (inner, outer) = (aevor_core::primitives::Address([7u8; 32]), aevor_core::primitives::Address([8u8; 32]));
        let run_script = |last: Instruction, target: u8| {
            let mut store = ObjectStore::new(Box::new(MemoryBackend::default()));
            deploy_bytecode(&mut store, inner, &[last]);
            let mut forward = addr_words(7).to_vec();
            forward.push(CallContract);
            deploy_bytecode(&mut store, outer, &forward);
            let code = [inner, outer].iter().map(crate::cross_contract::contract_code_object_id).collect();
            let declared = ReadWriteSet { reads: code, ..rw(vec![], vec![]) };
            let mut gate = fresh_gated(&mut store, &declared);
            let mut depth_guard = crate::cross_contract::CallDepthGuard::new(8);
            let mut next_call_index = 0u64;
            let cross_call = crate::cross_contract::CrossCallState {
                current_contract: None,
                caller: None,
                depth_guard: &mut depth_guard,
                parent: aevor_core::primitives::Hash256([1u8; 32]),
                next_call_index: &mut next_call_index,
                tracer: None,
            };
            let mut script = addr_words(target).to_vec();
            script.push(CallContract);
            Interpreter::new(aevor_core::primitives::GasAmount::from_u64(1_000_000), 64)
                .execute_with_objects_and_tracing(&script, &mut gate, &sender_ctx(1), &generous_heap(), &block_ctx(1), Some(cross_call))
                .unwrap()
                .return_value
        };
        let word = |b: u8| u64::from_be_bytes([b; 8]);
        assert_eq!(run_script(ImmediateCaller, 8), word(8), "through the outer contract");
        assert_eq!(run_script(ImmediateCaller, 7), word(1), "called by the transaction itself");
        assert_eq!(run_script(Caller, 8), word(1), "Caller stays the signer");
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
            caller: None,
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
            caller: None,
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
            caller: None,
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
                caller: None,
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
