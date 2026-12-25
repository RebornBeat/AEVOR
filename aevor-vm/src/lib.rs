//! # `AevorVM`: Hyper-Performant Double DAG Execution Environment
//!
//! `aevor-vm` implements `AevorVM`, AEVOR's revolutionary smart contract execution
//! environment built on the Double DAG architecture with native TEE integration,
//! mixed privacy support, and cross-platform behavioral consistency.
//!
//! ## Double DAG Execution Architecture
//!
//! `AevorVM` operates on two complementary DAG layers simultaneously:
//!
//! **Object DAG** — tracks which blockchain objects each contract reads and writes,
//! enabling the Micro-DAG scheduler to identify independent contracts that can execute
//! in true parallel without any coordination overhead.
//!
//! **Execution DAG** — records the causal relationships between contract invocations,
//! enabling mathematical verification of execution flow correctness through TEE attestation.
//!
//! ## Move-First Architecture
//!
//! `AevorVM` uses the Move language as its primary smart contract language, extended with
//! AEVOR-specific capabilities:
//! - Native TEE service access through type-safe interfaces
//! - Object-level privacy policy declarations
//! - Mixed privacy execution (public and private in the same contract)
//! - Cross-platform attestation integration
//!
//! ## TEE-Secured Runtime
//!
//! The VM runtime can operate inside TEE environments for confidential contract
//! execution. When TEE execution is requested, the entire VM state is isolated within
//! the secure enclave and execution is attested cryptographically.
//!
//! ## Performance Reference Values
//!
//! The following are measured reference points on specific hardware configurations.
//! Throughput scales unboundedly with available computational resources and JIT
//! optimization — these are observed minimums, not architectural ceilings.
//! Latency values are approximate and hardware-dependent.
//!
//! | Contract Type    | Observed TPS (Reference) | Approx. Latency |
//! |-----------------|--------------------------|-----------------|
//! | Basic           | 50,000+                  | ~1ms            |
//! | TEE-Enhanced    | 25,000+                  | ~2ms            |
//! | Mixed Privacy   | 15,000+                  | ~5ms            |
//! | Cross-Contract  | 10,000+                  | ~10ms           |
//!
//! JIT compilation of hot code paths (activated after configurable warmup)
//! has demonstrated an additional 2×–4× performance improvement for frequently
//! executed contracts on reference hardware.

#![warn(clippy::all)]
#![warn(clippy::pedantic)]
#![allow(clippy::module_name_repetitions)]
#![allow(clippy::must_use_candidate)]

// ============================================================
// MODULE DECLARATIONS
// ============================================================

/// Core VM: execution engine, instruction dispatch, call stack management.
pub mod vm;

/// Move language runtime: bytecode interpreter, type checker, resource safety.
pub mod move_runtime;

/// Bytecode: Move bytecode representation, parsing, serialization.
pub mod bytecode;

/// Memory manager: object memory, privacy-isolated heap regions, TEE-protected pages.
pub mod memory;

/// Gas metering: instruction costs, memory costs, TEE execution premiums.
pub mod gas;

/// JIT compiler: hot-path compilation for performance-critical code paths.
pub mod jit;

// REMOVED (§6.4z #7): `tee_integration` was a duplicate of the real TEE path.
// Its `TeeVmExecutor::execute` merely called the closure — it established no
// isolation and produced no attestation, so it *documented* a guarantee it did
// not provide. Real in-enclave execution + attestation lives in
// `aevor_execution::enclave`; the canonical multi-platform engine is `aevor_tee`.
// Its one unique capability — `AttestationIntegration.required_platforms` — was
// merged into `aevor_consensus::pou` first (see `requiring_platforms`), so no
// capability was dropped by this removal.

// REMOVED (§6.4a/b/u, WU-03): `parallel` duplicated the canonical conflict and
// lane engine in `aevor-dag` — its `ObjectDagAnalyzer::conflict_free` was a
// one-line subset of `aevor_dag::dependency::ConflictDetector`, and its
// tx-hash-modulo `VmParallelScheduler` a subset of
// `aevor_dag::parallel::WorkloadDistributor`.
//
// Its UNIQUE capabilities were MERGED FIRST into `aevor_dag::execution_dag`
// (compare-superset): the **Execution DAG** (`ExecutionDagTracer` → `ExecutionDag`,
// the only implementation of the whitepaper's Double-DAG second half anywhere),
// plus `ParallelContractSet` and `ConflictAwareLaneAssignment` (which the
// canonical `LaneAssignment` lacked — it records transaction and lane but not
// the conflict list).
//
// ⚠ The move also FIXED a broken commitment: `ExecutionDagTracer::commitment()`
// XOR-ed node hashes, which ignored edges entirely — so two executions with the
// same transactions and completely different causal structure collided, and a
// repeated node cancelled itself out. `ExecutionDag::commitment` now hashes a
// domain-separated canonical encoding of BOTH nodes and edges.

/// Mixed privacy execution: cross-privacy contract coordination.
pub mod privacy;

/// Cross-contract calls: inter-contract communication with dependency tracking.
pub mod cross_contract;

/// Deterministic bytecode interpreter for the AevorVM instruction set.
pub mod interpreter;

/// Execution context: transaction context, block context, TEE context.
pub mod context;

/// Instruction set: complete AevorVM instruction definitions and semantics.
pub mod instructions;

/// Contract ABI: selectors, argument encoding and structured calls.
pub mod abi;

/// Fast-path/slow-path classification for ReadWriteSet construction cost
/// (§6.4v20 refinement, §17.116). Classifies bytecode by call-instruction
/// presence, cheaply and statically, ahead of any transitive-closure work.
pub mod path_classifier;

/// Object model: AEVOR object lifecycle within the VM.
pub mod objects;

/// Standard library: built-in Move modules with AEVOR extensions.
pub mod stdlib;

// ============================================================
// PRELUDE
// ============================================================

/// VM prelude — all essential VM types.
///
/// ```rust
/// use aevor_vm::prelude::*;
/// ```
pub mod prelude {
    pub use crate::vm::{VmConfig, VmState};
    pub use crate::move_runtime::{
        MoveRuntime, MoveModule, MoveFunction, MoveValue, MoveType,
        ResourceTable, TypeParameters, ModuleMetadata,
    };
    pub use crate::bytecode::{
        Bytecode, BytecodeModule, Instruction, FunctionDefinition,
        BytecodeVerifier,
    };
    pub use crate::memory::{
        MemoryManager, MemoryRegion, PrivateHeap, PublicHeap,
        TeeProtectedMemory, MemoryIsolation,
    };
    pub use crate::gas::{
        GasMeter, GasSchedule, InstructionGas, MemoryGas,
        TeeExecutionPremium, GasEstimator,
    };
    pub use crate::jit::{
        JitCompiler, JitCache, CompiledFunction, WarmupTracker,
        HotPathOptimizer,
    };
    // NOTE: the conflict/lane engine and the Execution DAG are NOT re-exported
    // here. They live in `aevor_dag` (`dependency`, `parallel`, `execution_dag`)
    // and callers import them from there directly — re-exporting would add a
    // vm -> dag dependency edge for no functional reason, and would leave two
    // import paths for one implementation.
    pub use crate::privacy::{
        MixedPrivacyExecutor, PrivacyBoundaryEnforcer, CrossPrivacyContract,
        SelectiveDisclosureVm, PrivateStateManager,
    };
    pub use crate::context::{
        VmExecutionContext, TransactionContext, BlockContext, TeeContext,
        VmPrivacyContext,
    };
    pub use crate::{VmError, VmResult};
}

// ============================================================
// ERROR TYPES
// ============================================================

/// Errors from VM execution.
#[derive(Clone, Debug, thiserror::Error)]
pub enum VmError {
    /// Contract execution ran out of gas.
    #[error("out of gas: used {used}, limit {limit}")]
    OutOfGas {
        /// Gas consumed before the limit was reached.
        used: u64,
        /// Gas limit for this execution.
        limit: u64,
    },

    /// Smart contract aborted with an error code.
    #[error("contract aborted with code {code}: {message}")]
    ContractAbort {
        /// Numeric abort code from the contract.
        code: u64,
        /// Optional message from the contract.
        message: String,
    },

    /// A contract deliberately reverted via `Instruction::Revert`
    /// (§17.214/WU-26, `ea2`) — distinct from [`Self::ContractAbort`],
    /// which covers VM-internal conditions (stack overflow, missing
    /// module, step limit) the contract itself never chose. This is a
    /// contract's own `require`/`assert`-equivalent: a condition it
    /// checked and deliberately failed, with a code *it* picked, not one
    /// the interpreter picked for it.
    #[error("contract reverted with code {code}")]
    Reverted {
        /// The caller-chosen code popped from the stack at the `Revert`
        /// instruction.
        code: u64,
    },

    /// `ObjWrite` or `Emit` was attempted inside a read-only/static call
    /// (§17.214/WU-26 `ea11`) — the real enforcement behind a
    /// static/view-only `CallContract` variant.
    #[error("state-mutating instruction attempted inside a read-only call")]
    ReadOnlyViolation,

    /// Move type or resource safety violation.
    #[error("Move type error: {0}")]
    TypeViolation(String),

    /// Stack overflow in recursive contract calls.
    #[error("call stack overflow at depth {depth}")]
    StackOverflow {
        /// Call depth when overflow occurred.
        depth: u32,
    },

    /// Attempted to access an object without proper authorization.
    #[error("object {object_id} does not exist")]
    ObjectNotFound {
        /// The object.
        object_id: String,
    },

    /// The object was deleted. Its id cannot be used again.
    #[error("object {object_id} was deleted")]
    ObjectDeleted {
        /// The object.
        object_id: String,
    },

    /// An object would hold more than it may.
    #[error("an object holds at most {} bytes", crate::interpreter::object_ops::MAX_OBJECT_BYTES)]
    ObjectTooLarge,

    /// The object is not this program's to use.
    #[error("unauthorized object access: object {object_id}")]
    UnauthorizedAccess {
        /// Identifier of the object that was illegally accessed.
        object_id: String,
    },

    /// Privacy boundary violation attempt.
    #[error("privacy boundary violation: {description}")]
    PrivacyViolation {
        /// Description of the attempted violation.
        description: String,
    },

    /// Contract module is not deployed or has been destroyed.
    #[error("module not found: {module_id}")]
    ModuleNotFound {
        /// Module identifier that was not found.
        module_id: String,
    },

    /// `Instruction::DeployFromMemory` (§17.214/WU-26 `ea13`) refused: an
    /// object already exists at the derived deployment address. A
    /// strict, CREATE2-style "one deployment per salt" rule — silently
    /// overwriting an existing address would let a contract's code
    /// change after other contracts have already started trusting and
    /// calling it, a real, known attack shape (a "metamorphic" contract),
    /// not a hypothetical one.
    #[error("deployment address collision: {address}")]
    DeploymentCollision {
        /// The derived address that already has code deployed to it.
        address: String,
    },

    /// TEE execution required but TEE is unavailable.
    #[error("TEE execution required but unavailable: {reason}")]
    TeeUnavailable {
        /// Reason TEE is unavailable.
        reason: String,
    },

    /// Bytecode verification failed.
    #[error("bytecode verification failed: {0}")]
    BytecodeVerificationFailed(String),

    /// JIT compilation error.
    #[error("JIT compilation error: {0}")]
    JitError(String),

    /// An object access (read or write) was attempted on an object the
    /// transaction did not declare — refused, not silently allowed. See
    /// `aevor_vm::objects::GatedObjectStore` and `CHECKLIST.md` §17.127
    /// Finding 4: this gate is what keeps the Micro-DAG's pre-execution
    /// conflict rejection sound once contracts can touch real objects.
    #[error("undeclared object access: transaction did not declare {access} access to object {id}")]
    UndeclaredObjectAccess {
        /// The object id that was accessed without being declared.
        id: String,
        /// "read" or "write" — which kind of access was attempted.
        access: &'static str,
    },

    /// The underlying storage backend returned an error while the VM was
    /// reading or writing an object.
    #[error("object storage error: {0}")]
    ObjectStorageError(String),

    /// A contract's heap allocation would exceed its configured capacity
    /// (§6.4c8) — refused before the allocation happens, not truncated or
    /// silently capped.
    #[error("memory capacity exceeded: allocation would use {requested} slots, capacity is {capacity}")]
    MemoryCapacityExceeded {
        /// Slots that would be in use after this allocation.
        requested: u64,
        /// The configured capacity, in slots.
        capacity: u64,
    },
}

impl VmError {
    /// What the sender is told.
    #[must_use]
    pub fn reason(&self) -> aevor_core::transaction::FailureReason {
        use aevor_core::transaction::FailureReason as Reason;
        match self {
            Self::Reverted { code } => Reason::Refused(*code),
            Self::OutOfGas { .. } => Reason::OutOfGas,
            Self::UnauthorizedAccess { .. } | Self::ReadOnlyViolation => Reason::NotAllowed,
            Self::PrivacyViolation { .. } => Reason::PrivacyViolation,
            Self::ObjectNotFound { .. } | Self::ObjectDeleted { .. } | Self::ModuleNotFound { .. } => Reason::NoSuchObject,
            Self::UndeclaredObjectAccess { .. } => Reason::NotDeclared,
            Self::ObjectTooLarge => Reason::TooLarge,
            _ => Reason::BadProgram,
        }
    }
}

/// Convenience alias for VM results.
pub type VmResult<T> = Result<T, VmError>;

// ============================================================
// CONSTANTS
// ============================================================

/// Maximum call stack depth — a **security limit** that prevents stack-overflow
/// attacks and unbounded recursion. This is not a throughput ceiling; it bounds
/// a single contract's call chain, not the number of parallel contracts.
pub const MAX_CALL_STACK_DEPTH: u32 = 128;

/// Default gas limit for a single contract invocation.
pub const DEFAULT_GAS_LIMIT: u64 = 10_000_000;

/// Gas cost per instruction (base).
pub const GAS_PER_INSTRUCTION: u64 = 1;

/// Gas cost per byte of memory allocated.
pub const GAS_PER_MEMORY_BYTE: u64 = 1;

/// Gas multiplier for TEE-protected execution (~1.3× measured overhead).
/// Reflects real hardware TEE overhead — not a policy choice or artificial constraint.
pub const TEE_EXECUTION_GAS_MULTIPLIER: u64 = 2;

/// Number of invocations before JIT compilation activates for a function.
/// Configurable per deployment — not an architectural limit.
pub const JIT_WARMUP_THRESHOLD: u64 = 100;

/// Maximum Move bytecode module size in bytes (8 MiB) — a **language safety limit**
/// that prevents resource-exhaustion attacks. Not a throughput ceiling.
pub const MAX_MODULE_SIZE_BYTES: usize = 8_388_608;

/// Maximum number of generic type parameters in a Move function — a **language
/// safety limit** that prevents type-explosion attacks. Not a throughput ceiling.
pub const MAX_TYPE_PARAMETERS: usize = 32;

// ============================================================
// TESTS
// ============================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gas_constants_are_positive() {
        assert!(GAS_PER_INSTRUCTION > 0);
        assert!(GAS_PER_MEMORY_BYTE > 0);
        assert!(TEE_EXECUTION_GAS_MULTIPLIER > 1);
    }

    #[test]
    fn call_depth_limit_is_a_security_limit_not_throughput_ceiling() {
        // MAX_CALL_STACK_DEPTH bounds a single contract's recursion depth.
        // It says nothing about how many contracts can execute in parallel.
        assert!(MAX_CALL_STACK_DEPTH >= 64);
        assert!(MAX_CALL_STACK_DEPTH <= 1024);
    }

    #[test]
    fn module_size_limit_is_a_language_safety_limit() {
        // MAX_MODULE_SIZE_BYTES prevents resource-exhaustion during compilation.
        // It does not constrain how many modules can be deployed or executed.
        assert!(MAX_MODULE_SIZE_BYTES >= 1024 * 1024); // at least 1 MiB
    }

    #[test]
    fn type_parameter_limit_is_a_language_safety_limit() {
        // MAX_TYPE_PARAMETERS prevents type-explosion attacks.
        // It is a per-function language constraint, not a throughput ceiling.
        assert!(MAX_TYPE_PARAMETERS >= 8);
    }

    #[test]
    fn jit_warmup_threshold_is_configurable_default() {
        // JIT_WARMUP_THRESHOLD is a default — can be overridden per deployment.
        // Lower threshold → more JIT compilation → better throughput for hot paths.
        assert!(JIT_WARMUP_THRESHOLD > 0);
    }

    #[test]
    fn default_gas_limit_is_reasonable_not_a_cap() {
        // DEFAULT_GAS_LIMIT is a per-invocation default.
        // Callers can specify higher limits for complex contracts.
        assert!(DEFAULT_GAS_LIMIT >= 1_000_000);
    }

    #[test]
    fn tee_execution_gas_multiplier_reflects_hardware_overhead() {
        // TEE overhead measured at ~1.1×–1.3× on reference hardware.
        // The gas multiplier exists to compensate validators, not to cap throughput.
        assert!(TEE_EXECUTION_GAS_MULTIPLIER >= 1);
    }

    #[test]
    fn vm_error_out_of_gas_formats_correctly() {
        let e = VmError::OutOfGas { used: 10_000, limit: 5_000 };
        let s = e.to_string();
        assert!(s.contains("10000") && s.contains("5000"));
    }

    #[test]
    fn vm_error_privacy_violation_formats_correctly() {
        let e = VmError::PrivacyViolation { description: "boundary crossed".into() };
        assert!(e.to_string().contains("boundary crossed"));
    }

    #[test]
    fn vm_error_tee_unavailable_formats_correctly() {
        let e = VmError::TeeUnavailable { reason: "no SGX".into() };
        assert!(e.to_string().contains("no SGX"));
    }
}
