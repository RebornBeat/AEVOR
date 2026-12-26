//! The shared AEVOR IR (`m6`, §17.202) — the LLVM-style target every
//! language frontend lowers to before targeting `aevor-vm`'s canonical
//! bytecode.
//!
//! **Why a shared IR, not five bytecode emitters.** Each frontend (Move,
//! Rust eDSL, WASM, Solidity/EVM, an optional AEVOR-native language) only
//! needs to solve "parse and type-check *this* source language, then
//! produce this one shared tree." The tree-to-bytecode lowering — local
//! variable slot allocation, control-flow-to-jump-target resolution,
//! object access encoding, privacy/TEE enforcement — is written exactly
//! once, here, and every frontend gets it for free. This is what makes
//! "equivalent programs in any language produce equivalent bytecode
//! behaviour" (`m19`) achievable at all: there is only one place that
//! bytecode behavior is defined.
//!
//! **Deliberately untyped, matching the bytecode it targets.** Every
//! value `aevor-vm`'s interpreter operates on is a 64-bit word — the IR
//! does not invent a richer type system on top of that. Each frontend's
//! own type-checker verifies *its source language's* type rules (Move's
//! resource types, Rust's borrow rules, Solidity's account model, etc.)
//! before ever producing IR; by the time a tree reaches this crate, it is
//! already known-well-typed by the frontend that built it. The IR's job
//! is structure — control flow, object access, TEE calls, privacy
//! declarations — not re-deriving type safety a frontend already proved.

use serde::{Deserialize, Serialize};

pub mod lower;
pub mod verify;

/// A local variable slot index within a function.
pub type LocalIndex = u32;

/// A same-module function index (for `Call`, matching `aevor-vm`'s own
/// `Instruction::Call`, which calls by index, not by name).
pub type FunctionIndex = u32;

/// Binary operators — the direct IR-level counterpart of every real
/// binary `aevor-vm` instruction added in the ISA expansion (`m3`,
/// §17.202), so lowering is a straight one-to-one mapping, not a
/// synthesis step that could silently diverge per frontend.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum IrBinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Eq,
    Lt,
    Gt,
}

/// Unary operators.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum IrUnOp {
    Not,
}

/// An object identifier expression — four IR expressions, each expected
/// to evaluate to one 64-bit word, matching exactly how `ObjRead`/
/// `ObjWrite`/`CallContract` already encode a 256-bit id/address as four
/// stack words (big-endian, most-significant word first). A frontend
/// that only ever works with constant object ids can express each word
/// as an `IrNode::IntLiteral`; one that computes an id at runtime (e.g.
/// hashing a value) can express any of the four as a real expression.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrObjectId {
    pub words: [Box<IrNode>; 4],
}

impl IrObjectId {
    /// The four words, most significant first.
    pub fn nodes(&self) -> impl Iterator<Item = &IrNode> {
        self.words.iter().map(|word| &**word)
    }
}

/// One IR node — an expression or a statement (the IR does not
/// distinguish the two: every node evaluates to one or more words, see
/// [`IrModule::words`], and a statement is simply a node whose words are
/// discarded).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum IrNode {
    /// A literal 64-bit integer constant.
    IntLiteral(u64),
    /// Read a local variable slot's current value.
    LocalGet(LocalIndex),
    /// Evaluate `value`, store it into a local slot, and yield that same
    /// value (so `let x = (y = 5)` composes the way C-family assignment
    /// expressions do — a frontend that only wants statement-level
    /// assignment can simply discard the yielded value).
    LocalSet(LocalIndex, Box<IrNode>),
    /// A binary operation over two evaluated operands.
    BinOp(IrBinOp, Box<IrNode>, Box<IrNode>),
    /// A unary operation over one evaluated operand.
    UnOp(IrUnOp, Box<IrNode>),
    /// Evaluate `cond`; if non-zero, evaluate and yield `then_branch`'s
    /// last node's value (or 0 if empty); otherwise `else_branch`'s.
    If {
        cond: Box<IrNode>,
        then_branch: Vec<IrNode>,
        else_branch: Vec<IrNode>,
    },
    /// Evaluate `body` repeatedly while `cond` is non-zero. Yields 0 —
    /// loops are executed for effect (object writes, local mutation),
    /// not for a resulting value.
    While { cond: Box<IrNode>, body: Vec<IrNode> },
    /// Return from the current function, optionally with a value (a bare
    /// `Return(None)` returns 0, matching a function whose caller expects
    /// no meaningful result).
    Return(Option<Box<IrNode>>),
    /// Read a persisted object's value (`m7` — the object model).
    ObjectRead(IrObjectId),
    /// Replace what an existing object holds with `value`.
    ObjectWrite { id: IrObjectId, value: Box<IrNode> },
    /// Create an object from local slots, `start_index` being the first and
    /// `bytes` its length. See `aevor-vm`'s `ObjCreate` for `flags`. Yields its
    /// id as four words.
    ObjectCreate { owner: IrObjectId, kind: Box<IrNode>, flags: Box<IrNode>, start_index: Box<IrNode>, bytes: Box<IrNode> },
    /// Give an object to `owner`.
    ObjectHandOver { id: IrObjectId, owner: IrObjectId },
    /// Delete an object. It stays, marked as deleted.
    ObjectDelete(IrObjectId),
    /// The word at `index` of an object.
    ObjectReadAt { id: IrObjectId, index: Box<IrNode> },
    /// Change the word at `index` of an object, which grows if needed.
    ObjectWriteAt { id: IrObjectId, index: Box<IrNode>, value: Box<IrNode> },
    /// One word about an object; the fields are those of `aevor-vm`'s `ObjInfo`.
    ObjectInfo { id: IrObjectId, field: Box<IrNode> },
    /// The word at `index` of an object that the transaction only looks at, wherever it is at
    /// home. It may be out of date; see `aevor-vm`'s `LookAt`.
    ObjectLookAt { id: IrObjectId, index: Box<IrNode> },
    /// As [`Self::ObjectInfo`], for such an object.
    ObjectLookInfo { id: IrObjectId, field: Box<IrNode> },
    /// Read a key of the running contract's own storage; 0 if never written.
    SlotRead(IrObjectId),
    /// Write a key of the running contract's own storage.
    SlotWrite { key: IrObjectId, value: Box<IrNode> },
    /// Call another deployed contract by address, recursively executing
    /// its bytecode (Subject 6 / WU-23's `CallContract`, reused here
    /// rather than re-invented — every frontend gets real,
    /// already-proven cross-contract calls for free).
    CallContract(IrObjectId),
    /// Call another contract with arguments: every word the `args` leave on the
    /// stack, in order. The first is the function selector by convention.
    CallWithArgs { address: IrObjectId, args: Vec<IrNode> },
    /// An argument word of the current call, by index.
    Arg(Box<IrNode>),
    /// How many argument words the current call has.
    ArgCount,
    /// A word of what the last call left on its stack, 0 being the top.
    ReturnWord(Box<IrNode>),
    /// Call another function of this module. The words of `args` become its
    /// parameters, in order; it yields the function's `return_count` words.
    Call { function: FunctionIndex, args: Vec<IrNode> },
    /// Push the current block height (real time-based contract logic —
    /// deadlines, vesting, time-locks).
    CurrentHeight,
    /// The chain's own time in seconds; see `aevor-vm`'s `CurrentTime`.
    CurrentTime,
    /// Push the calling address as four stack words (§17.214/WU-26 `ea1`
    /// — `aevor-vm`'s `Caller`), the same wide/multi-word encoding
    /// [`IrObjectId`] already uses for a 256-bit value. Documented
    /// exception to "one node, one value": this yields four words, not
    /// one — matching the raw bytecode instruction it lowers to exactly,
    /// since the IR's own stated job is structure, not inventing a richer
    /// value model on top of what the VM does.
    ///
    /// **Deliberately no dedicated "compare caller against an address"
    /// combinator yet.** A correct 4-word-deep stack comparison needs
    /// scratch memory slots allocated relative to the function's own
    /// `local_count` (so they can't collide with real locals) — a real
    /// design decision in its own right, not something to bolt on
    /// alongside six new primitives. Until it exists, a frontend (or a
    /// hand-constructed `IrModule`, following the reference contract's own
    /// discipline) composes the comparison itself via `LocalSet`/
    /// `LocalGet` as scratch storage plus `Eq`/`And` — proven to work this
    /// way by the reference ownership-check contract, not merely asserted.
    Caller,
    /// Push the address that called this contract directly (`aevor-vm`'s
    /// `ImmediateCaller`), as four stack words like [`IrNode::Caller`].
    ImmediateCaller,
    /// Evaluate `code`, then abort the current call with it as the
    /// reason (§17.214/WU-26 `ea2` — `aevor-vm`'s `Revert`) — a
    /// contract's own `require`/`assert` equivalent, distinct from a VM-
    /// internal `ContractAbort`. Never yields a value; the call unwinds.
    Revert(Box<IrNode>),
    /// Push the current block's consensus round (§17.214/WU-26 `ea6` —
    /// `aevor-vm`'s `BlockRound`). Named for what it actually is, a
    /// logical round counter, not a wall-clock timestamp nothing in this
    /// codebase tracks.
    BlockRound,
    /// Push the current chain id (§17.214/WU-26 `ea7`).
    ChainId,
    /// Push the calling transaction's own value as two stack words, high
    /// word first (§17.214/WU-26 `ea5` — `aevor-vm`'s `TxValue`; a 128-bit
    /// `Amount` does not fit one 64-bit word, the same reason
    /// [`IrNode::Caller`] is a documented multi-word exception).
    TxValue,
    /// Push the gas remaining in the current call (§17.214/WU-26 `ea8`).
    GasRemaining,
    /// Push the current batch's real, deterministic entropy seed as four
    /// stack words (§17.214/WU-26 `ea9` — `aevor-vm`'s `Entropy`). Shared
    /// across every transaction in the same batch, on purpose — see
    /// `Instruction::Entropy`'s own doc for what that does and doesn't
    /// mean for a contract wanting per-call uniqueness.
    Entropy,
    /// Push the real sender's balance, snapshotted once before batch
    /// execution began, as two stack words (§17.214/WU-26 `ea4` —
    /// `aevor-vm`'s `SelfBalance`).
    SelfBalance,
    /// Evaluate `topic` then `data` and emit them as an event
    /// (§17.214/WU-26 `ea3` — `aevor-vm`'s `Emit`). See
    /// `Instruction::Emit`'s own doc for the real, honest scope of this
    /// first pass (attributed to the transaction, not yet to which
    /// specific contract in a call chain emitted it).
    Emit(Box<IrNode>, Box<IrNode>),
    /// Evaluate `height` and push the hash of the block produced at
    /// that height, as four stack words (§17.214/WU-26 `ea10` —
    /// `aevor-vm`'s `BlockHashAt`). See that instruction's own doc for
    /// the real cross-crate id-derivation risk this creates.
    BlockHashAt(Box<IrNode>),
    /// Enter a read-only/static call context (§17.214/WU-26 `ea11` —
    /// `aevor-vm`'s `EnterStatic`).
    EnterStatic,
    /// Exit a read-only/static call context (§17.214/WU-26 `ea11` —
    /// `aevor-vm`'s `ExitStatic`).
    ExitStatic,
    /// Deploy new bytecode staged in VM memory (§17.214/WU-26 `ea13` —
    /// `aevor-vm`'s `DeployFromMemory`). `start_index`/`word_count`
    /// locate the staged words; `salt` (reusing [`IrObjectId`]'s own
    /// 4-word shape, since a salt is the same 256-bit value shape an
    /// object id already is) determines the deterministic new address
    /// together with the deploying contract. Yields the new
    /// contract's address as four words, the same wide-value exception
    /// [`IrNode::Caller`] already documents. See
    /// `Instruction::DeployFromMemory`'s own doc for the real
    /// collision-refusal and dynamic-gas-cost behavior this carries.
    DeployFromMemory {
        /// The local slot in which the staged bytecode words begin.
        start_index: Box<IrNode>,
        /// How many words to read starting at `start_index`.
        word_count: Box<IrNode>,
        /// The deployer-chosen salt determining the new address.
        salt: IrObjectId,
    },
    /// Enter a TEE execution context (`m9` — TEE primitives).
    TeeEnter,
    /// Exit the current TEE execution context (`m9`).
    TeeExit,
    /// Request a TEE attestation report (`m9`).
    TeeAttest,
    /// Discard a value without using it — the IR-level counterpart of
    /// `aevor-vm`'s `Pop`, for a frontend that evaluates an expression
    /// purely for its side effects (an object write, a nested call) and
    /// has no use for the value it yields.
    Discard(Box<IrNode>),
}

impl IrNode {
    /// Every node directly inside this one, in the order it is evaluated.
    #[must_use]
    pub fn children(&self) -> Vec<&Self> {
        match self {
            Self::LocalSet(_, a)
            | Self::UnOp(_, a)
            | Self::Return(Some(a))
            | Self::Arg(a)
            | Self::ReturnWord(a)
            | Self::Revert(a)
            | Self::BlockHashAt(a)
            | Self::Discard(a) => vec![a],
            Self::BinOp(_, a, b) | Self::Emit(a, b) => vec![a, b],
            Self::If { cond, then_branch, else_branch } => {
                std::iter::once(&**cond).chain(then_branch).chain(else_branch).collect()
            }
            Self::While { cond, body } => std::iter::once(&**cond).chain(body).collect(),
            Self::ObjectRead(id) | Self::SlotRead(id) | Self::CallContract(id) | Self::ObjectDelete(id) => {
                id.nodes().collect()
            }
            Self::ObjectCreate { owner, kind, flags, start_index, bytes } => {
                owner.nodes().chain([&**kind, &**flags, &**start_index, &**bytes]).collect()
            }
            Self::ObjectHandOver { id, owner } => id.nodes().chain(owner.nodes()).collect(),
            Self::ObjectReadAt { id, index: last }
            | Self::ObjectInfo { id, field: last }
            | Self::ObjectLookAt { id, index: last }
            | Self::ObjectLookInfo { id, field: last } => {
                id.nodes().chain(std::iter::once(&**last)).collect()
            }
            Self::ObjectWriteAt { id, index, value } => {
                std::iter::once(&**value).chain(id.nodes()).chain(std::iter::once(&**index)).collect()
            }
            Self::ObjectWrite { id, value } | Self::SlotWrite { key: id, value } => {
                std::iter::once(&**value).chain(id.nodes()).collect()
            }
            Self::CallWithArgs { address, args } => args.iter().chain(address.nodes()).collect(),
            Self::Call { args, .. } => args.iter().collect(),
            Self::DeployFromMemory { start_index, word_count, salt } => {
                [&**start_index, &**word_count].into_iter().chain(salt.nodes()).collect()
            }
            Self::IntLiteral(_)
            | Self::LocalGet(_)
            | Self::Return(None)
            | Self::ArgCount
            | Self::CurrentHeight
            | Self::CurrentTime
            | Self::Caller
            | Self::ImmediateCaller
            | Self::BlockRound
            | Self::ChainId
            | Self::TxValue
            | Self::GasRemaining
            | Self::Entropy
            | Self::SelfBalance
            | Self::EnterStatic
            | Self::ExitStatic
            | Self::TeeEnter
            | Self::TeeExit
            | Self::TeeAttest => Vec::new(),
        }
    }
}

/// One function within an [`IrModule`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IrFunction {
    pub name: String,
    /// The canonical signature, such as `transfer(address,u64)`, of a function
    /// that may be called from outside. It is chosen by its selector (guide
    /// 10.30 §3) and gets the argument words as its parameters. Words of a
    /// `bytes` argument and all after it are read with [`IrNode::Arg`].
    /// Without any such function, the first one runs when the contract is called
    /// without arguments, as the program of a transaction is.
    pub signature: Option<String>,
    /// Number of local variable slots this function uses (including
    /// parameters, which occupy the first `param_count` slots).
    pub local_count: u32,
    pub param_count: u32,
    /// How many words it returns.
    pub return_count: u32,
    /// The minimum privacy level this function's own logic requires
    /// (`m8`) — a frontend sets this from its source language's own
    /// privacy annotations (e.g. Move's `#[private]`/`SecretShared`
    /// attribute extensions already scaffolded in `aevor-move::
    /// privacy_extensions`). [`verify::verify_privacy`] checks that a
    /// function using `TeeEnter`/`TeeAttest` declares at least
    /// [`aevor_core::privacy::PrivacyLevel::Private`] — TEE execution
    /// without a privacy declaration above `Public` is very likely a
    /// frontend bug, not an intentional choice, so this is checked
    /// rather than silently allowed.
    pub required_privacy: aevor_core::privacy::PrivacyLevel,
    pub body: Vec<IrNode>,
}

/// A complete, frontend-produced compilation unit — what every frontend
/// (`m12`–`m16`) is required to produce, and the sole input
/// [`lower::lower_module`] accepts. Deliberately minimal: a name and a
/// list of functions, matching `aevor-vm::bytecode::BytecodeModule`'s own
/// shape, which this is designed to feed directly.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IrModule {
    pub name: String,
    pub functions: Vec<IrFunction>,
}

impl IrModule {
    /// How many words `node` leaves behind, or `None` if it never finishes
    /// because it returns or reverts.
    #[must_use]
    pub fn words(&self, node: &IrNode) -> Option<u32> {
        match node {
            IrNode::Return(_) | IrNode::Revert(_) => None,
            IrNode::Caller
            | IrNode::ImmediateCaller
            | IrNode::Entropy
            | IrNode::BlockHashAt(_)
            | IrNode::ObjectCreate { .. }
            | IrNode::DeployFromMemory { .. } => Some(4),
            IrNode::TxValue | IrNode::SelfBalance => Some(2),
            IrNode::Call { function, .. } => Some(self.functions.get(*function as usize).map_or(1, |f| f.return_count)),
            IrNode::If { then_branch, else_branch, .. } => {
                self.block_words(then_branch).or_else(|| self.block_words(else_branch))
            }
            _ => Some(1),
        }
    }

    /// The words of a branch: those of its last node, or one 0 if it is empty.
    #[must_use]
    pub fn block_words(&self, block: &[IrNode]) -> Option<u32> {
        block.last().map_or(Some(1), |last| self.words(last))
    }
}

/// An error produced while verifying or lowering an IR module.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IrError {
    #[error("function '{function}' uses TeeEnter/TeeAttest but declares privacy level {declared:?} (must be at least Private)")]
    InsufficientPrivacyForTee { function: String, declared: aevor_core::privacy::PrivacyLevel },
    #[error("function '{function}' references local slot {slot} but only declares {local_count} locals")]
    LocalIndexOutOfRange { function: String, slot: LocalIndex, local_count: u32 },
    #[error("function '{function}' calls function index {index} which does not exist in this module")]
    CallTargetOutOfRange { function: String, index: FunctionIndex },
    #[error("module contains no functions")]
    EmptyModule,
    #[error("function '{function}': a value of {found} words stands where {expected} are needed")]
    WrongWordCount { function: String, expected: u32, found: u32 },
    #[error("function '{function}' has {params} parameters but only {local_count} locals")]
    ParametersOutsideLocals { function: String, params: u32, local_count: u32 },
    #[error("function '{function}' runs when the contract is called, so it needs a signature to have parameters")]
    EntryWithParameters { function: String },
    #[error("function '{function}': '{signature}' is no signature, or its fixed-size arguments are not {params} words")]
    BadSignature { function: String, signature: String, params: u32 },
    #[error("functions '{first}' and '{second}' have the same selector")]
    SameSelector { first: String, second: String },
}

pub type IrResult<T> = Result<T, IrError>;
