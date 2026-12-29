//! # Transaction Types
//!
//! The fundamental unit of work in AEVOR: transactions, their inputs/outputs,
//! signatures, receipts, and status tracking.

use serde::{Deserialize, Serialize};
use crate::primitives::{
    Address, Amount, ChainId, GasAmount, GasPrice, Hash256, LaneId,
    Nonce, ObjectId, Signature, TransactionHash,
};
use crate::crypto::{MultiPublicKey, MultiSignature};
use crate::consensus::SecurityLevel;
use crate::privacy::PrivacyLevel;

// ============================================================
// TRANSACTION TYPE
// ============================================================

/// Classification of AEVOR transactions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TransactionType {
    /// Transfer tokens between accounts.
    Transfer,
    /// Deploy a new smart contract.
    Deploy,
    /// Upgrade a previously-deployed contract's bytecode in place, at the
    /// same address, subject to ownership verification (Subject 6 / WU-08
    /// `v6`, §17.186) — distinct from `Deploy`, which always produces a
    /// fresh address; `Upgrade` targets an explicit, already-deployed one.
    Upgrade,
    /// Call a deployed smart contract function.
    Call,
    /// A Move-language transaction (may contain multiple operations).
    Move,
    /// Stake tokens with a validator.
    Stake,
    /// Unstake tokens from a validator.
    Unstake,
    /// Submit a governance proposal.
    Governance,
    /// Submit slashing evidence against a validator (§17.165).
    Slash,
    /// Cross-chain bridge operation.
    Bridge,
    /// Create or manage a name service entry.
    NameService,
    /// A batch of operations executed atomically.
    Batch,
    /// Take one's account, or things of one's own, into another lane: a [`LaneSwitch`].
    SwitchLane,
}

/// What goes where with a [`TransactionType::SwitchLane`]: its payload. The things that go along are its
/// inputs. It is away at once, and there with the next checkpoint (`29` §1.4, §1.7b).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaneSwitch {
    /// The approved lane it goes to.
    pub to: LaneId,
    /// Whether the account itself goes, with its money and its stake.
    pub account: bool,
}

impl LaneSwitch {
    /// The payload that says this.
    ///
    /// # Panics
    /// Never in practice: plain data always serializes.
    #[must_use]
    pub fn to_payload(&self) -> Vec<u8> {
        bincode::serialize(self).expect("plain data always serializes")
    }

    /// What a payload says; `None` if it is not exactly one of these.
    #[must_use]
    pub fn from_payload(payload: &[u8]) -> Option<Self> {
        bincode::deserialize::<Self>(payload).ok().filter(|switch| switch.to_payload() == payload)
    }
}

/// What the stake of a [`TransactionType::Stake`] is for: its payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StakePurpose {
    /// Add to one's own stake.
    Own,
    /// Let one's whole stake back this validator.
    Back(crate::primitives::Address),
    /// Add to one's own stake, if anything is sent, and be a validator with the
    /// Ed25519 key that signs this.
    Validate {
        /// The TEE its lanes will be attested by.
        platform: crate::tee::TeePlatform,
        /// Where other validators reach it, `<IP>:<port>`.
        endpoint: String,
    },
}

impl StakePurpose {
    /// The payload that says this; nothing for one's own stake.
    ///
    /// # Panics
    /// Never in practice: plain data always serializes.
    #[must_use]
    pub fn to_payload(&self) -> Vec<u8> {
        match self {
            Self::Own => Vec::new(),
            other => bincode::serialize(other).expect("plain data always serializes"),
        }
    }

    /// What a payload says; `None` if it is not exactly one of these.
    #[must_use]
    pub fn from_payload(payload: &[u8]) -> Option<Self> {
        if payload.is_empty() {
            return Some(Self::Own);
        }
        bincode::deserialize::<Self>(payload).ok().filter(|purpose| purpose.to_payload() == payload)
    }
}

impl TransactionType {
    /// Returns `true` if this transaction type can modify smart contract state.
    pub fn can_modify_contract_state(&self) -> bool {
        matches!(self, Self::Deploy | Self::Upgrade | Self::Call | Self::Move | Self::Batch)
    }

    /// Returns `true` if this transaction type requires TEE execution.
    pub fn requires_tee_for_privacy(&self) -> bool {
        false // Privacy requirement depends on the objects, not the type
    }
}

impl std::fmt::Display for TransactionType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transfer => write!(f, "Transfer"),
            Self::Deploy => write!(f, "Deploy"),
            Self::Upgrade => write!(f, "Upgrade"),
            Self::Call => write!(f, "Call"),
            Self::Move => write!(f, "Move"),
            Self::Stake => write!(f, "Stake"),
            Self::Unstake => write!(f, "Unstake"),
            Self::Governance => write!(f, "Governance"),
            Self::Slash => write!(f, "Slash"),
            Self::Bridge => write!(f, "Bridge"),
            Self::NameService => write!(f, "NameService"),
            Self::Batch => write!(f, "Batch"),
            Self::SwitchLane => write!(f, "SwitchLane"),
        }
    }
}

// ============================================================
// TRANSACTION INPUT
// ============================================================

/// An input to a transaction — object being consumed or modified.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionInput {
    /// The object being used as input.
    pub object_id: ObjectId,
    /// The version that is meant: it only runs if the object still has this one. What the sender's signature unlocks has to be
    /// named so, a thing of its own (`29` §1.4, §1.4a, U1). For anything else `None` accepts any.
    pub expected_version: Option<u64>,
    /// Only run if the object still has this fingerprint: its type, owner,
    /// privacy level and data. For a contract's code: only run this exact code.
    pub content_hash: Option<Hash256>,
    /// How this input is being used.
    pub access_type: InputAccessType,
}

/// How a transaction accesses an input object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum InputAccessType {
    /// Read-only access (object is not modified).
    Read,
    /// Read-write access (object will be modified).
    ReadWrite,
    /// Delete the object. It stays in the state, marked as deleted and empty
    /// of use: nothing can read, change or recreate it.
    Consume,
    /// Read anything that a contract stores, its code included. `object_id` holds the
    /// contract's address. Whoever changes any of it runs before or after this transaction.
    ReadContract,
    /// Read and change anything that a contract stores, and let it create. For contracts that
    /// choose what they touch only when they run.
    ChangeContract,
    /// Only look at an object, in whatever lane it lies, without waiting for it. What the program
    /// sees is as the last checkpoint has it, and may be out of date.
    LookElsewhere,
}

// ============================================================
// TRANSACTION OUTPUT
// ============================================================

/// What a transaction without a program does to objects. A contract does the
/// same with its own instructions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransactionOutput {
    /// Create an object. The network gives it its id ([`created_object_id`]).
    Create {
        /// What sort of object it is, as its maker numbers them.
        kind: u64,
        /// Its contents.
        data: Vec<u8>,
        /// Who may see it.
        privacy_level: PrivacyLevel,
        /// Who it belongs to.
        owner: Address,
    },
    /// Give an object of the sender's to somebody else.
    HandOver {
        /// The object.
        object_id: ObjectId,
        /// Its new owner.
        owner: Address,
    },
}

/// The id of the `index`-th object that `maker` creates in one transaction. The
/// maker is the running contract, or the signer where no contract is involved.
/// The id begins like the maker's address and so belongs to its partition; the
/// signer can work it out before signing, and nobody else can take it.
#[must_use]
pub fn created_object_id(maker: &Address, signer: &Address, nonce: Nonce, index: u64) -> ObjectId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"aevor-object-v1");
    hasher.update(&maker.0);
    hasher.update(&signer.0);
    hasher.update(&nonce.0.to_le_bytes());
    hasher.update(&index.to_le_bytes());
    let mut id = *hasher.finalize().as_bytes();
    id[..2].copy_from_slice(&maker.0[..2]);
    ObjectId(Hash256(id))
}

// ============================================================
// TRANSACTION (BODY)
// ============================================================

/// The unsigned body of a transaction.
///
/// Contains all the information needed to execute the transaction.
/// The body is what gets signed to produce a `SignedTransaction`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transaction {
    /// Unique hash of this transaction (computed from body).
    pub hash: TransactionHash,
    /// Chain this transaction is for (prevents cross-chain replay).
    pub chain_id: ChainId,
    /// The lane in which the sender's account is locked, and in which this is taken up (`29` §1.4a, U1).
    /// [`LaneId::LIMBO`] for a [`TransactionType::SwitchLane`] of what lies in the limbo lane.
    pub lane: LaneId,
    /// Transaction type.
    pub tx_type: TransactionType,
    /// Address that is initiating this transaction.
    pub sender: Address,
    /// Sender's scheme-tagged public key (for signature verification).
    /// A `MultiPublicKey` so any scheme — Ed25519, ML-DSA, Hybrid — can sign.
    pub sender_public_key: MultiPublicKey,
    /// The version of the sender's account that this uses: one after the last it has used, the first is
    /// 1. A version can be used once, so nothing is carried out twice (`29` §1.4a, U4).
    pub nonce: Nonce,
    /// The chain's time, in milliseconds, after which nobody takes this up any more. So something that
    /// cannot be taken up does not block its account for ever. [`u64::MAX`]: no limit.
    pub until: u64,
    /// Objects being consumed or read by this transaction.
    pub inputs: Vec<TransactionInput>,
    /// Objects this transaction creates or hands over, without a program.
    pub outputs: Vec<TransactionOutput>,
    /// Gas limit for execution.
    pub gas_limit: GasAmount,
    /// The highest base fee, in nano per gas, the sender will pay. The
    /// transaction waits while the base fee is higher. Zero means any price.
    pub max_gas_price: GasPrice,
    /// Token amount transferred (for Transfer transactions).
    pub value: Amount,
    /// Encoded payload (contract bytecode, call data, etc.).
    pub payload: Vec<u8>,
    /// Privacy level for this transaction's execution.
    pub privacy_level: PrivacyLevel,
    /// A note of the sender's, for example a payment reference. Everyone can
    /// read it; the network does not act on it. At most
    /// [`MAX_METADATA_BYTES`].
    pub metadata: Vec<(String, Vec<u8>)>,
}

/// Gas for creating, handing over or deleting one object.
pub const OBJECT_ACTION_GAS: u64 = 5_000;
/// Gas for keeping 8 bytes in the chain's state, however they get there. Every
/// validator keeps them, so it is far above the price of sending them.
pub const STORED_WORD_GAS: u64 = 200;

/// Gas for keeping `bytes` in the chain's state.
#[must_use]
pub const fn storing_gas(bytes: usize) -> u64 {
    (bytes.div_ceil(8) as u64).saturating_mul(STORED_WORD_GAS)
}
/// The most an object adds to that when it has to be read first.
const OBJECT_READ_GAS: u64 = 64 * 1024;

/// Most bytes a transaction's note may have, names included.
pub const MAX_METADATA_BYTES: usize = 1024;

impl Transaction {
    /// Bytes of the sender's note, names included.
    #[must_use]
    pub fn metadata_bytes(&self) -> usize {
        self.metadata.iter().map(|(name, value)| name.len() + value.len()).sum()
    }

    /// Whether it creates, hands over or deletes objects without a program.
    #[must_use]
    pub fn acts_on_objects(&self) -> bool {
        !self.outputs.is_empty() || self.inputs.iter().any(|i| i.access_type == InputAccessType::Consume)
    }

    /// The most gas its actions on objects can use, besides its size.
    #[must_use]
    pub fn object_gas(&self) -> u64 {
        let created = self.outputs.iter().filter(|o| matches!(o, TransactionOutput::Create { .. })).count() as u64;
        let deleted = self.inputs.iter().filter(|i| i.access_type == InputAccessType::Consume).count() as u64;
        let read = deleted + self.outputs.len() as u64 - created;
        let data = |output: &TransactionOutput| match output {
            TransactionOutput::Create { data, .. } => storing_gas(data.len()),
            TransactionOutput::HandOver { .. } => 0,
        };
        let stored = self.outputs.iter().fold(self.code_gas(), |sum, o| sum.saturating_add(data(o)));
        (created * OBJECT_ACTION_GAS + read * (OBJECT_ACTION_GAS + OBJECT_READ_GAS)).saturating_add(stored)
    }

    /// Gas it uses besides its size that is known beforehand: for keeping the contract code it deploys, and for
    /// every thing it takes into another lane.
    #[must_use]
    pub fn code_gas(&self) -> u64 {
        match self.tx_type {
            TransactionType::SwitchLane => OBJECT_ACTION_GAS.saturating_mul(self.inputs.len() as u64),
            TransactionType::Deploy => storing_gas(self.payload.len()),
            // The first 32 bytes name the contract.
            TransactionType::Upgrade => storing_gas(self.payload.len().saturating_sub(32)),
            _ => 0,
        }
    }

    /// Whether it names the version of every thing that its sender's signature alone changes here: what it hands over or
    /// deletes without a program, and what it takes into another lane (`29` §1.4, §1.4a, U1).
    #[must_use]
    pub fn names_versions(&self) -> bool {
        let named = |id: &ObjectId| self.inputs.iter().any(|i| i.object_id == *id && i.expected_version.is_some());
        let handed_over = self.outputs.iter().filter_map(|output| match output {
            TransactionOutput::HandOver { object_id, .. } => Some(object_id),
            TransactionOutput::Create { .. } => None,
        });
        let switches = self.tx_type == TransactionType::SwitchLane;
        let others = self.inputs.iter().filter(|i| switches || i.access_type == InputAccessType::Consume).map(|i| &i.object_id);
        handed_over.chain(others).all(named)
    }

    /// Say which version of an object it is about. If it does not name that object yet, it is named to be read. Before it is
    /// signed.
    pub fn about(&mut self, object_id: ObjectId, version: u64) {
        let mut named = false;
        for input in self.inputs.iter_mut().filter(|input| input.object_id == object_id) {
            (input.expected_version, named) = (Some(version), true);
        }
        if !named {
            self.inputs.push(TransactionInput { object_id, expected_version: Some(version), content_hash: None, access_type: InputAccessType::Read });
        }
    }

    /// Whether it may only run on objects as its sender saw them.
    #[must_use]
    pub fn has_conditions(&self) -> bool {
        self.inputs.iter().any(|i| i.expected_version.is_some() || i.content_hash.is_some())
    }

    /// Returns `true` if this transaction requires TEE execution.
    pub fn requires_tee(&self) -> bool {
        self.privacy_level.requires_tee()
    }

    /// Returns the total declared read set (from inputs).
    pub fn declared_read_set(&self) -> Vec<ObjectId> {
        self.inputs
            .iter()
            .filter(|i| i.access_type == InputAccessType::Read)
            .map(|i| i.object_id)
            .collect()
    }

    /// The contracts it declared as a whole, and whether it may change what they store.
    #[must_use]
    pub fn declared_contracts(&self) -> Vec<(Address, bool)> {
        let whole = |i: &TransactionInput| match i.access_type {
            InputAccessType::ReadContract => Some((Address(i.object_id.0 .0), false)),
            InputAccessType::ChangeContract => Some((Address(i.object_id.0 .0), true)),
            _ => None,
        };
        self.inputs.iter().filter_map(whole).collect()
    }

    /// The objects it only looks at, in whatever lane they lie.
    #[must_use]
    pub fn declared_elsewhere(&self) -> Vec<ObjectId> {
        self.inputs.iter().filter(|i| i.access_type == InputAccessType::LookElsewhere).map(|i| i.object_id).collect()
    }

    /// Returns the total declared write set (from inputs + outputs).
    pub fn declared_write_set(&self) -> Vec<ObjectId> {
        let mut writes: Vec<ObjectId> = self.inputs
            .iter()
            .filter(|i| matches!(i.access_type, InputAccessType::ReadWrite | InputAccessType::Consume))
            .map(|i| i.object_id)
            .collect();
        let mut created = 0;
        for output in &self.outputs {
            writes.push(match output {
                TransactionOutput::Create { .. } => {
                    created += 1;
                    created_object_id(&self.sender, &self.sender, self.nonce, created - 1)
                }
                TransactionOutput::HandOver { object_id, .. } => *object_id,
            });
        }
        writes
    }

    /// The canonical bytes a wallet signs: every field of the body except
    /// [`hash`](Transaction::hash), which is `BLAKE3` of these bytes. The
    /// encoding is length-delimited and domain-separated, so no field can be
    /// altered, or bytes moved between fields, without breaking the signature.
    ///
    /// # Panics
    /// Never in practice: every field is plain data that always serializes.
    #[must_use]
    pub fn signing_bytes(&self) -> Vec<u8> {
        bincode::serialize(&(
            (b"aevor-transaction-v3", self.chain_id, self.lane, self.tx_type, self.sender, &self.sender_public_key, self.nonce, self.until),
            (&self.inputs, &self.outputs, self.gas_limit, self.max_gas_price, self.value),
            (&self.payload, self.privacy_level, &self.metadata),
        ))
        .expect("a transaction body always serializes")
    }

    /// Build a minimal transaction: a sender key, nonce, read/write object sets,
    /// and a payload, with sensible defaults for the rest. The `hash` is
    /// computed as `BLAKE3(signing_bytes())`.
    ///
    /// `reads` become `Read` inputs and `writes` become `ReadWrite` inputs, so
    /// [`declared_read_set`](Transaction::declared_read_set) and
    /// [`declared_write_set`](Transaction::declared_write_set) reflect them.
    #[must_use]
    pub fn new_simple(
        sender_public_key: MultiPublicKey,
        nonce: Nonce,
        reads: &[ObjectId],
        writes: &[ObjectId],
        payload: Vec<u8>,
    ) -> Self {
        let mut inputs = Vec::with_capacity(reads.len() + writes.len());
        for &object_id in reads {
            inputs.push(TransactionInput {
                object_id,
                expected_version: None,
                content_hash: None,
                access_type: InputAccessType::Read,
            });
        }
        for &object_id in writes {
            inputs.push(TransactionInput {
                object_id,
                expected_version: None,
                content_hash: None,
                access_type: InputAccessType::ReadWrite,
            });
        }
        let mut tx = Self {
            hash: Hash256::ZERO,
            chain_id: ChainId(1),
            lane: LaneId::FIRST,
            tx_type: TransactionType::Call,
            sender: Address([0u8; 32]),
            sender_public_key,
            nonce,
            until: u64::MAX,
            inputs,
            outputs: Vec::new(),
            gas_limit: GasAmount(1_000_000),
            max_gas_price: GasPrice::ZERO,
            value: Amount::ZERO,
            payload,
            privacy_level: PrivacyLevel::Public,
            metadata: Vec::new(),
        };
        tx.hash = Hash256(*blake3::hash(&tx.signing_bytes()).as_bytes());
        tx
    }
}

// ============================================================
// SIGNED TRANSACTION
// ============================================================

/// A transaction with its cryptographic signature(s).
///
/// Signature coverage: the sender's scheme-tagged signature over
/// [`Transaction::signing_bytes`]. The [`MultiSignature`] envelope means any
/// scheme (Ed25519, ML-DSA-65, Hybrid) can sign the same transaction shape.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedTransaction {
    /// The unsigned transaction body.
    pub transaction: Transaction,
    /// Primary scheme-tagged signature from the transaction sender.
    pub signature: MultiSignature,
    /// Additional signatures for multi-signature transactions.
    pub multi_signatures: Vec<Signature>,
    /// Zero-knowledge proof if the transaction uses private inputs.
    pub privacy_proof: Option<crate::crypto::ZeroKnowledgeProof>,
}

impl SignedTransaction {
    /// Gas every transaction pays for its size alone, whatever it does. For
    /// one that runs no program this is all it uses.
    #[must_use]
    pub fn basic_gas(&self) -> u64 {
        use crate::economics::{intrinsic_gas, DEFAULT_GAS_PER_BYTE, DEFAULT_INTRINSIC_TX_GAS};
        let size = bincode::serialized_size(self).map_or(usize::MAX, |n| usize::try_from(n).unwrap_or(usize::MAX));
        intrinsic_gas(size, DEFAULT_INTRINSIC_TX_GAS, DEFAULT_GAS_PER_BYTE)
    }

    /// The transaction's unique hash.
    pub fn hash(&self) -> TransactionHash {
        self.transaction.hash
    }

    /// The sender's address.
    pub fn sender(&self) -> Address {
        self.transaction.sender
    }

    /// Returns `true` if this is a multi-signature transaction.
    pub fn is_multi_sig(&self) -> bool {
        !self.multi_signatures.is_empty()
    }
}

// ============================================================
// TRANSACTION STATUS
// ============================================================

/// Why a transaction failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FailureReason {
    /// The contract refused it, with a code of its own.
    Refused(u64),
    /// Its gas limit was used up.
    OutOfGas,
    /// An object was no longer as its sender expected.
    ConditionNotMet,
    /// An object that is not the sender's or the contract's to use.
    NotAllowed,
    /// Private data was about to cross into where it may not go.
    PrivacyViolation,
    /// An object that does not exist, or was deleted.
    NoSuchObject,
    /// An object it had not declared.
    NotDeclared,
    /// More data than an object holds.
    TooLarge,
    /// The program does something impossible, such as dividing by zero.
    BadProgram,
    /// The network did not carry out what it asks for: too little stake or money, an
    /// unknown validator, an unproven report, code that cannot be stored.
    NotCarriedOut,
    /// Something it needs was away in a side lane for too long.
    WaitedTooLong,
    /// It would have changed something of its sender's that it does not name in its version (`29` §1.4a, U1).
    VersionNotNamed,
}

impl std::fmt::Display for FailureReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(code) => write!(f, "the contract refused it with code {code}"),
            Self::OutOfGas => f.write_str("its gas limit was used up"),
            Self::ConditionNotMet => f.write_str("an object was no longer as expected"),
            Self::NotAllowed => f.write_str("an object is not the sender's or the contract's to use"),
            Self::PrivacyViolation => f.write_str("private data would have become visible"),
            Self::NoSuchObject => f.write_str("an object does not exist or was deleted"),
            Self::NotDeclared => f.write_str("it used an object it had not declared"),
            Self::TooLarge => f.write_str("more data than an object holds"),
            Self::BadProgram => f.write_str("the program did something impossible"),
            Self::NotCarriedOut => f.write_str("the network could not carry it out"),
            Self::WaitedTooLong => f.write_str("something it needs was away in a side lane for too long"),
            Self::VersionNotNamed => f.write_str("it changes something of its sender's without naming its version"),
        }
    }
}

/// What became of a transaction the network has processed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionOutcome {
    /// The height of the round that processed it.
    pub height: u64,
    /// Whether it took effect. A failed transaction changed nothing but used up
    /// its nonce, so sending it again needs a new one.
    pub succeeded: bool,
    /// Why not, if it did not.
    pub failure: Option<FailureReason>,
    /// The sender's note ([`Transaction::metadata`]).
    pub metadata: Vec<(String, Vec<u8>)>,
}

/// Where something is that goes from one lane to another. It is in one place at any time
/// (`docs/review/29_CANONICAL_DESIGN_RECORD.md` §1.17).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Word {
    /// Signed and given to its lane, which does not have it yet: nobody has entered it, or the one home that has shares it
    /// with nobody.
    Declared,
    /// Entered and away from the sender. It is for another lane, and no checkpoint has woven it in yet, so
    /// it is not there either.
    OnItsWay,
    /// It is where it was to go. Within a lane that is as soon as the lane has it.
    Arrived,
    /// It was not carried out. What was set aside for it is the sender's again.
    CameBack,
}

/// The lifecycle status of a submitted transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TransactionStatus {
    /// Received and validated by the node, pending inclusion in DAG.
    Pending,
    /// In a lane and proven by its evidence. How many have followed is shown besides, for users to judge.
    Included,
    /// 2% of the stake have followed it.
    FollowedByMinimal,
    /// 10% of the stake have followed it.
    FollowedByBasic,
    /// 33% of the stake have followed it.
    FollowedByStrong,
    /// 67% of the stake have followed it.
    FollowedByFull,
    /// It ran and failed: none of its writes were stored, only its nonce and its fee.
    Failed,
    /// Dropped from the mempool (gas too low, nonce too old, etc.).
    Dropped,
}

impl TransactionStatus {
    /// Whether at least the lowest share of the stake that is shown has followed it. It was true before.
    pub fn is_followed(&self) -> bool {
        matches!(
            self,
            Self::FollowedByMinimal
                | Self::FollowedByBasic
                | Self::FollowedByStrong
                | Self::FollowedByFull
        )
    }

    /// Returns `true` if the transaction is still in-flight (not yet followed, failed, or dropped).
    pub fn is_pending(&self) -> bool {
        matches!(self, Self::Pending | Self::Included)
    }

    /// Returns `true` if the transaction can be considered complete (success or failure).
    pub fn is_complete(&self) -> bool {
        !self.is_pending()
    }

    /// The security level achieved, if any.
    pub fn achieved_security_level(&self) -> Option<SecurityLevel> {
        match self {
            Self::FollowedByMinimal => Some(SecurityLevel::Minimal),
            Self::FollowedByBasic => Some(SecurityLevel::Basic),
            Self::FollowedByStrong => Some(SecurityLevel::Strong),
            Self::FollowedByFull => Some(SecurityLevel::Full),
            _ => None,
        }
    }
}

// ============================================================
// TRANSACTION RECEIPT
// ============================================================

/// The receipt produced after a transaction is executed.
///
/// Contains all information needed to verify that a transaction was
/// executed correctly: the execution result, state changes, gas used,
/// and the finality proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionReceipt {
    /// Hash of the transaction this is a receipt for.
    pub transaction_hash: TransactionHash,
    /// Final execution status.
    pub status: TransactionStatus,
    /// Gas consumed by this execution.
    pub gas_consumed: GasAmount,
    /// Actual fee paid.
    pub fee_paid: Amount,
    /// State changes produced by execution.
    pub state_changes: Vec<crate::execution::StateChange>,
    /// Events emitted during execution.
    pub events: Vec<crate::execution::ExecutionEvent>,
    /// Return value from contract call (if any).
    pub return_data: Vec<u8>,
    /// Error message if execution failed.
    pub error: Option<String>,
    /// Block height the transaction was included in.
    pub block_height: crate::primitives::BlockHeight,
    /// Consensus round the transaction was finalized in.
    pub finalized_round: u64,
    /// Finality proof for this transaction.
    pub finality_proof: Option<crate::consensus::FinalityProof>,
    /// TEE attestation if execution used TEE.
    pub tee_attestation: Option<crate::consensus::ExecutionAttestation>,
}

impl TransactionReceipt {
    /// Returns `true` if the transaction succeeded.
    pub fn is_success(&self) -> bool {
        !matches!(self.status, TransactionStatus::Failed | TransactionStatus::Dropped)
            && self.error.is_none()
    }
}

// ============================================================
// TESTS
// ============================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whatever_is_stored_costs_the_same() {
        let key = crate::crypto::MultiPublicKey { scheme: crate::crypto::SignatureSchemeId::Ed25519, bytes: vec![1; 32] };
        let tx = |payload: usize| Transaction::new_simple(key.clone(), crate::primitives::Nonce(1), &[], &[], vec![0; payload]);
        assert_eq!([0, 1, 8, 9].map(storing_gas), [0, 200, 200, 400]);
        let mut object = tx(0);
        let owner = crate::primitives::Address([1; 32]);
        let level = crate::privacy::PrivacyLevel::Public;
        object.outputs.push(TransactionOutput::Create { kind: 0, data: vec![0; 800], privacy_level: level, owner });
        assert_eq!(object.object_gas(), OBJECT_ACTION_GAS + storing_gas(800));
        let mut deploy = tx(800);
        deploy.tx_type = TransactionType::Deploy;
        let mut upgrade = tx(832);
        upgrade.tx_type = TransactionType::Upgrade;
        assert_eq!((deploy.code_gas(), upgrade.code_gas()), (storing_gas(800), storing_gas(800)));
        assert_eq!(tx(800).code_gas(), 0, "a program that is only run is not kept");
    }

    #[test]
    fn a_stake_says_what_it_is_for_and_nothing_else_is_taken_for_it() {
        let validate = StakePurpose::Validate { platform: crate::tee::TeePlatform::AmdSev, endpoint: "1.2.3.4:26800".into() };
        for purpose in [StakePurpose::Own, StakePurpose::Back(crate::primitives::Address([7; 32])), validate] {
            let mut payload = purpose.to_payload();
            assert_eq!(StakePurpose::from_payload(&payload), Some(purpose));
            payload.push(0);
            assert_eq!(StakePurpose::from_payload(&payload), None);
        }
        assert_eq!(StakePurpose::from_payload(&[0; 4]), None, "one's own stake has one form only");
        assert_eq!(StakePurpose::from_payload(&[7; 32]), None);
    }

    #[test]
    fn signed_bytes_change_with_every_field_a_relay_could_alter() {
        let key = MultiPublicKey { scheme: crate::crypto::SignatureSchemeId::Ed25519, bytes: vec![1; 32] };
        let object = ObjectId(Hash256([2; 32]));
        let base = Transaction::new_simple(key, Nonce(0), &[], &[object], vec![3]);
        let mut altered = vec![base.clone(); 9];
        altered[0].value = Amount::from_nano(1);
        altered[1].tx_type = TransactionType::Unstake;
        altered[2].gas_limit = GasAmount(7);
        altered[3].max_gas_price = GasPrice(9);
        altered[4].inputs[0].access_type = InputAccessType::Read;
        altered[5].inputs[0].expected_version = Some(0);
        altered[6].inputs[0].content_hash = Some(Hash256::ZERO);
        altered[7].outputs.push(TransactionOutput::HandOver { object_id: object, owner: Address([1; 32]) });
        altered[8].metadata.push(("reference".into(), b"42".to_vec()));
        for tx in altered {
            assert_ne!(tx.signing_bytes(), base.signing_bytes());
        }
    }

    #[test]
    fn ids_of_new_objects_are_known_before_signing_and_never_repeat() {
        let (alice, contract) = (Address([7; 32]), Address([9; 32]));
        let id = |maker: &Address, signer: &Address, nonce, index| created_object_id(maker, signer, Nonce(nonce), index);
        let mut seen = std::collections::HashSet::new();
        for maker in [alice, contract] {
            for nonce in 0..3 {
                for index in 0..3 {
                    let id = id(&maker, &alice, nonce, index);
                    assert_eq!(id.0 .0[..2], maker.0[..2], "in its maker's partition");
                    assert!(seen.insert(id));
                }
            }
        }
        // Somebody else signing the same thing gets other ids.
        assert!(seen.insert(id(&contract, &contract, 0, 0)));

        let key = MultiPublicKey { scheme: crate::crypto::SignatureSchemeId::Ed25519, bytes: vec![1; 32] };
        let mut tx = Transaction::new_simple(key, Nonce(5), &[], &[], vec![]);
        tx.sender = alice;
        let new = |kind| TransactionOutput::Create { kind, data: vec![], privacy_level: PrivacyLevel::Public, owner: contract };
        let other = ObjectId(Hash256([3; 32]));
        tx.outputs = vec![new(1), TransactionOutput::HandOver { object_id: other, owner: contract }, new(2)];
        assert_eq!(tx.declared_write_set(), [id(&alice, &alice, 5, 0), other, id(&alice, &alice, 5, 1)]);
    }

    /// `29` §1.0e, D20: there is no "final". No status says it.
    #[test]
    fn no_status_of_a_transaction_says_final() {
        for name in ["FinalizedMinimal", "FinalizedBasic", "FinalizedStrong", "FinalizedFull"] {
            assert!(serde_json::from_str::<TransactionStatus>(&format!("\"{name}\"")).is_err(), "{name}");
        }
    }

    #[test]
    fn transaction_status_pending_checks() {
        assert!(TransactionStatus::Pending.is_pending());
        assert!(TransactionStatus::Included.is_pending());
        assert!(!TransactionStatus::Failed.is_pending());
    }

    /// U1, `29` §1.4a: what a user signs names the lane, the version it uses and until when it counts.
    /// Nobody can change any of them.
    #[test]
    fn a_signature_covers_the_lane_the_version_and_the_time_limit() {
        let key = MultiPublicKey::new(crate::crypto::SignatureSchemeId::Ed25519, vec![0u8; 32]);
        let tx = Transaction::new_simple(key, Nonce(3), &[], &[], vec![1]);
        assert_eq!((tx.lane, tx.until), (LaneId::FIRST, u64::MAX));
        let signed = tx.signing_bytes();
        let others = [
            Transaction { lane: LaneId(2), ..tx.clone() },
            Transaction { lane: LaneId::LIMBO, ..tx.clone() },
            Transaction { nonce: Nonce(4), ..tx.clone() },
            Transaction { until: 60_000, ..tx.clone() },
            Transaction { tx_type: TransactionType::SwitchLane, ..tx.clone() },
        ];
        assert!(others.iter().all(|other| other.signing_bytes() != signed));
    }

    /// U1, `29` §1.4, §1.4a: this object, in this version. What a signature alone hands over, deletes or takes into another lane
    /// it names in its version. For what a program does that can only be told when it has run.
    #[test]
    fn what_a_signature_alone_changes_is_named_in_its_version() {
        let key = MultiPublicKey::new(crate::crypto::SignatureSchemeId::Ed25519, vec![0u8; 32]);
        let (thing, other) = (ObjectId(Hash256([2; 32])), ObjectId(Hash256([3; 32])));
        let named = |id, version, access_type| TransactionInput { object_id: id, expected_version: version, content_hash: None, access_type };
        let give = TransactionOutput::HandOver { object_id: thing, owner: Address([1; 32]) };
        let tx = |tx_type, inputs: Vec<TransactionInput>, outputs: Vec<TransactionOutput>| {
            Transaction { tx_type, inputs, outputs, ..Transaction::new_simple(key.clone(), Nonce(1), &[], &[], vec![]) }.names_versions()
        };
        use InputAccessType::{Consume, Read, ReadWrite};
        use TransactionType::{Call, SwitchLane};
        assert!(!tx(Call, vec![], vec![give.clone()]) && !tx(Call, vec![named(thing, None, ReadWrite)], vec![give.clone()]));
        assert!(!tx(Call, vec![named(other, Some(1), ReadWrite)], vec![give.clone()]), "that is the version of something else");
        assert!(tx(Call, vec![named(thing, Some(0), ReadWrite)], vec![give]));
        assert!(!tx(Call, vec![named(thing, None, Consume)], vec![]) && tx(Call, vec![named(thing, Some(4), Consume)], vec![]));
        assert!(!tx(SwitchLane, vec![named(thing, Some(1), ReadWrite), named(other, None, ReadWrite)], vec![]));
        assert!(tx(SwitchLane, vec![named(thing, Some(1), ReadWrite), named(other, Some(0), ReadWrite)], vec![]) && tx(SwitchLane, vec![], vec![]));
        assert!(tx(Call, vec![named(thing, None, ReadWrite), named(other, None, Read)], vec![]), "a program can find another one there");
    }

    #[test]
    fn what_switches_lanes_reads_back_as_it_was_written_and_nothing_else_does() {
        let switch = LaneSwitch { to: LaneId(2), account: true };
        let payload = switch.to_payload();
        assert_eq!(LaneSwitch::from_payload(&payload), Some(switch));
        assert_eq!(LaneSwitch::from_payload(&[&payload[..], &[0]].concat()), None);
        assert_eq!(LaneSwitch::from_payload(&payload[1..]), None);
        assert_eq!(LaneSwitch::from_payload(&[]), None);
    }

    #[test]
    fn transaction_type_contract_modification() {
        assert!(TransactionType::Call.can_modify_contract_state());
        assert!(TransactionType::Deploy.can_modify_contract_state());
        assert!(!TransactionType::Transfer.can_modify_contract_state());
        assert!(!TransactionType::Stake.can_modify_contract_state());
    }

    #[test]
    fn signed_transaction_is_not_multi_sig_by_default() {
        let tx = Transaction {
            hash: Hash256::ZERO,
            chain_id: ChainId::MAINNET,
            lane: LaneId::FIRST,
            tx_type: TransactionType::Transfer,
            sender: Address::ZERO,
            sender_public_key: MultiPublicKey::new(crate::crypto::SignatureSchemeId::Ed25519, vec![0u8; 32]),
            nonce: Nonce::INITIAL,
            until: u64::MAX,
            inputs: vec![],
            outputs: vec![],
            gas_limit: GasAmount::from_u64(21_000),
            max_gas_price: GasPrice::ZERO,
            value: Amount::ZERO,
            payload: vec![],
            privacy_level: PrivacyLevel::Public,
            metadata: vec![],
        };
        let signed = SignedTransaction {
            transaction: tx,
            signature: MultiSignature::new(crate::crypto::SignatureSchemeId::Ed25519, vec![0u8; 64]),
            multi_signatures: vec![],
            privacy_proof: None,
        };
        assert!(!signed.is_multi_sig());
    }
}
