//! # Transaction Types
//!
//! The fundamental unit of work in AEVOR: transactions, their inputs/outputs,
//! signatures, receipts, and status tracking.

use serde::{Deserialize, Serialize};
use crate::primitives::{
    Address, Amount, ChainId, GasAmount, GasPrice, Hash256,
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
    /// Expected version of the object (for optimistic concurrency control).
    pub expected_version: u64,
    /// Content hash of the object at the expected version.
    pub content_hash: Hash256,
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
    /// Consume (object will be deleted after the transaction).
    Consume,
}

// ============================================================
// TRANSACTION OUTPUT
// ============================================================

/// An output of a transaction — object being created or modified.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionOutput {
    /// Identifier for the output object (may be new or existing).
    pub object_id: ObjectId,
    /// Serialized object data.
    pub data: Vec<u8>,
    /// Privacy level of this output.
    pub privacy_level: PrivacyLevel,
    /// Address that owns this output.
    pub owner: Address,
    /// Whether this output is newly created (vs modified from an input).
    pub is_new: bool,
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
    /// Transaction type.
    pub tx_type: TransactionType,
    /// Address that is initiating this transaction.
    pub sender: Address,
    /// Sender's scheme-tagged public key (for signature verification).
    /// A `MultiPublicKey` so any scheme — Ed25519, ML-DSA, Hybrid — can sign.
    pub sender_public_key: MultiPublicKey,
    /// Sender's current nonce (prevents replay attacks).
    pub nonce: Nonce,
    /// Objects being consumed or read by this transaction.
    pub inputs: Vec<TransactionInput>,
    /// Expected outputs of this transaction.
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
    /// Security level required for this transaction's finality.
    pub required_security_level: SecurityLevel,
    /// Privacy level for this transaction's execution.
    pub privacy_level: PrivacyLevel,
    /// Additional metadata (application-defined key-value pairs).
    pub metadata: Vec<(String, Vec<u8>)>,
}

impl Transaction {
    /// Returns `true` if this transaction requires TEE execution.
    pub fn requires_tee(&self) -> bool {
        self.privacy_level.requires_tee()
    }

    /// Returns the total declared read set (from inputs).
    pub fn declared_read_set(&self) -> Vec<ObjectId> {
        self.inputs
            .iter()
            .filter(|i| !matches!(i.access_type, InputAccessType::ReadWrite | InputAccessType::Consume))
            .map(|i| i.object_id)
            .collect()
    }

    /// Returns the total declared write set (from inputs + outputs).
    pub fn declared_write_set(&self) -> Vec<ObjectId> {
        let mut writes: Vec<ObjectId> = self.inputs
            .iter()
            .filter(|i| matches!(i.access_type, InputAccessType::ReadWrite | InputAccessType::Consume))
            .map(|i| i.object_id)
            .collect();
        for output in &self.outputs {
            if !output.is_new {
                writes.push(output.object_id);
            }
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
            (b"aevor-transaction-v2", self.chain_id, self.tx_type, self.sender, &self.sender_public_key, self.nonce),
            (&self.inputs, &self.outputs, self.gas_limit, self.max_gas_price, self.value),
            (&self.payload, self.required_security_level, self.privacy_level, &self.metadata),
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
                expected_version: 0,
                content_hash: Hash256::ZERO,
                access_type: InputAccessType::Read,
            });
        }
        for &object_id in writes {
            inputs.push(TransactionInput {
                object_id,
                expected_version: 0,
                content_hash: Hash256::ZERO,
                access_type: InputAccessType::ReadWrite,
            });
        }
        let mut tx = Self {
            hash: Hash256::ZERO,
            chain_id: ChainId(1),
            tx_type: TransactionType::Call,
            sender: Address([0u8; 32]),
            sender_public_key,
            nonce,
            inputs,
            outputs: Vec::new(),
            gas_limit: GasAmount(1_000_000),
            max_gas_price: GasPrice::ZERO,
            value: Amount::ZERO,
            payload,
            required_security_level: SecurityLevel::Minimal,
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

/// What became of a transaction the network has processed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionOutcome {
    /// The height of the round that processed it.
    pub height: u64,
    /// Whether it took effect. A failed transaction changed nothing but used up
    /// its nonce, so sending it again needs a new one.
    pub succeeded: bool,
}

/// The lifecycle status of a submitted transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TransactionStatus {
    /// Received and validated by the node, pending inclusion in DAG.
    Pending,
    /// Included in the Micro-DAG, awaiting finality.
    Included,
    /// Achieved Minimal security level finality (20–50ms).
    FinalizedMinimal,
    /// Achieved Basic security level finality (100–200ms).
    FinalizedBasic,
    /// Achieved Strong security level finality (500–800ms).
    FinalizedStrong,
    /// Achieved Full security level finality (<1s).
    FinalizedFull,
    /// Execution failed — state changes rolled back.
    Failed,
    /// Dropped from the mempool (gas too low, nonce too old, etc.).
    Dropped,
}

impl TransactionStatus {
    /// Returns `true` if the transaction has reached any finality level.
    pub fn is_finalized(&self) -> bool {
        matches!(
            self,
            Self::FinalizedMinimal
                | Self::FinalizedBasic
                | Self::FinalizedStrong
                | Self::FinalizedFull
        )
    }

    /// Returns `true` if the transaction is still in-flight (not finalized, failed, or dropped).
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
            Self::FinalizedMinimal => Some(SecurityLevel::Minimal),
            Self::FinalizedBasic => Some(SecurityLevel::Basic),
            Self::FinalizedStrong => Some(SecurityLevel::Strong),
            Self::FinalizedFull => Some(SecurityLevel::Full),
            _ => None,
        }
    }
}

// ============================================================
// TRANSACTION RECEIPT
// ============================================================

/// The receipt produced after a transaction is executed and finalized.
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
    fn signed_bytes_change_with_every_field_a_relay_could_alter() {
        let key = MultiPublicKey { scheme: crate::crypto::SignatureSchemeId::Ed25519, bytes: vec![1; 32] };
        let object = ObjectId(Hash256([2; 32]));
        let base = Transaction::new_simple(key, Nonce(0), &[], &[object], vec![3]);
        let mut altered = vec![base.clone(); 5];
        altered[0].value = Amount::from_nano(1);
        altered[1].tx_type = TransactionType::Unstake;
        altered[2].gas_limit = GasAmount(7);
        altered[3].max_gas_price = GasPrice(9);
        altered[4].inputs[0].access_type = InputAccessType::Read;
        for tx in altered {
            assert_ne!(tx.signing_bytes(), base.signing_bytes());
        }
    }

    #[test]
    fn transaction_status_finality_progression() {
        assert!(!TransactionStatus::Pending.is_finalized());
        assert!(!TransactionStatus::Included.is_finalized());
        assert!(TransactionStatus::FinalizedMinimal.is_finalized());
        assert!(TransactionStatus::FinalizedFull.is_finalized());
    }

    #[test]
    fn transaction_status_pending_checks() {
        assert!(TransactionStatus::Pending.is_pending());
        assert!(TransactionStatus::Included.is_pending());
        assert!(!TransactionStatus::FinalizedBasic.is_pending());
    }

    #[test]
    fn transaction_status_security_level() {
        assert_eq!(
            TransactionStatus::FinalizedFull.achieved_security_level(),
            Some(SecurityLevel::Full)
        );
        assert_eq!(
            TransactionStatus::Pending.achieved_security_level(),
            None
        );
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
            tx_type: TransactionType::Transfer,
            sender: Address::ZERO,
            sender_public_key: MultiPublicKey::new(crate::crypto::SignatureSchemeId::Ed25519, vec![0u8; 32]),
            nonce: Nonce::INITIAL,
            inputs: vec![],
            outputs: vec![],
            gas_limit: GasAmount::from_u64(21_000),
            max_gas_price: GasPrice::ZERO,
            value: Amount::ZERO,
            payload: vec![],
            required_security_level: SecurityLevel::Basic,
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
