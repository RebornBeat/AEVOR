//! Execution context factory.
use aevor_core::consensus::ConsensusTimestamp;
use aevor_core::execution::{
    ExecutionContext, ExecutionEnvironment, ExecutionLane, ObjectAccessTracker,
};
use aevor_core::primitives::BlockHeight;
use aevor_core::transaction::{SignedTransaction, TransactionOutput};

pub struct ContextFactory;

impl ContextFactory {
    /// Build an execution context from a signed transaction.
    ///
    /// The context is what the VM executes against: who sent the transaction,
    /// what it carries, how much gas it may burn, and — importantly — the
    /// **privacy level the transaction declared**, which the execution and TEE
    /// layers enforce downstream.
    ///
    /// Returns `None` when the transaction cannot yield a usable context:
    ///
    /// - a **zero gas limit** (nothing could execute), or
    /// - a **zero chain id** (no domain separation, so the context could be
    ///   replayed against another chain).
    ///
    /// Both are refusals by construction rather than defaults quietly supplied —
    /// a context built from an under-specified transaction would execute with
    /// assumptions the sender never signed.
    #[must_use]
    pub fn from_transaction(tx: &SignedTransaction) -> Option<ExecutionContext> {
        Self::at_height(tx, BlockHeight::default(), ConsensusTimestamp::default())
    }

    /// Build an execution context bound to a specific block height and timestamp.
    ///
    /// This is the form a producing node uses: the environment carries the block
    /// the transaction is being executed in, so the context cannot be reused
    /// across blocks.
    #[must_use]
    pub fn at_height(
        tx: &SignedTransaction,
        block_height: BlockHeight,
        timestamp: ConsensusTimestamp,
    ) -> Option<ExecutionContext> {
        let inner = &tx.transaction;
        if inner.gas_limit.0 == 0 {
            return None;
        }
        if inner.chain_id.0 == 0 {
            return None;
        }

        let environment = ExecutionEnvironment {
            block_height,
            timestamp,
            chain_id: inner.chain_id,
            in_tee: false,
            available_tee_platforms: Vec::new(),
            gas_limit: inner.gas_limit,
            base_fee: inner.max_gas_price,
        };

        Some(ExecutionContext {
            transaction_hash: inner.hash,
            sender: inner.sender,
            // The receiver is the owner of the first output object: AEVOR's
            // object model expresses a transfer as an owned output rather than
            // an address field. `value` is taken from the transaction the sender
            // actually signed — never synthesised.
            receiver: inner.outputs.first().map(|output| match output {
                TransactionOutput::Create { owner, .. } | TransactionOutput::HandOver { owner, .. } => *owner,
            }),
            value: inner.value,
            input_data: inner.payload.clone(),
            environment,
            privacy_level: inner.privacy_level,
            gas_limit: inner.gas_limit,
            access_tracker: ObjectAccessTracker::default(),
            execution_lane: ExecutionLane::default(),
            tee_context: None,
        })
    }

    /// Build a context that will execute **inside a TEE**, declaring which
    /// platforms are available to the executing node.
    ///
    /// Sets `in_tee`, so downstream code can tell an enclave-backed execution
    /// from an ordinary one rather than having to assume.
    #[must_use]
    pub fn in_enclave(
        tx: &SignedTransaction,
        block_height: BlockHeight,
        timestamp: ConsensusTimestamp,
        available_platforms: Vec<aevor_core::tee::TeePlatform>,
    ) -> Option<ExecutionContext> {
        let mut ctx = Self::at_height(tx, block_height, timestamp)?;
        ctx.environment.in_tee = true;
        ctx.environment.available_tee_platforms = available_platforms;
        Some(ctx)
    }

    /// Build an execution context, returning an error if construction fails.
    ///
    /// # Errors
    /// Returns `ExecutionError::VmFailed` if the transaction lacks the context
    /// needed to construct a full execution environment.
    pub fn try_from_transaction(tx: &SignedTransaction) -> crate::ExecutionResult<ExecutionContext> {
        let hash = tx.hash();
        Self::from_transaction(tx).ok_or_else(|| crate::ExecutionError::VmFailed(
            format!("could not build execution context for transaction {hash:?}")
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aevor_core::primitives::{Address, Amount, GasAmount, GasPrice, Hash256, Nonce};
    use aevor_core::transaction::{SignedTransaction, Transaction, TransactionType};
    use aevor_core::privacy::PrivacyLevel;

    fn make_signed_tx() -> SignedTransaction {
        let tx = Transaction {
            hash: Hash256::ZERO,
            chain_id: aevor_core::primitives::ChainId::MAINNET,
            lane: aevor_core::primitives::LaneId::FIRST,
            tx_type: TransactionType::Transfer,
            sender: Address([1u8; 32]),
            sender_public_key: aevor_core::crypto::MultiPublicKey::new(aevor_core::crypto::SignatureSchemeId::Ed25519, vec![0u8; 32]),
            nonce: Nonce(0),
            until: u64::MAX,
            inputs: vec![],
            outputs: vec![],
            gas_limit: GasAmount::from_u64(21_000),
            max_gas_price: GasPrice(100),
            value: Amount::ZERO,
            payload: vec![],
            privacy_level: PrivacyLevel::Public,
            metadata: vec![],
        };
        SignedTransaction {
            transaction: tx,
            signature: aevor_core::crypto::MultiSignature::new(aevor_core::crypto::SignatureSchemeId::Ed25519, vec![0u8; 64]),
            multi_signatures: vec![],
            privacy_proof: None,
        }
    }

    // --- CAPABILITY: the factory now builds a real context (§6.4v stub built) ---

    #[test]
    fn a_context_is_built_from_a_well_formed_transaction() {
        let tx = make_signed_tx();
        let ctx = ContextFactory::from_transaction(&tx).expect("context");
        assert_eq!(ctx.sender, tx.transaction.sender);
        assert_eq!(ctx.transaction_hash, tx.transaction.hash);
        assert_eq!(ctx.gas_limit, tx.transaction.gas_limit);
        assert_eq!(ctx.environment.chain_id, tx.transaction.chain_id);
    }

    #[test]
    fn try_from_transaction_succeeds_for_a_well_formed_transaction() {
        let tx = make_signed_tx();
        assert!(ContextFactory::try_from_transaction(&tx).is_ok());
    }

    #[test]
    fn the_context_carries_the_signed_privacy_level() {
        // Privacy is an object/transaction property established in core; the
        // context must carry what the sender signed so execution and TEE can
        // enforce it.
        let tx = make_signed_tx();
        let ctx = ContextFactory::from_transaction(&tx).expect("context");
        assert_eq!(ctx.privacy_level, tx.transaction.privacy_level);
    }

    #[test]
    fn the_context_carries_the_signed_value_not_a_synthesised_one() {
        let tx = make_signed_tx();
        let ctx = ContextFactory::from_transaction(&tx).expect("context");
        assert_eq!(ctx.value, tx.transaction.value);
    }

    #[test]
    fn a_context_can_be_bound_to_a_block() {
        let tx = make_signed_tx();
        let h = aevor_core::primitives::BlockHeight(42);
        let ctx = ContextFactory::at_height(&tx, h, Default::default()).expect("context");
        assert_eq!(ctx.environment.block_height, h, "must not be reusable across blocks");
    }

    #[test]
    fn an_enclave_context_declares_it_is_in_a_tee() {
        let tx = make_signed_tx();
        let ctx = ContextFactory::in_enclave(
            &tx,
            Default::default(),
            Default::default(),
            vec![aevor_core::tee::TeePlatform::IntelSgx],
        )
        .expect("context");
        assert!(ctx.environment.in_tee, "downstream must not have to assume");
        assert_eq!(ctx.environment.available_tee_platforms.len(), 1);
    }

    #[test]
    fn an_ordinary_context_does_not_claim_to_be_in_a_tee() {
        let tx = make_signed_tx();
        let ctx = ContextFactory::from_transaction(&tx).expect("context");
        assert!(!ctx.environment.in_tee);
        assert!(ctx.tee_context.is_none());
    }

    // --- SECURITY / NEGATIVE: refuse rather than default ---

    #[test]
    fn a_zero_gas_limit_yields_no_context() {
        let mut tx = make_signed_tx();
        tx.transaction.gas_limit = GasAmount::from_u64(0);
        assert!(
            ContextFactory::from_transaction(&tx).is_none(),
            "nothing could execute; a context must not be fabricated"
        );
        assert!(ContextFactory::try_from_transaction(&tx).is_err());
    }

    #[test]
    fn a_zero_chain_id_yields_no_context() {
        // No domain separation means the context could be replayed against
        // another chain. Refuse by construction.
        let mut tx = make_signed_tx();
        tx.transaction.chain_id = aevor_core::primitives::ChainId(0);
        assert!(ContextFactory::from_transaction(&tx).is_none());
        assert!(ContextFactory::try_from_transaction(&tx).is_err());
    }

    #[test]
    fn the_factory_never_supplies_a_default_chain_id() {
        // A context must never execute under a chain id the sender did not sign.
        let mut tx = make_signed_tx();
        tx.transaction.chain_id = aevor_core::primitives::ChainId(7);
        let ctx = ContextFactory::from_transaction(&tx).expect("context");
        assert_eq!(ctx.environment.chain_id, aevor_core::primitives::ChainId(7));
    }
}
