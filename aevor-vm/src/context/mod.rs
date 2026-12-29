//! VM execution context types.

use serde::{Deserialize, Serialize};
pub use aevor_core::execution::ExecutionContext;
use aevor_core::primitives::{Address, BlockHeight, ChainId};
use aevor_core::consensus::ConsensusTimestamp;
use aevor_core::privacy::PrivacyContext;
use aevor_core::tee::TeePlatform;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransactionContext {
    pub sender: Address,
    pub nonce: aevor_core::primitives::Nonce,
    pub gas_limit: aevor_core::primitives::GasAmount,
    pub value: aevor_core::primitives::Amount,
    /// The real sender's `NodeEngine`-level balance, snapshotted once
    /// before this batch's execution begins (§17.214/WU-26 `ea4`) — not
    /// a general "query any address" primitive, but the specific,
    /// well-scoped case every `require(balance >= X)`-style check
    /// actually needs: the caller's own. Safe as a single snapshot
    /// rather than a live query, because no transaction in this
    /// codebase's current design mutates another address's balance as a
    /// side effect. All programs of one sender in a lane see the balance from
    /// before the lane's programs ran; one that had to wait for something sees what
    /// its sender had when it was entered.
    pub sender_balance: aevor_core::primitives::Amount,
    /// The same value for every transaction in one piece of a strand. It follows from where that piece belongs:
    /// its number, the one before it, the checkpoint it builds on, and what its home had taken in. So whoever
    /// runs it again gets the same, wherever the piece comes to lie and whatever else in it still counts there.
    ///
    /// **Whoever makes the piece can choose it,** by choosing in which of its pieces something goes. It is good
    /// for spreading things and no basis for a lottery (`29` §1.14, §1.7a). It is not unique for a transaction
    /// on purpose: a contract that needs that mixes in something of its own, such as the transaction's hash.
    pub entropy_seed: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlockContext {
    pub height: BlockHeight,
    /// The chain's own time in seconds since it began (`29` §1.8).
    pub time: u64,
    pub timestamp: ConsensusTimestamp,
    pub chain_id: ChainId,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TeeContext {
    pub platform: TeePlatform,
    pub nonce: [u8; 32],
    pub is_active: bool,
}

pub type VmPrivacyContext = PrivacyContext;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VmExecutionContext {
    pub transaction: TransactionContext,
    pub block: BlockContext,
    pub tee: Option<TeeContext>,
    pub privacy: VmPrivacyContext,
}

#[cfg(test)]
mod tests {
    use super::*;
    use aevor_core::primitives::{Address, Amount, ChainId, BlockHeight, GasAmount, Nonce};
    use aevor_core::consensus::ConsensusTimestamp;
    use aevor_core::tee::TeePlatform;

    fn tx_ctx() -> TransactionContext {
        TransactionContext {
            sender: Address([1u8; 32]),
            nonce: Nonce(0),
            gas_limit: GasAmount::from_u64(21_000),
            value: Amount::ZERO,
            entropy_seed: [0u8; 32],
            sender_balance: Amount::ZERO,
        }
    }

    fn block_ctx() -> BlockContext {
        BlockContext {
            height: BlockHeight(100),
            time: 0,
            timestamp: ConsensusTimestamp::new(1, 0, 100),
            chain_id: ChainId::MAINNET,
        }
    }

    #[test]
    fn transaction_context_stores_sender_and_gas() {
        let ctx = tx_ctx();
        assert_eq!(ctx.sender, Address([1u8; 32]));
        assert_eq!(ctx.gas_limit.as_u64(), 21_000);
    }

    #[test]
    fn block_context_stores_height_and_timestamp() {
        let ctx = block_ctx();
        assert_eq!(ctx.height.as_u64(), 100);
        assert_eq!(ctx.chain_id, ChainId::MAINNET);
    }

    #[test]
    fn vm_execution_context_with_tee() {
        let ctx = VmExecutionContext {
            transaction: tx_ctx(),
            block: block_ctx(),
            tee: Some(TeeContext { platform: TeePlatform::IntelSgx, nonce: [1u8; 32], is_active: true }),
            privacy: aevor_core::privacy::PrivacyContext::default(),
        };
        assert!(ctx.tee.is_some());
        assert!(ctx.tee.unwrap().is_active);
    }

    #[test]
    fn vm_execution_context_without_tee() {
        let ctx = VmExecutionContext {
            transaction: tx_ctx(),
            block: block_ctx(),
            tee: None,
            privacy: aevor_core::privacy::PrivacyContext::default(),
        };
        assert!(ctx.tee.is_none());
    }
}
