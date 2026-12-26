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
    /// before the lane's programs ran; one that comes from another home brings
    /// along what its sender had there.
    pub sender_balance: aevor_core::primitives::Amount,
    /// A real, deterministic per-batch seed (§17.214/WU-26 `ea9`) — the
    /// same value for every transaction in the same batch/round, derived
    /// from the batch's own transaction hashes plus the checkpoint's number,
    /// so whoever runs the lane again gets the identical value. **The producer
    /// of the lane can choose it** by adding a transaction of its own: it is
    /// no basis for a lottery (`29` §1.14). Deliberately NOT unique per transaction: a
    /// contract needing per-call uniqueness mixes this with its own
    /// transaction-specific data (its own hash, a nonce) rather than
    /// this field alone — the same "shared beacon plus request-specific
    /// data" pattern real randomness-beacon systems already use.
    ///
    /// **Measured, not assumed, to not block scaling.** The producing
    /// side's hash-accumulation loop (one `Hasher::update` per
    /// transaction in the batch) is sequential, not parallelized like
    /// conflict detection or execution are — but a direct benchmark of
    /// this exact shape (BLAKE3, one 32-byte update per transaction) on
    /// this development machine measured 20ms at 100,000 transactions in
    /// one batch, 137ms at 1,000,000, and 529ms even at 5,000,000 — O(n),
    /// with per-transaction cost slightly *improving* at larger n, not
    /// degrading. Against a multi-second block interval and the real VM
    /// execution cost of that many transactions (which dominates by a
    /// wide margin), this is negligible at any batch size this system
    /// would plausibly see. If a future, much larger scale ever showed
    /// otherwise, a tree/Merkle-combine of independently-hashed chunks
    /// would parallelize this — deliberately not built preemptively,
    /// the same "measure, don't guess, revisit if profiling shows it
    /// matters" discipline already applied to the conflict-detection
    /// batch-size threshold elsewhere in this codebase.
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
    fn tee_context_all_five_platforms() {
        for platform in [
            TeePlatform::IntelSgx, TeePlatform::AmdSev, TeePlatform::ArmTrustZone,
            TeePlatform::RiscvKeystone, TeePlatform::AwsNitro,
        ] {
            let tee = TeeContext { platform, nonce: [0u8; 32], is_active: true };
            assert_eq!(tee.platform, platform);
            assert!(tee.is_active);
        }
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
