//! Faucet core: request processing and distribution.

use serde::{Deserialize, Serialize};
use aevor_client::exec::NodeConnection;
use aevor_client::transport::TcpNodeConnection;
use aevor_core::primitives::{Address, Amount, ChainId, Hash256, Nonce};
use aevor_core::transaction::{Transaction, TransactionType};
use crate::{FaucetError, FaucetResult};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FaucetConfig {
    pub network: String,
    pub node_endpoint: String,
    /// Fingerprint of the node's certificate. With it, the connection is encrypted.
    pub node_fingerprint: Option<[u8; 32]>,
    pub distribution_amount: u64,
    pub cooldown_seconds: u64,
    pub pow_difficulty: u32,
    pub key_file: Option<std::path::PathBuf>,
    /// Where it is kept who got tokens. Beside the key file unless named.
    #[serde(default)]
    pub state_file: Option<std::path::PathBuf>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DistributionRequest {
    pub recipient: Address,
    /// The challenge it solved, and the solution.
    pub challenge: Hash256,
    pub pow_nonce: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DistributionResult {
    pub tx_hash: aevor_core::primitives::Hash256,
    pub amount: Amount,
    pub recipient: Address,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FaucetBalance { pub available: Amount }

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FaucetStatus {
    pub network: String,
    pub balance: FaucetBalance,
    pub requests_served: u64,
    pub cooldown_seconds: u64,
}

/// The faucet's signing account and its connection to a node.
pub struct FaucetAccount {
    wallet: aevor_wallet::Wallet,
    chain: ChainId,
    node: TcpNodeConnection,
    last_nonce: u64,
}

impl FaucetAccount {
    /// Load the keystore named in `config` and target its node.
    ///
    /// # Errors
    /// No key file, an unreadable keystore, a bad network or node address, or a node
    /// that cannot be reached or is on another network.
    pub fn open(config: &FaucetConfig, passphrase: &str) -> FaucetResult<Self> {
        let fail = |reason: String| FaucetError::Configuration { reason };
        let path = config.key_file.as_ref().ok_or_else(|| fail("--key-file is required".into()))?;
        let wallet = aevor_wallet::Keystore::load(passphrase, path)
            .map_err(|e| fail(format!("cannot open '{}': {e}", path.display())))?;
        let chain = ChainId::for_network(&config.network)
            .ok_or_else(|| fail(format!("unknown network '{}'", config.network)))?;
        let node = TcpNodeConnection::to_endpoint(&config.node_endpoint, config.node_fingerprint)
            .map_err(|e| fail(e.to_string()))?;
        let status = node.node_status().map_err(|e| FaucetError::Node { reason: e.to_string() })?;
        if status.chain_id != chain.0 {
            return Err(fail(format!("the node is on another network than '{}'", config.network)));
        }
        Ok(Self { wallet, chain, node, last_nonce: 0 })
    }

    /// The account tokens are sent from.
    pub fn address(&self) -> Address {
        self.wallet.address()
    }

    /// The account's balance on the node.
    ///
    /// # Errors
    /// The node is unreachable.
    pub fn balance(&self) -> FaucetResult<Amount> {
        self.node.balance(self.address()).map_err(|e| FaucetError::Node { reason: e.to_string() })
    }

    /// Sign and submit a transfer of `amount` nano to `recipient`.
    ///
    /// # Errors
    /// Too little balance, an unreachable node, or a refused transaction.
    pub fn send(&mut self, recipient: Address, amount: u64) -> FaucetResult<Hash256> {
        let available = u64::try_from(self.balance()?.as_nano()).unwrap_or(u64::MAX);
        if available <= amount {
            return Err(FaucetError::InsufficientBalance { available, requested: amount });
        }
        // Strictly increasing, as the node's per-sender nonce rule requires.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        self.last_nonce = now.max(self.last_nonce.saturating_add(1));
        let mut tx = Transaction::new_simple(
            self.wallet.public_key(),
            Nonce(self.last_nonce),
            &[],
            &[],
            recipient.0.to_vec(),
        );
        tx.tx_type = TransactionType::Transfer;
        tx.chain_id = self.chain;
        tx.max_gas_price = self.node.suggested_max_gas_price().map_err(|e| FaucetError::Node { reason: e.to_string() })?;
        tx.value = Amount::from_nano(u128::from(amount));
        let response = self
            .node
            .submit_transaction(&aevor_crypto::agility::sign_without_program(tx, &self.wallet))
            .map_err(|e| FaucetError::Node { reason: e.to_string() })?;
        if !response.admitted {
            return Err(FaucetError::Node {
                reason: "the node did not admit the transfer (wrong --network, or another validator handles this account)".into(),
            });
        }
        Ok(response.tx_hash)
    }
}

pub struct Faucet { config: FaucetConfig }
impl Faucet {
    /// Create a faucet for the given network.
    ///
    /// # Errors
    /// Returns `FaucetError::NetworkNotSupported` if `config.network` is `"mainnet"`
    /// (the faucet only operates on test networks).
    pub fn new(config: FaucetConfig) -> FaucetResult<Self> {
        if config.network == "mainnet" {
            return Err(FaucetError::NetworkNotSupported { network: config.network.clone() });
        }
        Ok(Self { config })
    }
    pub fn config(&self) -> &FaucetConfig { &self.config }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aevor_core::primitives::Amount;

    fn cfg(network: &str) -> FaucetConfig {
        FaucetConfig { network: network.into(), node_endpoint: "http://localhost:8080".into(), node_fingerprint: None, distribution_amount: 1_000_000_000, cooldown_seconds: 3600, pow_difficulty: 4, key_file: None, state_file: None }
    }

    #[test]
    fn faucet_rejects_mainnet() {
        assert!(Faucet::new(cfg("mainnet")).is_err());
    }

    #[test]
    fn faucet_accepts_testnet() {
        let f = Faucet::new(cfg("testnet")).unwrap();
        assert_eq!(f.config().network, "testnet");
    }

    #[test]
    fn faucet_accepts_devnet() {
        assert!(Faucet::new(cfg("devnet")).is_ok());
    }

    #[test]
    fn faucet_status_stores_fields() {
        let status = FaucetStatus {
            network: "testnet".into(),
            balance: FaucetBalance { available: Amount::from_nano(1_000_000) },
            requests_served: 42,
            cooldown_seconds: 3600,
        };
        assert_eq!(status.requests_served, 42);
        assert_eq!(status.balance.available.as_nano(), 1_000_000u128);
    }
}
