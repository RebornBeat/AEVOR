//! `aevor transfer`: send tokens to another account.

use aevor_client::exec::NodeConnection;
use aevor_core::transaction::{SignedTransaction, Transaction, TransactionType};

use crate::context::CliContext;
use crate::output::OutputWriter;
use crate::{CliError, CliResult};

/// Arguments of `aevor transfer`.
#[derive(Debug, clap::Args)]
pub struct TransferArgs {
    /// Recipient address (64 hex characters).
    #[arg(long)]
    pub to: String,
    /// Amount in nano (1 AEVOR = 1,000,000,000).
    #[arg(long)]
    pub amount: u64,
    /// A note everyone can read, for example a payment reference.
    #[arg(long)]
    pub note: Option<String>,
    /// The sender's key file.
    #[arg(long)]
    pub key_file: Option<std::path::PathBuf>,
}

#[derive(serde::Serialize)]
struct TransferSubmitted {
    tx_hash_hex: String,
    note: String,
}

fn build_transfer(
    chain: aevor_core::primitives::ChainId,
    max_gas_price: aevor_core::primitives::GasPrice,
    wallet: &aevor_wallet::Wallet,
    to: [u8; 32],
    amount: u64,
    nonce: u64,
    note: Option<&str>,
) -> SignedTransaction {
    let mut tx = Transaction::new_simple(
        wallet.public_key(),
        aevor_core::primitives::Nonce(nonce),
        &[],
        &[],
        to.to_vec(),
    );
    tx.tx_type = TransactionType::Transfer;
    tx.chain_id = chain;
    tx.max_gas_price = max_gas_price;
    tx.value = aevor_core::primitives::Amount::from_nano(u128::from(amount));
    tx.metadata.extend(note.map(|text| ("note".to_string(), text.as_bytes().to_vec())));
    aevor_crypto::agility::sign_without_program(tx, wallet)
}

impl TransferArgs {
    /// Sign the transfer and submit it to the node.
    ///
    /// # Errors
    /// Bad arguments, an unreadable key, an unreachable node, or a node that
    /// does not admit the transaction.
    pub fn run(&self, ctx: &CliContext, output: &OutputWriter) -> CliResult<()> {
        let to = crate::parse_hex32("to", &self.to)?;
        if self.amount == 0 {
            return Err(CliError::InvalidArgument { arg: "amount".into(), reason: "must be above zero".into() });
        }
        if self.note.as_ref().is_some_and(|n| n.len() + 4 > aevor_core::transaction::MAX_METADATA_BYTES) {
            return Err(CliError::InvalidArgument { arg: "note".into(), reason: "must be shorter than 1 KB".into() });
        }
        let wallet = crate::validator::load_wallet(self.key_file.as_ref())?;
        let mut node = ctx.network.connect()?;
        // Milliseconds since the epoch: increasing across invocations, as the
        // node's per-sender nonce rule requires.
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let limit = node.suggested_max_gas_price().map_err(|e| CliError::ConnectionFailed { reason: e.to_string() })?;
        let response = node
            .submit_transaction(&build_transfer(crate::chain_id(ctx)?, limit, &wallet, to, self.amount, nonce, self.note.as_deref()))
            .map_err(|e| CliError::ConnectionFailed { reason: e.to_string() })?;
        if !response.admitted {
            return Err(CliError::ConnectionFailed {
                reason: "the node did not admit the transfer; with several validators each sender is handled by one of them, so try another node".into(),
            });
        }
        output.print(&TransferSubmitted {
            tx_hash_hex: hex::encode(response.tx_hash.0),
            note: "admitted; check `status transaction` for the height it was included at".into(),
        });
        Ok(())
    }
}
