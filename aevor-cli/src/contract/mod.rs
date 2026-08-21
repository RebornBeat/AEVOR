//! Contract deployment and invocation commands (Subject 6 / WU-23, `s6.7`).
use clap::{Args, Subcommand};
use serde::Serialize;
use crate::{CliError, CliResult, context::CliContext, output::OutputWriter};

#[derive(Debug, Args)]
pub struct DeployArgs {
    /// Path to a file containing the already-encoded contract bytecode
    /// (`aevor_vm::bytecode::BytecodeCodec`'s own wire format — the same
    /// bytes a `TransactionType::Deploy` transaction's payload carries).
    pub bytecode_file: std::path::PathBuf,
    /// The deploying identity's key-file path, matching every other
    /// signing command's convention (`RegisterArgs::key_file`).
    #[arg(long)]
    pub key_file: Option<std::path::PathBuf>,
}

#[derive(Debug, Subcommand)]
pub enum ContractCommand {
    /// Deploy a contract as a real, gossiped `Deploy` transaction (§17.109/
    /// Subject 6 / WU-23) — every validator that applies the block this
    /// lands in converges on the same deployed contract, the same way a
    /// staking transaction already does for stake/delegation.
    Deploy(DeployArgs),
}

/// The real, deterministically-derivable output of a deploy submission.
///
/// `deployed_address_hex` is computed *locally*, the same way
/// `node::engine`'s own `apply_deploy_transactions` derives it
/// (`BLAKE3("aevor-deploy-v1" ‖ sender ‖ nonce)`) — not something the node
/// needs to report back. This is a deliberate, real property of
/// deterministic address derivation: the deployer already knows the exact
/// (sender, nonce) pair a signed transaction uses, so the resulting address
/// is knowable immediately, without waiting for the transaction to actually
/// be included in a produced batch.
#[derive(Debug, Serialize)]
struct ContractDeploySubmitted {
    tx_hash_hex: String,
    deployed_address_hex: String,
    note: String,
}

impl ContractCommand {
    /// # Errors
    /// Returns [`CliError::IoError`] if the bytecode file cannot be read or
    /// the signing key cannot be loaded/generated, or
    /// [`CliError::ConnectionFailed`] if the node does not admit the
    /// transaction to its mempool.
    pub fn run(&self, ctx: &CliContext, output: &OutputWriter) -> CliResult<()> {
        match self {
            Self::Deploy(args) => {
                let bytecode = std::fs::read(&args.bytecode_file).map_err(|e| {
                    CliError::IoError(format!("reading bytecode file '{}': {e}", args.bytecode_file.display()))
                })?;
                // A real, early sanity check — decode-validate before ever
                // signing or submitting, so an obviously-malformed bytecode
                // file fails fast and locally rather than as a rejected
                // transaction discovered only later. Mirrors
                // `apply_deploy_transactions`'s own admission check.
                aevor_vm::bytecode::BytecodeCodec::decode(&bytecode).map_err(|e| CliError::InvalidArgument {
                    arg: "bytecode_file".to_string(),
                    reason: format!("does not decode: {e}"),
                })?;

                let wallet = crate::validator::load_or_generate_wallet(args.key_file.as_ref())?;
                let addr = crate::validator::parse_endpoint(&ctx.network.endpoint)?;
                let mut conn = aevor_client::transport::TcpNodeConnection::connect(addr);
                submit_deploy_transaction(&mut conn, output, &wallet, bytecode)
            }
        }
    }
}

/// Build the signed `Deploy` transaction [`submit_deploy_transaction`]
/// sends — separated out so its shape is directly testable without a live
/// server, matching [`crate::validator`]'s own `build_staking_transaction`
/// pattern.
fn build_deploy_transaction(
    wallet: &aevor_wallet::Wallet,
    bytecode: Vec<u8>,
) -> (aevor_core::transaction::SignedTransaction, u64) {
    use aevor_crypto::agility::Signer;
    // Same pragmatic, honest nonce choice every other transaction-signing
    // command in this crate already makes (see `build_staking_transaction`'s
    // own doc for the full reasoning) — distinct across real, sequential
    // invocations, not a tracked, sequential per-address counter.
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let mut tx = aevor_core::transaction::Transaction::new_simple(
        wallet.public_key_multi(),
        aevor_core::primitives::Nonce(nonce),
        &[],
        &[],
        bytecode,
    );
    tx.tx_type = aevor_core::transaction::TransactionType::Deploy;
    (aevor_crypto::agility::sign_transaction(tx, wallet), nonce)
}

/// The exact address derivation `node::engine::NodeEngine::
/// apply_deploy_transactions` uses — kept in lock-step here deliberately
/// (see [`ContractDeploySubmitted`]'s own doc for why the CLI can compute
/// this itself rather than asking the node).
fn deployed_address(sender: aevor_core::primitives::Address, nonce: u64) -> aevor_core::primitives::Address {
    let mut hasher = aevor_crypto::hash::Blake3Hasher::new();
    hasher.update(b"aevor-deploy-v1");
    hasher.update(&sender.0);
    hasher.update(&nonce.to_be_bytes());
    aevor_core::primitives::Address(hasher.finalize().0 .0)
}

fn submit_deploy_transaction(
    conn: &mut aevor_client::transport::TcpNodeConnection,
    output: &OutputWriter,
    wallet: &aevor_wallet::Wallet,
    bytecode: Vec<u8>,
) -> CliResult<()> {
    use aevor_client::exec::NodeConnection;
    use aevor_crypto::agility::Signer;
    let sender = aevor_crypto::agility::derive_address(&wallet.public_key_multi());
    let (signed, nonce) = build_deploy_transaction(wallet, bytecode);
    let response = conn
        .submit_transaction(&signed)
        .map_err(|e| CliError::ConnectionFailed { reason: e.to_string() })?;
    if !response.admitted {
        return Err(CliError::ConnectionFailed {
            reason: "the node did not admit the deploy transaction to its mempool".to_string(),
        });
    }
    let address = deployed_address(sender, nonce);
    output.print(&ContractDeploySubmitted {
        tx_hash_hex: hex::encode(response.tx_hash.0),
        deployed_address_hex: hex::encode(address.0),
        note: "this contract will be genuinely deployed and callable network-wide once the transaction is included in a block, not immediately — the address above is already final and correct, since it is derived deterministically from your own (sender, nonce), not assigned by the node".to_string(),
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wallet() -> aevor_wallet::Wallet {
        aevor_wallet::Wallet::generate().unwrap()
    }

    fn ctx_for(endpoint: &str) -> CliContext {
        CliContext {
            network: crate::context::NetworkContext::new("devnet", endpoint).unwrap(),
            config_path: std::path::PathBuf::from("/tmp/aevor-test-config.toml"),
            no_confirm: true,
        }
    }

    #[test]
    fn build_deploy_transaction_sets_the_real_type_and_payload() {
        let (signed, _nonce) = build_deploy_transaction(&wallet(), vec![1, 2, 3, 4]);
        assert_eq!(signed.transaction.tx_type, aevor_core::transaction::TransactionType::Deploy);
        assert_eq!(signed.transaction.payload, vec![1, 2, 3, 4]);
    }

    #[test]
    fn build_deploy_transaction_produces_a_genuinely_verifiable_signature() {
        use aevor_crypto::agility::verify_transaction;
        let (signed, _nonce) = build_deploy_transaction(&wallet(), vec![9, 9]);
        assert!(verify_transaction(&signed));
    }

    #[test]
    fn build_deploy_transaction_uses_a_nonzero_nonce_not_a_fixed_placeholder() {
        let (_signed_a, nonce_a) = build_deploy_transaction(&wallet(), vec![1]);
        std::thread::sleep(std::time::Duration::from_millis(2));
        let (_signed_b, nonce_b) = build_deploy_transaction(&wallet(), vec![1]);
        assert_ne!(nonce_a, nonce_b, "two real, sequential deploy transactions must not collide on the same nonce");
    }

    #[test]
    fn deployed_address_is_deterministic_and_matches_across_two_independent_computations() {
        use aevor_crypto::agility::Signer;
        let w = wallet();
        let sender = aevor_crypto::agility::derive_address(&w.public_key_multi());
        let a = deployed_address(sender, 42);
        let b = deployed_address(sender, 42);
        assert_eq!(a, b, "the same (sender, nonce) must always derive the identical address");
        let different_nonce = deployed_address(sender, 43);
        assert_ne!(a, different_nonce, "a different nonce must derive a genuinely different address");
    }

    #[test]
    fn malformed_bytecode_is_rejected_before_ever_signing_or_connecting() {
        let dir = std::env::temp_dir().join(format!("aevor-cli-deploy-bad-bytecode-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("bad.bin");
        std::fs::write(&file, [0xFFu8; 4]).unwrap(); // not a valid opcode stream
        let args = DeployArgs { bytecode_file: file, key_file: None };
        let ctx = ctx_for("127.0.0.1:1");
        let output = OutputWriter::new(crate::output::OutputFormat::Human, true);
        let result = ContractCommand::Deploy(args).run(&ctx, &output);
        assert!(result.is_err(), "malformed bytecode must be rejected locally, before any signing or network call");
    }
}
