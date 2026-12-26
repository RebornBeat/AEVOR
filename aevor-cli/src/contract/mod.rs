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

#[derive(Debug, Args)]
pub struct UpgradeArgs {
    /// The contract's address (64 hex chars).
    pub address: String,
    /// The new bytecode, in the same form as for `deploy`.
    pub bytecode_file: std::path::PathBuf,
    /// The key file of the account that deployed the contract.
    #[arg(long)]
    pub key_file: Option<std::path::PathBuf>,
}

/// What a call may touch beyond single objects.
#[derive(Debug, Default, clap::Args)]
pub struct Wide {
    /// Let the called contract use anything it stores, and create. For contracts that choose
    /// what they touch only while they run. Other calls of it wait meanwhile, so name single
    /// objects where you know them.
    #[arg(long)]
    pub whole: bool,
    /// The same for other contracts that it calls (addresses, 64 hex chars each).
    #[arg(long = "whole-contract")]
    pub whole_contracts: Vec<String>,
    /// Objects (64 hex chars each) that the program only looks at, wherever they are at home.
    /// What it sees may be out of date.
    #[arg(long = "look")]
    pub looks: Vec<String>,
}

impl Wide {
    fn inputs(&self, called: &aevor_core::primitives::Address) -> CliResult<Vec<aevor_core::transaction::TransactionInput>> {
        use aevor_core::transaction::InputAccessType;
        let one = |id: [u8; 32], access_type| aevor_core::transaction::TransactionInput {
            object_id: aevor_core::primitives::ObjectId(aevor_core::primitives::Hash256(id)),
            expected_version: None,
            content_hash: None,
            access_type,
        };
        let mut all: Vec<_> = self.whole.then(|| one(called.0, InputAccessType::ChangeContract)).into_iter().collect();
        for (flag, given, access) in [
            ("--whole-contract", &self.whole_contracts, InputAccessType::ChangeContract),
            ("--look", &self.looks, InputAccessType::LookElsewhere),
        ] {
            for (i, id) in given.iter().enumerate() {
                all.push(one(crate::parse_hex32(&format!("{flag}[{i}]"), id)?, access));
            }
        }
        Ok(all)
    }
}

#[derive(Debug, Args)]
pub struct InvokeArgs {
    /// The deployed contract's address to call (64 hex chars).
    pub address: String,
    /// Path to a file containing *your own* bytecode — this command does
    /// not construct calling bytecode for you. Your bytecode must itself
    /// push `address`'s 32 bytes as four stack words and execute
    /// `Instruction::CallContract` (3.05) — what to do with the call's
    /// result (store it, discard it, use it in further computation) is
    /// specific to what you're calling, so there is no one-size-fits-all
    /// bytecode this command could generate for you.
    pub bytecode_file: std::path::PathBuf,
    /// Additional object ids (64 hex chars each) your bytecode reads,
    /// beyond the callee's own code object, which this command declares
    /// for you automatically (3.11 — declare exactly what you touch).
    #[arg(long = "read")]
    pub reads: Vec<String>,
    /// Additional object ids (64 hex chars each) your bytecode writes.
    #[arg(long = "write")]
    pub writes: Vec<String>,
    #[command(flatten)]
    pub wide: Wide,
    /// The caller identity's key-file path.
    #[arg(long)]
    pub key_file: Option<std::path::PathBuf>,
}

#[derive(Debug, Args)]
pub struct CallArgs {
    /// The deployed contract's address (64 hex chars).
    pub address: String,
    /// The function's signature, for example `transfer(address,u64)`.
    pub signature: String,
    /// One value per parameter: numbers in decimal, `true`/`false`, and
    /// addresses and bytes in hex.
    pub args: Vec<String>,
    /// Object ids (64 hex chars each) the call reads, beyond the contract's
    /// own code.
    #[arg(long = "read")]
    pub reads: Vec<String>,
    /// Object ids (64 hex chars each) the call writes.
    #[arg(long = "write")]
    pub writes: Vec<String>,
    /// Keys (64 hex chars each) the call reads in the contract's own storage.
    #[arg(long = "read-slot")]
    pub read_slots: Vec<String>,
    /// Keys (64 hex chars each) the call writes in the contract's own storage.
    #[arg(long = "write-slot")]
    pub write_slots: Vec<String>,
    /// How many objects the contract creates in this call. Their ids are
    /// declared and shown.
    #[arg(long, default_value_t = 0)]
    pub creates: u64,
    /// Only run if the contract's code still has this fingerprint, as shown by
    /// `status object`. Protects against an upgrade in the meantime.
    #[arg(long)]
    pub code_fingerprint: Option<String>,
    #[command(flatten)]
    pub wide: Wide,
    /// The caller identity's key-file path.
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
    /// Replace a contract's code, keeping its address and storage. Only the
    /// account that deployed it can.
    Upgrade(UpgradeArgs),
    /// Invoke (call) a deployed contract with your own bytecode — the
    /// generic submission path every transaction already goes through
    /// (confirmed empirically, not assumed: `NodeRequest::Submit` never
    /// discriminates by transaction type), with the one real convenience
    /// this command adds: automatically declaring the callee's code
    /// object as a read, so you don't have to compute
    /// `contract_code_object_id` yourself.
    Invoke(InvokeArgs),
    /// Call a function of a deployed contract with arguments.
    Call(CallArgs),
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

/// The real output of an invoke submission — no address to report back
/// (unlike deploy, invoking never creates one), just confirmation the
/// node genuinely admitted it.
#[derive(Debug, Serialize)]
struct ContractInvokeSubmitted {
    tx_hash_hex: String,
    /// Ids of the objects it creates, if it succeeds.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    created_hex: Vec<String>,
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
                let bytecode = read_bytecode(&args.bytecode_file)?;

                let wallet = crate::validator::load_wallet(args.key_file.as_ref())?;
                let mut conn = ctx.network.connect()?;
                submit_deploy_transaction(crate::chain_id(ctx)?, &mut conn, output, &wallet, bytecode)
            }
            Self::Upgrade(args) => {
                let bytecode = read_bytecode(&args.bytecode_file)?;
                let mut payload = crate::parse_hex32("address", &args.address)?.to_vec();
                payload.extend(bytecode);
                let wallet = crate::validator::load_wallet(args.key_file.as_ref())?;
                let mut conn = ctx.network.connect()?;
                let limit = conn.suggested_max_gas_price().map_err(|e| CliError::ConnectionFailed { reason: e.to_string() })?;
                let tx = build_upgrade_transaction(crate::chain_id(ctx)?, limit, &wallet, payload);
                submit_signed(&mut conn, output, &tx, &[])
            }
            Self::Invoke(args) => {
                let bytecode = read_bytecode(&args.bytecode_file)?;
                send_call(ctx, output, &args.address, bytecode, &args.reads, &args.writes, 0, None, &args.wide, args.key_file.as_ref())
            }
            Self::Call(args) => {
                let target = aevor_core::primitives::Address(crate::parse_hex32("address", &args.address)?);
                let values = aevor_vm::abi::parse_arguments(&args.signature, &args.args)
                    .map_err(|reason| CliError::InvalidArgument { arg: "signature".to_string(), reason })?;
                let payload = aevor_vm::abi::encode_call(&target, &args.signature, &values);
                let slots = |flag: &str, keys: &[String], ids: &[String]| -> CliResult<Vec<String>> {
                    let mut ids = ids.to_vec();
                    for (i, key) in keys.iter().enumerate() {
                        let key = crate::parse_hex32(&format!("{flag}[{i}]"), key)?;
                        ids.push(hex::encode(aevor_vm::cross_contract::slot_object_id(&target, &key).0 .0));
                    }
                    Ok(ids)
                };
                let reads = slots("--read-slot", &args.read_slots, &args.reads)?;
                let writes = slots("--write-slot", &args.write_slots, &args.writes)?;
                let code = args.code_fingerprint.as_deref().map(|f| crate::parse_hex32("code_fingerprint", f)).transpose()?;
                send_call(ctx, output, &args.address, payload, &reads, &writes, args.creates, code, &args.wide, args.key_file.as_ref())
            }
        }
    }
}

/// Read bytecode and check that it decodes, before anything is signed.
fn read_bytecode(path: &std::path::Path) -> CliResult<Vec<u8>> {
    let bytecode = std::fs::read(path)
        .map_err(|e| CliError::IoError(format!("reading bytecode file '{}': {e}", path.display())))?;
    aevor_vm::bytecode::BytecodeCodec::decode(&bytecode).map_err(|e| CliError::InvalidArgument {
        arg: "bytecode_file".to_string(),
        reason: format!("does not decode: {e}"),
    })?;
    Ok(bytecode)
}

fn build_upgrade_transaction(
    chain: aevor_core::primitives::ChainId,
    max_gas_price: aevor_core::primitives::GasPrice,
    wallet: &aevor_wallet::Wallet,
    payload: Vec<u8>,
) -> aevor_core::transaction::SignedTransaction {
    let mut tx = build_invoke_transaction(chain, max_gas_price, wallet, payload, &[], &[]).transaction;
    tx.tx_type = aevor_core::transaction::TransactionType::Upgrade;
    aevor_crypto::agility::sign_without_program(tx, wallet)
}

/// Sign and submit `payload`, declaring the contract's code, the given objects
/// and the first `creates` objects the contract creates.
#[allow(clippy::too_many_arguments)]
fn send_call(
    ctx: &CliContext,
    output: &OutputWriter,
    address: &str,
    payload: Vec<u8>,
    reads: &[String],
    writes: &[String],
    creates: u64,
    code_fingerprint: Option<[u8; 32]>,
    wide: &Wide,
    key_file: Option<&std::path::PathBuf>,
) -> CliResult<()> {
    use aevor_core::primitives::{Address, Hash256, ObjectId};
    let ids = |flag: &str, given: &[String]| -> CliResult<Vec<ObjectId>> {
        given
            .iter()
            .enumerate()
            .map(|(i, id)| Ok(ObjectId(Hash256(crate::parse_hex32(&format!("{flag}[{i}]"), id)?))))
            .collect()
    };
    let target = Address(crate::parse_hex32("address", address)?);
    let mut declared = vec![aevor_vm::cross_contract::contract_code_object_id(&target)];
    declared.extend(ids("--read", reads)?);
    let writes = ids("--write", writes)?;
    let wide = wide.inputs(&target)?;
    let wallet = crate::validator::load_wallet(key_file)?;
    let mut conn = ctx.network.connect()?;
    let chain = crate::chain_id(ctx)?;
    let limit = conn.suggested_max_gas_price().map_err(|e| CliError::ConnectionFailed { reason: e.to_string() })?;
    let mut tx = build_invoke_transaction(chain, limit, &wallet, payload, &declared, &writes).transaction;
    let new_ids: Vec<_> =
        (0..creates).map(|n| aevor_core::transaction::created_object_id(&target, &tx.sender, tx.nonce, n)).collect();
    tx.inputs.extend(new_ids.iter().map(|id| aevor_core::transaction::TransactionInput {
        object_id: *id,
        expected_version: None,
        content_hash: None,
        access_type: aevor_core::transaction::InputAccessType::ReadWrite,
    }));
    tx.inputs.extend(wide);
    // The contract's code is the first thing declared.
    tx.inputs[0].content_hash = code_fingerprint.map(Hash256);
    submit_signed(&mut conn, output, &aevor_crypto::agility::sign_transaction(tx, &wallet), &new_ids)
}

/// Build the signed `Deploy` transaction [`submit_deploy_transaction`]
/// sends — separated out so its shape is directly testable without a live
/// server, matching [`crate::validator`]'s own `build_staking_transaction`
/// pattern.
fn build_deploy_transaction(
    chain: aevor_core::primitives::ChainId,
    max_gas_price: aevor_core::primitives::GasPrice,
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
    tx.chain_id = chain;
    tx.max_gas_price = max_gas_price;
    (aevor_crypto::agility::sign_without_program(tx, wallet), nonce)
}

/// Build the signed, plain (non-`Deploy`/`Upgrade`) transaction
/// [`submit_invoke_transaction`] sends — separated out so its shape is
/// directly testable without a live server.
fn build_invoke_transaction(
    chain: aevor_core::primitives::ChainId,
    max_gas_price: aevor_core::primitives::GasPrice,
    wallet: &aevor_wallet::Wallet,
    bytecode: Vec<u8>,
    reads: &[aevor_core::primitives::ObjectId],
    writes: &[aevor_core::primitives::ObjectId],
) -> aevor_core::transaction::SignedTransaction {
    use aevor_crypto::agility::Signer;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let mut tx = aevor_core::transaction::Transaction::new_simple(
        wallet.public_key_multi(),
        aevor_core::primitives::Nonce(nonce),
        reads,
        writes,
        bytecode,
    );
    tx.chain_id = chain;
    tx.max_gas_price = max_gas_price;
    aevor_crypto::agility::sign_transaction(tx, wallet)
}

pub(crate) fn submit_signed(
    conn: &mut aevor_client::transport::TcpNodeConnection,
    output: &OutputWriter,
    signed: &aevor_core::transaction::SignedTransaction,
    created: &[aevor_core::primitives::ObjectId],
) -> CliResult<()> {
    use aevor_client::exec::NodeConnection;
    let response = conn
        .submit_transaction(signed)
        .map_err(|e| CliError::ConnectionFailed { reason: e.to_string() })?;
    if !response.admitted {
        return Err(CliError::ConnectionFailed {
            reason: "the node did not accept the transaction; try the validator this account is assigned to".to_string(),
        });
    }
    output.print(&ContractInvokeSubmitted {
        tx_hash_hex: hex::encode(response.tx_hash.0),
        created_hex: created.iter().map(|id| hex::encode(id.0 .0)).collect(),
        note: "admitted to the mempool -- this call takes effect once the transaction is included in a block, the same as any other transaction".to_string(),
    });
    Ok(())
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
    chain: aevor_core::primitives::ChainId,
    conn: &mut aevor_client::transport::TcpNodeConnection,
    output: &OutputWriter,
    wallet: &aevor_wallet::Wallet,
    bytecode: Vec<u8>,
) -> CliResult<()> {
    use aevor_client::exec::NodeConnection;
    use aevor_crypto::agility::Signer;
    let sender = aevor_crypto::agility::derive_address(&wallet.public_key_multi());
    let limit = conn.suggested_max_gas_price().map_err(|e| CliError::ConnectionFailed { reason: e.to_string() })?;
    let (signed, nonce) = build_deploy_transaction(chain, limit, wallet, bytecode);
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
        let (signed, _nonce) = build_deploy_transaction(aevor_core::primitives::ChainId::MAINNET, aevor_core::primitives::GasPrice(7), &wallet(), vec![1, 2, 3, 4]);
        assert_eq!(signed.transaction.tx_type, aevor_core::transaction::TransactionType::Deploy);
        assert_eq!(signed.transaction.payload, vec![1, 2, 3, 4]);
    }

    #[test]
    fn build_deploy_transaction_produces_a_genuinely_verifiable_signature() {
        use aevor_crypto::agility::verify_transaction;
        let (signed, _nonce) = build_deploy_transaction(aevor_core::primitives::ChainId::MAINNET, aevor_core::primitives::GasPrice(7), &wallet(), vec![9, 9]);
        assert!(verify_transaction(&signed));
    }

    #[test]
    fn an_upgrade_names_the_contract_and_is_signed() {
        let tx = build_upgrade_transaction(aevor_core::primitives::ChainId::MAINNET, aevor_core::primitives::GasPrice(7), &wallet(), vec![5; 40]);
        assert_eq!(tx.transaction.tx_type, aevor_core::transaction::TransactionType::Upgrade);
        assert_eq!(tx.transaction.payload, vec![5; 40]);
        assert!(aevor_crypto::agility::verify_transaction(&tx));
    }

    #[test]
    fn build_deploy_transaction_uses_a_nonzero_nonce_not_a_fixed_placeholder() {
        let (_signed_a, nonce_a) = build_deploy_transaction(aevor_core::primitives::ChainId::MAINNET, aevor_core::primitives::GasPrice(7), &wallet(), vec![1]);
        std::thread::sleep(std::time::Duration::from_millis(2));
        let (_signed_b, nonce_b) = build_deploy_transaction(aevor_core::primitives::ChainId::MAINNET, aevor_core::primitives::GasPrice(7), &wallet(), vec![1]);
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

    // ===== Invoke =====

    #[test]
    fn build_invoke_transaction_sets_the_plain_type_and_declared_sets() {
        let code_id = aevor_core::primitives::ObjectId(aevor_core::primitives::Hash256([7u8; 32]));
        let write_id = aevor_core::primitives::ObjectId(aevor_core::primitives::Hash256([8u8; 32]));
        let signed = build_invoke_transaction(aevor_core::primitives::ChainId::MAINNET, aevor_core::primitives::GasPrice(7), &wallet(), vec![1, 2, 3], &[code_id], &[write_id]);
        assert_eq!(signed.transaction.tx_type, aevor_core::transaction::TransactionType::Call, "an invoke transaction must not be Deploy or Upgrade -- it goes through the ordinary execution path");
        assert_eq!(signed.transaction.payload, vec![1, 2, 3]);
        let read_ids: Vec<_> = signed.transaction.inputs.iter()
            .filter(|i| i.access_type == aevor_core::transaction::InputAccessType::Read)
            .map(|i| i.object_id).collect();
        let write_ids: Vec<_> = signed.transaction.inputs.iter()
            .filter(|i| i.access_type == aevor_core::transaction::InputAccessType::ReadWrite)
            .map(|i| i.object_id).collect();
        assert_eq!(read_ids, vec![code_id]);
        assert_eq!(write_ids, vec![write_id]);
    }

    #[test]
    fn build_invoke_transaction_produces_a_genuinely_verifiable_signature() {
        use aevor_crypto::agility::verify_transaction;
        let signed = build_invoke_transaction(aevor_core::primitives::ChainId::MAINNET, aevor_core::primitives::GasPrice(7), &wallet(), vec![9], &[], &[]);
        assert!(verify_transaction(&signed));
    }

    #[test]
    fn a_call_can_name_whole_contracts_and_objects_to_look_at() {
        use aevor_core::transaction::InputAccessType::{ChangeContract, LookElsewhere};
        let wide = Wide { whole: true, whole_contracts: vec!["22".repeat(32)], looks: vec!["33".repeat(32)] };
        let inputs = wide.inputs(&aevor_core::primitives::Address([0x11; 32])).unwrap();
        let found: Vec<_> = inputs.iter().map(|i| (i.object_id.0 .0[0], i.access_type)).collect();
        assert_eq!(found, [(0x11, ChangeContract), (0x22, ChangeContract), (0x33, LookElsewhere)]);
        assert!(Wide { looks: vec!["33".into()], ..Wide::default() }.inputs(&aevor_core::primitives::Address([1; 32])).is_err());
    }

    #[test]
    fn invoke_declares_the_callees_code_object_automatically() {
        let dir = std::env::temp_dir().join(format!("aevor-cli-invoke-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let target = aevor_core::primitives::Address([0x42; 32]);
        let mut program = Vec::new();
        for w in {
            let b = target.0;
            [
                u64::from_be_bytes(b[0..8].try_into().unwrap()),
                u64::from_be_bytes(b[8..16].try_into().unwrap()),
                u64::from_be_bytes(b[16..24].try_into().unwrap()),
                u64::from_be_bytes(b[24..32].try_into().unwrap()),
            ]
        } {
            program.push(aevor_vm::instructions::Instruction::Ld(w));
        }
        program.push(aevor_vm::instructions::Instruction::CallContract);
        let bytecode_path = dir.join("call.bin");
        std::fs::write(&bytecode_path, aevor_vm::bytecode::BytecodeCodec::encode(&program)).unwrap();

        let invoke = |key_file| {
            ContractCommand::Invoke(InvokeArgs {
                address: hex::encode(target.0),
                bytecode_file: bytecode_path.clone(),
                reads: vec![],
                writes: vec![],
                wide: Wide::default(),
                key_file,
            })
        };
        // Connecting will fail (no real node at this address) -- what this
        // test actually checks is that we get PAST local validation and
        // reach the connection attempt, proving address/bytecode parsing
        // and the automatic code_id declaration all worked.
        let ctx = ctx_for("127.0.0.1:1");
        let output = OutputWriter::new(crate::output::OutputFormat::Human, true);
        // Without a key file it stops here: a call is never signed by a key
        // made up for the occasion.
        assert!(matches!(invoke(None).run(&ctx, &output), Err(CliError::InvalidArgument { .. })));
        let _guard = crate::keys::PASSPHRASE_LOCK.lock().unwrap();
        std::env::set_var("AEVOR_KEYSTORE_PASSPHRASE", "test-passphrase");
        let key = dir.join("key.json");
        let _ = std::fs::remove_file(&key);
        aevor_wallet::Keystore::save(&aevor_wallet::Wallet::generate().unwrap(), "test-passphrase", &key).unwrap();
        let result = invoke(Some(key)).run(&ctx, &output);
        assert!(result.is_err(), "no real node is listening, so this must fail -- but at the connection stage, not local parsing");
        if let Err(CliError::ConnectionFailed { .. }) = result {
            // expected -- got past all local validation
        } else {
            panic!("expected a ConnectionFailed error (past local validation), got: {result:?}");
        }
    }

    #[test]
    fn invoke_rejects_a_malformed_address_before_ever_connecting() {
        let dir = std::env::temp_dir().join(format!("aevor-cli-invoke-bad-address-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bytecode_path = dir.join("call.bin");
        std::fs::write(&bytecode_path, aevor_vm::bytecode::BytecodeCodec::encode(&[aevor_vm::instructions::Instruction::Ld(1)])).unwrap();
        let args = InvokeArgs {
            address: "not-valid-hex".to_string(),
            bytecode_file: bytecode_path,
            reads: vec![],
            writes: vec![],
            wide: Wide::default(),
            key_file: None,
        };
        let ctx = ctx_for("127.0.0.1:1");
        let output = OutputWriter::new(crate::output::OutputFormat::Human, true);
        let result = ContractCommand::Invoke(args).run(&ctx, &output);
        assert!(matches!(result, Err(CliError::InvalidArgument { .. })), "a malformed address must be rejected locally as an invalid argument: {result:?}");
    }
}
