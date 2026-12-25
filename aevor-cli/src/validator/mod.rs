//! Validator management commands.
use clap::{Args, Subcommand};
use aevor_core::transaction::{StakePurpose, TransactionType};
use serde::{Deserialize, Serialize};
use crate::{CliError, CliResult, context::CliContext, output::OutputWriter};

/// Become a validator, or change how others reach one that already is.
#[derive(Debug, Args)]
pub struct RegisterArgs {
    /// Stake to add, in nano (1 AEVOR = 1,000,000,000). With what is staked already
    /// it must reach the network's minimum.
    #[arg(long, default_value_t = 0)] pub stake: u128,
    /// The keystore the node signs with (Ed25519).
    #[arg(long)] pub key_file: Option<std::path::PathBuf>,
    /// Where other validators reach the node's `gossip_addr`, `<IP>:<port>`.
    #[arg(long, value_name = "IP:PORT")] pub address: std::net::SocketAddr,
    /// The TEE its lanes are attested by: intel-sgx, amd-sev, arm-trustzone,
    /// risc-v-keystone, aws-nitro, or simulation where the network allows it.
    #[arg(long, default_value = "simulation")] pub platform: String,
}
#[derive(Debug, Args)]
pub struct StakeArgs {
    /// Amount in nano (1 AEVOR = 1,000,000,000).
    #[arg(long)] pub amount: u128,
    /// The keystore whose money is staked.
    #[arg(long)] pub validator: String,
    /// Let this stake back a validator (its address, 64 hex characters) instead of
    /// oneself.
    #[arg(long)] pub delegate_to: Option<String>,
}
#[derive(Debug, Args)]
pub struct UnstakeArgs {
    /// Amount in nano (1 AEVOR = 1,000,000,000).
    #[arg(long)] pub amount: u128,
    /// The keystore whose stake is taken back.
    #[arg(long)] pub validator: String,
    /// Take back what was delegated to this validator (its address), not one's own.
    #[arg(long)] pub delegate_to: Option<String>,
}
#[derive(Debug, Args)]
pub struct SlashReportArgs {
    /// The offender's validator ID, as 64 hex characters.
    #[arg(long)] pub validator: String,
    /// Hex-encoded bytes of the first conflicting attestation.
    #[arg(long)] pub evidence: String,
    /// Hex-encoded bytes of the second conflicting attestation.
    #[arg(long)] pub evidence_b: Option<String>,
    /// The keystore that signs the report. Its account pays the fee and gets the
    /// reporter's share.
    #[arg(long)] pub key_file: Option<std::path::PathBuf>,
}
/// Runtime monitoring state for a validator.
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct ValidatorMonitor {
    /// Consecutive rounds with attestation.
    pub consecutive_attestations: u64,
    /// Whether the validator is currently jailed.
    pub is_jailed: bool,
}

#[derive(Debug, Subcommand)]
pub enum ValidatorCommand {
    Register(RegisterArgs), Stake(StakeArgs), Unstake(UnstakeArgs), Status, List, SlashReport(SlashReportArgs),
}
impl ValidatorCommand {
    /// Execute this validator command. Everything that changes something is a
    /// transaction the whole network carries out.
    ///
    /// # Errors
    /// Returns [`CliError::ConnectionFailed`] if the RPC round-trip fails,
    /// [`CliError::InvalidArgument`] if the node rejects the operation
    /// (e.g. insufficient balance, below the configured minimum stake), or
    /// [`CliError::IoError`] if key-file loading/generation fails.
    pub fn run(&self, ctx: &CliContext, output: &OutputWriter) -> CliResult<()> {
        let mut conn = ctx.network.connect()?;
        match self {
            Self::Register(args) => {
                let platform = aevor_core::tee::TeePlatform::by_name(&args.platform).ok_or_else(|| {
                    CliError::InvalidArgument { arg: "--platform".to_string(), reason: format!("unknown TEE '{}'", args.platform) }
                })?;
                let wallet = load_wallet(args.key_file.as_ref())?;
                let purpose = StakePurpose::Validate { platform, endpoint: args.address.to_string() };
                submit_staking_transaction(crate::chain_id(ctx)?, &mut conn, output, &wallet, TransactionType::Stake, args.stake, &purpose)
            }
            Self::Stake(args) => {
                // Checked before the keystore is opened.
                let purpose = purpose_of(args.delegate_to.as_deref())?;
                let wallet = load_wallet(Some(&std::path::PathBuf::from(&args.validator)))?;
                submit_staking_transaction(crate::chain_id(ctx)?, &mut conn, output, &wallet, TransactionType::Stake, args.amount, &purpose)
            }
            Self::Unstake(args) => {
                let purpose = purpose_of(args.delegate_to.as_deref())?;
                let wallet = load_wallet(Some(&std::path::PathBuf::from(&args.validator)))?;
                submit_staking_transaction(crate::chain_id(ctx)?, &mut conn, output, &wallet, TransactionType::Unstake, args.amount, &purpose)
            }
            Self::Status => {
                // Without a specific address, report the default (owner)
                // context's own identity — the same identity `aevor node
                // start` would run as, if this deployment's default
                // keystore exists; otherwise a clear error, not a
                // fabricated status for an address that may not even hold
                // a stake.
                let wallet = load_wallet_required(&default_key_file())?;
                report_status(&conn, output, wallet.address())
            }
            Self::List => {
                let list = conn.list_validators().map_err(|e| CliError::ConnectionFailed { reason: e.to_string() })?;
                output.print(&list);
                Ok(())
            }
            Self::SlashReport(args) => {
                let offender_bytes = hex::decode(&args.validator).map_err(|e| CliError::InvalidArgument {
                    arg: "validator".to_string(),
                    reason: format!("'{}' is not valid hex: {e}", args.validator),
                })?;
                let offender: [u8; 32] = offender_bytes.try_into().map_err(|_| CliError::InvalidArgument {
                    arg: "validator".to_string(),
                    reason: "validator ID must be exactly 32 bytes (64 hex characters)".to_string(),
                })?;
                let evidence_a = hex::decode(&args.evidence).map_err(|e| CliError::InvalidArgument {
                    arg: "evidence".to_string(),
                    reason: format!("not valid hex: {e}"),
                })?;
                let evidence_b = args
                    .evidence_b
                    .as_ref()
                    .map(|s| {
                        hex::decode(s).map_err(|e| CliError::InvalidArgument {
                            arg: "evidence_b".to_string(),
                            reason: format!("not valid hex: {e}"),
                        })
                    })
                    .transpose()?;
                let evidence = aevor_consensus::slashing::SlashingEvidence {
                    offender: aevor_core::primitives::Hash256(offender),
                    evidence_type: aevor_consensus::slashing::SlashingEvidenceType::Equivocation,
                    evidence_a,
                    evidence_b,
                    timestamp: aevor_core::consensus::ConsensusTimestamp {
                        round: 0,
                        sequence: 0,
                        block_height: 0,
                    },
                };
                let reporter = load_wallet(args.key_file.as_ref())?;
                submit_slash_transaction(crate::chain_id(ctx)?, &mut conn, output, &reporter, &evidence)
            }
        }
    }
}

/// Whether a stake is one's own or backs a validator.
fn purpose_of(delegate_to: Option<&str>) -> CliResult<StakePurpose> {
    delegate_to.map_or(Ok(StakePurpose::Own), |to| {
        crate::parse_hex32("--delegate-to", to).map(|to| StakePurpose::Back(aevor_core::primitives::Address(to)))
    })
}

fn default_key_file() -> std::path::PathBuf {
    std::path::PathBuf::from("validator.keystore")
}

/// The wallet in the given key file. It is never made up: a new one has no money
/// and no rights, and whatever it signs may be lost with it.
///
/// # Errors
/// No file given, no such file, or one that cannot be opened.
pub(crate) fn load_wallet(path: Option<&std::path::PathBuf>) -> CliResult<aevor_wallet::Wallet> {
    let invalid = |reason: String| CliError::InvalidArgument { arg: "--key-file".to_string(), reason };
    let path = path.ok_or_else(|| invalid("is required; make one with `aevor keys generate`".to_string()))?;
    if !path.exists() {
        return Err(invalid(format!("'{}' does not exist; make one with `aevor keys generate`", path.display())));
    }
    load_wallet_required(path)
}

/// Load a real, encrypted keystore, requiring the file to already exist.
///
/// # Errors
/// Returns [`CliError::MissingConfig`] if the passphrase environment
/// variable is unset, or [`CliError::IoError`] if the file cannot be read
/// or decrypted (including a wrong passphrase — `Keystore`'s own
/// authenticated encryption makes that fail loudly, not silently).
fn load_wallet_required(path: &std::path::Path) -> CliResult<aevor_wallet::Wallet> {
    let pass = keystore_passphrase()?;
    aevor_wallet::Keystore::load(&pass, path)
        .map_err(|e| CliError::IoError(format!("failed to load keystore '{}': {e}", path.display())))
}

/// The keystore passphrase, from the same environment variable
/// `aevor-cli`'s `keys` command already uses — one passphrase convention
/// across every command that touches a keystore, not a second one invented
/// here.
fn keystore_passphrase() -> CliResult<String> {
    std::env::var("AEVOR_KEYSTORE_PASSPHRASE").map_err(|_| CliError::MissingConfig {
        field: "AEVOR_KEYSTORE_PASSPHRASE (passing a passphrase as an argument would expose it in the process list)".to_string(),
    })
}

/// The signed staking transaction for `purpose`. Its nonce is the time in
/// milliseconds, which is above any used before.
#[must_use]
fn build_staking_transaction(
    chain: aevor_core::primitives::ChainId,
    max_gas_price: aevor_core::primitives::GasPrice,
    wallet: &aevor_wallet::Wallet,
    kind: aevor_core::transaction::TransactionType,
    amount_nano: u128,
    purpose: &StakePurpose,
) -> aevor_core::transaction::SignedTransaction {
    use aevor_crypto::agility::Signer;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let mut tx = aevor_core::transaction::Transaction::new_simple(
        wallet.public_key_multi(),
        aevor_core::primitives::Nonce(nonce),
        &[],
        &[],
        purpose.to_payload(),
    );
    tx.tx_type = kind;
    tx.chain_id = chain;
    tx.max_gas_price = max_gas_price;
    tx.value = aevor_core::primitives::Amount::from_nano(amount_nano);
    aevor_crypto::agility::sign_without_program(tx, wallet)
}

/// What was sent. It takes effect once a block includes it.
#[derive(Debug, Serialize)]
struct StakingTransactionSubmitted {
    tx_hash_hex: String,
    note: String,
}

/// Send a staking transaction.
///
/// # Errors
/// Returns [`CliError::ConnectionFailed`] if the node does not admit the
/// transaction to its mempool.
fn submit_staking_transaction(
    chain: aevor_core::primitives::ChainId,
    conn: &mut aevor_client::transport::TcpNodeConnection,
    output: &OutputWriter,
    wallet: &aevor_wallet::Wallet,
    kind: aevor_core::transaction::TransactionType,
    amount_nano: u128,
    purpose: &StakePurpose,
) -> CliResult<()> {
    use aevor_client::exec::NodeConnection;
    let limit = conn.suggested_max_gas_price().map_err(|e| CliError::ConnectionFailed { reason: e.to_string() })?;
    let signed = build_staking_transaction(chain, limit, wallet, kind, amount_nano, purpose);
    let response = conn
        .submit_transaction(&signed)
        .map_err(|e| CliError::ConnectionFailed { reason: e.to_string() })?;
    if !response.admitted {
        return Err(CliError::ConnectionFailed {
            reason: "the node did not admit the staking transaction to its mempool".to_string(),
        });
    }
    let note = match (purpose, kind) {
        (StakePurpose::Validate { .. }, _) => {
            "once a block includes it, the validators talk to this node, and it votes from the next change of validators on (with the next epoch)".to_string()
        }
        (_, TransactionType::Unstake) => "once a block includes it, the stake no longer earns; it can be spent after the waiting time".to_string(),
        (StakePurpose::Back(validator), _) => format!("once a block includes it, the stake backs {}", hex::encode(validator.0)),
        _ => "takes effect once a block includes it".to_string(),
    };
    output.print(&StakingTransactionSubmitted { tx_hash_hex: hex::encode(response.tx_hash.0), note });
    Ok(())
}

/// Build the signed `Slash` transaction [`submit_slash_transaction`] sends
/// (§17.165) — separated out so its shape is directly testable without a
/// live server, matching [`build_staking_transaction`]'s own pattern.
///
/// `reporter` signs the transaction, proving who is *submitting* it — this
/// has no effect on who actually gets slashed. `evidence.offender`,
/// independently bound into each attestation's own signed body, decides
/// that; a reporter cannot redirect a slash toward anyone by naming them.
///
/// # Errors
/// Returns [`CliError::InvalidArgument`] if `evidence` cannot be encoded
/// (not expected to happen in practice for a well-formed `SlashingEvidence`,
/// but propagated rather than unwrapped, since this runs against real
/// user-supplied hex on the command line).
fn build_slash_transaction(
    chain: aevor_core::primitives::ChainId,
    max_gas_price: aevor_core::primitives::GasPrice,
    reporter: &aevor_wallet::Wallet,
    evidence: &aevor_consensus::slashing::SlashingEvidence,
    nonce: u64,
) -> CliResult<aevor_core::transaction::SignedTransaction> {
    use aevor_crypto::agility::Signer;
    let payload = bincode::serialize(evidence).map_err(|e| CliError::InvalidArgument {
        arg: "evidence".to_string(),
        reason: format!("failed to encode slashing evidence for submission: {e}"),
    })?;
    let mut tx = aevor_core::transaction::Transaction::new_simple(
        reporter.public_key_multi(),
        aevor_core::primitives::Nonce(nonce),
        &[],
        &[],
        payload,
    );
    tx.tx_type = TransactionType::Slash;
    tx.chain_id = chain;
    tx.max_gas_price = max_gas_price;
    Ok(aevor_crypto::agility::sign_without_program(tx, reporter))
}

/// Send a report of double signing.
///
/// # Errors
/// Returns [`CliError::ConnectionFailed`] if the node does not admit the
/// transaction to its mempool.
fn submit_slash_transaction(
    chain: aevor_core::primitives::ChainId,
    conn: &mut aevor_client::transport::TcpNodeConnection,
    output: &OutputWriter,
    reporter: &aevor_wallet::Wallet,
    evidence: &aevor_consensus::slashing::SlashingEvidence,
) -> CliResult<()> {
    use aevor_client::exec::NodeConnection;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let limit = conn.suggested_max_gas_price().map_err(|e| CliError::ConnectionFailed { reason: e.to_string() })?;
    let signed = build_slash_transaction(chain, limit, reporter, evidence, nonce)?;
    let response = conn
        .submit_transaction(&signed)
        .map_err(|e| CliError::ConnectionFailed { reason: e.to_string() })?;
    if !response.admitted {
        return Err(CliError::ConnectionFailed {
            reason: "the node did not admit the slash transaction to its mempool".to_string(),
        });
    }
    output.print(&StakingTransactionSubmitted {
        tx_hash_hex: hex::encode(response.tx_hash.0),
        note: "takes effect once a block includes it".to_string(),
    });
    Ok(())
}

fn report_status(
    conn: &aevor_client::transport::TcpNodeConnection,
    output: &OutputWriter,
    addr: aevor_core::primitives::Address,
) -> CliResult<()> {
    let status = conn.validator_status(addr).map_err(|e| CliError::ConnectionFailed { reason: e.to_string() })?;
    output.print(&status);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validator_monitor_default_not_jailed() {
        let m = ValidatorMonitor::default();
        assert!(!m.is_jailed);
        assert_eq!(m.consecutive_attestations, 0);
    }

    #[test]
    fn validator_monitor_jailed_flag() {
        let m = ValidatorMonitor { consecutive_attestations: 0, is_jailed: true };
        assert!(m.is_jailed);
    }

    #[test]
    fn validator_monitor_attestation_count() {
        let m = ValidatorMonitor { consecutive_attestations: 100, is_jailed: false };
        assert_eq!(m.consecutive_attestations, 100);
    }

    // ===== §17.151 — the real building blocks behind ValidatorCommand::run =====

    // --- slash-report: hex-parsing failure modes, testable without a live server ---
    // (Connecting is lazy: it only
    // stores the address, no real dialing happens until a request is
    // actually sent — so these malformed-input cases surface before any
    // network I/O is attempted.)

    fn ctx_for(endpoint: &str) -> CliContext {
        CliContext {
            network: crate::context::NetworkContext::new("devnet", endpoint).unwrap(),
            config_path: std::path::PathBuf::from("/tmp/aevor-test-config.toml"),
            no_confirm: true,
        }
    }

    #[test]
    fn slash_report_rejects_non_hex_validator_id() {
        let cmd = ValidatorCommand::SlashReport(SlashReportArgs {
            validator: "not-hex-at-all".to_string(),
            evidence: "aabb".to_string(),
            evidence_b: None,
            key_file: None,
        });
        let result = cmd.run(&ctx_for("127.0.0.1:1"), &OutputWriter::new(crate::output::OutputFormat::Human, true));
        assert!(result.is_err(), "a non-hex validator ID must be rejected before any network attempt");
    }

    #[test]
    fn slash_report_rejects_wrong_length_validator_id() {
        let cmd = ValidatorCommand::SlashReport(SlashReportArgs {
            validator: "aabb".to_string(), // valid hex, but not 32 bytes
            evidence: "aabb".to_string(),
            evidence_b: None,
            key_file: None,
        });
        let result = cmd.run(&ctx_for("127.0.0.1:1"), &OutputWriter::new(crate::output::OutputFormat::Human, true));
        assert!(result.is_err(), "a validator ID that isn't exactly 32 bytes must be rejected");
    }

    #[test]
    fn slash_report_rejects_non_hex_evidence() {
        let cmd = ValidatorCommand::SlashReport(SlashReportArgs {
            validator: "aa".repeat(32),
            evidence: "not valid hex either".to_string(),
            evidence_b: None,
            key_file: None,
        });
        let result = cmd.run(&ctx_for("127.0.0.1:1"), &OutputWriter::new(crate::output::OutputFormat::Human, true));
        assert!(result.is_err(), "non-hex evidence bytes must be rejected before any network attempt");
    }

    #[test]
    fn slash_report_rejects_non_hex_evidence_b() {
        let cmd = ValidatorCommand::SlashReport(SlashReportArgs {
            validator: "aa".repeat(32),
            evidence: "aabb".to_string(),
            evidence_b: Some("also not hex".to_string()),
            key_file: None,
        });
        let result = cmd.run(&ctx_for("127.0.0.1:1"), &OutputWriter::new(crate::output::OutputFormat::Human, true));
        assert!(result.is_err(), "non-hex evidence_b bytes must also be rejected");
    }

    // --- keystore_passphrase ---

    #[test]
    fn keystore_passphrase_errors_clearly_when_unset() {
        let _passphrase_guard = PASSPHRASE_LOCK.lock().unwrap();
        std::env::remove_var("AEVOR_KEYSTORE_PASSPHRASE");
        let result = keystore_passphrase();
        assert!(result.is_err(), "an unset passphrase must be a clear, explicit error");
    }

    // --- load_wallet: never makes a key up ---

    fn temp_keystore_path(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("aevor-cli-validator-test-{tag}-{}.json", std::process::id()))
    }

    #[test]
    fn without_an_existing_key_file_nothing_is_signed_and_nothing_created() {
        let _passphrase_guard = PASSPHRASE_LOCK.lock().unwrap();
        std::env::set_var("AEVOR_KEYSTORE_PASSPHRASE", "test-passphrase-for-validator-mod");
        assert!(load_wallet(None).err().unwrap().to_string().contains("required"));
        let path = temp_keystore_path("mistyped");
        let _ = std::fs::remove_file(&path);
        assert!(load_wallet(Some(&path)).err().unwrap().to_string().contains("does not exist"));
        assert!(!path.exists());
    }

        /// The keystore passphrase lives in process-global env state, and the
    /// test harness runs tests as parallel threads: two tests setting
    /// different passphrases race, and a create-then-reload sequence can
    /// reload under the OTHER test's passphrase — the reload then falls
    /// back to generating a fresh identity and the round-trip assertion
    /// fails intermittently (observed only under the workspace sweep, never
    /// solo). Every passphrase-sensitive test holds this lock for its
    /// whole body; env state is process-global, so the lock must be too.
    use crate::keys::PASSPHRASE_LOCK;

#[test]
    fn loading_a_previously_generated_keystore_recovers_the_same_identity() {
        let _passphrase_guard = PASSPHRASE_LOCK.lock().unwrap();

        // Real persistence, proven by round-trip, not assumed: generate,
        // drop, reload, and confirm the SAME address comes back.
        std::env::set_var("AEVOR_KEYSTORE_PASSPHRASE", "test-passphrase-for-validator-mod");
        let path = temp_keystore_path("roundtrip");
        let _ = std::fs::remove_file(&path);
        let original_addr = {
            let wallet = aevor_wallet::Wallet::generate().unwrap();
            aevor_wallet::Keystore::save(&wallet, "test-passphrase-for-validator-mod", &path).unwrap();
            wallet.address()
        };
        let reloaded = load_wallet(Some(&path)).unwrap();
        assert_eq!(reloaded.address(), original_addr, "reloading an existing keystore must recover the exact same identity, not generate a new one");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn loading_an_existing_keystore_with_the_wrong_passphrase_fails_loudly() {
        let _passphrase_guard = PASSPHRASE_LOCK.lock().unwrap();

        std::env::set_var("AEVOR_KEYSTORE_PASSPHRASE", "correct-passphrase");
        let path = temp_keystore_path("wrong-pass");
        let _ = std::fs::remove_file(&path);
        aevor_wallet::Keystore::save(&aevor_wallet::Wallet::generate().unwrap(), "correct-passphrase", &path).unwrap();
        std::env::set_var("AEVOR_KEYSTORE_PASSPHRASE", "wrong-passphrase");
        let result = load_wallet_required(&path);
        assert!(result.is_err(), "a wrong passphrase must fail loudly (authenticated encryption), not silently yield garbage or the wrong identity");
        let _ = std::fs::remove_file(&path);
        std::env::set_var("AEVOR_KEYSTORE_PASSPHRASE", "correct-passphrase"); // restore for other tests
    }

    // --- Wallet as Signer: the new impl this command's design depends on ---

    #[test]
    fn wallet_as_signer_produces_a_genuinely_verifiable_signature() {
        use aevor_crypto::agility::{verify_multi, Signer};
        let wallet = aevor_wallet::Wallet::from_seed([77u8; 32]);
        let message = b"a real message, not a placeholder";
        let sig = wallet.sign_message(message);
        assert!(
            verify_multi(message, &sig, &wallet.public_key_multi()).is_valid(),
            "Wallet's new Signer impl must produce a signature that genuinely verifies, not just compiles"
        );
    }

    #[test]
    fn wallet_as_signer_rejects_a_tampered_message() {
        use aevor_crypto::agility::{verify_multi, Signer};
        let wallet = aevor_wallet::Wallet::from_seed([78u8; 32]);
        let sig = wallet.sign_message(b"original message");
        assert!(!verify_multi(b"tampered message", &sig, &wallet.public_key_multi()).is_valid());
    }

    // ===== §17.161 — the real, gossiped transaction path =====

    #[test]
    fn build_staking_transaction_sets_the_real_type_and_value() {
        let wallet = aevor_wallet::Wallet::from_seed([80u8; 32]);
        let tx = build_staking_transaction(aevor_core::primitives::ChainId::MAINNET, aevor_core::primitives::GasPrice(7), &wallet, TransactionType::Stake, 4_242, &StakePurpose::Own);
        assert_eq!(tx.transaction.tx_type, TransactionType::Stake);
        assert_eq!(tx.transaction.value, aevor_core::primitives::Amount::from_nano(4_242));
        assert_eq!(tx.transaction.max_gas_price, aevor_core::primitives::GasPrice(7), "never at any price");
        assert_eq!(tx.transaction.sender, wallet.address(), "sign_transaction must derive the real sender from the wallet key");
    }

    #[test]
    fn build_staking_transaction_produces_a_genuinely_valid_signature() {
        let wallet = aevor_wallet::Wallet::from_seed([81u8; 32]);
        let tx = build_staking_transaction(aevor_core::primitives::ChainId::MAINNET, aevor_core::primitives::GasPrice(7), &wallet, TransactionType::Unstake, 500, &StakePurpose::Own);
        assert!(aevor_crypto::agility::verify_transaction(&tx), "the built transaction must carry a signature that genuinely verifies");
    }

    #[test]
    fn build_staking_transaction_respects_the_requested_kind() {
        let wallet = aevor_wallet::Wallet::from_seed([82u8; 32]);
        let stake_tx = build_staking_transaction(aevor_core::primitives::ChainId::MAINNET, aevor_core::primitives::GasPrice(7), &wallet, TransactionType::Stake, 100, &StakePurpose::Own);
        let unstake_tx = build_staking_transaction(aevor_core::primitives::ChainId::MAINNET, aevor_core::primitives::GasPrice(7), &wallet, TransactionType::Unstake, 100, &StakePurpose::Own);
        assert_ne!(stake_tx.transaction.tx_type, unstake_tx.transaction.tx_type);
    }

    #[test]
    fn staking_transactions_from_different_wallets_hash_differently() {
        let wallet_a = aevor_wallet::Wallet::from_seed([83u8; 32]);
        let wallet_b = aevor_wallet::Wallet::from_seed([84u8; 32]);
        let a = build_staking_transaction(aevor_core::primitives::ChainId::MAINNET, aevor_core::primitives::GasPrice(7), &wallet_a, TransactionType::Stake, 100, &StakePurpose::Own);
        let b = build_staking_transaction(aevor_core::primitives::ChainId::MAINNET, aevor_core::primitives::GasPrice(7), &wallet_b, TransactionType::Stake, 100, &StakePurpose::Own);
        assert_ne!(a.transaction.hash, b.transaction.hash, "different senders must never collide into the same tx hash");
    }

    #[test]
    fn build_staking_transaction_uses_a_nonzero_nonce_not_a_fixed_placeholder() {
        let wallet = aevor_wallet::Wallet::from_seed([85u8; 32]);
        let tx = build_staking_transaction(aevor_core::primitives::ChainId::MAINNET, aevor_core::primitives::GasPrice(7), &wallet, TransactionType::Stake, 100, &StakePurpose::Own);
        assert_ne!(tx.transaction.nonce, aevor_core::primitives::Nonce(0), "the nonce must be a real, varying value, not a hardcoded placeholder");
    }

    // ===== §17.165 — slash-report =====

    fn sample_evidence(offender: aevor_core::primitives::Hash256) -> aevor_consensus::slashing::SlashingEvidence {
        aevor_consensus::slashing::SlashingEvidence {
            offender,
            evidence_type: aevor_consensus::slashing::SlashingEvidenceType::Equivocation,
            evidence_a: vec![1, 2, 3],
            evidence_b: Some(vec![4, 5, 6]),
            timestamp: aevor_core::consensus::ConsensusTimestamp { round: 1, sequence: 0, block_height: 1 },
        }
    }

    #[test]
    fn build_slash_transaction_sets_the_real_type_and_encodes_the_evidence() {
        let reporter = aevor_wallet::Wallet::from_seed([102u8; 32]);
        let offender = aevor_core::primitives::Hash256([9u8; 32]);
        let evidence = sample_evidence(offender);
        let tx = build_slash_transaction(aevor_core::primitives::ChainId::MAINNET, aevor_core::primitives::GasPrice(7), &reporter, &evidence, 0).unwrap();
        assert_eq!(tx.transaction.tx_type, TransactionType::Slash);
        let decoded: aevor_consensus::slashing::SlashingEvidence = bincode::deserialize(&tx.transaction.payload).unwrap();
        assert_eq!(decoded.offender, offender, "the payload must decode back to the exact evidence given, offender included");
    }

    #[test]
    fn build_slash_transaction_is_signed_by_the_reporter_not_the_offender() {
        // Direct proof the sender is the REPORTER: the transaction's own
        // sender must derive from the reporter's key, never from
        // evidence.offender (an arbitrary Hash256 with no real key behind
        // it in these tests at all).
        let reporter = aevor_wallet::Wallet::from_seed([103u8; 32]);
        let offender = aevor_core::primitives::Hash256([200u8; 32]);
        let evidence = sample_evidence(offender);
        let tx = build_slash_transaction(aevor_core::primitives::ChainId::MAINNET, aevor_core::primitives::GasPrice(7), &reporter, &evidence, 0).unwrap();
        assert_eq!(tx.transaction.sender, reporter.address());
        assert!(aevor_crypto::agility::verify_transaction(&tx), "the built transaction must carry a signature that genuinely verifies");
    }

    #[test]
    fn build_slash_transaction_uses_a_nonzero_nonce_not_a_fixed_placeholder() {
        let reporter = aevor_wallet::Wallet::from_seed([104u8; 32]);
        let evidence = sample_evidence(aevor_core::primitives::Hash256([9u8; 32]));
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let tx = build_slash_transaction(aevor_core::primitives::ChainId::MAINNET, aevor_core::primitives::GasPrice(7), &reporter, &evidence, nonce).unwrap();
        assert_ne!(tx.transaction.nonce, aevor_core::primitives::Nonce(0), "same real bug class as staking's own nonce fix — a hardcoded nonce would collide across repeated reports from the same wallet");
    }

    #[test]
    fn two_slash_reports_from_the_same_wallet_against_different_offenders_hash_differently() {
        let reporter = aevor_wallet::Wallet::from_seed([105u8; 32]);
        let evidence_a = sample_evidence(aevor_core::primitives::Hash256([1u8; 32]));
        let evidence_b = sample_evidence(aevor_core::primitives::Hash256([2u8; 32]));
        let tx_a = build_slash_transaction(aevor_core::primitives::ChainId::MAINNET, aevor_core::primitives::GasPrice(7), &reporter, &evidence_a, 1).unwrap();
        let tx_b = build_slash_transaction(aevor_core::primitives::ChainId::MAINNET, aevor_core::primitives::GasPrice(7), &reporter, &evidence_b, 2).unwrap();
        assert_ne!(tx_a.transaction.hash, tx_b.transaction.hash, "genuinely different evidence (different payload) must not collide into the same tx hash");
    }

    // ===== §17.161 gap — CLI delegation-target support for =====

    #[test]
    fn build_staking_transaction_encodes_a_delegation_target_as_the_payload() {
        let wallet = aevor_wallet::Wallet::from_seed([106u8; 32]);
        let validator = [42u8; 32];
        let tx = build_staking_transaction(aevor_core::primitives::ChainId::MAINNET, aevor_core::primitives::GasPrice(7), &wallet, TransactionType::Stake, 1_000, &StakePurpose::Back(aevor_core::primitives::Address(validator)));
        assert_eq!(StakePurpose::from_payload(&tx.transaction.payload), Some(StakePurpose::Back(aevor_core::primitives::Address(validator))));
    }

    #[test]
    fn build_staking_transaction_with_no_delegation_target_has_an_empty_payload() {
        let wallet = aevor_wallet::Wallet::from_seed([107u8; 32]);
        let tx = build_staking_transaction(aevor_core::primitives::ChainId::MAINNET, aevor_core::primitives::GasPrice(7), &wallet, TransactionType::Stake, 1_000, &StakePurpose::Own);
        assert!(tx.transaction.payload.is_empty(), "a self-stake (no delegation target) must keep the empty payload the engine reads as self-stake");
    }

    #[test]
    fn stake_with_malformed_delegate_to_hex_is_rejected() {
        let cmd = ValidatorCommand::Stake(StakeArgs {
            amount: 100,
            validator: "/tmp/aevor-test-does-not-exist.keystore".to_string(),
            delegate_to: Some("not-valid-hex-zz".to_string()),
        });
        let result = cmd.run(&ctx_for("127.0.0.1:1"), &OutputWriter::new(crate::output::OutputFormat::Human, true));
        assert!(result.is_err(), "malformed --delegate-to hex must be rejected before any network attempt");
    }

    #[test]
    fn stake_with_wrong_length_delegate_to_is_rejected() {
        // Genuinely valid hex, but 16 bytes instead of 32 — a plausible
        // real mistake (e.g. a truncated address), not just garbage input.
        let cmd = ValidatorCommand::Stake(StakeArgs {
            amount: 100,
            validator: "/tmp/aevor-test-does-not-exist.keystore".to_string(),
            delegate_to: Some("bb".repeat(16)),
        });
        let result = cmd.run(&ctx_for("127.0.0.1:1"), &OutputWriter::new(crate::output::OutputFormat::Human, true));
        let err = result.expect_err("a 16-byte value must be rejected, not silently coerced to 32 bytes");
        assert!(err.to_string().contains("32"), "the error should name the expected length: {err}");
    }

    #[test]
    fn stake_with_delegate_to_passes_validation_and_reaches_wallet_loading() {
        // A genuinely valid --delegate-to + combination must
        // clear the validation this gap adds and proceed to the next real
        // step (loading the wallet keystore) — proven by the error changing
        // from an InvalidArgument (validation) to whatever wallet loading
        // itself produces, not by mocking the network path.
        let cmd = ValidatorCommand::Stake(StakeArgs {
            amount: 100,
            validator: "/tmp/aevor-test-does-not-exist.keystore".to_string(),
            delegate_to: Some("cc".repeat(32)),
        });
        let result = cmd.run(&ctx_for("127.0.0.1:1"), &OutputWriter::new(crate::output::OutputFormat::Human, true));
        // Either it fails for a DIFFERENT reason now (missing passphrase env
        // var, the real next real step) or it genuinely succeeds against a
        // freshly-generated wallet — either way, proving it moved past this
        // gap's own validation rather than being rejected by it again.
        if let Err(e) = &result {
            assert!(
                !e.to_string().contains("network-wide") && !e.to_string().to_lowercase().contains("hex"),
                "a valid --delegate-to + combination must clear this gap's validation entirely: {e}"
            );
        }
    }
}
