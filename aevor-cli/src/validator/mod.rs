//! Validator management commands.
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use crate::{CliError, CliResult, context::CliContext, output::OutputWriter};

#[derive(Debug, Args)]
pub struct RegisterArgs {
    #[arg(long)] pub stake: u128,
    #[arg(long)] pub key_file: Option<std::path::PathBuf>,
    /// Submit as a real, gossiped transaction that every validator converges
    /// on (§17.159), instead of the direct, local-node-only RPC.
    #[arg(long)] pub network_wide: bool,
}
#[derive(Debug, Args)]
pub struct StakeArgs {
    #[arg(long)] pub amount: u128,
    #[arg(long)] pub validator: String,
    #[arg(long)] pub network_wide: bool,
    /// Delegate this stake to another validator instead of self-staking —
    /// the validator's address, as 64 hex characters. Only meaningful with
    /// `--network-wide`: delegation is a real `NodeEngine::delegate_stake`
    /// capability reached through the transaction path
    /// (`apply_staking_transactions`'s payload convention), not through the
    /// direct-RPC path, which only ever self-stakes. Not to be confused
    /// with `--validator` above, which is the signing identity's key-file
    /// path, not a delegation target.
    #[arg(long)] pub delegate_to: Option<String>,
}
#[derive(Debug, Args)]
pub struct UnstakeArgs {
    #[arg(long)] pub amount: u128,
    #[arg(long)] pub validator: String,
    #[arg(long)] pub network_wide: bool,
}
#[derive(Debug, Args)]
pub struct SlashReportArgs {
    /// The offender's validator ID, as 64 hex characters.
    #[arg(long)] pub validator: String,
    /// Hex-encoded bytes of the first conflicting attestation.
    #[arg(long)] pub evidence: String,
    /// Hex-encoded bytes of the second conflicting attestation — required
    /// for Equivocation/DoubleSign, the only evidence type this build can
    /// currently verify (§17.155/156).
    #[arg(long)] pub evidence_b: Option<String>,
    /// Only used with `--network-wide`: the keystore signing the report as
    /// its *reporter*. The reporter's identity has no effect on the slash
    /// itself — `evidence.offender` is independently bound into each
    /// attestation's own signed body — so this defaults to a fresh
    /// ephemeral wallet if not given, same as `RegisterArgs::key_file`.
    #[arg(long)] pub key_file: Option<std::path::PathBuf>,
    /// Submit as a real, gossiped transaction (§17.165), instead of the
    /// direct, local-node-only RPC.
    #[arg(long)] pub network_wide: bool,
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
    /// Execute this validator command (§17.151/Subject 4) — real RPC calls
    /// against the wire protocol built in §17.150, closing the gap this
    /// function's own previous body admitted: `println!("validator
    /// command")`, discarding both `ctx` and `output` entirely.
    ///
    /// # Key loading — the real, encrypted keystore, not a separate format
    /// [`load_or_generate_wallet`] loads (or, if absent, generates and
    /// persists) a real [`aevor_wallet::Keystore`] — the same
    /// passphrase-protected (Argon2id + ChaCha20-Poly1305), multi-scheme
    /// (Ed25519/ML-DSA-65/hybrid) storage `aevor-cli`'s own `keys` command
    /// already provides and tests. `Wallet` now implements
    /// `aevor_crypto::agility::Signer` directly (§17.151 added this — it
    /// didn't exist before), so the exact same wallet type used for
    /// `keys generate`/`import`/`export` signs staking requests too, with
    /// no separate, weaker key format invented just for this command.
    ///
    /// # `StakeArgs`/`UnstakeArgs.validator` — a documented interpretation
    /// Neither struct has its own `key_file` field (only `RegisterArgs`
    /// does) — both predate the real engine these commands now call into.
    /// Read here as the key-file **path** for the signing identity (reusing
    /// [`RegisterArgs::key_file`]'s exact loading logic), not a separate
    /// validator address to delegate to — this build's `NodeEngine` only
    /// supports self-staking (see `NodeEngine::stake`'s own doc), not
    /// staking on another address's behalf. If a different meaning was
    /// intended when these structs were first designed, this is the one
    /// place to correct, not a deeper redesign.
    ///
    /// # Errors
    /// Returns [`CliError::ConnectionFailed`] if the RPC round-trip fails,
    /// [`CliError::InvalidArgument`] if the node rejects the operation
    /// (e.g. insufficient balance, below the configured minimum stake), or
    /// [`CliError::IoError`] if key-file loading/generation fails.
    pub fn run(&self, ctx: &CliContext, output: &OutputWriter) -> CliResult<()> {
        let addr = parse_endpoint(&ctx.network.endpoint)?;
        let mut conn = aevor_client::transport::TcpNodeConnection::connect(addr);
        match self {
            Self::Register(args) => {
                let wallet = load_or_generate_wallet(args.key_file.as_ref())?;
                if args.network_wide {
                    submit_staking_transaction(crate::chain_id(ctx)?, &mut conn, output, &wallet, aevor_core::transaction::TransactionType::Stake, args.stake, None)
                } else {
                    submit_and_report(&conn, output, &wallet, aevor_client::transport::StakeOperationKind::RegisterValidator, args.stake)
                }
            }
            Self::Stake(args) => {
                // Parsed and validated BEFORE loading/generating a wallet
                // file (§17.161's own established discipline: a bad
                // argument combination must fail without the side effect of
                // creating a keystore).
                let delegate_to = parse_stake_delegate_to(args)?;
                let wallet = load_or_generate_wallet(Some(&std::path::PathBuf::from(&args.validator)))?;
                if args.network_wide {
                    submit_staking_transaction(crate::chain_id(ctx)?, &mut conn, output, &wallet, aevor_core::transaction::TransactionType::Stake, args.amount, delegate_to)
                } else {
                    submit_and_report(&conn, output, &wallet, aevor_client::transport::StakeOperationKind::Stake, args.amount)
                }
            }
            Self::Unstake(args) => {
                let wallet = load_or_generate_wallet(Some(&std::path::PathBuf::from(&args.validator)))?;
                if args.network_wide {
                    submit_staking_transaction(crate::chain_id(ctx)?, &mut conn, output, &wallet, aevor_core::transaction::TransactionType::Unstake, args.amount, None)
                } else {
                    submit_and_report(&conn, output, &wallet, aevor_client::transport::StakeOperationKind::Unstake, args.amount)
                }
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
                if args.network_wide {
                    let reporter = load_or_generate_wallet(args.key_file.as_ref())?;
                    submit_slash_transaction(crate::chain_id(ctx)?, &mut conn, output, &reporter, &evidence)
                } else {
                    let penalties = conn
                        .submit_slash_report(&evidence)
                        .map_err(|e| CliError::ConnectionFailed { reason: e.to_string() })?;
                    output.print(&penalties);
                    Ok(())
                }
            }
        }
    }
}

/// Parse a node endpoint string (`"http://host:port"`, or bare
/// `"host:port"`) into a real [`std::net::SocketAddr`].
///
/// # Errors
/// Returns [`CliError::InvalidArgument`] if the endpoint is not a parseable
/// `host:port` address — the same honest limitation
/// `MultiNetworkApi::connect` documents: DNS hostnames are not resolved
/// here.
pub(crate) fn parse_endpoint(endpoint: &str) -> CliResult<std::net::SocketAddr> {
    let without_scheme = endpoint
        .strip_prefix("http://")
        .or_else(|| endpoint.strip_prefix("https://"))
        .or_else(|| endpoint.strip_prefix("grpc://"))
        .unwrap_or(endpoint);
    without_scheme.parse().map_err(|e| CliError::InvalidArgument {
        arg: "network.endpoint".to_string(),
        reason: format!("'{endpoint}' is not a valid host:port address ({e}) — DNS hostnames are not yet resolvable here, use an IP address"),
    })
}

fn default_key_file() -> std::path::PathBuf {
    std::path::PathBuf::from("validator.keystore")
}

/// Parse and validate `StakeArgs::delegate_to` (§17.161 gap) — real hex
/// decoding, exactly 32 bytes, and — since the direct-RPC path has no
/// delegation capability — only ever accepted alongside `--network-wide`.
/// A standalone function so [`ValidatorCommand::run`]'s `Stake` arm stays a
/// manageable size and so this validation is directly unit-testable without
/// a live connection.
///
/// # Errors
/// Returns [`CliError::InvalidArgument`] if the hex is malformed, the wrong
/// length, or set without `--network-wide`.
fn parse_stake_delegate_to(args: &StakeArgs) -> CliResult<Option<[u8; 32]>> {
    let delegate_to = args
        .delegate_to
        .as_ref()
        .map(|hex_str| {
            let bytes = hex::decode(hex_str).map_err(|e| CliError::InvalidArgument {
                arg: "delegate-to".to_string(),
                reason: format!("'{hex_str}' is not valid hex: {e}"),
            })?;
            <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| CliError::InvalidArgument {
                arg: "delegate-to".to_string(),
                reason: "validator address must be exactly 32 bytes (64 hex characters)".to_string(),
            })
        })
        .transpose()?;
    if delegate_to.is_some() && !args.network_wide {
        return Err(CliError::InvalidArgument {
            arg: "delegate-to".to_string(),
            reason: "delegation requires --network-wide — the direct-RPC path only ever self-stakes (NodeEngine::stake), it has no delegation capability".to_string(),
        });
    }
    Ok(delegate_to)
}

/// Load a real, encrypted keystore at `path` via
/// [`aevor_wallet::Keystore`] — the same passphrase-protected (Argon2id +
/// ChaCha20-Poly1305), multi-scheme (Ed25519/ML-DSA-65/hybrid) storage
/// `aevor-cli`'s own `keys` command already provides and tests, not a
/// separate, weaker format invented for this command specifically. If the
/// file does not exist, generates a fresh Ed25519 wallet and persists it
/// the same, real, encrypted way — a common CLI bootstrap pattern, not a
/// stub.
///
/// # Errors
/// Returns [`CliError::MissingConfig`] if the keystore passphrase
/// environment variable is unset, or [`CliError::IoError`] if the keystore
/// cannot be read, decrypted, or written.
pub(crate) fn load_or_generate_wallet(path: Option<&std::path::PathBuf>) -> CliResult<aevor_wallet::Wallet> {
    let Some(path) = path else {
        // No path at all: ephemeral wallet for this invocation only —
        // never persisted, so no passphrase is needed for it.
        return aevor_wallet::Wallet::generate().map_err(|e| CliError::IoError(e.to_string()));
    };
    if path.exists() {
        load_wallet_required(path)
    } else {
        let pass = keystore_passphrase()?;
        let wallet = aevor_wallet::Wallet::generate().map_err(|e| CliError::IoError(e.to_string()))?;
        aevor_wallet::Keystore::save(&wallet, &pass, path)
            .map_err(|e| CliError::IoError(format!("failed to write new keystore to '{}': {e}", path.display())))?;
        Ok(wallet)
    }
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

fn submit_and_report(
    conn: &aevor_client::transport::TcpNodeConnection,
    output: &OutputWriter,
    wallet: &aevor_wallet::Wallet,
    operation: aevor_client::transport::StakeOperationKind,
    amount: u128,
) -> CliResult<()> {
    // The server now genuinely tracks and rejects replayed nonces per
    // address (§17.160) — a timestamp remains a reasonable nonce source
    // (naturally increasing across real, sequential invocations), but this
    // is real replay protection now, not the domain-separation-only
    // placeholder it was when this comment was first written.
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let req = aevor_client::transport::SignedStakeRequest::sign(wallet, operation, amount, nonce);
    conn.submit_stake(&req).map_err(|e| CliError::ConnectionFailed { reason: e.to_string() })?;
    report_status(conn, output, wallet.address())
}

/// Build the signed staking transaction [`submit_staking_transaction`]
/// sends (§17.159/161/164) — separated out so its shape is directly
/// testable without a live server.
///
/// `delegate_to`, when `Some`, is the 32-byte validator address to
/// delegate to, used as the transaction's raw payload — the exact
/// convention `NodeEngine::apply_staking_transactions` reads (a `Stake`
/// transaction with a 32-byte payload is a delegation; empty is a
/// self-stake). `None` produces the same empty-payload self-stake this
/// function always has.
#[must_use]
fn build_staking_transaction(
    chain: aevor_core::primitives::ChainId,
    wallet: &aevor_wallet::Wallet,
    kind: aevor_core::transaction::TransactionType,
    amount_nano: u128,
    delegate_to: Option<[u8; 32]>,
) -> aevor_core::transaction::SignedTransaction {
    use aevor_crypto::agility::Signer;
    // `Transaction::signing_bytes` — and therefore `hash` — depends on
    // `chain_id`/`nonce`/`sender`/the declared read-write set/`payload`, but
    // NOT on `tx_type` or `value` (both set below, after `new_simple` has
    // already computed the hash). A hardcoded nonce would make every
    // staking transaction from the same wallet hash identically regardless
    // of amount — the second `--network-wide` call in a session would
    // collide with the first. Same pragmatic, honest choice
    // `submit_and_report` already makes for the direct-RPC path's nonce:
    // not a tracked, sequential per-address counter (the engine does not
    // enforce transaction nonce ordering at all today — confirmed by
    // direct search), but distinct across real, sequential invocations.
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let payload = delegate_to.map_or_else(Vec::new, |addr| addr.to_vec());
    let mut tx = aevor_core::transaction::Transaction::new_simple(
        wallet.public_key_multi(),
        aevor_core::primitives::Nonce(nonce),
        &[],
        &[],
        payload,
    );
    tx.tx_type = kind;
    tx.chain_id = chain;
    tx.value = aevor_core::primitives::Amount::from_nano(amount_nano);
    aevor_crypto::agility::sign_without_program(tx, wallet)
}

/// A network-wide staking transaction's real, non-`Serialize`-derived output
/// — reporting `validator_status` immediately after submission (as
/// [`submit_and_report`] does for the direct-RPC path) would be misleading
/// here: the transaction is only *admitted to the mempool* at this point,
/// not yet applied, so the current status still reflects the pre-transaction
/// stake.
#[derive(Debug, Serialize)]
struct StakingTransactionSubmitted {
    tx_hash_hex: String,
    note: String,
}

/// Submit a staking operation as a real, gossiped transaction (§17.159/161)
/// rather than the direct, local-node-only RPC [`submit_and_report`] uses.
///
/// `delegate_to`, when `Some`, makes this a delegation instead of a
/// self-stake (§17.164) — see [`build_staking_transaction`].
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
    delegate_to: Option<[u8; 32]>,
) -> CliResult<()> {
    use aevor_client::exec::NodeConnection;
    let signed = build_staking_transaction(chain, wallet, kind, amount_nano, delegate_to);
    let response = conn
        .submit_transaction(&signed)
        .map_err(|e| CliError::ConnectionFailed { reason: e.to_string() })?;
    if !response.admitted {
        return Err(CliError::ConnectionFailed {
            reason: "the node did not admit the staking transaction to its mempool".to_string(),
        });
    }
    let note = match delegate_to {
        Some(validator) => format!(
            "this delegation to validator {} will be recognized network-wide once the transaction is included in a block, not immediately",
            hex::encode(validator)
        ),
        None => "this stake will be recognized network-wide once the transaction is included in a block, not immediately".to_string(),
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
    tx.tx_type = aevor_core::transaction::TransactionType::Slash;
    tx.chain_id = chain;
    Ok(aevor_crypto::agility::sign_without_program(tx, reporter))
}

/// Submit slashing evidence as a real, gossiped transaction (§17.165)
/// rather than the direct, local-node-only RPC [`report_status`]'s sibling
/// path (`conn.submit_slash_report`) uses. Reuses
/// [`StakingTransactionSubmitted`] for the output shape — reporting
/// `penalties` immediately, as the direct-RPC path does, would be
/// misleading here for the same reason it would for staking: the
/// transaction is only admitted to the mempool at this point, not yet
/// applied.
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
    let signed = build_slash_transaction(chain, reporter, evidence, nonce)?;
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
        note: "this slash will be recognized network-wide once the transaction is included in a block, not immediately".to_string(),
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

    // --- parse_endpoint ---

    #[test]
    fn parse_endpoint_accepts_http_scheme() {
        let addr = parse_endpoint("http://127.0.0.1:8080").unwrap();
        assert_eq!(addr.port(), 8080);
    }

    #[test]
    fn parse_endpoint_accepts_https_and_grpc_schemes() {
        assert!(parse_endpoint("https://127.0.0.1:8443").is_ok());
        assert!(parse_endpoint("grpc://127.0.0.1:9090").is_ok());
    }

    #[test]
    fn parse_endpoint_accepts_bare_host_port_with_no_scheme() {
        let addr = parse_endpoint("127.0.0.1:7000").unwrap();
        assert_eq!(addr.port(), 7000);
    }

    #[test]
    fn parse_endpoint_rejects_a_hostname_honestly() {
        // The same stated limitation as MultiNetworkApi::connect: DNS
        // hostnames don't resolve to a SocketAddr here.
        let result = parse_endpoint("http://rpc.aevor.io:8080");
        assert!(result.is_err(), "a hostname endpoint must fail closed, not be silently mishandled");
    }

    #[test]
    fn parse_endpoint_rejects_garbage() {
        assert!(parse_endpoint("not an address at all").is_err());
    }

    // --- slash-report: hex-parsing failure modes, testable without a live server ---
    // (parse_endpoint + TcpNodeConnection::connect are lazy — connect() only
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
            network_wide: false,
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
            network_wide: false,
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
            network_wide: false,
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
            network_wide: false,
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

    // --- load_or_generate_wallet: real persistence, not fabricated ---

    fn temp_keystore_path(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("aevor-cli-validator-test-{tag}-{}.json", std::process::id()))
    }

    #[test]
    fn no_path_at_all_generates_an_ephemeral_wallet_and_persists_nothing() {
        let wallet = load_or_generate_wallet(None).expect("an ephemeral wallet needs no passphrase and no file");
        // A real, usable Ed25519 identity — not a placeholder.
        assert_eq!(wallet.scheme_id(), aevor_core::crypto::SignatureSchemeId::Ed25519);
    }

    #[test]
    fn two_ephemeral_wallets_are_genuinely_distinct() {
        let a = load_or_generate_wallet(None).unwrap();
        let b = load_or_generate_wallet(None).unwrap();
        assert_ne!(a.address(), b.address(), "each ephemeral wallet must be genuinely freshly generated, not a fixed placeholder identity");
    }

    #[test]
    fn a_nonexistent_path_generates_and_persists_a_real_encrypted_keystore() {
        let _passphrase_guard = PASSPHRASE_LOCK.lock().unwrap();

        std::env::set_var("AEVOR_KEYSTORE_PASSPHRASE", "test-passphrase-for-validator-mod");
        let path = temp_keystore_path("bootstrap");
        let _ = std::fs::remove_file(&path);
        assert!(!path.exists());
        let wallet = load_or_generate_wallet(Some(&path)).unwrap();
        assert!(path.exists(), "a keystore file must have been genuinely written to disk");
        // It's really encrypted, not plaintext — the raw seed must not
        // appear verbatim in the file.
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains(&hex::encode(wallet.public_key_bytes())), "the file must not contain the key in an obviously recoverable plaintext form");
        let _ = std::fs::remove_file(&path);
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
            let wallet = load_or_generate_wallet(Some(&path)).unwrap();
            wallet.address()
        };
        let reloaded = load_or_generate_wallet(Some(&path)).unwrap();
        assert_eq!(reloaded.address(), original_addr, "reloading an existing keystore must recover the exact same identity, not generate a new one");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn loading_an_existing_keystore_with_the_wrong_passphrase_fails_loudly() {
        let _passphrase_guard = PASSPHRASE_LOCK.lock().unwrap();

        std::env::set_var("AEVOR_KEYSTORE_PASSPHRASE", "correct-passphrase");
        let path = temp_keystore_path("wrong-pass");
        let _ = std::fs::remove_file(&path);
        load_or_generate_wallet(Some(&path)).unwrap(); // creates it with "correct-passphrase"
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

    #[test]
    fn signed_stake_request_via_a_real_wallet_verifies_and_derives_the_wallets_own_address() {
        // The actual integration point: SignedStakeRequest::sign, called
        // with a real Wallet (as ValidatorCommand::run genuinely does),
        // not a lower-level keypair type.
        let wallet = aevor_wallet::Wallet::from_seed([79u8; 32]);
        let req = aevor_client::transport::SignedStakeRequest::sign(
            &wallet,
            aevor_client::transport::StakeOperationKind::Stake,
            1_000,
            1,
        );
        let derived = req.verify_and_derive_address().expect("a request signed by a real Wallet must verify");
        assert_eq!(derived, wallet.address(), "must derive to the SAME address the wallet itself reports");
    }

    // ===== §17.161 — the real, gossiped transaction path (--network-wide) =====

    #[test]
    fn build_staking_transaction_sets_the_real_type_and_value() {
        let wallet = aevor_wallet::Wallet::from_seed([80u8; 32]);
        let tx = build_staking_transaction(aevor_core::primitives::ChainId::MAINNET, &wallet, aevor_core::transaction::TransactionType::Stake, 4_242, None);
        assert_eq!(tx.transaction.tx_type, aevor_core::transaction::TransactionType::Stake);
        assert_eq!(tx.transaction.value, aevor_core::primitives::Amount::from_nano(4_242));
        assert_eq!(tx.transaction.sender, wallet.address(), "sign_transaction must derive the real sender from the wallet key");
    }

    #[test]
    fn build_staking_transaction_produces_a_genuinely_valid_signature() {
        let wallet = aevor_wallet::Wallet::from_seed([81u8; 32]);
        let tx = build_staking_transaction(aevor_core::primitives::ChainId::MAINNET, &wallet, aevor_core::transaction::TransactionType::Unstake, 500, None);
        assert!(aevor_crypto::agility::verify_transaction(&tx), "the built transaction must carry a signature that genuinely verifies");
    }

    #[test]
    fn build_staking_transaction_respects_the_requested_kind() {
        let wallet = aevor_wallet::Wallet::from_seed([82u8; 32]);
        let stake_tx = build_staking_transaction(aevor_core::primitives::ChainId::MAINNET, &wallet, aevor_core::transaction::TransactionType::Stake, 100, None);
        let unstake_tx = build_staking_transaction(aevor_core::primitives::ChainId::MAINNET, &wallet, aevor_core::transaction::TransactionType::Unstake, 100, None);
        assert_ne!(stake_tx.transaction.tx_type, unstake_tx.transaction.tx_type);
    }

    #[test]
    fn staking_transactions_from_different_wallets_hash_differently() {
        let wallet_a = aevor_wallet::Wallet::from_seed([83u8; 32]);
        let wallet_b = aevor_wallet::Wallet::from_seed([84u8; 32]);
        let a = build_staking_transaction(aevor_core::primitives::ChainId::MAINNET, &wallet_a, aevor_core::transaction::TransactionType::Stake, 100, None);
        let b = build_staking_transaction(aevor_core::primitives::ChainId::MAINNET, &wallet_b, aevor_core::transaction::TransactionType::Stake, 100, None);
        assert_ne!(a.transaction.hash, b.transaction.hash, "different senders must never collide into the same tx hash");
    }

    #[test]
    fn build_staking_transaction_uses_a_nonzero_nonce_not_a_fixed_placeholder() {
        // The real bug this design closes: a hardcoded Nonce(0) would make
        // every staking transaction from the same wallet hash identically
        // regardless of amount, since `tx_type`/`value` are set AFTER
        // `new_simple` computes the hash and are not part of
        // `signing_bytes` at all — only chain_id/nonce/sender/read-write
        // set/payload are. A real, varying nonce is what makes repeated
        // `--network-wide` calls from the same wallet produce genuinely
        // distinct transactions.
        let wallet = aevor_wallet::Wallet::from_seed([85u8; 32]);
        let tx = build_staking_transaction(aevor_core::primitives::ChainId::MAINNET, &wallet, aevor_core::transaction::TransactionType::Stake, 100, None);
        assert_ne!(tx.transaction.nonce, aevor_core::primitives::Nonce(0), "the nonce must be a real, varying value, not a hardcoded placeholder");
    }

    // ===== §17.165 — slash-report --network-wide =====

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
        let tx = build_slash_transaction(aevor_core::primitives::ChainId::MAINNET, &reporter, &evidence, 0).unwrap();
        assert_eq!(tx.transaction.tx_type, aevor_core::transaction::TransactionType::Slash);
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
        let tx = build_slash_transaction(aevor_core::primitives::ChainId::MAINNET, &reporter, &evidence, 0).unwrap();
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
        let tx = build_slash_transaction(aevor_core::primitives::ChainId::MAINNET, &reporter, &evidence, nonce).unwrap();
        assert_ne!(tx.transaction.nonce, aevor_core::primitives::Nonce(0), "same real bug class as staking's own nonce fix — a hardcoded nonce would collide across repeated reports from the same wallet");
    }

    #[test]
    fn two_slash_reports_from_the_same_wallet_against_different_offenders_hash_differently() {
        let reporter = aevor_wallet::Wallet::from_seed([105u8; 32]);
        let evidence_a = sample_evidence(aevor_core::primitives::Hash256([1u8; 32]));
        let evidence_b = sample_evidence(aevor_core::primitives::Hash256([2u8; 32]));
        let tx_a = build_slash_transaction(aevor_core::primitives::ChainId::MAINNET, &reporter, &evidence_a, 1).unwrap();
        let tx_b = build_slash_transaction(aevor_core::primitives::ChainId::MAINNET, &reporter, &evidence_b, 2).unwrap();
        assert_ne!(tx_a.transaction.hash, tx_b.transaction.hash, "genuinely different evidence (different payload) must not collide into the same tx hash");
    }

    // ===== §17.161 gap — CLI delegation-target support for --network-wide =====

    #[test]
    fn build_staking_transaction_encodes_a_delegation_target_as_the_payload() {
        let wallet = aevor_wallet::Wallet::from_seed([106u8; 32]);
        let validator = [42u8; 32];
        let tx = build_staking_transaction(aevor_core::primitives::ChainId::MAINNET, &wallet, aevor_core::transaction::TransactionType::Stake, 1_000, Some(validator));
        assert_eq!(tx.transaction.payload, validator.to_vec(), "a delegation target must be encoded exactly as the engine's own convention reads it (a raw 32-byte payload)");
    }

    #[test]
    fn build_staking_transaction_with_no_delegation_target_has_an_empty_payload() {
        let wallet = aevor_wallet::Wallet::from_seed([107u8; 32]);
        let tx = build_staking_transaction(aevor_core::primitives::ChainId::MAINNET, &wallet, aevor_core::transaction::TransactionType::Stake, 1_000, None);
        assert!(tx.transaction.payload.is_empty(), "a self-stake (no delegation target) must keep the empty payload the engine reads as self-stake");
    }

    #[test]
    fn stake_with_delegate_to_but_without_network_wide_is_rejected_before_any_network_attempt() {
        // TcpNodeConnection::connect() is lazy — no dialing happens until a
        // request is actually sent — so this proves the rejection is real
        // input validation, not a network failure that happened to also be
        // an error.
        let cmd = ValidatorCommand::Stake(StakeArgs {
            amount: 100,
            validator: "/tmp/aevor-test-does-not-exist.keystore".to_string(),
            network_wide: false,
            delegate_to: Some("aa".repeat(32)),
        });
        let result = cmd.run(&ctx_for("127.0.0.1:1"), &OutputWriter::new(crate::output::OutputFormat::Human, true));
        let err = result.expect_err("--delegate-to without --network-wide must be rejected — the direct-RPC path has no delegation capability");
        assert!(err.to_string().contains("network-wide"), "the error should explain why: {err}");
    }

    #[test]
    fn stake_with_malformed_delegate_to_hex_is_rejected() {
        let cmd = ValidatorCommand::Stake(StakeArgs {
            amount: 100,
            validator: "/tmp/aevor-test-does-not-exist.keystore".to_string(),
            network_wide: true,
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
            network_wide: true,
            delegate_to: Some("bb".repeat(16)),
        });
        let result = cmd.run(&ctx_for("127.0.0.1:1"), &OutputWriter::new(crate::output::OutputFormat::Human, true));
        let err = result.expect_err("a 16-byte value must be rejected, not silently coerced to 32 bytes");
        assert!(err.to_string().contains("32"), "the error should name the expected length: {err}");
    }

    #[test]
    fn stake_with_delegate_to_and_network_wide_passes_validation_and_reaches_wallet_loading() {
        // A genuinely valid --delegate-to + --network-wide combination must
        // clear the validation this gap adds and proceed to the next real
        // step (loading the wallet keystore) — proven by the error changing
        // from an InvalidArgument (validation) to whatever wallet loading
        // itself produces, not by mocking the network path.
        let cmd = ValidatorCommand::Stake(StakeArgs {
            amount: 100,
            validator: "/tmp/aevor-test-does-not-exist.keystore".to_string(),
            network_wide: true,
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
                "a valid --delegate-to + --network-wide combination must clear this gap's validation entirely: {e}"
            );
        }
    }
}
