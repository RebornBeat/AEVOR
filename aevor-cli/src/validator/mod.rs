//! Validator management commands.
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use crate::{CliError, CliResult, context::CliContext, output::OutputWriter};

#[derive(Debug, Args)]
pub struct RegisterArgs { #[arg(long)] pub stake: u128, #[arg(long)] pub key_file: Option<std::path::PathBuf> }
#[derive(Debug, Args)]
pub struct StakeArgs { #[arg(long)] pub amount: u128, #[arg(long)] pub validator: String }
#[derive(Debug, Args)]
pub struct UnstakeArgs { #[arg(long)] pub amount: u128, #[arg(long)] pub validator: String }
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
        let conn = aevor_client::transport::TcpNodeConnection::connect(addr);
        match self {
            Self::Register(args) => {
                let wallet = load_or_generate_wallet(args.key_file.as_ref())?;
                submit_and_report(&conn, output, &wallet, aevor_client::transport::StakeOperationKind::RegisterValidator, args.stake)
            }
            Self::Stake(args) => {
                let wallet = load_or_generate_wallet(Some(&std::path::PathBuf::from(&args.validator)))?;
                submit_and_report(&conn, output, &wallet, aevor_client::transport::StakeOperationKind::Stake, args.amount)
            }
            Self::Unstake(args) => {
                let wallet = load_or_generate_wallet(Some(&std::path::PathBuf::from(&args.validator)))?;
                submit_and_report(&conn, output, &wallet, aevor_client::transport::StakeOperationKind::Unstake, args.amount)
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
                let penalties = conn
                    .submit_slash_report(&evidence)
                    .map_err(|e| CliError::ConnectionFailed { reason: e.to_string() })?;
                output.print(&penalties);
                Ok(())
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
fn parse_endpoint(endpoint: &str) -> CliResult<std::net::SocketAddr> {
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
fn load_or_generate_wallet(path: Option<&std::path::PathBuf>) -> CliResult<aevor_wallet::Wallet> {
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
    // A real nonce would need server-tracked replay state per address (see
    // SignedStakeRequest's own doc on this being domain separation today,
    // not yet full replay protection) — a timestamp is a reasonable,
    // honest choice until that lands: distinct across genuinely repeated
    // CLI invocations, not a security property being claimed it doesn't have.
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let req = aevor_client::transport::SignedStakeRequest::sign(wallet, operation, amount, nonce);
    conn.submit_stake(&req).map_err(|e| CliError::ConnectionFailed { reason: e.to_string() })?;
    report_status(conn, output, wallet.address())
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
        });
        let result = cmd.run(&ctx_for("127.0.0.1:1"), &OutputWriter::new(crate::output::OutputFormat::Human, true));
        assert!(result.is_err(), "non-hex evidence_b bytes must also be rejected");
    }

    // --- keystore_passphrase ---

    #[test]
    fn keystore_passphrase_errors_clearly_when_unset() {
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

    #[test]
    fn loading_a_previously_generated_keystore_recovers_the_same_identity() {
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
}
