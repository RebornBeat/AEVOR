//! Key management commands — real key custody backed by `aevor-wallet`.
//!
//! Every command here performs actual work: `generate` creates a keypair from OS
//! entropy and writes an encrypted keystore, `import` recovers one from a seed
//! read from standard input,
//! `export` reveals the public identity (never the secret), and `list` inspects a
//! keystore directory. Passphrases are read from the environment rather than
//! command-line arguments, because arguments are visible in the process table.

use aevor_wallet::{Keystore, Scheme, Wallet};
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};

use crate::{context::CliContext, output::OutputWriter, CliError, CliResult};

/// Environment variable carrying the keystore passphrase.
const PASSPHRASE_ENV: &str = "AEVOR_KEYSTORE_PASSPHRASE";

#[derive(Debug, Args)]
pub struct GenerateArgs {
    /// Signature scheme: `ed25519`, `ml-dsa-65` (post-quantum), or `hybrid`
    /// (both — stays valid if either is broken).
    #[arg(long, default_value = "ed25519")]
    pub algorithm: String,
    /// Where to write the encrypted keystore. Named `--keystore-out` because
    /// `--output` is a global flag selecting the output *format*.
    #[arg(long = "keystore-out")]
    pub keystore_out: std::path::PathBuf,
}

#[derive(Debug, Args)]
pub struct ImportArgs {
    /// Where to write the encrypted keystore. Named `--keystore-out` because
    /// `--output` is a global flag selecting the output *format*.
    #[arg(long = "keystore-out")]
    pub keystore_out: std::path::PathBuf,
}

#[derive(Debug, Args)]
pub struct ExportArgs {
    /// The keystore to read.
    #[arg(long)]
    pub keystore: std::path::PathBuf,
}

#[derive(Debug, Args)]
pub struct ListArgs {
    /// Directory to scan for keystore files.
    #[arg(long, default_value = ".")]
    pub directory: std::path::PathBuf,
}

/// The public identity of a key — never its secret.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyInfo {
    pub algorithm: String,
    /// Whether this scheme resists quantum attack.
    pub post_quantum: bool,
    pub public_key: String,
    pub address: String,
}

#[derive(Debug, Subcommand)]
pub enum KeysCommand {
    /// Generate a new keypair and write an encrypted keystore.
    Generate(GenerateArgs),
    /// Recover an identity from its 32-byte seed in hex, read from standard
    /// input, and write an encrypted keystore.
    Import(ImportArgs),
    /// Show the public identity held in a keystore.
    Export(ExportArgs),
    /// List keystores in a directory.
    List(ListArgs),
}

fn passphrase() -> CliResult<String> {
    std::env::var(PASSPHRASE_ENV).map_err(|_| CliError::MissingConfig {
        field: format!(
            "{PASSPHRASE_ENV} (passing a passphrase as an argument would expose it in the \
             process list)"
        ),
    })
}

fn info(wallet: &Wallet) -> KeyInfo {
    KeyInfo {
        algorithm: wallet.scheme().name().to_string(),
        post_quantum: wallet.scheme().is_post_quantum(),
        public_key: hex::encode(wallet.public_key_bytes()),
        address: hex::encode(wallet.address().0),
    }
}

/// The keystore files in `directory`.
fn keystores_in(directory: &std::path::Path) -> CliResult<Vec<String>> {
    let mut found: Vec<String> = Vec::new();
    let entries = std::fs::read_dir(directory)
        .map_err(|e| CliError::IoError(e.to_string()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        // Known by their format, whatever they are called.
        let small = entry.metadata().is_ok_and(|m| m.is_file() && m.len() < 1 << 20);
        if small && std::fs::read_to_string(&path).is_ok_and(|text| Keystore::is_one(&text)) {
            found.push(path.display().to_string());
        }
    }
    Ok(found)
}

impl KeysCommand {
    /// Execute this key management command.
    ///
    /// # Errors
    /// Returns an error if the passphrase is unset, the algorithm is unsupported,
    /// the seed is malformed, or the keystore cannot be written or read.
    pub fn run(&self, _ctx: &CliContext, output: &OutputWriter) -> CliResult<()> {
        match self {
            Self::Generate(args) => {
                let scheme = Scheme::parse(&args.algorithm).map_err(|e| {
                    CliError::InvalidArgument {
                        arg: "--algorithm".to_string(),
                        reason: e.to_string(),
                    }
                })?;
                let pass = passphrase()?;
                let wallet = Wallet::generate_scheme(scheme)
                    .map_err(|e| CliError::IoError(e.to_string()))?;
                Keystore::save(&wallet, &pass, &args.keystore_out)
                    .map_err(|e| CliError::IoError(e.to_string()))?;
                output.print(&info(&wallet));
                Ok(())
            }
            Self::Import(args) => {
                let pass = passphrase()?;
                let mut seed = String::new();
                std::io::stdin().read_line(&mut seed).map_err(|e| CliError::IoError(e.to_string()))?;
                let raw = hex::decode(seed.trim().trim_start_matches("0x"))
                    .map_err(|e| CliError::InvalidArgument {
                        arg: "seed on standard input".to_string(),
                        reason: format!("not hex: {e}"),
                    })?;
                let seed: [u8; 32] = raw.try_into().map_err(|_| CliError::InvalidArgument {
                    arg: "seed on standard input".to_string(),
                    reason: "must be exactly 32 bytes".to_string(),
                })?;
                let wallet = Wallet::from_seed(seed);
                Keystore::save(&wallet, &pass, &args.keystore_out)
                    .map_err(|e| CliError::IoError(e.to_string()))?;
                output.print(&info(&wallet));
                Ok(())
            }
            Self::Export(args) => {
                let pass = passphrase()?;
                let wallet = Keystore::load(&pass, &args.keystore)
                    .map_err(|e| CliError::IoError(e.to_string()))?;
                output.print(&info(&wallet));
                Ok(())
            }
            Self::List(args) => {
                output.print(&keystores_in(&args.directory)?);
                Ok(())
            }
        }
    }
}

/// Held by every test that touches the passphrase variable, which the whole
/// process shares.
#[cfg(test)]
pub(crate) static PASSPHRASE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_info_carries_the_public_identity_only() {
        let w = Wallet::from_seed([2u8; 32]);
        let i = info(&w);
        assert_eq!(i.algorithm, "ed25519");
        assert!(!i.post_quantum, "ed25519 is classical");
        assert_eq!(i.address, hex::encode(w.address().0));
        assert_eq!(i.public_key, hex::encode(w.public_key_bytes()));
        // Nothing secret is present.
        assert!(!i.public_key.is_empty() && !i.address.is_empty());
    }

    #[test]
    fn passphrase_is_required_from_the_environment() {
        let _guard = PASSPHRASE_LOCK.lock().unwrap();
        std::env::remove_var(PASSPHRASE_ENV);
        assert!(passphrase().is_err(), "an unset passphrase must be an explicit error");
    }

    #[test]
    fn keys_are_listed_by_content_and_never_overwritten() {
        let _guard = PASSPHRASE_LOCK.lock().unwrap();
        std::env::set_var(PASSPHRASE_ENV, "test-passphrase");
        let dir = std::env::temp_dir().join(format!("aevor-cli-keys-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ctx = CliContext::new(crate::context::NetworkContext::new("devnet", "127.0.0.1:1").unwrap(), dir.join("c"), true).unwrap();
        let out = OutputWriter::new(crate::output::OutputFormat::Human, true);
        let path = dir.join("validator.keystore");
        let generate = || {
            KeysCommand::Generate(GenerateArgs { algorithm: "ed25519".into(), keystore_out: path.clone() }).run(&ctx, &out)
        };
        generate().unwrap();
        let before = std::fs::read(&path).unwrap();
        assert!(generate().is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        std::fs::write(dir.join("notes.json"), "{\"text\": \"argon2id\"}").unwrap();
        assert_eq!(keystores_in(&dir).unwrap(), vec![path.display().to_string()]);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
