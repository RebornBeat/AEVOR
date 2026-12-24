//! `aevor object`: create objects, give them away and delete them.

use aevor_core::primitives::{Address, Hash256, Nonce, ObjectId};
use aevor_core::transaction::{created_object_id, InputAccessType, Transaction, TransactionInput, TransactionOutput};

use crate::context::CliContext;
use crate::output::OutputWriter;
use crate::{CliError, CliResult};

/// What to do with an object. `aevor status object` shows one.
#[derive(Debug, clap::Subcommand)]
pub enum ObjectCommand {
    /// Create an object.
    Create(CreateArgs),
    /// Give an object of yours to somebody else.
    Give(GiveArgs),
    /// Delete an object of yours. It stays visible, marked as deleted, and
    /// nobody can use it any more.
    Delete(ExistingArgs),
}

/// Arguments of `aevor object create`.
#[derive(Debug, clap::Args)]
pub struct CreateArgs {
    /// Its contents, as text.
    #[arg(long, conflicts_with = "file")]
    pub text: Option<String>,
    /// A file with its contents, at most 256 KB.
    #[arg(long)]
    pub file: Option<std::path::PathBuf>,
    /// A number saying what sort of object it is.
    #[arg(long, default_value_t = 0)]
    pub kind: u64,
    /// Who it belongs to (64 hex characters). You, if left out.
    #[arg(long)]
    pub owner: Option<String>,
    /// Your key file.
    #[arg(long)]
    pub key_file: Option<std::path::PathBuf>,
}

/// Arguments of `aevor object give`.
#[derive(Debug, clap::Args)]
pub struct GiveArgs {
    /// Its new owner (64 hex characters).
    #[arg(long)]
    pub to: String,
    #[command(flatten)]
    pub object: ExistingArgs,
}

/// Which object, and under which conditions.
#[derive(Debug, clap::Args)]
pub struct ExistingArgs {
    /// The object's id (64 hex characters).
    pub id: String,
    /// Only if it still has this version.
    #[arg(long)]
    pub if_version: Option<u64>,
    /// Only if it still has this fingerprint.
    #[arg(long)]
    pub if_fingerprint: Option<String>,
    /// Your key file.
    #[arg(long)]
    pub key_file: Option<std::path::PathBuf>,
}

impl ExistingArgs {
    fn input(&self, access_type: InputAccessType) -> CliResult<TransactionInput> {
        let fingerprint = self.if_fingerprint.as_deref().map(|f| crate::parse_hex32("if_fingerprint", f)).transpose()?;
        Ok(TransactionInput {
            object_id: ObjectId(Hash256(crate::parse_hex32("id", &self.id)?)),
            expected_version: self.if_version,
            content_hash: fingerprint.map(Hash256),
            access_type,
        })
    }
}

impl CreateArgs {
    fn data(&self) -> CliResult<Vec<u8>> {
        let data = match (&self.text, &self.file) {
            (Some(text), _) => text.clone().into_bytes(),
            (None, Some(path)) => {
                std::fs::read(path).map_err(|e| CliError::IoError(format!("reading '{}': {e}", path.display())))?
            }
            (None, None) => {
                return Err(CliError::InvalidArgument { arg: "text".into(), reason: "give --text or --file".into() })
            }
        };
        if data.len() > aevor_vm::interpreter::object_ops::MAX_OBJECT_BYTES {
            return Err(CliError::InvalidArgument { arg: "file".into(), reason: "an object holds at most 256 KB".into() });
        }
        Ok(data)
    }
}

impl ObjectCommand {
    /// Sign and send it.
    ///
    /// # Errors
    /// Bad arguments, an unreadable key or file, an unreachable node, or a node
    /// that does not accept the transaction.
    pub fn run(&self, ctx: &CliContext, output: &OutputWriter) -> CliResult<()> {
        let (key_file, inputs, new) = match self {
            Self::Create(args) => (&args.key_file, vec![], Some(args)),
            Self::Give(args) => (&args.object.key_file, vec![args.object.input(InputAccessType::ReadWrite)?], None),
            Self::Delete(args) => (&args.key_file, vec![args.input(InputAccessType::Consume)?], None),
        };
        let owner = match self {
            Self::Create(CreateArgs { owner: Some(address), .. }) => Some(crate::parse_hex32("owner", address)?),
            Self::Give(args) => Some(crate::parse_hex32("to", &args.to)?),
            _ => None,
        };
        let data = new.map(CreateArgs::data).transpose()?;
        let wallet = crate::validator::load_wallet(key_file.as_ref())?;
        let me = aevor_crypto::agility::derive_address(&wallet.public_key());
        let mut node = ctx.network.connect()?;
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let mut tx = Transaction::new_simple(wallet.public_key(), Nonce(nonce), &[], &[], Vec::new());
        tx.chain_id = crate::chain_id(ctx)?;
        tx.max_gas_price = node.suggested_max_gas_price().map_err(|e| CliError::ConnectionFailed { reason: e.to_string() })?;
        let mut created = Vec::new();
        if let (Some(args), Some(data)) = (new, data) {
            created.push(created_object_id(&me, &me, tx.nonce, 0));
            tx.outputs.push(TransactionOutput::Create {
                kind: args.kind,
                data,
                privacy_level: aevor_core::privacy::PrivacyLevel::Public,
                owner: owner.map_or(me, Address),
            });
        } else if let Some(owner) = owner {
            tx.outputs.push(TransactionOutput::HandOver { object_id: inputs[0].object_id, owner: Address(owner) });
        }
        tx.inputs = inputs;
        crate::contract::submit_signed(&mut node, output, &aevor_crypto::agility::sign_without_program(tx, &wallet), &created)
    }
}
