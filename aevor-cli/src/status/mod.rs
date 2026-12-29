//! Status query commands.
use clap::{Args, Subcommand};
use aevor_client::exec::NodeConnection;
use aevor_client::trust::Reading;
use crate::{CliError, CliResult, context::CliContext, output::OutputWriter};

#[derive(Debug, Args)]
pub struct BalanceArgs {
    /// The account address to query (64 hex characters).
    pub address: String,
}

#[derive(Debug, Args)]
pub struct TransactionArgs {
    /// The transaction hash to query (64 hex characters).
    pub hash: String,
}

#[derive(Debug, Args)]
pub struct EventsArgs {
    /// The transaction hash whose emitted events to query (64 hex
    /// characters) — §17.214/WU-26 `ea3`.
    pub hash: String,
}

#[derive(Debug, Args)]
pub struct ObjectArgs {
    /// The object id to query, as 64 hex characters (32 bytes) — e.g. a
    /// deployed contract's own storage slot, or the four u64 words a
    /// contract's `ObjectRead`/`ObjectWrite` addresses, encoded big-endian
    /// and concatenated.
    pub id: String,
    /// Take `id` as a key in this contract's own storage (its address, 64 hex
    /// characters).
    #[arg(long)]
    pub contract: Option<String>,
}

#[derive(Debug, Args)]
pub struct ObjectsArgs {
    /// The account whose objects to list (64 hex characters).
    pub owner: String,
    /// Go on after this object id, as the page before says in `next_hex`.
    #[arg(long)]
    pub after: Option<String>,
    /// How many at most, up to 100.
    #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u32).range(1..=100))]
    pub limit: u32,
}

#[derive(Debug, Args)]
pub struct BlockArgs {
    /// The height of the block.
    pub height: u64,
}

#[derive(Debug, Args)]
pub struct WatchArgs {
    /// The WebSocket address of an API server.
    #[arg(default_value = "ws://127.0.0.1:8733/ws")]
    pub url: String,
    /// Only transactions sent by this address (64 hex characters).
    #[arg(long)]
    pub address: Option<String>,
    /// Only this kind: `CheckpointEstablished`, `TxConfirmed` or `TxFailed`. Repeatable.
    #[arg(long = "type")]
    pub types: Vec<String>,
    /// API key, if the server requires one.
    #[arg(long, env = "AEVOR_API_KEY", hide_env_values = true)]
    pub api_key: Option<String>,
}

#[derive(Debug, Subcommand)]
pub enum StatusCommand {
    /// Height, state root, ledger digest and TEE of the node.
    Node,
    /// The same report as `node`.
    Network,
    /// Every staked validator.
    Validators,
    /// The same report as `node`.
    Consensus,
    /// An account's current real balance (Subject 2, §17.196) — the
    /// external CLI wiring the checklist itself named as the missing
    /// piece; the engine-side `NodeEngine::balance_of` already existed.
    Balance(BalanceArgs),
    /// Which block processed a transaction, and whether it took effect.
    Transaction(TransactionArgs),
    /// An object: its data (hex), owner, maker, kind, version and fingerprint.
    Object(ObjectArgs),
    /// The objects of an account, each checked. That the node names all of them is its word.
    Objects(ObjectsArgs),
    /// Real `(topic, data)` events a transaction genuinely emitted via
    /// `Instruction::Emit`, if this node has any on record
    /// (§17.214/WU-26 `ea3` — this pass's own external-exposure half,
    /// using the same `NodeConnection`/wire-protocol/REST wiring
    /// `Object`/`Transaction` already established).
    Events(EventsArgs),
    /// A block's hash, state root and transactions.
    Block(BlockArgs),
    /// Print live events from an API server until interrupted.
    Watch(WatchArgs),
}

#[derive(serde::Serialize)]
struct BlockReport {
    height: u64,
    found: bool,
    /// Whether a checkpoint covers it; so from the next height on.
    checkpoint: bool,
    block_hash_hex: Option<String>,
    state_root_hex: Option<String>,
    transactions: Vec<BlockTransactionReport>,
}

#[derive(serde::Serialize)]
struct BlockTransactionReport {
    hash_hex: String,
    sender_hex: String,
    succeeded: bool,
}

#[derive(serde::Serialize)]
struct BalanceReport {
    address_hex: String,
    nano: u128,
    /// Whether this was checked, or is the node's word (`--trust-node`).
    proven: bool,
}

#[derive(serde::Serialize)]
struct TransactionReport {
    hash_hex: String,
    included_at_height: Option<u64>,
    succeeded: Option<bool>,
    /// Why it failed, if it did.
    failure: Option<String>,
    /// Why this node dropped it without running it, if it did.
    dropped: Option<String>,
    note: std::collections::BTreeMap<String, String>,
    /// Whether its lane's evidence holds, or this is the node's word (`--trust-node`).
    proven: bool,
    /// Whether a checkpoint covers it. Nothing has to wait for that.
    checkpoint: bool,
    /// The validators that have it, besides the one that entered it, as the node has heard. Empty: nobody has it, so it is
    /// not transmitted yet.
    shared_with: Option<Vec<String>>,
}

impl ObjectsArgs {
    fn run(&self, ctx: &CliContext, output: &OutputWriter) -> CliResult<()> {
        let owner = aevor_core::primitives::Address(crate::parse_hex32("owner", &self.owner)?);
        let id = |hex: &String| crate::parse_hex32("after", hex).map(|id| aevor_core::primitives::ObjectId(aevor_core::primitives::Hash256(id)));
        let after = self.after.as_ref().map(id).transpose()?;
        let conn = ctx.network.connect()?;
        let (objects, more) = ctx.network.ask(&conn, |reader, node| reader.objects_of(node, owner, after, self.limit))?;
        let proven = ctx.network.reading != Reading::Fast;
        output.print(&ObjectsReport {
            owner_hex: hex::encode(owner.0),
            objects: objects.iter().map(|object| ObjectReport::of(object.metadata.id, Some(object), proven)).collect(),
            next_hex: more.map(|id| hex::encode(id.as_hash().0)),
        });
        Ok(())
    }
}

#[derive(serde::Serialize)]
struct ObjectsReport {
    owner_hex: String,
    objects: Vec<ObjectReport>,
    /// Ask again with `--after` this for more.
    next_hex: Option<String>,
}

#[derive(serde::Serialize)]
struct ObjectReport {
    id_hex: String,
    found: bool,
    /// Whether this was checked, or is the node's word (`--trust-node`).
    proven: bool,
    value_hex: Option<String>,
    owner_hex: Option<String>,
    /// The contract whose code alone may change it.
    maker_hex: Option<String>,
    kind: Option<u64>,
    locked: Option<bool>,
    deleted: Option<bool>,
    privacy_level: Option<String>,
    version: Option<u64>,
    fingerprint_hex: Option<String>,
}

impl ObjectReport {
    fn of(id: aevor_core::primitives::ObjectId, object: Option<&aevor_storage::objects::ObjectRecord>, proven: bool) -> Self {
        let about = object.map(|o| &o.metadata);
        Self {
            id_hex: hex::encode(id.0 .0),
            found: object.is_some(),
            proven,
            value_hex: object.map(|o| hex::encode(&o.data)),
            owner_hex: about.map(|m| hex::encode(m.owner.0)),
            maker_hex: about.and_then(|m| m.maker).map(|maker| hex::encode(maker.0)),
            kind: about.map(|m| m.kind),
            locked: about.map(|m| m.locked),
            deleted: about.map(|m| m.deleted),
            privacy_level: about.map(|m| format!("{:?}", m.privacy_level)),
            version: about.map(|m| m.version),
            fingerprint_hex: about.map(|m| hex::encode(m.content_hash.0)),
        }
    }
}

#[derive(serde::Serialize)]
struct EventsReport {
    hash_hex: String,
    events: Option<Vec<(u64, u64)>>,
    /// Whether its lane's evidence holds, or this is the node's word (`--trust-node`).
    proven: bool,
}

impl StatusCommand {
    /// Execute this status command.
    ///
    /// # Errors
    /// Returns an error if the node connection fails or status cannot be retrieved.
    #[allow(clippy::too_many_lines)] // one arm per question
    pub fn run(&self, ctx: &CliContext, output: &OutputWriter) -> CliResult<()> {
        match self {
            Self::Block(args) => {
                let conn = ctx.network.connect()?;
                let found = ctx.network.ask(&conn, |reader, node| reader.block_so_far(node, args.height))?;
                let (block, checkpoint) = found.map_or((None, false), |(block, covered)| (Some(block), covered));
                output.print(&BlockReport {
                    height: args.height,
                    found: block.is_some(),
                    checkpoint,
                    block_hash_hex: block.as_ref().map(|b| hex::encode(b.block_hash.0)),
                    state_root_hex: block.as_ref().map(|b| hex::encode(b.state_root.0)),
                    transactions: block
                        .iter()
                        .flat_map(|b| &b.transactions)
                        .map(|t| BlockTransactionReport {
                            hash_hex: hex::encode(t.hash.0),
                            sender_hex: hex::encode(t.sender.0),
                            succeeded: t.succeeded,
                        })
                        .collect(),
                });
                Ok(())
            }
            Self::Watch(args) => {
                let filter = aevor_client::subscription::SubscriptionFilter {
                    event_types: args.types.clone(),
                    addresses: args.address.iter().map(|a| a.to_lowercase()).collect(),
                };
                let failed = |e: String| CliError::ConnectionFailed { reason: e };
                let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| failed(e.to_string()))?;
                runtime.block_on(async {
                    let opened = aevor_client::subscription::Subscription::open(&args.url, args.api_key.as_deref(), &filter);
                    let mut events = opened.await.map_err(|e| failed(e.to_string()))?;
                    loop {
                        output.print(&events.next().await.map_err(|e| failed(e.to_string()))?);
                    }
                })
            }
            Self::Balance(args) => {
                let address_bytes = crate::parse_hex32("address", &args.address)?;
                let address = aevor_core::primitives::Address(address_bytes);
                let conn = ctx.network.connect()?;
                let balance = ctx.network.ask(&conn, |reader, node| reader.balance(node, address))?;
                output.print(&BalanceReport { address_hex: hex::encode(address.0), nano: balance.0, proven: ctx.network.reading != Reading::Fast });
                Ok(())
            }
            Self::Transaction(args) => {
                let hash_bytes = crate::parse_hex32("hash", &args.hash)?;
                let hash = aevor_core::primitives::Hash256(hash_bytes);
                let conn = ctx.network.connect()?;
                let found = ctx.network.ask(&conn, |reader, node| reader.outcome(node, hash))?;
                let outcome = found.as_ref().map(|found| &found.outcome);
                let dropped = if outcome.is_none() { conn.why_dropped(hash).ok().flatten() } else { None };
                let shared_with = conn.shared_with(hash).ok().flatten().map(|with| with.iter().map(hex::encode).collect());
                output.print(&TransactionReport {
                    hash_hex: hex::encode(hash.0),
                    included_at_height: outcome.map(|o| o.height),
                    succeeded: outcome.map(|o| o.succeeded),
                    failure: outcome.and_then(|o| o.failure).map(|reason| reason.to_string()),
                    dropped,
                    note: outcome.map(aevor_client::exec::readable_note).unwrap_or_default(),
                    proven: found.is_some() && ctx.network.reading != Reading::Fast,
                    checkpoint: found.as_ref().is_some_and(|found| found.checkpoint),
                    shared_with,
                });
                Ok(())
            }
            Self::Object(args) => {
                let id_bytes = crate::parse_hex32("id", &args.id)?;
                let id = match &args.contract {
                    Some(address) => {
                        let address = aevor_core::primitives::Address(crate::parse_hex32("contract", address)?);
                        aevor_vm::cross_contract::slot_object_id(&address, &id_bytes)
                    }
                    None => aevor_core::primitives::ObjectId(aevor_core::primitives::Hash256(id_bytes)),
                };
                let conn = ctx.network.connect()?;
                let object = ctx.network.ask(&conn, |reader, node| reader.object(node, id))?;
                output.print(&ObjectReport::of(id, object.as_ref(), ctx.network.reading != Reading::Fast));
                Ok(())
            }
            Self::Objects(args) => args.run(ctx, output),
            Self::Events(args) => {
                let hash_bytes = crate::parse_hex32("hash", &args.hash)?;
                let hash = aevor_core::primitives::Hash256(hash_bytes);
                let conn = ctx.network.connect()?;
                let found = ctx.network.ask(&conn, |reader, node| reader.outcome(node, hash))?;
                let proven = found.is_some() && ctx.network.reading != Reading::Fast;
                let events = found.map(|found| found.events).filter(|events| !events.is_empty());
                output.print(&EventsReport { hash_hex: hex::encode(hash.0), events, proven });
                Ok(())
            }
            Self::Node | Self::Network | Self::Consensus => {
                let conn = ctx.network.connect()?;
                output.print(&conn.node_status().map_err(|e| CliError::ConnectionFailed { reason: e.to_string() })?);
                Ok(())
            }
            Self::Validators => {
                let conn = ctx.network.connect()?;
                output.print(&conn.list_validators().map_err(|e| CliError::ConnectionFailed { reason: e.to_string() })?);
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    // StatusCommand variants are clap Subcommands — test the discriminants compile
    #[test]
    fn status_command_variants_exist() {
        use super::StatusCommand;
        let _ = StatusCommand::Node;
        let _ = StatusCommand::Network;
        let _ = StatusCommand::Validators;
        let _ = StatusCommand::Consensus;
    }

    #[test]
    fn balance_rejects_a_malformed_address_before_ever_connecting() {
        use super::{StatusCommand, BalanceArgs};
        let cmd = StatusCommand::Balance(BalanceArgs { address: "not-valid-hex".to_string() });
        let ctx = crate::context::CliContext {
            network: crate::context::NetworkContext::new("devnet", "127.0.0.1:1").unwrap(),
            config_path: std::path::PathBuf::from("/tmp/aevor-cli-status-test-config.toml"),
            no_confirm: true,
        };
        let output = crate::output::OutputWriter::new(crate::output::OutputFormat::Human, true);
        let result = cmd.run(&ctx, &output);
        assert!(matches!(result, Err(crate::CliError::InvalidArgument { .. })), "a malformed address must be rejected locally, before any connection attempt: {result:?}");
    }

    #[test]
    fn transaction_status_rejects_a_malformed_hash_before_ever_connecting() {
        use super::{StatusCommand, TransactionArgs};
        let cmd = StatusCommand::Transaction(TransactionArgs { hash: "not-valid-hex".to_string() });
        let ctx = crate::context::CliContext {
            network: crate::context::NetworkContext::new("devnet", "127.0.0.1:1").unwrap(),
            config_path: std::path::PathBuf::from("/tmp/aevor-cli-status-test-config.toml"),
            no_confirm: true,
        };
        let output = crate::output::OutputWriter::new(crate::output::OutputFormat::Human, true);
        let result = cmd.run(&ctx, &output);
        assert!(matches!(result, Err(crate::CliError::InvalidArgument { .. })), "a malformed hash must be rejected locally, before any connection attempt: {result:?}");
    }
}
