//! Status query commands.
use clap::{Args, Subcommand};
use aevor_client::exec::NodeConnection;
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
    /// Only this kind: `BlockFinalized`, `TxConfirmed` or `TxFailed`. Repeatable.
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
    /// An arbitrary object's raw stored value by id (§17.204/Part 9.3 —
    /// this command genuinely did not exist: `query_object` was already
    /// real and wired on `NodeConnection`, returning a full `MerkleProof`
    /// whose own `value: StorageValue` field already carries the real
    /// bytes, but nothing surfaced it at the CLI). This is what makes it
    /// possible to actually confirm a deployed contract's on-chain value
    /// end to end, once block production lands the transaction that
    /// wrote it — printed as hex since a raw object's value has no
    /// self-describing type at this layer.
    Object(ObjectArgs),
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
}

#[derive(serde::Serialize)]
struct TransactionReport {
    hash_hex: String,
    included_at_height: Option<u64>,
    succeeded: Option<bool>,
}

#[derive(serde::Serialize)]
struct ObjectReport {
    id_hex: String,
    found: bool,
    value_hex: Option<String>,
}

#[derive(serde::Serialize)]
struct EventsReport {
    hash_hex: String,
    events: Option<Vec<(u64, u64)>>,
}

impl StatusCommand {
    /// Execute this status command.
    ///
    /// # Errors
    /// Returns an error if the node connection fails or status cannot be retrieved.
    pub fn run(&self, ctx: &CliContext, output: &OutputWriter) -> CliResult<()> {
        match self {
            Self::Block(args) => {
                let addr = crate::validator::parse_endpoint(&ctx.network.endpoint)?;
                let conn = aevor_client::transport::TcpNodeConnection::connect(addr);
                let block = conn.block(args.height).map_err(|e| CliError::ConnectionFailed { reason: e.to_string() })?;
                output.print(&BlockReport {
                    height: args.height,
                    found: block.is_some(),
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
                let addr = crate::validator::parse_endpoint(&ctx.network.endpoint)?;
                let conn = aevor_client::transport::TcpNodeConnection::connect(addr);
                let balance = conn.balance(address).map_err(|e| CliError::ConnectionFailed { reason: e.to_string() })?;
                output.print(&BalanceReport { address_hex: hex::encode(address.0), nano: balance.0 });
                Ok(())
            }
            Self::Transaction(args) => {
                let hash_bytes = crate::parse_hex32("hash", &args.hash)?;
                let hash = aevor_core::primitives::Hash256(hash_bytes);
                let addr = crate::validator::parse_endpoint(&ctx.network.endpoint)?;
                let conn = aevor_client::transport::TcpNodeConnection::connect(addr);
                let outcome = conn.transaction_status(hash).map_err(|e| CliError::ConnectionFailed { reason: e.to_string() })?;
                output.print(&TransactionReport {
                    hash_hex: hex::encode(hash.0),
                    included_at_height: outcome.map(|o| o.height),
                    succeeded: outcome.map(|o| o.succeeded),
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
                let addr = crate::validator::parse_endpoint(&ctx.network.endpoint)?;
                let conn = aevor_client::transport::TcpNodeConnection::connect(addr);
                let proof = conn.query_object(id).map_err(|e| CliError::ConnectionFailed { reason: e.to_string() })?;
                // `is_inclusion: false` (or no proof at all) both genuinely
                // mean "nothing is stored at this id" -- not an error, and
                // not conflated with a real, found-but-empty value.
                let (found, value_hex) = match proof {
                    Some(p) if p.is_inclusion => (true, Some(hex::encode(&p.value.0))),
                    _ => (false, None),
                };
                output.print(&ObjectReport { id_hex: hex::encode(id.0.0), found, value_hex });
                Ok(())
            }
            Self::Events(args) => {
                let hash_bytes = crate::parse_hex32("hash", &args.hash)?;
                let hash = aevor_core::primitives::Hash256(hash_bytes);
                let addr = crate::validator::parse_endpoint(&ctx.network.endpoint)?;
                let conn = aevor_client::transport::TcpNodeConnection::connect(addr);
                let events = conn.events_for_transaction(hash).map_err(|e| CliError::ConnectionFailed { reason: e.to_string() })?;
                output.print(&EventsReport { hash_hex: hex::encode(hash.0), events });
                Ok(())
            }
            Self::Node | Self::Network | Self::Consensus => {
                let addr = crate::validator::parse_endpoint(&ctx.network.endpoint)?;
                let conn = aevor_client::transport::TcpNodeConnection::connect(addr);
                output.print(&conn.node_status().map_err(|e| CliError::ConnectionFailed { reason: e.to_string() })?);
                Ok(())
            }
            Self::Validators => {
                let addr = crate::validator::parse_endpoint(&ctx.network.endpoint)?;
                let conn = aevor_client::transport::TcpNodeConnection::connect(addr);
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
