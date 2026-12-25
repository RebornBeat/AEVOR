//! Network commands: its state, and its rules in versions.
use aevor_client::exec::NodeConnection;
use aevor_client::rules::{Action, Change, Earlier, RuleBook, SubnetRules};
use aevor_client::trust::Reading;
use clap::{Args, Subcommand};
use serde::Serialize;

use crate::{context::CliContext, output::OutputWriter, CliError, CliResult};

#[derive(Debug, Args)]
pub struct ProposeArgs {
    /// TOML file with the change: `from_height`, and `[subnet]`, `[tee]` or
    /// `[[validators]]`.
    pub file: std::path::PathBuf,
    /// The validator's key file.
    #[arg(long)]
    pub key_file: Option<std::path::PathBuf>,
}

#[derive(Debug, Args)]
pub struct ApproveArgs {
    /// The id of the change (64 hex characters), as `network rules` shows it.
    pub change: String,
    /// The validator's key file.
    #[arg(long)]
    pub key_file: Option<std::path::PathBuf>,
}

#[derive(Debug, Args)]
pub struct CommitArgs {
    /// The last height the commitment holds for.
    #[arg(long)]
    pub until: u64,
    /// The member's key file.
    #[arg(long)]
    pub key_file: Option<std::path::PathBuf>,
}

#[derive(Debug, Subcommand)]
pub enum NetworkCommand {
    /// The node's chain, height and ledger.
    Status,
    /// The rules in all their versions, and changes that wait for approval or for their
    /// height.
    Rules,
    /// As a validator: propose a change of the rules, and approve it.
    Propose(ProposeArgs),
    /// As a validator: approve a proposed change. Two thirds decide.
    Approve(ApproveArgs),
    /// As a member of a subnet: commit to the present rules, and keep their fees and your
    /// membership until a height, unless a change ends earlier commitments.
    Commit(CommitArgs),
}

#[derive(Serialize)]
struct SubnetReport {
    fees: String,
    members: Option<Vec<String>>,
    commitments_for_heights: u64,
}

impl From<&SubnetRules> for SubnetReport {
    fn from(rules: &SubnetRules) -> Self {
        let fees = match (rules.fee.enabled, rules.fee.fee_adjustment_bps) {
            (false, _) => "none".to_string(),
            (true, 0) => format!("{} nano per gas", rules.fee.base_fee_nano),
            (true, _) => format!("from {} nano per gas, moving with demand", rules.fee.base_fee_nano),
        };
        let members = rules.permissioned.then(|| rules.members.iter().map(|m| hex::encode(m.0)).collect());
        Self { fees, members, commitments_for_heights: rules.commit_for }
    }
}

#[derive(Serialize)]
struct VersionReport {
    version: u64,
    from_height: u64,
    subnet: Option<SubnetReport>,
}

#[derive(Serialize)]
struct ChangeReport {
    change: String,
    from_height: u64,
    subnet: Option<SubnetReport>,
    changes_tee_code: bool,
    validators: Option<Vec<String>>,
    earlier_commitments: Option<&'static str>,
    approved_by: Option<Vec<String>>,
}

impl ChangeReport {
    fn of(id: &aevor_core::primitives::Hash256, change: &Change, approved: Option<&std::collections::BTreeSet<aevor_core::primitives::Address>>) -> Self {
        let validator = |v: &aevor_client::rules::ListedValidator| format!("{}@{}", hex::encode(v.key), v.platform.name());
        Self {
            change: hex::encode(id.0),
            from_height: change.from_height,
            subnet: change.subnet.as_ref().map(Into::into),
            changes_tee_code: change.tee.is_some(),
            validators: change.validators.as_ref().map(|list| list.iter().map(validator).collect()),
            earlier_commitments: change.subnet.as_ref().map(|_| match change.earlier {
                Earlier::Keep => "hold until their height",
                Earlier::End => "end; commit again to the new version",
            }),
            approved_by: approved.map(|by| by.iter().map(|a| hex::encode(a.0)).collect()),
        }
    }
}

#[derive(Serialize)]
struct RulesReport {
    version: u64,
    versions: Vec<VersionReport>,
    proposed: Vec<ChangeReport>,
    decided: Vec<ChangeReport>,
    commitments: usize,
    /// Whether this was checked, or is the node's word (`--trust-node`).
    proven: bool,
}

impl RulesReport {
    fn of(book: &RuleBook, proven: bool) -> Self {
        let versions = book.versions.iter().zip(1..).map(|(v, version)| VersionReport {
            version,
            from_height: v.from_height,
            subnet: v.subnet.as_ref().map(Into::into),
        });
        Self {
            version: book.number(),
            versions: versions.collect(),
            proposed: book.proposals.iter().map(|(id, p)| ChangeReport::of(id, &p.change, Some(&p.approved_by))).collect(),
            decided: book.decided.iter().map(|(id, change)| ChangeReport::of(id, change, None)).collect(),
            commitments: book.commitments.len(),
            proven,
        }
    }
}

#[derive(Serialize)]
struct Sent {
    tx_hash_hex: String,
    change: Option<String>,
    note: &'static str,
}

/// Sign what `key_file` says about the rules and send it.
fn send(ctx: &CliContext, output: &OutputWriter, key_file: Option<&std::path::PathBuf>, action: &Action, remark: &'static str) -> CliResult<()> {
    use aevor_crypto::agility::Signer;
    let failed = |reason: String| CliError::ConnectionFailed { reason };
    let wallet = crate::validator::load_wallet(key_file)?;
    let mut node = ctx.network.connect()?;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let nonce = aevor_core::primitives::Nonce(nonce);
    let mut tx = aevor_core::transaction::Transaction::new_simple(wallet.public_key_multi(), nonce, &[], &[], action.to_payload());
    tx.tx_type = aevor_core::transaction::TransactionType::Governance;
    tx.chain_id = crate::chain_id(ctx)?;
    tx.max_gas_price = node.suggested_max_gas_price().map_err(|e| failed(e.to_string()))?;
    let signed = aevor_crypto::agility::sign_without_program(tx, &wallet);
    let response = node.submit_transaction(&signed).map_err(|e| failed(e.to_string()))?;
    if !response.admitted {
        return Err(failed("the node did not take it; with several validators each sender is handled by one of them, so try another node".to_string()));
    }
    let change = match action {
        Action::Propose(change) => Some(hex::encode(change.id().0)),
        Action::Approve(id) => Some(hex::encode(id.0)),
        Action::Commit { .. } | Action::Back => None,
    };
    output.print(&Sent { tx_hash_hex: hex::encode(response.tx_hash.0), change, note: remark });
    Ok(())
}

impl NetworkCommand {
    /// Execute this network command.
    ///
    /// # Errors
    /// The node cannot be reached or refuses, or an argument is wrong.
    pub fn run(&self, ctx: &CliContext, output: &OutputWriter) -> CliResult<()> {
        let book = || {
            let node = ctx.network.connect()?;
            ctx.network.ask(&node, aevor_client::trust::Reader::rules)
        };
        match self {
            Self::Status => crate::status::StatusCommand::Network.run(ctx, output),
            Self::Rules => {
                output.print(&RulesReport::of(&book()?, ctx.network.reading != Reading::Fast));
                Ok(())
            }
            Self::Propose(args) => {
                let text = std::fs::read_to_string(&args.file)
                    .map_err(|e| CliError::IoError(format!("'{}': {e}", args.file.display())))?;
                let change = Change::from_toml(&text)
                    .map_err(|reason| CliError::InvalidArgument { arg: args.file.display().to_string(), reason })?;
                let hint = "once two thirds of the validators have approved it, it is decided; see `network rules`; whether it was refused is in `status transaction`, and why in the log of the nodes";
                send(ctx, output, args.key_file.as_ref(), &Action::Propose(Box::new(change)), hint)
            }
            Self::Approve(args) => {
                let id = aevor_core::primitives::Hash256(crate::parse_hex32("change", &args.change)?);
                send(ctx, output, args.key_file.as_ref(), &Action::Approve(id), "counts once a block includes it; see `network rules`; whether it was refused is in `status transaction`, and why in the log of the nodes")
            }
            Self::Commit(args) => {
                let version = book()?.number();
                let action = Action::Commit { version, until: args.until };
                send(ctx, output, args.key_file.as_ref(), &action, "holds once a block includes it; whether it was refused is in `status transaction`, and why in the log of the nodes")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_report_names_versions_and_what_is_under_way() {
        let text = "from_height = 9\nearlier_commitments = \"end\"\n[subnet]\nsubnet_id = \"c\"\nname = \"C\"\nfees_enabled = true\nfee_policy = \"flat:2\"\n";
        let change = Change::from_toml(text).unwrap();
        let mut book = RuleBook::begin(change.subnet.clone().unwrap());
        book.decided.insert(change.id(), change.clone());
        let report = serde_json::to_value(RulesReport::of(&book, true)).unwrap();
        assert_eq!(report["versions"][0]["subnet"]["fees"], "2 nano per gas");
        assert_eq!(report["decided"][0]["change"], hex::encode(change.id().0));
        assert_eq!(report["decided"][0]["earlier_commitments"], "end; commit again to the new version");
        assert!(report["versions"][0]["subnet"]["members"].is_null(), "open to everyone");
    }
}
