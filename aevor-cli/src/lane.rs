//! `aevor lane`: which lanes there are, in which one an account lies, and how to switch.
//!
//! A lane is an environment that governance has approved: a TEE platform with its accepted code. An
//! account and every object lie in exactly one (`docs/review/29_CANONICAL_DESIGN_RECORD.md` §1.4). If
//! governance takes a lane off, what was locked in it lies in the limbo lane, and only its owner can take
//! it out, with `aevor lane switch` (§1.7b).

use aevor_client::trust::{Lanes, Reader};
use aevor_core::primitives::{Address, Hash256, LaneId, Nonce, ObjectId};
use aevor_core::transaction::{LaneSwitch, Transaction, TransactionType};
use serde::Serialize;

use crate::context::{CliContext, Terms};
use crate::output::OutputWriter;
use crate::{CliError, CliResult};

/// What to do with lanes.
#[derive(Debug, clap::Subcommand)]
pub enum LaneCommand {
    /// The lanes the network has approved.
    List,
    /// The lane in which an account lies, and the version of it that is signed next.
    Of {
        /// The account (64 hex characters).
        account: String,
    },
    /// Take your account, with its money and its stake, or objects of yours, into another lane. They
    /// are there with the next checkpoint.
    Switch(SwitchArgs),
}

/// Arguments of `aevor lane switch`.
#[derive(Debug, clap::Args)]
pub struct SwitchArgs {
    /// The number of the lane, as `aevor lane list` shows it.
    #[arg(long)]
    pub to: u32,
    /// An object of yours that goes along (64 hex characters). Can be given several times.
    #[arg(long = "object")]
    pub objects: Vec<String>,
    /// Only the objects go; your account stays where it is.
    #[arg(long, requires = "objects")]
    pub only_objects: bool,
    /// Your key file.
    #[arg(long)]
    pub key_file: Option<std::path::PathBuf>,
}

#[derive(Serialize)]
struct LaneLine {
    number: u32,
    platform: &'static str,
}

#[derive(Serialize)]
struct AccountLane {
    lane: String,
    next_version: u64,
}

fn build_switch(terms: &Terms, wallet: &aevor_wallet::Wallet, to: LaneId, account: bool, things: &[ObjectId]) -> Transaction {
    let mut tx = Transaction::new_simple(wallet.public_key(), Nonce::INITIAL, &[], things, LaneSwitch { to, account }.to_payload());
    tx.tx_type = TransactionType::SwitchLane;
    terms.put_into(&mut tx);
    tx
}

impl LaneCommand {
    /// Carry it out.
    ///
    /// # Errors
    /// Bad arguments, an unreadable key, an unreachable node, or a node that does not take the switch up.
    pub fn run(&self, ctx: &CliContext, output: &OutputWriter) -> CliResult<()> {
        let mut node = ctx.network.connect()?;
        let approved = |node| ctx.network.ask(node, Reader::lanes);
        match self {
            Self::List => {
                let lanes: Lanes = approved(&node)?;
                let lines: Vec<LaneLine> = lanes.approved().map(|(lane, platform)| LaneLine { number: lane.0, platform: platform.name() }).collect();
                output.print(&lines);
                Ok(())
            }
            Self::Of { account } => {
                let now = ctx.network.account_now(&node, Address(crate::parse_hex32("account", account)?))?;
                output.print(&AccountLane { lane: now.lane.to_string(), next_version: now.version });
                Ok(())
            }
            Self::Switch(args) => {
                let to = LaneId(args.to);
                if !approved(&node)?.is_approved(to) {
                    return Err(CliError::InvalidArgument { arg: "to".into(), reason: format!("{to} is not approved; see `aevor lane list`") });
                }
                let thing = |id: &String| Ok(ObjectId(Hash256(crate::parse_hex32("object", id)?)));
                let things = args.objects.iter().map(thing).collect::<CliResult<Vec<_>>>()?;
                let wallet = crate::validator::load_wallet(args.key_file.as_ref())?;
                let terms = ctx.terms(&node, wallet.address())?;
                if !args.only_objects && terms.now.lane == to {
                    return Err(CliError::InvalidArgument { arg: "to".into(), reason: format!("your account lies in {to} already") });
                }
                let mut tx = build_switch(&terms, &wallet, to, !args.only_objects, &things);
                ctx.network.name_versions(&node, wallet.address(), &mut tx)?;
                crate::contract::submit_signed(&mut node, output, &aevor_crypto::agility::sign_without_program(tx, &wallet), &[])
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `29` §1.4, §1.7b: its owner signs into which lane it goes, and what goes along.
    #[test]
    fn a_switch_names_the_lane_and_what_goes_along() {
        let wallet = aevor_wallet::Wallet::from_seed([7; 32]);
        let things = [ObjectId(Hash256([1; 32])), ObjectId(Hash256([2; 32]))];
        let tx = aevor_crypto::agility::sign_without_program(build_switch(&Terms::for_test(9), &wallet, LaneId(3), false, &things), &wallet);
        assert!(aevor_crypto::agility::verify_transaction(&tx));
        assert_eq!((tx.transaction.tx_type, tx.transaction.nonce), (TransactionType::SwitchLane, Nonce(9)));
        assert_eq!(LaneSwitch::from_payload(&tx.transaction.payload), Some(LaneSwitch { to: LaneId(3), account: false }));
        assert_eq!(tx.transaction.declared_write_set(), things);
    }
}
