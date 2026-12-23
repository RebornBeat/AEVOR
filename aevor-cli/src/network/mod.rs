//! Network commands.
use clap::Subcommand;

use crate::{context::CliContext, output::OutputWriter, CliResult};

#[derive(Debug, Subcommand)]
pub enum NetworkCommand {
    /// The node's chain, height and ledger.
    Status,
}

impl NetworkCommand {
    /// Execute this network command.
    ///
    /// # Errors
    /// The node cannot be reached.
    pub fn run(&self, ctx: &CliContext, output: &OutputWriter) -> CliResult<()> {
        match self {
            Self::Status => crate::status::StatusCommand::Network.run(ctx, output),
        }
    }
}
