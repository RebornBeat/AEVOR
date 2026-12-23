//! Network management commands.
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use crate::{CliResult, context::CliContext, output::OutputWriter};

#[derive(Debug, Args)]
pub struct SubnetCreateArgs { #[arg(long)] pub name: String, #[arg(long)] pub permissioned: bool }
#[derive(Debug, Args)]
pub struct BridgeArgs { #[arg(long)] pub target: String }
#[derive(Debug, Args)]
pub struct PeerArgs { #[arg(long)] pub address: Option<String> }
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NetworkAdminConfig { pub max_peers: usize, pub bootstrap: Vec<String> }

#[derive(Debug, Subcommand)]
pub enum NetworkCommand { 
    #[command(hide = true)]
    SubnetCreate(SubnetCreateArgs),
    #[command(hide = true)]
    Bridge(BridgeArgs),
    #[command(hide = true)]
    Peers(PeerArgs),
    /// The node's chain, height and ledger.
    Status,
}
impl NetworkCommand {
    /// Execute this network command.
    ///
    /// # Errors
    /// Returns an error if the underlying network operation fails.
    pub fn run(&self, ctx: &CliContext, output: &OutputWriter) -> CliResult<()> {
        match self {
            Self::Status => crate::status::StatusCommand::Network.run(ctx, output),
            Self::SubnetCreate(_) | Self::Bridge(_) | Self::Peers(_) => Err(crate::CliError::NotImplemented {
                command: "network subnet-create/bridge/peers".to_string(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_admin_config_stores_max_peers() {
        let cfg = NetworkAdminConfig { max_peers: 100, bootstrap: vec!["seed1.aevor.io:4001".into()] };
        assert_eq!(cfg.max_peers, 100);
        assert_eq!(cfg.bootstrap.len(), 1);
    }
}
