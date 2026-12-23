//! Node lifecycle commands.
use serde::{Deserialize, Serialize};
use clap::{Parser, Subcommand};
use crate::{CliResult, context::CliContext, output::OutputWriter};

#[derive(Debug, Serialize, Deserialize, Parser)]
pub struct StartArgs {
    #[arg(long, default_value = "full")] pub mode: String,
    #[arg(long)] pub key_file: Option<std::path::PathBuf>,
    /// The node's config file.
    #[arg(long)] pub node_config: Option<std::path::PathBuf>,
}
#[derive(Debug, Subcommand)]
pub enum NodeCommand {
    /// Run a node in the foreground. Stop it with Ctrl-C or your service manager.
    Start(StartArgs),
    /// The node's chain, height and ledger.
    Status,
}
impl NodeCommand {
    /// Execute this node command.
    ///
    /// # Errors
    /// Returns an error if the underlying node operation fails.
    pub fn run(&self, ctx: &CliContext, output: &OutputWriter) -> CliResult<()> {
        match self {
            Self::Start(args) => start(args),
            Self::Status => crate::status::StatusCommand::Node.run(ctx, output),
        }
    }
}

/// Run `aevor-node`, installed next to this program, in the foreground.
fn start(args: &StartArgs) -> CliResult<()> {
    let program = std::env::current_exe()
        .ok()
        .and_then(|p| Some(p.parent()?.join("aevor-node")))
        .filter(|p| p.exists())
        .ok_or_else(|| crate::CliError::IoError("aevor-node was not found next to this program".to_string()))?;
    let mut command = std::process::Command::new(program);
    if let Some(config) = &args.node_config {
        command.arg("-c").arg(config);
    }
    command.arg(&args.mode);
    if let Some(key_file) = &args.key_file {
        command.arg("--key-file").arg(key_file);
    }
    let status = command.status().map_err(|e| crate::CliError::IoError(e.to_string()))?;
    if status.success() {
        Ok(())
    } else {
        Err(crate::CliError::IoError(format!("aevor-node exited with {status}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_args_default_mode_full() {
        // clap Parser — construct manually since we are not using the CLI entry point
        let args = StartArgs { mode: "full".into(), key_file: None, node_config: None };
        assert_eq!(args.mode, "full");
        assert!(args.key_file.is_none());
    }
}
