//! CLI context: shared state across commands.
use crate::{CliError, CliResult};
use aevor_client::exec::NodeConnection;
use aevor_client::trust::{Reader, Reading, SharedReader, Trust};

#[derive(Clone)]
pub struct NetworkContext {
    pub network: String,
    pub endpoint: String,
    /// Fingerprint of the node's certificate. With it, connections are encrypted.
    pub node_fingerprint: Option<[u8; 32]>,
    /// Whether the node's answers are checked against what the validators signed.
    pub reading: Reading,
    /// Where to keep what is known about each network. `None`: nowhere.
    pub known: Option<std::path::PathBuf>,
}
impl NetworkContext {
    /// Create a new network context.
    ///
    /// # Errors
    /// Currently always succeeds; the `Result` type allows future validation
    /// of the network name and endpoint URL format.
    pub fn new(network: &str, endpoint: &str) -> CliResult<Self> {
        Ok(Self { network: network.to_string(), endpoint: endpoint.to_string(), node_fingerprint: None, reading: Reading::default(), known: None })
    }

    /// The file that says what is known about this network.
    fn known_file(&self) -> Option<std::path::PathBuf> {
        let name: String = self.network.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
        Some(self.known.as_ref()?.join(format!("{name}.trust")))
    }

    /// Put a question to `node` and check its answer, going on from what is known of
    /// the network since last time.
    ///
    /// # Errors
    /// The node cannot be reached, or its answer does not hold.
    pub fn ask<C: NodeConnection, R>(
        &self,
        node: &C,
        question: impl FnOnce(&mut Reader, &C) -> aevor_client::ClientResult<R>,
    ) -> CliResult<R> {
        let file = self.known_file().filter(|_| self.reading != Reading::Fast);
        let unusable = |file: &std::path::Path, reason: String| CliError::IoError(format!("'{}': {reason}", file.display()));
        let before = match &file {
            Some(file) if file.exists() => {
                let bytes = std::fs::read(file).map_err(|e| unusable(file, e.to_string()))?;
                Some(bincode::deserialize::<Trust>(&bytes).map_err(|_| unusable(file, "cannot be read".into()))?)
            }
            _ => None,
        };
        let wanted = match self.reading {
            Reading::Checked { network } => network,
            Reading::Fast => None,
        };
        let going_on = before.clone().filter(|known| wanted.is_none_or(|wanted| wanted == known.network));
        let new = going_on.is_none();
        let reader = going_on.map_or_else(|| SharedReader::new(self.reading), SharedReader::knowing);
        let answer = reader.ask(node, question).map_err(|e| {
            let hint = match (&file, new) {
                (Some(file), false) if matches!(e, aevor_client::ClientError::VerificationFailed { .. }) => {
                    format!("; if this network was started afresh, delete '{}'", file.display())
                }
                _ => String::new(),
            };
            CliError::ConnectionFailed { reason: format!("{e}{hint}") }
        })?;
        if let (Some(file), Some(trust)) = (file, reader.trust()) {
            if new && wanted.is_none() {
                eprintln!(
                    "First contact with '{}': network {}. Compare it with the published one; from now on answers are checked against it.",
                    self.network,
                    hex::encode(trust.network.0)
                );
            }
            let bytes = bincode::serialize(&trust).unwrap_or_default();
            if before.and_then(|before| bincode::serialize(&before).ok()).as_ref() != Some(&bytes) {
                let folder = file.parent().map_or(Ok(()), std::fs::create_dir_all);
                let temporary = file.with_extension(format!("{}", std::process::id()));
                folder
                    .and_then(|()| std::fs::write(&temporary, bytes))
                    .and_then(|()| std::fs::rename(&temporary, &file))
                    .map_err(|e| unusable(&file, e.to_string()))?;
            }
        }
        Ok(answer)
    }

    /// A connection to the node.
    ///
    /// # Errors
    /// The address is not usable, or is `https://` and no fingerprint is given.
    pub fn connect(&self) -> CliResult<aevor_client::transport::TcpNodeConnection> {
        aevor_client::transport::TcpNodeConnection::to_endpoint(&self.endpoint, self.node_fingerprint).map_err(|e| {
            crate::CliError::InvalidArgument { arg: "--endpoint".to_string(), reason: format!("{e} (see --node-fingerprint)") }
        })
    }
}

pub struct AuthContext { pub api_key: Option<String> }

pub struct CliContext {
    pub network: NetworkContext,
    pub config_path: std::path::PathBuf,
    pub no_confirm: bool,
}
impl CliContext {
    /// Create a new CLI context.
    ///
    /// # Errors
    /// Currently always succeeds; the `Result` type allows future validation
    /// of the config path and network settings.
    pub fn new(network: NetworkContext, config_path: std::path::PathBuf, no_confirm: bool) -> CliResult<Self> {
        Ok(Self { network, config_path, no_confirm })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn network_context_stores_network_and_endpoint() {
        let nc = NetworkContext::new("testnet", "https://rpc.testnet.aevor.io").unwrap();
        assert_eq!(nc.network, "testnet");
        assert_eq!(nc.endpoint, "https://rpc.testnet.aevor.io");
    }

    #[test]
    fn cli_context_no_confirm_flag() {
        let nc = NetworkContext::new("devnet", "http://localhost:8080").unwrap();
        let ctx = CliContext::new(nc, PathBuf::from("/tmp/.aevor"), true).unwrap();
        assert!(ctx.no_confirm);
    }

    #[test]
    fn auth_context_optional_api_key() {
        let auth = AuthContext { api_key: Some("sk-test-abc".into()) };
        assert!(auth.api_key.is_some());
        let no_key = AuthContext { api_key: None };
        assert!(no_key.api_key.is_none());
    }
}
