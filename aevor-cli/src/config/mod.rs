//! The CLI's own settings file (`~/.aevor/cli.toml`, or `--config`).
use clap::Subcommand;
use serde::{Deserialize, Serialize};

use crate::{context::CliContext, output::OutputWriter, CliError, CliResult};

/// Defaults read from the settings file. Command-line flags override them.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CliSettings {
    /// Node command port, such as `127.0.0.1:26658`.
    pub endpoint: Option<String>,
    /// `mainnet`, `testnet`, `devnet`, `enterprise` or a chain number.
    pub network: Option<String>,
}

impl CliSettings {
    /// Read the file; a missing file is all defaults.
    ///
    /// # Errors
    /// An unreadable file, or one with unknown keys or invalid values.
    pub fn load(path: &std::path::Path) -> CliResult<Self> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(CliError::IoError(format!("reading '{}': {e}", path.display()))),
        };
        let settings: Self = toml::from_str(&text).map_err(|e| CliError::InvalidArgument {
            arg: "config".to_string(),
            reason: format!("'{}': {e}", path.display()),
        })?;
        settings.check()?;
        Ok(settings)
    }

    fn check(&self) -> CliResult<()> {
        let invalid = |arg: &str, reason: String| Err(CliError::InvalidArgument { arg: arg.to_string(), reason });
        if let Some(network) = &self.network {
            if aevor_core::primitives::ChainId::for_network(network).is_none() {
                return invalid("network", format!("unknown network '{network}'"));
            }
        }
        if let Some(endpoint) = &self.endpoint {
            // `https://` is fine here: the fingerprint comes with each command.
            let usable = aevor_client::transport::host_of(endpoint, true).is_ok_and(|h| h.parse::<std::net::SocketAddr>().is_ok());
            if !usable {
                return invalid("endpoint", format!("'{endpoint}' is not an IP address with a port"));
            }
        }
        Ok(())
    }

    fn save(&self, path: &std::path::Path) -> CliResult<()> {
        let fail = |e: std::io::Error| CliError::IoError(format!("writing '{}': {e}", path.display()));
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(fail)?;
        }
        let text = toml::to_string(self).map_err(|e| CliError::IoError(e.to_string()))?;
        std::fs::write(path, text).map_err(fail)
    }
}

#[derive(Debug, Subcommand)]
pub enum CliConfig {
    /// The settings in effect.
    Show,
    /// Check the settings file.
    Validate,
    /// Set `endpoint` or `network` in the settings file.
    Set { key: String, value: String },
    /// Write the settings in effect to another file.
    Export { output: std::path::PathBuf },
}

#[derive(Serialize)]
struct Shown {
    file: String,
    endpoint: String,
    network: String,
}

impl CliConfig {
    /// Execute this configuration command.
    ///
    /// # Errors
    /// An unreadable or invalid settings file, an unknown key or value, or a
    /// failed write.
    pub fn run(&self, ctx: &CliContext, output: &OutputWriter) -> CliResult<()> {
        let effective = || CliSettings {
            endpoint: Some(ctx.network.endpoint.clone()),
            network: Some(ctx.network.network.clone()),
        };
        match self {
            Self::Show => {}
            Self::Validate => {
                CliSettings::load(&ctx.config_path)?;
            }
            Self::Set { key, value } => {
                let mut settings = CliSettings::load(&ctx.config_path)?;
                match key.as_str() {
                    "endpoint" => settings.endpoint = Some(value.clone()),
                    "network" => settings.network = Some(value.clone()),
                    other => {
                        return Err(CliError::InvalidArgument {
                            arg: "key".to_string(),
                            reason: format!("'{other}' is not 'endpoint' or 'network'"),
                        })
                    }
                }
                settings.check()?;
                settings.save(&ctx.config_path)?;
            }
            Self::Export { output: path } => effective().save(path)?,
        }
        let stored = CliSettings::load(&ctx.config_path)?;
        output.print(&Shown {
            file: ctx.config_path.display().to_string(),
            endpoint: stored.endpoint.unwrap_or_else(|| ctx.network.endpoint.clone()),
            network: stored.network.unwrap_or_else(|| ctx.network.network.clone()),
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_round_trip_and_reject_bad_values() {
        let path = std::env::temp_dir().join(format!("aevor-cli-settings-{}.toml", std::process::id()));
        let _ = std::fs::remove_file(&path);
        assert_eq!(CliSettings::load(&path).unwrap(), CliSettings::default());
        let settings = CliSettings { endpoint: Some("127.0.0.1:1".into()), network: Some("devnet".into()) };
        settings.save(&path).unwrap();
        assert_eq!(CliSettings::load(&path).unwrap(), settings);
        for bad in ["network = \"moon\"", "endpoint = \"nowhere\"", "speed = 1"] {
            std::fs::write(&path, bad).unwrap();
            assert!(CliSettings::load(&path).is_err(), "{bad}");
        }
        std::fs::remove_file(&path).unwrap();
    }
}
