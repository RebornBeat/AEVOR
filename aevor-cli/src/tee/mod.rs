//! TEE commands.
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use aevor_client::exec::NodeConnection;
use aevor_crypto::agility::Signer;
use crate::{CliError, CliResult, context::CliContext, output::OutputWriter};

#[derive(Debug, Args)]
pub struct DetectArgs;
#[derive(Debug, Args)]
pub struct AttestArgs { #[arg(long)] pub platform: Option<String> }
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TeeStatusDisplay { pub platform: String, pub available: bool, pub is_production: bool }

/// The TEEs of this machine, and what its processor does in hardware.
#[derive(Clone, Debug, Serialize)]
struct TeeHardwareReport {
    /// The TEE a node here would use.
    uses: String,
    platforms: Vec<String>,
    aes_in_hardware: bool,
    sha256_in_hardware: bool,
    /// What this version of the program reports with the software TEE; a network lists it as
    /// `simulation:<this>`.
    release_measurement: String,
}

#[derive(Debug, Args)]
pub struct RegisterArgs {
    /// Service type: compute, storage, edge-delivery, analytics,
    /// deployment, or multi-party-computation.
    #[arg(long)]
    pub service_type: String,
    /// Hardware platform: intel-sgx, amd-sev, arm-trustzone,
    /// riscv-keystone, or aws-nitro.
    #[arg(long)]
    pub platform: String,
    #[arg(long)]
    pub max_memory_bytes: usize,
    #[arg(long)]
    pub max_concurrent: usize,
    #[arg(long)]
    pub price_per_request_nano: u64,
    /// The registering identity's key-file path.
    #[arg(long)]
    pub key_file: Option<std::path::PathBuf>,
}

#[derive(Debug, Args)]
pub struct AllocateArgs {
    /// Service type: compute, storage, edge-delivery, analytics,
    /// deployment, or multi-party-computation.
    #[arg(long)]
    pub service_type: String,
    #[arg(long)]
    pub min_memory_bytes: usize,
    #[arg(long)]
    pub max_price_nano: u64,
    /// The requesting identity's key-file path — identifies who the
    /// allocation is for.
    #[arg(long)]
    pub key_file: Option<std::path::PathBuf>,
}

/// Parse a service-type string into the real enum — shared by both
/// `Register` and `Allocate`.
fn parse_service_type(s: &str) -> CliResult<aevor_core::tee::TeeServiceType> {
    match s {
        "compute" => Ok(aevor_core::tee::TeeServiceType::Compute),
        "storage" => Ok(aevor_core::tee::TeeServiceType::Storage),
        "edge-delivery" => Ok(aevor_core::tee::TeeServiceType::EdgeDelivery),
        "analytics" => Ok(aevor_core::tee::TeeServiceType::Analytics),
        "deployment" => Ok(aevor_core::tee::TeeServiceType::Deployment),
        "multi-party-computation" => Ok(aevor_core::tee::TeeServiceType::MultiPartyComputation),
        other => Err(CliError::InvalidArgument {
            arg: "service-type".to_string(),
            reason: format!("'{other}' is not a recognized service type (compute, storage, edge-delivery, analytics, deployment, multi-party-computation)"),
        }),
    }
}

/// Parse a platform string into the real enum — used by `Register` only
/// (`Allocate` doesn't declare a platform; the allocator matches on
/// service type, memory, and price, not platform preference).
fn parse_platform(s: &str) -> CliResult<aevor_core::tee::TeePlatform> {
    match s {
        "intel-sgx" => Ok(aevor_core::tee::TeePlatform::IntelSgx),
        "amd-sev" => Ok(aevor_core::tee::TeePlatform::AmdSev),
        "arm-trustzone" => Ok(aevor_core::tee::TeePlatform::ArmTrustZone),
        "riscv-keystone" => Ok(aevor_core::tee::TeePlatform::RiscvKeystone),
        "aws-nitro" => Ok(aevor_core::tee::TeePlatform::AwsNitro),
        other => Err(CliError::InvalidArgument {
            arg: "platform".to_string(),
            reason: format!("'{other}' is not a recognized platform (intel-sgx, amd-sev, arm-trustzone, riscv-keystone, aws-nitro)"),
        }),
    }
}

#[derive(serde::Serialize)]
struct RegisterReport {
    registered: bool,
    provider_address_hex: String,
}

#[derive(Debug, Subcommand)]
pub enum TeeCommand {
    Detect(DetectArgs),
    Attest(AttestArgs),
    Status,
    /// Register a real, signature-verified TEE service provider
    /// capability (`z12`, §17.200).
    Register(RegisterArgs),
    /// Request allocation of a TEE service instance from a registered
    /// provider (`z12`, §17.200).
    Allocate(AllocateArgs),
}
impl TeeCommand {
    /// Execute this TEE command.
    ///
    /// # Errors
    /// Returns an error if the underlying TEE operation fails.
    pub fn run(&self, ctx: &CliContext, output: &OutputWriter) -> CliResult<()> {
        match self {
            Self::Register(args) => {
                let service_type = parse_service_type(&args.service_type)?;
                let platform = parse_platform(&args.platform)?;
                let wallet = crate::validator::load_wallet(args.key_file.as_ref())?;
                let nonce = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
                let register = aevor_client::transport::SignedTeeProviderRequest::sign(
                    &wallet,
                    service_type,
                    platform,
                    args.max_memory_bytes,
                    args.max_concurrent,
                    args.price_per_request_nano,
                    nonce,
                );
                let provider_address = aevor_crypto::agility::derive_address(&wallet.public_key_multi());
                let mut conn = ctx.network.connect()?;
                let registered = conn.register_tee_provider(&register).map_err(|e| CliError::ConnectionFailed { reason: e.to_string() })?;
                output.print(&RegisterReport { registered, provider_address_hex: hex::encode(provider_address.0) });
                Ok(())
            }
            Self::Allocate(args) => {
                let service_type = parse_service_type(&args.service_type)?;
                let mut conn = ctx.network.connect()?;
                let request = aevor_tee::service::TeeServiceRequest {
                    service_type,
                    strategy: aevor_tee::service::AllocationStrategy::BestAvailable,
                    min_memory_bytes: args.min_memory_bytes,
                    required_security_level: aevor_core::consensus::SecurityLevel::Basic,
                    max_price_nano: args.max_price_nano,
                    requestor: aevor_crypto::agility::derive_address(&crate::validator::load_wallet(args.key_file.as_ref())?.public_key_multi()),
                };
                let response = conn.allocate_tee_service(&request).map_err(|e| CliError::ConnectionFailed { reason: e.to_string() })?;
                output.print(&response);
                Ok(())
            }
            Self::Detect(_) | Self::Status => {
                // What the machine running this command says about itself.
                let platforms = aevor_tee::evidence::detect_platforms();
                let crypto = aevor_tee::evidence::detect_crypto_hardware();
                output.print(&TeeHardwareReport {
                    uses: platforms.first().map_or("none (the software TEE)", |p| p.name()).to_string(),
                    platforms: platforms.iter().map(|p| p.name().to_string()).collect(),
                    aes_in_hardware: crypto.aes,
                    sha256_in_hardware: crypto.sha256,
                    release_measurement: hex::encode(aevor_client::lane::software_measurement()),
                });
                Ok(())
            }
            Self::Attest(_) => {
                // Real evidence from this machine's hardware, or a clear no.
                let evidence = aevor_tee::evidence::produce(b"aevor-cli-attest")
                    .map_err(|e| CliError::IoError(format!("the TEE could not produce evidence: {e}")))?;
                output.print(&TeeStatusDisplay {
                    platform: evidence
                        .as_ref()
                        .map_or_else(|| "none: this machine has no TEE to attest with".to_string(), |e| format!("{:?}", e.platform())),
                    available: evidence.is_some(),
                    is_production: evidence.is_some(),
                });
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tee_status_display_fields() {
        let s = TeeStatusDisplay { platform: "IntelSgx".into(), available: true, is_production: true };
        assert!(s.available);
        assert_eq!(s.platform, "IntelSgx");
    }

    #[test]
    fn parse_service_type_accepts_every_real_variant() {
        assert_eq!(parse_service_type("compute").unwrap(), aevor_core::tee::TeeServiceType::Compute);
        assert_eq!(parse_service_type("storage").unwrap(), aevor_core::tee::TeeServiceType::Storage);
        assert_eq!(parse_service_type("edge-delivery").unwrap(), aevor_core::tee::TeeServiceType::EdgeDelivery);
        assert_eq!(parse_service_type("analytics").unwrap(), aevor_core::tee::TeeServiceType::Analytics);
        assert_eq!(parse_service_type("deployment").unwrap(), aevor_core::tee::TeeServiceType::Deployment);
        assert_eq!(parse_service_type("multi-party-computation").unwrap(), aevor_core::tee::TeeServiceType::MultiPartyComputation);
    }

    #[test]
    fn parse_service_type_rejects_unknown_values() {
        assert!(parse_service_type("not-a-real-type").is_err());
    }

    #[test]
    fn parse_platform_accepts_every_real_variant() {
        assert_eq!(parse_platform("intel-sgx").unwrap(), aevor_core::tee::TeePlatform::IntelSgx);
        assert_eq!(parse_platform("amd-sev").unwrap(), aevor_core::tee::TeePlatform::AmdSev);
        assert_eq!(parse_platform("arm-trustzone").unwrap(), aevor_core::tee::TeePlatform::ArmTrustZone);
        assert_eq!(parse_platform("riscv-keystone").unwrap(), aevor_core::tee::TeePlatform::RiscvKeystone);
        assert_eq!(parse_platform("aws-nitro").unwrap(), aevor_core::tee::TeePlatform::AwsNitro);
    }

    #[test]
    fn parse_platform_rejects_unknown_values() {
        assert!(parse_platform("not-a-real-platform").is_err());
    }

    #[test]
    fn register_rejects_an_unknown_service_type_before_ever_connecting() {
        let args = RegisterArgs {
            service_type: "not-real".to_string(),
            platform: "intel-sgx".to_string(),
            max_memory_bytes: 1024,
            max_concurrent: 1,
            price_per_request_nano: 1,
            key_file: None,
        };
        let cmd = TeeCommand::Register(args);
        let ctx = CliContext {
            network: crate::context::NetworkContext::new("devnet", "127.0.0.1:1").unwrap(),
            config_path: std::path::PathBuf::from("/tmp/aevor-cli-tee-test-config.toml"),
            no_confirm: true,
        };
        let output = OutputWriter::new(crate::output::OutputFormat::Human, true);
        let result = cmd.run(&ctx, &output);
        assert!(matches!(result, Err(CliError::InvalidArgument { .. })), "an unrecognized service type must be rejected locally, before any connection attempt: {result:?}");
    }
}
