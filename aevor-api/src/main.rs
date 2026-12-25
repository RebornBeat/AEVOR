//! # AEVOR API Server: Standalone Entry Point
//!
//! Launches a standalone AEVOR API server that exposes REST, gRPC, WebSocket,
//! and GraphQL interfaces to the infrastructure. Can be deployed as a dedicated
//! API layer separate from the core node process.

use std::net::SocketAddr;
use std::process;

use clap::Parser;
use tracing::{error, info, warn};
use tracing_subscriber::{fmt, prelude::*, EnvFilter};

use aevor_client::trust::Reading;
use aevor_api::{
    grpc::{GrpcConfig, GrpcServer},
    middleware::MiddlewareStack,
    network_routing::MultiNetworkApi,
    rate_limiting::{FairRateLimiter, RateLimitPolicy},
    rest::{RestConfig, RestServer},
    versioning::ApiVersion,
    websocket::{WsConfig, WsServer},
    ApiResult,
};

// ============================================================
// CLI ARGUMENTS
// ============================================================

/// AEVOR API Server — Infrastructure Primitive Access
///
/// Exposes AEVOR infrastructure capabilities through REST, gRPC, WebSocket,
/// and GraphQL interfaces for external ecosystem development.
#[derive(Debug, Parser)]
#[command(
    name = "aevor-api",
    version,
    about = "AEVOR API Server — Infrastructure Primitive Access"
)]
struct Cli {
    /// REST API listen address.
    #[arg(long, default_value = "0.0.0.0:8731")]
    rest_listen: SocketAddr,

    /// gRPC API listen address.
    #[arg(long, default_value = "0.0.0.0:8730")]
    grpc_listen: SocketAddr,

    /// WebSocket API listen address.
    #[arg(long, default_value = "0.0.0.0:8733")]
    ws_listen: SocketAddr,

    /// GraphQL API listen address.
    #[arg(long, default_value = "0.0.0.0:8734")]
    graphql_listen: SocketAddr,

    /// AEVOR node backend endpoint (gRPC) for proxying requests.
    #[arg(short, long, default_value = "http://127.0.0.1:26658")]
    backend: String,

    /// Real, opt-in TLS for the connection to the node above — 64 hex
    /// characters (32 bytes), the node's certificate fingerprint as printed
    /// by `aevor-node` at startup when it's run with `--tls`. Unset means a
    /// plaintext connection, correct for a node not run with `--tls`.
    /// Distinct from `--tls-cert`/`--tls-key` below, which configure (not
    /// yet implemented) HTTPS termination on this server's own listening
    /// socket, not the backend connection.
    #[arg(long, value_name = "HEX")]
    node_tls_fingerprint: Option<String>,

    /// The network's published fingerprint (64 hex characters; `aevor status node`
    /// shows it). Without it, the node is believed once, at the first request, about
    /// which network it is on.
    #[arg(long, value_name = "HEX", conflicts_with = "trust_node")]
    network_fingerprint: Option<String>,

    /// Take the node's answers as they are instead of checking each against what
    /// the validators have signed. Faster; right for a node of one's own.
    #[arg(long)]
    trust_node: bool,

    /// Network to serve (mainnet, testnet, devnet, or subnet ID).
    #[arg(short, long, default_value = "mainnet")]
    network: String,

    /// Serve the REST API. Switch it off with `--enable-rest=false`.
    #[arg(long, default_value_t = true, num_args = 0..=1, require_equals = true, default_missing_value = "true", action = clap::ArgAction::Set)]
    enable_rest: bool,

    /// Serve the gRPC API. Switch it off with `--enable-grpc=false`.
    #[arg(long, default_value_t = true, num_args = 0..=1, require_equals = true, default_missing_value = "true", action = clap::ArgAction::Set)]
    enable_grpc: bool,

    /// Serve the WebSocket API. Switch it off with `--enable-ws=false`.
    #[arg(long, default_value_t = true, num_args = 0..=1, require_equals = true, default_missing_value = "true", action = clap::ArgAction::Set)]
    enable_ws: bool,

    /// Enable GraphQL API server.
    #[arg(long, default_value_t = false)]
    enable_graphql: bool,

    /// File of accepted API keys, one per line: `<scopes> <hash>`, where scopes
    /// are `read`, `write` or both. Make a line with --new-api-key.
    #[arg(long, value_name = "FILE")]
    api_keys: Option<std::path::PathBuf>,

    /// Refuse requests without an API key.
    #[arg(long, requires = "api_keys")]
    require_api_key: bool,

    /// Print a new random API key and its line for the key file, then exit.
    #[arg(long)]
    new_api_key: bool,

    /// Rate limit for unauthenticated requests (per minute).
    #[arg(long, default_value_t = aevor_api::DEFAULT_UNAUTHENTICATED_RATE_LIMIT)]
    rate_limit_unauth: u64,

    /// Rate limit for authenticated requests (per minute).
    #[arg(long, default_value_t = aevor_api::DEFAULT_AUTHENTICATED_RATE_LIMIT)]
    rate_limit_auth: u64,

    /// Enable CORS for cross-origin requests (required for browser-based apps).
    #[arg(long)]
    enable_cors: bool,

    /// Allowed CORS origins (comma-separated, empty = deny all, '*' = allow all).
    #[arg(long, value_delimiter = ',')]
    cors_origins: Vec<String>,

    /// TLS certificate file path for HTTPS/gRPCS.
    #[arg(long, value_name = "FILE")]
    tls_cert: Option<std::path::PathBuf>,

    /// TLS private key file path.
    #[arg(long, value_name = "FILE")]
    tls_key: Option<std::path::PathBuf>,

    /// Log level.
    #[arg(long, default_value = "info")]
    log_level: String,

    /// Enable structured JSON logging.
    #[arg(long)]
    json_logs: bool,

    /// API version to serve (v1).
    #[arg(long, default_value = "v1", value_name = "VERSION")]
    api_version: String,
}

// ============================================================
// ENTRY POINT
// ============================================================

fn main() {
    // rustls requires an explicit default crypto provider once more than one
    // is linked into the process — axum-server's dependency tree pulls in
    // both `ring` and `aws-lc-rs`, so without this, the real TLS server-side
    // termination path (RestServer::serve/GrpcServer::serve with tls_cert/
    // tls_key set) would panic the first time an operator actually used it.
    // `ring` matches the provider every other TLS path in this workspace
    // already uses (aevor_client::tls, node::tls). Ignored if already
    // installed — harmless, and matters for tests that install it too.
    let _ = rustls::crypto::ring::default_provider().install_default();

    let cli = Cli::parse();

    if cli.new_api_key {
        match aevor_api::auth::new_key() {
            Ok((key, hash)) => {
                println!("key for the client (shown only now): {key}");
                println!("line for the key file:               read,write {hash}");
            }
            Err(e) => {
                eprintln!("could not make a key: {e}");
                std::process::exit(1);
            }
        }
        return;
    }

    if let Err(e) = init_logging(&cli.log_level, cli.json_logs) {
        eprintln!("Failed to initialize logging: {e}");
        process::exit(1);
    }

    print_banner(&cli);

    let exit_code = match run_api_server(cli) {
        Ok(()) => {
            info!("AEVOR API server stopped cleanly");
            0
        }
        Err(e) => {
            error!("AEVOR API server error: {e}");
            1
        }
    };

    process::exit(exit_code);
}

// ============================================================
// SERVER RUNNER
// ============================================================

fn run_api_server(cli: Cli) -> ApiResult<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("aevor-api-worker")
        .build()
        .map_err(|e| aevor_api::ApiError::InternalError(
            format!("Failed to create async runtime: {e}")
        ))?;

    runtime.block_on(async_run_api_server(cli))
}

async fn async_run_api_server(cli: Cli) -> ApiResult<()> {
    // Determine API version from CLI argument.
    let _api_version = match cli.api_version.as_str() {
        "v1" | "V1" => ApiVersion::V1,
        other => {
            return Err(aevor_api::ApiError::InternalError(
                format!("unsupported API version: {other}; supported: v1")
            ));
        }
    };

    // Build shared rate limiter.
    let rate_limit_policy = RateLimitPolicy {
        unauthenticated_rpm: cli.rate_limit_unauth,
        authenticated_rpm: cli.rate_limit_auth,
    };
    let rate_limiter = FairRateLimiter::new(rate_limit_policy);

    // Build middleware stack shared across all servers.
    let mut middleware = MiddlewareStack::builder().with_required_key(cli.require_api_key);
    if let Some(path) = &cli.api_keys {
        let unusable = |e: String| aevor_api::ApiError::InternalError(format!("API key file '{}': {e}", path.display()));
        let text = std::fs::read_to_string(path).map_err(|e| unusable(e.to_string()))?;
        middleware = middleware.with_auth_registry(aevor_api::auth::ApiKeyRegistry::parse(&text).map_err(unusable)?);
    }
    let middleware = middleware
        .with_rate_limiter(rate_limiter)
        .with_cors(cli.enable_cors, cli.cors_origins.clone())
        .build();

    // Build multi-network router.
    let network_router = MultiNetworkApi::new(&cli.network, &cli.backend)?;

    // The node's real wire-protocol address — shared by REST (q1/q8) and gRPC
    // (q3), so both transports bridge to the identical node rather than each
    // parsing `cli.backend` independently.
    let backend_addr = resolve_backend(&cli.backend, cli.node_tls_fingerprint.is_some())?;

    // Real, opt-in TLS for the backend connection (`RestBridge::over_tls`) —
    // shared by REST and gRPC exactly as `backend_addr` is, since both go
    // through the same bridge. Fails loudly on a malformed value rather than
    // silently falling back to plaintext, which would be the wrong failure
    // mode for someone who explicitly passed this flag.
    let node_tls_fingerprint = parse_node_tls_fingerprint(cli.node_tls_fingerprint.as_deref())?;

    let network = parse_node_tls_fingerprint(cli.network_fingerprint.as_deref())?.map(aevor_core::primitives::Hash256);
    let reading = if cli.trust_node { Reading::Fast } else { Reading::Checked { network } };

    if cli.api_keys.is_some() && cli.tls_cert.is_none() {
        warn!("API keys are in use without --tls-cert: anyone on the network path can read them");
    }

    if !(cli.enable_rest || cli.enable_grpc || cli.enable_ws || cli.enable_graphql) {
        return Err(aevor_api::ApiError::InternalError("every API is switched off, so there is nothing to serve".into()));
    }
    let mut servers = tokio::task::JoinSet::new();

    // Start REST server.
    if cli.enable_rest {
        let rest_config = RestConfig {
            listen_addr: cli.rest_listen,
            tls_cert: cli.tls_cert.clone(),
            tls_key: cli.tls_key.clone(),
            node_tls_fingerprint,
            reading,
        };
        let rest_server = RestServer::new(rest_config, backend_addr, middleware.clone(), network_router.clone());
        servers.spawn(async move { ("REST", rest_server.serve().await) });
        info!(addr = %cli.rest_listen, "REST API server started");
    }

    // Start gRPC server.
    if cli.enable_grpc {
        let grpc_config = GrpcConfig {
            listen_addr: cli.grpc_listen,
            tls_cert: cli.tls_cert.clone(),
            tls_key: cli.tls_key.clone(),
            node_tls_fingerprint,
            reading,
        };
        let grpc_server = GrpcServer::new(grpc_config, backend_addr, network_router.clone()).gated(middleware.clone());
        servers.spawn(async move { ("gRPC", grpc_server.serve().await) });
        info!(addr = %cli.grpc_listen, "gRPC API server started");
    }

    // Start WebSocket server.
    if cli.enable_ws {
        let ws_config = WsConfig {
            listen_addr: cli.ws_listen,
            max_subscriptions_per_connection: aevor_api::MAX_WS_SUBSCRIPTIONS_PER_CONNECTION,
            tls_cert: cli.tls_cert.clone(),
            tls_key: cli.tls_key.clone(),
        };
        let ws_server = WsServer::new(ws_config, middleware.clone(), network_router.clone());
        let node = match node_tls_fingerprint {
            Some(pinned) => {
                let tls = aevor_client::tls::pinned_client_config(pinned).map_err(aevor_api::ApiError::InternalError)?;
                aevor_client::transport::TcpNodeConnection::connect_tls(backend_addr, tls)
            }
            None => aevor_client::transport::TcpNodeConnection::connect(backend_addr),
        };
        let bus = std::sync::Arc::downgrade(&ws_server.event_bus());
        std::thread::spawn(move || aevor_api::websocket::follow_node(&node, &bus, reading));
        servers.spawn(async move { ("WebSocket", ws_server.serve().await) });
        info!(addr = %cli.ws_listen, "WebSocket API server started");
    }

    if cli.enable_graphql {
        let graphql_config = RestConfig {
            listen_addr: cli.graphql_listen,
            tls_cert: cli.tls_cert.clone(),
            tls_key: cli.tls_key.clone(),
            node_tls_fingerprint,
            reading,
        };
        let server = RestServer::new(graphql_config, backend_addr, middleware.clone(), network_router.clone());
        servers.spawn(async move { ("GraphQL", server.serve_graphql().await) });
        info!(addr = %cli.graphql_listen, "GraphQL API server started");
    }

    info!("All enabled API servers started — ready to serve requests");
    log_api_info(&cli);

    // A server that stops by itself (a port already in use, say) ends the
    // program with an error, rather than leaving it up and serving nothing.
    tokio::select! {
        () = wait_for_shutdown() => info!("Shutdown signal received — stopping API servers"),
        Some(stopped) = servers.join_next() => {
            return Err(match stopped {
                Ok((name, Err(e))) => aevor_api::ApiError::InternalError(format!("{name} server: {e}")),
                Ok((name, Ok(()))) => aevor_api::ApiError::InternalError(format!("{name} server stopped")),
                Err(e) => aevor_api::ApiError::InternalError(format!("a server failed: {e}")),
            });
        }
    }
    servers.shutdown().await;

    Ok(())
}

// ============================================================
// SHUTDOWN
// ============================================================

/// Until Ctrl-C, or a service manager asks to stop.
async fn wait_for_shutdown() {
    use tokio::signal;

    #[cfg(unix)]
    let asked = async {
        match signal::unix::signal(signal::unix::SignalKind::terminate()) {
            Ok(mut asked) => drop(asked.recv().await),
            Err(error) => {
                error!(%error, "cannot listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let asked = std::future::pending::<()>();
    tokio::select! {
        _ = signal::ctrl_c() => info!("Received Ctrl+C"),
        () = asked => info!("Received SIGTERM"),
    }
}

// ============================================================
// LOGGING
// ============================================================

fn init_logging(level: &str, json: bool) -> Result<(), Box<dyn std::error::Error>> {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(level));

    if json {
        tracing_subscriber::registry()
            .with(filter)
            .with(fmt::layer().json())
            .init();
    } else {
        tracing_subscriber::registry()
            .with(filter)
            .with(fmt::layer())
            .init();
    }

    Ok(())
}

// ============================================================
// HELPERS
// ============================================================

/// Parse `--node-tls-fingerprint`'s raw hex string into the 32 bytes
/// [`RestConfig::node_tls_fingerprint`]/[`GrpcConfig::node_tls_fingerprint`]
/// need. A standalone function (rather than inline in [`async_run_api_server`])
/// specifically so this real validation is directly unit-testable without a
/// runtime or a live server — fails loudly (a real `Err`, naming exactly
/// what's wrong) on bad hex or the wrong byte count, never silently.
///
/// # Errors
/// Returns an error if `hex_str` is not valid hex, or is not exactly 32
/// bytes (64 hex characters) once decoded.
fn parse_node_tls_fingerprint(hex_str: Option<&str>) -> ApiResult<Option<[u8; 32]>> {
    let Some(hex_str) = hex_str else { return Ok(None) };
    let bytes = hex::decode(hex_str)
        .map_err(|e| aevor_api::ApiError::InternalError(format!("--node-tls-fingerprint must be valid hex: {e}")))?;
    let len = bytes.len();
    let array: [u8; 32] = bytes.try_into().map_err(|_| {
        aevor_api::ApiError::InternalError(format!(
            "--node-tls-fingerprint must be exactly 32 bytes (64 hex characters), got {len}"
        ))
    })?;
    Ok(Some(array))
}

/// The node's address, from `host:port` with or without `http://`.
///
/// # Errors
/// The address has no port, the host name is unknown, or it is `https://` and
/// no `--node-tls-fingerprint` is given.
fn resolve_backend(backend: &str, encrypted: bool) -> ApiResult<SocketAddr> {
    use std::net::ToSocketAddrs;
    let unusable = |why: String| aevor_api::ApiError::InternalError(format!("--backend '{backend}': {why}"));
    let host = aevor_client::transport::host_of(backend, encrypted).map_err(|e| unusable(e.to_string()))?;
    let found: Vec<SocketAddr> = host.to_socket_addrs().map_err(|e| unusable(e.to_string()))?.collect();
    // Nodes listen on IPv4 unless told otherwise.
    found.iter().find(|a| a.is_ipv4()).or(found.first()).copied().ok_or_else(|| unusable("no address found".into()))
}

fn print_banner(cli: &Cli) {
    info!("AEVOR API Server v{}", env!("CARGO_PKG_VERSION"));
    info!(
        network = %cli.network,
        backend = %cli.backend,
        "API server configuration"
    );
}

fn log_api_info(cli: &Cli) {
    if cli.enable_rest {
        info!("REST:       http://{}/", cli.rest_listen);
    }
    if cli.enable_grpc {
        info!("gRPC:       grpc://{}/", cli.grpc_listen);
    }
    if cli.enable_ws {
        info!("WebSocket:  ws://{}/ws", cli.ws_listen);
    }
    if cli.enable_graphql {
        info!("GraphQL:    http://{}/graphql", cli.graphql_listen);
    }
}

// ============================================================
// TESTS
// ============================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_backend_may_be_a_host_name_and_is_never_guessed() {
        let default = Cli::parse_from(["aevor-api"]).backend;
        assert_eq!(resolve_backend(&default, false).unwrap(), "127.0.0.1:26658".parse().unwrap(), "where a node listens");
        assert!(resolve_backend("http://127.0.0.1", false).is_err(), "no port");
        assert!(resolve_backend("https://127.0.0.1:1", false).is_err(), "would not be encrypted");
        assert!(resolve_backend("https://127.0.0.1:1", true).is_ok());
        assert!(Cli::try_parse_from(["aevor-api", "--require-api-key"]).is_err(), "needs a key file");
    }

    #[test]
    fn each_api_can_be_switched_off() {
        let cli = Cli::parse_from(["aevor-api", "--enable-rest=false", "--enable-grpc=false", "--enable-ws=false"]);
        assert!(!cli.enable_rest && !cli.enable_grpc && !cli.enable_ws);
        // The plain form keeps working.
        assert!(Cli::parse_from(["aevor-api", "--enable-rest"]).enable_rest);
    }

    #[test]
    fn cli_default_ports_are_correct() {
        let args = vec!["aevor-api"];
        let cli = Cli::parse_from(args);
        assert_eq!(cli.rest_listen.port(), aevor_api::DEFAULT_REST_PORT);
        assert_eq!(cli.grpc_listen.port(), aevor_api::DEFAULT_GRPC_PORT);
        assert_eq!(cli.ws_listen.port(), aevor_api::DEFAULT_WS_PORT);
        assert_eq!(cli.graphql_listen.port(), aevor_api::DEFAULT_GRAPHQL_PORT);
    }

    #[test]
    fn rest_and_grpc_enabled_by_default() {
        let args = vec!["aevor-api"];
        let cli = Cli::parse_from(args);
        assert!(cli.enable_rest);
        assert!(cli.enable_grpc);
    }

    #[test]
    fn graphql_disabled_by_default() {
        let args = vec!["aevor-api"];
        let cli = Cli::parse_from(args);
        assert!(!cli.enable_graphql);
    }

    #[test]
    fn default_rate_limits_match_constants() {
        let args = vec!["aevor-api"];
        let cli = Cli::parse_from(args);
        assert_eq!(
            cli.rate_limit_unauth,
            aevor_api::DEFAULT_UNAUTHENTICATED_RATE_LIMIT
        );
        assert_eq!(
            cli.rate_limit_auth,
            aevor_api::DEFAULT_AUTHENTICATED_RATE_LIMIT
        );
    }

    // ===== --node-tls-fingerprint: real hex validation, fails loudly =====

    #[test]
    fn node_tls_fingerprint_is_unset_by_default() {
        let args = vec!["aevor-api"];
        let cli = Cli::parse_from(args);
        assert!(cli.node_tls_fingerprint.is_none());
    }

    #[test]
    fn a_genuine_64_char_hex_fingerprint_parses_to_the_exact_32_bytes() {
        let hex_str = "aa".repeat(32);
        let parsed = parse_node_tls_fingerprint(Some(&hex_str)).expect("valid hex must parse");
        assert_eq!(parsed, Some([0xAAu8; 32]));
    }

    #[test]
    fn absent_fingerprint_parses_to_none_not_an_error() {
        assert_eq!(parse_node_tls_fingerprint(None).unwrap(), None);
    }

    #[test]
    fn non_hex_characters_are_rejected_loudly_not_silently_dropped() {
        let result = parse_node_tls_fingerprint(Some("not-valid-hex-at-all-zz"));
        assert!(result.is_err(), "malformed hex must be a real error, not silently treated as absent or truncated");
    }

    #[test]
    fn the_wrong_byte_count_is_rejected_loudly_with_the_actual_length_named() {
        // Genuinely valid hex, but only 16 bytes — a plausible mistake (e.g.
        // pasting a truncated fingerprint), which must fail loudly rather
        // than silently zero-padding or truncating to fit.
        let short = "bb".repeat(16);
        let result = parse_node_tls_fingerprint(Some(&short));
        let err = result.expect_err("a 16-byte value must be rejected, not silently coerced to 32");
        assert!(err.to_string().contains("32"), "the error should name the expected length: {err}");
    }
}
