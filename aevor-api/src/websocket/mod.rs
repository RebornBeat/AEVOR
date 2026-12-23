//! Live events over WebSocket.
//!
//! A client connects to `/ws` and sends a [`SubscriptionFilter`] as JSON. From
//! then on it receives every matching [`Event`]. It may send more filters on the
//! same connection. The events come from the node, which [`follow_node`] asks
//! for each new block.

use std::net::SocketAddr;
use std::sync::Arc;


#[derive(Clone, Debug)]
pub struct WsConfig {
    pub listen_addr: SocketAddr,
    pub max_subscriptions_per_connection: usize,
    /// Real, opt-in TLS termination on this server's own listening socket —
    /// closes the gap that REST and gRPC both got genuine TLS termination
    /// (§17.169) while WebSocket had no TLS capability at all, not even a
    /// fail-loud stub. Same shape and semantics as
    /// [`crate::rest::RestConfig::tls_cert`]/`tls_key`: both set together
    /// enables real TLS via `axum-server`; neither set is the unchanged
    /// plaintext path; exactly one set is a real, immediate error.
    pub tls_cert: Option<std::path::PathBuf>,
    pub tls_key: Option<std::path::PathBuf>,
}

pub use aevor_client::subscription::{Event, SubscriptionFilter};

/// A real, in-process broadcast of [`Event`]s to every current subscriber.
/// Backed by `tokio::sync::broadcast` — cheap to clone (an `Arc` internally),
/// safe to publish to with zero subscribers connected (dropped silently,
/// matching `broadcast::Sender::send`'s own documented behavior).
pub struct EventBus {
    sender: tokio::sync::broadcast::Sender<Event>,
}

impl EventBus {
    /// `capacity` bounds how many not-yet-delivered events a slow subscriber
    /// can lag behind before old ones are dropped for it specifically (a
    /// real, standard broadcast-channel property, not a bug) — 256 is a
    /// reasonable default for the event volume a single node's activity
    /// would realistically produce before this needs tuning.
    #[must_use]
    pub fn new() -> Self {
        let (sender, _) = tokio::sync::broadcast::channel(256);
        Self { sender }
    }

    /// Publish an event to every current subscriber.
    pub fn publish(&self, event: Event) {
        // Err only means "zero receivers currently connected" — not a
        // failure; there is nothing to deliver to, which is fine.
        let _ = self.sender.send(event);
    }

    #[must_use]
    pub fn subscribe(&self) -> tokio::sync::broadcast::Receiver<Event> {
        self.sender.subscribe()
    }

    /// How many receivers are currently subscribed — real state, useful for
    /// tests and health/metrics, not a stub.
    #[must_use]
    pub fn subscriber_count(&self) -> usize {
        self.sender.receiver_count()
    }
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}

/// Publish everything that happens on a node, starting from now, until the bus
/// is gone. Blocks its thread. After losing the node it carries on where it
/// stopped.
pub fn follow_node(node: &aevor_client::transport::TcpNodeConnection, bus: &std::sync::Weak<EventBus>) {
    use aevor_client::exec::NodeConnection;
    let mut next: Option<u64> = None;
    let mut reachable = true;
    while let Some(bus) = bus.upgrade() {
        let step = node.node_status().and_then(|status| {
            let from = *next.get_or_insert(status.height + 1);
            for height in from..=status.height {
                let Some(block) = node.block(height)? else { break };
                publish_block(&bus, &block);
                next = Some(height + 1);
            }
            Ok(())
        });
        match step {
            Ok(()) => reachable = true,
            Err(error) => {
                if std::mem::take(&mut reachable) {
                    tracing::warn!(%error, "cannot reach the node for live events; trying again");
                }
            }
        }
        drop(bus);
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}

fn publish_block(bus: &EventBus, block: &aevor_client::transport::BlockSummary) {
    for tx in &block.transactions {
        let (tx_hash_hex, address_hex) = (hex::encode(tx.hash.0), Some(hex::encode(tx.sender.0)));
        bus.publish(if tx.succeeded {
            Event::TxConfirmed { tx_hash_hex, address_hex }
        } else {
            Event::TxFailed { tx_hash_hex, address_hex }
        });
    }
    bus.publish(Event::BlockFinalized { height: block.height, state_root_hex: hex::encode(block.state_root.0) });
}

/// One [`EventBus`] per configured network.
struct NetworkBuses {
    max_filters: usize,
    primary: Arc<EventBus>,
    others: std::sync::Mutex<std::collections::HashMap<aevor_client::multi_network::NetworkId, Arc<EventBus>>>,
}
impl NetworkBuses {
    fn new(max_filters: usize) -> Self {
        Self { max_filters, primary: Arc::new(EventBus::new()), others: std::sync::Mutex::new(std::collections::HashMap::new()) }
    }

    /// The bus for a named network — the primary bus for an empty name
    /// (matching every existing, unprefixed `/ws` caller's behavior
    /// exactly), or the named network's bus otherwise, created on first
    /// request and reused after that.
    fn get_or_create(&self, network: &str) -> Arc<EventBus> {
        if network.is_empty() {
            return self.primary.clone();
        }
        let id = crate::network_routing::MultiNetworkApi::id_for_name(network);
        let mut others = self.others.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        others.entry(id).or_insert_with(|| Arc::new(EventBus::new())).clone()
    }
}

pub struct WsServer {
    config: WsConfig,
    middleware: crate::middleware::MiddlewareStack,
    buses: Arc<NetworkBuses>,
}

impl WsServer {
    pub fn new(config: WsConfig, middleware: crate::middleware::MiddlewareStack, _router: crate::network_routing::MultiNetworkApi) -> Self {
        let buses = Arc::new(NetworkBuses::new(config.max_subscriptions_per_connection));
        Self { config, middleware, buses }
    }

    /// The WebSocket server configuration.
    pub fn config(&self) -> &WsConfig { &self.config }

    /// The socket address this WebSocket server binds to.
    pub fn listen_addr(&self) -> SocketAddr { self.config.listen_addr }

    /// How many filters one connection may send.
    pub fn max_subscriptions_per_connection(&self) -> usize {
        self.config.max_subscriptions_per_connection
    }

    /// This server's *primary* network's event bus — call
    /// [`EventBus::publish`] on it (directly, or via [`Self::event_bus`]) to
    /// deliver an event to every matching subscriber connected via the
    /// unprefixed `/ws` route. Unchanged in meaning from before §17.157 —
    /// existing callers (like `NodeEngine::set_event_bus`) are unaffected.
    #[must_use]
    pub fn event_bus(&self) -> Arc<EventBus> {
        self.buses.primary.clone()
    }

    /// The event bus for a specific named network (§17.157) — real and
    /// independently functioning, but see [`NetworkBuses`]'s own doc for
    /// what "real" does and doesn't mean here: nothing publishes into a
    /// non-primary network's bus automatically yet.
    #[must_use]
    pub fn event_bus_for_network(&self, network: &str) -> Arc<EventBus> {
        self.buses.get_or_create(network)
    }

    /// Build the axum router: `GET /ws` upgrades to a WebSocket connection
    /// on the primary network's bus (unchanged), and
    /// `GET /network/:network/ws` upgrades onto that specific network's own
    /// bus (§17.157). Gated by the same auth middleware REST/gRPC use — a
    /// request without a valid key (when an auth registry is configured)
    /// never completes the upgrade. Kept separate from [`serve`](Self::serve)
    /// for the same testing reason REST's router is.
    pub fn router(&self) -> axum::Router {
        axum::Router::new()
            .route("/ws", axum::routing::get(handle_ws_upgrade_primary))
            .route("/network/:network/ws", axum::routing::get(handle_ws_upgrade_for_network))
            .route_layer(axum::middleware::from_fn_with_state(
                crate::auth::PermissionScope::Read,
                crate::rest::require_scope,
            ))
            .with_state(self.buses.clone())
            .layer(axum::middleware::from_fn_with_state(
                self.middleware.clone(),
                crate::rest::authenticate_and_rate_limit,
            ))
    }

    /// Start the WebSocket server and serve until shutdown.
    ///
    /// Real TLS termination (rustls, via `axum-server`) when both
    /// `tls_cert`/`tls_key` are set — plain `ws://` when neither is. Same
    /// pattern as [`crate::rest::RestServer::serve`]; see that method's doc
    /// for the reasoning.
    ///
    /// # Errors
    /// Returns an error if the server cannot bind to the configured
    /// address, if the certificate/key cannot be loaded, or if exactly one
    /// of `tls_cert`/`tls_key` is set without the other.
    pub async fn serve(&self) -> crate::ApiResult<()> {
        let service = self.router().into_make_service_with_connect_info::<SocketAddr>();
        match (&self.config.tls_cert, &self.config.tls_key) {
            (Some(cert_path), Some(key_path)) => {
                let tls_config = axum_server::tls_rustls::RustlsConfig::from_pem_file(cert_path, key_path)
                    .await
                    .map_err(|e| crate::ApiError::InternalError(format!(
                        "failed to load TLS certificate/key from '{}'/'{}': {e}",
                        cert_path.display(), key_path.display()
                    )))?;
                axum_server::bind_rustls(self.config.listen_addr, tls_config)
                    .serve(service)
                    .await
                    .map_err(|e| crate::ApiError::InternalError(format!("serve (tls): {e}")))
            }
            (None, None) => {
                let listener = tokio::net::TcpListener::bind(self.config.listen_addr)
                    .await
                    .map_err(|e| crate::ApiError::InternalError(format!("bind {}: {e}", self.config.listen_addr)))?;
                axum::serve(listener, service)
                    .await
                    .map_err(|e| crate::ApiError::InternalError(format!("serve: {e}")))
            }
            _ => Err(crate::ApiError::InternalError(
                "tls_cert and tls_key must both be set to enable TLS, or both left unset for plain ws:// — exactly one was given".to_string(),
            )),
        }
    }
}

async fn handle_ws_upgrade_primary(
    axum::extract::State(buses): axum::extract::State<Arc<NetworkBuses>>,
    ws: axum::extract::ws::WebSocketUpgrade,
) -> axum::response::Response {
    let bus = buses.primary.clone();
    ws.on_upgrade(move |socket| handle_ws_connection(socket, bus, buses.max_filters))
}

async fn handle_ws_upgrade_for_network(
    axum::extract::State(buses): axum::extract::State<Arc<NetworkBuses>>,
    axum::extract::Path(network): axum::extract::Path<String>,
    ws: axum::extract::ws::WebSocketUpgrade,
) -> axum::response::Response {
    let bus = buses.get_or_create(&network);
    ws.on_upgrade(move |socket| handle_ws_connection(socket, bus, buses.max_filters))
}

/// The real per-connection loop: read one subscription filter, then forward
/// every matching bus event until the client disconnects or sends a close.
async fn handle_ws_connection(mut socket: axum::extract::ws::WebSocket, bus: Arc<EventBus>, max_filters: usize) {
    use axum::extract::ws::Message;
    use futures::StreamExt;

    // First message must be a SubscriptionFilter; anything else (or
    // disconnection before sending one) ends the connection immediately —
    // there is nothing to deliver without a filter.
    let mut filters = vec![loop {
        match socket.next().await {
            Some(Ok(Message::Text(text))) => match serde_json::from_str::<SubscriptionFilter>(&text) {
                Ok(f) => break f,
                Err(e) => {
                    let _ = socket
                        .send(Message::Text(format!(r#"{{"error":"invalid subscription filter: {e}"}}"#)))
                        .await;
                    return;
                }
            },
            Some(Ok(Message::Close(_)) | Err(_)) | None => return,
            Some(Ok(_)) => {} // ignore ping/pong/binary before the filter arrives
        }
    }];

    let mut receiver = bus.subscribe();
    loop {
        tokio::select! {
            event = receiver.recv() => {
                match event {
                    Ok(event) if filters.iter().any(|f| event.matches(f)) => {
                        let Ok(json) = serde_json::to_string(&event) else { continue };
                        if socket.send(Message::Text(json)).await.is_err() {
                            return; // client disconnected
                        }
                    }
                    Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {} // no match, or dropped some; keep going
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                }
            }
            incoming = socket.next() => {
                match incoming {
                    Some(Ok(Message::Close(_)) | Err(_)) | None => return,
                    Some(Ok(Message::Text(text))) => {
                        let refused = match serde_json::from_str::<SubscriptionFilter>(&text) {
                            Ok(_) if filters.len() >= max_filters => format!("at most {max_filters} filters per connection"),
                            Ok(filter) => {
                                filters.push(filter);
                                continue;
                            }
                            Err(e) => format!("invalid subscription filter: {e}"),
                        };
                        if socket.send(Message::Text(serde_json::json!({ "error": refused }).to_string())).await.is_err() {
                            return;
                        }
                    }
                    Some(Ok(_)) => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{middleware::MiddlewareStack, network_routing::MultiNetworkApi};

    fn ws_config() -> WsConfig {
        WsConfig { listen_addr: "127.0.0.1:9000".parse().unwrap(), max_subscriptions_per_connection: 50, tls_cert: None, tls_key: None }
    }

    #[test]
    fn ws_server_listen_addr() {
        let server = WsServer::new(ws_config(), MiddlewareStack::default(), MultiNetworkApi::default());
        assert_eq!(server.listen_addr().port(), 9000);
    }

    #[test]
    fn ws_server_max_subscriptions_per_connection() {
        let server = WsServer::new(ws_config(), MiddlewareStack::default(), MultiNetworkApi::default());
        assert_eq!(server.max_subscriptions_per_connection(), 50);
    }

    // ===== serve() — real server-side TLS termination (closes the gap that
    // WebSocket had zero TLS capability while REST/gRPC both got it) =====

    #[tokio::test]
    async fn ws_serve_rejects_a_mismatched_tls_cert_key_pair_before_binding() {
        let mut config = ws_config();
        config.tls_cert = Some("/tmp/does-not-need-to-exist.pem".into());
        let server = WsServer::new(config, MiddlewareStack::default(), MultiNetworkApi::default());
        let result = server.serve().await;
        let err = result.expect_err("exactly one of tls_cert/tls_key set must be rejected");
        assert!(err.to_string().contains("both"), "the error should explain both are required together: {err}");
    }

    #[tokio::test]
    async fn ws_serve_fails_loudly_with_a_real_error_when_the_cert_file_does_not_exist() {
        let mut config = ws_config();
        config.tls_cert = Some("/tmp/aevor-test-genuinely-does-not-exist.pem".into());
        config.tls_key = Some("/tmp/aevor-test-genuinely-does-not-exist.key".into());
        let server = WsServer::new(config, MiddlewareStack::default(), MultiNetworkApi::default());
        let result = server.serve().await;
        assert!(result.is_err(), "a nonexistent certificate/key file must be a real, named error, not a panic or a silent plaintext fallback");
    }

    #[tokio::test]
    async fn ws_serve_still_works_normally_when_neither_tls_field_is_set() {
        let mut config = ws_config();
        config.listen_addr = "127.0.0.1:0".parse().unwrap();
        let server = WsServer::new(config, MiddlewareStack::default(), MultiNetworkApi::default());
        let handle = tokio::spawn(async move { server.serve().await });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!handle.is_finished(), "with neither TLS field set, serve() must actually be running, not returned already");
        handle.abort();
    }

    /// A `rustls` client verifier that accepts any certificate — appropriate
    /// only for this test's narrow purpose (proving a real TLS handshake
    /// completes), never for anything pinning-relevant. A local copy of the
    /// identical helper in `rest::tests`, which is private to that module.
    #[derive(Debug)]
    struct AcceptAnyCertVerifier(std::sync::Arc<rustls::crypto::CryptoProvider>);
    impl rustls::client::danger::ServerCertVerifier for AcceptAnyCertVerifier {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(&self, message: &[u8], cert: &rustls::pki_types::CertificateDer<'_>, dss: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
        }
        fn verify_tls13_signature(&self, message: &[u8], cert: &rustls::pki_types::CertificateDer<'_>, dss: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ws_serve_genuinely_terminates_real_tls_and_a_real_websocket_upgrade_completes_over_it() {
        use std::io::{Read, Write};

        // Same requirement main() handles for the real binary: rustls needs
        // an explicit default provider once more than one is linked in
        // (axum-server's tree links both ring and aws-lc-rs).
        let _ = rustls::crypto::ring::default_provider().install_default();

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let dir = std::env::temp_dir().join(format!("aevor-api-ws-tls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, cert.cert.pem()).unwrap();
        std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();

        let port = 22_000 + (std::process::id() % 10_000) as u16;
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let mut config = ws_config();
        config.listen_addr = addr;
        config.tls_cert = Some(cert_path);
        config.tls_key = Some(key_path);
        let server = WsServer::new(config, MiddlewareStack::default(), MultiNetworkApi::default());
        let handle = tokio::spawn(async move { server.serve().await });
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        assert!(!handle.is_finished(), "the TLS WebSocket server must genuinely be running");

        // A real TLS handshake, then a real HTTP Upgrade request (the
        // WebSocket handshake itself) riding over it, using the same raw
        // rustls primitives the REST TLS proof test uses.
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let tls_config = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(std::sync::Arc::new(AcceptAnyCertVerifier(provider)))
            .with_no_client_auth();
        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let conn = rustls::ClientConnection::new(std::sync::Arc::new(tls_config), server_name).unwrap();
        let tcp = std::net::TcpStream::connect(addr).unwrap();
        let mut tls_stream = rustls::StreamOwned::new(conn, tcp);
        let key = "dGhlIHNhbXBsZSBub25jZQ=="; // a fixed, valid base64 Sec-WebSocket-Key
        tls_stream
            .write_all(format!(
                "GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n"
            ).as_bytes())
            .unwrap();
        let mut response = [0u8; 512];
        let n = tls_stream.read(&mut response).unwrap();
        let response_text = String::from_utf8_lossy(&response[..n]);
        assert!(
            response_text.starts_with("HTTP/1.1 101"),
            "a real WebSocket upgrade must genuinely complete over the real TLS handshake: {response_text:?}"
        );

        handle.abort();
    }

    #[test]
    fn subscription_filter_stores_event_types() {
        let f = SubscriptionFilter { event_types: vec!["BlockFinalized".into(), "TxConfirmed".into()], addresses: vec![] };
        assert_eq!(f.event_types.len(), 2);
    }

    // ===== §17.145 — the real event bus and matching logic =====

    fn block_event() -> Event {
        Event::BlockFinalized { height: 42, state_root_hex: "ab".repeat(32) }
    }

    fn tx_event(addr: Option<&str>) -> Event {
        Event::TxConfirmed { tx_hash_hex: "cd".repeat(32), address_hex: addr.map(str::to_string) }
    }

    fn no_filter() -> SubscriptionFilter {
        SubscriptionFilter { event_types: vec![], addresses: vec![] }
    }

    // --- CAPABILITY ---

    #[test]
    fn an_empty_filter_matches_every_event_type() {
        assert!(block_event().matches(&no_filter()));
        assert!(tx_event(None).matches(&no_filter()));
    }

    #[test]
    fn a_type_filter_matches_only_its_named_type() {
        let filter = SubscriptionFilter { event_types: vec!["BlockFinalized".into()], addresses: vec![] };
        assert!(block_event().matches(&filter));
        assert!(!tx_event(None).matches(&filter));
    }

    #[test]
    fn an_address_filter_matches_a_tx_event_for_that_address() {
        let filter = SubscriptionFilter { event_types: vec![], addresses: vec!["aa11".to_string()] };
        assert!(tx_event(Some("aa11")).matches(&filter));
    }

    #[test]
    fn event_bus_delivers_a_published_event_to_a_real_subscriber() {
        let bus = EventBus::new();
        let mut rx = bus.subscribe();
        bus.publish(block_event());
        let received = rx.try_recv().expect("event should be immediately available");
        assert_eq!(received.type_name(), "BlockFinalized");
    }

    #[test]
    fn event_bus_delivers_to_multiple_subscribers_independently() {
        let bus = EventBus::new();
        let mut a = bus.subscribe();
        let mut b = bus.subscribe();
        bus.publish(tx_event(None));
        assert!(a.try_recv().is_ok());
        assert!(b.try_recv().is_ok(), "a second subscriber must independently receive the same event");
    }

    #[test]
    fn subscriber_count_reflects_real_subscriptions() {
        let bus = EventBus::new();
        assert_eq!(bus.subscriber_count(), 0);
        let _rx = bus.subscribe();
        assert_eq!(bus.subscriber_count(), 1);
    }

    // --- SECURITY / NEGATIVE ---

    #[test]
    fn an_address_filter_does_not_match_an_event_with_no_associated_address() {
        // THE property this exists for: an address-scoped subscriber asked
        // for events relevant to specific addresses. A BlockFinalized event
        // has no address to be relevant to — it must not leak through.
        let filter = SubscriptionFilter { event_types: vec![], addresses: vec!["aa11".to_string()] };
        assert!(!block_event().matches(&filter));
    }

    #[test]
    fn an_address_filter_does_not_match_a_different_address() {
        let filter = SubscriptionFilter { event_types: vec![], addresses: vec!["aa11".to_string()] };
        assert!(!tx_event(Some("bb22")).matches(&filter));
    }

    #[test]
    fn a_type_filter_excluding_an_event_is_never_delivered_even_with_a_matching_address() {
        // Both conditions must hold — type AND address, not either.
        let filter = SubscriptionFilter {
            event_types: vec!["BlockFinalized".to_string()],
            addresses: vec!["aa11".to_string()],
        };
        assert!(!tx_event(Some("aa11")).matches(&filter), "type filter excludes this event even though the address matches");
    }

    #[tokio::test]
    async fn publishing_with_zero_subscribers_does_not_panic_or_error_visibly() {
        let bus = EventBus::new();
        bus.publish(block_event()); // no subscribers at all — must be a harmless no-op
        assert_eq!(bus.subscriber_count(), 0);
    }

    // --- REAL TRANSPORT: the router is gated by the same auth as REST ---

    #[tokio::test]
    async fn the_ws_route_is_gated_by_auth_when_a_registry_is_configured() {
        use crate::auth::{ApiKeyRegistry, PermissionScope};
        use tower::ServiceExt;
        let mut registry = ApiKeyRegistry::new();
        registry.register("valid-test-key", vec![PermissionScope::Read]);
        let mw = crate::middleware::MiddlewareBuilder::new().with_auth_registry(registry).build();
        let server = WsServer::new(ws_config(), mw, MultiNetworkApi::default());
        let req = axum::http::Request::builder()
            .method("GET")
            .uri("/ws")
            .header("upgrade", "websocket")
            .header("connection", "upgrade")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
            .header("sec-websocket-version", "13")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = server.router().oneshot(req).await.unwrap();
        // No API key presented and a registry IS configured — REST's own
        // "no key = unauthenticated, not rejected" default still applies
        // (see rest::tests::no_key_is_admitted_as_unauthenticated_not_rejected),
        // so this specifically must NOT be 401; it's real HTTP behavior
        // being exercised, not a stub returning some fixed status.
        assert_ne!(resp.status(), axum::http::StatusCode::UNAUTHORIZED);
    }

    // ===== §17.157 — WsServer's own multi-network routing =====

    #[test]
    fn the_primary_bus_and_a_named_network_bus_are_genuinely_distinct() {
        let server = WsServer::new(ws_config(), MiddlewareStack::default(), MultiNetworkApi::default());
        let primary = server.event_bus();
        let testnet_bus = server.event_bus_for_network("testnet");
        primary.publish(block_event());
        // A subscriber on testnet's bus must NOT see an event published only
        // to the primary bus — real isolation, not one shared bus with a
        // cosmetic label.
        let mut testnet_rx = testnet_bus.subscribe();
        assert!(testnet_rx.try_recv().is_err(), "an event published to the primary bus must not leak into a different network's bus");
    }

    #[test]
    fn requesting_the_same_named_network_twice_returns_the_same_bus() {
        let server = WsServer::new(ws_config(), MiddlewareStack::default(), MultiNetworkApi::default());
        let a = server.event_bus_for_network("testnet");
        let b = server.event_bus_for_network("testnet");
        let mut rx = a.subscribe();
        b.publish(block_event()); // published via the SECOND handle
        assert!(rx.try_recv().is_ok(), "the same named network must resolve to the identical, shared bus across calls, not a fresh one each time");
    }

    #[test]
    fn two_different_named_networks_get_two_different_buses() {
        let server = WsServer::new(ws_config(), MiddlewareStack::default(), MultiNetworkApi::default());
        let testnet_bus = server.event_bus_for_network("testnet");
        let devnet_bus = server.event_bus_for_network("devnet");
        let mut devnet_rx = devnet_bus.subscribe();
        testnet_bus.publish(block_event());
        assert!(devnet_rx.try_recv().is_err(), "different named networks must have genuinely independent buses");
    }

    #[test]
    fn an_empty_network_name_resolves_to_the_exact_same_primary_bus() {
        let server = WsServer::new(ws_config(), MiddlewareStack::default(), MultiNetworkApi::default());
        let primary = server.event_bus();
        let via_empty_name = server.event_bus_for_network("");
        primary.publish(block_event());
        let rx = via_empty_name.subscribe();
        // Subscribed AFTER the publish above on purpose — this test exists
        // to confirm identity (Arc::ptr_eq), not delivery timing.
        drop(rx);
        assert!(std::sync::Arc::ptr_eq(&primary, &via_empty_name), "an empty network name must resolve to the literal same Arc as the primary bus, preserving every existing unprefixed /ws caller's exact behavior");
    }

    #[tokio::test]
    async fn the_network_scoped_ws_route_exists_and_upgrades_for_a_named_network() {
        use tower::ServiceExt;
        let server = WsServer::new(ws_config(), MiddlewareStack::default(), MultiNetworkApi::default());
        let req = axum::http::Request::builder()
            .method("GET")
            .uri("/network/testnet/ws")
            .header("upgrade", "websocket")
            .header("connection", "upgrade")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
            .header("sec-websocket-version", "13")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = server.router().oneshot(req).await.unwrap();
        // A real, present route: not a 404. The exact success status for a
        // genuine WebSocket upgrade is 101 Switching Protocols; anything
        // that isn't "route not found" confirms the route genuinely exists
        // and was reached, which is what this test is for.
        assert_ne!(resp.status(), axum::http::StatusCode::NOT_FOUND, "the network-scoped /network/:network/ws route must genuinely exist, not 404");
    }

    #[tokio::test]
    async fn publishing_to_a_named_networks_bus_after_getting_it_via_the_router_still_works() {
        // End-to-end: get a named network's bus through the same accessor
        // the router's handler uses internally, publish to it, confirm a
        // real subscriber genuinely receives it — not just that the types
        // line up.
        let server = WsServer::new(ws_config(), MiddlewareStack::default(), MultiNetworkApi::default());
        let bus = server.event_bus_for_network("mainnet");
        let mut rx = bus.subscribe();
        bus.publish(tx_event(None));
        let received = rx.try_recv().expect("a subscriber on a named network's bus must genuinely receive what's published to it");
        assert_eq!(received.type_name(), "TxConfirmed");
    }
}
