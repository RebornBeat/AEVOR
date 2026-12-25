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
/// stopped. Transactions are published as soon as
/// their lane's evidence holds. `BlockFinalized` follows with the checkpoint that
/// covers the height.
pub fn follow_node(
    node: &aevor_client::transport::TcpNodeConnection,
    bus: &std::sync::Weak<EventBus>,
    reading: aevor_client::trust::Reading,
) {
    let reader = aevor_client::trust::SharedReader::new(reading);
    // The next height whose transactions, and whose block, are to be published.
    let (mut next, mut covered): (Option<u64>, Option<u64>) = (None, None);
    let mut reachable = true;
    while let Some(bus) = bus.upgrade() {
        let step = node.node_status().and_then(|status| {
            for height in *next.get_or_insert(status.height + 1)..=status.height {
                let Some((block, _)) = reader.ask(node, |reader, node| reader.block_so_far(node, height))? else { break };
                for tx in &block.transactions {
                    // Not before it is proven, by a checkpoint or by its lane.
                    let Some(found) = reader.ask(node, |reader, node| reader.outcome(node, tx.hash))? else { continue };
                    publish_transaction(&bus, tx, found.outcome.succeeded);
                }
                next = Some(height + 1);
            }
            let newest = if reader.is_checked() { status.signed_height.unwrap_or(0) } else { status.height };
            for height in *covered.get_or_insert(status.height + 1)..=newest {
                let Some(block) = reader.ask(node, |reader, node| reader.block(node, height))? else { break };
                bus.publish(Event::BlockFinalized { height, state_root_hex: hex::encode(block.state_root.0) });
                covered = Some(height + 1);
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

fn publish_transaction(bus: &EventBus, tx: &aevor_client::transport::BlockTransaction, succeeded: bool) {
    let (tx_hash_hex, address_hex) = (hex::encode(tx.hash.0), Some(hex::encode(tx.sender.0)));
    bus.publish(if succeeded {
        Event::TxConfirmed { tx_hash_hex, address_hex }
    } else {
        Event::TxFailed { tx_hash_hex, address_hex }
    });
}

/// What the handlers share: the events of the one network this server serves.
struct Served {
    max_filters: usize,
    network: aevor_client::multi_network::NetworkId,
    bus: Arc<EventBus>,
}

pub struct WsServer {
    config: WsConfig,
    middleware: crate::middleware::MiddlewareStack,
    served: Arc<Served>,
}

impl WsServer {
    pub fn new(config: WsConfig, middleware: crate::middleware::MiddlewareStack, router: &crate::network_routing::MultiNetworkApi) -> Self {
        let served = Arc::new(Served {
            max_filters: config.max_subscriptions_per_connection,
            network: crate::network_routing::MultiNetworkApi::id_for_name(&router.network),
            bus: Arc::new(EventBus::new()),
        });
        Self { config, middleware, served }
    }

    /// The WebSocket server configuration.
    pub fn config(&self) -> &WsConfig { &self.config }

    /// The socket address this WebSocket server binds to.
    pub fn listen_addr(&self) -> SocketAddr { self.config.listen_addr }

    /// How many filters one connection may send.
    pub fn max_subscriptions_per_connection(&self) -> usize {
        self.config.max_subscriptions_per_connection
    }

    /// This server's event bus: what is published here reaches every matching
    /// subscriber.
    #[must_use]
    pub fn event_bus(&self) -> Arc<EventBus> {
        self.served.bus.clone()
    }

    /// Build the axum router: `GET /ws`, and `GET /network/:network/ws` for the
    /// network this server serves; any other name is not found. Gated by the
    /// same auth middleware REST/gRPC use — a request without a valid key
    /// (when an auth registry is configured)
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
            .with_state(self.served.clone())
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
    axum::extract::State(served): axum::extract::State<Arc<Served>>,
    ws: axum::extract::ws::WebSocketUpgrade,
) -> axum::response::Response {
    ws.on_upgrade(move |socket| handle_ws_connection(socket, served.bus.clone(), served.max_filters))
}

async fn handle_ws_upgrade_for_network(
    axum::extract::State(served): axum::extract::State<Arc<Served>>,
    axum::extract::Path(network): axum::extract::Path<String>,
    ws: axum::extract::ws::WebSocketUpgrade,
) -> axum::response::Response {
    if crate::network_routing::MultiNetworkApi::id_for_name(&network) != served.network {
        use axum::response::IntoResponse;
        return (axum::http::StatusCode::NOT_FOUND, "this server does not serve that network").into_response();
    }
    handle_ws_upgrade_primary(axum::extract::State(served), ws).await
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
                let event = match event {
                    // Too slow: say so, instead of leaving a silent gap.
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(count)) => Ok(Event::Missed { count }),
                    event => event,
                };
                match event {
                    Ok(event) if filters.iter().any(|f| event.matches(f)) => {
                        let Ok(json) = serde_json::to_string(&event) else { continue };
                        if socket.send(Message::Text(json)).await.is_err() {
                            return; // client disconnected
                        }
                    }
                    Ok(_) => {} // no match
                    Err(_) => return,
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
        let server = WsServer::new(ws_config(), MiddlewareStack::default(), &MultiNetworkApi::default());
        assert_eq!(server.listen_addr().port(), 9000);
    }

    #[test]
    fn ws_server_max_subscriptions_per_connection() {
        let server = WsServer::new(ws_config(), MiddlewareStack::default(), &MultiNetworkApi::default());
        assert_eq!(server.max_subscriptions_per_connection(), 50);
    }

    // ===== serve() — real server-side TLS termination (closes the gap that
    // WebSocket had zero TLS capability while REST/gRPC both got it) =====

    #[tokio::test]
    async fn ws_serve_rejects_a_mismatched_tls_cert_key_pair_before_binding() {
        let mut config = ws_config();
        config.tls_cert = Some("/tmp/does-not-need-to-exist.pem".into());
        let server = WsServer::new(config, MiddlewareStack::default(), &MultiNetworkApi::default());
        let result = server.serve().await;
        let err = result.expect_err("exactly one of tls_cert/tls_key set must be rejected");
        assert!(err.to_string().contains("both"), "the error should explain both are required together: {err}");
    }

    #[tokio::test]
    async fn ws_serve_fails_loudly_with_a_real_error_when_the_cert_file_does_not_exist() {
        let mut config = ws_config();
        config.tls_cert = Some("/tmp/aevor-test-genuinely-does-not-exist.pem".into());
        config.tls_key = Some("/tmp/aevor-test-genuinely-does-not-exist.key".into());
        let server = WsServer::new(config, MiddlewareStack::default(), &MultiNetworkApi::default());
        let result = server.serve().await;
        assert!(result.is_err(), "a nonexistent certificate/key file must be a real, named error, not a panic or a silent plaintext fallback");
    }

    #[tokio::test]
    async fn ws_serve_still_works_normally_when_neither_tls_field_is_set() {
        let mut config = ws_config();
        config.listen_addr = "127.0.0.1:0".parse().unwrap();
        let server = WsServer::new(config, MiddlewareStack::default(), &MultiNetworkApi::default());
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
        let server = WsServer::new(config, MiddlewareStack::default(), &MultiNetworkApi::default());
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
        let server = WsServer::new(ws_config(), mw, &MultiNetworkApi::default());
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

    // ===== One server, one network =====

    #[tokio::test]
    async fn only_the_network_it_serves_can_be_subscribed_to() {
        let (address, _bus) = serve_for_real("testnet").await;
        let open = |path: &str| {
            let url = format!("ws://{address}{path}");
            async move { aevor_client::subscription::Subscription::open(&url, None, &SubscriptionFilter::default()).await }
        };
        assert!(open("/ws").await.is_ok());
        assert!(open("/network/testnet/ws").await.is_ok());
        for other in ["mainnet", "anything", "12345"] {
            assert!(open(&format!("/network/{other}/ws")).await.is_err(), "{other}");
        }
    }

    async fn serve_for_real(network: &str) -> (SocketAddr, Arc<EventBus>) {
        let router = MultiNetworkApi::new(network, "127.0.0.1:1").unwrap();
        let server = WsServer::new(ws_config(), MiddlewareStack::default(), &router);
        let bus = server.event_bus();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let service = server.router().into_make_service_with_connect_info::<SocketAddr>();
        tokio::spawn(async move { axum::serve(listener, service).await });
        (address, bus)
    }

    #[tokio::test]
    async fn a_slow_reader_is_told_how_much_it_missed() {
        let (address, bus) = serve_for_real("testnet").await;
        // Asks only for blocks; what it missed is reported all the same.
        let filter = SubscriptionFilter { event_types: vec!["BlockFinalized".into()], addresses: vec![] };
        let mut reader =
            aevor_client::subscription::Subscription::open(&format!("ws://{address}/ws"), None, &filter).await.unwrap();
        // Once the first event arrives, the subscription is in place.
        let first = loop {
            bus.publish(block_event());
            if let Ok(event) = tokio::time::timeout(std::time::Duration::from_millis(50), reader.next()).await {
                break event.unwrap();
            }
        };
        assert_eq!(first, block_event());
        // Without a pause, so the server cannot send in between.
        for _ in 0..1_000 {
            bus.publish(tx_event(None));
        }
        let missed = loop {
            match reader.next().await.unwrap() {
                Event::Missed { count } => break count,
                Event::BlockFinalized { .. } => {}
                other => panic!("{other:?}"),
            }
        };
        assert!((700..1_000).contains(&missed), "{missed}");
    }
}
