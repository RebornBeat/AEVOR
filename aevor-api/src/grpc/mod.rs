//! gRPC API server.
//!
//! # Why this delegates to `RestBridge` rather than reimplementing anything
//!
//! Same reasoning as [`crate::graphql`]: [`crate::rest::RestBridge`] is the
//! single place that decides whether a proof verifies or a transaction was
//! forwarded unmodified. This module is a third transport onto the same
//! logic, not a third implementation of it.
//!
//! # Generic over `NodeConnection` from the first draft
//!
//! The REST handlers (m71) and the GraphQL resolvers (m76) each independently
//! shipped a first draft hardcoded to [`TcpNodeConnection`], discovered the
//! mistake only once tests needed a fake connection, and had to be
//! generalized after the fact. This service is generic from the start.

use std::net::SocketAddr;
use std::sync::Arc;

use aevor_client::exec::NodeConnection;
use aevor_client::transport::TcpNodeConnection;
use aevor_core::primitives::{Hash256, ObjectId};
use aevor_core::transaction::SignedTransaction;
use tonic::{Request, Response, Status};

use crate::rest::RestBridge;

pub mod proto {
    // The generated code below is tonic/prost output from `build.rs`, not
    // authored here — it cannot be edited (regenerated on every build), so
    // clippy's opinions about its style (wildcard imports, doc formatting,
    // function length) are not actionable. Suppressed for this module only;
    // clippy remains fully active for everything this crate actually writes.
    #![allow(clippy::all, clippy::pedantic)]
    tonic::include_proto!("aevor.v1");
}

use proto::aevor_server::{Aevor, AevorServer};
use proto::{
    QueryObjectRequest, QueryObjectResponse, SubmitTransactionRequest, SubmitTransactionResponse,
};

#[derive(Clone, Debug)]
pub struct GrpcConfig {
    pub listen_addr: SocketAddr,
    /// Accepted for forward-compatibility but **not yet implemented** — see
    /// [`GrpcServer::serve`], which fails loudly rather than silently
    /// serving plaintext gRPC if either is set.
    pub tls_cert: Option<std::path::PathBuf>,
    pub tls_key: Option<std::path::PathBuf>,
    /// Real, opt-in TLS for the **backend** connection to the node — see
    /// [`crate::rest::RestConfig::node_tls_fingerprint`] for the full
    /// explanation; the same field, the same reason, shared by REST, gRPC,
    /// and GraphQL since all three go through [`RestBridge`].
    pub node_tls_fingerprint: Option<[u8; 32]>,
}

/// The real service implementation. Generic over [`NodeConnection`] — see the
/// module docs for why this is not hardcoded to [`TcpNodeConnection`].
pub struct AevorGrpcService<C: NodeConnection + Send + Sync + 'static> {
    bridge: Arc<RestBridge<C>>,
    /// Multi-network routing (§17.143/144, q7's gRPC extension) — checked
    /// only when a request's `network` field is non-empty; `None` for
    /// service instances built without it (existing tests using a fake
    /// connection are unaffected). Always concrete over
    /// [`TcpNodeConnection`], regardless of `C`: unlike `bridge`, which can
    /// be generic for testing, [`crate::network_routing::MultiNetworkApi`]
    /// only ever holds real TCP-backed connections — the real
    /// [`GrpcServer`] is the only caller that ever supplies this.
    multi_network: Option<Arc<crate::network_routing::MultiNetworkApi>>,
    /// The same keys and limits as REST.
    middleware: crate::middleware::MiddlewareStack,
}

impl<C: NodeConnection + Send + Sync + 'static> AevorGrpcService<C> {
    #[must_use]
    pub fn new(bridge: Arc<RestBridge<C>>) -> Self {
        Self { bridge, multi_network: None, middleware: crate::middleware::MiddlewareStack::default() }
    }

    /// Like [`Self::new`], but with real multi-network routing available for
    /// requests that set a non-empty `network` field.
    #[must_use]
    pub fn with_multi_network(
        bridge: Arc<RestBridge<C>>,
        multi_network: Arc<crate::network_routing::MultiNetworkApi>,
    ) -> Self {
        Self { bridge, multi_network: Some(multi_network), middleware: crate::middleware::MiddlewareStack::default() }
    }

    /// Put API keys and rate limits in front of every call.
    #[must_use]
    pub fn gated(mut self, middleware: crate::middleware::MiddlewareStack) -> Self {
        self.middleware = middleware;
        self
    }

    #[allow(clippy::result_large_err)] // tonic's own error type
    fn admit<T>(&self, request: &Request<T>, scope: crate::auth::PermissionScope) -> Result<(), Status> {
        let key = match request.metadata().get("x-api-key").map(|v| v.to_str()) {
            Some(Err(_)) => return Err(Status::unauthenticated("invalid API key")),
            Some(Ok(key)) => Some(key),
            None => None,
        };
        let caller = crate::auth::admit(&self.middleware, key, request.remote_addr().map(|a| a.ip())).map_err(|refusal| {
            match refusal {
                crate::auth::Refusal::InvalidKey => Status::unauthenticated("invalid API key"),
                crate::auth::Refusal::KeyRequired => Status::unauthenticated("this server requires an API key (x-api-key)"),
                crate::auth::Refusal::RateLimited { retry_after_ms } => {
                    Status::resource_exhausted(format!("rate limit exceeded, retry after {retry_after_ms}ms"))
                }
            }
        })?;
        if crate::auth::may(caller.as_ref(), scope) {
            Ok(())
        } else {
            Err(Status::permission_denied("API key does not have the required scope for this operation"))
        }
    }

    /// Resolve the requested `network` name to its connected bridge via
    /// `self.multi_network`. Only called when `network` is non-empty — the
    /// empty case (the overwhelmingly common one, and the only one prior
    /// callers ever used) stays on the generic `self.bridge` path directly
    /// in each RPC method, since this helper's return type is necessarily
    /// concrete ([`TcpNodeConnection`]) and can't unify with a generic `C`.
    fn multi_network_bridge_for(&self, network: &str) -> Result<Arc<RestBridge<TcpNodeConnection>>, Box<Status>> {
        let Some(router) = &self.multi_network else {
            return Err(Box::new(Status::not_found(format!(
                "network '{network}' requested but this server has no multi-network routing configured"
            ))));
        };
        let id = crate::network_routing::MultiNetworkApi::id_for_name(network);
        router
            .bridge_for(id)
            .ok_or_else(|| Box::new(Status::not_found(format!("network '{network}' is not connected"))))
    }
}

#[tonic::async_trait]
impl<C: NodeConnection + Send + Sync + 'static> Aevor for AevorGrpcService<C> {
    /// Submit an already-signed transaction. Never constructs or signs on the
    /// caller's behalf — identical guarantee to the REST and GraphQL paths,
    /// via the same [`RestBridge::submit`].
    async fn submit_transaction(
        &self,
        request: Request<SubmitTransactionRequest>,
    ) -> Result<Response<SubmitTransactionResponse>, Status> {
        self.admit(&request, crate::auth::PermissionScope::Write)?;
        let req = request.into_inner();
        let tx: SignedTransaction = serde_json::from_str(&req.signed_transaction_json)
            .map_err(|e| Status::invalid_argument(format!("invalid transaction JSON: {e}")))?;
        let reply = if req.network.is_empty() {
            self.bridge.clone().submit_async(tx).await.map_err(|e| Status::internal(e.to_string()))?
        } else {
            self.multi_network_bridge_for(&req.network)
                .map_err(|e| *e)?
                .submit_async(tx)
                .await
                .map_err(|e| Status::internal(e.to_string()))?
        };
        Ok(Response::new(SubmitTransactionResponse {
            admitted: reply.admitted,
            tx_hash_hex: hex::encode(reply.tx_hash.0),
        }))
    }

    /// Query an object and **verify its Merkle proof** before returning data —
    /// a forged or unverifiable proof surfaces as a gRPC error via
    /// [`RestBridge::query_object`], never as a successful response.
    async fn query_object(
        &self,
        request: Request<QueryObjectRequest>,
    ) -> Result<Response<QueryObjectResponse>, Status> {
        self.admit(&request, crate::auth::PermissionScope::Read)?;
        let req = request.into_inner();
        let bytes = crate::rest::hex_decode_32(&req.id_hex)
            .ok_or_else(|| Status::invalid_argument("object id must be 64 hex characters"))?;
        let id = ObjectId(Hash256(bytes));
        let reply = if req.network.is_empty() {
            self.bridge.clone().query_object_async(id).await.map_err(|e| Status::internal(e.to_string()))?
        } else {
            self.multi_network_bridge_for(&req.network)
                .map_err(|e| *e)?
                .query_object_async(id)
                .await
                .map_err(|e| Status::internal(e.to_string()))?
        };
        let Some((value, about)) = reply.value.zip(reply.about) else {
            return Ok(Response::new(QueryObjectResponse::default()));
        };
        Ok(Response::new(QueryObjectResponse {
            found: true,
            value_hex: hex::encode(value),
            owner_hex: about.owner_hex,
            maker_hex: about.maker_hex.unwrap_or_default(),
            kind: about.kind,
            locked: about.locked,
            deleted: about.deleted,
            privacy_level: about.privacy_level,
            version: about.version,
            fingerprint_hex: about.fingerprint_hex,
        }))
    }
}

pub struct GrpcServer {
    config: GrpcConfig,
    bridge: Arc<RestBridge<TcpNodeConnection>>,
    multi_network: Arc<crate::network_routing::MultiNetworkApi>,
    middleware: crate::middleware::MiddlewareStack,
}

impl GrpcServer {
    pub fn new(config: GrpcConfig, node_addr: SocketAddr, router: crate::network_routing::MultiNetworkApi) -> Self {
        Self {
            bridge: Arc::new(crate::rest::bridge_for(config.node_tls_fingerprint, node_addr)),
            config,
            multi_network: Arc::new(router),
            middleware: crate::middleware::MiddlewareStack::default(),
        }
    }

    /// Put API keys and rate limits in front of every call.
    #[must_use]
    pub fn gated(mut self, middleware: crate::middleware::MiddlewareStack) -> Self {
        self.middleware = middleware;
        self
    }

    /// The gRPC server configuration (listen address, TLS credentials).
    pub fn config(&self) -> &GrpcConfig { &self.config }

    /// The socket address this gRPC server binds to.
    pub fn listen_addr(&self) -> SocketAddr { self.config.listen_addr }

    /// Build the tonic service, ready to add to a `tonic::transport::Server`.
    #[must_use]
    pub fn service(&self) -> AevorServer<AevorGrpcService<TcpNodeConnection>> {
        AevorServer::new(
            AevorGrpcService::with_multi_network(self.bridge.clone(), self.multi_network.clone())
                .gated(self.middleware.clone()),
        )
    }

    /// Start the gRPC server and serve until shutdown.
    ///
    /// Real TLS termination (rustls, via tonic's built-in support) when
    /// both `tls_cert`/`tls_key` are set — plaintext gRPC when neither is.
    /// (Unrelated to `node_tls_fingerprint`, the **backend** connection's
    /// TLS, which is real regardless of this setting.)
    ///
    /// # Errors
    /// Returns an error if the server cannot bind to the configured
    /// address, if the certificate/key cannot be read or is invalid, or if
    /// exactly one of `tls_cert`/`tls_key` is set without the other.
    pub async fn serve(&self) -> crate::ApiResult<()> {
        let mut builder = tonic::transport::Server::builder();
        match (&self.config.tls_cert, &self.config.tls_key) {
            (Some(cert_path), Some(key_path)) => {
                let cert_pem = tokio::fs::read(cert_path).await.map_err(|e| {
                    crate::ApiError::InternalError(format!("failed to read TLS certificate '{}': {e}", cert_path.display()))
                })?;
                let key_pem = tokio::fs::read(key_path).await.map_err(|e| {
                    crate::ApiError::InternalError(format!("failed to read TLS key '{}': {e}", key_path.display()))
                })?;
                let identity = tonic::transport::Identity::from_pem(cert_pem, key_pem);
                builder = builder
                    .tls_config(tonic::transport::ServerTlsConfig::new().identity(identity))
                    .map_err(|e| crate::ApiError::InternalError(format!("invalid TLS certificate/key: {e}")))?;
            }
            (None, None) => {}
            _ => {
                return Err(crate::ApiError::InternalError(
                    "tls_cert and tls_key must both be set to enable TLS, or both left unset for plaintext gRPC — exactly one was given".to_string(),
                ));
            }
        }
        builder
            .add_service(self.service())
            .serve(self.config.listen_addr)
            .await
            .map_err(|e| crate::ApiError::InternalError(format!("grpc serve: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aevor_client::exec::SubmitResponse;
    use aevor_client::ClientResult;
    use aevor_core::consensus::SecurityLevel;
    use aevor_core::crypto::{MultiPublicKey, MultiSignature, SignatureSchemeId};
    use aevor_core::primitives::{Address, Amount, ChainId, GasAmount, GasPrice, Nonce, ObjectId as ObjectIdT};
    use aevor_core::privacy::PrivacyLevel;
    use aevor_core::storage::{MerkleProof, MerkleRoot, StorageKey, StorageValue};
    use aevor_core::transaction::{Transaction, TransactionType};

    fn signed_tx_json() -> String {
        let tx = Transaction {
            hash: Hash256::ZERO,
            chain_id: ChainId::MAINNET,
            tx_type: TransactionType::Transfer,
            sender: Address([1u8; 32]),
            sender_public_key: MultiPublicKey::new(SignatureSchemeId::Ed25519, vec![0u8; 32]),
            nonce: Nonce(0),
            inputs: vec![],
            outputs: vec![],
            gas_limit: GasAmount::from_u64(21_000),
            max_gas_price: GasPrice(100),
            value: Amount::ZERO,
            payload: vec![],
            privacy_level: PrivacyLevel::Public,
            metadata: vec![],
        };
        let signed = SignedTransaction {
            transaction: tx,
            signature: MultiSignature::new(SignatureSchemeId::Ed25519, vec![0u8; 64]),
            multi_signatures: vec![],
            privacy_proof: None,
        };
        serde_json::to_string(&signed).unwrap()
    }

    struct FakeConnection {
        verifying: bool,
    }
    impl NodeConnection for FakeConnection {
        fn submit_transaction(&mut self, tx: &SignedTransaction) -> ClientResult<SubmitResponse> {
            Ok(SubmitResponse { admitted: true, tx_hash: tx.transaction.hash })
        }
        fn balance(&self, _address: aevor_core::primitives::Address) -> ClientResult<aevor_core::primitives::Amount> {
            Ok(aevor_core::primitives::Amount::ZERO)
        }
        fn block(&self, _height: u64) -> ClientResult<Option<aevor_client::transport::BlockSummary>> {
            Ok(None)
        }

        fn transaction_status(&self, _hash: aevor_core::primitives::Hash256) -> ClientResult<Option<aevor_core::transaction::TransactionOutcome>> {
            Ok(None)
        }
        fn events_for_transaction(&self, _hash: aevor_core::primitives::Hash256) -> ClientResult<Option<Vec<(u64, u64)>>> {
            Ok(None)
        }
        fn register_tee_provider(&mut self, _req: &aevor_client::transport::SignedTeeProviderRequest) -> ClientResult<bool> {
            Ok(true)
        }

        fn allocate_tee_service(&mut self, req: &aevor_tee::service::TeeServiceRequest) -> ClientResult<aevor_tee::service::TeeServiceResponse> {
            Ok(aevor_tee::service::TeeServiceResponse {
                handle: aevor_tee::service::TeeServiceHandle {
                    id: aevor_core::primitives::Hash256([9u8; 32]),
                    service_type: req.service_type,
                    platform: aevor_core::tee::TeePlatform::IntelSgx,
                    valid_until_round: u64::MAX,
                },
                provider_validator: aevor_core::primitives::Hash256([8u8; 32]),
                platform: aevor_core::tee::TeePlatform::IntelSgx,
                allocated_memory_bytes: req.min_memory_bytes,
                price_per_request_nano: 1,
                quality: aevor_tee::service::ServiceQuality {
                    latency_ms: 1,
                    availability_pct: 100,
                    security_level: req.required_security_level,
                    platform: aevor_core::tee::TeePlatform::IntelSgx,
                    measured_throughput_rps: 0,
                },
            })
        }
        fn query_object(&self, id: ObjectIdT) -> ClientResult<Option<MerkleProof>> {
            if self.verifying {
                let key = vec![1u8];
                let object = aevor_storage::objects::ObjectRecord::new(id, aevor_core::primitives::Address([7; 32]), b"hello-grpc".to_vec());
                let value = object.to_state();
                let root = aevor_core::storage::merkle_leaf_hash(&key, &value);
                Ok(Some(MerkleProof {
                    key: StorageKey(key),
                    value: StorageValue(value),
                    siblings: vec![],
                    root: MerkleRoot(root),
                    is_inclusion: true,
                }))
            } else {
                Ok(Some(MerkleProof {
                    key: StorageKey(vec![1]),
                    value: StorageValue(b"forged".to_vec()),
                    siblings: vec![Hash256([0xAA; 32])],
                    root: MerkleRoot(Hash256([0xBB; 32])),
                    is_inclusion: true,
                }))
            }
        }
    }

    fn service_over(verifying: bool) -> AevorGrpcService<FakeConnection> {
        AevorGrpcService::new(Arc::new(RestBridge::new(FakeConnection { verifying })))
    }

    // --- CAPABILITY ---

    #[tokio::test]
    async fn query_object_returns_the_verified_value() {
        let svc = service_over(true);
        let resp = svc
            .query_object(Request::new(QueryObjectRequest { id_hex: "01".repeat(32), network: String::new() }))
            .await
            .expect("query should succeed");
        let inner = resp.into_inner();
        assert!(inner.found);
        assert_eq!(inner.value_hex, hex::encode(b"hello-grpc"));
    }

    #[tokio::test]
    async fn submit_transaction_forwards_the_transaction() {
        let svc = service_over(true);
        let resp = svc
            .submit_transaction(Request::new(SubmitTransactionRequest {
                signed_transaction_json: signed_tx_json(),
                network: String::new(),
            }))
            .await
            .expect("submit should succeed");
        let inner = resp.into_inner();
        assert!(inner.admitted);
        assert_eq!(inner.tx_hash_hex, hex::encode(Hash256::ZERO.0));
    }

    // --- SECURITY / NEGATIVE ---

    #[tokio::test]
    async fn a_forged_proof_surfaces_as_a_grpc_error_not_a_successful_response() {
        let svc = service_over(false);
        let result = svc
            .query_object(Request::new(QueryObjectRequest { id_hex: "01".repeat(32), network: String::new() }))
            .await;
        assert!(
            result.is_err(),
            "a forged proof must return a gRPC error, never a 'successful' response with bad data"
        );
    }

    #[tokio::test]
    async fn a_malformed_object_id_is_rejected_with_invalid_argument() {
        let svc = service_over(true);
        let result = svc
            .query_object(Request::new(QueryObjectRequest { id_hex: "not-hex".to_string(), network: String::new() }))
            .await;
        match result {
            Err(status) => assert_eq!(status.code(), tonic::Code::InvalidArgument),
            Ok(_) => panic!("expected an InvalidArgument error"),
        }
    }

    #[tokio::test]
    async fn malformed_transaction_json_is_rejected_not_forwarded() {
        let svc = service_over(true);
        let result = svc
            .submit_transaction(Request::new(SubmitTransactionRequest {
                signed_transaction_json: "{not valid json".to_string(),
                network: String::new(),
            }))
            .await;
        match result {
            Err(status) => assert_eq!(status.code(), tonic::Code::InvalidArgument),
            Ok(_) => panic!("expected an InvalidArgument error"),
        }
    }

    #[tokio::test]
    async fn keys_and_scopes_are_enforced_as_on_rest() {
        let (reader, reader_hash) = crate::auth::new_key().unwrap();
        let registry = crate::auth::ApiKeyRegistry::parse(&format!("read {reader_hash}")).unwrap();
        let stack = crate::middleware::MiddlewareStack::builder().with_auth_registry(registry).with_required_key(true).build();
        let service = service_over(true).gated(stack);
        let query = |key: Option<&str>| {
            let mut r = Request::new(QueryObjectRequest { id_hex: "01".repeat(32), network: String::new() });
            if let Some(k) = key {
                r.metadata_mut().insert("x-api-key", k.parse().unwrap());
            }
            r
        };
        assert_eq!(service.query_object(query(None)).await.unwrap_err().code(), tonic::Code::Unauthenticated);
        assert_eq!(service.query_object(query(Some("guess"))).await.unwrap_err().code(), tonic::Code::Unauthenticated);
        assert!(service.query_object(query(Some(&reader))).await.is_ok());
        let mut submit = Request::new(SubmitTransactionRequest { signed_transaction_json: signed_tx_json(), network: String::new() });
        submit.metadata_mut().insert("x-api-key", reader.parse().unwrap());
        assert_eq!(service.submit_transaction(submit).await.unwrap_err().code(), tonic::Code::PermissionDenied);
    }

    #[test]
    fn grpc_server_listen_addr() {
        let cfg = GrpcConfig { listen_addr: "127.0.0.1:9090".parse().unwrap(), tls_cert: None, tls_key: None, node_tls_fingerprint: None };
        let node_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let server = GrpcServer::new(cfg, node_addr, crate::network_routing::MultiNetworkApi::default());
        assert_eq!(server.listen_addr().port(), 9090);
        // service() must produce a real tonic service, not panic or stub out.
        let _ = server.service();
    }

    // ===== serve() — real server-side TLS termination =====

    #[tokio::test]
    async fn grpc_serve_rejects_a_mismatched_tls_cert_key_pair_before_binding() {
        let cfg = GrpcConfig {
            listen_addr: "127.0.0.1:1".parse().unwrap(),
            tls_cert: Some("/tmp/does-not-need-to-exist.pem".into()),
            tls_key: None,
            node_tls_fingerprint: None,
        };
        let server = GrpcServer::new(cfg, "127.0.0.1:1".parse().unwrap(), crate::network_routing::MultiNetworkApi::default());
        let result = server.serve().await;
        let err = result.expect_err("exactly one of tls_cert/tls_key set must be rejected, not silently treated as either 'TLS on' or 'TLS off'");
        assert!(err.to_string().contains("both"), "the error should explain both are required together: {err}");
    }

    #[tokio::test]
    async fn grpc_serve_fails_loudly_with_a_real_error_when_the_cert_file_does_not_exist() {
        let cfg = GrpcConfig {
            listen_addr: "127.0.0.1:1".parse().unwrap(),
            tls_cert: Some("/tmp/aevor-test-genuinely-does-not-exist.pem".into()),
            tls_key: Some("/tmp/aevor-test-genuinely-does-not-exist.key".into()),
            node_tls_fingerprint: None,
        };
        let server = GrpcServer::new(cfg, "127.0.0.1:1".parse().unwrap(), crate::network_routing::MultiNetworkApi::default());
        let result = server.serve().await;
        assert!(result.is_err(), "a nonexistent certificate/key file must be a real, named error, not a panic or a silent plaintext fallback");
    }

    #[tokio::test]
    async fn grpc_serve_still_works_normally_when_neither_tls_field_is_set() {
        let cfg = GrpcConfig { listen_addr: "127.0.0.1:0".parse().unwrap(), tls_cert: None, tls_key: None, node_tls_fingerprint: None };
        let server = GrpcServer::new(cfg, "127.0.0.1:1".parse().unwrap(), crate::network_routing::MultiNetworkApi::default());
        let handle = tokio::spawn(async move { server.serve().await });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!handle.is_finished(), "with neither TLS field set, serve() must actually be running, not returned already");
        handle.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn grpc_serve_genuinely_terminates_real_tls_reachable_by_a_real_client() {
        // Same real-world requirement main() handles for the actual binary:
        // rustls needs an explicit default provider once more than one is
        // linked in (axum-server's tree, pulled in by the REST half of this
        // same crate, links both ring and aws-lc-rs).
        let _ = rustls::crypto::ring::default_provider().install_default();

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_pem = cert.cert.pem();
        let dir = std::env::temp_dir().join(format!("aevor-api-grpc-tls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, &cert_pem).unwrap();
        std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();

        let port = 21_000 + (std::process::id() % 10_000) as u16;
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let cfg = GrpcConfig { listen_addr: addr, tls_cert: Some(cert_path), tls_key: Some(key_path), node_tls_fingerprint: None };
        let server = GrpcServer::new(cfg, "127.0.0.1:1".parse().unwrap(), crate::network_routing::MultiNetworkApi::default());
        let handle = tokio::spawn(async move { server.serve().await });
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        assert!(!handle.is_finished(), "the TLS gRPC server must genuinely be running");

        // A real tonic client, over a real TLS channel, trusting exactly
        // this self-signed certificate — not a bespoke byte-level probe:
        // this is the same client machinery a genuine gRPC caller uses.
        let tls = tonic::transport::ClientTlsConfig::new()
            .ca_certificate(tonic::transport::Certificate::from_pem(&cert_pem))
            .domain_name("localhost");
        let channel = tonic::transport::Channel::from_shared(format!("https://127.0.0.1:{port}"))
            .unwrap()
            .tls_config(tls)
            .unwrap()
            .connect()
            .await
            .expect("a real tonic client must genuinely establish a TLS connection to the real server");
        let mut client = proto::aevor_client::AevorClient::new(channel);
        let result = client
            .query_object(QueryObjectRequest { id_hex: "01".repeat(32), network: String::new() })
            .await;
        // The bridge points at an unreachable backend (127.0.0.1:1), so the
        // RPC itself is expected to fail — what matters here is that the
        // real TLS+HTTP/2 transport succeeded (a Status came back from the
        // server at all, not a transport-level connection error).
        assert!(result.is_err(), "no live backend node — the query itself should fail");
        handle.abort();
    }

    // ===== §17.144 — q7's gRPC extension: the `network` field =====

    fn service_with_router(
        verifying: bool,
        router: crate::network_routing::MultiNetworkApi,
    ) -> AevorGrpcService<FakeConnection> {
        AevorGrpcService::with_multi_network(
            Arc::new(RestBridge::new(FakeConnection { verifying })),
            Arc::new(router),
        )
    }

    #[tokio::test]
    async fn an_empty_network_field_uses_the_primary_bridge_exactly_as_before() {
        let svc = service_with_router(true, crate::network_routing::MultiNetworkApi::default());
        let result = svc
            .query_object(Request::new(QueryObjectRequest { id_hex: "01".repeat(32), network: String::new() }))
            .await;
        assert!(result.is_ok(), "empty network must use the primary (fake) bridge, not fail");
    }

    #[tokio::test]
    async fn a_non_empty_network_with_no_router_configured_fails_clearly() {
        let svc = service_over(true); // AevorGrpcService::new — multi_network is None
        let result = svc
            .query_object(Request::new(QueryObjectRequest { id_hex: "01".repeat(32), network: "testnet".to_string() }))
            .await;
        let err = result.expect_err("a network request with no router configured must fail");
        assert_eq!(err.code(), tonic::Code::NotFound);
    }

    #[tokio::test]
    async fn a_non_empty_network_that_is_not_connected_fails_and_names_the_network() {
        let svc = service_with_router(true, crate::network_routing::MultiNetworkApi::default());
        let result = svc
            .query_object(Request::new(QueryObjectRequest { id_hex: "01".repeat(32), network: "testnet".to_string() }))
            .await;
        let err = result.expect_err("an unconnected network must fail");
        assert_eq!(err.code(), tonic::Code::NotFound);
        assert!(err.message().contains("testnet"), "error should name the specific network: {}", err.message());
    }

    #[tokio::test]
    async fn a_connected_network_is_actually_routed_to_not_treated_as_unconnected() {
        // Same distinguishing-outcome approach as REST's equivalent test:
        // without a live listener, a registered-but-unreachable network must
        // still be treated differently from a genuinely unregistered one.
        let mut router = crate::network_routing::MultiNetworkApi::default();
        router.connect(aevor_client::multi_network::NetworkId::TESTNET, "http://127.0.0.1:1").unwrap();
        let svc = service_with_router(true, router);
        let result = svc
            .query_object(Request::new(QueryObjectRequest { id_hex: "01".repeat(32), network: "testnet".to_string() }))
            .await;
        // Either a real (failed, nothing listening) internal error, or
        // success — anything but the specific "not connected" NotFound this
        // test exists to rule out.
        if let Err(e) = &result {
            assert_ne!(
                e.code(), tonic::Code::NotFound,
                "a registered network must not be treated as unconnected"
            );
        }
    }
}
