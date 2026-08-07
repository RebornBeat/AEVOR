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
    pub tls_cert: Option<std::path::PathBuf>,
    pub tls_key: Option<std::path::PathBuf>,
}

/// The real service implementation. Generic over [`NodeConnection`] — see the
/// module docs for why this is not hardcoded to [`TcpNodeConnection`].
pub struct AevorGrpcService<C: NodeConnection + Send + Sync + 'static> {
    bridge: Arc<RestBridge<C>>,
}

impl<C: NodeConnection + Send + Sync + 'static> AevorGrpcService<C> {
    #[must_use]
    pub fn new(bridge: Arc<RestBridge<C>>) -> Self {
        Self { bridge }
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
        let req = request.into_inner();
        let tx: SignedTransaction = serde_json::from_str(&req.signed_transaction_json)
            .map_err(|e| Status::invalid_argument(format!("invalid transaction JSON: {e}")))?;
        let reply = self
            .bridge
            .submit(&tx)
            .map_err(|e| Status::internal(e.to_string()))?;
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
        let req = request.into_inner();
        let bytes = crate::rest::hex_decode_32(&req.id_hex)
            .ok_or_else(|| Status::invalid_argument("object id must be 64 hex characters"))?;
        let reply = self
            .bridge
            .query_object(ObjectId(Hash256(bytes)))
            .map_err(|e| Status::internal(e.to_string()))?;
        Ok(match reply.value {
            Some(v) => Response::new(QueryObjectResponse { found: true, value_hex: hex::encode(v) }),
            None => Response::new(QueryObjectResponse { found: false, value_hex: String::new() }),
        })
    }
}

pub struct GrpcServer {
    config: GrpcConfig,
    bridge: Arc<RestBridge<TcpNodeConnection>>,
}

impl GrpcServer {
    pub fn new(config: GrpcConfig, node_addr: SocketAddr, _router: crate::network_routing::MultiNetworkApi) -> Self {
        Self { bridge: Arc::new(RestBridge::over_tcp(node_addr)), config }
    }

    /// The gRPC server configuration (listen address, TLS credentials).
    pub fn config(&self) -> &GrpcConfig { &self.config }

    /// The socket address this gRPC server binds to.
    pub fn listen_addr(&self) -> SocketAddr { self.config.listen_addr }

    /// Build the tonic service, ready to add to a `tonic::transport::Server`.
    #[must_use]
    pub fn service(&self) -> AevorServer<AevorGrpcService<TcpNodeConnection>> {
        AevorServer::new(AevorGrpcService::new(self.bridge.clone()))
    }

    /// Start the gRPC server and serve until shutdown.
    ///
    /// # Errors
    /// Returns an error if the server cannot bind to the configured address.
    pub async fn serve(&self) -> crate::ApiResult<()> {
        tonic::transport::Server::builder()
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
            required_security_level: SecurityLevel::Basic,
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
        fn query_object(&self, _id: ObjectIdT) -> ClientResult<Option<MerkleProof>> {
            if self.verifying {
                let key = vec![1u8];
                let value = b"hello-grpc".to_vec();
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
            .query_object(Request::new(QueryObjectRequest { id_hex: "01".repeat(32) }))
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
            .query_object(Request::new(QueryObjectRequest { id_hex: "01".repeat(32) }))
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
            .query_object(Request::new(QueryObjectRequest { id_hex: "not-hex".to_string() }))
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
            }))
            .await;
        match result {
            Err(status) => assert_eq!(status.code(), tonic::Code::InvalidArgument),
            Ok(_) => panic!("expected an InvalidArgument error"),
        }
    }

    #[test]
    fn grpc_server_listen_addr() {
        let cfg = GrpcConfig { listen_addr: "127.0.0.1:9090".parse().unwrap(), tls_cert: None, tls_key: None };
        let node_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let server = GrpcServer::new(cfg, node_addr, crate::network_routing::MultiNetworkApi::default());
        assert_eq!(server.listen_addr().port(), 9090);
        // service() must produce a real tonic service, not panic or stub out.
        let _ = server.service();
    }
}
