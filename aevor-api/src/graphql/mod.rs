//! GraphQL API server.
//!
//! # Why this delegates to `RestBridge` rather than reimplementing anything
//!
//! Submit-and-verify logic (never sign on the caller's behalf, verify every
//! Merkle proof before returning data) already exists, is tested, and is the
//! single source of truth for correctness — [`crate::rest::RestBridge`]. This
//! module's resolvers are a thin translation layer: GraphQL request in,
//! `RestBridge` call, GraphQL response out. There is exactly one place that
//! decides whether a proof is valid or a transaction was forwarded unmodified,
//! and it is not this file.
//!
//! # Why the transaction argument is a JSON string, not a GraphQL input type
//!
//! A [`SignedTransaction`](aevor_core::transaction::SignedTransaction) is a
//! deeply nested Rust type (multi-scheme public keys, multi-signatures,
//! optional privacy proofs) owned by `aevor-core`. Re-deriving that whole
//! graph as GraphQL input types would duplicate the wire format in a second
//! place that could drift from the first — exactly the risk this module's
//! delegation design avoids elsewhere. The mutation instead accepts the same
//! JSON representation the REST `POST /tx` body already uses, and forwards it
//! to the identical deserialize-then-`RestBridge::submit` path.

use std::sync::Arc;

use async_graphql::{Context, EmptySubscription, Error as GqlError, Object, Schema, SimpleObject};

use crate::rest::RestBridge;
use aevor_client::exec::NodeConnection;
use aevor_client::transport::TcpNodeConnection;
use aevor_core::primitives::{Hash256, ObjectId};
use aevor_core::transaction::SignedTransaction;

/// The result of a `submitTransaction` mutation.
#[derive(SimpleObject)]
pub struct SubmitResult {
    pub admitted: bool,
    /// Hex-encoded transaction hash.
    pub tx_hash: String,
}

/// The result of an `object` query.
#[derive(Default, SimpleObject)]
pub struct ObjectResult {
    /// Whether a verified value was found (`false` for a proven absence).
    pub found: bool,
    /// Hex-encoded object value, present only when `found` is `true`.
    pub value_hex: Option<String>,
    pub owner_hex: Option<String>,
    /// The contract whose code alone may change it.
    pub maker_hex: Option<String>,
    /// As text: it may be larger than GraphQL's numbers.
    pub kind: Option<String>,
    pub locked: Option<bool>,
    pub deleted: Option<bool>,
    pub privacy_level: Option<String>,
    /// As text, like `kind`.
    pub version: Option<String>,
    pub fingerprint_hex: Option<String>,
}

/// Generic over [`NodeConnection`] for the same reason [`RestBridge`] and the
/// REST handlers are: production uses [`TcpNodeConnection`] (via
/// [`build_schema`]); tests inject an in-process fake so the resolvers are
/// exercised against real logic without a bound socket.
pub struct Query<C: NodeConnection + Send + Sync + 'static>(std::marker::PhantomData<C>);

#[Object]
impl<C: NodeConnection + Send + Sync + 'static> Query<C> {
    /// Query an object by its 64-character hex id. The returned value's
    /// Merkle proof is verified before this resolver returns — the same
    /// guarantee the REST `GET /object/:id` route makes, via the same
    /// [`RestBridge::query_object_async`].
    async fn object(&self, ctx: &Context<'_>, id: String) -> async_graphql::Result<ObjectResult> {
        let bridge = ctx.data::<Arc<RestBridge<C>>>()?.clone();
        let bytes = crate::rest::hex_decode_32(&id)
            .ok_or_else(|| GqlError::new("object id must be 64 hex characters"))?;
        let reply = bridge
            .query_object_async(ObjectId(Hash256(bytes)))
            .await
            .map_err(|e| GqlError::new(e.to_string()))?;
        let Some((value, about)) = reply.value.zip(reply.about) else { return Ok(ObjectResult::default()) };
        Ok(ObjectResult {
            found: true,
            value_hex: Some(hex::encode(value)),
            owner_hex: Some(about.owner_hex),
            maker_hex: about.maker_hex,
            kind: Some(about.kind.to_string()),
            locked: Some(about.locked),
            deleted: Some(about.deleted),
            privacy_level: Some(about.privacy_level),
            version: Some(about.version.to_string()),
            fingerprint_hex: Some(about.fingerprint_hex),
        })
    }
}

pub struct Mutation<C: NodeConnection + Send + Sync + 'static>(std::marker::PhantomData<C>);

#[Object]
impl<C: NodeConnection + Send + Sync + 'static> Mutation<C> {
    /// Submit an already-signed transaction, given as its JSON serialization
    /// (the same shape as REST's `POST /tx` body's `transaction` field). Never
    /// constructs or signs a transaction on the caller's behalf — identical
    /// guarantee to the REST path, via the same [`RestBridge::submit_async`].
    async fn submit_transaction(
        &self,
        ctx: &Context<'_>,
        signed_transaction_json: String,
    ) -> async_graphql::Result<SubmitResult> {
        // The route asks only for read access, because queries share it.
        let caller = ctx.data_opt::<Option<crate::auth::AuthorizedCaller>>().and_then(Option::as_ref);
        if !crate::auth::may(caller, crate::auth::PermissionScope::Write) {
            return Err(GqlError::new("API key does not have the write scope"));
        }
        let bridge = ctx.data::<Arc<RestBridge<C>>>()?.clone();
        let tx: SignedTransaction = serde_json::from_str(&signed_transaction_json)
            .map_err(|e| GqlError::new(format!("invalid transaction JSON: {e}")))?;
        let reply = bridge.submit_async(tx).await.map_err(|e| GqlError::new(e.to_string()))?;
        Ok(SubmitResult {
            admitted: reply.admitted,
            tx_hash: hex::encode(reply.tx_hash.0),
        })
    }
}

pub type AevorSchema<C> = Schema<Query<C>, Mutation<C>, EmptySubscription>;

/// Build the schema over the real TCP connection, with `bridge` available to
/// every resolver via context data.
#[must_use]
pub fn build_schema(bridge: Arc<RestBridge<TcpNodeConnection>>) -> AevorSchema<TcpNodeConnection> {
    Schema::build(
        Query(std::marker::PhantomData),
        Mutation(std::marker::PhantomData),
        EmptySubscription,
    )
    .limit_complexity(MAX_FIELDS_PER_REQUEST)
    .data(bridge)
    .finish()
}

/// Build the schema over any [`NodeConnection`] implementation (used by tests).
#[must_use]
pub fn build_schema_over<C: NodeConnection + Send + Sync + 'static>(
    bridge: Arc<RestBridge<C>>,
) -> AevorSchema<C> {
    Schema::build(
        Query(std::marker::PhantomData),
        Mutation(std::marker::PhantomData),
        EmptySubscription,
    )
    .limit_complexity(MAX_FIELDS_PER_REQUEST)
    .data(bridge)
    .finish()
}

/// The most fields one request may ask for, so that a single request cannot
/// stand in for thousands and escape the rate limit.
const MAX_FIELDS_PER_REQUEST: usize = 500;

/// `POST /graphql`: run the request as the caller the middleware identified.
pub(crate) async fn handle<C: NodeConnection + Send + Sync + 'static>(
    axum::extract::State(schema): axum::extract::State<AevorSchema<C>>,
    axum::extract::Extension(caller): axum::extract::Extension<Option<crate::auth::AuthorizedCaller>>,
    axum::extract::Json(request): axum::extract::Json<async_graphql::Request>,
) -> axum::extract::Json<async_graphql::Response> {
    axum::extract::Json(schema.execute(request.data(caller)).await)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aevor_client::exec::{NodeConnection, SubmitResponse};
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
                let object = aevor_storage::objects::ObjectRecord::new(id, aevor_core::primitives::Address([7; 32]), b"hello-graphql".to_vec());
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

    fn schema_over(verifying: bool) -> AevorSchema<FakeConnection> {
        let bridge = Arc::new(RestBridge::new(FakeConnection { verifying }));
        build_schema_over(bridge)
    }

    // --- CAPABILITY ---

    #[tokio::test]
    async fn object_query_returns_the_verified_value() {
        let schema = schema_over(true);
        let id = "01".repeat(32);
        let resp = schema
            .execute(format!(r#"{{ object(id: "{id}") {{ found valueHex }} }}"#))
            .await;
        assert!(resp.errors.is_empty(), "unexpected errors: {:?}", resp.errors);
        let json = serde_json::to_value(resp.data).unwrap();
        assert_eq!(json["object"]["found"], true);
        assert_eq!(json["object"]["valueHex"], hex::encode(b"hello-graphql"));
    }

    #[tokio::test]
    async fn submit_transaction_mutation_forwards_the_transaction() {
        let schema = schema_over(true);
        let tx_json = signed_tx_json().replace('"', r#"\""#);
        let query = format!(
            r#"mutation {{ submitTransaction(signedTransactionJson: "{tx_json}") {{ admitted txHash }} }}"#
        );
        let resp = schema.execute(query).await;
        assert!(resp.errors.is_empty(), "unexpected errors: {:?}", resp.errors);
        let json = serde_json::to_value(resp.data).unwrap();
        assert_eq!(json["submitTransaction"]["admitted"], true);
    }

    // --- SECURITY / NEGATIVE ---

    #[tokio::test]
    async fn a_forged_proof_is_never_returned_through_graphql() {
        let schema = schema_over(false);
        let id = "01".repeat(32);
        let resp = schema
            .execute(format!(r#"{{ object(id: "{id}") {{ found valueHex }} }}"#))
            .await;
        assert!(
            !resp.errors.is_empty(),
            "a forged proof must surface as a GraphQL error, not a successful result"
        );
    }

    #[tokio::test]
    async fn a_malformed_object_id_is_rejected_before_reaching_the_bridge() {
        let schema = schema_over(true);
        let resp = schema
            .execute(r#"{ object(id: "not-valid-hex") { found } }"#)
            .await;
        assert!(!resp.errors.is_empty());
    }

    #[tokio::test]
    async fn malformed_transaction_json_is_rejected_not_forwarded() {
        let schema = schema_over(true);
        let resp = schema
            .execute(r#"mutation { submitTransaction(signedTransactionJson: "{not valid json") { admitted } }"#)
            .await;
        assert!(!resp.errors.is_empty());
    }

    #[tokio::test]
    async fn the_graphql_layer_never_signs_on_the_callers_behalf() {
        // Structural guarantee, restated as a value check: the mutation takes
        // only a pre-signed transaction's JSON, never a key or unsigned
        // payload — so the hash that comes back is exactly the caller's tx
        // hash, proving nothing was rebuilt or re-signed in between.
        let schema = schema_over(true);
        let tx_json = signed_tx_json().replace('"', r#"\""#);
        let query = format!(
            r#"mutation {{ submitTransaction(signedTransactionJson: "{tx_json}") {{ admitted txHash }} }}"#
        );
        let resp = schema.execute(query).await;
        let json = serde_json::to_value(resp.data).unwrap();
        assert_eq!(json["submitTransaction"]["txHash"], hex::encode(Hash256::ZERO.0));
    }
}
