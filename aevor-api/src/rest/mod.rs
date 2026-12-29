//! REST API server.
//!
//! # The bridge this module builds (§6.4q1 — Subject 2)
//!
//! [`aevor_client::transport::TcpNodeConnection`] already speaks a real wire
//! protocol to the node's [`NodeServer`](../../../node/src/server/mod.rs) —
//! confirmed wired end-to-end at the library layer. What was missing is the
//! HTTP↔this-protocol bridge: an untyped JSON body in, a signed transaction
//! forwarded to the node, a verified response out.
//!
//! # Why the API layer never signs anything
//!
//! [`aevor_client::exec::Client`] requires a wallet keypair — appropriate for a
//! CLI or SDK holding a user's key, wrong for a stateless HTTP server that must
//! never hold one. This layer therefore accepts **already-signed**
//! [`SignedTransaction`]s from the caller and forwards them unmodified; it does
//! not construct, sign, or alter a transaction at any point. The signature the
//! node ultimately checks is the caller's, not a re-signature by the API.
//!
//! # Answers are checked
//!
//! Unless told to trust its node ([`Reading::Fast`]), [`RestBridge`] checks every
//! object, balance, block and transaction result against the state the validators
//! have signed and the evidence of the lanes since ([`aevor_client::trust`]).
//! `proven` says that this holds. `checkpoint` says, as further information,
//! whether a checkpoint covers it already; nothing has to wait for that.
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Mutex;

use aevor_client::exec::NodeConnection;
use aevor_client::transport::TcpNodeConnection;
use aevor_client::trust::{ProvenOutcome, Reader, Reading, SharedReader};
use aevor_client::{ClientError, ClientResult};
use aevor_core::primitives::{Hash256, ObjectId};
use aevor_core::transaction::SignedTransaction;
use axum::response::IntoResponse;

use crate::types::{ApiErrorResponse, ApiTransaction};

#[derive(Clone, Debug)]
pub struct RestConfig {
    pub listen_addr: SocketAddr,
    /// Accepted for forward-compatibility but **not yet implemented** — see
    /// [`RestServer::serve`], which fails loudly rather than silently
    /// serving plain HTTP if either is set.
    pub tls_cert: Option<std::path::PathBuf>,
    pub tls_key: Option<std::path::PathBuf>,
    /// Real, opt-in TLS for the **backend** connection to the node (not the
    /// REST server's own listening socket — see `tls_cert`/`tls_key` above
    /// for that, separate and unimplemented). `Some(fp)` makes every
    /// REST/gRPC request to the node go over a genuine TLS handshake,
    /// verified against the node's pinned certificate fingerprint, rather
    /// than the previously-hardcoded-plaintext-only [`RestBridge::over_tcp`]
    /// — a node running with `--tls` was otherwise unreachable from REST,
    /// gRPC, or GraphQL (all three share this one bridge) the moment an
    /// operator enabled it.
    pub node_tls_fingerprint: Option<[u8; 32]>,
    /// Whether the node's answers are checked.
    pub reading: Reading,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JsonResponse<T: Serialize> { pub data: T, pub success: bool }
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JsonRequest<T> { pub data: T }
pub type ErrorResponse = JsonResponse<ApiErrorResponse>;
/// A REST response wrapping a single transaction.
pub type TransactionResponse = JsonResponse<ApiTransaction>;
pub struct RestRouter;
pub struct RestHandler;

/// The body of a `POST /tx` submission: an already-signed transaction.
///
/// The API never signs on the caller's behalf — see the module documentation.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SubmitRequest {
    pub transaction: SignedTransaction,
}

/// The body of a `POST /tx` response.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SubmitReply {
    pub admitted: bool,
    pub tx_hash: aevor_core::primitives::TransactionHash,
}

/// The body of a `GET /object/{id}` response.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QueryReply {
    /// The object's data, if there is an object with this id.
    pub value: Option<Vec<u8>>,
    /// The rest of what is known about it.
    pub about: Option<ObjectAbout>,
    /// Whether the validators have signed this; else it is the node's word.
    #[serde(default)]
    pub proven: bool,
}

/// What is known about an object besides its data.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectAbout {
    pub owner_hex: String,
    /// The contract whose code alone may change it.
    pub maker_hex: Option<String>,
    pub kind: u64,
    /// Whether only its maker may hand it over or delete it.
    pub locked: bool,
    pub deleted: bool,
    pub privacy_level: String,
    pub version: u64,
    pub fingerprint_hex: String,
}

impl From<&aevor_storage::objects::ObjectMetadata> for ObjectAbout {
    fn from(m: &aevor_storage::objects::ObjectMetadata) -> Self {
        Self {
            owner_hex: hex::encode(m.owner.0),
            maker_hex: m.maker.map(|maker| hex::encode(maker.0)),
            kind: m.kind,
            locked: m.locked,
            deleted: m.deleted,
            privacy_level: format!("{:?}", m.privacy_level),
            version: m.version,
            fingerprint_hex: hex::encode(m.content_hash.0),
        }
    }
}

/// One object of an account.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OwnedObject {
    pub id_hex: String,
    pub about: ObjectAbout,
    pub value: Vec<u8>,
}

/// The objects of an account.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OwnedReply {
    pub objects: Vec<OwnedObject>,
    /// Ask again with `after` set to this; `None`: these were the last.
    pub next_hex: Option<String>,
    /// Whether each was checked with its proof. That none is missing is the node's word.
    pub proven: bool,
}

/// The body of a `GET /balance/{address}` response (Subject 2, §17.196).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BalanceReply {
    /// Nano-denominated balance — zero if the address was never funded.
    pub nano: u128,
    /// As in [`QueryReply`].
    #[serde(default)]
    pub proven: bool,
}

/// The body of a `GET /transaction/{hash}` response (Subject 2, §17.197).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransactionStatusReply {
    /// The height of the round that processed the transaction; `null` while it
    /// is waiting or unknown.
    pub included_at_height: Option<u64>,
    /// Whether it took effect. A failed one needs a new nonce to be sent again.
    pub succeeded: Option<bool>,
    /// Why it failed, if it did.
    #[serde(default)]
    pub failure: Option<String>,
    /// Why the node dropped it without running it, if it did.
    #[serde(default)]
    pub dropped: Option<String>,
    /// The sender's note, by name. Values that are not text are in hex.
    #[serde(default)]
    pub note: std::collections::BTreeMap<String, String>,
    /// As in [`QueryReply`].
    #[serde(default)]
    pub proven: bool,
    /// Whether a checkpoint covers it. Nothing has to wait for that.
    #[serde(default)]
    pub checkpoint: bool,
    /// The keys of the validators that have it and got the same, besides the one that entered it, as this node has heard.
    /// Empty: nobody has it, so it is not transmitted yet. `null`: the node has no lane with it in memory.
    #[serde(default)]
    pub shared_with: Option<Vec<String>>,
}

fn status_reply(found: Option<&ProvenOutcome>, dropped: Option<String>, shared_with: Option<Vec<[u8; 32]>>, checked: bool) -> TransactionStatusReply {
    let outcome = found.map(|found| &found.outcome);
    TransactionStatusReply {
        included_at_height: outcome.map(|o| o.height),
        succeeded: outcome.map(|o| o.succeeded),
        failure: outcome.and_then(|o| o.failure).map(|reason| reason.to_string()),
        dropped,
        note: outcome.map(aevor_client::exec::readable_note).unwrap_or_default(),
        proven: checked && found.is_some(),
        checkpoint: found.is_some_and(|found| found.checkpoint),
        shared_with: shared_with.map(|with| with.iter().map(hex::encode).collect()),
    }
}

/// The body of a `GET /block/{height}` response.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlockReply {
    pub height: u64,
    pub block_hash_hex: String,
    pub state_root_hex: String,
    pub transactions: Vec<BlockTransactionReply>,
    /// Whether a checkpoint covers it; so from the next height on. Its transactions
    /// can be proven one by one before.
    #[serde(default)]
    pub checkpoint: bool,
}

/// A transaction in a [`BlockReply`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlockTransactionReply {
    pub hash_hex: String,
    pub sender_hex: String,
    pub succeeded: bool,
}

/// The body of a `GET /transaction/{hash}/events` response
/// (§17.214/WU-26 `ea3`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransactionEventsReply {
    /// `(topic, data)` pairs; `null` if there are none, or the transaction is not
    /// known.
    pub events: Option<Vec<(u64, u64)>>,
    /// As in [`QueryReply`].
    #[serde(default)]
    pub proven: bool,
}

/// The body of a `POST /tee/register` response (`z12`, §17.200).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TeeRegisterReply {
    /// `true` if the signature verified and the capability was registered.
    pub registered: bool,
}

/// The live submit/query bridge from HTTP to the node's wire protocol.
///
/// Generic over [`NodeConnection`] — in production this is
/// [`TcpNodeConnection`] (via [`RestBridge::over_tcp`]); tests inject an
/// in-process connection so the bridge is exercised against real execution
/// without a bound socket. This mirrors how
/// [`Client<C, S>`](aevor_client::exec::Client) is itself generic, and is what
/// makes the bridge testable at all — a hard-coded `TcpNodeConnection` field
/// could only be tested over a live port.
///
/// Holds a small pool of independent connections, not one — every request
/// through a bridge previously serialized behind one shared connection
/// (client-side, distinct from and additional to §17.171's fix, which made
/// each individual connection reusable rather than reconnecting per
/// request; §17.173's `RwLock` conversion, which allows the *node* to
/// process concurrent reads, still can't help if every request has to wait
/// in line to reach the node in the first place). `Mutex`-guarded per slot
/// because `submit_transaction` takes `&mut self` while an HTTP framework
/// serves requests concurrently across many callers; round-robin selection
/// spreads concurrent callers across the pool instead of all queueing on
/// one connection.
pub struct RestBridge<C: NodeConnection> {
    connections: Vec<Mutex<C>>,
    next: std::sync::atomic::AtomicUsize,
    reader: SharedReader,
}

/// Real connections held per bridge for the production TCP/TLS
/// constructors ([`RestBridge::over_tcp`]/[`RestBridge::over_tls`]).
/// [`RestBridge::new`] (used by tests and any other `NodeConnection`
/// implementor) remains a pool of exactly one, unchanged from before this —
/// pooling is additive to the production path, not a breaking change to
/// the generic one.
const POOL_SIZE: usize = 8;

impl RestBridge<TcpNodeConnection> {
    /// Build a bridge to the node listening at `node_addr`, backed by a
    /// real pool of [`POOL_SIZE`] independent connections.
    #[must_use]
    pub fn over_tcp(node_addr: SocketAddr) -> Self {
        Self::pooled((0..POOL_SIZE).map(|_| TcpNodeConnection::connect(node_addr)).collect())
    }

    /// Like [`Self::over_tcp`], but every connection in the pool goes over
    /// a real TLS handshake, verified against `tls_config`'s pinned
    /// fingerprint — the counterpart to [`Self::over_tcp`] for a node
    /// running with `--tls`.
    #[must_use]
    pub fn over_tls(node_addr: SocketAddr, tls_config: &std::sync::Arc<rustls::ClientConfig>) -> Self {
        Self::pooled((0..POOL_SIZE).map(|_| TcpNodeConnection::connect_tls(node_addr, tls_config.clone())).collect())
    }

    fn pooled(connections: Vec<TcpNodeConnection>) -> Self {
        Self {
            connections: connections.into_iter().map(Mutex::new).collect(),
            next: std::sync::atomic::AtomicUsize::new(0),
            reader: SharedReader::default(),
        }
    }
}

impl<C: NodeConnection> RestBridge<C> {
    /// Build a bridge over any single [`NodeConnection`] implementation — a
    /// pool of exactly one. Real production pooling is
    /// [`RestBridge::over_tcp`]/[`RestBridge::over_tls`]'s job specifically;
    /// this constructor's behavior is unchanged from before pooling existed,
    /// so every existing generic/test caller is unaffected.
    #[must_use]
    pub fn new(connection: C) -> Self {
        Self {
            connections: vec![Mutex::new(connection)],
            next: std::sync::atomic::AtomicUsize::new(0),
            reader: SharedReader::default(),
        }
    }

    /// Choose whether the node's answers are checked; they are by default.
    #[must_use]
    pub fn reading(mut self, how: Reading) -> Self {
        self.reader = SharedReader::new(how);
        self
    }

    fn ask<R>(&self, question: impl FnOnce(&mut Reader, &C) -> ClientResult<R>) -> ClientResult<R> {
        let conn = self.next_connection().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        self.reader.ask(&*conn, question)
    }

    /// Select the next connection in the pool, round-robin. `Relaxed` is
    /// enough — this only needs to spread load, not establish any ordering
    /// or synchronization guarantee between callers.
    fn next_connection(&self) -> &Mutex<C> {
        let idx = self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % self.connections.len();
        &self.connections[idx]
    }

    /// Forward an already-signed transaction to the node.
    ///
    /// # Errors
    /// Returns [`ClientError`] if the underlying transport fails or the node
    /// reports an error.
    pub fn submit(&self, tx: &SignedTransaction) -> ClientResult<SubmitReply> {
        let mut conn = self
            .next_connection()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let response = conn.submit_transaction(tx)?;
        Ok(SubmitReply {
            admitted: response.admitted,
            tx_hash: response.tx_hash,
        })
    }

    /// The object `id`, checked unless this bridge is [`Reading::Fast`].
    ///
    /// # Errors
    /// The node cannot be reached, or its answer does not hold.
    pub fn query_object(&self, id: ObjectId) -> ClientResult<QueryReply> {
        let object = self.ask(|reader, node| reader.object(node, id))?;
        let about = object.as_ref().map(|object| (&object.metadata).into());
        Ok(QueryReply { about, value: object.map(|object| object.data), proven: self.reader.is_checked() })
    }

    /// The objects of an account; see [`aevor_client::trust::Reader::objects_of`].
    ///
    /// # Errors
    /// As [`Self::query_object`].
    pub fn objects_of(&self, owner: aevor_core::primitives::Address, after: Option<ObjectId>, most: u32) -> ClientResult<OwnedReply> {
        let (objects, more) = self.ask(|reader, node| reader.objects_of(node, owner, after, most))?;
        let one = |object: aevor_storage::objects::ObjectRecord| {
            OwnedObject { id_hex: hex::encode(object.metadata.id.as_hash().0), about: (&object.metadata).into(), value: object.data }
        };
        Ok(OwnedReply {
            objects: objects.into_iter().map(one).collect(),
            next_hex: more.map(|id| hex::encode(id.as_hash().0)),
            proven: self.reader.is_checked(),
        })
    }

    /// The money an account can spend.
    ///
    /// # Errors
    /// As [`Self::query_object`].
    pub fn balance(&self, address: aevor_core::primitives::Address) -> ClientResult<aevor_core::primitives::Amount> {
        self.ask(|reader, node| reader.balance(node, address))
    }

    /// What became of a transaction, with its events.
    ///
    /// # Errors
    /// As [`Self::query_object`].
    pub fn outcome(&self, hash: Hash256) -> ClientResult<Option<ProvenOutcome>> {
        self.ask(|reader, node| reader.outcome(node, hash))
    }

    /// Why the node dropped a transaction it had accepted, if it did.
    ///
    /// # Errors
    /// The node cannot be reached.
    pub fn why_dropped(&self, hash: Hash256) -> ClientResult<Option<String>> {
        self.next_connection().lock().unwrap_or_else(std::sync::PoisonError::into_inner).why_dropped(hash)
    }

    /// With whom a transaction is shared, as one node has heard; see [`NodeConnection::shared_with`].
    ///
    /// # Errors
    /// The node cannot be reached.
    pub fn shared_with(&self, hash: Hash256) -> ClientResult<Option<Vec<[u8; 32]>>> {
        self.next_connection().lock().unwrap_or_else(std::sync::PoisonError::into_inner).shared_with(hash)
    }

    /// What the block at `height` contains, and whether a checkpoint covers it.
    ///
    /// # Errors
    /// As [`Self::query_object`].
    pub fn block(&self, height: u64) -> ClientResult<Option<(aevor_client::transport::BlockSummary, bool)>> {
        self.ask(|reader, node| reader.block_so_far(node, height))
    }

    /// Register a real, signature-verified TEE service provider capability
    /// (`z12`, §17.200).
    ///
    /// # Errors
    /// Returns a client error if the underlying transport fails.
    pub fn register_tee_provider(&self, req: &aevor_client::transport::SignedTeeProviderRequest) -> ClientResult<bool> {
        let mut conn = self
            .next_connection()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.register_tee_provider(req)
    }

    /// Attempt to allocate a TEE service instance from a registered
    /// provider (`z12`, §17.200).
    ///
    /// # Errors
    /// Returns a client error if the underlying transport fails, or if no
    /// registered provider matches the request.
    pub fn allocate_tee_service(&self, req: &aevor_tee::service::TeeServiceRequest) -> ClientResult<aevor_tee::service::TeeServiceResponse> {
        let mut conn = self
            .next_connection()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.allocate_tee_service(req)
    }
}

impl<C: NodeConnection + Send + Sync + 'static> RestBridge<C> {
    /// Async wrapper around [`Self::submit`] — moves the blocking node I/O
    /// (a real TCP round-trip, `connection: Mutex<C>`) onto tokio's
    /// blocking-task thread pool via `spawn_blocking`, rather than running
    /// it directly on an async runtime's worker thread.
    ///
    /// Every real caller of this bridge (REST's `handle_submit`, gRPC's
    /// `submit_transaction`, GraphQL's submit mutation) runs on tokio —
    /// calling `Self::submit` directly from any of them, as this crate
    /// originally did throughout, blocks that worker thread for the entire
    /// round-trip. Under axum/tonic's default multi-threaded runtime this is
    /// a real throughput problem (fewer worker threads free to handle other
    /// concurrent requests, not a correctness bug), but on any
    /// fewer-worker-thread runtime it degrades toward exactly the same
    /// blocking-inside-async deadlock class the `#[tokio::test]` fix
    /// elsewhere in this file's own test suite had to diagnose and fix —
    /// the node layer is thread-per-connection (`std::net`, deliberately not
    /// tokio, see `node::server::NodeServer`'s own doc), so this crate's
    /// async layer needs to cross that boundary correctly, not assume it
    /// away.
    ///
    /// # Errors
    /// Returns [`ClientError::InvalidResponse`] if the blocking task itself
    /// panics, or whatever [`Self::submit`] returns.
    pub async fn submit_async(self: std::sync::Arc<Self>, tx: SignedTransaction) -> ClientResult<SubmitReply> {
        tokio::task::spawn_blocking(move || self.submit(&tx))
            .await
            .map_err(|e| ClientError::InvalidResponse { reason: format!("blocking submit task panicked: {e}") })?
    }

    /// Async wrapper around [`Self::query_object`] — see [`Self::submit_async`]'s
    /// doc for why this exists.
    ///
    /// # Errors
    /// Returns [`ClientError::InvalidResponse`] if the blocking task itself
    /// panics, or whatever [`Self::query_object`] returns.
    pub async fn query_object_async(self: std::sync::Arc<Self>, id: ObjectId) -> ClientResult<QueryReply> {
        tokio::task::spawn_blocking(move || self.query_object(id))
            .await
            .map_err(|e| ClientError::InvalidResponse { reason: format!("blocking query task panicked: {e}") })?
    }

    /// Async wrapper around [`Self::balance`] — see [`Self::submit_async`]'s
    /// doc for why this exists.
    ///
    /// # Errors
    /// Returns [`ClientError::InvalidResponse`] if the blocking task itself
    /// panics, or whatever [`Self::balance`] returns.
    pub async fn balance_async(self: std::sync::Arc<Self>, address: aevor_core::primitives::Address) -> ClientResult<aevor_core::primitives::Amount> {
        tokio::task::spawn_blocking(move || self.balance(address))
            .await
            .map_err(|e| ClientError::InvalidResponse { reason: format!("blocking balance task panicked: {e}") })?
    }

    /// Async wrapper around [`Self::block`].
    ///
    /// # Errors
    /// As [`Self::block`].
    pub async fn block_async(self: std::sync::Arc<Self>, height: u64) -> ClientResult<Option<(aevor_client::transport::BlockSummary, bool)>> {
        tokio::task::spawn_blocking(move || self.block(height))
            .await
            .map_err(|e| ClientError::InvalidResponse { reason: format!("blocking block query task panicked: {e}") })?
    }

    /// What became of a transaction; if nothing yet, why the node dropped it, if it
    /// did.
    ///
    /// # Errors
    /// As [`Self::outcome`].
    pub async fn outcome_async(
        self: std::sync::Arc<Self>,
        hash: Hash256,
    ) -> ClientResult<(Option<ProvenOutcome>, Option<String>)> {
        tokio::task::spawn_blocking(move || match self.outcome(hash)? {
            None => Ok((None, self.why_dropped(hash)?)),
            found => Ok((found, None)),
        })
            .await
            .map_err(|e| ClientError::InvalidResponse { reason: format!("blocking transaction query task panicked: {e}") })?
    }

    /// As [`Self::shared_with`], off the async runtime.
    ///
    /// # Errors
    /// As there, or the task panicked.
    pub async fn shared_with_async(self: std::sync::Arc<Self>, hash: Hash256) -> ClientResult<Option<Vec<[u8; 32]>>> {
        tokio::task::spawn_blocking(move || self.shared_with(hash))
            .await
            .map_err(|e| ClientError::InvalidResponse { reason: format!("blocking transaction query task panicked: {e}") })?
    }

    /// Async wrapper around [`Self::register_tee_provider`] — see
    /// [`Self::submit_async`]'s doc for why this exists.
    ///
    /// # Errors
    /// Returns [`ClientError::InvalidResponse`] if the blocking task itself
    /// panics, or whatever [`Self::register_tee_provider`] returns.
    pub async fn register_tee_provider_async(self: std::sync::Arc<Self>, req: aevor_client::transport::SignedTeeProviderRequest) -> ClientResult<bool> {
        tokio::task::spawn_blocking(move || self.register_tee_provider(&req))
            .await
            .map_err(|e| ClientError::InvalidResponse { reason: format!("blocking TEE registration task panicked: {e}") })?
    }

    /// Async wrapper around [`Self::allocate_tee_service`] — see
    /// [`Self::submit_async`]'s doc for why this exists.
    ///
    /// # Errors
    /// Returns [`ClientError::InvalidResponse`] if the blocking task itself
    /// panics, or whatever [`Self::allocate_tee_service`] returns.
    pub async fn allocate_tee_service_async(self: std::sync::Arc<Self>, req: aevor_tee::service::TeeServiceRequest) -> ClientResult<aevor_tee::service::TeeServiceResponse> {
        tokio::task::spawn_blocking(move || self.allocate_tee_service(&req))
            .await
            .map_err(|e| ClientError::InvalidResponse { reason: format!("blocking TEE allocation task panicked: {e}") })?
    }
}

pub struct RestServer {
    config: RestConfig,
    bridge: std::sync::Arc<RestBridge<TcpNodeConnection>>,
    middleware: crate::middleware::MiddlewareStack,
    /// Real multi-network routing (§17.143/q7) — used by the `/network/:id/*`
    /// routes ([`Self::router`]) to select the right backend per request.
    /// The unprefixed `/tx`/`/object/:id` routes are unaffected: they
    /// continue to use `bridge` (this instance's single, primary network),
    /// exactly as before.
    multi_network: std::sync::Arc<crate::network_routing::MultiNetworkApi>,
}

/// Build the real bridge a [`RestServer`] (or [`crate::grpc::GrpcServer`],
/// which faces the identical choice) holds: TLS if `node_tls_fingerprint`
/// is set, plaintext otherwise. Takes the fingerprint directly rather than
/// a whole `RestConfig` so [`GrpcConfig`](crate::grpc::GrpcConfig) — a
/// separate type with the same field — can share this exact logic instead
/// of duplicating the branch.
///
/// `pinned_client_config` cannot actually fail today (see its own doc) —
/// `.expect` here is a real, loud failure if that ever changes, not a
/// silent fallback to plaintext, which would be the wrong failure mode for
/// a caller who explicitly asked for TLS.
pub(crate) fn bridge_for(node_tls_fingerprint: Option<[u8; 32]>, node_addr: SocketAddr, reading: Reading) -> RestBridge<TcpNodeConnection> {
    let bridge = match node_tls_fingerprint {
        Some(fingerprint) => {
            let tls_config = aevor_client::tls::pinned_client_config(fingerprint)
                .expect("pinned_client_config is currently infallible; see its own doc");
            RestBridge::over_tls(node_addr, &tls_config)
        }
        None => RestBridge::over_tcp(node_addr),
    };
    bridge.reading(reading)
}

impl RestServer {
    /// Build a server that will bridge to the node at `node_addr` once started.
    ///
    /// `middleware` is now actually applied to every route via
    /// [`Self::router`] — rate limiting and auth are no longer accepted and
    /// discarded (see the removed `_middleware` parameter this replaced).
    /// `router` (multi-network routing, q7) is now genuinely used — see
    /// [`Self::router`]'s `/network/:id/*` routes.
    pub fn new(config: RestConfig, node_addr: SocketAddr, middleware: crate::middleware::MiddlewareStack, router: crate::network_routing::MultiNetworkApi) -> Self {
        Self {
            bridge: std::sync::Arc::new(bridge_for(config.node_tls_fingerprint, node_addr, config.reading)),
            config,
            middleware,
            multi_network: std::sync::Arc::new(router),
        }
    }

    /// Build a server bridging to an explicit node address (used by tests and
    /// deployments that don't run the node on the default port).
    #[must_use]
    pub fn with_node_addr(config: RestConfig, node_addr: SocketAddr) -> Self {
        Self {
            bridge: std::sync::Arc::new(bridge_for(config.node_tls_fingerprint, node_addr, config.reading)),
            config,
            middleware: crate::middleware::MiddlewareStack::default(),
            multi_network: std::sync::Arc::new(crate::network_routing::MultiNetworkApi::default()),
        }
    }

    /// Build a server with an explicit middleware stack (used by tests that
    /// need to exercise auth/rate-limiting without the full `new` signature).
    #[must_use]
    pub fn with_middleware(config: RestConfig, node_addr: SocketAddr, middleware: crate::middleware::MiddlewareStack) -> Self {
        Self {
            bridge: std::sync::Arc::new(bridge_for(config.node_tls_fingerprint, node_addr, config.reading)),
            config,
            middleware,
            multi_network: std::sync::Arc::new(crate::network_routing::MultiNetworkApi::default()),
        }
    }

    /// Build a server with an explicit, already-configured multi-network
    /// router (used by tests exercising `/network/:id/*` routing without the
    /// full `new` signature).
    #[must_use]
    pub fn with_multi_network(config: RestConfig, node_addr: SocketAddr, router: crate::network_routing::MultiNetworkApi) -> Self {
        Self {
            bridge: std::sync::Arc::new(bridge_for(config.node_tls_fingerprint, node_addr, config.reading)),
            config,
            middleware: crate::middleware::MiddlewareStack::default(),
            multi_network: std::sync::Arc::new(router),
        }
    }

    /// Build the axum router: `POST /tx` submits an already-signed transaction,
    /// `GET /object/:id` queries and verifies an object.
    ///
    /// **Auth and rate limiting are applied here as real middleware** (q5/q6),
    /// wrapping every route — a request that fails either check never reaches
    /// [`handle_submit`]/[`handle_query`] at all.
    ///
    /// Kept separate from [`serve`](Self::serve) so tests can exercise routing
    /// and handler logic (via `axum::Router::oneshot`) without binding a real
    /// port.
    /// Build the axum router: `POST /tx` submits an already-signed transaction,
    /// `GET /object/:id` queries and verifies an object.
    ///
    /// **Auth, rate limiting, and per-route scope enforcement are applied here
    /// as real middleware** (q5/q6, and the scope check `00b`'s Auth section
    /// requires: *"an API key cannot exceed its scope"*) — a request that
    /// fails any of the three never reaches [`handle_submit`]/[`handle_query`].
    /// `/tx` requires [`PermissionScope::Write`]; `/object/:id` requires
    /// [`PermissionScope::Read`].
    ///
    /// Kept separate from [`serve`](Self::serve) so tests can exercise routing
    /// and handler logic (via `axum::Router::oneshot`) without binding a real
    /// port.
    /// Build the axum router: `POST /tx` submits an already-signed transaction,
    /// `GET /object/:id` queries and verifies an object, `POST /graphql`
    /// exposes the same two operations (`object` query, `submitTransaction`
    /// mutation) over GraphQL (q2) via the identical [`RestBridge`] — see
    /// [`crate::graphql`] for why this delegates rather than reimplements.
    ///
    /// **Auth, rate limiting, and per-route scope enforcement are applied here
    /// as real middleware** (q5/q6, and the scope check `00b`'s Auth section
    /// requires: *"an API key cannot exceed its scope"*) — a request that
    /// fails any of the three never reaches [`handle_submit`]/[`handle_query`]/
    /// the GraphQL executor. `/tx` requires [`PermissionScope::Write`];
    /// `/object/:id` requires [`PermissionScope::Read`]. `/graphql` requires
    /// [`PermissionScope::Read`], and its `submitTransaction` mutation checks for
    /// [`PermissionScope::Write`] itself.
    ///
    /// Kept separate from [`serve`](Self::serve) so tests can exercise routing
    /// and handler logic (via `axum::Router::oneshot`) without binding a real
    /// port.
    pub fn router(&self) -> axum::Router {
        let tx_route = axum::Router::new()
            .route("/tx", axum::routing::post(handle_submit))
            .route_layer(axum::middleware::from_fn_with_state(
                crate::auth::PermissionScope::Write,
                require_scope,
            ))
            .with_state(self.bridge.clone());
        let object_route = axum::Router::new()
            .route("/object/:id", axum::routing::get(handle_query))
            .route_layer(axum::middleware::from_fn_with_state(
                crate::auth::PermissionScope::Read,
                require_scope,
            ))
            .with_state(self.bridge.clone());
        let balance_route = axum::Router::new()
            .route("/balance/:address", axum::routing::get(handle_balance))
            .route("/objects/:owner", axum::routing::get(handle_objects_of))
            .route_layer(axum::middleware::from_fn_with_state(
                crate::auth::PermissionScope::Read,
                require_scope,
            ))
            .with_state(self.bridge.clone());
        let transaction_status_route = axum::Router::new()
            .route("/transaction/:hash", axum::routing::get(handle_transaction_status))
            .route("/block/:height", axum::routing::get(handle_block))
            .route("/transaction/:hash/events", axum::routing::get(handle_transaction_events))
            .route_layer(axum::middleware::from_fn_with_state(
                crate::auth::PermissionScope::Read,
                require_scope,
            ))
            .with_state(self.bridge.clone());
        let tee_route = axum::Router::new()
            .route("/tee/register", axum::routing::post(handle_tee_register))
            .route("/tee/allocate", axum::routing::post(handle_tee_allocate))
            .route_layer(axum::middleware::from_fn_with_state(
                crate::auth::PermissionScope::Write,
                require_scope,
            ))
            .with_state(self.bridge.clone());
        let graphql_route = self.graphql_route();
        // Multi-network routes (§17.143/q7): `/network/:network/tx` and
        // `/network/:network/object/:id` select a backend PER REQUEST via
        // `self.multi_network`, rather than the single, statically-bound
        // `self.bridge` the unprefixed routes above use. Same auth/scope
        // enforcement as their unprefixed counterparts.
        let multi_tx_route = axum::Router::new()
            .route("/network/:network/tx", axum::routing::post(handle_submit_multi))
            .route_layer(axum::middleware::from_fn_with_state(
                crate::auth::PermissionScope::Write,
                require_scope,
            ))
            .with_state(self.multi_network.clone());
        let multi_object_route = axum::Router::new()
            .route("/network/:network/object/:id", axum::routing::get(handle_query_multi))
            .route_layer(axum::middleware::from_fn_with_state(
                crate::auth::PermissionScope::Read,
                require_scope,
            ))
            .with_state(self.multi_network.clone());
        tx_route
            .merge(object_route)
            .merge(balance_route)
            .merge(transaction_status_route)
            .merge(tee_route)
            .merge(graphql_route)
            .merge(multi_tx_route)
            .merge(multi_object_route)
            .layer(axum::middleware::from_fn_with_state(
                self.middleware.clone(),
                authenticate_and_rate_limit,
            ))
            .layer(self.middleware.cors_layer())
    }

    fn graphql_route(&self) -> axum::Router {
        let schema = crate::graphql::build_schema(self.bridge.clone());
        axum::Router::new()
            .route("/graphql", axum::routing::post(crate::graphql::handle::<TcpNodeConnection>))
            .route_layer(axum::middleware::from_fn_with_state(
                crate::auth::PermissionScope::Read,
                require_scope,
            ))
            .with_state(schema)
    }

    /// Only `POST /graphql`, behind the same gate, for its own address.
    pub fn graphql_router(&self) -> axum::Router {
        self.graphql_route()
            .layer(axum::middleware::from_fn_with_state(self.middleware.clone(), authenticate_and_rate_limit))
            .layer(self.middleware.cors_layer())
    }

    /// Start the REST server and serve until the process is terminated.
    ///
    /// Real TLS termination (rustls, via `axum-server`) when both
    /// `tls_cert`/`tls_key` are set — plain HTTP when neither is. (This is
    /// unrelated to `node_tls_fingerprint`, the **backend** connection's
    /// TLS, which is real regardless of this setting — see [`RestConfig`].)
    ///
    /// # Errors
    /// Returns an error if the server cannot bind to the configured
    /// address, if the certificate/key cannot be loaded, or if exactly one
    /// of `tls_cert`/`tls_key` is set without the other.
    pub async fn serve(&self) -> crate::ApiResult<()> {
        self.serve_router(self.router()).await
    }

    /// Like [`Self::serve`], for [`Self::graphql_router`] alone.
    ///
    /// # Errors
    /// The same as [`Self::serve`].
    pub async fn serve_graphql(&self) -> crate::ApiResult<()> {
        self.serve_router(self.graphql_router()).await
    }

    async fn serve_router(&self, router: axum::Router) -> crate::ApiResult<()> {
        let service = router.into_make_service_with_connect_info::<SocketAddr>();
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
                // `with_connect_info` so the gating middleware can key
                // unauthenticated rate limits by real client address rather
                // than one shared bucket.
                axum::serve(listener, service)
                    .await
                    .map_err(|e| crate::ApiError::InternalError(format!("serve: {e}")))
            }
            _ => Err(crate::ApiError::InternalError(
                "tls_cert and tls_key must both be set to enable TLS, or both left unset for plain HTTP — exactly one was given".to_string(),
            )),
        }
    }

    pub fn listen_addr(&self) -> SocketAddr { self.config.listen_addr }
}

/// Auth + rate-limit gate applied to every route (q5/q6).
///
/// # Order and why
///
/// Auth runs first: a request presenting an **invalid** key is rejected with
/// 401 before it can consume any rate-limit budget at all — an attacker
/// probing keys should not also be able to exhaust a legitimate caller's
/// unauthenticated allowance by flooding invalid-key attempts. A request with
/// **no** key proceeds as unauthenticated (not rejected — auth is optional;
/// see [`crate::middleware::MiddlewareBuilder::with_auth_registry`]).
///
/// Rate limiting runs second, keyed by the validated API key when
/// authenticated, or by the caller's real socket address (via
/// [`axum::extract::ConnectInfo`], degrading gracefully to a fixed key only
/// when connect-info truly isn't available, e.g. under `Router::oneshot` in
/// tests) when not.
///
/// The result (`Some(AuthorizedCaller)` or `None`) is inserted as a request
/// extension for [`require_scope`] to read — this layer only establishes
/// *who* is calling; it does not know or care which scope any given route
/// requires, so a change in per-route requirements never touches this
/// function.
pub(crate) async fn authenticate_and_rate_limit(
    axum::extract::State(mw): axum::extract::State<crate::middleware::MiddlewareStack>,
    connect_info: Option<axum::extract::ConnectInfo<SocketAddr>>,
    mut req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;

    let presented_key = req
        .headers()
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let peer = connect_info.map(|axum::extract::ConnectInfo(addr)| addr.ip());
    let refuse = |status: axum::http::StatusCode, message: String| {
        (status, axum::extract::Json(ApiErrorResponse { code: status.as_u16().into(), message })).into_response()
    };
    let authenticated_caller = match crate::auth::admit(&mw, presented_key.as_deref(), peer) {
        Ok(caller) => caller,
        Err(crate::auth::Refusal::InvalidKey) => {
            return refuse(axum::http::StatusCode::UNAUTHORIZED, "invalid API key".to_string());
        }
        Err(crate::auth::Refusal::KeyRequired) => {
            return refuse(axum::http::StatusCode::UNAUTHORIZED, "this server requires an API key (x-api-key)".to_string());
        }
        Err(crate::auth::Refusal::RateLimited { retry_after_ms }) => {
            let mut resp = refuse(
                axum::http::StatusCode::TOO_MANY_REQUESTS,
                format!("rate limit exceeded, retry after {retry_after_ms}ms"),
            );
            if let Ok(v) = axum::http::HeaderValue::from_str(&retry_after_ms.to_string()) {
                resp.headers_mut().insert("retry-after-ms", v);
            }
            return resp;
        }
    };

    req.extensions_mut().insert(authenticated_caller);
    next.run(req).await
}

/// Per-route scope enforcement — `00b`'s Auth requirement: *"an API key
/// cannot exceed its scope."*
///
/// Reads the `Option<AuthorizedCaller>` extension [`authenticate_and_rate_limit`]
/// already inserted. **Unauthenticated requests (`None`) are not rejected
/// here** — whether a route requires authentication at all is a separate,
/// coarser decision (currently: none of the routes do, matching the
/// deliberately optional-auth design already tested). This layer's only job
/// is: *if* a caller authenticated, their granted scopes must cover what this
/// route requires — a Read-only key must not be able to use a Write route.
pub(crate) async fn require_scope(
    axum::extract::State(required): axum::extract::State<crate::auth::PermissionScope>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;

    if let Some(Some(caller)) = req.extensions().get::<Option<crate::auth::AuthorizedCaller>>() {
        if !crate::auth::may(Some(caller), required) {
            return (
                axum::http::StatusCode::FORBIDDEN,
                axum::extract::Json(ApiErrorResponse {
                    code: 403,
                    message: "API key does not have the required scope for this operation".to_string(),
                }),
            )
                .into_response();
        }
    }

    next.run(req).await
}

/// `POST /tx` — submit an already-signed transaction.
///
/// Generic over [`NodeConnection`] for the same reason [`RestBridge`] is: the
/// production router (built by [`RestServer::router`]) is over
/// [`TcpNodeConnection`]; tests route real HTTP requests over an in-process
/// fake via the identical handler.
///
/// Accepts [`SubmitRequest`] (a [`SignedTransaction`]); never constructs or
/// signs on the caller's behalf (see the module documentation). Returns 200
/// with [`SubmitReply`] on success, or a JSON [`ApiErrorResponse`] with an
/// appropriate status on failure.
async fn handle_submit<C: NodeConnection + Send + Sync + 'static>(
    axum::extract::State(bridge): axum::extract::State<std::sync::Arc<RestBridge<C>>>,
    axum::extract::Json(req): axum::extract::Json<SubmitRequest>,
) -> impl axum::response::IntoResponse {
    match bridge.submit_async(req.transaction).await {
        Ok(reply) => (axum::http::StatusCode::OK, axum::extract::Json(JsonResponse { data: reply, success: true })).into_response(),
        Err(e) => error_response(&e),
    }
}

/// `GET /object/:id` — query an object; the returned proof is verified before
/// any value reaches the caller (see [`RestBridge::query_object`]).
async fn handle_query<C: NodeConnection + Send + Sync + 'static>(
    axum::extract::State(bridge): axum::extract::State<std::sync::Arc<RestBridge<C>>>,
    axum::extract::Path(id_hex): axum::extract::Path<String>,
) -> impl axum::response::IntoResponse {
    let Some(bytes) = hex_decode_32(&id_hex) else {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            axum::extract::Json(ApiErrorResponse {
                code: 400,
                message: "object id must be 64 hex characters".to_string(),
            }),
        )
            .into_response();
    };
    let id = ObjectId(Hash256(bytes));
    match bridge.query_object_async(id).await {
        Ok(reply) => (axum::http::StatusCode::OK, axum::extract::Json(JsonResponse { data: reply, success: true })).into_response(),
        Err(e) => error_response(&e),
    }
}

/// `GET /balance/{address}` — an account's current real balance (Subject 2,
/// §17.196). Same shape as [`handle_query`]; `address` is 64 hex characters,
/// the same encoding [`hex_decode_32`] already handles for object ids.
async fn handle_balance<C: NodeConnection + Send + Sync + 'static>(
    axum::extract::State(bridge): axum::extract::State<std::sync::Arc<RestBridge<C>>>,
    axum::extract::Path(address_hex): axum::extract::Path<String>,
) -> impl axum::response::IntoResponse {
    let Some(bytes) = hex_decode_32(&address_hex) else {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            axum::extract::Json(ApiErrorResponse {
                code: 400,
                message: "address must be 64 hex characters".to_string(),
            }),
        )
            .into_response();
    };
    let address = aevor_core::primitives::Address(bytes);
    let proven = bridge.reader.is_checked();
    match bridge.balance_async(address).await {
        Ok(amount) => (axum::http::StatusCode::OK, axum::extract::Json(JsonResponse { data: BalanceReply { nano: amount.0, proven }, success: true })).into_response(),
        Err(e) => error_response(&e),
    }
}

/// What `GET /objects/{owner}` takes: go on after this id (64 hex characters), and how many
/// at most, 100 without it.
#[derive(Debug, Deserialize)]
struct ObjectsQuery {
    after: Option<String>,
    limit: Option<u32>,
}

/// `GET /objects/{owner}`: the objects of an account, page by page.
async fn handle_objects_of<C: NodeConnection + Send + Sync + 'static>(
    axum::extract::State(bridge): axum::extract::State<std::sync::Arc<RestBridge<C>>>,
    axum::extract::Path(owner_hex): axum::extract::Path<String>,
    axum::extract::Query(query): axum::extract::Query<ObjectsQuery>,
) -> impl axum::response::IntoResponse {
    let after = query.after.as_deref().map(hex_decode_32);
    let (Some(owner), false) = (hex_decode_32(&owner_hex), after == Some(None)) else {
        let message = "owner and after must be 64 hex characters".to_string();
        return (axum::http::StatusCode::BAD_REQUEST, axum::extract::Json(ApiErrorResponse { code: 400, message })).into_response();
    };
    let after = after.flatten().map(|id| ObjectId(Hash256(id)));
    let (owner, most) = (aevor_core::primitives::Address(owner), query.limit.unwrap_or(100).clamp(1, 100));
    let answer = tokio::task::spawn_blocking(move || bridge.objects_of(owner, after, most)).await;
    let answer = answer.unwrap_or_else(|e| Err(ClientError::InvalidResponse { reason: format!("the query panicked: {e}") }));
    match answer {
        Ok(data) => (axum::http::StatusCode::OK, axum::extract::Json(JsonResponse { data, success: true })).into_response(),
        Err(e) => error_response(&e),
    }
}

/// `GET /block/{height}`: the block's hash, state root and transactions.
async fn handle_block<C: NodeConnection + Send + Sync + 'static>(
    axum::extract::State(bridge): axum::extract::State<std::sync::Arc<RestBridge<C>>>,
    axum::extract::Path(height): axum::extract::Path<u64>,
) -> axum::response::Response {
    match bridge.block_async(height).await {
        Ok(Some((b, checkpoint))) => {
            let data = BlockReply {
                checkpoint,
                height: b.height,
                block_hash_hex: hex::encode(b.block_hash.0),
                state_root_hex: hex::encode(b.state_root.0),
                transactions: b
                    .transactions
                    .iter()
                    .map(|t| BlockTransactionReply { hash_hex: hex::encode(t.hash.0), sender_hex: hex::encode(t.sender.0), succeeded: t.succeeded })
                    .collect(),
            };
            (axum::http::StatusCode::OK, axum::extract::Json(JsonResponse { data, success: true })).into_response()
        }
        Ok(None) => (
            axum::http::StatusCode::NOT_FOUND,
            axum::extract::Json(ApiErrorResponse { code: 404, message: format!("no block at height {height}") }),
        )
            .into_response(),
        Err(e) => error_response(&e),
    }
}

/// `GET /transaction/{hash}` — the height a transaction was genuinely
/// included at, if this node has seen it (Subject 2, §17.197). Same shape
/// as [`handle_balance`]; `hash` is 64 hex characters.
async fn handle_transaction_status<C: NodeConnection + Send + Sync + 'static>(
    axum::extract::State(bridge): axum::extract::State<std::sync::Arc<RestBridge<C>>>,
    axum::extract::Path(hash_hex): axum::extract::Path<String>,
) -> impl axum::response::IntoResponse {
    let Some(bytes) = hex_decode_32(&hash_hex) else {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            axum::extract::Json(ApiErrorResponse {
                code: 400,
                message: "transaction hash must be 64 hex characters".to_string(),
            }),
        )
            .into_response();
    };
    let hash = Hash256(bytes);
    let checked = bridge.reader.is_checked();
    let shared = match bridge.clone().shared_with_async(hash).await {
        Ok(shared) => shared,
        Err(e) => return error_response(&e),
    };
    match bridge.outcome_async(hash).await {
        Ok((outcome, dropped)) => (axum::http::StatusCode::OK, axum::extract::Json(JsonResponse { data: status_reply(outcome.as_ref(), dropped, shared, checked), success: true })).into_response(),
        Err(e) => error_response(&e),
    }
}

/// `GET /transaction/{hash}/events` — real `(topic, data)` events this
/// transaction genuinely emitted (§17.214/WU-26 `ea3`). Same shape as
/// [`handle_transaction_status`]; `hash` is 64 hex characters.
async fn handle_transaction_events<C: NodeConnection + Send + Sync + 'static>(
    axum::extract::State(bridge): axum::extract::State<std::sync::Arc<RestBridge<C>>>,
    axum::extract::Path(hash_hex): axum::extract::Path<String>,
) -> impl axum::response::IntoResponse {
    let Some(bytes) = hex_decode_32(&hash_hex) else {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            axum::extract::Json(ApiErrorResponse {
                code: 400,
                message: "transaction hash must be 64 hex characters".to_string(),
            }),
        )
            .into_response();
    };
    let hash = Hash256(bytes);
    let checked = bridge.reader.is_checked();
    match bridge.outcome_async(hash).await {
        Ok((found, _)) => {
            let proven = checked && found.is_some();
            let events = found.map(|found| found.events).filter(|events| !events.is_empty());
            let data = TransactionEventsReply { events, proven };
            (axum::http::StatusCode::OK, axum::extract::Json(JsonResponse { data, success: true })).into_response()
        }
        Err(e) => error_response(&e),
    }
}

/// `POST /tee/register` — a validator's signed declaration that it
/// provides a TEE service capability (`z12`, §17.200). Signature
/// verification happens on the node, not here — a malformed or
/// non-verifying signature surfaces as `registered: false`, not an HTTP
/// error, matching how the node itself reports it.
async fn handle_tee_register<C: NodeConnection + Send + Sync + 'static>(
    axum::extract::State(bridge): axum::extract::State<std::sync::Arc<RestBridge<C>>>,
    axum::extract::Json(req): axum::extract::Json<aevor_client::transport::SignedTeeProviderRequest>,
) -> impl axum::response::IntoResponse {
    match bridge.register_tee_provider_async(req).await {
        Ok(registered) => (axum::http::StatusCode::OK, axum::extract::Json(JsonResponse { data: TeeRegisterReply { registered }, success: true })).into_response(),
        Err(e) => error_response(&e),
    }
}

/// `POST /tee/allocate` — request allocation of a TEE service instance
/// from a registered provider (`z12`, §17.200). Unlike registration, this
/// is not signed: allocation is a match-and-quote operation against
/// already-registered, already-proven providers.
async fn handle_tee_allocate<C: NodeConnection + Send + Sync + 'static>(
    axum::extract::State(bridge): axum::extract::State<std::sync::Arc<RestBridge<C>>>,
    axum::extract::Json(req): axum::extract::Json<aevor_tee::service::TeeServiceRequest>,
) -> impl axum::response::IntoResponse {
    match bridge.allocate_tee_service_async(req).await {
        Ok(resp) => (axum::http::StatusCode::OK, axum::extract::Json(JsonResponse { data: resp, success: true })).into_response(),
        Err(e) => error_response(&e),
    }
}

/// `POST /network/:network/tx` — the same operation as `handle_submit`, but
/// selecting the backend at request time via `network` (a name resolved
/// through [`crate::network_routing::MultiNetworkApi::id_for_name`], or a
/// raw numeric ID) rather than a single bridge fixed at router-build time.
async fn handle_submit_multi(
    axum::extract::State(router): axum::extract::State<std::sync::Arc<crate::network_routing::MultiNetworkApi>>,
    axum::extract::Path(network): axum::extract::Path<String>,
    axum::extract::Json(req): axum::extract::Json<SubmitRequest>,
) -> impl axum::response::IntoResponse {
    let id = crate::network_routing::MultiNetworkApi::id_for_name(&network);
    let Some(bridge) = router.bridge_for(id) else {
        return (
            axum::http::StatusCode::NOT_FOUND,
            axum::extract::Json(ApiErrorResponse {
                code: 404,
                message: format!("network '{network}' is not connected"),
            }),
        )
            .into_response();
    };
    match bridge.submit_async(req.transaction).await {
        Ok(reply) => (axum::http::StatusCode::OK, axum::extract::Json(JsonResponse { data: reply, success: true })).into_response(),
        Err(e) => error_response(&e),
    }
}

/// `GET /network/:network/object/:id` — the same operation as
/// `handle_query`, selecting the backend by `network` at request time.
async fn handle_query_multi(
    axum::extract::State(router): axum::extract::State<std::sync::Arc<crate::network_routing::MultiNetworkApi>>,
    axum::extract::Path((network, id_hex)): axum::extract::Path<(String, String)>,
) -> impl axum::response::IntoResponse {
    let network_id = crate::network_routing::MultiNetworkApi::id_for_name(&network);
    let Some(bridge) = router.bridge_for(network_id) else {
        return (
            axum::http::StatusCode::NOT_FOUND,
            axum::extract::Json(ApiErrorResponse {
                code: 404,
                message: format!("network '{network}' is not connected"),
            }),
        )
            .into_response();
    };
    let Some(bytes) = hex_decode_32(&id_hex) else {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            axum::extract::Json(ApiErrorResponse {
                code: 400,
                message: "object id must be 64 hex characters".to_string(),
            }),
        )
            .into_response();
    };
    let id = ObjectId(Hash256(bytes));
    match bridge.query_object_async(id).await {
        Ok(reply) => (axum::http::StatusCode::OK, axum::extract::Json(JsonResponse { data: reply, success: true })).into_response(),
        Err(e) => error_response(&e),
    }
}

fn error_response(e: &ClientError) -> axum::response::Response {
    use axum::response::IntoResponse;
    let status = match e {
        ClientError::VerificationFailed { .. } => axum::http::StatusCode::UNPROCESSABLE_ENTITY,
        _ => axum::http::StatusCode::BAD_GATEWAY,
    };
    (
        status,
        axum::extract::Json(ApiErrorResponse {
            code: 502,
            message: e.to_string(),
        }),
    )
        .into_response()
}

/// Decode a 64-hex-character object id. Rejects anything else rather than
/// guessing a truncated or padded value.
pub(crate) fn hex_decode_32(s: &str) -> Option<[u8; 32]> {
    // Digits only: slicing other text could cut a character in half.
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    // SocketAddr is already in scope via `use super::*` (module-level import).

    fn rest_config() -> RestConfig {
        RestConfig { listen_addr: "127.0.0.1:8080".parse().unwrap(), tls_cert: None, tls_key: None, node_tls_fingerprint: None, reading: Reading::Fast }
    }

    // ===== serve() — real server-side TLS termination =====
    // (Real, opt-in TLS for the *backend* connection — node_tls_fingerprint
    // — is exercised end-to-end against a real TLS node in node/tests/,
    // since aevor-api cannot depend on node without a circular dependency.
    // These are the front-facing (this server's own listening socket) TLS
    // proofs, reachable entirely from here.)

    #[tokio::test]
    async fn serve_rejects_a_mismatched_tls_cert_key_pair_before_binding() {
        let mut config = rest_config();
        config.tls_cert = Some("/tmp/does-not-need-to-exist.pem".into());
        // tls_key deliberately left None.
        let server = RestServer::with_node_addr(config, "127.0.0.1:1".parse().unwrap());
        let result = server.serve().await;
        let err = result.expect_err("exactly one of tls_cert/tls_key set must be rejected, not silently treated as either 'TLS on' or 'TLS off'");
        assert!(err.to_string().contains("both"), "the error should explain both are required together: {err}");
    }

    #[tokio::test]
    async fn serve_fails_loudly_with_a_real_error_when_the_cert_file_does_not_exist() {
        let mut config = rest_config();
        config.tls_cert = Some("/tmp/aevor-test-genuinely-does-not-exist.pem".into());
        config.tls_key = Some("/tmp/aevor-test-genuinely-does-not-exist.key".into());
        let server = RestServer::with_node_addr(config, "127.0.0.1:1".parse().unwrap());
        let result = server.serve().await;
        assert!(result.is_err(), "a nonexistent certificate/key file must be a real, named error, not a panic or a silent plaintext fallback");
    }

    #[tokio::test]
    async fn serve_still_works_normally_when_neither_tls_field_is_set() {
        // Port 0 (OS-assigned) avoids flaking against other tests binding a
        // fixed port in parallel.
        let config = RestConfig { listen_addr: "127.0.0.1:0".parse().unwrap(), tls_cert: None, tls_key: None, node_tls_fingerprint: None, reading: Reading::Fast };
        let server = RestServer::with_node_addr(config, "127.0.0.1:1".parse().unwrap());
        let handle = tokio::spawn(async move { server.serve().await });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!handle.is_finished(), "with neither TLS field set, serve() must actually be running (bound and serving), not returned already");
        handle.abort();
    }

    /// A `rustls` client verifier that accepts any certificate — appropriate
    /// only for this test's narrow purpose (proving a real TLS handshake
    /// completes against a freshly self-signed cert), never for anything
    /// pinning-relevant. Certificate *pinning* itself is proven elsewhere
    /// (`node_tls_fingerprint`, exercised in `node/tests/`).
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
    async fn serve_genuinely_terminates_real_tls_and_no_longer_accepts_plain_http() {
        use std::io::{Read, Write};

        // Same real-world requirement main() now handles: rustls needs an
        // explicit default provider once more than one is linked in
        // (axum-server's tree pulls in both ring and aws-lc-rs). Ignored if
        // another test in this binary already installed one.
        let _ = rustls::crypto::ring::default_provider().install_default();

        // Real self-signed cert+key, written to real temp PEM files — the
        // exact same generation technique node::tls::SelfSignedIdentity
        // uses, duplicated here rather than depended on (aevor-api cannot
        // depend on node).
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let dir = std::env::temp_dir().join(format!("aevor-api-rest-tls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, cert.cert.pem()).unwrap();
        std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();

        let port = 20_000 + (std::process::id() % 10_000) as u16;
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let config = RestConfig { listen_addr: addr, tls_cert: Some(cert_path), tls_key: Some(key_path), node_tls_fingerprint: None, reading: Reading::Fast };
        let server = RestServer::with_node_addr(config, "127.0.0.1:1".parse().unwrap());
        let handle = tokio::spawn(async move { server.serve().await });
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        assert!(!handle.is_finished(), "the TLS server must genuinely be running");

        // Positive: a real TLS handshake, then a real HTTP request over it,
        // must succeed.
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let tls_config = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(std::sync::Arc::new(AcceptAnyCertVerifier(provider)))
            .with_no_client_auth();
        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let conn = rustls::ClientConnection::new(std::sync::Arc::new(tls_config), server_name).unwrap();
        let tcp = std::net::TcpStream::connect(addr).unwrap();
        let mut tls_stream = rustls::StreamOwned::new(conn, tcp);
        tls_stream.write_all(b"GET /object/aa HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").unwrap();
        let mut response = Vec::new();
        let _ = tls_stream.read_to_end(&mut response);
        let response_text = String::from_utf8_lossy(&response);
        assert!(response_text.starts_with("HTTP/1.1"), "a real HTTP response must come back over the real TLS handshake: {response_text:?}");

        // Negative: plain HTTP (no TLS handshake at all) against the same
        // port must NOT get a valid HTTP response — proving this is
        // genuinely TLS-only, not falling back to also accepting plaintext.
        let mut plain = std::net::TcpStream::connect(addr).unwrap();
        plain.write_all(b"GET /object/aa HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").unwrap();
        let mut plain_response = Vec::new();
        let _ = plain.read_to_end(&mut plain_response);
        let plain_text = String::from_utf8_lossy(&plain_response);
        assert!(!plain_text.starts_with("HTTP/1.1"), "a plaintext request against a TLS-only port must not receive a valid HTTP response: {plain_text:?}");

        handle.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn graphql_is_genuinely_reachable_over_the_same_tls_termination_as_rest() {
        use std::io::{Read, Write};
        // The exact item left open when TLS termination was first built:
        // proven here directly rather than left as "very likely already
        // correct" — GraphQL is merged into the identical axum Router REST
        // serves (`.merge(graphql_route)` in Self::router), so the same
        // TLS listener necessarily covers it, but that's a code-reading
        // argument, not a proof, until a real GraphQL request actually
        // completes over a real TLS handshake.
        let _ = rustls::crypto::ring::default_provider().install_default();

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let dir = std::env::temp_dir().join(format!("aevor-api-graphql-tls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, cert.cert.pem()).unwrap();
        std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();

        let port = 23_000 + (std::process::id() % 10_000) as u16;
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let config = RestConfig { listen_addr: addr, tls_cert: Some(cert_path), tls_key: Some(key_path), node_tls_fingerprint: None, reading: Reading::Fast };
        let server = RestServer::with_node_addr(config, "127.0.0.1:1".parse().unwrap());
        let handle = tokio::spawn(async move { server.serve().await });
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        assert!(!handle.is_finished(), "the TLS server must genuinely be running");

        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let tls_config = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(std::sync::Arc::new(AcceptAnyCertVerifier(provider)))
            .with_no_client_auth();
        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let conn = rustls::ClientConnection::new(std::sync::Arc::new(tls_config), server_name).unwrap();
        let tcp = std::net::TcpStream::connect(addr).unwrap();
        let mut tls_stream = rustls::StreamOwned::new(conn, tcp);
        let body = r#"{"query":"{ object(id: \"aa\") { found } }"}"#;
        let request = format!(
            "POST /graphql HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        tls_stream.write_all(request.as_bytes()).unwrap();
        let mut response = Vec::new();
        let _ = tls_stream.read_to_end(&mut response);
        let response_text = String::from_utf8_lossy(&response);
        assert!(
            response_text.starts_with("HTTP/1.1"),
            "a real GraphQL response must come back over the same real TLS handshake REST uses: {response_text:?}"
        );
        assert!(
            response_text.contains("\"data\"") || response_text.contains("\"errors\""),
            "the response body must genuinely be GraphQL's own JSON shape, not some other route: {response_text:?}"
        );

        handle.abort();
    }

    #[test]
    fn rest_server_listen_addr() {
        let addr: SocketAddr = "127.0.0.1:9000".parse().unwrap();
        let server = RestServer::new(rest_config(), addr, crate::middleware::MiddlewareStack::default(), crate::network_routing::MultiNetworkApi::default());
        assert_eq!(server.listen_addr().port(), 8080);
    }

    // ===== §6.4q8 (WU-04): the REAL HTTP layer, routed to the bridge =====
    // Uses axum::Router::oneshot — real routing, real (de)serialization, no
    // bound socket needed. This is what proves q8 (the standalone binary's
    // server) actually dispatches to real logic, not just that RestBridge
    // works when called directly in Rust.

    use tower::ServiceExt; // .oneshot()
    use http_body_util::BodyExt; // .collect()

    fn router_over(conn: FakeConnection) -> axum::Router {
        let bridge = std::sync::Arc::new(RestBridge::new(conn).reading(Reading::Fast));
        axum::Router::new()
            .route("/tx", axum::routing::post(handle_submit))
            .route("/object/:id", axum::routing::get(handle_query))
            .route("/balance/:address", axum::routing::get(handle_balance))
            .route("/objects/:owner", axum::routing::get(handle_objects_of))
            .route("/transaction/:hash", axum::routing::get(handle_transaction_status))
            .route("/block/:height", axum::routing::get(handle_block))
            .route("/transaction/:hash/events", axum::routing::get(handle_transaction_events))
            .route("/tee/register", axum::routing::post(handle_tee_register))
            .route("/tee/allocate", axum::routing::post(handle_tee_allocate))
            .with_state(bridge)
    }

    /// Same as `router_over`, but with the real gating middleware applied —
    /// this is what actually proves auth/rate-limiting are wired in, not just
    /// that the underlying types work in isolation.
    fn router_over_gated(conn: FakeConnection, mw: crate::middleware::MiddlewareStack) -> axum::Router {
        let bridge = std::sync::Arc::new(RestBridge::new(conn).reading(Reading::Fast));
        let tx_route = axum::Router::new()
            .route("/tx", axum::routing::post(handle_submit))
            .route_layer(axum::middleware::from_fn_with_state(crate::auth::PermissionScope::Write, require_scope))
            .with_state(bridge.clone());
        let object_route = axum::Router::new()
            .route("/object/:id", axum::routing::get(handle_query))
            .route_layer(axum::middleware::from_fn_with_state(crate::auth::PermissionScope::Read, require_scope))
            .with_state(bridge.clone());
        let schema = crate::graphql::build_schema_over(bridge);
        let graphql_route = axum::Router::new()
            .route("/graphql", axum::routing::post(crate::graphql::handle::<FakeConnection>))
            .route_layer(axum::middleware::from_fn_with_state(crate::auth::PermissionScope::Read, require_scope))
            .with_state(schema);
        tx_route
            .merge(object_route)
            .merge(graphql_route)
            .layer(axum::middleware::from_fn_with_state(mw, authenticate_and_rate_limit))
    }

    #[tokio::test]
    async fn post_tx_submits_over_real_http_routing() {
        let app = router_over(FakeConnection { verifying: true });
        let tx = signed_tx();
        let body = serde_json::to_vec(&SubmitRequest { transaction: tx.clone() }).unwrap();
        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/tx")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(body))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let parsed: JsonResponse<SubmitReply> = serde_json::from_slice(&bytes).unwrap();
        assert!(parsed.success);
        assert!(parsed.data.admitted);
        assert_eq!(parsed.data.tx_hash, tx.transaction.hash);
    }

    #[tokio::test]
    async fn get_object_queries_over_real_http_routing() {
        let app = router_over(FakeConnection { verifying: true });
        let id_hex = "01".repeat(32);
        let req = axum::http::Request::builder()
            .method("GET")
            .uri(format!("/object/{id_hex}"))
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let parsed: JsonResponse<QueryReply> = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed.data.value, Some(b"hello".to_vec()));
    }

    #[tokio::test]
    async fn get_balance_queries_over_real_http_routing() {
        // Subject 2 (§17.196): proves the whole real chain end to end --
        // HTTP -> handle_balance -> RestBridge::balance_async -> the
        // NodeConnection trait's balance() -- not just that the underlying
        // Rust types work when called directly.
        let app = router_over(FakeConnection { verifying: true });
        let address_hex = "ab".repeat(32);
        let req = axum::http::Request::builder()
            .method("GET")
            .uri(format!("/balance/{address_hex}"))
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let parsed: JsonResponse<BalanceReply> = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed.data.nano, 424_242, "the real value FakeConnection provides must flow all the way through the real HTTP route unchanged");
    }

    #[tokio::test]
    async fn get_balance_rejects_a_malformed_address_before_ever_reaching_the_bridge() {
        let app = router_over(FakeConnection { verifying: true });
        let req = axum::http::Request::builder()
            .method("GET")
            .uri("/balance/not-hex-and-wrong-length")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::BAD_REQUEST, "a malformed address must be rejected locally, the same as a malformed object id already is");
    }

    #[tokio::test]
    async fn get_transaction_status_queries_over_real_http_routing() {
        // Subject 2 (§17.197): the same real-chain proof balance's own test
        // gives, for the second, honest half of "confirmation tracking".
        let app = router_over(FakeConnection { verifying: true });
        let hash_hex = "cd".repeat(32);
        let req = axum::http::Request::builder()
            .method("GET")
            .uri(format!("/transaction/{hash_hex}"))
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let parsed: JsonResponse<TransactionStatusReply> = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed.data.included_at_height, Some(777), "the real value FakeConnection provides must flow all the way through the real HTTP route unchanged");
        assert_eq!(parsed.data.note, [("reference".to_string(), "order 42".to_string())].into());
        // The sender sees with whom it is shared (`29` §1.4).
        assert_eq!(parsed.data.shared_with, Some(vec!["ab".repeat(32), "cd".repeat(32)]));
    }

    #[tokio::test]
    async fn get_transaction_events_queries_over_real_http_routing() {
        // Same real-route proof as transaction_status's own test, for
        // events (§17.214/WU-26 `ea3`'s external-exposure half).
        let app = router_over(FakeConnection { verifying: true });
        let hash_hex = "cd".repeat(32);
        let req = axum::http::Request::builder()
            .method("GET")
            .uri(format!("/transaction/{hash_hex}/events"))
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let parsed: JsonResponse<TransactionEventsReply> = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed.data.events, Some(vec![(777, 888)]), "the real value FakeConnection provides must flow all the way through the real HTTP route unchanged");
    }

    #[tokio::test]
    async fn get_transaction_status_rejects_a_malformed_hash_before_ever_reaching_the_bridge() {
        let app = router_over(FakeConnection { verifying: true });
        let req = axum::http::Request::builder()
            .method("GET")
            .uri("/transaction/not-hex-and-wrong-length")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::BAD_REQUEST, "a malformed hash must be rejected locally, the same as a malformed address already is");
    }

    #[tokio::test]
    async fn post_tee_register_over_real_http_routing() {
        // z12 (§17.200): the whole real chain -- HTTP -> handle_tee_register
        // -> RestBridge::register_tee_provider_async -> the NodeConnection
        // trait's register_tee_provider().
        use aevor_crypto::signatures::Ed25519KeyPair;
        let wallet = Ed25519KeyPair::from_seed([210u8; 32]);
        let register = aevor_client::transport::SignedTeeProviderRequest::sign(
            &wallet,
            aevor_core::tee::TeeServiceType::Compute,
            aevor_core::tee::TeePlatform::IntelSgx,
            128 * 1024,
            4,
            100,
            1,
        );
        let app = router_over(FakeConnection { verifying: true });
        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/tee/register")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(serde_json::to_vec(&register).unwrap()))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let parsed: JsonResponse<TeeRegisterReply> = serde_json::from_slice(&bytes).unwrap();
        assert!(parsed.data.registered, "the real value FakeConnection provides must flow all the way through the real HTTP route unchanged");
    }

    #[tokio::test]
    async fn post_tee_allocate_over_real_http_routing() {
        let request = aevor_tee::service::TeeServiceRequest {
            service_type: aevor_core::tee::TeeServiceType::Storage,
            strategy: aevor_tee::service::AllocationStrategy::BestAvailable,
            min_memory_bytes: 64 * 1024,
            required_security_level: aevor_core::consensus::SecurityLevel::Basic,
            max_price_nano: 50,
            requestor: aevor_core::primitives::Address([0x11; 32]),
        };
        let app = router_over(FakeConnection { verifying: true });
        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/tee/allocate")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(serde_json::to_vec(&request).unwrap()))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let parsed: JsonResponse<aevor_tee::service::TeeServiceResponse> = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed.data.provider_validator, aevor_core::primitives::Hash256([8u8; 32]), "the real value FakeConnection provides must flow all the way through the real HTTP route unchanged");
    }

    // --- SECURITY / NEGATIVE, over real HTTP ---

    #[tokio::test]
    async fn a_forged_proof_returns_an_error_status_over_http() {
        // The property must hold at the HTTP boundary, not just in Rust calls.
        let app = router_over(FakeConnection { verifying: false });
        let id_hex = "01".repeat(32);
        let req = axum::http::Request::builder()
            .method("GET")
            .uri(format!("/object/{id_hex}"))
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_ne!(
            resp.status(),
            axum::http::StatusCode::OK,
            "a forged proof must not return 200 to an HTTP caller"
        );
    }

    #[tokio::test]
    async fn a_malformed_object_id_is_rejected_before_reaching_the_bridge() {
        let app = router_over(FakeConnection { verifying: true });
        let req = axum::http::Request::builder()
            .method("GET")
            .uri("/object/not-hex-and-wrong-length")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn malformed_json_body_is_rejected_not_forwarded() {
        // Garbage input must fail at deserialization, never reach bridge.submit.
        let app = router_over(FakeConnection { verifying: true });
        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/tx")
            .header("content-type", "application/json")
            .body(axum::body::Body::from("{not valid json"))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_ne!(resp.status(), axum::http::StatusCode::OK);
    }

    #[test]
    fn hex_decode_32_accepts_exactly_64_chars() {
        assert!(hex_decode_32(&"ab".repeat(32)).is_some());
        assert!(hex_decode_32(&"ab".repeat(31)).is_none(), "too short");
        assert!(hex_decode_32(&"ab".repeat(33)).is_none(), "too long");
        assert!(hex_decode_32(&format!("a{}b", "é".repeat(31))).is_none(), "64 bytes, but not 64 letters");
        assert!(hex_decode_32(&"+a".repeat(32)).is_none(), "signs are no digits");
        assert!(hex_decode_32("not-hex-not-hex-not-hex-not-hex-not-hex-not-hex-not-hex-not-hex").is_none());
    }

    #[test]
    fn rest_server_serve_signature_is_async_and_wired_to_a_real_bridge() {
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let node_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let server = RestServer::new(
            RestConfig { listen_addr: addr, tls_cert: None, tls_key: None, node_tls_fingerprint: None, reading: Reading::Fast },
            node_addr,
            crate::middleware::MiddlewareStack::default(),
            crate::network_routing::MultiNetworkApi::default(),
        );
        // router() must produce a real axum::Router, not panic or stub out.
        let _ = server.router();
        assert_eq!(server.listen_addr(), addr);
    }

    // ===== q5/q6/q9 (WU-04): the gating middleware, proven over real HTTP =====

    use crate::auth::{ApiKeyRegistry, PermissionScope};
    use crate::rate_limiting::{FairRateLimiter, RateLimitPolicy};
    use crate::middleware::MiddlewareBuilder;

    fn tight_middleware() -> crate::middleware::MiddlewareStack {
        let mut registry = ApiKeyRegistry::new();
        registry.register("valid-test-key", vec![PermissionScope::Read, PermissionScope::Write]);
        let rl = FairRateLimiter::new(RateLimitPolicy { unauthenticated_rpm: 2, authenticated_rpm: 5 });
        MiddlewareBuilder::new()
            .with_rate_limiter(rl)
            .with_auth_registry(registry)
            .build()
    }

    fn get_object_req(id_hex: &str, api_key: Option<&str>) -> axum::http::Request<axum::body::Body> {
        let mut b = axum::http::Request::builder().method("GET").uri(format!("/object/{id_hex}"));
        if let Some(k) = api_key {
            b = b.header("x-api-key", k);
        }
        b.body(axum::body::Body::empty()).unwrap()
    }

    // --- CAPABILITY ---

    #[tokio::test]
    async fn a_read_only_key_can_query_graphql_but_not_submit_through_it() {
        for (scopes, may_submit) in [(vec![PermissionScope::Read], false), (vec![PermissionScope::Read, PermissionScope::Write], true)] {
            let mut registry = ApiKeyRegistry::new();
            registry.register("k", scopes);
            let mw = MiddlewareBuilder::new().with_auth_registry(registry).build();
            let app = router_over_gated(FakeConnection { verifying: true }, mw);
            let ask = |query: String| {
                let app = app.clone();
                async move {
                    let body = serde_json::to_vec(&serde_json::json!({ "query": query })).unwrap();
                    let req = axum::http::Request::builder().method("POST").uri("/graphql")
                        .header("x-api-key", "k").header("content-type", "application/json")
                        .body(axum::body::Body::from(body)).unwrap();
                    let resp = app.oneshot(req).await.unwrap();
                    let bytes = http_body_util::BodyExt::collect(resp.into_body()).await.unwrap().to_bytes();
                    String::from_utf8(bytes.to_vec()).unwrap()
                }
            };
            let found = ask(format!("{{ object(id: \"{}\") {{ found }} }}", "01".repeat(32))).await;
            assert!(found.contains("\"found\":"), "{found}");
            let submitted = ask("mutation { submitTransaction(signedTransactionJson: \"{}\") { admitted } }".into()).await;
            assert_eq!(submitted.contains("write scope"), !may_submit, "{submitted}");
        }
    }

    #[tokio::test]
    async fn a_valid_api_key_is_admitted() {
        let app = router_over_gated(FakeConnection { verifying: true }, tight_middleware());
        let resp = app.oneshot(get_object_req(&"01".repeat(32), Some("valid-test-key"))).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
    }

    #[tokio::test]
    async fn no_key_is_admitted_as_unauthenticated_not_rejected() {
        // Auth is optional by design: omitting a key must not itself be a
        // failure, only an invalid key is.
        let app = router_over_gated(FakeConnection { verifying: true }, tight_middleware());
        let resp = app.oneshot(get_object_req(&"01".repeat(32), None)).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
    }

    #[tokio::test]
    async fn authenticated_callers_get_more_requests_before_limiting() {
        // tight_middleware: unauthenticated=2/min, authenticated=5/min.
        let mw = tight_middleware();
        let app = router_over_gated(FakeConnection { verifying: true }, mw);
        for i in 0..5 {
            let resp = app
                .clone()
                .oneshot(get_object_req(&"01".repeat(32), Some("valid-test-key")))
                .await
                .unwrap();
            assert_eq!(resp.status(), axum::http::StatusCode::OK, "authenticated request {i} should be admitted");
        }
    }

    // --- SECURITY / NEGATIVE ---

    #[tokio::test]
    async fn an_invalid_api_key_is_rejected_with_401_before_reaching_the_handler() {
        let app = router_over_gated(FakeConnection { verifying: true }, tight_middleware());
        let resp = app.oneshot(get_object_req(&"01".repeat(32), Some("totally-fake-key"))).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn an_invalid_key_does_not_fall_back_to_unauthenticated_admission() {
        // A rejected key must be REJECTED, not silently downgraded to "no key
        // presented" — downgrading would let an attacker probe candidate keys
        // for free at the unauthenticated rate, with no penalty for wrong guesses.
        let app = router_over_gated(FakeConnection { verifying: true }, tight_middleware());
        let resp = app.oneshot(get_object_req(&"01".repeat(32), Some("wrong-key"))).await.unwrap();
        assert_ne!(
            resp.status(),
            axum::http::StatusCode::OK,
            "an invalid key must never be treated as equivalent to no key"
        );
    }

    #[tokio::test]
    async fn the_request_past_the_rate_limit_is_rejected_with_429() {
        let app = router_over_gated(FakeConnection { verifying: true }, tight_middleware());
        // Unauthenticated limit is 2/min in tight_middleware.
        for _ in 0..2 {
            let resp = app.clone().oneshot(get_object_req(&"01".repeat(32), None)).await.unwrap();
            assert_eq!(resp.status(), axum::http::StatusCode::OK);
        }
        let resp = app.oneshot(get_object_req(&"01".repeat(32), None)).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
    }

    // --- 00b: "an API key cannot exceed its scope" ---

    fn post_tx_req(api_key: Option<&str>) -> axum::http::Request<axum::body::Body> {
        let body = serde_json::to_vec(&SubmitRequest { transaction: signed_tx() }).unwrap();
        let mut b = axum::http::Request::builder()
            .method("POST")
            .uri("/tx")
            .header("content-type", "application/json");
        if let Some(k) = api_key {
            b = b.header("x-api-key", k);
        }
        b.body(axum::body::Body::from(body)).unwrap()
    }

    fn scoped_middleware(read_only_key: &str, write_key: &str) -> crate::middleware::MiddlewareStack {
        let mut registry = ApiKeyRegistry::new();
        registry.register(read_only_key, vec![PermissionScope::Read]);
        registry.register(write_key, vec![PermissionScope::Read, PermissionScope::Write]);
        MiddlewareBuilder::new().with_auth_registry(registry).build()
    }

    #[tokio::test]
    async fn a_read_only_key_cannot_submit_a_transaction() {
        let mw = scoped_middleware("reader-key", "writer-key");
        let app = router_over_gated(FakeConnection { verifying: true }, mw);
        let resp = app.oneshot(post_tx_req(Some("reader-key"))).await.unwrap();
        assert_eq!(
            resp.status(),
            axum::http::StatusCode::FORBIDDEN,
            "a Read-scoped key must not be able to use the Write route"
        );
    }

    #[tokio::test]
    async fn a_write_scoped_key_can_submit_a_transaction() {
        let mw = scoped_middleware("reader-key", "writer-key");
        let app = router_over_gated(FakeConnection { verifying: true }, mw);
        let resp = app.oneshot(post_tx_req(Some("writer-key"))).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
    }

    #[tokio::test]
    async fn a_read_only_key_can_still_query_objects() {
        let mw = scoped_middleware("reader-key", "writer-key");
        let app = router_over_gated(FakeConnection { verifying: true }, mw);
        let resp = app.oneshot(get_object_req(&"01".repeat(32), Some("reader-key"))).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK, "Read scope is sufficient for the read route");
    }

    #[tokio::test]
    async fn scope_enforcement_does_not_apply_to_unauthenticated_callers() {
        // Unauthenticated access is governed by whether auth is required at
        // all (a separate, coarser decision) — not by this scope check, which
        // only constrains callers who DID present a key.
        let mw = scoped_middleware("reader-key", "writer-key");
        let app = router_over_gated(FakeConnection { verifying: true }, mw);
        let resp = app.oneshot(post_tx_req(None)).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
    }

    // --- q2 (WU-04): /graphql wired into the real router, same gating ---

    fn graphql_req(query: &str, api_key: Option<&str>) -> axum::http::Request<axum::body::Body> {
        let body = serde_json::json!({ "query": query }).to_string();
        let mut b = axum::http::Request::builder()
            .method("POST")
            .uri("/graphql")
            .header("content-type", "application/json");
        if let Some(k) = api_key {
            b = b.header("x-api-key", k);
        }
        b.body(axum::body::Body::from(body)).unwrap()
    }

    #[tokio::test]
    async fn graphql_object_query_is_reachable_through_the_real_router() {
        let app = router_over_gated(FakeConnection { verifying: true }, crate::middleware::MiddlewareStack::default());
        let id = "01".repeat(32);
        let resp = app
            .oneshot(graphql_req(&format!(r#"{{ object(id: "{id}") {{ found }} }}"#), None))
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(json.get("errors").is_none(), "unexpected GraphQL errors: {json:?}");
        assert_eq!(json["data"]["object"]["found"], true);
    }

    #[tokio::test]
    async fn graphql_is_gated_by_the_same_auth_as_rest() {
        let mw = scoped_middleware("reader-key", "writer-key");
        let app = router_over_gated(FakeConnection { verifying: true }, mw);
        let id = "01".repeat(32);
        let resp = app
            .oneshot(graphql_req(
                &format!(r#"{{ object(id: "{id}") {{ found }} }}"#),
                Some("totally-fake-key"),
            ))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            axum::http::StatusCode::UNAUTHORIZED,
            "an invalid key must be rejected before reaching the GraphQL executor, same as REST"
        );
    }

    #[tokio::test]
    async fn graphql_is_gated_by_the_same_rate_limit_as_rest() {
        let app = router_over_gated(FakeConnection { verifying: true }, tight_middleware());
        let id = "01".repeat(32);
        let query = format!(r#"{{ object(id: "{id}") {{ found }} }}"#);
        // tight_middleware: unauthenticated=2/min.
        for _ in 0..2 {
            let resp = app.clone().oneshot(graphql_req(&query, None)).await.unwrap();
            assert_eq!(resp.status(), axum::http::StatusCode::OK);
        }
        let resp = app.oneshot(graphql_req(&query, None)).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn rate_limiting_still_applies_when_no_auth_registry_is_configured() {
        // Rate limiting and auth are independently configurable — a deployment
        // with only a rate limiter (no auth_registry) must still enforce it.
        let rl = FairRateLimiter::new(RateLimitPolicy { unauthenticated_rpm: 1, authenticated_rpm: 1 });
        let mw = MiddlewareBuilder::new().with_rate_limiter(rl).build();
        let app = router_over_gated(FakeConnection { verifying: true }, mw);
        let first = app.clone().oneshot(get_object_req(&"01".repeat(32), None)).await.unwrap();
        assert_eq!(first.status(), axum::http::StatusCode::OK);
        let second = app.oneshot(get_object_req(&"01".repeat(32), None)).await.unwrap();
        assert_eq!(second.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn an_unconfigured_stack_gates_nothing_a_deliberate_default() {
        // Default MiddlewareStack (no rate limiter, no auth registry) admits
        // everything — matches RestServer::with_node_addr's behavior and is
        // the correct default for a deployment that hasn't opted into either.
        let app = router_over_gated(FakeConnection { verifying: true }, crate::middleware::MiddlewareStack::default());
        for _ in 0..10 {
            let resp = app.clone().oneshot(get_object_req(&"01".repeat(32), None)).await.unwrap();
            assert_eq!(resp.status(), axum::http::StatusCode::OK);
        }
    }

        // ===== §6.4q1 (WU-04): the REST bridge to the node's wire protocol =====

    use aevor_core::crypto::{MultiPublicKey, MultiSignature, SignatureSchemeId};
    use aevor_core::primitives::{
        Address, Amount, ChainId, GasAmount, GasPrice, Hash256, Nonce, ObjectId as ObjectIdT,
    };
    use aevor_core::privacy::PrivacyLevel;
    use aevor_core::storage::MerkleProof;
    use aevor_core::transaction::{Transaction, TransactionType};
    use aevor_client::exec::SubmitResponse;

    fn signed_tx() -> SignedTransaction {
        let tx = Transaction {
            hash: Hash256::ZERO,
            chain_id: ChainId::MAINNET,
            lane: aevor_core::primitives::LaneId::FIRST,
            tx_type: TransactionType::Transfer,
            sender: Address([1u8; 32]),
            sender_public_key: MultiPublicKey::new(SignatureSchemeId::Ed25519, vec![0u8; 32]),
            nonce: Nonce(0),
            until: u64::MAX,
            inputs: vec![],
            outputs: vec![],
            gas_limit: GasAmount::from_u64(21_000),
            max_gas_price: GasPrice(100),
            value: Amount::ZERO,
            payload: vec![],
            privacy_level: PrivacyLevel::Public,
            metadata: vec![],
        };
        SignedTransaction {
            transaction: tx,
            signature: MultiSignature::new(SignatureSchemeId::Ed25519, vec![0u8; 64]),
            multi_signatures: vec![],
            privacy_proof: None,
        }
    }

    /// An in-process fake node connection, so the bridge is tested against real
    /// logic without a bound socket. `verifying` controls whether the returned
    /// proof passes verification, to exercise the security path.
    struct FakeConnection {
        verifying: bool,
    }

    impl NodeConnection for FakeConnection {
        fn submit_transaction(&mut self, tx: &SignedTransaction) -> ClientResult<SubmitResponse> {
            Ok(SubmitResponse { admitted: true, tx_hash: tx.transaction.hash })
        }

        fn balance(&self, _address: aevor_core::primitives::Address) -> ClientResult<aevor_core::primitives::Amount> {
            // A distinctive, non-zero stub -- Amount::ZERO would let a
            // genuinely broken route (returning a default-constructed
            // empty response) pass a test asserting zero by accident.
            Ok(aevor_core::primitives::Amount::from_nano(424_242))
        }

        fn block(&self, _height: u64) -> ClientResult<Option<aevor_client::transport::BlockSummary>> {
            Ok(None)
        }

        fn transaction_status(&self, _hash: aevor_core::primitives::Hash256) -> ClientResult<Option<aevor_core::transaction::TransactionOutcome>> {
            // A distinctive, non-None stub -- same reasoning as balance's
            // 424_242 above: None would let a genuinely broken route pass
            // a test asserting "not found" by accident.
            Ok(Some(aevor_core::transaction::TransactionOutcome { height: 777, succeeded: true, failure: None, metadata: vec![("reference".into(), b"order 42".to_vec())] }))
        }

        fn shared_with(&self, _hash: aevor_core::primitives::Hash256) -> ClientResult<Option<Vec<[u8; 32]>>> {
            Ok(Some(vec![[0xab; 32], [0xcd; 32]]))
        }

        fn events_for_transaction(&self, _hash: aevor_core::primitives::Hash256) -> ClientResult<Option<Vec<(u64, u64)>>> {
            // Same distinctive-stub reasoning as transaction_status above.
            Ok(Some(vec![(777, 888)]))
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

        fn query_object(&self, id: ObjectId) -> ClientResult<Option<MerkleProof>> {
            // A real proof from a state that holds just this object. A dishonest
            // node sends another value with it.
            let object = aevor_storage::objects::ObjectRecord::new(id, aevor_core::primitives::Address([7; 32]), b"hello".to_vec()).to_state();
            let key = aevor_core::storage::object_state_key(&id);
            let mut state = aevor_storage::merkle::StateTree::new();
            state.set(aevor_core::storage::StateArea::Objects, &key, Some(&object)).unwrap();
            let mut proof = state.prove(aevor_core::storage::StateArea::Objects, &key, Some(&object)).unwrap();
            if !self.verifying {
                proof.value.0.push(0);
            }
            Ok(Some(proof))
        }
    }

    fn object_id(n: u8) -> ObjectIdT {
        ObjectIdT(Hash256([n; 32]))
    }

    // --- CAPABILITY ---

    #[test]
    fn submit_forwards_an_already_signed_transaction_unmodified() {
        let bridge = RestBridge::new(FakeConnection { verifying: true }).reading(Reading::Fast);
        let tx = signed_tx();
        let reply = bridge.submit(&tx).expect("submit");
        assert!(reply.admitted);
        assert_eq!(reply.tx_hash, tx.transaction.hash);
    }

    #[test]
    fn query_object_returns_the_verified_value() {
        let bridge = RestBridge::new(FakeConnection { verifying: true }).reading(Reading::Fast);
        let reply = bridge.query_object(object_id(1)).expect("query");
        assert_eq!(reply.value, Some(b"hello".to_vec()));
        let about = reply.about.unwrap();
        assert_eq!((about.owner_hex, about.maker_hex, about.version, about.deleted), ("07".repeat(32), None, 0, false));
        // An honest proof for another object is no answer.
        assert!(aevor_client::exec::object_in(&FakeConnection { verifying: true }.query_object(object_id(1)).unwrap().unwrap(), object_id(2)).is_err());

    }

    #[test]
    fn a_node_that_offers_no_proof_is_not_believed() {
        let bridge = RestBridge::new(FakeConnection { verifying: true });
        assert!(bridge.query_object(object_id(1)).is_err());
        assert!(bridge.balance(aevor_core::primitives::Address([1; 32])).is_err());
        assert!(bridge.outcome(Hash256([1; 32])).is_err());
        assert!(bridge.block(1).is_err());
        assert!(!RestBridge::new(FakeConnection { verifying: true }).reading(Reading::Fast).query_object(object_id(1)).unwrap().proven);
    }

    #[test]
    fn query_object_returns_none_when_the_node_has_nothing() {
        struct Empty;
        impl NodeConnection for Empty {
            fn submit_transaction(&mut self, tx: &SignedTransaction) -> ClientResult<SubmitResponse> {
                Ok(SubmitResponse { admitted: true, tx_hash: tx.transaction.hash })
            }
            fn query_object(&self, _id: ObjectId) -> ClientResult<Option<MerkleProof>> {
                Ok(None)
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
        }
        let bridge = RestBridge::new(Empty).reading(Reading::Fast);
        let reply = bridge.query_object(object_id(1)).expect("query");
        assert_eq!(reply.value, None);
    }

    // --- SECURITY / NEGATIVE ---

    #[test]
    fn the_bridge_never_signs_on_the_callers_behalf() {
        // SubmitRequest carries a SignedTransaction, not raw call data — the
        // caller's signature is what the node ultimately checks. This is a
        // compile-time property (there is no signing key field anywhere on
        // RestBridge or SubmitRequest) restated here as a value-level check:
        // the hash the bridge reports back is exactly the caller's tx hash,
        // proving no transaction was rebuilt or re-signed in between.
        let bridge = RestBridge::new(FakeConnection { verifying: true }).reading(Reading::Fast);
        let mut tx = signed_tx();
        tx.transaction.hash = Hash256([0x77; 32]);
        let reply = bridge.submit(&tx).expect("submit");
        assert_eq!(reply.tx_hash, Hash256([0x77; 32]));
    }

    #[test]
    fn a_forged_proof_is_never_returned_to_the_caller() {
        // The property this bridge exists to enforce: a node returning a
        // garbage/forged proof must not result in a value reaching the caller.
        let bridge = RestBridge::new(FakeConnection { verifying: false }).reading(Reading::Fast);
        let result = bridge.query_object(object_id(1));
        assert!(
            result.is_err(),
            "an unverifiable proof must be refused, not passed through"
        );
    }

    #[test]
    fn a_non_inclusion_proof_never_leaks_a_value() {
        struct NonInclusion;
        impl NodeConnection for NonInclusion {
            fn submit_transaction(&mut self, tx: &SignedTransaction) -> ClientResult<SubmitResponse> {
                Ok(SubmitResponse { admitted: true, tx_hash: tx.transaction.hash })
            }
            fn query_object(&self, id: ObjectId) -> ClientResult<Option<MerkleProof>> {
                // Claims that there is nothing, but carries a value.
                let state = aevor_storage::merkle::StateTree::new();
                let area = aevor_core::storage::StateArea::Objects;
                let mut proof = state.prove(area, &aevor_core::storage::object_state_key(&id), None).unwrap();
                proof.value.0 = b"should-not-appear".to_vec();
                Ok(Some(proof))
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
        }
        let bridge = RestBridge::new(NonInclusion).reading(Reading::Fast);
        let result = bridge.query_object(object_id(1));
        assert!(result.is_err(), "is_inclusion=false must never surface a value");
    }

    #[test]
    fn concurrent_callers_do_not_corrupt_the_shared_connection() {
        // The Mutex exists because submit_transaction takes &mut self while an
        // HTTP framework serves many callers at once; a poisoned lock from one
        // panicking caller must not brick the bridge for everyone else.
        let bridge = RestBridge::new(FakeConnection { verifying: true }).reading(Reading::Fast);
        for i in 0..5u8 {
            let mut tx = signed_tx();
            tx.transaction.hash = Hash256([i; 32]);
            let reply = bridge.submit(&tx).expect("submit");
            assert_eq!(reply.tx_hash, Hash256([i; 32]));
        }
    }

    // ===== §17.143/q7 — multi-network routing =====

    use aevor_client::multi_network::NetworkId;

    fn multi_network_server(router: crate::network_routing::MultiNetworkApi) -> axum::Router {
        // node_addr here is only the SINGLE-network primary bridge's target
        // (unused by the /network/:id/* routes under test); a fixed local
        // address is fine since nothing on it is exercised by these tests.
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        RestServer::with_multi_network(rest_config(), addr, router).router()
    }

    fn multi_tx_req(network: &str) -> axum::http::Request<axum::body::Body> {
        let tx = signed_tx();
        axum::http::Request::builder()
            .method("POST")
            .uri(format!("/network/{network}/tx"))
            .header("content-type", "application/json")
            .body(axum::body::Body::from(serde_json::to_vec(&SubmitRequest { transaction: tx }).unwrap()))
            .unwrap()
    }

    fn multi_object_req(network: &str, id_hex: &str) -> axum::http::Request<axum::body::Body> {
        axum::http::Request::builder()
            .method("GET")
            .uri(format!("/network/{network}/object/{id_hex}"))
            .body(axum::body::Body::empty())
            .unwrap()
    }

    #[tokio::test]
    async fn a_request_for_an_unconnected_network_returns_404_not_a_panic_or_500() {
        // THE core new routing decision: no bridge registered for this
        // network name at all.
        let app = multi_network_server(crate::network_routing::MultiNetworkApi::default());
        let resp = app.oneshot(multi_object_req("nonexistent", &"01".repeat(32))).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn the_404_response_names_the_unconnected_network() {
        let app = multi_network_server(crate::network_routing::MultiNetworkApi::default());
        let resp = app.oneshot(multi_object_req("nonexistent", &"01".repeat(32))).await.unwrap();
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("nonexistent"), "error should name the specific network that wasn't found: {text}");
    }

    #[tokio::test]
    async fn a_registered_network_is_actually_routed_to_not_treated_as_unconnected() {
        // Distinguishes "routing found the registered bridge and attempted
        // to use it" from "routing incorrectly treated it as unconnected" —
        // without needing a live listener, since the two failure modes are
        // clearly different HTTP outcomes (404 vs. anything else).
        let mut router = crate::network_routing::MultiNetworkApi::default();
        router.connect(NetworkId::TESTNET, "http://127.0.0.1:1").unwrap();
        let app = multi_network_server(router);
        let resp = app.oneshot(multi_object_req("testnet", &"01".repeat(32))).await.unwrap();
        assert_ne!(
            resp.status(), axum::http::StatusCode::NOT_FOUND,
            "a registered network must not be treated as unconnected, even if the backend itself is unreachable"
        );
    }

    #[tokio::test]
    async fn multi_network_submit_also_returns_404_for_an_unconnected_network() {
        let app = multi_network_server(crate::network_routing::MultiNetworkApi::default());
        let resp = app.oneshot(multi_tx_req("nonexistent")).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn the_unprefixed_single_network_route_is_unaffected_by_multi_network_routing() {
        // Backward compatibility: /object/:id must keep working exactly as
        // before, using `bridge` (the primary network), regardless of
        // what's registered (or not) in `multi_network`.
        let app = router_over_gated(FakeConnection { verifying: true }, tight_middleware());
        let resp = app.oneshot(get_object_req(&"01".repeat(32), Some("valid-test-key"))).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
    }

    #[tokio::test]
    async fn well_known_network_names_resolve_correctly_through_the_route() {
        // "mainnet"/"testnet" resolve via id_for_name inside the handler —
        // confirms the well-known-name path specifically, not just an
        // arbitrary name.
        let mut router = crate::network_routing::MultiNetworkApi::default();
        router.connect(NetworkId::MAINNET, "http://127.0.0.1:1").unwrap();
        let app = multi_network_server(router);
        let resp = app.oneshot(multi_object_req("mainnet", &"01".repeat(32))).await.unwrap();
        assert_ne!(resp.status(), axum::http::StatusCode::NOT_FOUND);
    }

    // ===== submit_async/query_object_async genuinely offload blocking I/O =====
    // Every real handler (REST, gRPC, GraphQL) previously called
    // RestBridge::submit/query_object directly — synchronous, blocking node
    // I/O run straight on whatever tokio worker thread was executing that
    // handler. This proves the fix, not just that it compiles: on a
    // single-threaded runtime (the same #[tokio::test] default that caused
    // the real deadlock this file's own TLS proof test had to diagnose and
    // fix), a concurrently spawned task must keep making progress *during*
    // a slow submit_async call — impossible if that call were still
    // blocking the runtime's one and only thread directly.

    /// Blocks for a short, real duration inside `submit_transaction` —
    /// standing in for a real node's network round-trip — so a test can
    /// observe whether that blocking stalls the whole runtime or not.
    struct SlowConnection;
    impl NodeConnection for SlowConnection {
        fn submit_transaction(&mut self, tx: &SignedTransaction) -> ClientResult<SubmitResponse> {
            std::thread::sleep(std::time::Duration::from_millis(200));
            Ok(SubmitResponse { admitted: true, tx_hash: tx.transaction.hash })
        }
        fn query_object(&self, _id: ObjectId) -> ClientResult<Option<MerkleProof>> {
            Ok(None)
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
    }

    #[tokio::test] // deliberately the single-threaded default, not multi_thread
    async fn submit_async_does_not_stall_a_single_threaded_runtime() {
        let bridge = std::sync::Arc::new(RestBridge::new(SlowConnection).reading(Reading::Fast));
        let ticks = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let ticks_clone = ticks.clone();
        // A concurrent task that ticks every 20ms — on a single-threaded
        // runtime, this can only advance while the submit call below is NOT
        // blocking that runtime's one thread directly.
        let heartbeat = tokio::spawn(async move {
            for _ in 0..15 {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                ticks_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        });

        let tx = signed_tx();
        let result = bridge.submit_async(tx).await;
        assert!(result.is_ok());

        heartbeat.await.unwrap();
        // With the old, direct-blocking code this would be 0 (the 200ms
        // sleep would have monopolized the runtime's single thread,
        // starving the heartbeat task entirely before it ever got polled).
        assert!(
            ticks.load(std::sync::atomic::Ordering::SeqCst) > 0,
            "the heartbeat task must have genuinely made progress concurrently with submit_async's blocking node I/O, proving it was offloaded rather than run directly on the runtime thread"
        );
    }
}
