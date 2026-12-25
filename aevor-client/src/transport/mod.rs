//! Real socket transport for [`NodeConnection`].
//!
//! [`TcpNodeConnection`] is a request/response client that talks to a node over
//! TCP, implementing the *same* [`NodeConnection`] trait as the in-process
//! `EngineConnection` — so client code is identical whether the node is
//! in-process or across a socket. The wire is length-prefixed bincode frames;
//! the request/response envelopes ([`NodeRequest`] / [`NodeResponse`]) are
//! shared with the node-side server.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};

use serde::{Deserialize, Serialize};

use aevor_core::primitives::ObjectId;
use aevor_core::storage::MerkleProof;
use aevor_core::transaction::SignedTransaction;

use crate::exec::{NodeConnection, SubmitResponse};
use crate::{ClientError, ClientResult};

/// Which staking operation a [`SignedStakeRequest`] performs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StakeOperationKind {
    /// Lock funds into stake.
    Stake,
    /// Begin unbonding previously-staked funds. The unbonding period itself
    /// is the *server's* configured policy, not something a client
    /// requests — a client cannot pick its own unbonding period.
    Unstake,
    /// Lock funds into stake AND register as a validator — identical to
    /// `Stake` except the server also runs its self-promotion check (see
    /// `NodeEngine::register_validator`'s own doc).
    RegisterValidator,
}

/// A signed request to change a stake (§17.150/Subject 4) — proves the
/// caller genuinely controls the address whose funds are being locked or
/// unlocked. Without this, a bare `Stake{address, amount}` RPC would let
/// *anyone* force *another* address's funds into a locked, unbonding-
/// delayed state — not theft (the funds still belong to that address), but
/// real griefing (temporary denial of that address's own access to its
/// funds) — with no proof of ownership required at all.
///
/// Reuses the same scheme-agile signature verification transactions already
/// use (`aevor_crypto::agility::verify_multi`), not a new signing scheme —
/// the same Ed25519/post-quantum/hybrid taxonomy this build's
/// sender-derivation work already covers works here unchanged.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedStakeRequest {
    pub sender_public_key: aevor_core::crypto::MultiPublicKey,
    pub operation: StakeOperationKind,
    pub amount_nano: u128,
    /// A caller-chosen nonce. Stated honestly: this is domain separation
    /// (a stake-intent signature can never be replayed as, or confused
    /// with, a different signed message in this system), **not yet
    /// full replay protection** (the server does not currently track
    /// per-address staking nonces to reject a *repeated* stake request) —
    /// a real, separate increment; a replayed stake request is a
    /// lower-severity concern than a replayed payment, since it can only
    /// move the same, already-owned funds it moved the first time, not
    /// fabricate new ones.
    pub nonce: u64,
    pub signature: aevor_core::crypto::MultiSignature,
}

impl SignedStakeRequest {
    /// The exact bytes a real `Signer` should sign to produce a valid
    /// request — domain-separated by a fixed tag, the operation kind, the
    /// amount, and the nonce.
    #[must_use]
    pub fn signing_bytes(operation: StakeOperationKind, amount_nano: u128, nonce: u64) -> Vec<u8> {
        let mut b = Vec::with_capacity(32);
        b.extend_from_slice(b"AEVOR_STAKE_V1");
        b.push(match operation {
            StakeOperationKind::Stake => 0,
            StakeOperationKind::Unstake => 1,
            StakeOperationKind::RegisterValidator => 2,
        });
        b.extend_from_slice(&amount_nano.to_le_bytes());
        b.extend_from_slice(&nonce.to_le_bytes());
        b
    }

    /// Build and sign a real stake request with any real `Signer` — the
    /// same trait wallets already use to sign transactions.
    #[must_use]
    pub fn sign<S: aevor_crypto::agility::Signer>(
        wallet: &S,
        operation: StakeOperationKind,
        amount_nano: u128,
        nonce: u64,
    ) -> Self {
        let message = Self::signing_bytes(operation, amount_nano, nonce);
        Self {
            sender_public_key: wallet.public_key_multi(),
            operation,
            amount_nano,
            nonce,
            signature: wallet.sign_message(&message),
        }
    }

    /// Verify this request's signature and derive the real, proven address
    /// it applies to — `None` if the signature does not verify.
    #[must_use]
    pub fn verify_and_derive_address(&self) -> Option<aevor_core::primitives::Address> {
        let message = Self::signing_bytes(self.operation, self.amount_nano, self.nonce);
        if !aevor_crypto::agility::verify_multi(&message, &self.signature, &self.sender_public_key).is_valid() {
            return None;
        }
        Some(aevor_crypto::agility::derive_address(&self.sender_public_key))
    }
}

/// A validator's signed declaration that it provides a TEE service
/// capability (`z12`, §17.200) — mirrors [`SignedStakeRequest`]'s pattern
/// exactly: the provider identity in the resulting `ServiceCapability`
/// must be cryptographically proven, the same "ownership-proof" principle
/// every other mutation in this system already requires, not a claimed
/// field a caller could put anyone's address into.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedTeeProviderRequest {
    pub sender_public_key: aevor_core::crypto::MultiPublicKey,
    pub service_type: aevor_core::tee::TeeServiceType,
    pub platform: aevor_core::tee::TeePlatform,
    pub max_memory_bytes: usize,
    pub max_concurrent: usize,
    pub price_per_request_nano: u64,
    /// A caller-chosen nonce — domain separation, matching
    /// [`SignedStakeRequest::nonce`]'s own honestly-stated scope (not yet
    /// full replay protection).
    pub nonce: u64,
    pub signature: aevor_core::crypto::MultiSignature,
}

impl SignedTeeProviderRequest {
    /// The exact bytes a real `Signer` should sign — domain-separated by a
    /// fixed tag, every declared capability field, and the nonce.
    #[must_use]
    pub fn signing_bytes(
        service_type: aevor_core::tee::TeeServiceType,
        platform: aevor_core::tee::TeePlatform,
        max_memory_bytes: usize,
        max_concurrent: usize,
        price_per_request_nano: u64,
        nonce: u64,
    ) -> Vec<u8> {
        let mut b = Vec::with_capacity(48);
        b.extend_from_slice(b"AEVOR_TEE_PROVIDER_V1");
        b.extend_from_slice(&(service_type as u8).to_le_bytes());
        b.extend_from_slice(&(platform as u8).to_le_bytes());
        b.extend_from_slice(&max_memory_bytes.to_le_bytes());
        b.extend_from_slice(&max_concurrent.to_le_bytes());
        b.extend_from_slice(&price_per_request_nano.to_le_bytes());
        b.extend_from_slice(&nonce.to_le_bytes());
        b
    }

    /// Build and sign a real TEE provider registration with any real
    /// `Signer` — the same trait wallets already use to sign transactions
    /// and stake requests.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn sign<S: aevor_crypto::agility::Signer>(
        wallet: &S,
        service_type: aevor_core::tee::TeeServiceType,
        platform: aevor_core::tee::TeePlatform,
        max_memory_bytes: usize,
        max_concurrent: usize,
        price_per_request_nano: u64,
        nonce: u64,
    ) -> Self {
        let message = Self::signing_bytes(service_type, platform, max_memory_bytes, max_concurrent, price_per_request_nano, nonce);
        Self {
            sender_public_key: wallet.public_key_multi(),
            service_type,
            platform,
            max_memory_bytes,
            max_concurrent,
            price_per_request_nano,
            nonce,
            signature: wallet.sign_message(&message),
        }
    }

    /// Verify this request's signature and derive the real, proven address
    /// of the validator declaring this capability — `None` if the
    /// signature does not verify.
    #[must_use]
    pub fn verify_and_derive_address(&self) -> Option<aevor_core::primitives::Address> {
        let message = Self::signing_bytes(self.service_type, self.platform, self.max_memory_bytes, self.max_concurrent, self.price_per_request_nano, self.nonce);
        if !aevor_crypto::agility::verify_multi(&message, &self.signature, &self.sender_public_key).is_valid() {
            return None;
        }
        Some(aevor_crypto::agility::derive_address(&self.sender_public_key))
    }
}

/// A validator's current, real state — the response to
/// [`NodeRequest::ValidatorStatus`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ValidatorStatusReply {
    pub address_hex: String,
    pub role: String,
    pub status: String,
    pub stake_nano: u128,
    pub weight: u64,
}

/// Maximum frame size accepted on the wire (guards against absurd allocations).
const MAX_FRAME: usize = 64 * 1024 * 1024;

/// What a node reports about itself. Nodes that agree on history report the
/// same `chain_id`, `height`, `state_root` and `ledger_digest`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeStatusReply {
    /// The network the node accepts transactions for.
    pub chain_id: u64,
    /// Rounds completed.
    pub height: u64,
    /// Object state root, hex.
    pub state_root: String,
    /// Account ledger digest (balances, stakes, delegations, nonces), hex.
    pub ledger_digest: String,
    /// Transactions waiting for a round.
    pub pending_transactions: u64,
    /// Accounts with stake.
    pub staked_accounts: u64,
    /// What one gas costs now, in nano. It moves with demand.
    pub base_fee: u64,
    /// Execution rules version; validators must match.
    pub rules_version: u32,
    /// Whether the node runs rounds with peers.
    pub networked: bool,
    /// The network's fingerprint, hex; see [`crate::trust::network_fingerprint`].
    pub network: String,
    /// Stands for the state and the rules the network began with, hex.
    pub genesis: String,
    /// The height of the newest checkpoint: a state the validators have signed.
    /// Today every height becomes one with the vote on the next.
    pub signed_height: Option<u64>,
    /// The present epoch, counted from 0.
    pub epoch: u64,
    /// Heights of the present epoch that are done, of [`Self::epoch_length`].
    pub epoch_height: u64,
    pub epoch_length: u64,
    /// Whether other validators vote from the next height on.
    pub validators_change: bool,
    /// Validators with a vote.
    pub validators: u64,
    /// The TEE detected on the node's machine, if any.
    pub tee_platform: Option<String>,
}

/// What a block contains.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockSummary {
    /// Its height.
    pub height: u64,
    /// Its hash.
    pub block_hash: aevor_core::primitives::Hash256,
    /// The hash of the block before it; zero for the first.
    pub previous: aevor_core::primitives::Hash256,
    /// The root of the state after it.
    pub state_root: aevor_core::primitives::Hash256,
    /// Its transactions, by lane.
    pub transactions: Vec<BlockTransaction>,
}

impl BlockSummary {
    /// The hash that belongs to its content.
    #[must_use]
    pub fn computed_hash(&self) -> aevor_core::primitives::Hash256 {
        let mut hasher = aevor_crypto::hash::Blake3Hasher::new();
        hasher.update(b"aevor-block");
        hasher.update(&self.height.to_le_bytes());
        hasher.update(&self.previous.0);
        hasher.update(&self.state_root.0);
        hasher.update(&(self.transactions.len() as u64).to_le_bytes());
        for tx in &self.transactions {
            hasher.update(&tx.hash.0);
            hasher.update(&tx.sender.0);
            hasher.update(&[u8::from(tx.succeeded)]);
            hasher.update(&tx.details.0);
        }
        hasher.finalize().0
    }
}

/// A transaction in a [`BlockSummary`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockTransaction {
    /// Its hash.
    pub hash: aevor_core::primitives::Hash256,
    /// Who signed it.
    pub sender: aevor_core::primitives::Address,
    /// Whether it took effect.
    pub succeeded: bool,
    /// Stands for its note, its events and why it failed; see [`Self::details_of`].
    pub details: aevor_core::primitives::Hash256,
}

impl BlockTransaction {
    /// What stands for a transaction's note, its events (topic and data) and the
    /// reason it failed.
    #[must_use]
    pub fn details_of(
        note: &[(String, Vec<u8>)],
        events: &[(u64, u64)],
        failure: Option<aevor_core::transaction::FailureReason>,
    ) -> aevor_core::primitives::Hash256 {
        let mut hasher = aevor_crypto::hash::Blake3Hasher::new();
        hasher.update(b"aevor-details");
        hasher.update(&bincode::serialize(&(note, events, failure)).unwrap_or_default());
        hasher.finalize().0
    }
}

/// A request from a client to a node.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum NodeRequest {
    /// Submit a signed transaction to the node's mempool.
    Submit(SignedTransaction),
    /// Query for an object's inclusion proof.
    Query(ObjectId),
    /// Query an account's current real balance (Subject 2, §17.196) — the
    /// missing external CLI/API piece the checklist itself named; the
    /// engine-side `NodeEngine::balance_of` this wraps already existed.
    Balance(aevor_core::primitives::Address),
    /// The height a transaction was genuinely included at, if this node
    /// has seen it (Subject 2, §17.197) — the honest, single-node piece
    /// of "confirmation tracking"; see `NodeEngine::transaction_height`'s
    /// own doc for why full multi-validator confirmation against the four
    /// security levels is a separate, currently-blocked question.
    TransactionStatus(aevor_core::primitives::Hash256),
    /// Real `(topic, data)` events a transaction genuinely emitted via
    /// `Instruction::Emit`, if this node has any on record (§17.214/WU-26
    /// `ea3`) — see `NodeEngine::events_for_transaction`'s own doc.
    TransactionEvents(aevor_core::primitives::Hash256),
    /// A signed staking operation (§17.150) — stake, unstake, or register as
    /// a validator. See [`SignedStakeRequest`]'s own doc for why this must
    /// be signed rather than a bare address.
    Stake(SignedStakeRequest),
    /// A validator's signed declaration that it provides a TEE service
    /// capability (`z12`, §17.200). See [`SignedTeeProviderRequest`]'s own
    /// doc for why this must be signed rather than a claimed address.
    RegisterTeeProvider(SignedTeeProviderRequest),
    /// A client's request to allocate a TEE service instance from a
    /// registered provider (`z12`, §17.200). Not signed: allocation is a
    /// match-and-quote operation against already-registered, already-
    /// proven providers — it commits no funds and grants no capability
    /// the requestor didn't already have the right to ask for.
    AllocateTeeService(aevor_tee::service::TeeServiceRequest),
    /// Look up a validator's current real state by address.
    ValidatorStatus(aevor_core::primitives::Address),
    /// Every address with a currently nonzero stake.
    ListValidators,
    /// The node's own view of the chain.
    NodeStatus,
    /// What the block at this height contains.
    Block(u64),
    /// Something in the state, with its proof and the validators' signatures.
    Proven(crate::trust::StateItem),
    /// A block, with its proof and the validators' signatures.
    ProvenBlock(u64),
    /// A transaction of the newest height, with the evidence of its lane.
    FreshOutcome(aevor_core::primitives::Hash256),
    /// The code the network accepts.
    AcceptedCode,
    /// The first change of validators after a height.
    HandoverAfter(u64),
    /// The validators the network began with.
    FirstValidators,
    /// Real, verified slashing evidence submission (§17.156) — the wire
    /// protocol on top of `NodeEngine::submit_verified_slashing_evidence`
    /// (§17.155). Reuses `aevor_consensus::slashing::SlashingEvidence`
    /// directly as the wire payload — no separate wrapper type needed
    /// (unlike staking's `SignedStakeRequest`), since the evidence *itself*
    /// carries the cryptographic proof the server verifies; there's no
    /// caller-identity signature to add on top the way staking needed.
    SlashReport(aevor_consensus::slashing::SlashingEvidence),
}

/// A node's response to a [`NodeRequest`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum NodeResponse {
    /// Result of a submit.
    Submit(SubmitResponse),
    /// Result of a query (inclusion proof, or `None` if absent).
    Query(Option<MerkleProof>),
    /// An account's current real balance — zero if never funded, matching
    /// `NodeEngine::balance_of`'s own semantics exactly.
    Balance(aevor_core::primitives::Amount),
    /// What became of a transaction, or `None` if no round has processed it.
    TransactionStatus(Option<aevor_core::transaction::TransactionOutcome>),
    /// A transaction's real emitted events, or `None` if this node has
    /// none on record for it (§17.214/WU-26 `ea3`).
    TransactionEvents(Option<Vec<(u64, u64)>>),
    /// Result of a staking operation — `true` on success.
    Stake(bool),
    /// Result of a TEE provider registration — `true` on success (the
    /// signature verified and the capability was registered).
    RegisterTeeProvider(bool),
    /// A genuine allocation — see [`NodeRequest::AllocateTeeService`]'s
    /// doc. Failure to find a matching provider surfaces as
    /// [`NodeResponse::Error`], matching every other fallible request.
    AllocateTeeService(aevor_tee::service::TeeServiceResponse),
    /// A validator's current state, or `None` if it has no stake at all.
    ValidatorStatus(Option<ValidatorStatusReply>),
    /// Every currently-staked validator.
    ListValidators(Vec<ValidatorStatusReply>),
    /// The node's own view of the chain.
    NodeStatus(NodeStatusReply),
    /// A block, or `None` if the node does not have it.
    Block(Option<BlockSummary>),
    /// `None`: nothing is signed yet.
    Proven(Option<crate::trust::ProvenAnswer>),
    /// `None`: no signed state covers it yet.
    ProvenBlock(Option<crate::trust::ProvenBlock>),
    /// `None`: it is not in the newest height.
    FreshOutcome(Option<Box<crate::trust::FreshOutcome>>),
    AcceptedCode(crate::trust::AcceptedCode),
    /// `None`: there is none.
    HandoverAfter(Option<crate::trust::Handover>),
    FirstValidators(Vec<crate::trust::Seat>),
    /// Result of a slash report — the real, applied penalties, only present
    /// when the evidence genuinely verified.
    SlashReport(Vec<aevor_consensus::slashing::SlashingPenalty>),
    /// The node failed to process the request.
    Error(String),
}


/// Write a length-prefixed frame (4-byte little-endian length + payload).
///
/// # Errors
/// Returns an I/O error if the write fails.
pub fn write_frame<W: Write>(w: &mut W, bytes: &[u8]) -> std::io::Result<()> {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_le_bytes();
    w.write_all(&len)?;
    w.write_all(bytes)?;
    w.flush()
}

/// Read a length-prefixed frame written by [`write_frame`].
///
/// # Errors
/// Returns an I/O error if the read fails or the frame is oversized.
pub fn read_frame<R: Read>(r: &mut R) -> std::io::Result<Vec<u8>> {
    read_frame_up_to(r, MAX_FRAME)
}

/// [`read_frame`] with a tighter limit, for reading from untrusted clients.
///
/// # Errors
/// An I/O failure, or a frame longer than `max`.
pub fn read_frame_up_to<R: Read>(r: &mut R, max: usize) -> std::io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > max {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame exceeds maximum size",
        ));
    }
    // Grows with what actually arrives, not with what the sender claims.
    let mut buf = Vec::new();
    std::io::Read::take(&mut *r, len as u64).read_to_end(&mut buf)?;
    if buf.len() != len {
        return Err(std::io::ErrorKind::UnexpectedEof.into());
    }
    Ok(buf)
}

/// Either kind of stream a [`TcpNodeConnection`] can hold open, so
/// [`TcpNodeConnection::round_trip`] can reuse whichever one it already has
/// without the caller needing to know which.
enum PersistentStream {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

impl Read for PersistentStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for PersistentStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

/// A `NodeConnection` that talks to a node over TCP.
///
/// Holds one real, persistent connection open and reuses it across calls —
/// established lazily on first use, transparently reconnected on any
/// failure (including the server closing an idle connection after its own
/// read timeout, which is expected and not treated as an error). This
/// closes what used to be a real, named simplification here ("each call
/// opens a short connection... persistent connections are a refinement"):
/// opening a fresh TCP connection — and, with TLS on, a full handshake —
/// for every single request is the dominant per-request cost at any real
/// request rate, several orders of magnitude more than the actual node-side
/// work (signature verification and a mempool push) it's paying for. The
/// wire protocol already supported this — [`node::server::NodeServer`]'s own
/// `handle_connection`/`handle_tls_connection` loop over a connection until
/// the client closes it or goes idle past the configured timeout; only the
/// client was closing after one round trip regardless.
///
/// The inner `Mutex` is not for cross-thread contention (callers needing
/// genuine concurrent access already go through [`crate::exec::NodeConnection`]
/// implementors wrapped in their own outer lock, e.g. `RestBridge`'s
/// `Mutex<C>`) — it exists so a `&self` method ([`NodeConnection::query_object`]
/// takes `&self`, not `&mut self`) can still update the held connection,
/// without changing that trait's signature.
pub struct TcpNodeConnection {
    addr: SocketAddr,
    /// Real, opt-in TLS (§17.163) — `None` (via [`Self::connect`]) means
    /// plaintext, unchanged from before this existed. `Some` (via
    /// [`Self::connect_tls`]) means every request goes over a real TLS
    /// handshake, with the server's certificate verified against a pinned
    /// fingerprint (`aevor_client::tls::pinned_client_config`).
    tls_config: Option<std::sync::Arc<rustls::ClientConfig>>,
    stream: std::sync::Mutex<Option<PersistentStream>>,
}

/// The `host:port` in a node's address, such as `http://10.0.0.1:26658`.
/// `encrypted` says whether the caller will encrypt the connection.
///
/// # Errors
/// An `https://` address that would not be encrypted.
pub fn host_of(endpoint: &str, encrypted: bool) -> ClientResult<&str> {
    if endpoint.starts_with("https://") && !encrypted {
        return Err(ClientError::ConnectionFailed {
            endpoint: endpoint.to_string(),
            reason: "an https address needs the fingerprint of the node's certificate, which the node prints when \
                     started with --tls; without it the connection would not be encrypted"
                .into(),
        });
    }
    let host = ["http://", "https://", "grpc://"].iter().find_map(|scheme| endpoint.strip_prefix(scheme));
    Ok(host.unwrap_or(endpoint).trim_end_matches('/'))
}

impl TcpNodeConnection {
    /// Connect to `endpoint`: encrypted when the fingerprint of the node's
    /// certificate is given, and then only to the node that has it.
    ///
    /// # Errors
    /// An `https://` address without a fingerprint, or one that is no IP
    /// address with a port.
    pub fn to_endpoint(endpoint: &str, fingerprint: Option<[u8; 32]>) -> ClientResult<Self> {
        let failed = |reason: String| ClientError::ConnectionFailed { endpoint: endpoint.to_string(), reason };
        let address = host_of(endpoint, fingerprint.is_some())?
            .parse()
            .map_err(|_| failed("not an IP address with a port; host names are not looked up here".into()))?;
        Ok(match fingerprint {
            Some(pinned) => Self::connect_tls(address, crate::tls::pinned_client_config(pinned).map_err(failed)?),
            None => Self::connect(address),
        })
    }

    /// Create a connection targeting a node's request/response address.
    #[must_use]
    pub fn connect(addr: SocketAddr) -> Self {
        Self { addr, tls_config: None, stream: std::sync::Mutex::new(None) }
    }

    /// Like [`Self::connect`], but every request is sent over a real TLS
    /// handshake, verified against `tls_config`'s pinned fingerprint —
    /// build one with [`crate::tls::pinned_client_config`].
    #[must_use]
    pub fn connect_tls(addr: SocketAddr, tls_config: std::sync::Arc<rustls::ClientConfig>) -> Self {
        Self { addr, tls_config: Some(tls_config), stream: std::sync::Mutex::new(None) }
    }

    fn connect_new(&self) -> ClientResult<PersistentStream> {
        match &self.tls_config {
            None => {
                let stream = TcpStream::connect(self.addr)
                    .map_err(|e| ClientError::InvalidResponse { reason: e.to_string() })?;
                Ok(PersistentStream::Plain(stream))
            }
            Some(tls_config) => {
                let tcp_stream = TcpStream::connect(self.addr)
                    .map_err(|e| ClientError::InvalidResponse { reason: e.to_string() })?;
                // No real hostname to verify — AEVOR nodes are addressed by
                // IP, and the whole point of pinning is that we're not
                // relying on hostname/CA validation anyway.
                let server_name = rustls::pki_types::ServerName::IpAddress(self.addr.ip().into());
                let conn = rustls::ClientConnection::new(tls_config.clone(), server_name)
                    .map_err(|e| ClientError::InvalidResponse { reason: format!("TLS handshake setup failed: {e}") })?;
                Ok(PersistentStream::Tls(Box::new(rustls::StreamOwned::new(conn, tcp_stream))))
            }
        }
    }

    /// One request/response over `stream`, real I/O, no reconnect logic —
    /// [`Self::round_trip`] is what decides whether a failure here means
    /// "reconnect and retry."
    fn try_once(stream: &mut PersistentStream, bytes: &[u8]) -> ClientResult<Vec<u8>> {
        write_frame(stream, bytes).map_err(|e| ClientError::InvalidResponse { reason: e.to_string() })?;
        read_frame(stream).map_err(|e| ClientError::InvalidResponse { reason: e.to_string() })
    }

    fn round_trip(&self, request: &NodeRequest) -> ClientResult<NodeResponse> {
        let bytes = bincode::serialize(request)
            .map_err(|e| ClientError::InvalidResponse { reason: e.to_string() })?;
        let mut guard = self.stream.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.is_none() {
            *guard = Some(self.connect_new()?);
        }
        // The common, fast path: reuse the connection already open. Any
        // failure here — the server timed out an idle connection, a
        // transient network error, the very first use of a never-connected
        // stream is impossible by construction above — gets exactly one
        // real reconnect-and-retry, not a silent swallow and not an
        // unbounded retry loop.
        let response_bytes = if let Ok(bytes) = Self::try_once(guard.as_mut().expect("just set above"), &bytes) {
            bytes
        } else {
            *guard = Some(self.connect_new()?);
            Self::try_once(guard.as_mut().expect("just set above"), &bytes)?
        };
        bincode::deserialize(&response_bytes)
            .map_err(|e| ClientError::InvalidResponse { reason: e.to_string() })
    }
}

impl NodeConnection for TcpNodeConnection {
    fn submit_transaction(&mut self, tx: &SignedTransaction) -> ClientResult<SubmitResponse> {
        match self.round_trip(&NodeRequest::Submit(tx.clone()))? {
            NodeResponse::Submit(r) => Ok(r),
            NodeResponse::Error(reason) => Err(ClientError::InvalidResponse { reason }),
            other => Err(ClientError::InvalidResponse {
                reason: format!("unexpected {other:?} response to submit"),
            }),
        }
    }

    fn query_object(&self, id: ObjectId) -> ClientResult<Option<MerkleProof>> {
        match self.round_trip(&NodeRequest::Query(id))? {
            NodeResponse::Query(p) => Ok(p),
            NodeResponse::Error(reason) => Err(ClientError::InvalidResponse { reason }),
            other => Err(ClientError::InvalidResponse {
                reason: format!("unexpected {other:?} response to query"),
            }),
        }
    }

    fn balance(&self, address: aevor_core::primitives::Address) -> ClientResult<aevor_core::primitives::Amount> {
        match self.round_trip(&NodeRequest::Balance(address))? {
            NodeResponse::Balance(amount) => Ok(amount),
            NodeResponse::Error(reason) => Err(ClientError::InvalidResponse { reason }),
            other => Err(ClientError::InvalidResponse {
                reason: format!("unexpected {other:?} response to balance query"),
            }),
        }
    }

    fn transaction_status(&self, hash: aevor_core::primitives::Hash256) -> ClientResult<Option<aevor_core::transaction::TransactionOutcome>> {
        match self.round_trip(&NodeRequest::TransactionStatus(hash))? {
            NodeResponse::TransactionStatus(height) => Ok(height),
            NodeResponse::Error(reason) => Err(ClientError::InvalidResponse { reason }),
            other => Err(ClientError::InvalidResponse {
                reason: format!("unexpected {other:?} response to transaction status query"),
            }),
        }
    }

    fn block(&self, height: u64) -> ClientResult<Option<BlockSummary>> {
        match self.round_trip(&NodeRequest::Block(height))? {
            NodeResponse::Block(block) => Ok(block),
            NodeResponse::Error(reason) => Err(ClientError::InvalidResponse { reason }),
            other => Err(ClientError::InvalidResponse { reason: format!("unexpected {other:?} response to block query") }),
        }
    }

    fn proven(&self, item: &crate::trust::StateItem) -> ClientResult<Option<crate::trust::ProvenAnswer>> {
        match self.round_trip(&NodeRequest::Proven(item.clone()))? {
            NodeResponse::Proven(answer) => Ok(answer),
            NodeResponse::Error(reason) => Err(ClientError::InvalidResponse { reason }),
            other => Err(ClientError::InvalidResponse { reason: format!("unexpected {other:?} response") }),
        }
    }

    fn proven_block(&self, height: u64) -> ClientResult<Option<crate::trust::ProvenBlock>> {
        match self.round_trip(&NodeRequest::ProvenBlock(height))? {
            NodeResponse::ProvenBlock(answer) => Ok(answer),
            NodeResponse::Error(reason) => Err(ClientError::InvalidResponse { reason }),
            other => Err(ClientError::InvalidResponse { reason: format!("unexpected {other:?} response") }),
        }
    }

    fn handover_after(&self, height: u64) -> ClientResult<Option<crate::trust::Handover>> {
        match self.round_trip(&NodeRequest::HandoverAfter(height))? {
            NodeResponse::HandoverAfter(answer) => Ok(answer),
            NodeResponse::Error(reason) => Err(ClientError::InvalidResponse { reason }),
            other => Err(ClientError::InvalidResponse { reason: format!("unexpected {other:?} response") }),
        }
    }

    fn first_validators(&self) -> ClientResult<Vec<crate::trust::Seat>> {
        match self.round_trip(&NodeRequest::FirstValidators)? {
            NodeResponse::FirstValidators(answer) => Ok(answer),
            NodeResponse::Error(reason) => Err(ClientError::InvalidResponse { reason }),
            other => Err(ClientError::InvalidResponse { reason: format!("unexpected {other:?} response") }),
        }
    }

    fn fresh_outcome(&self, hash: aevor_core::primitives::Hash256) -> ClientResult<Option<crate::trust::FreshOutcome>> {
        match self.round_trip(&NodeRequest::FreshOutcome(hash))? {
            NodeResponse::FreshOutcome(answer) => Ok(answer.map(|fresh| *fresh)),
            NodeResponse::Error(reason) => Err(ClientError::InvalidResponse { reason }),
            other => Err(ClientError::InvalidResponse { reason: format!("unexpected {other:?} response") }),
        }
    }

    fn accepted_code(&self) -> ClientResult<crate::trust::AcceptedCode> {
        match self.round_trip(&NodeRequest::AcceptedCode)? {
            NodeResponse::AcceptedCode(answer) => Ok(answer),
            NodeResponse::Error(reason) => Err(ClientError::InvalidResponse { reason }),
            other => Err(ClientError::InvalidResponse { reason: format!("unexpected {other:?} response") }),
        }
    }

    fn events_for_transaction(&self, hash: aevor_core::primitives::Hash256) -> ClientResult<Option<Vec<(u64, u64)>>> {
        match self.round_trip(&NodeRequest::TransactionEvents(hash))? {
            NodeResponse::TransactionEvents(events) => Ok(events),
            NodeResponse::Error(reason) => Err(ClientError::InvalidResponse { reason }),
            other => Err(ClientError::InvalidResponse {
                reason: format!("unexpected {other:?} response to transaction events query"),
            }),
        }
    }

    fn register_tee_provider(&mut self, req: &SignedTeeProviderRequest) -> ClientResult<bool> {
        match self.round_trip(&NodeRequest::RegisterTeeProvider(req.clone()))? {
            NodeResponse::RegisterTeeProvider(ok) => Ok(ok),
            NodeResponse::Error(reason) => Err(ClientError::InvalidResponse { reason }),
            other => Err(ClientError::InvalidResponse {
                reason: format!("unexpected {other:?} response to TEE provider registration"),
            }),
        }
    }

    fn allocate_tee_service(&mut self, req: &aevor_tee::service::TeeServiceRequest) -> ClientResult<aevor_tee::service::TeeServiceResponse> {
        match self.round_trip(&NodeRequest::AllocateTeeService(req.clone()))? {
            NodeResponse::AllocateTeeService(resp) => Ok(resp),
            NodeResponse::Error(reason) => Err(ClientError::InvalidResponse { reason }),
            other => Err(ClientError::InvalidResponse {
                reason: format!("unexpected {other:?} response to TEE service allocation"),
            }),
        }
    }
}

impl TcpNodeConnection {
    /// Submit a signed staking operation (§17.150) — stake, unstake, or
    /// register as a validator. Not a [`NodeConnection`] trait method:
    /// staking is a validator-management capability, not part of the core
    /// read/write interface every connection type (including test fakes
    /// unrelated to staking) would need to implement.
    ///
    /// # Errors
    /// Returns a client error if the underlying transport fails, or if the
    /// node reports the operation failed (e.g. the signature didn't verify,
    /// or the resulting stake would be insufficient or over-drawn — see
    /// `NodeEngine::stake`/`register_validator`/`unstake`'s own docs for
    /// exactly which conditions fail).
    pub fn submit_stake(&self, request: &SignedStakeRequest) -> ClientResult<bool> {
        match self.round_trip(&NodeRequest::Stake(request.clone()))? {
            NodeResponse::Stake(ok) => Ok(ok),
            NodeResponse::Error(reason) => Err(ClientError::InvalidResponse { reason }),
            other => Err(ClientError::InvalidResponse {
                reason: format!("unexpected {other:?} response to stake"),
            }),
        }
    }

    /// Look up a validator's current real state.
    ///
    /// # Errors
    /// Returns a client error if the underlying transport fails.
    pub fn validator_status(
        &self,
        address: aevor_core::primitives::Address,
    ) -> ClientResult<Option<ValidatorStatusReply>> {
        match self.round_trip(&NodeRequest::ValidatorStatus(address))? {
            NodeResponse::ValidatorStatus(status) => Ok(status),
            NodeResponse::Error(reason) => Err(ClientError::InvalidResponse { reason }),
            other => Err(ClientError::InvalidResponse {
                reason: format!("unexpected {other:?} response to validator status"),
            }),
        }
    }

    /// The node's own view of the chain.
    ///
    /// # Errors
    /// Returns a client error if the underlying transport fails.
    pub fn node_status(&self) -> ClientResult<NodeStatusReply> {
        match self.round_trip(&NodeRequest::NodeStatus)? {
            NodeResponse::NodeStatus(status) => Ok(status),
            NodeResponse::Error(reason) => Err(ClientError::InvalidResponse { reason }),
            other => Err(ClientError::InvalidResponse { reason: format!("unexpected {other:?} response to node status") }),
        }
    }

    /// The price limit to put on a transaction sent now: twice what gas costs,
    /// so that it survives rising demand but not a runaway fee.
    ///
    /// # Errors
    /// Returns a client error if the underlying transport fails.
    pub fn suggested_max_gas_price(&self) -> ClientResult<aevor_core::primitives::GasPrice> {
        Ok(aevor_core::primitives::GasPrice(self.node_status()?.base_fee.saturating_mul(2)))
    }

    /// Every currently-staked validator this node knows about.
    ///
    /// # Errors
    /// Returns a client error if the underlying transport fails.
    pub fn list_validators(&self) -> ClientResult<Vec<ValidatorStatusReply>> {
        match self.round_trip(&NodeRequest::ListValidators)? {
            NodeResponse::ListValidators(list) => Ok(list),
            NodeResponse::Error(reason) => Err(ClientError::InvalidResponse { reason }),
            other => Err(ClientError::InvalidResponse {
                reason: format!("unexpected {other:?} response to list validators"),
            }),
        }
    }

    /// Submit slashing evidence (§17.156) — the node verifies it
    /// cryptographically (see `NodeEngine::submit_verified_slashing_evidence`'s
    /// own doc for exactly what's checked) before applying any consequence.
    ///
    /// # Errors
    /// Returns a client error if the underlying transport fails, or if the
    /// node rejects the evidence (malformed, doesn't decode, doesn't name
    /// the real signed producer, doesn't actually conflict, or is an
    /// evidence type with no verification path yet).
    pub fn submit_slash_report(
        &self,
        evidence: &aevor_consensus::slashing::SlashingEvidence,
    ) -> ClientResult<Vec<aevor_consensus::slashing::SlashingPenalty>> {
        match self.round_trip(&NodeRequest::SlashReport(evidence.clone()))? {
            NodeResponse::SlashReport(penalties) => Ok(penalties),
            NodeResponse::Error(reason) => Err(ClientError::InvalidResponse { reason }),
            other => Err(ClientError::InvalidResponse {
                reason: format!("unexpected {other:?} response to slash report"),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    // §17.150's own types, tested directly here — previously covered only
    // indirectly via node::server::tests' real TCP round-trips and
    // aevor-cli::validator::tests' signing tests, never within this crate's
    // own module. A real completeness gap, found and closed, not left
    // implicit.
    use super::*;
    use aevor_crypto::agility::Signer;
    use aevor_crypto::signatures::Ed25519KeyPair;

    // --- signing_bytes: domain separation ---

    #[test]
    fn signing_bytes_differs_by_operation_kind() {
        let a = SignedStakeRequest::signing_bytes(StakeOperationKind::Stake, 100, 1);
        let b = SignedStakeRequest::signing_bytes(StakeOperationKind::Unstake, 100, 1);
        let c = SignedStakeRequest::signing_bytes(StakeOperationKind::RegisterValidator, 100, 1);
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_ne!(b, c);
    }

    #[test]
    fn signing_bytes_differs_by_amount() {
        let a = SignedStakeRequest::signing_bytes(StakeOperationKind::Stake, 100, 1);
        let b = SignedStakeRequest::signing_bytes(StakeOperationKind::Stake, 200, 1);
        assert_ne!(a, b);
    }

    #[test]
    fn signing_bytes_differs_by_nonce() {
        let a = SignedStakeRequest::signing_bytes(StakeOperationKind::Stake, 100, 1);
        let b = SignedStakeRequest::signing_bytes(StakeOperationKind::Stake, 100, 2);
        assert_ne!(a, b);
    }

    // --- CAPABILITY: sign + verify round trip ---

    #[test]
    fn a_genuinely_signed_request_verifies_and_derives_the_real_signer_address() {
        let wallet = Ed25519KeyPair::from_seed([50u8; 32]);
        let req = SignedStakeRequest::sign(&wallet, StakeOperationKind::Stake, 1_000, 1);
        let derived = req.verify_and_derive_address().expect("a genuinely signed request must verify");
        assert_eq!(derived, aevor_crypto::agility::derive_address(&wallet.public_key_multi()));
    }

    #[test]
    fn every_field_round_trips_exactly_as_signed() {
        let wallet = Ed25519KeyPair::from_seed([51u8; 32]);
        let req = SignedStakeRequest::sign(&wallet, StakeOperationKind::RegisterValidator, 4_242, 7);
        assert_eq!(req.operation, StakeOperationKind::RegisterValidator);
        assert_eq!(req.amount_nano, 4_242);
        assert_eq!(req.nonce, 7);
    }

    // --- SECURITY / NEGATIVE ---

    #[test]
    fn a_signature_from_a_different_key_does_not_verify() {
        let signer = Ed25519KeyPair::from_seed([52u8; 32]);
        let impostor = Ed25519KeyPair::from_seed([53u8; 32]);
        let message = SignedStakeRequest::signing_bytes(StakeOperationKind::Stake, 500, 1);
        let req = SignedStakeRequest {
            sender_public_key: signer.public_key_multi(),
            operation: StakeOperationKind::Stake,
            amount_nano: 500,
            nonce: 1,
            signature: impostor.sign_message(&message), // signed by the WRONG key
        };
        assert!(req.verify_and_derive_address().is_none());
    }

    #[test]
    fn tampering_with_the_amount_after_signing_invalidates_it() {
        let wallet = Ed25519KeyPair::from_seed([54u8; 32]);
        let mut req = SignedStakeRequest::sign(&wallet, StakeOperationKind::Stake, 100, 1);
        req.amount_nano = 999; // tampered after signing
        assert!(req.verify_and_derive_address().is_none());
    }

    #[test]
    fn tampering_with_the_nonce_after_signing_invalidates_it() {
        let wallet = Ed25519KeyPair::from_seed([55u8; 32]);
        let mut req = SignedStakeRequest::sign(&wallet, StakeOperationKind::Stake, 100, 1);
        req.nonce = 2; // tampered after signing
        assert!(req.verify_and_derive_address().is_none());
    }

    #[test]
    fn tampering_with_the_operation_after_signing_invalidates_it() {
        let wallet = Ed25519KeyPair::from_seed([56u8; 32]);
        let mut req = SignedStakeRequest::sign(&wallet, StakeOperationKind::Stake, 100, 1);
        req.operation = StakeOperationKind::RegisterValidator; // tampered after signing
        assert!(req.verify_and_derive_address().is_none());
    }

    #[test]
    fn two_different_signers_derive_two_different_addresses() {
        let a = Ed25519KeyPair::from_seed([57u8; 32]);
        let b = Ed25519KeyPair::from_seed([58u8; 32]);
        let req_a = SignedStakeRequest::sign(&a, StakeOperationKind::Stake, 100, 1);
        let req_b = SignedStakeRequest::sign(&b, StakeOperationKind::Stake, 100, 1);
        assert_ne!(
            req_a.verify_and_derive_address().unwrap(),
            req_b.verify_and_derive_address().unwrap()
        );
    }

    #[test]
    fn a_post_quantum_signer_also_signs_and_verifies_correctly() {
        // Confirms the scheme-agile design genuinely works beyond Ed25519 —
        // matching this build's established taxonomy (classical/PQ/hybrid),
        // not assumed from the Ed25519 cases alone.
        let wallet = aevor_crypto::post_quantum::ml_dsa::MlDsa65KeyPair::generate().unwrap();
        let req = SignedStakeRequest::sign(&wallet, StakeOperationKind::Stake, 100, 1);
        let derived = req.verify_and_derive_address().expect("a real ML-DSA-65 signature must verify");
        assert_eq!(derived, aevor_crypto::agility::derive_address(&wallet.public_key_multi()));
    }

    #[test]
    fn https_is_encrypted_or_refused() {
        assert_eq!(host_of("http://10.0.0.1:5/", false).unwrap(), "10.0.0.1:5");
        assert_eq!(host_of("10.0.0.1:5", false).unwrap(), "10.0.0.1:5");
        assert!(host_of("https://10.0.0.1:5", false).unwrap_err().to_string().contains("fingerprint"));
        assert!(TcpNodeConnection::to_endpoint("https://10.0.0.1:5", None).is_err());
        assert!(TcpNodeConnection::to_endpoint("https://10.0.0.1:5", Some([1; 32])).unwrap().tls_config.is_some());
        // Whoever gives a fingerprint wants encryption, whatever the prefix.
        assert!(TcpNodeConnection::to_endpoint("10.0.0.1:5", Some([1; 32])).unwrap().tls_config.is_some());
        assert!(TcpNodeConnection::to_endpoint("http://10.0.0.1:5", None).unwrap().tls_config.is_none());
        assert!(TcpNodeConnection::to_endpoint("http://node.example:5", None).is_err());
    }
}
