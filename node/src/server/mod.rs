//! Node-side request/response server.
//!
//! [`NodeServer`] listens on TCP and serves client [`NodeRequest`]s against a
//! shared [`NodeEngine`], returning [`NodeResponse`]s. It is the server end of
//! the same wire protocol `aevor_client::transport::TcpNodeConnection` speaks,
//! so a remote client and an in-process `EngineConnection` drive identical
//! engine logic. The engine is shared behind a mutex; each request is handled
//! under a short lock.

use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use aevor_client::exec::SubmitResponse;
use aevor_client::transport::{
    read_frame_up_to, write_frame, NodeRequest, NodeResponse, ValidatorStatusReply,
};

use crate::engine::NodeEngine;

/// The longest page of an account's objects.
const MOST_OBJECTS_AT_ONCE: u32 = 100;

/// Open connections per remote address.
type Remotes = Arc<std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, usize>>>;

/// One remote connection's place in [`Remotes`], released when dropped.
struct RemoteSlot(Option<(Remotes, std::net::IpAddr)>);

impl RemoteSlot {
    fn take(remotes: &Remotes, ip: std::net::IpAddr) -> Option<Self> {
        if ip.to_canonical().is_loopback() {
            return Some(Self(None));
        }
        let mut open = remotes.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let count = open.entry(ip).or_insert(0);
        if *count >= NodeServer::MAX_CONNECTIONS_PER_REMOTE {
            return None;
        }
        *count += 1;
        Some(Self(Some((Arc::clone(remotes), ip))))
    }
}

impl Drop for RemoteSlot {
    fn drop(&mut self) {
        if let Some((remotes, ip)) = &self.0 {
            let mut open = remotes.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(count) = open.get_mut(ip) {
                *count -= 1;
                if *count == 0 {
                    open.remove(ip);
                }
            }
        }
    }
}

/// A running [`NodeServer`] instance — the bound address, plus real,
/// synchronous shutdown (§17.153, closing the gap `NodeHandle::shutdown`'s
/// own doc previously stated honestly: the accept loop had no cancellation
/// mechanism at all).
///
/// # How shutdown actually works
/// The accept loop uses a **non-blocking** listener, checking
/// `should_stop` between accept attempts rather than blocking forever
/// inside `accept()` (the standard, portable, safe pattern for cancelling a
/// `std::net::TcpListener` loop — no unsafe code, no OS-specific tricks,
/// no async runtime required). [`Self::shutdown`] sets the flag and then
/// **joins the thread**, so it does not return until the accept loop has
/// genuinely observed the flag and exited — a real, verifiable guarantee,
/// not a fire-and-forget signal.
pub struct RunningServer {
    addr: SocketAddr,
    should_stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
    /// Total connections accepted over this server's lifetime — incremented
    /// once per accepted connection (not per request), so it's a real,
    /// deterministic way to observe whether a client sending many requests
    /// is genuinely reusing one connection or opening a fresh one each time.
    connections_accepted: Arc<AtomicUsize>,
}

impl RunningServer {
    /// The address this server is actually listening on.
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Total connections accepted so far — see the field's own doc.
    #[must_use]
    pub fn connections_accepted(&self) -> usize {
        self.connections_accepted.load(Ordering::SeqCst)
    }

    /// Stop the accept loop and wait for it to genuinely exit.
    ///
    /// Idempotent-safe to call at most once (it consumes `self`); dropping a
    /// `RunningServer` without calling this leaves the accept loop running
    /// in the background (the same behavior `NodeServer::bind` always had),
    /// which is sometimes exactly what a caller wants (e.g. a long-running
    /// process that only ever exits by the whole process terminating).
    pub fn shutdown(mut self) {
        self.should_stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// A TCP server exposing a [`NodeEngine`] to remote clients.
pub struct NodeServer;

impl NodeServer {
    /// Default per-connection read/write timeout — long enough for a
    /// legitimate slow network or a large frame, short enough that a
    /// stalled or malicious connection cannot hang the server indefinitely
    /// (previously there was no read timeout anywhere in this codebase — a
    /// single connection that sent nothing would block forever, a
    /// Slowloris-class gap).
    const DEFAULT_CONNECTION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

    /// Maximum connections handled concurrently. Beyond this, a newly
    /// accepted connection is dropped immediately rather than queued or
    /// spawned, so an attacker opening many connections cannot exhaust
    /// threads or memory past this bound.
    const MAX_CONCURRENT_CONNECTIONS: usize = 256;
    /// Connections one remote address may hold at once. Local clients are not
    /// limited.
    const MAX_CONNECTIONS_PER_REMOTE: usize = 16;
    /// Largest request read from a client.
    const MAX_REQUEST_BYTES: usize = 1024 * 1024;

    /// Bind a server to `addr` (use port 0 to let the OS choose) serving the
    /// given engine, and spawn its accept loop. Returns a [`RunningServer`]
    /// carrying the real bound address and real, joinable shutdown — not
    /// just the address, as a bare `SocketAddr` return could not carry any
    /// way to stop what was started. Uses [`Self::DEFAULT_CONNECTION_TIMEOUT`];
    /// see [`Self::bind_with_timeout`] for an explicit one.
    ///
    /// # Errors
    /// Returns an I/O error if the listener cannot bind or cannot be set to
    /// non-blocking mode.
    pub fn bind(
        engine: Arc<RwLock<NodeEngine>>,
        addr: SocketAddr,
    ) -> std::io::Result<RunningServer> {
        Self::bind_with_timeout(engine, addr, Self::DEFAULT_CONNECTION_TIMEOUT)
    }

    /// Like [`Self::bind`], with an explicit per-connection read/write
    /// timeout instead of [`Self::DEFAULT_CONNECTION_TIMEOUT`].
    ///
    /// Each accepted connection is handled on its **own thread**
    /// (previously the accept loop handled every request inline, so one
    /// slow or stalled connection blocked every other client until it
    /// finished or timed out — the second half of the same real gap the
    /// timeout closes). [`Self::MAX_CONCURRENT_CONNECTIONS`] bounds how many
    /// run at once.
    ///
    /// # Errors
    /// Returns an I/O error if the listener cannot bind or cannot be set to
    /// non-blocking mode.
    pub fn bind_with_timeout(
        engine: Arc<RwLock<NodeEngine>>,
        addr: SocketAddr,
        connection_timeout: std::time::Duration,
    ) -> std::io::Result<RunningServer> {
        let listener = TcpListener::bind(addr)?;
        let local_addr = listener.local_addr()?;
        // Non-blocking so the loop can check `should_stop` between accept
        // attempts instead of blocking forever inside `accept()` — the
        // real mechanism that makes shutdown possible at all.
        listener.set_nonblocking(true)?;
        let should_stop = Arc::new(AtomicBool::new(false));
        let should_stop_thread = should_stop.clone();
        let active_connections = Arc::new(AtomicUsize::new(0));
        let connections_accepted = Arc::new(AtomicUsize::new(0));
        let connections_accepted_thread = connections_accepted.clone();
        let remotes = Remotes::default();
        let thread = std::thread::spawn(move || {
            loop {
                if should_stop_thread.load(Ordering::SeqCst) {
                    return;
                }
                match listener.accept() {
                    Ok((stream, peer)) => {
                        if active_connections.load(Ordering::SeqCst) >= Self::MAX_CONCURRENT_CONNECTIONS {
                            continue; // over the bound — drop rather than queue or spawn
                        }
                        let Some(slot) = RemoteSlot::take(&remotes, peer.ip()) else { continue };
                        active_connections.fetch_add(1, Ordering::SeqCst);
                        connections_accepted_thread.fetch_add(1, Ordering::SeqCst);
                        let engine = engine.clone();
                        let active = active_connections.clone();
                        std::thread::spawn(move || {
                            Self::handle_connection(stream, &engine, connection_timeout);
                            active.fetch_sub(1, Ordering::SeqCst);
                            drop(slot);
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        // No connection ready yet — brief sleep to avoid
                        // busy-spinning the CPU, then re-check should_stop.
                        std::thread::sleep(std::time::Duration::from_millis(20));
                    }
                    Err(_) => {}
                }
            }
        });

        Ok(RunningServer { addr: local_addr, should_stop, thread: Some(thread), connections_accepted })
    }

    /// Handle one accepted connection for as long as the client keeps it
    /// open: real connection reuse (§ persistent-connection throughput fix)
    /// — a client that sends many requests over one connection gets them
    /// all served here without reconnecting, instead of being forced to pay
    /// a fresh TCP (and, with TLS, a full handshake) cost per request. Ends
    /// naturally on either side of the pair: `read_frame` returning an
    /// error (the client closed the connection, or it went idle past
    /// `connection_timeout` — both are expected, not logged as failures),
    /// or `write_frame` failing (the client is gone). A client sending
    /// exactly one request and then closing — the previous, only supported
    /// behavior — still works identically; nothing about the single-request
    /// case changed.
    fn handle_connection(
        mut stream: std::net::TcpStream,
        engine: &Arc<RwLock<NodeEngine>>,
        connection_timeout: std::time::Duration,
    ) {
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(connection_timeout));
        let _ = stream.set_write_timeout(Some(connection_timeout));
        loop {
            let Ok(request_bytes) = read_frame_up_to(&mut stream, Self::MAX_REQUEST_BYTES) else { return };
            let Ok(request) = bincode::deserialize::<NodeRequest>(&request_bytes) else {
                return;
            };
            // Classified *before* touching the lock, since Rust needs to
            // know statically which kind to acquire — the real benefit of
            // RwLock over the previous Mutex: concurrent Query/
            // ValidatorStatus/ListValidators requests (arriving on their
            // own threads, per-connection) no longer serialize behind each
            // other, only behind an actual mutation.
            let response = Self::answer(engine, request);
            let Ok(response_bytes) = bincode::serialize(&response) else { return };
            if write_frame(&mut stream, &response_bytes).is_err() {
                return;
            }
        }
    }

    /// Real, opt-in TLS (§17.163) — bind a server that terminates a real
    /// TLS handshake on every accepted connection using `identity`. Uses
    /// [`Self::DEFAULT_CONNECTION_TIMEOUT`], mirroring [`Self::bind`]'s own
    /// relationship to [`Self::bind_with_timeout`]; see
    /// [`Self::bind_tls_with_timeout`] for an explicit one.
    ///
    /// # Errors
    /// Returns an I/O error if the listener cannot bind, or if `identity`
    /// cannot produce a valid `rustls::ServerConfig`.
    pub fn bind_tls(
        engine: Arc<RwLock<NodeEngine>>,
        addr: SocketAddr,
        identity: &crate::tls::SelfSignedIdentity,
    ) -> std::io::Result<RunningServer> {
        Self::bind_tls_with_timeout(engine, addr, Self::DEFAULT_CONNECTION_TIMEOUT, identity)
    }

    /// Real, opt-in TLS (§17.163) — bind a server that terminates a real
    /// TLS handshake on every accepted connection using `identity`. A
    /// genuinely separate accept loop from [`Self::bind_with_timeout`]:
    /// the existing plaintext path is completely unaffected by this
    /// addition, and a deployment chooses one or the other per listener.
    ///
    /// # Errors
    /// Returns an I/O error if the listener cannot bind, or if `identity`
    /// cannot produce a valid `rustls::ServerConfig`.
    pub fn bind_tls_with_timeout(
        engine: Arc<RwLock<NodeEngine>>,
        addr: SocketAddr,
        connection_timeout: std::time::Duration,
        identity: &crate::tls::SelfSignedIdentity,
    ) -> std::io::Result<RunningServer> {
        let tls_config = identity
            .server_config()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        let listener = TcpListener::bind(addr)?;
        let local_addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let should_stop = Arc::new(AtomicBool::new(false));
        let should_stop_thread = should_stop.clone();
        let active_connections = Arc::new(AtomicUsize::new(0));
        let connections_accepted = Arc::new(AtomicUsize::new(0));
        let connections_accepted_thread = connections_accepted.clone();
        let remotes = Remotes::default();
        let thread = std::thread::spawn(move || {
            loop {
                if should_stop_thread.load(Ordering::SeqCst) {
                    return;
                }
                match listener.accept() {
                    Ok((tcp_stream, peer)) => {
                        if active_connections.load(Ordering::SeqCst) >= Self::MAX_CONCURRENT_CONNECTIONS {
                            continue; // over the bound — drop rather than queue or spawn
                        }
                        let Some(slot) = RemoteSlot::take(&remotes, peer.ip()) else { continue };
                        let _ = tcp_stream.set_nonblocking(false);
                        let _ = tcp_stream.set_read_timeout(Some(connection_timeout));
                        let _ = tcp_stream.set_write_timeout(Some(connection_timeout));
                        active_connections.fetch_add(1, Ordering::SeqCst);
                        connections_accepted_thread.fetch_add(1, Ordering::SeqCst);
                        let engine = engine.clone();
                        let active = active_connections.clone();
                        let tls_config = tls_config.clone();
                        std::thread::spawn(move || {
                            Self::handle_tls_connection(tcp_stream, &engine, &tls_config);
                            active.fetch_sub(1, Ordering::SeqCst);
                            drop(slot);
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(20));
                    }
                    Err(_) => {}
                }
            }
        });

        Ok(RunningServer { addr: local_addr, should_stop, thread: Some(thread), connections_accepted })
    }

    /// The TLS counterpart to [`Self::handle_connection`]: complete a real
    /// TLS handshake first, then loop handling requests over the encrypted
    /// stream for as long as the client keeps it open — the real payoff of
    /// connection reuse is largest here, since the handshake itself (real
    /// asymmetric crypto, multiple round-trips) is the most expensive part
    /// of the old per-request-connection pattern, now paid once per
    /// connection instead of once per request. A handshake failure (e.g. a
    /// non-TLS client hitting a TLS listener) simply drops the connection,
    /// same as any other malformed input on the plaintext path.
    fn handle_tls_connection(
        tcp_stream: std::net::TcpStream,
        engine: &Arc<RwLock<NodeEngine>>,
        tls_config: &Arc<rustls::ServerConfig>,
    ) {
        let Ok(conn) = rustls::ServerConnection::new(tls_config.clone()) else { return };
        let mut tls_stream = rustls::StreamOwned::new(conn, tcp_stream);
        loop {
            let Ok(request_bytes) = read_frame_up_to(&mut tls_stream, Self::MAX_REQUEST_BYTES) else { return };
            let Ok(request) = bincode::deserialize::<NodeRequest>(&request_bytes) else {
                return;
            };
            let response = Self::answer(engine, request);
            let Ok(response_bytes) = bincode::serialize(&response) else { return };
            if write_frame(&mut tls_stream, &response_bytes).is_err() {
                return;
            }
        }
    }

    /// Answer a question, with the engine shared among any number of them. `None`:
    /// the request changes something ([`Self::process_write`]).
    fn process_read(engine: &NodeEngine, request: &NodeRequest) -> Option<NodeResponse> {
        match request {
            NodeRequest::Query(id) => Some(match engine.prove_object(id) {
                Ok(proof) if proof.is_inclusion => NodeResponse::Query(Some(proof)),
                Ok(_) => NodeResponse::Query(None),
                Err(e) => NodeResponse::Error(e.to_string()),
            }),
            NodeRequest::ValidatorStatus(addr) => Some(NodeResponse::ValidatorStatus(Self::validator_status_reply(engine, *addr))),
            NodeRequest::Block(height) => Some(NodeResponse::Block(engine.block(*height))),
            NodeRequest::Proven(item) => {
                Some(engine.proven(item).map_or_else(|e| NodeResponse::Error(e.to_string()), NodeResponse::Proven))
            }
            NodeRequest::ProvenBlock(height) => {
                Some(engine.proven_block(*height).map_or_else(|e| NodeResponse::Error(e.to_string()), NodeResponse::ProvenBlock))
            }
            NodeRequest::FreshOutcome(hash) => Some(NodeResponse::FreshOutcome(engine.fresh_outcome(*hash).map(Box::new))),
            NodeRequest::HandoverAfter(height) => Some(NodeResponse::HandoverAfter(engine.handover_after(*height))),
            NodeRequest::FirstValidators => Some(NodeResponse::FirstValidators(engine.first_validators().to_vec())),
            NodeRequest::NodeStatus => Some(NodeResponse::NodeStatus(engine.status_reply())),
            NodeRequest::ListValidators => {
                let list = engine
                    .validator_accounts()
                    .into_iter()
                    .filter_map(|addr| Self::validator_status_reply(engine, addr))
                    .collect();
                Some(NodeResponse::ListValidators(list))
            }
            NodeRequest::ObjectsOf(owner, after, most) => {
                Some(NodeResponse::ObjectsOf(engine.objects_of(owner, *after, (*most).min(MOST_OBJECTS_AT_ONCE) as usize)))
            }
            NodeRequest::Balance(addr) => Some(NodeResponse::Balance(engine.balance_of(*addr))),
            NodeRequest::WhyDropped(hash) => Some(NodeResponse::WhyDropped(engine.why_dropped(hash).map(str::to_string))),
            NodeRequest::TransactionStatus(hash) => Some(NodeResponse::TransactionStatus(engine.transaction_outcome(*hash))),
            NodeRequest::SharedWith(hash) => Some(NodeResponse::SharedWith(engine.shared_with(*hash))),
            NodeRequest::Account(address) => Some(NodeResponse::Account(engine.account_now(address))),
            NodeRequest::TransactionEvents(hash) => Some(NodeResponse::TransactionEvents(engine.events_for_transaction(*hash))),
            NodeRequest::Submit(_) | NodeRequest::SlashReport(_) | NodeRequest::RegisterTeeProvider(_) | NodeRequest::AllocateTeeService(_) => None,
        }
    }

    /// Answer a request. The engine is locked no longer than needed: shared for
    /// questions, and a signature is checked before it is locked at all.
    fn answer(engine: &RwLock<NodeEngine>, request: NodeRequest) -> NodeResponse {
        if let NodeRequest::Submit(tx) = request {
            let tx_hash = tx.hash();
            let genuine = aevor_crypto::agility::verify_transaction(&tx);
            let admitted = genuine && engine.write().unwrap_or_else(PoisonError::into_inner).submit_checked(tx);
            return NodeResponse::Submit(SubmitResponse { admitted, tx_hash });
        }
        if let Some(response) = Self::process_read(&engine.read().unwrap_or_else(PoisonError::into_inner), &request) {
            return response;
        }
        Self::process_write(&mut engine.write().unwrap_or_else(PoisonError::into_inner), request)
    }

    /// Carry out a request that changes something.
    fn process_write(engine: &mut NodeEngine, request: NodeRequest) -> NodeResponse {
        // These change only this node's state, which nobody votes on.
        if (engine.is_networked() || engine.is_in_rounds()) && matches!(request, NodeRequest::SlashReport(_)) {
            return NodeResponse::Error(
                "send this as a transaction, so that the whole network does it".to_string(),
            );
        }
        match request {
            NodeRequest::Submit(tx) => {
                let admitted = engine.submit(tx.clone());
                NodeResponse::Submit(SubmitResponse {
                    admitted,
                    tx_hash: tx.hash(),
                })
            }
            // Nothing would run, be paid or be known to other nodes (CHECKLIST P-18).
            NodeRequest::RegisterTeeProvider(_) | NodeRequest::AllocateTeeService(_) => {
                NodeResponse::Error("TEE services are not available yet".to_string())
            }
            NodeRequest::SlashReport(evidence) => match engine.submit_verified_slashing_evidence(evidence) {
                Ok(penalties) => NodeResponse::SlashReport(penalties),
                Err(reason) => NodeResponse::Error(reason),
            },
            other => Self::process_read(engine, &other)
                .unwrap_or_else(|| NodeResponse::Error("the node cannot answer this".to_string())),
        }
    }

    fn validator_status_reply(engine: &NodeEngine, addr: aevor_core::primitives::Address) -> Option<ValidatorStatusReply> {
        use aevor_core::validator::{ValidatorRole, ValidatorStatus};
        let stake = engine.stake_of(addr);
        if stake == aevor_core::primitives::Amount::ZERO {
            return None;
        }
        let seats = engine.seats();
        let of = |seats: &[aevor_client::trust::Seat]| {
            seats.iter().find(|s| aevor_core::primitives::PublicKey(s.key).to_address() == addr).map(|s| s.weight)
        };
        let (role, status, weight) = if let Some(weight) = of(&seats.now) {
            let leaves = seats.next.as_ref().is_some_and(|next| of(next).is_none());
            let status = if leaves { ValidatorStatus::Leaving } else { ValidatorStatus::Active };
            (ValidatorRole::Full.to_string(), status.to_string(), u64::try_from(weight).unwrap_or(u64::MAX))
        } else if addr == engine.attestation_address() && !engine.is_in_rounds() {
            (
                engine.validator_info().role.to_string(),
                engine.validator_info().status.to_string(),
                engine.validator_info().weight.as_u64(),
            )
        } else {
            (
                ValidatorRole::Candidate.to_string(),
                ValidatorStatus::Joining.to_string(),
                0,
            )
        };
        Some(ValidatorStatusReply {
            address_hex: hex::encode(addr.0),
            role,
            status,
            stake_nano: stake.0,
            weight,
        })
    }
}

#[cfg(test)]
mod tests {
    // §17.150/Subject 4: real end-to-end tests over an actual TCP
    // connection (NodeServer::bind + TcpNodeConnection::connect), not just
    // the dispatch logic in isolation — proving the whole wire path works:
    // serialization, TCP, deserialization, signature verification,
    // dispatch to the real NodeEngine.
    use super::*;
    use aevor_client::exec::NodeConnection;
    use aevor_core::transaction::{SignedTransaction, Transaction, TransactionType};
    use aevor_core::consensus::SecurityLevel;
    use aevor_core::primitives::{Address, Amount, Hash256};
    use aevor_core::privacy::PrivacyLevel;
    use aevor_crypto::agility::Signer;
    use aevor_crypto::signatures::Ed25519KeyPair;

    fn start_server(tag: &str) -> (SocketAddr, Arc<RwLock<NodeEngine>>) {
        let engine = NodeEngine::open(
            std::env::temp_dir().join(format!("aevor-server-{tag}-{}", std::process::id())),
            Address::from_bytes([1u8; 32]),
            PrivacyLevel::Public,
            SecurityLevel::Minimal,
        )
        .unwrap();
        let engine = Arc::new(RwLock::new(engine));
        let server = NodeServer::bind(engine.clone(), "127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = server.addr();
        (addr, engine)
    }

    fn funded_wallet(engine: &Arc<RwLock<NodeEngine>>, seed: u8, amount: Amount) -> (Ed25519KeyPair, Address) {
        let wallet = Ed25519KeyPair::from_seed([seed; 32]);
        let addr = aevor_crypto::agility::derive_address(&wallet.public_key_multi());
        engine.write().unwrap().fund(addr, amount);
        (wallet, addr)
    }

    // --- CAPABILITY: the real, full round trip ---

    #[test]
    fn one_remote_address_cannot_take_every_connection() {
        let remotes = Remotes::default();
        let far: std::net::IpAddr = "192.0.2.7".parse().unwrap();
        let held: Vec<_> = (0..NodeServer::MAX_CONNECTIONS_PER_REMOTE)
            .map(|_| RemoteSlot::take(&remotes, far).expect("within the limit"))
            .collect();
        assert!(RemoteSlot::take(&remotes, far).is_none());
        assert!(RemoteSlot::take(&remotes, "127.0.0.1".parse().unwrap()).is_some());
        drop(held);
        assert!(RemoteSlot::take(&remotes, far).is_some());
    }

    /// Run what waits, as a node does.
    fn produce(engine: &RwLock<NodeEngine>) {
        let mut engine = engine.write().unwrap();
        let waiting = engine.drain_mempool();
        engine.produce_attested_batch(waiting).unwrap();
    }

    /// Money for all the gas of a [`staking`].
    const GAS_MONEY: u128 = 1_000_000_000;

    fn staking(wallet: &Ed25519KeyPair, kind: TransactionType, amount: u128, nonce: u64) -> SignedTransaction {
        let nonce = aevor_core::primitives::Nonce(nonce);
        let mut tx = Transaction::new_simple(wallet.public_key_multi(), nonce, &[], &[], Vec::new());
        tx.tx_type = kind;
        tx.value = Amount::from_nano(amount);
        tx.gas_limit = aevor_core::primitives::GasAmount(100_000);
        aevor_crypto::agility::sign_transaction(tx, wallet)
    }

    /// Staking goes through the same signed transaction as everything else: bound to
    /// its network, used once, and nobody can alter it on the way.
    #[test]
    fn a_stake_is_changed_only_by_its_owner_on_this_network_and_once() {
        let (addr, engine) = start_server("stake-real");
        let (wallet, account) = funded_wallet(&engine, 100, Amount::from_nano(GAS_MONEY));
        let mut conn = aevor_client::transport::TcpNodeConnection::connect(addr);
        let mut send = |tx: &SignedTransaction| conn.submit_transaction(tx).unwrap().admitted;
        let good = staking(&wallet, TransactionType::Stake, 600, 1);

        let mut altered = good.clone();
        altered.transaction.value = Amount::from_nano(9_999);
        let mut other_kind = good.clone();
        other_kind.transaction.tx_type = TransactionType::Unstake;
        let mut as_another = good.clone();
        as_another.transaction.sender = Address::from_bytes([9; 32]);
        let mut elsewhere = good.transaction.clone();
        elsewhere.chain_id = aevor_core::primitives::ChainId(elsewhere.chain_id.0 + 1);
        let elsewhere = aevor_crypto::agility::sign_transaction(elsewhere, &wallet);
        let mut another_lane = good.transaction.clone();
        another_lane.lane = aevor_core::primitives::LaneId(2);
        let another_lane = aevor_crypto::agility::sign_transaction(another_lane, &wallet);
        for refused in [altered, other_kind, as_another, elsewhere, another_lane] {
            assert!(!send(&refused));
        }
        assert!(send(&good));
        produce(&engine);
        assert_eq!(engine.read().unwrap().stake_of(account), Amount::from_nano(600));
        assert!(!send(&good), "a second time");

        // Of two for one version the first one stays, however much the other pays, and its sender hears about the one that
        // will never run (`29` §1.4a, U4).
        let first = staking(&wallet, TransactionType::Stake, 1, 2);
        let mut better = first.transaction.clone();
        better.max_gas_price = aevor_core::primitives::GasPrice(engine.read().unwrap().current_base_fee() + 1);
        let better = aevor_crypto::agility::sign_transaction(better, &wallet);
        assert!(send(&first) && !send(&better));
        assert!(conn.why_dropped(better.hash()).unwrap().is_some_and(|why| why.contains("something else for the same version")));
        assert_eq!(conn.why_dropped(first.hash()).unwrap(), None);
        // What it takes to sign the next one, it can ask.
        let now = conn.account_now(account).unwrap();
        assert_eq!((now.version, now.lane, now.time), (3, aevor_core::primitives::LaneId::FIRST, engine.read().unwrap().time()));
    }

    #[test]
    fn balance_query_over_a_real_tcp_connection_matches_the_real_engine(
    ) {
        // Subject 2 (§17.196): the external CLI/API wiring the checklist
        // itself named as the missing piece -- the engine-side balance_of
        // already existed; this proves it's genuinely reachable over the
        // real wire protocol, not just in-process.
        let (addr, engine) = start_server("balance-real");
        let (_wallet, funded_addr) = funded_wallet(&engine, 110, Amount::from_nano(7_777));
        let conn = aevor_client::transport::TcpNodeConnection::connect(addr);
        let queried = conn.balance(funded_addr).expect("balance query must succeed over a real connection");
        assert_eq!(queried, Amount::from_nano(7_777), "the balance returned over the wire must match what was genuinely funded on the engine");

        // A never-funded address must genuinely return zero, not an error
        // and not some other sentinel -- matching balance_of's own real
        // semantics exactly, proven over the wire, not just in-process.
        let never_funded = Address::from_bytes([0xEE; 32]);
        let zero = conn.balance(never_funded).expect("querying an unfunded address must still succeed");
        assert_eq!(zero, Amount::ZERO, "a never-funded address must genuinely return zero over the real connection");
    }

    /// Neither request can lead to a service, so neither is accepted, however
    /// well it is signed.
    #[test]
    fn tee_services_are_refused_until_they_exist() {
        let (addr, _engine) = start_server("tee-refused");
        let register = aevor_client::transport::SignedTeeProviderRequest::sign(
            &Ed25519KeyPair::from_seed([201u8; 32]),
            aevor_core::tee::TeeServiceType::Compute,
            aevor_core::tee::TeePlatform::IntelSgx,
            256 * 1024,
            8,
            50,
            1,
        );
        let allocate = aevor_tee::service::TeeServiceRequest {
            service_type: aevor_core::tee::TeeServiceType::Compute,
            strategy: aevor_tee::service::AllocationStrategy::BestAvailable,
            min_memory_bytes: 128 * 1024,
            required_security_level: aevor_core::consensus::SecurityLevel::Basic,
            max_price_nano: 100,
            requestor: Address::from_bytes([0x77; 32]),
        };
        let mut conn = aevor_client::transport::TcpNodeConnection::connect(addr);
        for error in [conn.register_tee_provider(&register).unwrap_err(), conn.allocate_tee_service(&allocate).unwrap_err()] {
            assert!(error.to_string().contains("not available yet"), "{error}");
        }
    }

    #[test]
    fn validator_status_over_rpc_reports_real_stake() {
        let (addr, engine) = start_server("status-real");
        let (_wallet, staker_addr) = funded_wallet(&engine, 103, Amount::from_nano(1_000));
        engine.write().unwrap().stake(staker_addr, Amount::from_nano(700)).unwrap();
        let conn = aevor_client::transport::TcpNodeConnection::connect(addr);
        let status = conn.validator_status(staker_addr).unwrap().expect("a staked address must report real status");
        assert_eq!(status.stake_nano, 700, "the exact raw nano value passed to Amount::from_nano(700), not a *10^9 conversion");
        assert_eq!(status.address_hex, hex::encode(staker_addr.0));
    }

    #[test]
    fn validator_status_for_an_unstaked_address_is_none() {
        let (addr, _engine) = start_server("status-none");
        let conn = aevor_client::transport::TcpNodeConnection::connect(addr);
        let unstaked = Address::from_bytes([250u8; 32]);
        assert!(conn.validator_status(unstaked).unwrap().is_none());
    }

    #[test]
    fn list_validators_over_rpc_reports_validators_and_no_other_stakers() {
        let (addr, engine) = start_server("list-real");
        let (_w1, a1) = funded_wallet(&engine, 104, Amount::from_nano(1_000));
        let (_w2, a2) = funded_wallet(&engine, 105, Amount::from_nano(1_000));
        let (_w3, a3) = funded_wallet(&engine, 108, Amount::from_nano(1_000));
        engine.write().unwrap().register_validator(a1, Amount::from_nano(300)).unwrap();
        engine.write().unwrap().register_validator(a2, Amount::from_nano(400)).unwrap();
        engine.write().unwrap().stake(a3, Amount::from_nano(500)).unwrap();
        let conn = aevor_client::transport::TcpNodeConnection::connect(addr);
        let list = conn.list_validators().unwrap();
        assert_eq!(list.len(), 2);
        let total: u128 = list.iter().map(|v| v.stake_nano).sum();
        assert_eq!(total, 700, "300 + 400, the exact raw values staked, not a *10^9 conversion");
    }

    // --- SECURITY / NEGATIVE: the property this whole design exists for ---

    // ===== §17.156 — real slash-report RPC, over real TCP =====

    fn attestation(producer: Hash256, prior: [u8; 32], new: [u8; 32], tx_commitment: [u8; 32]) -> crate::engine::ExecutionAttestation {
        let signer = aevor_crypto::signatures::Ed25519KeyPair::from_seed(producer.0);
        crate::engine::ExecutionAttestation::seal_with(&signer, false, prior, prior, new, tx_commitment, [40u8; 32], [45u8; 32], [48u8; 32], [51u8; 32], [55u8; 32], [50u8; 32], [0u8; 32], 0, 0, [0u8; 32])
    }

    /// The address a seed's derived attestation actually resolves to —
    /// matches production's real `PublicKey(offender.0).to_address()`
    /// derivation in `apply_slashing_evidence`, unlike
    /// `Address::from_bytes(seed.0)` which only matched by coincidence
    /// before D-9.
    fn offender_address(seed: Hash256) -> Address {
        let key = aevor_crypto::signatures::Ed25519KeyPair::from_seed(seed.0);
        aevor_core::primitives::PublicKey(key.public_key_bytes()).to_address()
    }

    fn equivocation_evidence(offender: Hash256, a: &crate::engine::ExecutionAttestation, b: &crate::engine::ExecutionAttestation) -> aevor_consensus::slashing::SlashingEvidence {
        aevor_consensus::slashing::SlashingEvidence {
            offender,
            evidence_type: aevor_consensus::slashing::SlashingEvidenceType::Equivocation,
            evidence_a: bincode::serialize(a).unwrap(),
            evidence_b: Some(bincode::serialize(b).unwrap()),
            timestamp: aevor_core::consensus::ConsensusTimestamp { round: 1, sequence: 0, block_height: 1 },
        }
    }

    #[test]
    fn genuine_slash_evidence_over_real_tcp_is_accepted_and_applied() {
        let (addr, engine) = start_server("slash-rpc-real");
        let offender = Hash256([90u8; 32]);
        let offender_addr = offender_address(offender);
        engine.write().unwrap().fund(offender_addr, Amount::from_nano(10_000));
        engine.write().unwrap().stake(offender_addr, Amount::from_nano(10_000)).unwrap();

        let att_a = attestation(offender, [1u8; 32], [2u8; 32], [3u8; 32]);
        let att_b = attestation(offender, [1u8; 32], [9u8; 32], [3u8; 32]);
        let evidence = equivocation_evidence(att_a.producer, &att_a, &att_b);

        let conn = aevor_client::transport::TcpNodeConnection::connect(addr);
        let result = conn.submit_slash_report(&evidence);
        assert!(result.is_ok(), "genuine equivocation evidence must be accepted over the real RPC: {result:?}");
        let penalties = result.unwrap();
        assert_eq!(penalties[0].offender, att_a.producer);
        assert!(penalties[0].slash_amount > Amount::ZERO, "a real, staked offender must receive a real, nonzero penalty");
        assert_eq!(engine.write().unwrap().stake_of(offender_addr), Amount::from_nano(9_500), "the stake must genuinely have been reduced by the real server, not just reported reduced");
    }

    #[test]
    fn a_framing_attempt_over_real_tcp_is_rejected_and_the_target_is_untouched() {
        // THE property this whole design exists for: an attacker submits
        // real, validly-signed, genuinely conflicting attestations — but
        // produced by someone OTHER than the victim they name as offender.
        let (addr, engine) = start_server("slash-rpc-framing");
        let real_producer = Hash256([91u8; 32]);
        let victim = Hash256([92u8; 32]);
        let victim_addr = Address::from_bytes(victim.0);
        engine.write().unwrap().fund(victim_addr, Amount::from_nano(10_000));
        engine.write().unwrap().stake(victim_addr, Amount::from_nano(10_000)).unwrap();

        let att_a = attestation(real_producer, [1u8; 32], [2u8; 32], [3u8; 32]);
        let att_b = attestation(real_producer, [1u8; 32], [9u8; 32], [3u8; 32]);
        let evidence = equivocation_evidence(victim, &att_a, &att_b); // names the VICTIM, not the real producer

        let conn = aevor_client::transport::TcpNodeConnection::connect(addr);
        let result = conn.submit_slash_report(&evidence);
        assert!(result.is_err(), "framing evidence (real conflicting attestations from someone else, naming a different offender) must be rejected over the real RPC");
        assert_eq!(engine.write().unwrap().stake_of(victim_addr), Amount::from_nano(10_000), "the framed victim's stake must be completely untouched");
    }

    #[test]
    fn fabricated_garbage_evidence_over_real_tcp_is_rejected() {
        let (addr, _engine) = start_server("slash-rpc-garbage");
        let offender = Hash256([93u8; 32]);
        let evidence = aevor_consensus::slashing::SlashingEvidence {
            offender,
            evidence_type: aevor_consensus::slashing::SlashingEvidenceType::Equivocation,
            evidence_a: vec![0xDE, 0xAD, 0xBE, 0xEF],
            evidence_b: Some(vec![0xCA, 0xFE]),
            timestamp: aevor_core::consensus::ConsensusTimestamp { round: 1, sequence: 0, block_height: 1 },
        };
        let conn = aevor_client::transport::TcpNodeConnection::connect(addr);
        let result = conn.submit_slash_report(&evidence);
        assert!(result.is_err(), "fabricated, non-decodable evidence must be rejected over the real RPC, not accepted or cause a server panic");
    }

    #[test]
    fn unsupported_evidence_type_over_real_tcp_is_refused_not_silently_accepted() {
        let (addr, _engine) = start_server("slash-rpc-unsupported");
        let offender = Hash256([94u8; 32]);
        let evidence = aevor_consensus::slashing::SlashingEvidence {
            offender,
            evidence_type: aevor_consensus::slashing::SlashingEvidenceType::Liveness,
            evidence_a: vec![1, 2, 3],
            evidence_b: None,
            timestamp: aevor_core::consensus::ConsensusTimestamp { round: 1, sequence: 0, block_height: 1 },
        };
        let conn = aevor_client::transport::TcpNodeConnection::connect(addr);
        let result = conn.submit_slash_report(&evidence);
        assert!(result.is_err(), "an evidence type with no verification path yet must be refused over the real RPC, matching the engine-level behavior exactly");
    }

    // ===== read-timeout + per-connection threading =====

    fn start_server_with_timeout(tag: &str, timeout: std::time::Duration) -> RunningServer {
        let engine = NodeEngine::open(
            std::env::temp_dir().join(format!("aevor-server-{tag}-{}", std::process::id())),
            Address::from_bytes([1u8; 32]),
            PrivacyLevel::Public,
            SecurityLevel::Minimal,
        )
        .unwrap();
        NodeServer::bind_with_timeout(Arc::new(RwLock::new(engine)), "127.0.0.1:0".parse().unwrap(), timeout).unwrap()
    }

    #[test]
    fn a_stalled_connection_does_not_permanently_hang_the_server() {
        let server = start_server_with_timeout("stalled-recovers", std::time::Duration::from_millis(300));
        let addr = server.addr();

        // Open a connection and send nothing at all — the exact shape of
        // the previously-real gap: no read timeout meant this could block
        // the server forever.
        let _stalled = std::net::TcpStream::connect(addr).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(600)); // past the 300ms timeout

        let conn = aevor_client::transport::TcpNodeConnection::connect(addr);
        let result = conn.validator_status(Address::from_bytes([9u8; 32]));
        assert!(result.is_ok(), "the server must genuinely recover and serve a legitimate request after a stalled connection times out: {result:?}");
        server.shutdown();
    }

    #[test]
    fn a_stalled_connection_does_not_delay_a_concurrent_legitimate_one() {
        // The threading proof, distinct from the timeout proof above: a
        // legitimate request must succeed QUICKLY even *while* a different
        // connection is still stalled and has not yet timed out — this can
        // only be true if the two connections are handled on separate
        // threads, not serially in one accept loop.
        let server = start_server_with_timeout("stalled-concurrent", std::time::Duration::from_secs(5));
        let addr = server.addr();

        let _stalled = std::net::TcpStream::connect(addr).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50)); // let the server accept it

        let start = std::time::Instant::now();
        let conn = aevor_client::transport::TcpNodeConnection::connect(addr);
        let result = conn.validator_status(Address::from_bytes([9u8; 32]));
        let elapsed = start.elapsed();

        assert!(result.is_ok(), "a second, legitimate connection must be served even while a different connection is still stalled: {result:?}");
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "the legitimate request took {elapsed:?} — should be near-instant if connections are handled concurrently, not serially behind the still-stalled (5s timeout) one"
        );
        server.shutdown();
    }

    /// R-61: forged transactions are turned away while the engine is busy.
    #[test]
    fn a_signature_is_checked_without_waiting_for_the_engine() {
        let (_addr, engine) = start_server("forged-while-busy");
        let (wallet, _) = funded_wallet(&engine, 150, Amount::from_nano(GAS_MONEY));
        let mut forged = staking(&wallet, TransactionType::Stake, 5, 1);
        forged.transaction.value = Amount::from_nano(6);
        let busy = engine.write().unwrap();
        let (sender, answer) = std::sync::mpsc::channel();
        let shared = Arc::clone(&engine);
        std::thread::spawn(move || sender.send(NodeServer::answer(&shared, NodeRequest::Submit(forged))));
        let answer = answer.recv_timeout(std::time::Duration::from_secs(5)).expect("it waited for the engine");
        assert!(matches!(answer, NodeResponse::Submit(SubmitResponse { admitted: false, .. })));
        drop(busy);
    }

    #[test]
    fn many_concurrent_legitimate_requests_all_succeed() {
        // Coverage for the threading change itself, independent of the
        // timeout: several real requests fired at once must all be served
        // correctly, not dropped or corrupted by concurrent handling.
        let (addr, engine) = start_server("many-concurrent");
        let handles: Vec<_> = (0..16u8)
            .map(|i| {
                let (wallet, staker_addr) = funded_wallet(&engine, 100 + i, Amount::from_nano(GAS_MONEY));
                std::thread::spawn(move || {
                    let mut conn = aevor_client::transport::TcpNodeConnection::connect(addr);
                    (conn.submit_transaction(&staking(&wallet, TransactionType::Stake, 500, 1)), staker_addr)
                })
            })
            .collect();
        let sent: Vec<_> = handles.into_iter().map(|handle| handle.join().unwrap()).collect();
        produce(&engine);
        for (result, staker_addr) in sent {
            assert!(result.unwrap().admitted);
            assert_eq!(engine.read().unwrap().stake_of(staker_addr), Amount::from_nano(500));
        }
    }

    // ===== §17.163 — real, opt-in TLS =====

    fn start_tls_server(tag: &str) -> (SocketAddr, crate::tls::SelfSignedIdentity) {
        let identity = crate::tls::SelfSignedIdentity::generate().unwrap();
        let engine = NodeEngine::open(
            std::env::temp_dir().join(format!("aevor-server-tls-{tag}-{}", std::process::id())),
            Address::from_bytes([1u8; 32]),
            PrivacyLevel::Public,
            SecurityLevel::Minimal,
        )
        .unwrap();
        let server = NodeServer::bind_tls_with_timeout(
            Arc::new(RwLock::new(engine)),
            "127.0.0.1:0".parse().unwrap(),
            std::time::Duration::from_secs(5),
            &identity,
        )
        .unwrap();
        let addr = server.addr();
        (addr, identity)
    }

    #[test]
    fn a_request_over_real_tls_with_the_correct_pinned_fingerprint_succeeds() {
        let (addr, identity) = start_tls_server("correct-fp");
        let tls_config = aevor_client::tls::pinned_client_config(identity.fingerprint).unwrap();
        let conn = aevor_client::transport::TcpNodeConnection::connect_tls(addr, tls_config);
        let result = conn.validator_status(Address::from_bytes([9u8; 32]));
        assert!(result.is_ok(), "a real TLS handshake with the correct pinned fingerprint must succeed: {result:?}");
    }

    #[test]
    fn a_request_over_tls_with_the_wrong_pinned_fingerprint_is_rejected() {
        let (addr, _identity) = start_tls_server("wrong-fp");
        let wrong_fingerprint = [0xAAu8; 32];
        let tls_config = aevor_client::tls::pinned_client_config(wrong_fingerprint).unwrap();
        let conn = aevor_client::transport::TcpNodeConnection::connect_tls(addr, tls_config);
        let result = conn.validator_status(Address::from_bytes([9u8; 32]));
        assert!(result.is_err(), "a client pinned to the WRONG fingerprint must have its connection rejected");
    }

    #[test]
    fn a_plaintext_client_cannot_talk_to_a_tls_listener() {
        // Real proof the listener actually terminates TLS rather than
        // silently accepting plaintext: a plain (non-TLS) client hitting a
        // TLS-only listener must fail, not be quietly served.
        let (addr, _identity) = start_tls_server("plaintext-rejected");
        let conn = aevor_client::transport::TcpNodeConnection::connect(addr);
        let result = conn.validator_status(Address::from_bytes([9u8; 32]));
        assert!(result.is_err(), "a plaintext client must not be able to talk to a TLS-only listener");
    }

    #[test]
    fn tls_and_plaintext_listeners_operate_independently_on_the_same_engine() {
        // The design claim from bind_tls_with_timeout's own doc: TLS is a
        // genuinely separate accept loop, not a mode switch — the same
        // engine can be served by both a plaintext and a TLS listener at
        // once, each seeing the other's real effects.
        let identity = crate::tls::SelfSignedIdentity::generate().unwrap();
        let engine = NodeEngine::open(
            std::env::temp_dir().join(format!("aevor-server-tls-dual-{}", std::process::id())),
            Address::from_bytes([1u8; 32]),
            PrivacyLevel::Public,
            SecurityLevel::Minimal,
        )
        .unwrap();
        let engine = Arc::new(RwLock::new(engine));
        let plaintext_server = NodeServer::bind(engine.clone(), "127.0.0.1:0".parse().unwrap()).unwrap();
        let plaintext_addr = plaintext_server.addr();
        let tls_server = NodeServer::bind_tls_with_timeout(
            engine.clone(),
            "127.0.0.1:0".parse().unwrap(),
            std::time::Duration::from_secs(5),
            &identity,
        )
        .unwrap();
        let tls_addr = tls_server.addr();

        let (wallet, staker_addr) = funded_wallet(&engine, 140, Amount::from_nano(GAS_MONEY));
        let mut plaintext_conn = aevor_client::transport::TcpNodeConnection::connect(plaintext_addr);
        let sent = plaintext_conn.submit_transaction(&staking(&wallet, TransactionType::Stake, 500, 1));
        assert!(sent.unwrap().admitted);
        produce(&engine);

        let tls_config = aevor_client::tls::pinned_client_config(identity.fingerprint).unwrap();
        let tls_conn = aevor_client::transport::TcpNodeConnection::connect_tls(tls_addr, tls_config);
        let status = tls_conn.validator_status(staker_addr).unwrap();
        assert!(status.is_some(), "a stake made over the plaintext listener must be visible through the TLS listener — same engine");

        plaintext_server.shutdown();
        tls_server.shutdown();
    }

    // ===== Real persistent-connection reuse — TcpNodeConnection no longer
    // opens a fresh TCP connection (and, with TLS, a full handshake) per
    // request. =====

    #[test]
    fn many_sequential_requests_over_one_connection_all_succeed() {
        let (addr, engine) = start_server("reuse-functional");
        let (_wallet, staker_addr) = funded_wallet(&engine, 141, Amount::from_nano(10_000));
        // One TcpNodeConnection instance, reused for every call below —
        // the previous, per-request-connection version of this struct
        // would have opened 10 separate TCP connections here.
        let conn = aevor_client::transport::TcpNodeConnection::connect(addr);
        for _ in 0..10 {
            let status = conn.validator_status(staker_addr);
            assert!(status.is_ok(), "every sequential request over the reused connection must succeed: {status:?}");
        }
    }

    #[test]
    fn a_connection_left_idle_past_the_servers_timeout_reconnects_transparently() {
        // A short server-side timeout so the server genuinely closes the
        // idle connection within the test's real runtime, instead of
        // waiting out the default 30s.
        let engine = NodeEngine::open(
            std::env::temp_dir().join(format!("aevor-server-reuse-reconnect-{}", std::process::id())),
            Address::from_bytes([1u8; 32]),
            PrivacyLevel::Public,
            SecurityLevel::Minimal,
        )
        .unwrap();
        let engine = Arc::new(RwLock::new(engine));
        let server = NodeServer::bind_with_timeout(
            engine.clone(),
            "127.0.0.1:0".parse().unwrap(),
            std::time::Duration::from_millis(200),
        )
        .unwrap();
        let addr = server.addr();
        let (_wallet, staker_addr) = funded_wallet(&engine, 142, Amount::from_nano(10_000));

        let conn = aevor_client::transport::TcpNodeConnection::connect(addr);
        assert!(conn.validator_status(staker_addr).is_ok(), "the first request establishes the persistent connection");

        // Outlast the server's own idle timeout — it will have closed the
        // now-idle connection on its side by the time this wakes up.
        std::thread::sleep(std::time::Duration::from_millis(500));

        let result = conn.validator_status(staker_addr);
        assert!(
            result.is_ok(),
            "a request after the server closed the idle connection must succeed via a transparent reconnect, not surface the stale connection's error: {result:?}"
        );
    }

    #[test]
    fn reusing_one_connection_for_many_requests_accepts_exactly_one_connection() {
        // Deterministic, not timing-based: the server's own real
        // connections_accepted counter — incremented once per accepted
        // connection, never per request — proves reuse directly instead of
        // inferring it from wall-clock duration, which is too easily
        // confounded by TLS session-resumption or ordinary environment
        // noise on a shared machine.
        let identity = crate::tls::SelfSignedIdentity::generate().unwrap();
        let engine = NodeEngine::open(
            std::env::temp_dir().join(format!("aevor-server-reuse-count-{}", std::process::id())),
            Address::from_bytes([1u8; 32]),
            PrivacyLevel::Public,
            SecurityLevel::Minimal,
        )
        .unwrap();
        let engine = Arc::new(RwLock::new(engine));
        let server = NodeServer::bind_tls_with_timeout(
            engine.clone(),
            "127.0.0.1:0".parse().unwrap(),
            std::time::Duration::from_secs(5),
            &identity,
        )
        .unwrap();
        let addr = server.addr();
        let (_wallet, staker_addr) = funded_wallet(&engine, 143, Amount::from_nano(10_000));
        let tls_config = aevor_client::tls::pinned_client_config(identity.fingerprint).unwrap();

        assert_eq!(server.connections_accepted(), 0, "no connection yet");

        let reused_conn = aevor_client::transport::TcpNodeConnection::connect_tls(addr, tls_config.clone());
        for _ in 0..15 {
            assert!(reused_conn.validator_status(staker_addr).is_ok());
        }
        assert_eq!(
            server.connections_accepted(), 1,
            "15 requests over one TcpNodeConnection must accept exactly 1 real TCP connection, not 15 — this is the actual, direct proof that reuse is happening, not just that it compiles"
        );

        // Contrast: 3 genuinely separate TcpNodeConnection instances must
        // show up as 3 more accepted connections, proving the counter
        // itself is real and not hardcoded to report "1" regardless.
        for _ in 0..3 {
            let fresh = aevor_client::transport::TcpNodeConnection::connect_tls(addr, tls_config.clone());
            assert!(fresh.validator_status(staker_addr).is_ok());
        }
        assert_eq!(server.connections_accepted(), 4, "3 separate TcpNodeConnection instances must each open their own connection");
    }

    // ===== RwLock (not Mutex) for NodeEngine — the actual point: concurrent
    // reads no longer serialize behind each other, only behind a genuine
    // mutation. Deterministic, not timing-based (the earlier timing-based
    // connection-reuse proof in this same file failed once already, for
    // reasons unrelated to correctness — TLS session resumption confounding
    // the comparison — and was replaced with a deterministic counter; this
    // test applies that same lesson from the start via channel
    // synchronization instead of a race against wall-clock duration). =====

    #[test]
    fn concurrent_reads_are_genuinely_allowed_while_a_write_stays_genuinely_exclusive() {
        let (_, engine) = start_server("rwlock-concurrency");
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let engine_clone = engine.clone();
        let holder = std::thread::spawn(move || {
            let _guard = engine_clone.read().unwrap_or_else(PoisonError::into_inner);
            ready_tx.send(()).unwrap(); // the read lock is now genuinely held
            let _ = release_rx.recv(); // held until the main thread says so — no timing race
        });
        ready_rx.recv().unwrap(); // wait until the background reader genuinely holds its lock

        // A second, independent reader must succeed immediately — proving
        // concurrent reads are genuinely allowed, not just permitted by the
        // type signature.
        assert!(
            engine.try_read().is_ok(),
            "a second reader must not be blocked by an existing reader — this is the entire point of RwLock over the previous Mutex"
        );
        // A writer must genuinely NOT be able to proceed while a reader
        // still holds the lock — proving the exclusivity guarantee for
        // writers is intact, not accidentally bypassed by this change.
        assert!(engine.try_write().is_err(), "a writer must be blocked while a reader holds the lock");

        release_tx.send(()).unwrap();
        holder.join().unwrap();

        // Once the reader releases, a writer must succeed.
        assert!(engine.try_write().is_ok(), "a writer must succeed once all readers have released");
    }

    /// U2 and U3, `29` §1.4a: a payment can be given to any validator of the lane, and to several. Each takes it up and passes
    /// it on. What nobody has signed like that none does.
    #[test]
    fn whoever_gets_a_payment_takes_it_up_and_passes_it_on() {
        use aevor_crypto::agility::{sign_without_program, Signer};
        use aevor_crypto::signatures::Ed25519KeyPair;
        let keys: Vec<_> = (0..4u8).map(|n| Ed25519KeyPair::from_seed([n + 60; 32])).collect();
        let sender = Ed25519KeyPair::from_seed([59; 32]);
        let payer = aevor_crypto::agility::derive_address(&sender.public_key_multi());
        let mut tx = aevor_core::transaction::Transaction::new_simple(sender.public_key_multi(), aevor_core::primitives::Nonce(1), &[], &[], vec![7; 32]);
        (tx.tx_type, tx.value) = (aevor_core::transaction::TransactionType::Transfer, Amount::from_nano(5));
        let tx = sign_without_program(tx, &sender);
        for (n, key) in keys.iter().enumerate() {
            let dir = std::env::temp_dir().join(format!("aevor-server-forward-{n}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let (public, level) = (aevor_core::privacy::PrivacyLevel::Public, aevor_core::consensus::SecurityLevel::Minimal);
            let mut engine = NodeEngine::open(dir, Address::from_bytes([1; 32]), public, level).unwrap();
            engine.fund(payer, Amount::from_nano(GAS_MONEY));
            let seats = engine.seats_for(keys.iter().map(Ed25519KeyPair::public_key_bytes));
            engine.begin_with(seats).unwrap();
            engine.set_attestation_key(key.clone());
            engine.know_the_list();
            engine.set_independent();
            let engine = RwLock::new(engine);
            let admitted = |tx: &SignedTransaction| match NodeServer::answer(&engine, NodeRequest::Submit(tx.clone())) {
                NodeResponse::Submit(answer) => answer.admitted,
                other => panic!("no answer: {other:?}"),
            };
            let mut forged = tx.clone();
            forged.transaction.value = Amount::from_nano(50);
            assert!(!admitted(&forged) && admitted(&tx), "none is the right one");
            let mut engine = engine.write().unwrap();
            assert_eq!(engine.pending_count(), 1);
            assert_eq!(engine.take_what_is_to_be_passed_on(), vec![tx.clone()]);
        }
    }

}
