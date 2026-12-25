//! Faucet HTTP server: `GET /challenge`, `POST /request`, `GET /status`,
//! `GET /history?recipient=<address>&limit=<number>`.
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aevor_core::primitives::Address;

use crate::faucet::{Faucet, FaucetAccount};
use crate::records::{DistributionHistory, DistributionRecord, RecordLine, RecordQuery};
use crate::{FaucetError, FaucetResult, POW_CHALLENGE_EXPIRY_SECONDS};

/// Grants one client address may collect per cooldown period.
pub const GRANTS_PER_CLIENT: u32 = 10;
/// Unused challenges held at once.
const MAX_OPEN_CHALLENGES: usize = 10_000;
/// Largest request (head and body) read.
const MAX_REQUEST_BYTES: usize = 4096;

#[derive(Clone, Debug)]
pub struct HttpConfig { pub listen_addr: SocketAddr, pub enable_cors: bool, pub max_concurrent_requests: usize }

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FaucetRequest {
    /// Recipient address, 64 hex characters.
    pub recipient: String,
    /// A challenge from `GET /challenge`, hex.
    pub challenge: String,
    /// The proof-of-work solution.
    pub pow_nonce: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FaucetResponse { pub success: bool, pub tx_hash: Option<String>, pub error: Option<String> }

/// Leading zero bits of `BLAKE3(challenge ‖ recipient ‖ nonce)`.
pub fn work_bits(challenge: &[u8; 32], recipient: &[u8; 32], nonce: u64) -> u32 {
    let mut h = blake3::Hasher::new();
    h.update(challenge);
    h.update(recipient);
    h.update(&nonce.to_le_bytes());
    let mut bits = 0;
    for byte in h.finalize().as_bytes() {
        bits += byte.leading_zeros();
        if *byte != 0 {
            break;
        }
    }
    bits
}

/// The first nonce meeting `difficulty`.
pub fn solve(challenge: &[u8; 32], recipient: &[u8; 32], difficulty: u32) -> u64 {
    (0..u64::MAX).find(|n| work_bits(challenge, recipient, *n) >= difficulty).unwrap_or(0)
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Who got tokens when: what must outlive a restart.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Grants {
    /// By address (hex): when.
    recipients: HashMap<String, u64>,
    /// Since when, and how many.
    clients: HashMap<IpAddr, (u64, u32)>,
    served: u64,
    /// Requests turned away: too little work, an unknown challenge, or a cooldown.
    #[serde(default)]
    refused: u64,
}

/// Challenges and cooldowns.
pub struct RequestHandler {
    difficulty: u32,
    cooldown_seconds: u64,
    challenges: HashMap<[u8; 32], u64>,
    grants: Grants,
    /// Where the grants are kept. `None`: in memory only.
    file: Option<PathBuf>,
}

impl RequestHandler {
    /// Limits that a restart lifts, for tests.
    pub fn new(difficulty: u32, cooldown_seconds: u64) -> Self {
        Self { difficulty, cooldown_seconds, challenges: HashMap::new(), grants: Grants::default(), file: None }
    }

    /// Limits kept in `file`, continuing with what it holds.
    ///
    /// # Errors
    /// The file exists but cannot be read. Starting without it would lift the limits.
    pub fn open(difficulty: u32, cooldown_seconds: u64, file: PathBuf) -> FaucetResult<Self> {
        let fail = |e: String| FaucetError::Configuration { reason: format!("cannot read '{}': {e}", file.display()) };
        let grants = match std::fs::read(&file) {
            Ok(text) => serde_json::from_slice(&text).map_err(|e| fail(e.to_string()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Grants::default(),
            Err(e) => return Err(fail(e.to_string())),
        };
        Ok(Self { grants, file: Some(file), ..Self::new(difficulty, cooldown_seconds) })
    }

    /// Replaced in one step, so a crash leaves the old file or the new one.
    fn save(&self) -> FaucetResult<()> {
        let Some(file) = &self.file else { return Ok(()) };
        let next = file.with_extension("new");
        let text = serde_json::to_vec(&self.grants).unwrap_or_default();
        let written = std::fs::File::create(&next).and_then(|mut f| {
            f.write_all(&text)?;
            f.sync_all()?;
            std::fs::rename(&next, file)
        });
        written.map_err(|e| FaucetError::Configuration { reason: format!("cannot write '{}': {e}", file.display()) })
    }

    /// Issue a single-use challenge.
    ///
    /// # Errors
    /// Too many unused challenges, or no system randomness.
    pub fn challenge(&mut self, now: u64) -> FaucetResult<[u8; 32]> {
        self.challenges.retain(|_, expires| *expires > now);
        let mut bytes = [0u8; 32];
        if self.challenges.len() >= MAX_OPEN_CHALLENGES || getrandom::getrandom(&mut bytes).is_err() {
            return Err(FaucetError::InvalidProofOfWork { reason: "no challenge available, try again later".into() });
        }
        self.challenges.insert(bytes, now + POW_CHALLENGE_EXPIRY_SECONDS);
        Ok(bytes)
    }

    /// Check the work and the limits, using up the challenge.
    ///
    /// # Errors
    /// An unknown or expired challenge, too little work, or a cooldown.
    pub fn admit(
        &mut self,
        client: IpAddr,
        recipient: Address,
        challenge: [u8; 32],
        nonce: u64,
        now: u64,
    ) -> FaucetResult<()> {
        let refuse = |reason: &str| Err(FaucetError::InvalidProofOfWork { reason: reason.into() });
        if self.challenges.remove(&challenge).is_none_or(|expires| expires <= now) {
            return refuse("unknown or expired challenge");
        }
        if work_bits(&challenge, &recipient.0, nonce) < self.difficulty {
            return refuse("the nonce does not meet the difficulty");
        }
        if let Some(at) = self.grants.recipients.get(&hex::encode(recipient.0)) {
            if now < at + self.cooldown_seconds {
                return Err(FaucetError::AddressInCooldown {
                    address: hex::encode(recipient.0),
                    remaining_seconds: at + self.cooldown_seconds - now,
                });
            }
        }
        if let Some((since, count)) = self.grants.clients.get(&client) {
            if *count >= GRANTS_PER_CLIENT && now < since + self.cooldown_seconds {
                return Err(FaucetError::AddressInCooldown {
                    address: client.to_string(),
                    remaining_seconds: since + self.cooldown_seconds - now,
                });
            }
        }
        Ok(())
    }

    /// Record a grant, then make it with `send`. Recorded first, so that a crash in
    /// between cannot give twice; taken back if sending fails.
    ///
    /// # Errors
    /// The record cannot be written, or whatever `send` returned.
    pub fn grant<T>(
        &mut self,
        client: IpAddr,
        recipient: Address,
        now: u64,
        send: impl FnOnce() -> FaucetResult<T>,
    ) -> FaucetResult<T> {
        let period = self.cooldown_seconds;
        self.grants.recipients.retain(|_, at| now < *at + period);
        self.grants.clients.retain(|_, (since, _)| now < *since + period);
        let before = self.grants.clone();
        self.grants.recipients.insert(hex::encode(recipient.0), now);
        self.grants.clients.entry(client).or_insert((now, 0)).1 += 1;
        self.grants.served += 1;
        let outcome = self.save().and_then(|()| send());
        if outcome.is_err() {
            self.grants = before;
            self.save()?;
        }
        outcome
    }
}

struct Shared {
    history: DistributionHistory,
    handler: RequestHandler,
    account: FaucetAccount,
}

pub struct FaucetServer { faucet: Faucet, config: HttpConfig }
impl FaucetServer {
    pub fn new(faucet: Faucet, config: HttpConfig) -> Self { Self { faucet, config } }

    /// The HTTP configuration for this server (listen address, CORS, concurrency).
    pub fn config(&self) -> &HttpConfig { &self.config }

    /// The listen address this server binds to.
    pub fn listen_addr(&self) -> SocketAddr { self.config.listen_addr }

    /// The faucet configuration this server runs with.
    pub fn faucet(&self) -> &Faucet { &self.faucet }

    /// Serve requests until the process is stopped.
    ///
    /// # Errors
    /// The keystore cannot be opened or the address cannot be bound.
    pub fn serve_until_shutdown(&self) -> FaucetResult<()> {
        let passphrase = std::env::var("AEVOR_KEYSTORE_PASSPHRASE").map_err(|_| FaucetError::Configuration {
            reason: "set AEVOR_KEYSTORE_PASSPHRASE to open the faucet key".into(),
        })?;
        let config = self.faucet.config();
        let account = FaucetAccount::open(config, &passphrase)?;
        let file = match (&config.state_file, &config.key_file) {
            (Some(file), _) => file.clone(),
            (None, key) => key.clone().unwrap_or_else(|| "faucet".into()).with_extension("grants.json"),
        };
        let history = DistributionHistory::open(&file.with_extension("history.jsonl"))?;
        let handler = RequestHandler::open(config.pow_difficulty, config.cooldown_seconds, file)?;
        let listener = TcpListener::bind(self.config.listen_addr).map_err(|e| FaucetError::Configuration {
            reason: format!("cannot listen on {}: {e}", self.config.listen_addr),
        })?;
        tracing::info!(address = %hex::encode(account.address().0), "faucet account");
        self.serve(&listener, account, handler, history);
        Ok(())
    }

    /// Serve connections from an already-bound listener.
    pub fn serve(
        &self,
        listener: &TcpListener,
        account: FaucetAccount,
        handler: RequestHandler,
        history: DistributionHistory,
    ) {
        let config = self.faucet.config().clone();
        let shared = Arc::new(Mutex::new(Shared {
            history,
            handler,
            account,
        }));
        let active = Arc::new(AtomicUsize::new(0));
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            if active.load(Ordering::SeqCst) >= self.config.max_concurrent_requests {
                continue;
            }
            active.fetch_add(1, Ordering::SeqCst);
            let (shared, active) = (Arc::clone(&shared), Arc::clone(&active));
            let (config, cors) = (config.clone(), self.config.enable_cors);
            std::thread::spawn(move || {
                handle(stream, &shared, &config, cors);
                active.fetch_sub(1, Ordering::SeqCst);
            });
        }
    }
}

/// The request line's method and path, and the body.
fn read_request(stream: &mut TcpStream) -> Option<(String, String, Vec<u8>)> {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let mut data = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = std::str::from_utf8(&data[..end]).ok()?;
            let length = head
                .lines()
                .filter_map(|l| l.split_once(':'))
                .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                .map_or(Some(0), |(_, v)| v.trim().parse::<usize>().ok())?;
            if length > MAX_REQUEST_BYTES {
                return None;
            }
            let body = &data[end + 4..];
            if body.len() >= length {
                let mut words = head.lines().next()?.split_whitespace();
                return Some((words.next()?.to_string(), words.next()?.to_string(), body[..length].to_vec()));
            }
        }
        if data.len() > MAX_REQUEST_BYTES || std::time::Instant::now() > deadline {
            return None;
        }
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        data.extend_from_slice(&chunk[..n]);
    }
}

/// The query of `/history?recipient=...&limit=...`; `None` if something else is asked.
fn parse_query(path: &str) -> Option<RecordQuery> {
    let mut query = RecordQuery { address: None, limit: 20 };
    for part in path.split_once('?').map_or("", |(_, q)| q).split('&').filter(|part| !part.is_empty()) {
        match part.split_once('=')? {
            ("recipient", address) => query.address = Some(Address(hex32(address)?)),
            ("limit", limit) => query.limit = limit.parse().ok()?,
            _ => return None,
        }
    }
    Some(query)
}

fn hex32(text: &str) -> Option<[u8; 32]> {
    hex::decode(text).ok()?.try_into().ok()
}

fn handle(mut stream: TcpStream, shared: &Mutex<Shared>, config: &crate::faucet::FaucetConfig, cors: bool) {
    let timeout = Some(Duration::from_secs(5));
    if stream.set_read_timeout(timeout).is_err() || stream.set_write_timeout(timeout).is_err() {
        return;
    }
    let Ok(client) = stream.peer_addr().map(|a| a.ip()) else { return };
    let Some((method, path, body)) = read_request(&mut stream) else { return };
    let lock = || shared.lock().unwrap_or_else(PoisonError::into_inner);
    let (status, reply) = match (method.as_str(), path.as_str()) {
        ("GET", "/challenge") => match lock().handler.challenge(now_unix()) {
            Ok(c) => (200, serde_json::json!({
                "challenge": hex::encode(c),
                "difficulty_bits": config.pow_difficulty,
                "expires_in_seconds": POW_CHALLENGE_EXPIRY_SECONDS,
            })),
            Err(e) => (503, serde_json::json!({ "error": e.to_string() })),
        },
        ("GET", "/status") => {
            let s = lock();
            match s.account.balance() {
                Ok(balance) => (200, serde_json::json!({
                    "network": config.network,
                    "address": hex::encode(s.account.address().0),
                    "balance_nano": balance.as_nano().to_string(),
                    "distribution_amount_nano": config.distribution_amount,
                    "cooldown_seconds": config.cooldown_seconds,
                    "requests_served": s.handler.grants.served,
                    "requests_refused": s.handler.grants.refused,
                    "total_distributed_nano": s.history.total_distributed.as_nano().to_string(),
                })),
                Err(e) => (502, serde_json::json!({ "error": e.to_string() })),
            }
        }
        ("GET", history) if history.split('?').next() == Some("/history") => match parse_query(history) {
            None => (400, serde_json::json!({ "error": "expected recipient (64 hex characters) and limit, both optional" })),
            Some(query) => {
                let s = lock();
                let of = query.address.and_then(|address| s.history.of(&address).cloned());
                (200, serde_json::json!({
                    "grants": s.history.find(&query).into_iter().map(RecordLine::from).collect::<Vec<_>>(),
                    "total_received_nano": of.as_ref().map(|of| of.total_received.as_nano().to_string()),
                    "request_count": of.map(|of| of.request_count),
                }))
            }
        },
        ("POST", "/request") => {
            let parsed = serde_json::from_slice::<FaucetRequest>(&body)
                .ok()
                .and_then(|r| Some((Address(hex32(&r.recipient)?), hex32(&r.challenge)?, r.pow_nonce)));
            let result = match parsed {
                None => Err((400, "expected recipient, challenge (64 hex characters each) and pow_nonce".to_string())),
                Some((recipient, challenge, nonce)) => {
                    // Held across the send, so limits and nonces stay in order.
                    let Shared { history, handler, account } = &mut *lock();
                    let now = now_unix();
                    let admitted = handler.admit(client, recipient, challenge, nonce, now);
                    handler.grants.refused += u64::from(admitted.is_err());
                    admitted.map_err(|e| (429, e.to_string())).and_then(|()| {
                        handler
                            .grant(client, recipient, now, || account.send(recipient, config.distribution_amount))
                            .map(|tx_hash| {
                                let amount = aevor_core::primitives::Amount::from_nano(u128::from(config.distribution_amount));
                                // The tokens are on their way; that this is not noted is for the operator.
                                if let Err(error) = history.add(DistributionRecord { tx_hash, recipient, amount, at_unix: now }) {
                                    tracing::error!(%error, "a grant is missing from the history");
                                }
                                hex::encode(tx_hash.0)
                            })
                            .map_err(|e| (502, e.to_string()))
                    })
                }
            };
            let (status, response) = match result {
                Ok(hash) => (200, FaucetResponse { success: true, tx_hash: Some(hash), error: None }),
                Err((status, error)) => (status, FaucetResponse { success: false, tx_hash: None, error: Some(error) }),
            };
            (status, serde_json::to_value(response).unwrap_or_default())
        }
        _ => (404, serde_json::json!({ "error": "unknown path" })),
    };
    let body = reply.to_string();
    let cors_header = if cors { "Access-Control-Allow-Origin: *\r\n" } else { "" };
    let _ = write!(
        stream,
        "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{cors_header}Connection: close\r\n\r\n{body}",
        if status == 200 { "OK" } else { "Error" },
        body.len()
    );
}

fn call(server: SocketAddr, request: &str) -> FaucetResult<serde_json::Value> {
    let fail = |e: String| FaucetError::Node { reason: format!("faucet at {server}: {e}") };
    let mut stream = TcpStream::connect_timeout(&server, Duration::from_secs(5)).map_err(|e| fail(e.to_string()))?;
    stream.set_read_timeout(Some(Duration::from_secs(60))).map_err(|e| fail(e.to_string()))?;
    stream.write_all(request.as_bytes()).map_err(|e| fail(e.to_string()))?;
    let mut response = String::new();
    stream.take(64 * 1024).read_to_string(&mut response).map_err(|e| fail(e.to_string()))?;
    let body = response.split_once("\r\n\r\n").map_or("", |(_, b)| b);
    serde_json::from_str(body).map_err(|e| fail(e.to_string()))
}

/// Client side: fetch a challenge, solve it and ask for tokens.
///
/// # Errors
/// The faucet is unreachable or refused; its reason is included.
pub fn request_tokens(server: SocketAddr, recipient: [u8; 32]) -> FaucetResult<String> {
    let reply = call(server, "GET /challenge HTTP/1.1\r\nConnection: close\r\n\r\n")?;
    let refused = |v: &serde_json::Value| FaucetError::Node {
        reason: v["error"].as_str().unwrap_or("unexpected reply").to_string(),
    };
    let challenge = reply["challenge"].as_str().and_then(hex32).ok_or_else(|| refused(&reply))?;
    // A server asking for more than 32 bits is not one worth working for.
    let difficulty = reply["difficulty_bits"].as_u64().filter(|d| *d <= 32).ok_or_else(|| refused(&reply))?;
    let body = serde_json::to_string(&FaucetRequest {
        recipient: hex::encode(recipient),
        challenge: hex::encode(challenge),
        pow_nonce: solve(&challenge, &recipient, u32::try_from(difficulty).unwrap_or(32)),
    })
    .map_err(|e| FaucetError::Node { reason: e.to_string() })?;
    let reply = call(
        server,
        &format!("POST /request HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()),
    )?;
    reply["tx_hash"].as_str().map(str::to_string).ok_or_else(|| refused(&reply))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::faucet::{Faucet, FaucetConfig};

    fn test_faucet() -> Faucet {
        Faucet::new(FaucetConfig { network: "testnet".into(), node_endpoint: "http://localhost:8080".into(), node_fingerprint: None, distribution_amount: 1_000_000_000, cooldown_seconds: 3600, pow_difficulty: 4, key_file: None, state_file: None }).unwrap()
    }

    fn http_config() -> HttpConfig {
        HttpConfig { listen_addr: "127.0.0.1:8000".parse().unwrap(), enable_cors: true, max_concurrent_requests: 100 }
    }

    #[test]
    fn faucet_server_stores_listen_addr() {
        let server = FaucetServer::new(test_faucet(), http_config());
        assert_eq!(server.listen_addr().port(), 8000);
    }

    #[test]
    fn faucet_server_config_cors_enabled() {
        let server = FaucetServer::new(test_faucet(), http_config());
        assert!(server.config().enable_cors);
        assert_eq!(server.config().max_concurrent_requests, 100);
    }

    #[test]
    fn faucet_response_success_fields() {
        let r = FaucetResponse { success: true, tx_hash: Some("0xABC".into()), error: None };
        assert!(r.success);
        assert!(r.tx_hash.is_some());
    }

    fn client(n: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, n])
    }

    fn attempt(h: &mut RequestHandler, ip: IpAddr, to: u8, now: u64) -> FaucetResult<()> {
        let recipient = Address([to; 32]);
        let challenge = h.challenge(now).unwrap();
        let nonce = solve(&challenge, &recipient.0, 8);
        h.admit(ip, recipient, challenge, nonce, now)?;
        h.grant(ip, recipient, now, || Ok(()))
    }

    #[test]
    fn a_history_query_is_read_or_refused() {
        let read = |path: &str| parse_query(path).map(|q| (q.address.map(|a| a.0[0]), q.limit));
        assert_eq!(read("/history"), Some((None, 20)));
        assert_eq!(read(&format!("/history?recipient={}&limit=5", "07".repeat(32))), Some((Some(7), 5)));
        for bad in ["/history?recipient=07", "/history?limit=-1", "/history?limit", "/history?name=x"] {
            assert_eq!(read(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_restart_lifts_no_limit() {
        let file = std::env::temp_dir().join(format!("aevor-faucet-{}.grants.json", std::process::id()));
        let _ = std::fs::remove_file(&file);
        let open = || RequestHandler::open(8, 100, file.clone());
        let mut h = open().unwrap();
        attempt(&mut h, client(1), 1, 0).unwrap();
        // One that could not be sent does not count.
        let failed = h.grant(client(9), Address([9; 32]), 0, || {
            Err::<(), _>(FaucetError::Node { reason: "unreachable".into() })
        });
        assert!(failed.is_err());
        let mut h = open().unwrap();
        assert_eq!((h.grants.served, h.grants.recipients.len(), h.grants.clients.len()), (1, 1, 1));
        assert!(attempt(&mut h, client(2), 1, 50).is_err(), "the same recipient after a restart");
        attempt(&mut h, client(9), 9, 60).unwrap();
        // What has run out is dropped.
        attempt(&mut h, client(3), 3, 500).unwrap();
        assert_eq!((h.grants.served, h.grants.recipients.len(), h.grants.clients.len()), (3, 1, 1));
        // The count of refusals is kept with the next grant.
        h.grants.refused = 7;
        attempt(&mut h, client(4), 4, 501).unwrap();
        assert_eq!(open().unwrap().grants.refused, 7);
        std::fs::write(&file, "damaged").unwrap();
        assert!(open().is_err(), "a damaged file is not taken for an empty one");
    }

    #[test]
    fn work_is_bound_to_the_recipient_and_the_challenge_is_single_use() {
        let mut h = RequestHandler::new(16, 100);
        let challenge = h.challenge(0).unwrap();
        let nonce = solve(&challenge, &[1; 32], 16);
        // Someone else's solution does not carry over (but for a 1 in 65536 fluke).
        assert!(h.admit(client(1), Address([2; 32]), challenge, nonce, 0).is_err());
        assert!(h.admit(client(1), Address([1; 32]), challenge, nonce, 0).is_err(), "used up");
        let challenge = h.challenge(0).unwrap();
        let nonce = solve(&challenge, &[1; 32], 16);
        assert!(h.admit(client(1), Address([1; 32]), challenge, nonce, POW_CHALLENGE_EXPIRY_SECONDS).is_err(), "expired");
    }

    #[test]
    fn recipients_and_clients_are_limited_per_period() {
        let mut h = RequestHandler::new(8, 100);
        attempt(&mut h, client(1), 1, 0).unwrap();
        assert!(attempt(&mut h, client(2), 1, 50).is_err(), "same recipient");
        attempt(&mut h, client(2), 1, 100).unwrap();
        for to in 0..GRANTS_PER_CLIENT {
            attempt(&mut h, client(3), 10 + to as u8, 200).unwrap();
        }
        assert!(attempt(&mut h, client(3), 99, 200).is_err(), "same client");
        attempt(&mut h, client(3), 99, 300).unwrap();
    }
}
