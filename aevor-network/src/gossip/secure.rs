//! Encrypted, mutually authenticated transport between validators.
//!
//! Each connection runs the Noise `XX` handshake with fresh static keys, and
//! each side signs its Noise key with its validator key. A peer that is neither in
//! the validator set, which may change at any time, nor listed by the operator, or that signs for another network, is dropped. Traffic is
//! `ChaCha20-Poly1305` with forward secrecy.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use aevor_crypto::hash::Blake3Hasher;
use aevor_crypto::signatures::Ed25519KeyPair;

use super::{
    decode_message, encode_message, Bell, MessageTransport, NetworkMessage, MAX_INBOUND_CONNECTIONS, MAX_MESSAGE_BYTES,
    MAX_QUEUED_MESSAGES,
};

const PATTERN: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";
/// Largest Noise message, and the plaintext it can carry.
const NOISE_MAX: usize = 65_535;
const CHUNK: usize = NOISE_MAX - 16;
/// Messages waiting for one peer; newer ones are dropped beyond this.
const PEER_QUEUE: usize = 256;
/// Bytes kept of one validator until they are read, and connections it may hold.
const PEER_BYTES: usize = 2 * MAX_MESSAGE_BYTES;
const PEER_CONNECTIONS: usize = 4;

/// What one validator has sent that has not been read yet. Each has a share of its own: whoever
/// sends too much pushes out only its own oldest messages, never those of others.
#[derive(Default)]
struct Share {
    messages: VecDeque<(usize, NetworkMessage)>,
    bytes: usize,
    connections: usize,
}

impl Share {
    fn put(&mut self, size: usize, message: NetworkMessage) {
        self.messages.push_back((size, message));
        self.bytes += size;
        while self.messages.len() > MAX_QUEUED_MESSAGES || self.bytes > PEER_BYTES {
            let Some((size, _)) = self.messages.pop_front() else { break };
            self.bytes -= size;
        }
    }
}

type Shares = Arc<Mutex<HashMap<[u8; 32], Share>>>;

#[derive(Clone)]
struct Identity {
    keys: Ed25519KeyPair,
    trusted: Arc<RwLock<HashSet<[u8; 32]>>>,
    /// The network: only nodes with the same one are talked to.
    network: [u8; 32],
}

fn failed(what: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_string())
}

impl Identity {
    fn statement(&self, initiator: bool, noise_key: &[u8]) -> [u8; 32] {
        let mut h = Blake3Hasher::new();
        h.update(b"aevor-p2p-v8");
        h.update(&self.network);
        h.update(&[u8::from(initiator)]);
        h.update(noise_key);
        h.finalize().0 .0
    }

    /// This side's proof: validator key, then its signature over the Noise key.
    fn proof(&self, initiator: bool, noise_key: &[u8]) -> Vec<u8> {
        let signature = self.keys.sign(&self.statement(initiator, noise_key)).0 .0;
        [&self.keys.public_key_bytes()[..], &signature[..]].concat()
    }

    fn trusts(&self, key: &[u8; 32]) -> bool {
        self.trusted.read().unwrap_or_else(PoisonError::into_inner).contains(key)
    }

    /// The validator key of the other side.
    fn check(&self, initiator: bool, noise_key: Option<&[u8]>, proof: &[u8]) -> io::Result<[u8; 32]> {
        let noise_key = noise_key.ok_or_else(|| failed("no remote key"))?;
        let (key, signature) = proof.split_at_checked(32).ok_or_else(|| failed("short proof"))?;
        let key: [u8; 32] = key.try_into().map_err(failed)?;
        let signature: [u8; 64] = signature.try_into().map_err(failed)?;
        if !self.trusts(&key) {
            return Err(failed("not a validator of this network"));
        }
        if !Ed25519KeyPair::verify_raw(&key, &self.statement(initiator, noise_key), &signature) {
            tracing::warn!(peer = %hex::encode(key), "a peer is of another network: its genesis, or its release, differs");
            return Err(failed("bad identity signature"));
        }
        Ok(key)
    }
}

fn write_frame(stream: &mut TcpStream, data: &[u8]) -> io::Result<()> {
    let len = u16::try_from(data.len()).map_err(failed)?;
    let mut frame = Vec::with_capacity(2 + data.len());
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(data);
    stream.write_all(&frame)
}

fn read_frame(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut len = [0u8; 2];
    stream.read_exact(&mut len)?;
    let mut data = vec![0u8; usize::from(u16::from_le_bytes(len))];
    stream.read_exact(&mut data)?;
    Ok(data)
}

/// An encrypted connection and who is at the other end.
struct Link {
    noise: snow::TransportState,
    peer: [u8; 32],
}

fn handshake(stream: &mut TcpStream, identity: &Identity, initiator: bool) -> io::Result<Link> {
    let params: snow::params::NoiseParams = PATTERN.parse().map_err(failed)?;
    let builder = snow::Builder::new(params);
    let noise = builder.generate_keypair().map_err(failed)?;
    let builder = builder.local_private_key(&noise.private);
    let mut state = if initiator { builder.build_initiator() } else { builder.build_responder() }.map_err(failed)?;
    let mut out = vec![0u8; NOISE_MAX];
    let mut payload = vec![0u8; NOISE_MAX];
    let proof = identity.proof(initiator, &noise.public);
    let peer = if initiator {
        let n = state.write_message(&[], &mut out).map_err(failed)?;
        write_frame(stream, &out[..n])?;
        let n = state.read_message(&read_frame(stream)?, &mut payload).map_err(failed)?;
        let peer = identity.check(false, state.get_remote_static(), &payload[..n])?;
        let n = state.write_message(&proof, &mut out).map_err(failed)?;
        write_frame(stream, &out[..n])?;
        peer
    } else {
        state.read_message(&read_frame(stream)?, &mut payload).map_err(failed)?;
        let n = state.write_message(&proof, &mut out).map_err(failed)?;
        write_frame(stream, &out[..n])?;
        let n = state.read_message(&read_frame(stream)?, &mut payload).map_err(failed)?;
        identity.check(true, state.get_remote_static(), &payload[..n])?
    };
    Ok(Link { noise: state.into_transport_mode().map_err(failed)?, peer })
}

/// A message is its length in one Noise message, then its bytes in chunks.
fn send_message(stream: &mut TcpStream, noise: &mut snow::TransportState, bytes: &[u8]) -> io::Result<()> {
    let mut out = vec![0u8; NOISE_MAX];
    let len = u32::try_from(bytes.len()).map_err(failed)?.to_le_bytes();
    let n = noise.write_message(&len, &mut out).map_err(failed)?;
    write_frame(stream, &out[..n])?;
    for chunk in bytes.chunks(CHUNK) {
        let n = noise.write_message(chunk, &mut out).map_err(failed)?;
        write_frame(stream, &out[..n])?;
    }
    stream.flush()
}

fn receive_message(stream: &mut TcpStream, noise: &mut snow::TransportState) -> io::Result<Vec<u8>> {
    let mut plain = vec![0u8; NOISE_MAX];
    let n = noise.read_message(&read_frame(stream)?, &mut plain).map_err(failed)?;
    let len = u32::from_le_bytes(plain[..n].try_into().map_err(failed)?) as usize;
    if len > MAX_MESSAGE_BYTES {
        return Err(failed("message too large"));
    }
    let mut bytes = Vec::new();
    while bytes.len() < len {
        let n = noise.read_message(&read_frame(stream)?, &mut plain).map_err(failed)?;
        if n == 0 {
            return Err(failed("empty chunk"));
        }
        bytes.extend_from_slice(&plain[..n]);
    }
    Ok(bytes)
}

fn timeouts(stream: &TcpStream, read: Duration) -> io::Result<()> {
    stream.set_read_timeout(Some(read))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    stream.set_nodelay(true)
}

fn serve(mut stream: TcpStream, identity: &Identity, inbox: &Shares, bell: &Bell) -> io::Result<()> {
    timeouts(&stream, Duration::from_secs(5))?;
    let Link { noise, peer } = handshake(&mut stream, identity, false)?;
    let shares = || inbox.lock().unwrap_or_else(PoisonError::into_inner);
    {
        let mut shares = shares();
        let share = shares.entry(peer).or_default();
        if share.connections >= PEER_CONNECTIONS {
            return Err(failed("too many connections of one validator"));
        }
        share.connections += 1;
    }
    let ended = read_all(stream, noise, peer, identity, inbox, bell);
    if let Some(share) = shares().get_mut(&peer) {
        share.connections -= 1;
    }
    ended
}

fn read_all(
    mut stream: TcpStream,
    mut noise: snow::TransportState,
    peer: [u8; 32],
    identity: &Identity,
    inbox: &Shares,
    bell: &Bell,
) -> io::Result<()> {
    // An authenticated peer may stay quiet for a while.
    timeouts(&stream, Duration::from_secs(120))?;
    loop {
        let bytes = receive_message(&mut stream, &mut noise)?;
        if !identity.trusts(&peer) {
            return Err(failed("no longer a validator of this network"));
        }
        if let Some(message) = decode_message(&bytes) {
            inbox.lock().unwrap_or_else(PoisonError::into_inner).entry(peer).or_default().put(bytes.len(), message);
            bell.ring();
        }
    }
}

/// Keep one connection to `peer` and write what is queued for it.
fn deliver(peer: SocketAddr, identity: &Identity, queue: &Receiver<Arc<Vec<u8>>>) {
    let connect = || -> io::Result<(TcpStream, Link)> {
        let mut stream = TcpStream::connect_timeout(&peer, Duration::from_secs(2))?;
        timeouts(&stream, Duration::from_secs(5))?;
        let noise = handshake(&mut stream, identity, true)?;
        Ok((stream, noise))
    };
    let mut link: Option<(TcpStream, Link)> = None;
    while let Ok(bytes) = queue.recv() {
        // A second try covers a connection the peer has since dropped.
        for _ in 0..2 {
            if link.as_ref().is_none_or(|(_, link)| !identity.trusts(&link.peer)) {
                link = connect().ok();
            }
            let Some((stream, open)) = link.as_mut() else { break };
            if send_message(stream, &mut open.noise, &bytes).is_ok() {
                break;
            }
            link = None;
        }
    }
}

/// The transport validators use between each other.
pub struct SecureTransport {
    /// A queue and a thread for each address; they end when it is taken out.
    peers: Mutex<HashMap<SocketAddr, SyncSender<Arc<Vec<u8>>>>>,
    identity: Identity,
    /// What the operator has configured; it stays whatever the state says.
    configured: (HashSet<[u8; 32]>, HashSet<SocketAddr>),
    inbox: Shares,
    bell: Bell,
    local_addr: SocketAddr,
}

impl SecureTransport {
    /// Listen on `bind_addr` and send to `peers`. Only holders of a key in
    /// `trusted`, on the same `network`, are talked to, and those named later
    /// by [`MessageTransport::set_peers`].
    ///
    /// # Errors
    /// The listener cannot bind.
    pub fn bind(
        bind_addr: SocketAddr,
        peers: Vec<SocketAddr>,
        keys: Ed25519KeyPair,
        trusted: impl IntoIterator<Item = [u8; 32]>,
        network: [u8; 32],
    ) -> io::Result<Self> {
        let listener = TcpListener::bind(bind_addr)?;
        let local_addr = listener.local_addr()?;
        let trusted: HashSet<[u8; 32]> = trusted.into_iter().collect();
        let identity = Identity { keys, trusted: Arc::new(RwLock::new(trusted.clone())), network };
        let inbox = Shares::default();
        let (inbound, accepting) = (Arc::clone(&inbox), identity.clone());
        let bell = Bell::default();
        let rings = bell.clone();
        std::thread::spawn(move || {
            let active = Arc::new(AtomicUsize::new(0));
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                if active.load(Ordering::SeqCst) >= MAX_INBOUND_CONNECTIONS {
                    continue;
                }
                active.fetch_add(1, Ordering::SeqCst);
                let (inbox, identity, active) = (Arc::clone(&inbound), accepting.clone(), Arc::clone(&active));
                let bell = rings.clone();
                std::thread::spawn(move || {
                    let _ = serve(stream, &identity, &inbox, &bell);
                    active.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        let configured = (trusted, peers.into_iter().collect());
        let transport = Self { peers: Mutex::default(), identity, configured, inbox, bell, local_addr };
        transport.set_peers(&[], &[]);
        Ok(transport)
    }

    /// The bound address (useful when binding to port 0).
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

impl MessageTransport for SecureTransport {
    fn bell(&self) -> Bell {
        self.bell.clone()
    }

    fn broadcast(&self, message: NetworkMessage) {
        let bytes = Arc::new(encode_message(&message));
        for peer in self.peers.lock().unwrap_or_else(PoisonError::into_inner).values() {
            // A full queue means the peer is away; it will be repeated to.
            let _ = peer.try_send(Arc::clone(&bytes));
        }
    }

    fn drain_inbound(&self) -> Vec<NetworkMessage> {
        let mut shares = self.inbox.lock().unwrap_or_else(PoisonError::into_inner);
        let read = shares.values_mut().flat_map(|share| {
            share.bytes = 0;
            share.messages.drain(..).map(|(_, message)| message)
        });
        let read = read.collect();
        shares.retain(|_, share| share.connections > 0);
        read
    }

    fn set_peers(&self, trusted: &[[u8; 32]], addresses: &[SocketAddr]) {
        let (always, dialled) = &self.configured;
        *self.identity.trusted.write().unwrap_or_else(PoisonError::into_inner) =
            always.iter().chain(trusted).copied().collect();
        let wanted: HashSet<SocketAddr> = dialled.iter().chain(addresses).copied().collect();
        let mut peers = self.peers.lock().unwrap_or_else(PoisonError::into_inner);
        peers.retain(|address, _| wanted.contains(address));
        for address in wanted {
            peers.entry(address).or_insert_with(|| {
                let (sender, queue) = sync_channel(PEER_QUEUE);
                let identity = self.identity.clone();
                std::thread::spawn(move || deliver(address, &identity, &queue));
                sender
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Instant;

    fn keys(n: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed([n; 32])
    }

    fn any() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
    }

    fn node(seed: u8, set: &[u8], chain: u8, peers: Vec<SocketAddr>) -> SecureTransport {
        let set: Vec<_> = set.iter().map(|n| keys(*n).public_key_bytes()).collect();
        SecureTransport::bind(any(), peers, keys(seed), set, [chain; 32]).unwrap()
    }

    fn receive(node: &SecureTransport, wait: Duration) -> Vec<NetworkMessage> {
        let start = Instant::now();
        loop {
            let got = node.drain_inbound();
            if !got.is_empty() || start.elapsed() > wait {
                return got;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn validators_exchange_messages_larger_than_one_noise_frame() {
        let b = node(2, &[1, 2], 3, vec![]);
        let a = node(1, &[1, 2], 3, vec![b.local_addr()]);
        let big = NetworkMessage::Block((0..300_000u32).map(|i| i as u8).collect());
        a.broadcast(big.clone());
        a.broadcast(NetworkMessage::Block(vec![5]));
        let mut got = receive(&b, Duration::from_secs(10));
        while got.len() < 2 {
            got.extend(receive(&b, Duration::from_secs(10)));
        }
        assert_eq!(got, vec![big, NetworkMessage::Block(vec![5])]);
    }

    #[test]
    fn strangers_other_networks_and_plain_senders_are_refused() {
        let b = node(2, &[1, 2], 3, vec![]);
        let stranger = node(9, &[2, 9], 3, vec![b.local_addr()]);
        let other_chain = node(1, &[1, 2], 2, vec![b.local_addr()]);
        stranger.broadcast(NetworkMessage::Block(vec![1]));
        other_chain.broadcast(NetworkMessage::Block(vec![2]));
        let plain = super::super::TcpTransport::bind(any(), vec![b.local_addr()]).unwrap();
        plain.broadcast(NetworkMessage::Block(vec![3]));
        assert!(receive(&b, Duration::from_millis(800)).is_empty());
    }

    /// One validator sends far more than is kept. What another has sent before is still there.
    #[test]
    fn whoever_floods_pushes_out_only_its_own_messages() {
        let mut shares: HashMap<u8, Share> = HashMap::new();
        shares.entry(1).or_default().put(1, NetworkMessage::Block(vec![1]));
        for _ in 0..3 * MAX_QUEUED_MESSAGES {
            shares.entry(2).or_default().put(1, NetworkMessage::Block(vec![2]));
        }
        assert_eq!((shares[&1].messages.len(), shares[&2].messages.len()), (1, MAX_QUEUED_MESSAGES));
        for _ in 0..5 {
            shares.entry(2).or_default().put(MAX_MESSAGE_BYTES, NetworkMessage::Block(vec![3]));
        }
        assert_eq!((shares[&2].messages.len(), shares[&2].bytes), (2, PEER_BYTES));
    }

    /// A validator joins, is talked to in both directions without a restart, and is
    /// cut off again when it leaves, even on the connection it already has.
    #[test]
    fn validators_that_join_are_let_in_and_those_that_leave_are_cut_off() {
        let a = node(1, &[1], 3, vec![]);
        let b = node(2, &[1, 2], 3, vec![a.local_addr()]);
        let key = keys(2).public_key_bytes();
        let say = |from: &SecureTransport, n| from.broadcast(NetworkMessage::Block(vec![n]));
        say(&b, 1);
        assert!(receive(&a, Duration::from_millis(500)).is_empty());

        a.set_peers(&[key], &[b.local_addr()]);
        say(&b, 2);
        assert_eq!(receive(&a, Duration::from_secs(10)), vec![NetworkMessage::Block(vec![2])]);
        say(&a, 3);
        assert_eq!(receive(&b, Duration::from_secs(10)), vec![NetworkMessage::Block(vec![3])]);

        a.set_peers(&[], &[]);
        say(&b, 4);
        say(&a, 5);
        assert!(receive(&a, Duration::from_millis(500)).is_empty());
        assert!(receive(&b, Duration::from_millis(500)).is_empty());
    }
}
