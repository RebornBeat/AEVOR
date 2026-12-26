//! Message transport for propagation logic.
//!
//! [`MessageTransport`] is the abstraction a node uses to broadcast to peers and
//! receive inbound messages. [`LocalNetwork`] is an in-process implementation
//! that connects multiple nodes via shared queues — it exercises the real
//! gossip/propagation and convergence logic with wire-serialized messages,
//! while a socket-backed transport (QUIC/TCP) implements the same trait for
//! production. Keeping the seam here means the node logic never depends on the
//! concrete transport.

mod secure;
pub use secure::SecureTransport;

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

/// A message exchanged between nodes. Payloads are already-serialized bytes, so
/// the type is transport-agnostic (the same bytes cross an in-process queue or a
/// real socket).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum NetworkMessage {
    /// A serialized signed transaction for mempool propagation.
    Transaction(Vec<u8>),
    /// A serialized block announcement.
    Block(Vec<u8>),
    /// A serialized `LaneVerificationCertificate` (sh1c): an assigned
    /// verifier's signed verdicts over its assigned lanes, consumed by
    /// unassigned validators whose state those lanes touch. Payload is
    /// already-serialized bytes like every other variant.
    Certificate(Vec<u8>),
}

/// The transport a node uses to gossip with peers.
pub trait MessageTransport {
    /// Broadcast a message to all connected peers (not to self).
    fn broadcast(&self, message: NetworkMessage);
    /// Take all messages received since the last drain.
    fn drain_inbound(&self) -> Vec<NetworkMessage>;
    /// From now on talk to the holders of `trusted` keys, and dial `addresses`,
    /// besides those the operator has configured.
    fn set_peers(&self, trusted: &[[u8; 32]], addresses: &[SocketAddr]);
    /// Rings whenever a message arrives.
    fn bell(&self) -> Bell {
        Bell::default()
    }
}

type Inbox = Arc<Mutex<VecDeque<NetworkMessage>>>;

/// Wakes whoever waits for something to do. All copies are one bell.
#[derive(Clone, Debug, Default)]
pub struct Bell(Arc<(Mutex<bool>, std::sync::Condvar)>);

impl Bell {
    /// Something has arrived.
    pub fn ring(&self) {
        *self.0 .0.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        self.0 .1.notify_all();
    }

    /// Wait until it rings, or `at_most` this long. It counts too if it has rung since the last
    /// time.
    pub fn wait(&self, at_most: std::time::Duration) {
        let rung = self.0 .0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let (mut rung, _) =
            self.0 .1.wait_timeout_while(rung, at_most, |rung| !*rung).unwrap_or_else(std::sync::PoisonError::into_inner);
        *rung = false;
    }
}

/// A shared in-process network. Each connected endpoint gets its own inbox;
/// broadcasting from one endpoint enqueues the message to every *other*
/// endpoint's inbox.
#[derive(Clone, Default)]
pub struct LocalNetwork {
    inboxes: Arc<Mutex<Vec<Inbox>>>,
}

impl LocalNetwork {
    /// Create an empty network.
    #[must_use]
    pub fn new() -> Self {
        Self { inboxes: Arc::new(Mutex::new(Vec::new())) }
    }

    /// Connect a new node, returning its endpoint handle.
    #[must_use]
    pub fn connect(&self) -> LocalEndpoint {
        let inbox: Inbox = Arc::new(Mutex::new(VecDeque::new()));
        let mut inboxes = self.inboxes.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let index = inboxes.len();
        inboxes.push(Arc::clone(&inbox));
        LocalEndpoint {
            index,
            inboxes: Arc::clone(&self.inboxes),
            own_inbox: inbox,
        }
    }

    /// Number of connected endpoints.
    #[must_use]
    pub fn peer_count(&self) -> usize {
        self.inboxes.lock().unwrap_or_else(std::sync::PoisonError::into_inner).len()
    }
}

/// One node's handle to a [`LocalNetwork`].
pub struct LocalEndpoint {
    index: usize,
    inboxes: Arc<Mutex<Vec<Inbox>>>,
    own_inbox: Inbox,
}

impl MessageTransport for LocalEndpoint {
    fn broadcast(&self, message: NetworkMessage) {
        let inboxes = self.inboxes.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        for (i, inbox) in inboxes.iter().enumerate() {
            if i != self.index {
                inbox.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push_back(message.clone());
            }
        }
    }

    fn drain_inbound(&self) -> Vec<NetworkMessage> {
        let mut queue = self.own_inbox.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        queue.drain(..).collect()
    }

    /// Everybody is connected.
    fn set_peers(&self, _trusted: &[[u8; 32]], _addresses: &[SocketAddr]) {}
}

/// Largest message a peer may send.
const MAX_MESSAGE_BYTES: usize = 32 * 1024 * 1024;
/// Inbound connections handled at once.
const MAX_INBOUND_CONNECTIONS: usize = 64;
/// Messages held until the next drain; the oldest are dropped beyond this.
const MAX_QUEUED_MESSAGES: usize = 1024;

/// A real TCP-backed [`MessageTransport`].
///
/// Each node binds a listener and knows its peers' addresses. `broadcast`
/// opens a short connection to each peer and writes a length-prefixed,
/// JSON-serialized [`NetworkMessage`]; a background thread accepts inbound
/// connections and enqueues received messages. This implements the *same* trait
/// as [`LocalEndpoint`], so node logic is identical over an in-process bus or a
/// real socket. (Graceful listener shutdown is a refinement; the accept loop is
/// a detached thread.)
pub struct TcpTransport {
    peers: Vec<std::net::SocketAddr>,
    inbox: Inbox,
    bell: Bell,
    local_addr: std::net::SocketAddr,
}

impl TcpTransport {
    /// Bind to `bind_addr` (use port 0 to let the OS choose) and target `peers`.
    ///
    /// # Errors
    /// Returns an I/O error if the listener cannot bind.
    pub fn bind(
        bind_addr: std::net::SocketAddr,
        peers: Vec<std::net::SocketAddr>,
    ) -> std::io::Result<Self> {
        let listener = std::net::TcpListener::bind(bind_addr)?;
        let local_addr = listener.local_addr()?;
        let inbox: Inbox = Arc::new(Mutex::new(VecDeque::new()));
        let inbox_bg = Arc::clone(&inbox);
        let bell = Bell::default();
        let rings = bell.clone();
        // With peers configured, only their addresses may send to us.
        let allowed: std::collections::HashSet<std::net::IpAddr> =
            peers.iter().map(|p| p.ip().to_canonical()).collect();
        std::thread::spawn(move || {
            let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            for stream in listener.incoming() {
                use std::sync::atomic::Ordering;
                let Ok(mut stream) = stream else { continue };
                let admitted = allowed.is_empty()
                    || stream.peer_addr().is_ok_and(|a| allowed.contains(&a.ip().to_canonical()));
                if !admitted
                    || active.load(Ordering::SeqCst) >= MAX_INBOUND_CONNECTIONS
                    || stream.set_read_timeout(Some(std::time::Duration::from_secs(5))).is_err()
                {
                    continue;
                }
                // One thread each, so a slow sender delays nobody else.
                active.fetch_add(1, Ordering::SeqCst);
                let (inbox, active, bell) = (Arc::clone(&inbox_bg), Arc::clone(&active), rings.clone());
                std::thread::spawn(move || {
                    if let Some(msg) = Self::read_message(&mut stream) {
                        let mut queue = inbox.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                        if queue.len() >= MAX_QUEUED_MESSAGES {
                            queue.pop_front();
                        }
                        queue.push_back(msg);
                        drop(queue);
                        bell.ring();
                    }
                    active.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        Ok(Self { peers, inbox, bell, local_addr })
    }

    /// The actual bound address (useful when binding to port 0).
    #[must_use]
    pub fn local_addr(&self) -> std::net::SocketAddr {
        self.local_addr
    }

    fn read_message(stream: &mut std::net::TcpStream) -> Option<NetworkMessage> {
        use std::io::Read as _;
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).ok()?;
        let len = u32::from_le_bytes(len_buf) as usize;
        if len > MAX_MESSAGE_BYTES {
            return None;
        }
        // Grows with what actually arrives, not with what the sender claims.
        let mut buf = Vec::new();
        stream.take(len as u64).read_to_end(&mut buf).ok()?;
        if buf.len() != len {
            return None;
        }
        decode_message(&buf)
    }
}

/// Wire encoding for a [`NetworkMessage`]: a 1-byte tag then the raw payload.
/// Dependency-free so the transport needs no serialization crate.
fn encode_message(message: &NetworkMessage) -> Vec<u8> {
    let (tag, payload): (u8, &[u8]) = match message {
        NetworkMessage::Transaction(b) => (0, b),
        NetworkMessage::Block(b) => (1, b),
        NetworkMessage::Certificate(b) => (2, b),
    };
    let mut out = Vec::with_capacity(1 + payload.len());
    out.push(tag);
    out.extend_from_slice(payload);
    out
}

fn decode_message(bytes: &[u8]) -> Option<NetworkMessage> {
    let (tag, payload) = bytes.split_first()?;
    match tag {
        0 => Some(NetworkMessage::Transaction(payload.to_vec())),
        1 => Some(NetworkMessage::Block(payload.to_vec())),
        2 => Some(NetworkMessage::Certificate(payload.to_vec())),
        _ => None,
    }
}

impl<T: MessageTransport + ?Sized> MessageTransport for Box<T> {
    fn bell(&self) -> Bell {
        (**self).bell()
    }

    fn broadcast(&self, message: NetworkMessage) {
        (**self).broadcast(message);
    }

    fn drain_inbound(&self) -> Vec<NetworkMessage> {
        (**self).drain_inbound()
    }

    fn set_peers(&self, trusted: &[[u8; 32]], addresses: &[SocketAddr]) {
        (**self).set_peers(trusted, addresses);
    }
}

impl MessageTransport for TcpTransport {
    fn bell(&self) -> Bell {
        self.bell.clone()
    }

    fn broadcast(&self, message: NetworkMessage) {
        use std::io::Write as _;
        let bytes = encode_message(&message);
        let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_le_bytes();
        for peer in &self.peers {
            // Bounded: an unreachable peer must not stall the caller.
            let timeout = std::time::Duration::from_secs(2);
            if let Ok(mut stream) = std::net::TcpStream::connect_timeout(peer, timeout) {
                let _ = stream.write_all(&len);
                let _ = stream.write_all(&bytes);
                let _ = stream.flush();
            }
        }
    }

    fn drain_inbound(&self) -> Vec<NetworkMessage> {
        let mut queue = self.inbox.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        queue.drain(..).collect()
    }

    /// The addresses given at the start are final.
    fn set_peers(&self, _trusted: &[[u8; 32]], _addresses: &[SocketAddr]) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bell_wakes_at_once_and_is_not_missed() {
        let (bell, long) = (Bell::default(), std::time::Duration::from_secs(20));
        let start = std::time::Instant::now();
        bell.ring();
        bell.wait(long);
        let far = bell.clone();
        let ringing = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(30));
            far.ring();
        });
        bell.wait(long);
        ringing.join().unwrap();
        assert!(start.elapsed() < std::time::Duration::from_secs(10), "rung before and while it waits");
        bell.wait(std::time::Duration::from_millis(5));
    }

    #[test]
    fn broadcast_reaches_peers_not_self() {
        let net = LocalNetwork::new();
        let a = net.connect();
        let b = net.connect();
        let c = net.connect();
        assert_eq!(net.peer_count(), 3);

        a.broadcast(NetworkMessage::Transaction(vec![1, 2, 3]));

        // A does not receive its own broadcast; B and C do.
        assert!(a.drain_inbound().is_empty());
        assert_eq!(b.drain_inbound(), vec![NetworkMessage::Transaction(vec![1, 2, 3])]);
        assert_eq!(c.drain_inbound(), vec![NetworkMessage::Transaction(vec![1, 2, 3])]);
    }

    #[test]
    fn drain_is_idempotent() {
        let net = LocalNetwork::new();
        let a = net.connect();
        let b = net.connect();
        a.broadcast(NetworkMessage::Block(vec![9]));
        assert_eq!(b.drain_inbound().len(), 1);
        assert!(b.drain_inbound().is_empty()); // already drained
    }

    #[test]
    fn tcp_transport_delivers_across_real_sockets() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
        // Bind B first so we know its address, then bind A pointed at B.
        let b = TcpTransport::bind(SocketAddr::new(lo, 0), vec![]).unwrap();
        let b_addr = b.local_addr();
        let a = TcpTransport::bind(SocketAddr::new(lo, 0), vec![b_addr]).unwrap();

        a.broadcast(NetworkMessage::Transaction(vec![1, 2, 3]));
        // Give B's accept loop a moment to receive over the loopback socket.
        std::thread::sleep(std::time::Duration::from_millis(300));

        assert_eq!(
            b.drain_inbound(),
            vec![NetworkMessage::Transaction(vec![1, 2, 3])],
            "message crossed a real TCP socket"
        );
        // Nothing looped back to the sender.
        assert!(a.drain_inbound().is_empty());
    }

    #[test]
    fn a_stalled_sender_does_not_delay_others() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let b = TcpTransport::bind(SocketAddr::new(lo, 0), vec![]).unwrap();
        let _stalled = std::net::TcpStream::connect(b.local_addr()).unwrap();
        let a = TcpTransport::bind(SocketAddr::new(lo, 0), vec![b.local_addr()]).unwrap();
        a.broadcast(NetworkMessage::Transaction(vec![7]));
        std::thread::sleep(std::time::Duration::from_millis(500));
        assert_eq!(b.drain_inbound(), vec![NetworkMessage::Transaction(vec![7])]);
    }

    #[test]
    fn senders_outside_the_peer_list_are_refused() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let elsewhere = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 9);
        let b = TcpTransport::bind(SocketAddr::new(lo, 0), vec![elsewhere]).unwrap();
        let a = TcpTransport::bind(SocketAddr::new(lo, 0), vec![b.local_addr()]).unwrap();
        a.broadcast(NetworkMessage::Transaction(vec![7]));
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(b.drain_inbound().is_empty());
    }
}
