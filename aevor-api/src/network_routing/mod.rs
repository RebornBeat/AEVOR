//! Multi-network routing for API requests (§17.143/q7).
//!
//! Bridges to the already-real, already-tested
//! [`aevor_client::multi_network`] machinery for endpoint validation and
//! tracking (`MultiNetworkClient`), rather than reinventing it here — the
//! same "connect to already-real logic" pattern as `aevor-vm`'s connection
//! to `aevor_storage::ObjectStore` (m79). What this module adds on top,
//! specific to `aevor-api`, is the actual per-network [`RestBridge`]
//! connections REST handlers execute queries/submissions through.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use aevor_client::multi_network::{MultiNetworkClient, NetworkId};
use aevor_client::transport::TcpNodeConnection;

use crate::rest::RestBridge;

/// Routes API requests to the correct backend node, across multiple AEVOR
/// networks simultaneously.
///
/// `network`/`backend` are preserved exactly as before (existing callers and
/// tests are unaffected) — `network` names this instance's *primary*
/// network, `backend` its endpoint string, for display/logging purposes.
/// Real routing capability is additive: call [`Self::connect`] to register
/// further networks (or replace the primary one's connection), then
/// [`Self::bridge_for`] to select the right backend for a given
/// [`NetworkId`].
#[derive(Default, Clone)]
pub struct MultiNetworkApi {
    pub network: String,
    pub backend: String,
    /// Endpoint validation/tracking — real, tested logic, not reimplemented.
    client: MultiNetworkClient,
    /// The actual per-network connections REST handlers query through.
    /// Keyed the same way as `client`, but a separate map since
    /// `MultiNetworkClient` (deliberately, per its own doc comment) only
    /// tracks endpoint strings — constructing a live `RestBridge` from one
    /// is `aevor-api`-specific.
    bridges: HashMap<NetworkId, Arc<RestBridge<TcpNodeConnection>>>,
}

impl MultiNetworkApi {
    /// Create a new multi-network API router.
    ///
    /// # Errors
    /// Currently always succeeds; the `Result` type allows future validation
    /// of the network name and backend endpoint format.
    ///
    /// Unchanged from before: does **not** itself attempt to connect
    /// `backend` (many real deployments use DNS hostnames, e.g.
    /// `https://rpc.aevor.io`, which [`Self::connect`] cannot resolve — see
    /// its own doc). Call [`Self::connect`] explicitly once a real,
    /// IP-address backend is known.
    pub fn new(network: &str, backend: &str) -> crate::ApiResult<Self> {
        Ok(Self {
            network: network.to_string(),
            backend: backend.to_string(),
            client: MultiNetworkClient::new(),
            bridges: HashMap::new(),
        })
    }

    /// Resolve a network name to its [`NetworkId`] — the well-known
    /// constants for `"mainnet"`/`"testnet"`, a direct numeric ID if the
    /// name parses as one (e.g. `"1000"` for an enterprise subnet, matching
    /// [`aevor_client::multi_network::SubnetRouter`]'s `>= 1000` convention),
    /// or a stable, deterministic ID derived from the name otherwise (so an
    /// arbitrary name like `"devnet"` always maps to the same ID, without
    /// colliding with the reserved low IDs 1/2 or the enterprise range).
    #[must_use]
    pub fn id_for_name(name: &str) -> NetworkId {
        match name {
            "mainnet" => NetworkId::MAINNET,
            "testnet" => NetworkId::TESTNET,
            _ => {
                if let Ok(n) = name.parse::<u64>() {
                    return NetworkId(n);
                }
                // Deterministic, collision-avoiding derivation: hash the name,
                // fold into the range above the enterprise-subnet convention
                // (>= 1000) plus a fixed offset so it can never land on 1, 2,
                // or a plain small integer someone chose deliberately.
                let hash = blake3::hash(name.as_bytes());
                let bytes: [u8; 8] = hash.as_bytes()[..8].try_into().unwrap_or([0; 8]);
                NetworkId(1_000_000 + (u64::from_le_bytes(bytes) % 1_000_000))
            }
        }
    }

    /// Register (or replace) a network's real backend connection.
    ///
    /// Validates the endpoint via the same real logic
    /// [`MultiNetworkClient::connect`] uses (non-empty, `http://`/`https://`/
    /// `grpc://` scheme), then parses it into a [`SocketAddr`] and builds a
    /// real [`RestBridge`] over it.
    ///
    /// # Limitation, stated honestly
    /// Only IP-address endpoints (`http://127.0.0.1:8731`) are supported —
    /// `SocketAddr` parsing does not resolve DNS hostnames. A hostname-based
    /// endpoint (`https://rpc.aevor.io`) fails here even though it is a
    /// perfectly valid *display* value for [`Self::new`]'s `backend` field;
    /// resolving real hostnames would need an async DNS lookup, a genuinely
    /// separate piece.
    ///
    /// # Errors
    /// Returns an error if the endpoint is empty, uses an unsupported
    /// scheme, or is not a parseable `host:port` address.
    pub fn connect(&mut self, id: NetworkId, endpoint: &str) -> crate::ApiResult<()> {
        // Order matters: validate the endpoint AND resolve it to a real
        // SocketAddr *before* touching `self.client` — otherwise a failed
        // connect (e.g. an unresolvable hostname) would leave `self.client`
        // saying "connected" with no bridge actually built, an inconsistency
        // caught by `connect_with_a_hostname_endpoint_fails_honestly`.
        self.client
            .connect(id, endpoint)
            .map_err(|e| crate::ApiError::InvalidRequest { reason: e.to_string() })?;
        let addr = match Self::parse_socket_addr(endpoint) {
            Ok(addr) => addr,
            Err(e) => {
                // Roll back: MultiNetworkClient::connect already recorded
                // this as connected, but the bridge can't actually be built.
                self.client.disconnect(id).ok();
                return Err(e);
            }
        };
        self.bridges.insert(id, Arc::new(RestBridge::over_tcp(addr)));
        Ok(())
    }

    fn parse_socket_addr(endpoint: &str) -> crate::ApiResult<SocketAddr> {
        let without_scheme = endpoint
            .strip_prefix("http://")
            .or_else(|| endpoint.strip_prefix("https://"))
            .or_else(|| endpoint.strip_prefix("grpc://"))
            .unwrap_or(endpoint);
        without_scheme.parse::<SocketAddr>().map_err(|e| crate::ApiError::InvalidRequest {
            reason: format!(
                "endpoint '{endpoint}' is not a valid host:port address ({e}) — DNS hostnames are not yet resolvable here, use an IP address"
            ),
        })
    }

    /// Disconnect a previously-registered network.
    ///
    /// # Errors
    /// Returns an error if not currently connected to `id`.
    pub fn disconnect(&mut self, id: NetworkId) -> crate::ApiResult<()> {
        self.client
            .disconnect(id)
            .map_err(|e| crate::ApiError::InvalidRequest { reason: e.to_string() })?;
        self.bridges.remove(&id);
        Ok(())
    }

    /// The connected backend bridge for a network, if one is registered.
    /// What REST handlers call to route a request to the right network.
    #[must_use]
    pub fn bridge_for(&self, id: NetworkId) -> Option<Arc<RestBridge<TcpNodeConnection>>> {
        self.bridges.get(&id).cloned()
    }

    /// Returns `true` if a real connection is registered for `id`.
    #[must_use]
    pub fn is_connected_to(&self, id: NetworkId) -> bool {
        self.client.is_connected_to(id)
    }

    /// Every currently-connected network ID.
    #[must_use]
    pub fn connected_networks(&self) -> Vec<NetworkId> {
        self.bridges.keys().copied().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_stores_network_and_backend() {
        let api = MultiNetworkApi::new("testnet", "http://localhost:8731").unwrap();
        assert_eq!(api.network, "testnet");
        assert_eq!(api.backend, "http://localhost:8731");
    }

    #[test]
    fn new_mainnet() {
        let api = MultiNetworkApi::new("mainnet", "https://rpc.aevor.io").unwrap();
        assert_eq!(api.network, "mainnet");
    }

    #[test]
    fn new_does_not_eagerly_connect() {
        // A hostname backend (not a raw IP) is a perfectly valid display
        // value for `new`, even though `connect` couldn't resolve it — `new`
        // must not fail or silently attempt a connection.
        let api = MultiNetworkApi::new("mainnet", "https://rpc.aevor.io").unwrap();
        assert!(!api.is_connected_to(NetworkId::MAINNET));
        assert!(api.bridge_for(NetworkId::MAINNET).is_none());
    }

    // --- id_for_name ---

    #[test]
    fn id_for_name_resolves_well_known_names() {
        assert_eq!(MultiNetworkApi::id_for_name("mainnet"), NetworkId::MAINNET);
        assert_eq!(MultiNetworkApi::id_for_name("testnet"), NetworkId::TESTNET);
    }

    #[test]
    fn id_for_name_resolves_numeric_names() {
        assert_eq!(MultiNetworkApi::id_for_name("1000"), NetworkId(1000));
    }

    #[test]
    fn id_for_name_is_deterministic_for_arbitrary_names() {
        let a = MultiNetworkApi::id_for_name("devnet");
        let b = MultiNetworkApi::id_for_name("devnet");
        assert_eq!(a, b, "the same name must always resolve to the same id");
    }

    #[test]
    fn id_for_name_never_collides_with_reserved_or_enterprise_ranges() {
        let devnet = MultiNetworkApi::id_for_name("devnet");
        assert_ne!(devnet, NetworkId::MAINNET);
        assert_ne!(devnet, NetworkId::TESTNET);
        assert!(devnet.0 >= 1_000_000, "must not land in the 1..1_000_000 range reserved for explicit/enterprise IDs");
    }

    // --- connect / bridge_for: the real routing capability ---

    #[test]
    fn connect_with_a_real_ip_endpoint_succeeds_and_registers_a_bridge() {
        let mut api = MultiNetworkApi::new("primary", "").unwrap();
        assert!(api.connect(NetworkId::MAINNET, "http://127.0.0.1:8731").is_ok());
        assert!(api.is_connected_to(NetworkId::MAINNET));
        assert!(api.bridge_for(NetworkId::MAINNET).is_some());
    }

    #[test]
    fn connect_with_a_hostname_endpoint_fails_honestly() {
        let mut api = MultiNetworkApi::new("primary", "").unwrap();
        let result = api.connect(NetworkId::MAINNET, "https://rpc.aevor.io");
        assert!(result.is_err(), "a hostname endpoint cannot resolve to a SocketAddr here");
        assert!(!api.is_connected_to(NetworkId::MAINNET));
    }

    #[test]
    fn connect_with_bad_scheme_fails() {
        let mut api = MultiNetworkApi::new("primary", "").unwrap();
        assert!(api.connect(NetworkId::MAINNET, "ftp://127.0.0.1:8731").is_err());
    }

    #[test]
    fn connect_with_empty_endpoint_fails() {
        let mut api = MultiNetworkApi::new("primary", "").unwrap();
        assert!(api.connect(NetworkId::MAINNET, "").is_err());
    }

    #[test]
    fn two_different_networks_get_two_different_bridges() {
        let mut api = MultiNetworkApi::new("primary", "").unwrap();
        api.connect(NetworkId::MAINNET, "http://127.0.0.1:8731").unwrap();
        api.connect(NetworkId::TESTNET, "http://127.0.0.1:8732").unwrap();
        assert!(api.bridge_for(NetworkId::MAINNET).is_some());
        assert!(api.bridge_for(NetworkId::TESTNET).is_some());
        assert_eq!(api.connected_networks().len(), 2);
    }

    #[test]
    fn an_unregistered_network_has_no_bridge() {
        let api = MultiNetworkApi::new("primary", "").unwrap();
        assert!(api.bridge_for(NetworkId(9999)).is_none());
        assert!(!api.is_connected_to(NetworkId(9999)));
    }

    #[test]
    fn disconnect_removes_both_the_client_record_and_the_bridge() {
        let mut api = MultiNetworkApi::new("primary", "").unwrap();
        api.connect(NetworkId::MAINNET, "http://127.0.0.1:8731").unwrap();
        assert!(api.disconnect(NetworkId::MAINNET).is_ok());
        assert!(!api.is_connected_to(NetworkId::MAINNET));
        assert!(api.bridge_for(NetworkId::MAINNET).is_none());
    }

    #[test]
    fn disconnect_when_not_connected_fails() {
        let mut api = MultiNetworkApi::new("primary", "").unwrap();
        assert!(api.disconnect(NetworkId::MAINNET).is_err());
    }

    #[test]
    fn reconnecting_the_same_network_replaces_its_bridge() {
        let mut api = MultiNetworkApi::new("primary", "").unwrap();
        api.connect(NetworkId::MAINNET, "http://127.0.0.1:8731").unwrap();
        api.connect(NetworkId::MAINNET, "http://127.0.0.1:9999").unwrap();
        assert_eq!(api.connected_networks().len(), 1, "reconnecting must replace, not duplicate");
    }
}
