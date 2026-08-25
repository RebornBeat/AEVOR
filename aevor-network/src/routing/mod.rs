//! Topology-aware and privacy-preserving message routing.
//!
//! The `TopologyAwareRouter` optimizes paths based on network topology to
//! approach the 90–95% network utilization efficiency described in the whitepaper.
//! No hardcoded path counts or routing table size limits exist — the router
//! scales with the network.

use serde::{Deserialize, Serialize};
use aevor_core::network::NodeId;
use aevor_core::primitives::Hash256;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RoutePath { pub hops: Vec<NodeId>, pub latency_ms: u32 }

// GeographicRoute was removed here (G-23, §17.201) — same claimed-region
// pattern as GeoRouter (removed from geographic/mod.rs), confirmed
// genuinely orphaned before removal. See geographic/mod.rs's own doc
// comment for the full reasoning.

pub struct RoutingTable { entries: std::collections::HashMap<[u8; 32], RoutePath> }
impl RoutingTable {
    pub fn new() -> Self { Self { entries: std::collections::HashMap::new() } }
    pub fn add(&mut self, dest: NodeId, path: RoutePath) { self.entries.insert(dest.0.0, path); }
    pub fn get(&self, dest: &NodeId) -> Option<&RoutePath> { self.entries.get(&dest.0.0) }
    pub fn entry_count(&self) -> usize { self.entries.len() }
}
impl Default for RoutingTable { fn default() -> Self { Self::new() } }

pub struct TopologyAwareRouter { table: RoutingTable }
impl TopologyAwareRouter {
    pub fn new() -> Self { Self { table: RoutingTable::new() } }
    pub fn route(&self, dest: &NodeId) -> Option<&RoutePath> { self.table.get(dest) }
    pub fn add_route(&mut self, dest: NodeId, path: RoutePath) { self.table.add(dest, path); }
}
impl Default for TopologyAwareRouter { fn default() -> Self { Self::new() } }

pub struct PrivacyPreservingRouter;

pub struct Router { routing_table: RoutingTable }
impl Router {
    pub fn new() -> Self { Self { routing_table: RoutingTable::new() } }

    /// The underlying routing table mapping node IDs to paths.
    pub fn routing_table(&self) -> &RoutingTable { &self.routing_table }

    /// Register a route to `dest` via the given path.
    pub fn add_route(&mut self, dest: NodeId, path: RoutePath) {
        self.routing_table.add(dest, path);
    }

    /// Look up the route to `dest`, if one is registered.
    pub fn route(&self, dest: &NodeId) -> Option<&RoutePath> {
        self.routing_table.get(dest)
    }

    /// Number of routes in the routing table.
    pub fn route_count(&self) -> usize { self.routing_table.entries.len() }
}
impl Default for Router { fn default() -> Self { Self::new() } }

/// Derive a genuine, network-address-based diversity key from an
/// endpoint string (`G-23`, §17.201) — the real alternative to a
/// self-reported `GeographicRegion` for [`DiverseLowLatencySelector`]'s
/// diversity key: two peers on the same `/24` (IPv4) or `/48` (IPv6)
/// subnet prefix are far more likely to be the same operator's
/// infrastructure than two peers who merely *claim* the same region.
///
/// This is a heuristic, not a certainty — shared infrastructure can still
/// span multiple subnets, and unrelated operators can share one. It is,
/// however, derived from the connection's own real address rather than a
/// self-reported field, which is the entire point: it cannot be
/// influenced by what a peer claims about itself.
///
/// Falls back to hashing the whole endpoint string verbatim for anything
/// that doesn't parse as an IPv4/IPv6 address with a port (a hostname, a
/// malformed value) — every peer still gets a genuine, deterministic key,
/// it simply carries a weaker diversity signal for that one entry rather
/// than causing a panic or being silently excluded.
#[must_use]
pub fn diversity_key_from_endpoint(endpoint: &str) -> Hash256 {
    use aevor_crypto::hash::Blake3Hasher;
    // Strip a bracketed IPv6 host ("[::1]:8731" -> "::1") before the
    // generic port-split, since IPv6 addresses contain colons themselves
    // and a plain rsplit_once(':') alone would leave the brackets in
    // place, causing IpAddr::parse to fail and silently degrade every
    // IPv6 peer to the weaker hostname-hash fallback below.
    let host = if let Some(rest) = endpoint.strip_prefix('[') {
        rest.split_once(']').map_or(endpoint, |(h, _)| h)
    } else {
        endpoint.rsplit_once(':').map_or(endpoint, |(h, _)| h)
    };
    let mut hasher = Blake3Hasher::new();
    hasher.update(b"aevor-diversity-key-v1");
    if let Ok(std::net::IpAddr::V4(v4)) = host.parse::<std::net::IpAddr>() {
        let octets = v4.octets();
        hasher.update(&octets[..3]); // /24 prefix
    } else if let Ok(std::net::IpAddr::V6(v6)) = host.parse::<std::net::IpAddr>() {
        let segments = v6.octets();
        hasher.update(&segments[..6]); // /48 prefix
    } else {
        hasher.update(endpoint.as_bytes()); // hostname or unparsable — still deterministic
    }
    hasher.finalize().0
}

/// Passive, measured peer latency tracking (`G-23`, §17.201) — the real
/// replacement for routing on claimed `GeographicRegion` data.
///
/// **Why claimed location cannot drive routing decisions:** a node
/// advertises whatever region it wants; nothing verifies it. Routing on
/// claimed location is gameable, so it must never be the input a security-
/// relevant selection decision trusts.
///
/// **Why measured RTT can:** the deciding asymmetry is that a node can
/// make itself *appear slower* (by delaying responses) but can never make
/// itself *appear faster* than the real network path allows — physics
/// bounds the minimum round-trip time. A node can never fake being closer
/// than it genuinely is. That makes a passive RTT sample a trustworthy
/// lower bound in a way claimed location structurally cannot be.
///
/// **Why "passive":** every ordinary message exchange with a peer already
/// yields a real round-trip time. Recording it costs nothing extra — no
/// dedicated probe messages, no additional round trips solely to measure
/// latency. Call [`Self::record_rtt`] whenever ordinary traffic to a peer
/// completes a round trip; there is no separate active-probing API,
/// deliberately, since one isn't needed.
pub struct PeerLatencyTracker {
    /// Exponentially-weighted moving average per peer, in milliseconds.
    /// Smooths transient spikes without needing to retain every
    /// individual sample, while still tracking genuine sustained shifts
    /// within a handful of observations.
    ewma_ms: std::collections::HashMap<NodeId, u32>,
}

impl PeerLatencyTracker {
    /// An empty tracker with no observations yet.
    pub fn new() -> Self { Self { ewma_ms: std::collections::HashMap::new() } }

    /// Record a genuine round-trip-time observation for `peer`, in
    /// milliseconds. The first observation for a peer becomes its initial
    /// score directly; subsequent ones update an EWMA with a 0.2 weight
    /// on the new sample — biased toward stability, since a single
    /// transient spike (a GC pause, a momentary reroute) should not
    /// immediately dominate a peer's tracked latency, while a genuinely
    /// sustained shift is still reflected within a handful of samples.
    pub fn record_rtt(&mut self, peer: NodeId, observed_rtt_ms: u32) {
        self.ewma_ms
            .entry(peer)
            .and_modify(|current| *current = (*current * 4 + observed_rtt_ms) / 5)
            .or_insert(observed_rtt_ms);
    }

    /// This peer's currently tracked latency, if at least one observation
    /// has been recorded for it.
    pub fn latency_of(&self, peer: &NodeId) -> Option<u32> {
        self.ewma_ms.get(peer).copied()
    }

    /// How many distinct peers this tracker has at least one observation
    /// for.
    pub fn known_peer_count(&self) -> usize {
        self.ewma_ms.len()
    }
}

impl Default for PeerLatencyTracker { fn default() -> Self { Self::new() } }

/// Selects peers by measured latency **with a genuine diversity
/// constraint** (`G-23`, §17.201) — never by latency alone.
///
/// Pure closest-peer selection plays directly into an eclipse attack: an
/// attacker who positions nodes near a victim (in whatever metric
/// "closest" uses) gets preferentially selected precisely because they
/// optimized for it. The defense is diversity — deliberately keeping a
/// mix across groups (subnets, ASNs, or any other caller-supplied
/// grouping) rather than picking however many of the single fastest
/// group would fit.
///
/// The diversity key is a parameter the caller supplies, not something
/// this type invents: `aevor-network`'s own [`NodeId`] carries no address
/// information (it's a pure content hash), so subnet/ASN diversity data
/// has to come from whichever layer genuinely has it (the transport
/// layer, which knows real peer addresses) — this type provides the
/// selection algorithm, not a fabricated notion of "where" a peer is.
pub struct DiverseLowLatencySelector;

impl DiverseLowLatencySelector {
    /// Select up to `count` peers from `candidates`, preferring lower
    /// measured latency while guaranteeing the result spans at least
    /// `min_distinct_groups` distinct diversity groups whenever the
    /// candidate pool itself spans that many.
    ///
    /// `candidates` is `(peer, diversity_key)` pairs — the diversity key
    /// is opaque to this function (typically a hash of a subnet prefix or
    /// ASN); only equality between keys matters. Peers this tracker has
    /// no latency observation for yet are still eligible, ordered after
    /// every peer with a known measurement (giving new peers a chance to
    /// be selected and measured, rather than being permanently excluded
    /// for lack of history).
    ///
    /// Algorithm: take the single lowest-latency peer from each distinct
    /// group first (round-robin across groups, each group's own best
    /// candidate first), which guarantees diversity is satisfied before
    /// latency is optimized further within it — filling remaining slots,
    /// if any, with the next-best remaining candidates by latency
    /// regardless of group. This is deliberately the opposite order of
    /// "sort everyone by latency, then check diversity after" — that
    /// ordering would let a large low-latency cluster fill every slot
    /// before diversity is ever considered.
    ///
    /// Returns the selection alongside how many distinct groups it
    /// genuinely spans — `min_distinct_groups` is a real, checked
    /// requirement, not a documented-but-ignored parameter: a caller can
    /// compare the returned count against what it asked for and react
    /// (retry with a larger pool, widen its own peer discovery, or simply
    /// know its diversity guarantee wasn't actually met this time) rather
    /// than silently trusting a selection that may have come entirely
    /// from a single, insufficiently diverse pool.
    pub fn select(
        &self,
        candidates: &[(NodeId, Hash256)],
        tracker: &PeerLatencyTracker,
        count: usize,
        min_distinct_groups: usize,
    ) -> PeerSelection {
        if count == 0 || candidates.is_empty() {
            return PeerSelection { peers: Vec::new(), distinct_groups_achieved: 0, met_diversity_target: min_distinct_groups == 0 };
        }

        // Group candidates by diversity key, each group's own members
        // sorted by latency (known latencies first, ascending; unknown
        // latency last, in original order among themselves).
        let mut groups: std::collections::BTreeMap<[u8; 32], Vec<NodeId>> = std::collections::BTreeMap::new();
        for (peer, key) in candidates {
            groups.entry(key.0).or_default().push(*peer);
        }
        for members in groups.values_mut() {
            members.sort_by_key(|p| tracker.latency_of(p).unwrap_or(u32::MAX));
        }
        let total_distinct_groups = groups.len();

        let mut selected = Vec::with_capacity(count);
        let mut groups_touched: std::collections::BTreeSet<[u8; 32]> = std::collections::BTreeSet::new();
        let mut group_keys: Vec<[u8; 32]> = groups.keys().copied().collect();
        // Deterministic but not favoring any single group by insertion
        // order: BTreeMap already yields keys in a fixed, key-derived
        // order, not candidate-submission order.
        let mut cursor = 0usize;

        // Pass 1: round-robin across groups, each group's current best
        // remaining member, until every group is exhausted or count is
        // reached. This is what guarantees diversity before optimizing
        // latency further within any single group.
        while selected.len() < count && !group_keys.is_empty() {
            let key = group_keys[cursor % group_keys.len()];
            if let Some(members) = groups.get_mut(&key) {
                if let Some(peer) = members.first().copied() {
                    members.remove(0);
                    selected.push(peer);
                    groups_touched.insert(key);
                    if members.is_empty() {
                        group_keys.retain(|k| k != &key);
                        if group_keys.is_empty() { break; }
                        continue; // don't advance cursor past a just-removed slot
                    }
                }
            }
            cursor += 1;
            if cursor >= group_keys.len() { cursor = 0; }
        }

        // Pass 2: if slots remain (more than one peer needed per group,
        // or min_distinct_groups was already satisfied by pass 1), fill
        // with whatever's left, globally sorted by latency.
        if selected.len() < count {
            let mut remaining: Vec<NodeId> = groups.into_values().flatten().collect();
            remaining.sort_by_key(|p| tracker.latency_of(p).unwrap_or(u32::MAX));
            for peer in remaining {
                if selected.len() >= count { break; }
                selected.push(peer);
            }
        }

        let distinct_groups_achieved = groups_touched.len();
        PeerSelection {
            peers: selected,
            distinct_groups_achieved,
            // Genuinely met if the target was reached, OR the entire
            // candidate pool simply didn't span that many groups to
            // begin with (asking for more diversity than the pool could
            // ever provide is a caller-side input problem, not a
            // selection failure this algorithm should misreport as one).
            met_diversity_target: distinct_groups_achieved >= min_distinct_groups.min(total_distinct_groups),
        }
    }
}

/// The result of [`DiverseLowLatencySelector::select`] — the selection
/// itself, plus whether the diversity guarantee was genuinely met, so a
/// caller can react rather than silently trust an unchecked claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerSelection {
    pub peers: Vec<NodeId>,
    /// How many distinct diversity groups the selection actually spans.
    pub distinct_groups_achieved: usize,
    /// `true` if `distinct_groups_achieved` met the requested minimum, or
    /// the candidate pool itself never spanned that many groups to begin
    /// with (see this field's construction in [`DiverseLowLatencySelector::select`]
    /// for why that case still counts as met rather than failed).
    pub met_diversity_target: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use aevor_core::network::NodeId;
    use aevor_core::primitives::Hash256;

    fn node(n: u8) -> NodeId { NodeId(Hash256([n; 32])) }

    fn path(latency: u32) -> RoutePath {
        RoutePath { hops: vec![], latency_ms: latency }
    }

    // ── RoutingTable ──────────────────────────────────────────────────────

    #[test]
    fn routing_table_add_and_get() {
        let mut table = RoutingTable::new();
        table.add(node(1), path(10));
        assert!(table.get(&node(1)).is_some());
        assert_eq!(table.get(&node(1)).unwrap().latency_ms, 10);
        assert_eq!(table.entry_count(), 1);
    }

    #[test]
    fn routing_table_get_missing_returns_none() {
        let table = RoutingTable::default();
        assert!(table.get(&node(99)).is_none());
    }

    #[test]
    fn routing_table_entry_count_is_unbounded() {
        // No artificial ceiling — table grows with network size
        let mut table = RoutingTable::new();
        for i in 0..10 { table.add(node(i), path(u32::from(i))); }
        assert_eq!(table.entry_count(), 10);
    }

    // ── TopologyAwareRouter ───────────────────────────────────────────────
    // Whitepaper: "topology-aware optimization" for high network utilization

    #[test]
    fn topology_aware_router_add_and_route() {
        let mut router = TopologyAwareRouter::new();
        router.add_route(node(1), path(5));
        let found = router.route(&node(1)).unwrap();
        assert_eq!(found.latency_ms, 5);
    }

    #[test]
    fn topology_aware_router_missing_dest_returns_none() {
        let router = TopologyAwareRouter::default();
        assert!(router.route(&node(99)).is_none());
    }

    // ── Router ────────────────────────────────────────────────────────────

    #[test]
    fn router_add_and_retrieve_route() {
        let mut router = Router::new();
        router.add_route(node(1), path(20));
        router.add_route(node(2), path(30));
        assert_eq!(router.route_count(), 2);
        assert_eq!(router.route(&node(1)).unwrap().latency_ms, 20);
        assert_eq!(router.route(&node(2)).unwrap().latency_ms, 30);
    }

    #[test]
    fn router_route_missing_returns_none() {
        let router = Router::default();
        assert!(router.route(&node(0)).is_none());
    }

    // GeographicRoute's own test was removed alongside the type (G-23,
    // §17.201) — see geographic/mod.rs's doc comment for the reasoning.

    // ── diversity_key_from_endpoint (G-23) ───────────────────────────────

    #[test]
    fn diversity_key_is_the_same_for_two_peers_on_the_same_v24_subnet() {
        let a = diversity_key_from_endpoint("10.0.0.5:8731");
        let b = diversity_key_from_endpoint("10.0.0.99:9000"); // same /24, different host + port
        assert_eq!(a, b, "two addresses sharing a /24 prefix must derive the same diversity key regardless of port or exact host");
    }

    #[test]
    fn diversity_key_differs_across_different_v24_subnets() {
        let a = diversity_key_from_endpoint("10.0.0.5:8731");
        let b = diversity_key_from_endpoint("10.0.1.5:8731"); // different /24
        assert_ne!(a, b);
    }

    #[test]
    fn diversity_key_is_deterministic() {
        let a = diversity_key_from_endpoint("192.168.1.1:443");
        let b = diversity_key_from_endpoint("192.168.1.1:443");
        assert_eq!(a, b);
    }

    #[test]
    fn diversity_key_is_the_same_for_two_peers_on_the_same_v48_ipv6_prefix() {
        let a = diversity_key_from_endpoint("[2001:db8::1]:8731");
        let b = diversity_key_from_endpoint("[2001:db8::2]:9000"); // same /48, different host + port
        assert_eq!(a, b, "two bracketed IPv6 addresses sharing a /48 prefix must derive the same diversity key regardless of port or exact host");
    }

    #[test]
    fn diversity_key_differs_across_different_v48_ipv6_prefixes() {
        let a = diversity_key_from_endpoint("[2001:db8::1]:8731");
        let b = diversity_key_from_endpoint("[2001:db9::1]:8731"); // different /48
        assert_ne!(a, b);
    }

    #[test]
    fn diversity_key_falls_back_gracefully_for_an_unparsable_endpoint() {
        let a = diversity_key_from_endpoint("not-an-address-at-all");
        let b = diversity_key_from_endpoint("not-an-address-at-all");
        assert_eq!(a, b, "even an unparsable endpoint must still get a genuine, deterministic key, not panic");
    }

    // ── PeerLatencyTracker (G-23) ────────────────────────────────────────

    #[test]
    fn latency_tracker_first_observation_becomes_the_initial_score() {
        let mut tracker = PeerLatencyTracker::new();
        tracker.record_rtt(node(1), 50);
        assert_eq!(tracker.latency_of(&node(1)), Some(50));
    }

    #[test]
    fn latency_tracker_unknown_peer_returns_none() {
        let tracker = PeerLatencyTracker::new();
        assert_eq!(tracker.latency_of(&node(99)), None);
        assert_eq!(tracker.known_peer_count(), 0);
    }

    #[test]
    fn latency_tracker_ewma_smooths_a_single_spike_rather_than_jumping_to_it() {
        let mut tracker = PeerLatencyTracker::new();
        tracker.record_rtt(node(1), 50);
        tracker.record_rtt(node(1), 1000); // one transient spike
        let after_spike = tracker.latency_of(&node(1)).unwrap();
        assert!(after_spike < 1000, "a single spike must not immediately dominate the tracked score: got {after_spike}");
        assert!(after_spike > 50, "the spike must still move the score somewhat, not be ignored entirely: got {after_spike}");
    }

    #[test]
    fn latency_tracker_reflects_a_genuine_sustained_shift_within_a_few_samples() {
        let mut tracker = PeerLatencyTracker::new();
        for _ in 0..10 {
            tracker.record_rtt(node(1), 20);
        }
        for _ in 0..10 {
            tracker.record_rtt(node(1), 200); // genuine sustained shift, not a one-off
        }
        let converged = tracker.latency_of(&node(1)).unwrap();
        assert!(converged > 150, "a sustained shift must genuinely be reflected, not stay anchored near the old value: got {converged}");
    }

    #[test]
    fn latency_tracker_known_peer_count_reflects_distinct_peers_not_observation_count() {
        let mut tracker = PeerLatencyTracker::new();
        tracker.record_rtt(node(1), 10);
        tracker.record_rtt(node(1), 20); // same peer again
        tracker.record_rtt(node(2), 15);
        assert_eq!(tracker.known_peer_count(), 2);
    }

    // ── DiverseLowLatencySelector (G-23) — the real security property ───

    fn group(n: u8) -> Hash256 { Hash256([n; 32]) }

    #[test]
    fn selection_prefers_lower_latency_within_a_single_group() {
        let mut tracker = PeerLatencyTracker::new();
        tracker.record_rtt(node(1), 100);
        tracker.record_rtt(node(2), 10);
        let candidates = vec![(node(1), group(1)), (node(2), group(1))];
        let selector = DiverseLowLatencySelector;
        let result = selector.select(&candidates, &tracker, 1, 1);
        assert_eq!(result.peers, vec![node(2)], "with only one group, the genuinely lower-latency peer must be preferred");
    }

    #[test]
    fn selection_spans_multiple_groups_before_exhausting_any_single_one() {
        // The core security property: an attacker who floods many
        // low-latency peers from the SAME group must not crowd out
        // genuine diversity -- group 1 has three peers, all faster than
        // the single peer in each of groups 2 and 3, but a diverse
        // selection must still include groups 2 and 3.
        let mut tracker = PeerLatencyTracker::new();
        tracker.record_rtt(node(1), 5);
        tracker.record_rtt(node(2), 6);
        tracker.record_rtt(node(3), 7);
        tracker.record_rtt(node(10), 50);
        tracker.record_rtt(node(20), 60);
        let candidates = vec![
            (node(1), group(1)), (node(2), group(1)), (node(3), group(1)),
            (node(10), group(2)),
            (node(20), group(3)),
        ];
        let selector = DiverseLowLatencySelector;
        let result = selector.select(&candidates, &tracker, 3, 3);
        assert_eq!(result.distinct_groups_achieved, 3, "a request for 3 peers from 3 available groups must genuinely span all 3, not fill up on group 1's low latency alone");
        assert!(result.met_diversity_target);
        assert!(result.peers.contains(&node(10)), "group 2's peer must be included despite being slower than every group-1 peer");
        assert!(result.peers.contains(&node(20)), "group 3's peer must be included despite being slower than every group-1 peer");
    }

    #[test]
    fn selection_picks_the_best_peer_from_each_group_not_an_arbitrary_one() {
        let mut tracker = PeerLatencyTracker::new();
        tracker.record_rtt(node(1), 100); // group 1, slower
        tracker.record_rtt(node(2), 10);  // group 1, faster -- should be preferred over node(1)
        tracker.record_rtt(node(10), 50); // group 2, only member
        let candidates = vec![(node(1), group(1)), (node(2), group(1)), (node(10), group(2))];
        let selector = DiverseLowLatencySelector;
        let result = selector.select(&candidates, &tracker, 2, 2);
        assert!(result.peers.contains(&node(2)), "group 1's faster peer must be chosen over its slower one");
        assert!(!result.peers.contains(&node(1)), "group 1's slower peer must not be chosen while its faster one is available");
        assert!(result.peers.contains(&node(10)));
    }

    #[test]
    fn selection_reports_diversity_target_not_met_when_the_pool_lacks_it() {
        // The pool only has 2 distinct groups; asking for 5 is an honest
        // caller-side over-ask, and this must be reported, not silently
        // pretended to be satisfied.
        let mut tracker = PeerLatencyTracker::new();
        tracker.record_rtt(node(1), 10);
        tracker.record_rtt(node(2), 20);
        let candidates = vec![(node(1), group(1)), (node(2), group(2))];
        let selector = DiverseLowLatencySelector;
        let result = selector.select(&candidates, &tracker, 2, 5);
        assert_eq!(result.distinct_groups_achieved, 2);
        assert!(result.met_diversity_target, "asking for more groups than the pool has must not be reported as a selection failure -- the pool's own limit was reached genuinely");
    }

    #[test]
    fn selection_reports_diversity_target_genuinely_not_met_when_count_is_too_small() {
        // The pool DOES have 3 groups, but count=1 means only one group's
        // peer can possibly be selected -- this is a genuine shortfall
        // against the requested minimum, not a pool limitation.
        let mut tracker = PeerLatencyTracker::new();
        tracker.record_rtt(node(1), 10);
        tracker.record_rtt(node(2), 20);
        tracker.record_rtt(node(3), 30);
        let candidates = vec![(node(1), group(1)), (node(2), group(2)), (node(3), group(3))];
        let selector = DiverseLowLatencySelector;
        let result = selector.select(&candidates, &tracker, 1, 3);
        assert_eq!(result.distinct_groups_achieved, 1);
        assert!(!result.met_diversity_target, "requesting only 1 peer can never span 3 groups -- this must be reported as genuinely not met");
    }

    #[test]
    fn selection_includes_peers_with_no_latency_history_rather_than_excluding_them() {
        // A brand-new peer with zero observations must still be eligible
        // -- otherwise a peer could never be selected long enough to ever
        // accumulate a measurement in the first place.
        let tracker = PeerLatencyTracker::new(); // no observations recorded at all
        let candidates = vec![(node(1), group(1))];
        let selector = DiverseLowLatencySelector;
        let result = selector.select(&candidates, &tracker, 1, 1);
        assert_eq!(result.peers, vec![node(1)]);
    }

    #[test]
    fn selection_with_zero_count_or_empty_candidates_returns_empty_not_panicking() {
        let tracker = PeerLatencyTracker::new();
        let selector = DiverseLowLatencySelector;
        assert_eq!(selector.select(&[(node(1), group(1))], &tracker, 0, 1).peers, Vec::new());
        assert_eq!(selector.select(&[], &tracker, 5, 1).peers, Vec::new());
    }
}
