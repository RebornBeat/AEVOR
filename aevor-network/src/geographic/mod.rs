//! Geographic region — display/reporting only, never a routing input.
//!
//! `GeoRouter`, `LatencyMatrix`, `RegionConfig`, and `GeographicDistribution`
//! were removed here (`G-23`, §17.201): a node advertises whatever
//! `GeographicRegion` it wants — nothing verifies it — so routing on
//! claimed location is gameable and must never drive a security-relevant
//! selection decision. Confirmed genuinely orphaned before removal, not
//! merely disliked: zero real callers anywhere in the workspace outside
//! their own tests and the crate's own prelude re-export list.
//!
//! The real replacement lives in `crate::routing`:
//! [`crate::routing::PeerLatencyTracker`] (passive, measured RTT — a
//! trustworthy lower bound, since a node can make itself appear slower
//! but never faster than the real network path allows) and
//! [`crate::routing::DiverseLowLatencySelector`] (latency as one input
//! *with* a genuine diversity constraint, never latency alone — pure
//! closest-peer selection plays directly into eclipse attacks), fed by
//! [`crate::routing::diversity_key_from_endpoint`] (a genuine,
//! network-address-derived subnet key, not a self-reported field).
//!
//! `GeographicRegion` itself is not removed — it remains a legitimate
//! self-reported field for display and regulatory-reporting purposes
//! (e.g. showing where a validator says it operates), which is a
//! fundamentally different use than trusting it for a routing decision.
//! Re-exported here for any caller that only needs that display value.

pub use aevor_core::network::GeographicRegion;
