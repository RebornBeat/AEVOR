//! Network-level security: DDoS, Sybil, Eclipse protection.

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NetworkSecurityStatus { pub ddos_active: bool, pub sybil_score: u32, pub eclipse_risk: u8 }

pub struct DdosProtection { rate_limit_rps: u32 }
impl DdosProtection {
    pub fn new(rate_limit_rps: u32) -> Self { Self { rate_limit_rps } }
    pub fn is_rate_limited(&self, rps: u32) -> bool { rps > self.rate_limit_rps }
}

pub struct SybilResistance { min_stake: aevor_core::primitives::Amount }
impl SybilResistance {
    pub fn new(min_stake: aevor_core::primitives::Amount) -> Self { Self { min_stake } }
    pub fn passes(&self, stake: aevor_core::primitives::Amount) -> bool { stake >= self.min_stake }
}

/// Eclipse attack prevention — genuine peer diversity, not a raw count
/// (`G-23`, §17.201, found and fixed while investigating geographic
/// routing).
///
/// **The bug this replaces:** the previous `is_protected(peer_count:
/// usize) -> bool` only checked how many peers a validator had, despite
/// this type's own name promising diversity-based protection. A
/// validator with `min_diverse_peers` peers that were all the *same*
/// attacker's Sybil nodes would have passed that check — a raw count
/// verifies nothing about whether those peers are actually independent
/// of one another.
///
/// **The fix:** `is_protected` now takes the peer set's actual diversity
/// keys (whatever a caller uses to group peers — subnet, ASN, or any
/// other independence signal) and counts *distinct* groups, not raw
/// membership. This is the same principle
/// `aevor_network::routing::DiverseLowLatencySelector` already applies
/// to peer *selection* — this type is the corresponding check on an
/// already-assembled peer set.
pub struct EclipseAttackPrevention { min_diverse_peers: usize }
impl EclipseAttackPrevention {
    pub fn new(min_diverse_peers: usize) -> Self { Self { min_diverse_peers } }

    /// `true` if `peer_diversity_keys` spans at least `min_diverse_peers`
    /// distinct groups. Duplicate keys (multiple peers in the same group)
    /// count once, by design — that's the entire point: a validator
    /// eclipsed by many peers from one group is not protected merely
    /// because it has many connections.
    pub fn is_protected(&self, peer_diversity_keys: &[aevor_core::primitives::Hash256]) -> bool {
        let distinct: std::collections::HashSet<[u8; 32]> = peer_diversity_keys.iter().map(|k| k.0).collect();
        distinct.len() >= self.min_diverse_peers
    }
}

pub struct NetworkSecurityMonitor {
    ddos: DdosProtection,
    sybil: SybilResistance,
    eclipse: EclipseAttackPrevention,
}
impl NetworkSecurityMonitor {
    pub fn new(rate_limit_rps: u32, min_stake: aevor_core::primitives::Amount, min_peers: usize) -> Self {
        Self {
            ddos: DdosProtection::new(rate_limit_rps),
            sybil: SybilResistance::new(min_stake),
            eclipse: EclipseAttackPrevention::new(min_peers),
        }
    }

    /// The `DDoS` protection component (rate limiting).
    pub fn ddos(&self) -> &DdosProtection { &self.ddos }

    /// The Sybil resistance component (minimum stake enforcement).
    ///
    /// Validators without sufficient stake are considered potential Sybil identities.
    pub fn sybil(&self) -> &SybilResistance { &self.sybil }

    /// The Eclipse attack prevention component (peer diversity).
    pub fn eclipse(&self) -> &EclipseAttackPrevention { &self.eclipse }

    /// Check whether a peer with `stake` passes Sybil resistance.
    pub fn passes_sybil_check(&self, stake: aevor_core::primitives::Amount) -> bool {
        self.sybil.passes(stake)
    }

    /// `peer_diversity_keys` — see [`EclipseAttackPrevention::is_protected`]'s
    /// own doc: this must be actual diversity signals (subnet, ASN, or
    /// similar), not merely `vec![Hash256::ZERO; peer_count]` standing in
    /// for a count — that would silently resurrect the exact bug this
    /// type was fixed to close.
    pub fn status(&self, rps: u32, peer_diversity_keys: &[aevor_core::primitives::Hash256]) -> NetworkSecurityStatus {
        NetworkSecurityStatus {
            ddos_active: self.ddos.is_rate_limited(rps),
            sybil_score: 0,
            eclipse_risk: if self.eclipse.is_protected(peer_diversity_keys) { 0 } else { 100 },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aevor_core::primitives::Amount;

    fn nano(n: u128) -> Amount { Amount::from_nano(n) }

    #[test]
    fn ddos_protection_rate_limited_above_threshold() {
        let prot = DdosProtection::new(100);
        assert!(prot.is_rate_limited(101));
        assert!(!prot.is_rate_limited(100));
        assert!(!prot.is_rate_limited(50));
    }

    #[test]
    fn sybil_resistance_passes_sufficient_stake() {
        let sr = SybilResistance::new(nano(1_000_000));
        assert!(sr.passes(nano(1_000_000)));
        assert!(sr.passes(nano(2_000_000)));
        assert!(!sr.passes(nano(999_999)));
    }

    /// `n` genuinely distinct diversity keys — for tests exercising real
    /// group diversity, not a raw count standing in for it.
    fn diverse_keys(n: u8) -> Vec<aevor_core::primitives::Hash256> {
        (0..n).map(|i| aevor_core::primitives::Hash256([i; 32])).collect()
    }

    #[test]
    fn eclipse_prevention_protected_when_enough_peers() {
        let ep = EclipseAttackPrevention::new(8);
        assert!(ep.is_protected(&diverse_keys(8)));
        assert!(ep.is_protected(&diverse_keys(20)));
        assert!(!ep.is_protected(&diverse_keys(7)));
    }

    #[test]
    fn eclipse_prevention_not_protected_by_many_peers_from_one_group() {
        // §17.201: the exact bug this fix closes -- 20 peers, but all
        // the SAME diversity key, must not count as protected.
        let ep = EclipseAttackPrevention::new(8);
        let same_group = vec![aevor_core::primitives::Hash256([1u8; 32]); 20];
        assert!(!ep.is_protected(&same_group), "20 peers from a single group must never satisfy an 8-distinct-group requirement");
    }

    #[test]
    fn monitor_status_ddos_active_when_over_limit() {
        let mon = NetworkSecurityMonitor::new(100, nano(1_000), 4);
        let status = mon.status(200, &diverse_keys(10));
        assert!(status.ddos_active);
    }

    #[test]
    fn monitor_status_no_ddos_under_limit() {
        let mon = NetworkSecurityMonitor::new(100, nano(1_000), 4);
        let status = mon.status(50, &diverse_keys(10));
        assert!(!status.ddos_active);
    }

    #[test]
    fn monitor_status_eclipse_risk_100_below_min_peers() {
        let mon = NetworkSecurityMonitor::new(100, nano(1_000), 8);
        let status = mon.status(10, &diverse_keys(5)); // only 5 distinct groups, need 8
        assert_eq!(status.eclipse_risk, 100);
    }

    #[test]
    fn monitor_status_eclipse_risk_zero_with_enough_peers() {
        let mon = NetworkSecurityMonitor::new(100, nano(1_000), 4);
        let status = mon.status(10, &diverse_keys(10));
        assert_eq!(status.eclipse_risk, 0);
    }

    #[test]
    fn monitor_passes_sybil_check() {
        let mon = NetworkSecurityMonitor::new(100, nano(5_000), 4);
        assert!(mon.passes_sybil_check(nano(10_000)));
        assert!(!mon.passes_sybil_check(nano(1_000)));
    }
}
