//! Quorum calculation for governance votes.

use serde::{Deserialize, Serialize};
use aevor_core::primitives::ValidatorWeight;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QuorumRequirement { pub min_participation_pct: u8, pub approval_threshold_pct: u8 }
impl Default for QuorumRequirement {
    /// 80% of the stake on the list, for now (`docs/review/29` §1.8d, D37). It is counted of the whole list,
    /// so nobody decides because others stay away.
    fn default() -> Self { Self { min_participation_pct: 80, approval_threshold_pct: 80 } }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QuorumCheck { pub participated_weight: ValidatorWeight, pub total_weight: ValidatorWeight }
impl QuorumCheck {
    #[allow(clippy::cast_possible_truncation)] // result is always 0–100 so truncation to u8 is safe
    pub fn participation_pct(&self) -> u8 {
        if self.total_weight.as_u64() == 0 { 0 }
        else { (self.participated_weight.as_u64() * 100 / self.total_weight.as_u64()) as u8 }
    }
    pub fn meets_quorum(&self, req: &QuorumRequirement) -> bool {
        self.participation_pct() >= req.min_participation_pct
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QuorumProof { pub check: QuorumCheck, pub proof: Vec<u8> }
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ParticipationRate { pub rate_pct: u8 }
pub struct StakeWeightedQuorum;

#[cfg(test)]
mod tests {
    use super::*;
    use aevor_core::primitives::ValidatorWeight;

    fn check(participated: u64, total: u64) -> QuorumCheck {
        QuorumCheck { participated_weight: ValidatorWeight::from_u64(participated), total_weight: ValidatorWeight::from_u64(total) }
    }

    #[test]
    fn quorum_check_participation_pct() {
        assert_eq!(check(33, 100).participation_pct(), 33);
        assert_eq!(check(50, 100).participation_pct(), 50);
        assert_eq!(check(0, 100).participation_pct(), 0);
    }

    #[test]
    fn quorum_check_zero_total_returns_zero() {
        assert_eq!(check(0, 0).participation_pct(), 0);
    }

    #[test]
    fn four_fifths_of_the_list_are_needed_and_not_less() {
        let req = QuorumRequirement::default();
        assert!(check(80, 100).meets_quorum(&req));
        assert!(!check(79, 100).meets_quorum(&req));
        assert_eq!(req.approval_threshold_pct, 80);
    }
}
