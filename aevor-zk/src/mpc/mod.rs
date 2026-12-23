//! Multi-party computation: adding up private numbers without anyone seeing
//! them.
//!
//! Each party splits its number into shares (Shamir's scheme over the Ristretto
//! scalar field), one per party. Every party adds the shares it was given and
//! publishes only that sum. Any `threshold` of these sums reveal the total, and
//! fewer reveal nothing. This suits private ballots and joint statistics.
//!
//! It protects against parties that are curious. A party that hands out wrong
//! shares can falsify the total without being noticed, though it learns nothing.

use curve25519_dalek::scalar::Scalar;
use serde::{Deserialize, Serialize};

use crate::{ZkError, ZkResult};

/// One party's share of a hidden number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Share {
    /// Which party holds it, counted from 1.
    pub party: u32,
    value: [u8; 32],
}

fn failed(reason: &str) -> ZkError {
    ZkError::MpcFailed { reason: reason.to_string() }
}

fn random_scalar() -> ZkResult<Scalar> {
    let mut wide = [0u8; 64];
    getrandom::getrandom(&mut wide).map_err(|e| failed(&e.to_string()))?;
    Ok(Scalar::from_bytes_mod_order_wide(&wide))
}

/// Split `secret` among `parties`, any `threshold` of whom can recover it.
///
/// # Errors
/// `threshold` is 0 or more than `parties`, or there is no randomness.
pub fn split(secret: u64, threshold: u32, parties: u32) -> ZkResult<Vec<Share>> {
    if threshold == 0 || threshold > parties {
        return Err(failed("the threshold must be between 1 and the number of parties"));
    }
    let mut coefficients = vec![Scalar::from(secret)];
    for _ in 1..threshold {
        coefficients.push(random_scalar()?);
    }
    Ok((1..=parties)
        .map(|party| {
            let x = Scalar::from(party);
            let y = coefficients.iter().rev().fold(Scalar::ZERO, |y, c| y * x + c);
            Share { party, value: y.to_bytes() }
        })
        .collect())
}

/// Add the shares one party received from everyone.
///
/// # Errors
/// There are none, or they belong to different parties.
pub fn add_shares(shares: &[Share]) -> ZkResult<Share> {
    let party = shares.first().ok_or_else(|| failed("no shares to add"))?.party;
    if shares.iter().any(|s| s.party != party) {
        return Err(failed("shares of different parties cannot be added"));
    }
    let sum = shares.iter().fold(Scalar::ZERO, |sum, s| sum + Scalar::from_bytes_mod_order(s.value));
    Ok(Share { party, value: sum.to_bytes() })
}

/// Recover the number from the shares of `threshold` different parties.
///
/// # Errors
/// There are too few, one appears twice, or they do not form a 64-bit number.
pub fn combine(shares: &[Share], threshold: u32) -> ZkResult<u64> {
    let mut parties: Vec<u32> = shares.iter().map(|s| s.party).collect();
    parties.sort_unstable();
    parties.dedup();
    let enough = usize::try_from(threshold).is_ok_and(|t| t > 0 && shares.len() >= t);
    if !enough || parties.len() != shares.len() || parties.first() == Some(&0) {
        return Err(failed("not enough shares of different parties"));
    }
    let mut total = Scalar::ZERO;
    for a in shares {
        let (mut above, mut below) = (Scalar::ONE, Scalar::ONE);
        for b in shares.iter().filter(|b| b.party != a.party) {
            above *= Scalar::from(b.party);
            below *= Scalar::from(b.party) - Scalar::from(a.party);
        }
        total += Scalar::from_bytes_mod_order(a.value) * above * below.invert();
    }
    let bytes = total.to_bytes();
    if bytes[8..].iter().any(|b| *b != 0) {
        return Err(failed("the shares do not belong together, or the total is over 64 bits"));
    }
    let mut low = [0u8; 8];
    low.copy_from_slice(&bytes[..8]);
    Ok(u64::from_le_bytes(low))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_total_comes_out_and_nothing_else() {
        let votes = [1u64, 0, 1, 1, 0];
        let dealt: Vec<Vec<Share>> = votes.iter().map(|v| split(*v, 3, 5).unwrap()).collect();
        let sums: Vec<Share> = (0..5).map(|p| add_shares(&dealt.iter().map(|d| d[p]).collect::<Vec<_>>()).unwrap()).collect();
        assert_eq!(combine(&sums[..3], 3).unwrap(), 3);
        assert_eq!(combine(&sums[2..], 3).unwrap(), 3);
        assert_eq!(combine(&sums, 3).unwrap(), 3);
        assert!(combine(&sums[..2], 3).is_err());
        // Two shares taken as if two were enough give no number at all.
        assert!(combine(&sums[..2], 2).is_err());
    }

    #[test]
    fn the_same_number_is_shared_differently_each_time() {
        assert_ne!(split(7, 2, 3).unwrap(), split(7, 2, 3).unwrap());
    }

    #[test]
    fn wrong_uses_are_refused() {
        assert!(split(1, 0, 3).is_err() && split(1, 4, 3).is_err());
        let shares = split(9, 2, 3).unwrap();
        assert!(combine(&[shares[0], shares[0]], 2).is_err());
        assert!(add_shares(&shares).is_err() && add_shares(&[]).is_err());
        let mut spoiled = shares.clone();
        spoiled[0].value[20] ^= 1;
        assert!(combine(&spoiled[..2], 2).is_err());
    }
}
