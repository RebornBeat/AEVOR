//! What must happen inside the TEE besides running programs: keeping the lane key, and never
//! signing two different things for the same step (`29` §1.6, §1.7).
//!
//! The key is made when the program starts and exists only in its memory. It is never stored and
//! never handed out. So a second copy of the program, or the same after a restart, has another
//! key, and the network takes lanes of one key per validator only. What this key has signed is
//! remembered here as well: one lane for each position, one approved lane for each producer
//! and position, one checkpoint for each number.
//!
//! On AMD SEV-SNP and AWS Nitro the whole node runs inside, and with it this. On Intel SGX, ARM
//! TrustZone and RISC-V Keystone this is the part that goes inside; that split is not built.
//! The software TEE does the same in ordinary memory, where its operator can reach it.

use std::collections::BTreeMap;

use aevor_crypto::signatures::Ed25519KeyPair;

use crate::{TeeError, TeeResult};

type Hash = [u8; 32];

/// Positions behind the newest for which approvals are still remembered.
const REMEMBERED: u64 = 1_000;

/// The lane key and what it has signed.
pub struct Enclave {
    key: Ed25519KeyPair,
    /// The newest lane signed: its position and what it says.
    lane: Option<(u64, Hash)>,
    /// The lanes approved, by producer and position.
    approved: BTreeMap<(Hash, u64), Hash>,
    /// The newest checkpoint proven.
    checkpoint: Option<(u64, Hash)>,
    clock: Clock,
}

/// A timer that runs on by itself. It is told the chain's time and from then on measures what
/// passes; no outside clock sets it. Milliseconds since the chain began.
#[derive(Clone, Copy, Debug)]
struct Clock {
    time: u64,
    /// When that was; `None` in tests that let it stand.
    at: Option<std::time::Instant>,
}

impl Clock {
    fn read(&self) -> u64 {
        let passed = self.at.map_or(0, |at| u64::try_from(at.elapsed().as_millis()).unwrap_or(u64::MAX));
        self.time.saturating_add(passed)
    }
}

impl std::fmt::Debug for Enclave {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Enclave").field("lane", &self.lane).finish_non_exhaustive()
    }
}

fn refused(reason: &str) -> TeeError {
    TeeError::AttestationFailed { reason: reason.to_string() }
}

/// What is signed for each purpose, so that a signature for one is worth nothing for another.
fn message(purpose: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut out = purpose.to_vec();
    for part in parts {
        out.extend_from_slice(&(part.len() as u64).to_le_bytes());
        out.extend_from_slice(part);
    }
    out
}

fn lane_message(position: u64, lane: &Hash) -> Vec<u8> {
    message(b"aevor-enclave-lane", &[&position.to_le_bytes(), lane])
}

fn verdict_message(producer: &Hash, position: u64, lane: &Hash, accepted: bool) -> Vec<u8> {
    message(b"aevor-enclave-verdict", &[producer, &position.to_le_bytes(), lane, &[u8::from(accepted)]])
}

fn checkpoint_message(number: u64, checkpoint: &Hash) -> Vec<u8> {
    message(b"aevor-enclave-checkpoint", &[&number.to_le_bytes(), checkpoint])
}

fn time_message(number: u64, checkpoint: &Hash, time: u64) -> Vec<u8> {
    message(b"aevor-enclave-time", &[&number.to_le_bytes(), checkpoint, &time.to_le_bytes()])
}

fn verify(key: &Hash, message: &[u8], signature: &[u8]) -> bool {
    signature.try_into().is_ok_and(|signature| Ed25519KeyPair::verify_raw(key, message, signature))
}

impl Enclave {
    /// Start with a new key.
    ///
    /// # Errors
    /// The system gives no randomness.
    pub fn start() -> TeeResult<Self> {
        let mut seed = [0; 32];
        getrandom::getrandom(&mut seed).map_err(|e| refused(&format!("no randomness: {e}")))?;
        let key = Ed25519KeyPair::from_seed(seed);
        Ok(Self { key, lane: None, approved: BTreeMap::new(), checkpoint: None, clock: Clock { time: 0, at: Some(std::time::Instant::now()) } })
    }

    /// As if it were broken: it no longer knows what it signed. Exists in tests only, so that
    /// they can play a cheat; the program does not contain it.
    #[cfg(any(test, feature = "broken-enclave"))]
    pub fn forget_for_test(&mut self) {
        (self.lane, self.checkpoint) = (None, None);
        self.approved.clear();
    }

    /// Let the clock stand at `time`, for tests that count checkpoints instead of waiting.
    #[cfg(any(test, feature = "broken-enclave"))]
    pub fn stand_still_at(&mut self, time: u64) {
        self.clock = Clock { time, at: None };
    }

    /// The chain has reached `time`. A clock that is behind, as after a start, goes on from
    /// there; one that is ahead is not turned back.
    pub fn learn_time(&mut self, time: u64) {
        if self.clock.at.is_some() && self.clock.read() < time {
            self.clock = Clock { time, at: Some(std::time::Instant::now()) };
        }
    }

    /// Say with the confirmation of a checkpoint what this enclave's clock shows.
    #[must_use]
    pub fn sign_time(&self, number: u64, checkpoint: &Hash) -> (u64, Vec<u8>) {
        let time = self.clock.read();
        (time, self.sign(&time_message(number, checkpoint, time)))
    }

    /// The public part of the lane key.
    #[must_use]
    pub fn lane_key(&self) -> Hash {
        self.key.public_key_bytes()
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.key.sign(message).0 .0.to_vec()
    }

    /// Sign what the lane at `position` says. The same again gives the same signature.
    ///
    /// # Errors
    /// Something else was signed for this position, or a later one.
    pub fn sign_lane(&mut self, position: u64, lane: &Hash) -> TeeResult<Vec<u8>> {
        match self.lane {
            Some((newest, signed)) if position < newest || position == newest && signed != *lane => {
                return Err(refused("another lane was signed for this position"));
            }
            _ => self.lane = Some((position, *lane)),
        }
        Ok(self.sign(&lane_message(position, lane)))
    }

    /// The newest position for which it has signed a lane.
    #[must_use]
    pub fn newest_lane(&self) -> Option<u64> {
        self.lane.map(|(position, _)| position)
    }

    /// Say whether the evidence of a lane holds. Only one lane of a producer is approved for
    /// each position; a second is refused, whatever its evidence.
    #[must_use]
    pub fn judge_lane(&mut self, producer: &Hash, position: u64, lane: &Hash, holds: bool) -> (bool, Vec<u8>) {
        let accepted = holds && *self.approved.entry((*producer, position)).or_insert(*lane) == *lane;
        let from = (*producer, 0);
        let old = (*producer, position.saturating_sub(REMEMBERED));
        let gone: Vec<_> = self.approved.range(from..old).map(|(at, _)| *at).collect();
        for at in gone {
            self.approved.remove(&at);
        }
        (accepted, self.sign(&verdict_message(producer, position, lane, accepted)))
    }

    /// Prove the checkpoint with this number.
    ///
    /// # Errors
    /// Another was proven for this number, or a later one.
    pub fn sign_checkpoint(&mut self, number: u64, checkpoint: &Hash) -> TeeResult<Vec<u8>> {
        match self.checkpoint {
            Some((newest, signed)) if number < newest || number == newest && signed != *checkpoint => {
                return Err(refused("another checkpoint was proven for this number"));
            }
            _ => self.checkpoint = Some((number, *checkpoint)),
        }
        Ok(self.sign(&checkpoint_message(number, checkpoint)))
    }

    /// Whether the enclave with this key signed this lane.
    #[must_use]
    pub fn lane_is_signed(key: &Hash, position: u64, lane: &Hash, signature: &[u8]) -> bool {
        verify(key, &lane_message(position, lane), signature)
    }

    /// Whether the enclave with this key gave this verdict.
    #[must_use]
    pub fn verdict_is_signed(key: &Hash, producer: &Hash, position: u64, lane: &Hash, accepted: bool, signature: &[u8]) -> bool {
        verify(key, &verdict_message(producer, position, lane, accepted), signature)
    }

    /// Whether the enclave with this key proved this checkpoint.
    #[must_use]
    pub fn checkpoint_is_signed(key: &Hash, number: u64, checkpoint: &Hash, signature: &[u8]) -> bool {
        verify(key, &checkpoint_message(number, checkpoint), signature)
    }

    /// Whether the enclave with this key said that its clock showed this.
    #[must_use]
    pub fn time_is_signed(key: &Hash, number: u64, checkpoint: &Hash, time: u64, signature: &[u8]) -> bool {
        verify(key, &time_message(number, checkpoint, time), signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_position_is_signed_once() {
        let mut enclave = Enclave::start().unwrap();
        let key = enclave.lane_key();
        let first = enclave.sign_lane(1, &[1; 32]).unwrap();
        assert!(Enclave::lane_is_signed(&key, 1, &[1; 32], &first));
        assert_eq!(enclave.sign_lane(1, &[1; 32]).unwrap(), first, "the same again is no second lane");
        assert!(enclave.sign_lane(1, &[2; 32]).is_err());
        enclave.sign_lane(2, &[2; 32]).unwrap();
        assert!(enclave.sign_lane(1, &[1; 32]).is_err(), "it does not go back");
        // Not for another position, lane or purpose.
        assert!(!Enclave::lane_is_signed(&key, 2, &[1; 32], &first));
        assert!(!Enclave::lane_is_signed(&key, 1, &[2; 32], &first));
        assert!(!Enclave::checkpoint_is_signed(&key, 1, &[1; 32], &first));
        // A second copy of the program has another key.
        assert_ne!(Enclave::start().unwrap().lane_key(), key);
    }

    #[test]
    fn its_clock_runs_by_itself_and_never_back() {
        let mut enclave = Enclave::start().unwrap();
        enclave.learn_time(5_000_000);
        let (first, signature) = enclave.sign_time(3, &[1; 32]);
        assert!((5_000_000..5_010_000).contains(&first));
        assert!(Enclave::time_is_signed(&enclave.lane_key(), 3, &[1; 32], first, &signature));
        assert!(!Enclave::time_is_signed(&enclave.lane_key(), 3, &[1; 32], first + 1, &signature));
        assert!(!Enclave::time_is_signed(&enclave.lane_key(), 4, &[1; 32], first, &signature));
        std::thread::sleep(std::time::Duration::from_millis(30));
        enclave.learn_time(1_000);
        let (second, _) = enclave.sign_time(4, &[2; 32]);
        assert!(second >= first + 30, "it measures by itself and is not turned back");
    }

    #[test]
    fn only_one_lane_of_a_producer_is_approved_for_each_position() {
        let mut enclave = Enclave::start().unwrap();
        let (key, producer) = (enclave.lane_key(), [7; 32]);
        let (yes, signature) = enclave.judge_lane(&producer, 5, &[1; 32], true);
        assert!(yes && Enclave::verdict_is_signed(&key, &producer, 5, &[1; 32], true, &signature));
        assert!(!Enclave::verdict_is_signed(&key, &producer, 5, &[1; 32], false, &signature));
        assert!(!enclave.judge_lane(&producer, 5, &[2; 32], true).0, "a rival");
        assert!(enclave.judge_lane(&producer, 5, &[1; 32], true).0, "the same again");
        assert!(enclave.judge_lane(&[8; 32], 5, &[2; 32], true).0, "another producer");
        // Refusing one does not use up the position.
        assert!(!enclave.judge_lane(&producer, 6, &[3; 32], false).0);
        assert!(enclave.judge_lane(&producer, 6, &[4; 32], true).0);
        // It does not grow for ever.
        for position in 7..3 * REMEMBERED {
            let _ = enclave.judge_lane(&producer, position, &[1; 32], true);
        }
        assert!(enclave.approved.len() < 2 * usize::try_from(REMEMBERED).unwrap());
    }

    #[test]
    fn one_checkpoint_is_proven_for_each_number() {
        let mut enclave = Enclave::start().unwrap();
        let signature = enclave.sign_checkpoint(3, &[1; 32]).unwrap();
        assert!(Enclave::checkpoint_is_signed(&enclave.lane_key(), 3, &[1; 32], &signature));
        assert!(enclave.sign_checkpoint(3, &[2; 32]).is_err());
        assert!(enclave.sign_checkpoint(2, &[1; 32]).is_err());
    }
}
