//! Checking that an answer came out of a TEE running the code one expects.
//!
//! A provider's enclave gives its answer together with evidence made for exactly this
//! question and answer. Whoever asked checks it here, with the same verification that
//! lanes go through: the vendor's signature, the code that ran, what it is bound to and
//! that the platform is one the network accepts. Which code a service may run is for its
//! customer to say; the vendors' keys come from the network's state
//! ([`crate::trust::Trust::accepted`]).

use aevor_crypto::hash::Blake3Hasher;
use aevor_crypto::signatures::Ed25519KeyPair;
use aevor_tee::evidence::AttestationEvidence;
use aevor_tee::registry::{check_policy, CodeRegistry};
use serde::{Deserialize, Serialize};

use crate::lane::signed_message;
use crate::trust::AcceptedCode;
use crate::{ClientError, ClientResult};

/// An answer of a TEE service and what proves it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceAnswer {
    pub answer: Vec<u8>,
    /// The provider's Ed25519 key.
    pub provider: [u8; 32],
    /// Made inside the enclave over [`answer_data`].
    pub evidence: AttestationEvidence,
    /// The provider's signature over the same data. With the software TEE this alone
    /// vouches for the evidence.
    pub signature: Vec<u8>,
}

/// What evidence and signature are bound to: who answers, the question and the answer.
/// A question should hold something never asked before, or an old answer fits it too.
#[must_use]
pub fn answer_data(provider: &[u8; 32], question: &[u8], answer: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    let (first, second) = out.split_at_mut(32);
    for (half, tag) in [(first, b"aevor-service-0"), (second, b"aevor-service-1")] {
        let mut h = Blake3Hasher::new();
        h.update(tag);
        h.update(provider);
        h.update(&(question.len() as u64).to_le_bytes());
        h.update(question);
        h.update(answer);
        half.copy_from_slice(&h.finalize().0 .0);
    }
    out
}

impl ServiceAnswer {
    /// Check that this answers `question`, was signed by `provider`, and was made by one
    /// of `builds` in a TEE this network accepts.
    ///
    /// # Errors
    /// The first thing that does not hold.
    pub fn check(
        &self,
        question: &[u8],
        provider: &[u8; 32],
        builds: &CodeRegistry,
        network: &AcceptedCode,
    ) -> ClientResult<()> {
        let refused = |reason: String| ClientError::VerificationFailed { reason };
        if self.provider != *provider {
            return Err(refused("another provider answered".into()));
        }
        let platform = self.evidence.platform();
        if !network.permits(platform) {
            return Err(refused(format!("this network does not accept {}", platform.name())));
        }
        let data = answer_data(provider, question, &self.answer);
        let message = signed_message(data.to_vec(), Some(&self.evidence));
        let signed = <[u8; 64]>::try_from(self.signature.as_slice())
            .is_ok_and(|signature| Ed25519KeyPair::verify_raw(provider, &message, &signature));
        if !signed {
            return Err(refused("the provider did not sign this answer to this question".into()));
        }
        let mut enclave = self.evidence.verify(&network.roots).map_err(|e| refused(e.to_string()))?;
        if platform == aevor_core::tee::TeePlatform::Simulation {
            // As with lanes: the signature just checked covers the measurement.
            enclave.user_data = data.to_vec();
        }
        // Its age needs no limit: it is bound to the question.
        check_policy(&enclave, builds, &data, 0, u64::MAX).map_err(|e| refused(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aevor_core::tee::TeePlatform;
    use aevor_tee::registry::CodeIdentity;

    #[test]
    fn an_answer_counts_only_from_the_expected_code_to_this_question() {
        let key = Ed25519KeyPair::from_seed([5; 32]);
        let provider = key.public_key_bytes();
        let builds = |code: u8| {
            let mut registry = CodeRegistry::new();
            registry.allow(CodeIdentity::new(TeePlatform::Simulation, vec![vec![code; 32]]));
            registry
        };
        let evidence = AttestationEvidence::Simulation { measurement: vec![7; 32] };
        let message = signed_message(answer_data(&provider, b"2+2, no. 1", b"4").to_vec(), Some(&evidence));
        let signature = key.sign(&message).0 .0.to_vec();
        let good = ServiceAnswer { answer: b"4".to_vec(), provider, evidence, signature };
        let network = AcceptedCode::default();
        good.check(b"2+2, no. 1", &provider, &builds(7), &network).unwrap();

        assert!(good.check(b"2+2, no. 2", &provider, &builds(7), &network).is_err(), "an old answer");
        assert!(good.check(b"2+2, no. 1", &provider, &builds(8), &network).is_err(), "other code");
        assert!(good.check(b"2+2, no. 1", &[1; 32], &builds(7), &network).is_err(), "another provider");
        let hardware_only = AcceptedCode { platforms: vec![TeePlatform::AmdSev], ..AcceptedCode::default() };
        assert!(good.check(b"2+2, no. 1", &provider, &builds(7), &hardware_only).is_err());
        let changes: [fn(&mut ServiceAnswer); 3] = [
            |a| a.answer = b"5".to_vec(),
            |a| a.signature[0] ^= 1,
            |a| a.evidence = AttestationEvidence::Simulation { measurement: vec![8; 32] },
        ];
        for change in changes {
            let mut forged = good.clone();
            change(&mut forged);
            let mut either = builds(7);
            either.allow(CodeIdentity::new(TeePlatform::Simulation, vec![vec![8; 32]]));
            assert!(forged.check(b"2+2, no. 1", &provider, &either, &network).is_err());
        }
    }

    /// The old check took any report for genuine that had a certain shape.
    #[test]
    fn evidence_that_only_looks_like_hardware_is_refused() {
        let key = Ed25519KeyPair::from_seed([5; 32]);
        let provider = key.public_key_bytes();
        let mut builds = CodeRegistry::new();
        for platform in [TeePlatform::AwsNitro, TeePlatform::IntelSgx] {
            builds.allow(CodeIdentity::new(platform, vec![vec![1; 32]]));
        }
        for evidence in [
            AttestationEvidence::Nitro { document: vec![1; 500] },
            AttestationEvidence::Sgx { quote: vec![1; 5_000] },
        ] {
            let message = signed_message(answer_data(&provider, b"q", b"a").to_vec(), Some(&evidence));
            let signature = key.sign(&message).0 .0.to_vec();
            let made_up = ServiceAnswer { answer: b"a".to_vec(), provider, evidence, signature };
            assert!(made_up.check(b"q", &provider, &builds, &AcceptedCode::default()).is_err());
        }
    }
}
