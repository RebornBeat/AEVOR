//! The rules of a network, in versions (`29` §7).
//!
//! Every change is a transaction of the validators and stands in the state, so a node
//! that joins years later learns of it like everybody else. What happened stays as it
//! was: every moment goes by the version of its time. A change says from which second of the chain's time it
//! applies, at least the time of notice later, and whether earlier commitments keep
//! their version or end; whoever wants one then commits again.

use std::collections::{BTreeMap, BTreeSet};

use aevor_config::deployment::SubnetDeploymentConfig;
use aevor_config::economics::FeeConfig;
use aevor_core::primitives::{Address, Hash256, PublicKey};
use aevor_core::tee::TeePlatform;
use aevor_tee::evidence::TeeTrustRoots;
use aevor_tee::registry::{CodeIdentity, CodeRegistry};
use serde::{Deserialize, Serialize};

use crate::trust::AcceptedCode;

/// The name of the setting that holds the [`RuleBook`].
pub const RULES: &str = "rules";

/// Fees and members of a subnet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubnetRules {
    pub fee: FeeConfig,
    /// Whether only validators and members may send transactions.
    pub permissioned: bool,
    /// Sorted.
    pub members: Vec<Address>,
    /// For how many seconds an account may commit to these rules; 0: not at all.
    pub commit_for: u64,
}

fn hex32(text: &str) -> Option<[u8; 32]> {
    hex::decode(text.trim().trim_start_matches("0x")).ok()?.try_into().ok()
}

impl SubnetRules {
    /// The rules a `[subnet]` section describes.
    ///
    /// # Errors
    /// Something in it is not understood, or cannot be kept.
    pub fn from_config(config: &SubnetDeploymentConfig) -> Result<Self, String> {
        let fee = match (config.fees_enabled, config.fee_policy.as_deref()) {
            (false, None) => FeeConfig::feeless(),
            (false, Some(policy)) => return Err(format!("fee_policy is '{policy}', but fees_enabled is false")),
            (true, None) => FeeConfig::default(),
            (true, Some(policy)) => {
                let price = policy.strip_prefix("flat:").and_then(|price| price.trim().parse().ok()).filter(|p| *p > 0);
                let price = price.ok_or_else(|| format!("fee_policy must be 'flat:<nano per gas>', not '{policy}'"))?;
                FeeConfig { base_fee_nano: price, min_gas_price_nano: price, fee_adjustment_bps: 0, ..FeeConfig::default() }
            }
        };
        if !matches!(config.enforced_privacy_level.as_deref(), None | Some("public" | "Public")) {
            return Err("objects cannot be kept private yet, so no level above public can be demanded".to_string());
        }
        let member = |text: &String| {
            hex32(text).map(Address).ok_or_else(|| format!("not an address among the permitted participants: '{text}'"))
        };
        let members: BTreeSet<Address> = config.permitted_participants.iter().map(member).collect::<Result<_, _>>()?;
        let commit_for = config.commit_for_seconds;
        Ok(Self { fee, permissioned: config.permissioned, members: members.into_iter().collect(), commit_for })
    }

    fn admits(&self, account: &Address) -> bool {
        !self.permissioned || self.members.binary_search(account).is_ok()
    }
}

/// A validator of a network whose operators name them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListedValidator {
    /// Its Ed25519 key.
    pub key: [u8; 32],
    pub platform: TeePlatform,
    /// Where the others reach it, `<IP>:<port>`; empty if their files say so.
    pub endpoint: String,
}

/// Which code each TEE may run, as written in a file: `[tee]` of a node when the network
/// begins, later in a change. The defaults accept the software TEE of the same release
/// and no hardware.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct TeePolicy {
    /// Accepted enclave builds, `"<platform>:<measurement hex>[,<hex>]"`. For
    /// `aws-nitro`: PCR0, PCR1, PCR2 and, to demand that the image was signed with a
    /// certain certificate, PCR8.
    pub accepted_code: Vec<String>,
    /// Lowest accepted enclave security version, `"intel-sgx:<number>"` or
    /// `"amd-sev:<number>"`; the software TEE has one too. Other platforms report none: remove an outdated
    /// build from `accepted_code` instead.
    pub minimum_versions: Vec<String>,
    /// Platforms allowed to produce lanes; empty allows every one.
    pub permitted_platforms: Vec<String>,
    /// SHA-256 of the Intel SGX root certificate, hex.
    pub sgx_root_fingerprint: Option<String>,
    /// AMD's signing certificates (ASK), DER in hex, one per processor line.
    pub amd_certificates: Vec<String>,
    /// RISC-V Keystone device public keys, hex, one per machine.
    pub keystone_device_keys: Vec<String>,
    /// ARM initial attestation keys (SEC1 P-256), hex, one per machine.
    pub trustzone_keys: Vec<String>,
}

impl TeePolicy {
    /// Leave out the software TEE. Every network but testnet does, a subnet of one's own
    /// included.
    ///
    /// # Errors
    /// `simulation` is listed.
    pub fn require_hardware(&mut self, network: &str) -> Result<(), String> {
        if self.permitted_platforms.is_empty() {
            self.permitted_platforms =
                ["intel-sgx", "amd-sev", "arm-trustzone", "risc-v-keystone", "aws-nitro"].map(String::from).to_vec();
        } else if self.permitted_platforms.iter().any(|p| p == "simulation") {
            return Err(format!("{network} does not accept the software TEE; it is for testnet"));
        }
        Ok(())
    }

    /// The settings as the state holds them.
    ///
    /// # Errors
    /// An unknown platform or a value that is not valid hex.
    pub fn accepted(&self) -> Result<AcceptedCode, String> {
        let platform = |name: &str| TeePlatform::by_name(name).ok_or_else(|| format!("unknown platform '{name}'"));
        let bytes = |v: &str| hex::decode(v.trim()).map_err(|_| format!("'{v}' is not hex"));
        let key = |v: &String| hex32(v).ok_or_else(|| format!("'{v}' is not 32 bytes in hex"));
        let mut code = CodeRegistry::new();
        for entry in &self.accepted_code {
            let (name, listed) =
                entry.split_once(':').ok_or_else(|| format!("'{entry}' must be '<platform>:<measurement hex>'"))?;
            let measurements = listed.split(',').map(bytes).collect::<Result<Vec<_>, _>>()?;
            if measurements.iter().any(Vec::is_empty) {
                return Err(format!("'{entry}' has an empty measurement"));
            }
            code.allow(CodeIdentity::new(platform(name)?, measurements));
        }
        for entry in &self.minimum_versions {
            let bad = || format!("'{entry}' must be '<platform>:<number>' for intel-sgx, amd-sev or simulation");
            let (name, version) = entry.split_once(':').ok_or_else(bad)?;
            let version = version.trim().parse().map_err(|_| bad())?;
            match platform(name)? {
                p @ (TeePlatform::IntelSgx | TeePlatform::AmdSev | TeePlatform::Simulation) => code.require_version(p, version),
                _ => return Err(bad()),
            }
        }
        let mut platforms = self.permitted_platforms.iter().map(|p| platform(p)).collect::<Result<Vec<_>, _>>()?;
        platforms.sort_unstable_by_key(TeePlatform::name);
        platforms.dedup();
        let roots = TeeTrustRoots {
            sgx_root_fingerprint: self.sgx_root_fingerprint.as_ref().map(key).transpose()?,
            amd_issuers_der: self.amd_certificates.iter().map(|v| bytes(v)).collect::<Result<_, _>>()?,
            keystone_device_keys: self.keystone_device_keys.iter().map(key).collect::<Result<_, _>>()?,
            trustzone_iaks: self.trustzone_keys.iter().map(|v| bytes(v)).collect::<Result<_, _>>()?,
        };
        Ok(AcceptedCode { code, roots, platforms })
    }
}

/// What becomes of commitments to earlier versions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Earlier {
    /// They hold until the second they name.
    Keep,
    /// They end when the change begins. Whoever wants one commits again.
    End,
}

/// A change of the rules. What is `None` stays as it is; what is there replaces the old.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    /// The first second of the chain's time it applies to.
    pub from_time: u64,
    pub subnet: Option<SubnetRules>,
    /// Builds of the software TEE stay accepted unless it lists others.
    pub tee: Option<AcceptedCode>,
    pub validators: Option<Vec<ListedValidator>>,
    pub earlier: Earlier,
}

/// A change as an operator writes it: TOML.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangeFile {
    from_time: u64,
    earlier_commitments: Option<Earlier>,
    subnet: Option<SubnetDeploymentConfig>,
    tee: Option<TeePolicy>,
    validators: Option<Vec<ValidatorFile>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ValidatorFile {
    key: String,
    platform: String,
    #[serde(default)]
    address: String,
}

impl Change {
    /// Read a change from TOML text.
    ///
    /// # Errors
    /// Something is missing or not understood.
    pub fn from_toml(text: &str) -> Result<Self, String> {
        let file: ChangeFile = toml::from_str(text).map_err(|e| e.to_string())?;
        let subnet = file.subnet.as_ref().map(SubnetRules::from_config).transpose()?;
        if subnet.is_some() && file.earlier_commitments.is_none() {
            return Err("say what becomes of earlier commitments: earlier_commitments = \"keep\" or \"end\"".to_string());
        }
        let validator = |v: ValidatorFile| {
            let key = hex32(v.key.trim_start_matches("ed25519:")).ok_or_else(|| format!("'{}' is not a validator key", v.key))?;
            let platform = TeePlatform::by_name(&v.platform).ok_or_else(|| format!("unknown platform '{}'", v.platform))?;
            if !v.address.is_empty() && v.address.parse::<std::net::SocketAddr>().is_err() {
                return Err(format!("'{}' is not '<IP>:<port>'", v.address));
            }
            Ok(ListedValidator { key, platform, endpoint: v.address })
        };
        let validators = file.validators.map(|list| list.into_iter().map(validator).collect::<Result<Vec<_>, String>>());
        let change = Self {
            from_time: file.from_time,
            subnet,
            tee: file.tee.as_ref().map(TeePolicy::accepted).transpose()?,
            validators: validators.transpose()?,
            earlier: file.earlier_commitments.unwrap_or(Earlier::Keep),
        };
        if change.subnet.is_none() && change.tee.is_none() && change.validators.is_none() {
            return Err("it changes nothing: give [subnet], [tee] or [[validators]]".to_string());
        }
        Ok(change)
    }

    /// What it is approved by.
    #[must_use]
    pub fn id(&self) -> Hash256 {
        let mut hasher = aevor_crypto::hash::Blake3Hasher::new();
        hasher.update(b"aevor-rules-change");
        hasher.update(&bincode::serialize(self).unwrap_or_default());
        hasher.finalize().0
    }
}

/// The payload of a governance transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    /// A validator proposes a change, and approves it.
    Propose(Box<Change>),
    /// A validator approves the change with this id.
    Approve(Hash256),
    /// An account commits to the present version until a second of the chain's time, and keeps its fees and its
    /// membership until then, unless a change ends earlier commitments.
    Commit { version: u64, until: u64 },
    /// A validator that was taken off the list for being absent is back.
    Back,
}

impl Action {
    /// The payload that says this.
    #[must_use]
    pub fn to_payload(&self) -> Vec<u8> {
        bincode::serialize(self).unwrap_or_default()
    }

    /// What a payload says; `None` if it is not exactly one of these.
    #[must_use]
    pub fn from_payload(payload: &[u8]) -> Option<Self> {
        bincode::deserialize::<Self>(payload).ok().filter(|action| action.to_payload() == payload)
    }
}

/// The rules from a second of the chain's time on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Version {
    pub from_time: u64,
    /// The change that brought it; zero for the first.
    pub change: Hash256,
    /// Fees and members; `None` on the public networks.
    pub subnet: Option<SubnetRules>,
}

/// See [`Action::Commit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Commitment {
    pub version: u64,
    /// The last second it holds for.
    pub until: u64,
}

/// A change that waits for approvals.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proposal {
    pub by: Address,
    pub change: Change,
    pub approved_by: BTreeSet<Address>,
}

/// What an account may do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// Everything.
    Member,
    /// It was a member: it may take its property out and start nothing new.
    Former,
    /// Nothing.
    Stranger,
}

/// Who decides, and when a decision can begin.
pub struct Voters<'a> {
    /// The chain's time when the decision falls.
    pub now: u64,
    /// Heights between a decision and its beginning.
    pub notice: u64,
    /// What each validator's approval counts.
    pub voices: &'a BTreeMap<Address, u128>,
    /// What 80% are needed of.
    pub whole: u128,
    /// Whether anyone with stake may be a validator there; then only TEE code is changed
    /// this way.
    pub open: bool,
}

/// Whether `part` is 80% of `whole` or more, without overflowing: what a decision needs for now
/// (`29` §1.8d, D37). It settles which rule holds from now on, and never what is true.
#[must_use]
pub fn at_least_four_fifths(part: u128, whole: u128) -> bool {
    whole > 0 && part >= whole / 5 * 4 + (whole % 5 * 4).div_ceil(5)
}

/// All versions of the rules, and what is under way. The state holds it, so every node has
/// the same and clients can prove it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleBook {
    /// The first stands for the beginning; empty means that nothing ever changed.
    pub versions: Vec<Version>,
    pub proposals: BTreeMap<Hash256, Proposal>,
    /// Approved, and waiting for their time.
    pub decided: BTreeMap<Hash256, Change>,
    /// Commitments to versions before this one have ended. The commitments themselves stand
    /// with the accounts.
    pub ended_before: u64,
    /// Validators who no longer are. Members of earlier versions are found there.
    pub former: BTreeSet<Address>,
}

impl RuleBook {
    /// The book of a subnet that begins with `rules`.
    #[must_use]
    pub fn begin(rules: SubnetRules) -> Self {
        let first = Version { from_time: 0, change: Hash256::ZERO, subnet: Some(rules) };
        Self { versions: vec![first], ..Self::default() }
    }

    /// The value the state holds.
    #[must_use]
    pub fn to_state(&self) -> Vec<u8> {
        bincode::serialize(self).unwrap_or_default()
    }

    /// The number of the present version, from 1.
    #[must_use]
    pub fn number(&self) -> u64 {
        self.versions.len().max(1) as u64
    }

    /// Fees and members now; `None` on the public networks.
    #[must_use]
    pub fn subnet(&self) -> Option<&SubnetRules> {
        self.versions.last()?.subnet.as_ref()
    }

    /// The version that applied at `time`: its number and what it says.
    #[must_use]
    pub fn at(&self, time: u64) -> Option<(u64, &Version)> {
        let number = self.versions.partition_point(|version| version.from_time <= time);
        Some((number as u64, self.versions.get(number.checked_sub(1)?)?))
    }

    /// The rules `commitment` holds for at `time`.
    fn committed(&self, commitment: Option<Commitment>, time: u64) -> Option<&SubnetRules> {
        let commitment = commitment.filter(|c| time <= c.until && c.version >= self.ended_before)?;
        self.versions.get(usize::try_from(commitment.version).ok()?.checked_sub(1)?)?.subnet.as_ref()
    }

    /// What an account with `commitment` pays per gas at `time` where everybody else pays
    /// `now`: never more than under the version it is committed to.
    #[must_use]
    pub fn price(&self, commitment: Option<Commitment>, time: u64, now: u64) -> u64 {
        let price = |fee: &FeeConfig| if fee.enabled { fee.base_fee_nano.max(fee.min_gas_price_nano) } else { 0 };
        let committed = self.committed(commitment, time).map(|rules| price(&rules.fee));
        committed.map_or(now, |agreed| agreed.min(now))
    }

    /// What `account`, with `commitment`, may do at `time`.
    #[must_use]
    pub fn standing(&self, account: &Address, commitment: Option<Commitment>, time: u64) -> Standing {
        let Some(now) = self.subnet() else { return Standing::Member };
        if now.admits(account) || self.committed(commitment, time).is_some_and(|rules| rules.admits(account)) {
            Standing::Member
        } else if self.former.contains(account) || self.versions.iter().filter_map(|v| v.subnet.as_ref()).any(|v| v.admits(account)) {
            Standing::Former
        } else {
            Standing::Stranger
        }
    }

    /// Remember that `account` was a validator, so that it can take its property out.
    pub fn no_longer_votes(&mut self, account: Address) {
        if self.subnet().is_some() {
            self.former.insert(account);
        }
    }

    /// Carry out `action` of `account`. `stops` says why changes must not be made; it gets
    /// all that is decided together with the new one, in the order of their times.
    ///
    /// # Errors
    /// Why not; nothing has changed then.
    pub fn act(
        &mut self,
        account: Address,
        action: Action,
        voters: &Voters<'_>,
        stops: impl Fn(&[&Change]) -> Option<&'static str>,
    ) -> Result<(), &'static str> {
        let id = match action {
            Action::Commit { .. } => return Err("a commitment stands with its account"),
            Action::Back => return Err("only a network keeps a list of who is there"),
            _ if !voters.voices.contains_key(&account) => return Err("only validators propose and approve"),
            Action::Approve(id) => id,
            Action::Propose(change) => {
                let change = *change;
                if voters.open && (change.subnet.is_some() || change.validators.is_some()) {
                    return Err("here only TEE code is changed this way");
                }
                if !voters.open && change.subnet.is_some() && self.subnet().is_none() {
                    return Err("this network is no subnet");
                }
                if change.from_time <= voters.now.saturating_add(voters.notice) {
                    return Err("it begins before the time of notice is over");
                }
                self.fits(&change, &stops)?;
                let id = change.id();
                // One open proposal each; one nobody else has approved makes room.
                let mine = |p: &Proposal| p.by == account;
                if self.proposals.iter().any(|(other, p)| *other != id && mine(p) && p.approved_by.len() > 1) {
                    return Err("an earlier proposal of this validator is still open");
                }
                self.proposals.retain(|other, p| *other == id || !mine(p));
                self.proposals.entry(id).or_insert(Proposal { by: account, change, approved_by: BTreeSet::new() });
                id
            }
        };
        // Others may have been decided since it was proposed.
        self.fits(&self.proposals.get(&id).ok_or("no open proposal has this id")?.change, &stops)?;
        let proposal = self.proposals.get_mut(&id).ok_or("no open proposal has this id")?;
        proposal.approved_by.insert(account);
        let voices = proposal.approved_by.iter().filter_map(|by| voters.voices.get(by));
        let part = voices.fold(0u128, |sum, voice| sum.saturating_add(*voice));
        if at_least_four_fifths(part, voters.whole) {
            if let Some(proposal) = self.proposals.remove(&id) {
                self.decided.insert(id, proposal.change);
            }
        }
        Ok(())
    }

    /// Whether `change` can be made together with what is decided already.
    fn fits(&self, change: &Change, stops: impl Fn(&[&Change]) -> Option<&'static str>) -> Result<(), &'static str> {
        let same_rules = |other: &&Change| {
            other.from_time == change.from_time
                && (other.subnet.is_some() && change.subnet.is_some()
                    || other.tee.is_some() && change.tee.is_some()
                    || other.validators.is_some() && change.validators.is_some())
        };
        if self.decided.values().any(|other| same_rules(&other)) {
            return Err("another change of the same rules begins at that second");
        }
        let mut all: Vec<&Change> = self.decided.values().chain([change]).collect();
        all.sort_by_key(|c| c.from_time);
        stops(&all).map_or(Ok(()), Err)
    }

    /// The commitment `account` can make now; `before` is the one it has.
    ///
    /// # Errors
    /// Why it cannot.
    pub fn commitment(
        &self,
        account: Address,
        before: Option<Commitment>,
        (version, until): (u64, u64),
        time: u64,
    ) -> Result<Commitment, &'static str> {
        let rules = self.subnet().ok_or("only the rules of a subnet can be committed to")?;
        if version != self.number() {
            return Err("only the present version can be committed to");
        }
        if !rules.admits(&account) {
            return Err("only a member can commit");
        }
        if until <= time || until > time.saturating_add(rules.commit_for) {
            return Err("these rules allow no commitment of that length");
        }
        if before.is_some_and(|c| c.version == version && c.until >= until) {
            return Err("it is committed for as long already");
        }
        Ok(Commitment { version, until })
    }

    /// Begin what was decided for `time`; called when the checkpoint before is done. Returns
    /// it, so that validators and TEE code follow. A change that `stops` objects to by now
    /// is dropped: it would leave validators without a platform.
    pub fn turn(&mut self, time: u64, notice: u64, stops: impl Fn(&[&Change]) -> Option<&'static str>) -> Vec<Change> {
        self.proposals.retain(|_, p| p.change.from_time > time.saturating_add(notice));
        let due: Vec<Hash256> = self.decided.iter().filter(|(_, c)| c.from_time <= time).map(|(id, _)| *id).collect();
        let mut begun = Vec::new();
        for id in due {
            let Some(change) = self.decided.remove(&id).filter(|change| stops(&[change]).is_none()) else { continue };
            if self.versions.is_empty() {
                self.versions.push(Version { from_time: 0, change: Hash256::ZERO, subnet: None });
            }
            let subnet = change.subnet.clone().or_else(|| self.subnet().cloned());
            self.versions.push(Version { from_time: time, change: id, subnet });
            if change.earlier == Earlier::End {
                self.ended_before = self.number();
            }
            begun.push(change);
        }
        begun
    }

    /// Validators a decided change names, with the second from which they vote.
    pub fn coming_validators(&self) -> impl Iterator<Item = (u64, &[ListedValidator])> {
        self.decided.values().filter_map(|c| Some((c.from_time, c.validators.as_deref()?)))
    }
}

impl ListedValidator {
    /// Its account.
    #[must_use]
    pub fn account(&self) -> Address {
        PublicKey(self.key).to_address()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(n: u8) -> Address {
        Address([n; 32])
    }

    fn rules(price: u64, members: &[u8]) -> SubnetRules {
        let fee = match price {
            0 => FeeConfig::feeless(),
            _ => FeeConfig { base_fee_nano: price, min_gas_price_nano: price, fee_adjustment_bps: 0, ..FeeConfig::default() },
        };
        SubnetRules { fee, permissioned: true, members: members.iter().map(|n| account(*n)).collect(), commit_for: 1_000 }
    }

    fn change(from_time: u64, subnet: SubnetRules, earlier: Earlier) -> Change {
        Change { from_time, subnet: Some(subnet), tee: None, validators: None, earlier }
    }

    /// Validators 101, 102 and 103 with one voice each and ten heights of notice.
    fn act(book: &mut RuleBook, height: u64, by: u8, action: Action) -> Result<(), &'static str> {
        let voices = [101, 102, 103].map(|n| (account(n), 1)).into();
        book.act(account(by), action, &Voters { now: height, notice: 10, voices: &voices, whole: 3, open: false }, |_| None)
    }

    fn commit(book: &RuleBook, height: u64, by: u8, version: u64, until: u64) -> Result<Commitment, &'static str> {
        book.commitment(account(by), None, (version, until), height)
    }

    fn decide(book: &mut RuleBook, height: u64, change: &Change) {
        act(book, height, 101, Action::Propose(Box::new(change.clone()))).unwrap();
        act(book, height, 102, Action::Approve(change.id())).unwrap();
        // All three, since 80% are needed (`29` §1.8d). Where two were enough it is refused.
        let _ = act(book, height, 103, Action::Approve(change.id()));
        assert!(book.decided.contains_key(&change.id()));
    }

    #[test]
    fn commitments_keep_their_version_or_end_as_the_change_says() {
        for (earlier, committed_price) in [(Earlier::Keep, 0), (Earlier::End, 5)] {
            let mut book = RuleBook::begin(rules(0, &[1, 2, 3]));
            let mine = Some(commit(&book, 5, 1, 1, 200).unwrap());
            // Fees begin, 3 is no longer a member and 4 is.
            decide(&mut book, 20, &change(100, rules(5, &[1, 2, 4]), earlier));
            assert!(book.turn(99, 10, |_| None).is_empty());
            assert_eq!(book.turn(100, 10, |_| None).len(), 1);

            assert_eq!(book.number(), 2);
            assert_eq!((book.at(99).unwrap().0, book.at(100).unwrap().0), (1, 2), "the past keeps its version");
            assert_eq!(book.price(mine, 100, 5), committed_price);
            assert_eq!(book.price(None, 100, 5), 5, "it had not committed");
            assert_eq!(book.price(mine, 201, 5), 5, "its time is over");
            let out = if earlier == Earlier::Keep { Standing::Member } else { Standing::Former };
            assert_eq!((book.standing(&account(3), mine, 150), book.standing(&account(3), mine, 201)), (out, Standing::Former));
            assert_eq!((book.standing(&account(4), None, 100), book.standing(&account(9), None, 100)), (Standing::Member, Standing::Stranger));
            // Whoever wants the new version commits again; the old is gone.
            assert!(commit(&book, 150, 1, 1, 300).is_err());
            commit(&book, 150, 1, 2, 300).unwrap();
            assert!(commit(&book, 150, 3, 2, 300).is_err(), "no member");
            assert!(commit(&book, 150, 2, 2, 1_151).is_err(), "too long");
        }
    }

    #[test]
    fn whoever_could_come_in_can_take_its_property_out() {
        let open = SubnetRules { permissioned: false, ..rules(0, &[]) };
        let mut book = RuleBook::begin(open);
        assert_eq!(book.standing(&account(7), None, 5), Standing::Member);
        decide(&mut book, 1, &change(50, rules(0, &[1]), Earlier::Keep));
        book.turn(50, 10, |_| None);
        assert_eq!(book.standing(&account(7), None, 50), Standing::Former, "it was open to everybody");

        let mut book = RuleBook::begin(rules(0, &[1]));
        assert_eq!(book.standing(&account(101), None, 5), Standing::Stranger);
        book.no_longer_votes(account(101));
        assert_eq!(book.standing(&account(101), None, 5), Standing::Former, "it was a validator");
    }

    #[test]
    fn commitments_end_with_any_change_that_says_so() {
        let mut book = RuleBook::begin(rules(0, &[1]));
        let before = Some(commit(&book, 1, 1, 1, 500).unwrap());
        let tee = Change { subnet: None, tee: Some(AcceptedCode::default()), ..change(50, rules(0, &[]), Earlier::End) };
        decide(&mut book, 1, &tee);
        book.turn(50, 10, |_| None);
        assert_eq!((book.committed(before, 50), book.ended_before), (None, 2));
        assert!(book.committed(Some(commit(&book, 60, 1, 2, 500).unwrap()), 70).is_some(), "a new one holds");
        assert_eq!(book.standing(&account(1), before, 50), Standing::Member, "the members stay");
    }

    #[test]
    fn a_change_is_checked_together_with_those_already_decided() {
        let voices = [101, 102, 103].map(|n| (account(n), 1)).into();
        let voters = Voters { now: 1, notice: 10, voices: &voices, whole: 3, open: false };
        let two = |all: &[&Change]| (all.len() > 1).then_some("not both");
        let mut book = RuleBook::begin(rules(0, &[1]));
        let (first, second) = (change(50, rules(3, &[1]), Earlier::Keep), change(60, rules(4, &[1]), Earlier::Keep));
        for (by, change) in [(101, &first), (102, &second)] {
            book.act(account(by), Action::Propose(Box::new(change.clone())), &voters, two).unwrap();
        }
        for by in [102, 103] {
            let _ = book.act(account(by), Action::Approve(first.id()), &voters, two);
        }
        let _ = book.act(account(101), Action::Approve(second.id()), &voters, two);
        assert_eq!(book.act(account(103), Action::Approve(second.id()), &voters, two), Err("not both"));
        assert_eq!(book.decided.len(), 1);
    }

    #[test]
    fn a_committed_account_never_pays_more_and_gains_from_lower_fees() {
        let book = RuleBook::begin(rules(5, &[1]));
        let mine = Some(commit(&book, 1, 1, 1, 500).unwrap());
        assert_eq!((book.price(mine, 9, 8), book.price(mine, 9, 2)), (5, 2));
        assert!(book.commitment(account(1), mine, (1, 400), 2).is_err(), "it is committed for longer already");
    }

    /// `29` §1.8d, D37: 80% of the stake on the list, for now.
    #[test]
    fn four_fifths_is_the_least_that_decides() {
        for (voice, decides) in [(79, false), (80, true)] {
            let voices = [(account(101), voice)].into();
            let voters = Voters { now: 1, notice: 10, voices: &voices, whole: 100, open: false };
            let mut book = RuleBook::begin(rules(0, &[1]));
            book.act(account(101), Action::Propose(Box::new(change(50, rules(3, &[1]), Earlier::Keep))), &voters, |_| None).unwrap();
            assert_eq!(book.decided.len(), usize::from(decides), "{voice} of 100");
        }
    }

    #[test]
    fn four_fifths_of_the_validators_decide_with_notice() {
        let mut book = RuleBook::begin(rules(0, &[1]));
        let next = change(50, rules(3, &[1]), Earlier::Keep);
        let propose = |change: &Change| Action::Propose(Box::new(change.clone()));
        assert!(act(&mut book, 20, 1, propose(&next)).is_err(), "a member is no validator");
        assert!(act(&mut book, 40, 101, propose(&next)).is_err(), "ten heights of notice");
        act(&mut book, 39, 101, propose(&next)).unwrap();
        act(&mut book, 39, 101, Action::Approve(next.id())).unwrap();
        assert!(book.decided.is_empty(), "nobody counts twice");
        assert!(act(&mut book, 39, 102, Action::Approve(Hash256::ZERO)).is_err());
        // The same change from another validator is an approval.
        act(&mut book, 39, 102, propose(&next)).unwrap();
        assert!(book.decided.is_empty(), "two of three are not 80%");
        act(&mut book, 39, 103, propose(&next)).unwrap();
        assert_eq!((book.decided.len(), book.proposals.len()), (1, 0));
        assert!(act(&mut book, 39, 103, propose(&change(50, rules(4, &[1]), Earlier::Keep))).is_err(), "one per height");

        // What finds no approval in time is gone, and one validator cannot pile them up.
        for price in 5..9 {
            act(&mut book, 39, 103, propose(&change(60, rules(price, &[1]), Earlier::Keep))).unwrap();
        }
        assert_eq!(book.proposals.len(), 1);
        book.turn(50, 10, |_| None);
        assert!(book.proposals.is_empty());
        assert_eq!(book.number(), 2);
    }

    #[test]
    fn a_change_that_would_stop_the_network_does_not_begin() {
        let mut book = RuleBook::begin(rules(0, &[1]));
        decide(&mut book, 1, &change(50, rules(3, &[1]), Earlier::Keep));
        assert!(book.turn(50, 10, |_| Some("no validators left")).is_empty());
        assert_eq!((book.number(), book.decided.len()), (1, 0));
    }

    #[test]
    fn public_networks_change_only_tee_code_this_way() {
        let voices = [(account(101), 80)].into();
        let voters = Voters { now: 1, notice: 10, voices: &voices, whole: 100, open: true };
        let mut book = RuleBook::default();
        let subnet = change(50, rules(3, &[1]), Earlier::Keep);
        assert!(book.act(account(101), Action::Propose(Box::new(subnet.clone())), &voters, |_| None).is_err());
        let tee = Change { subnet: None, tee: Some(AcceptedCode::default()), ..subnet };
        book.act(account(101), Action::Propose(Box::new(tee)), &voters, |_| None).unwrap();
        assert_eq!(book.decided.len(), 1, "80 of 100");
        assert_eq!(book.turn(50, 10, |_| None).len(), 1);
        assert_eq!((book.number(), book.subnet(), book.standing(&account(5), None, 60)), (2, None, Standing::Member));
    }

    #[test]
    fn a_change_is_read_from_a_file_or_refused() {
        let member = "11".repeat(32);
        let text = format!(
            "from_time = 90\nearlier_commitments = \"end\"\n[subnet]\nsubnet_id = \"c\"\nname = \"C\"\npermissioned = true\n\
             permitted_participants = [\"{member}\"]\nfees_enabled = true\nfee_policy = \"flat:2\"\n\
             [tee]\naccepted_code = [\"amd-sev:0a\"]\n[[validators]]\nkey = \"ed25519:{member}\"\nplatform = \"simulation\"\naddress = \"10.0.0.1:5\"\n"
        );
        let read = Change::from_toml(&text).unwrap();
        let subnet = read.subnet.as_ref().unwrap();
        assert_eq!((read.from_time, read.earlier, subnet.fee.base_fee_nano, &subnet.members[..]), (90, Earlier::End, 2, &[account(0x11)][..]));
        assert_eq!(read.validators.as_ref().unwrap()[0].endpoint, "10.0.0.1:5");
        assert_eq!(Action::from_payload(&Action::Propose(Box::new(read.clone())).to_payload()), Some(Action::Propose(Box::new(read))));
        for (from, to) in [
            ("earlier_commitments = \"end\"\n", ""),
            ("flat:2", "flat:0"),
            ("flat:2", "cheap"),
            ("platform = \"simulation\"", "platform = \"abacus\""),
            ("10.0.0.1:5", "somewhere"),
            ("name = \"C\"", "nam = \"C\""),
        ] {
            assert!(Change::from_toml(&text.replace(from, to)).is_err(), "{from} -> {to}");
        }
        assert!(Change::from_toml("from_time = 5\n").is_err(), "it changes nothing");
    }
}
