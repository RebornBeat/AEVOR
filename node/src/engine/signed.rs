//! Who votes, and what can be proven to a client (`29` §1.8).
//!
//! The state names the validators and their votes. They change with each epoch: the
//! state of its first height, still signed by the old ones, names the new. So
//! whoever knows the first validators can follow. Whoever registers or unstakes
//! gains or loses its vote with the next epoch; until then its stake stays bound.
//! Only a validator that is punished loses its vote at once.

use std::collections::{BTreeMap, HashMap};

use aevor_client::rules::{Action, Change, RuleBook, Standing, SubnetRules, Voters};
use aevor_client::trust::{AcceptedCode, BlockList, FreshLane, FreshOutcome, Handover, ProvenAnswer, ProvenBlock, Seat, Seats, SignedRoot, StateItem};
use aevor_core::primitives::{Address, Amount, Hash256, PublicKey};
use aevor_core::storage::AccountRecord;
use aevor_core::tee::TeePlatform;
use aevor_core::transaction::{SignedTransaction, StakePurpose};
use aevor_storage::merkle::StateTree;
use serde::{Deserialize, Serialize};

use super::{LaneRoundOutcome, NodeEngine};
use crate::{NodeError, NodeResult};

/// A decision to keep, and the lists of validators to keep with it, each by its hash.
pub type KeptDecision = (Vec<u8>, Vec<([u8; 32], Vec<u8>)>);

/// Someone who wants to be a validator and says how.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Offer {
    pub key: [u8; 32],
    pub platform: TeePlatform,
    pub endpoint: String,
}

/// Of how many pieces a node notes when they came, before it lets go of those of long ago.
const MOST_COME: usize = 8_192;

/// What it takes to undo a checkpoint.
pub(crate) struct Open {
    pub(super) start: super::ledger::Start,
    before: Option<SignedState>,
    /// What the store held of the settings before.
    parts: HashMap<&'static str, Vec<u8>>,
    /// If it changes the list of validators: the number and proof of that change.
    handover: Option<(u64, Handover)>,
}

impl std::fmt::Debug for Open {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Open")
    }
}

/// The newest state the validators have signed. The engine itself is already one
/// height further.
pub(super) struct SignedState {
    /// Whether clients can rely on it.
    holds: bool,
    tree: StateTree,
    /// What has been different there.
    replaced: HashMap<StateItem, Option<Vec<u8>>>,
    /// The same for objects and accounts.
    objects: std::sync::Arc<super::along::Objects>,
    accounts: std::sync::Arc<super::ledger::Then>,
    root: SignedRoot,
    blocks: BlockList,
    /// The lanes applied on it since: those of the next height.
    lanes: Vec<Applied>,
}

/// A lane kept for those who want to check what it did.
struct Applied {
    fresh: FreshLane,
    lane: std::sync::Arc<super::lanes::ChainLane>,
    /// What came out of it where the checkpoint has it, if it did not stand there. Then its evidence shows something that
    /// did not come to be, and whoever wants proof waits for the next checkpoint.
    anew: Option<std::sync::Arc<super::lanes::Anew>>,
    /// The objects after this lane alone, worked out when first asked for.
    after: std::sync::OnceLock<StateTree>,
}

impl Applied {
    fn new(lane: &std::sync::Arc<super::lanes::ChainLane>, round: &aevor_client::trust::RoundLanes) -> Self {
        Self {
            fresh: FreshLane {
                lane_id: lane.lane.lane_id,
                attestation: lane.lane.attestation.clone(),
                delta_hash: lane.delta_hash(),
                round: round.clone(),
            },
            lane: lane.clone(),
            anew: None,
            after: std::sync::OnceLock::new(),
        }
    }

    fn changed(&self) -> impl DoubleEndedIterator<Item = &aevor_storage::objects::ObjectRecord> {
        let delta = self.anew.as_ref().map_or(&self.lane.lane.delta, |anew| &anew.delta);
        delta.objects.iter().chain(&delta.contract_code)
    }

    fn changes(&self, id: &aevor_core::primitives::ObjectId) -> bool {
        self.changed().any(|record| record.metadata.id == *id)
    }

    /// The object as this lane left it, if it changed it, provable from the lane's
    /// evidence alone.
    fn object(
        &self,
        id: &aevor_core::primitives::ObjectId,
    ) -> Option<NodeResult<(FreshLane, aevor_core::storage::MerkleProof)>> {
        let record = self.changed().rev().find(|record| record.metadata.id == *id).filter(|_| self.anew.is_none())?;
        let after = self.after.get_or_init(|| {
            let mut tree = StateTree::new();
            self.changed().for_each(|record| NodeEngine::object_into(&mut tree, record));
            tree.settle();
            tree
        });
        let (area, key) = StateItem::Object(*id).key();
        let proof = after.prove(area, &key, Some(&record.to_state())).map_err(failed);
        Some(proof.map(|proof| (self.fresh.clone(), proof)))
    }
}

#[allow(clippy::needless_pass_by_value)] // for `map_err`
fn failed(reason: impl ToString) -> NodeError {
    NodeError::SubsystemCrash { subsystem: "storage".to_string(), reason: reason.to_string() }
}

/// The change of validators with this number, from 0: its height and the proof.
fn handover_record(number: u64) -> Vec<u8> {
    [b"handover:".as_slice(), &number.to_le_bytes()].concat()
}

fn block_list_record(level: u32, place: u64) -> Vec<u8> {
    [b"blocks:".as_slice(), &level.to_le_bytes(), &place.to_le_bytes()].concat()
}

impl NodeEngine {
    /// The validators as the state names them.
    #[must_use]
    pub fn seats(&self) -> &Seats {
        &self.chain.seats
    }

    /// The validators the network began with.
    #[must_use]
    pub fn first_validators(&self) -> &[Seat] {
        &self.chain.first_seats
    }

    /// The hash of the newest block; zero before the first.
    #[must_use]
    pub fn newest_block(&self) -> Hash256 {
        self.block_hash_at_height(self.chain.height).unwrap_or(Hash256::ZERO)
    }

    /// Begin a network with these validators.
    ///
    /// # Errors
    /// The disk refuses.
    pub(crate) fn begin_with(&mut self, seats: Vec<Seat>) -> NodeResult<()> {
        self.as_one(|engine| {
            engine.chain.first_seats.clone_from(&seats);
            engine.chain.seats = Seats { now: seats, next: None };
            Ok(())
        })
    }

    /// Whether anyone with enough stake may become a validator. Where no stake is
    /// needed, the operators agree on the validators themselves
    /// ([`Self::govern`]); otherwise anyone could take over for nothing.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.chain.min_validator_stake > Amount::ZERO
    }

    /// The vote of `validator`: its backing, or one each where no stake is needed.
    fn weight(&self, validator: &Address) -> u128 {
        if self.is_open() { self.total_backing(*validator).0 } else { 1 }
    }

    /// Seats for `keys` as things stand, sorted.
    pub(crate) fn seats_for(&self, keys: impl IntoIterator<Item = [u8; 32]>) -> Vec<Seat> {
        let mut seats: Vec<Seat> = keys
            .into_iter()
            .map(|key| {
                let account = PublicKey(key).to_address();
                let endpoint = self.chain.offers.get(&account).map(|o| o.endpoint.clone()).unwrap_or_default();
                Seat { key, weight: self.weight(&account), endpoint }
            })
            .collect();
        seats.sort_by_key(|seat| seat.key);
        seats.dedup_by_key(|seat| seat.key);
        seats
    }

    /// Go by `accepted` from now on. Builds of the software TEE stay accepted unless it
    /// lists others: every release has its own.
    fn accept(&mut self, mut accepted: AcceptedCode) {
        if accepted.code.builds(TeePlatform::Simulation).next().is_none() {
            for own in self.chain.code_registry.builds(TeePlatform::Simulation) {
                accepted.code.allow(own.clone());
            }
        }
        self.chain.code_registry = accepted.code;
        self.chain.trust_roots = accepted.roots;
        self.chain.permitted_platforms = accepted.platforms.into_iter().collect();
    }

    /// The TEE code the network accepts from its first height on. Once it has made one,
    /// the state says so and this changes nothing; the answer is then whether the
    /// settings are still those it began with.
    pub fn begin_accepting(&mut self, accepted: AcceptedCode) -> bool {
        let settings = aevor_crypto::hash::Blake3Hash::hash(&accepted.to_state()).0;
        if self.chain.height > 0 {
            return self.chain.genesis_tee == settings;
        }
        self.chain.genesis_tee = settings;
        self.accept(accepted);
        // The first lane is the first platform the network begins with.
        self.chain.lanes = aevor_client::trust::Lanes::default();
        self.turn_lanes();
        self.seal_genesis();
        self.keep();
        true
    }

    /// Begin a network with fees and members of its own (`29` §7, O-7: one that runs by
    /// itself). As with [`Self::begin_accepting`], only before its first height; later
    /// the answer is whether these are the ones it began with.
    pub fn begin_subnet(&mut self, name: (String, String), rules: SubnetRules) -> bool {
        let book = RuleBook::begin(rules);
        if self.chain.height > 0 {
            return self.chain.subnet_name.as_ref() == Some(&name) && self.chain.rules.versions.first() == book.versions.first();
        }
        self.chain.subnet_name = Some(name);
        self.chain.rules = book;
        self.seal_genesis();
        self.keep();
        true
    }

    /// The network's rules in all their versions.
    #[must_use]
    pub fn rules(&self) -> &RuleBook {
        &self.chain.rules
    }

    /// Seconds between a decision about the rules and its beginning: a day where the
    /// operators name the validators, seven on a public network (`29` §7).
    #[must_use]
    pub fn notice(&self) -> u64 {
        self.chain.epoch_seconds * if self.is_open() { 7 } else { 1 }
    }

    /// Carry out what an account says about the rules.
    ///
    /// # Errors
    /// Why not; nothing has changed then.
    pub(super) fn govern(&mut self, account: Address, action: Action) -> Result<(), &'static str> {
        if let Action::Commit { version, until } = action {
            let made = self.chain.rules.commitment(account, self.commitment_of(&account), (version, until), self.chain.height)?;
            self.ledger.commitments.insert(account, (made.version, made.until));
            return Ok(());
        }
        let voices: BTreeMap<Address, u128> = self
            .chain
            .seats
            .now
            .iter()
            .map(|seat| PublicKey(seat.key).to_address())
            .map(|validator| (validator, self.weight(&validator)))
            .collect();
        // On a public network 80% of all stake decide, not only of what votes.
        let whole = if self.is_open() { self.total_staked().0 } else { voices.len() as u128 };
        let (now, notice, open) = (self.now(), self.notice(), self.is_open());
        let voters = Voters { now, notice, voices: &voices, whole, open };
        let mut book = std::mem::take(&mut self.chain.rules);
        let result = book.act(account, action, &voters, |changes| self.stops(changes));
        self.chain.rules = book;
        result
    }

    /// What `account` has committed to, whether or not it still holds.
    pub(super) fn commitment_of(&self, account: &Address) -> Option<aevor_client::rules::Commitment> {
        let (version, until) = self.ledger.commitments.get(account).copied()?;
        Some(aevor_client::rules::Commitment { version, until })
    }

    /// Why `changes`, in the order of their heights, must not be made: at one of them the
    /// network would have no validators, or validators, or a TEE platform that makes lanes
    /// until then, would be left without what they need. All else is up to those who decide.
    fn stops(&self, changes: &[&Change]) -> Option<&'static str> {
        let accepted = |platform: TeePlatform, new: Option<&AcceptedCode>| match new {
            None => self.platform_is_permitted(platform) && self.chain.code_registry.lists(platform),
            // Builds of the software TEE stay unless others are listed.
            Some(new) => new.permits(platform) && (new.code.lists(platform) || platform == TeePlatform::Simulation),
        };
        let seats = self.chain.seats.now.iter();
        let mut platforms: Vec<TeePlatform> =
            seats.map(|seat| self.declared_platform(&seat.key).unwrap_or(TeePlatform::Simulation)).collect();
        // A network that began without the software TEE never takes it in: it is for testnet
        // only, and no vote of the validators can bring it anywhere else.
        let software = TeePlatform::Simulation;
        if !self.platform_is_permitted(software)
            && changes.iter().filter_map(|change| change.tee.as_ref()).any(|tee| tee.permits(software))
        {
            return Some("this network does not take the software TEE");
        }
        let mut code: Option<&AcceptedCode> = None;
        for together in changes.chunk_by(|a, b| a.from_time == b.from_time) {
            let listed = together.iter().find_map(|change| change.validators.as_ref());
            let next = together.iter().find_map(|change| change.tee.as_ref()).or(code);
            if let Some(list) = listed {
                if list.is_empty() {
                    return Some("a network needs validators");
                }
                platforms = list.iter().map(|v| v.platform).collect();
            }
            for platform in &platforms {
                if (listed.is_some() || accepted(*platform, code)) && !accepted(*platform, next) {
                    return Some("validators would be left on a TEE platform without accepted code");
                }
            }
            code = next;
        }
        None
    }

    /// The chain id of a subnet: taken from its genesis, so that a transaction signed for
    /// one is worth nothing on another. The first bit keeps it clear of the public
    /// networks.
    #[must_use]
    pub fn subnet_chain_id(&self) -> aevor_core::primitives::ChainId {
        let mut first = [0u8; 8];
        first.copy_from_slice(&self.chain.genesis.0[..8]);
        aevor_core::primitives::ChainId(u64::from_be_bytes(first) | 1 << 63)
    }

    /// What `sender` may do here. Validators may do everything: they report each other's
    /// misbehaviour and decide about the rules.
    pub(super) fn standing(&self, sender: &Address) -> Standing {
        if self.chain.seats.now.iter().any(|seat| PublicKey(seat.key).to_address() == *sender) {
            return Standing::Member;
        }
        match self.chain.rules.subnet() {
            Some(_) => self.chain.rules.standing(sender, self.commitment_of(sender), self.now() + 1),
            None if self.subnet.admits(*sender) => Standing::Member,
            None => Standing::Stranger,
        }
    }

    /// Whether the network accepts lanes this release makes with the software TEE.
    #[must_use]
    pub fn accepts_this_release(&self) -> bool {
        self.chain.code_registry.accepts(TeePlatform::Simulation, &[aevor_client::lane::software_measurement()])
    }

    /// Fix what the network is known by: its first state and the rules it began with.
    pub(super) fn seal_genesis(&mut self) {
        let mut hasher = aevor_crypto::hash::Blake3Hasher::new();
        hasher.update(b"aevor-genesis");
        hasher.update(&self.root_now().0 .0);
        hasher.update(&self.chain.genesis_rules.0);
        if let Some(name) = &self.chain.subnet_name {
            hasher.update(&bincode::serialize(name).unwrap_or_default());
        }
        self.chain.genesis = hasher.finalize().0;
    }

    /// Note that `account` wants to be a validator.
    pub(super) fn offer(&mut self, account: Address, offer: Offer) {
        self.chain.offers.insert(account, offer);
    }

    #[cfg(test)]
    pub(crate) fn set_epoch(&mut self, blocks: u64) {
        self.chain.epoch_seconds = blocks;
        self.keep();
    }

    #[cfg(test)]
    pub(crate) fn offer_for_test(&mut self, account: Address, key: [u8; 32]) {
        self.offer(account, Offer { key, platform: TeePlatform::Simulation, endpoint: String::new() });
        self.keep();
    }

    /// The offer in a staking transaction. `None` if it is no valid one.
    pub(super) fn offer_in(&self, tx: &SignedTransaction, platform: TeePlatform, endpoint: String) -> Option<Offer> {
        let sender = &tx.transaction.sender_public_key;
        let key = <[u8; 32]>::try_from(sender.bytes.as_slice()).ok()?;
        let sound = sender.scheme == aevor_core::crypto::SignatureSchemeId::Ed25519
            && self.is_open()
            && !self.is_barred(&tx.transaction.sender)
            && self.platform_is_permitted(platform)
            && endpoint.parse::<std::net::SocketAddr>().is_ok_and(|a| a.port() != 0 && !a.ip().is_unspecified());
        sound.then_some(Offer { key, platform, endpoint })
    }

    /// Whether `account` is punished with having no vote at present.
    pub(super) fn is_barred(&self, account: &Address) -> bool {
        self.chain.barred.get(account).is_some_and(|until| *until > self.now())
    }

    /// Note a punishment: exclusion for good, or for some epochs.
    pub(super) fn bar(&mut self, record: &aevor_consensus::slashing::SlashingRecord) {
        let epochs = record.severity.jail_epochs();
        if epochs == 0 && !record.severity.tombstones() {
            return;
        }
        let until = if record.severity.tombstones() {
            u64::MAX
        } else {
            self.now().saturating_add(epochs.saturating_mul(self.chain.epoch_seconds))
        };
        let account = PublicKey(record.validator.0).to_address();
        let bar = self.chain.barred.entry(account).or_default();
        *bar = until.max(*bar);
    }

    /// Those with an offer and enough stake.
    pub(super) fn candidates(&self) -> impl Iterator<Item = (&Address, &Offer)> {
        self.chain.offers.iter().filter(|(account, offer)| {
            self.ledger.own_stake(account) > Amount::ZERO
                && !self.is_barred(account)
                && !self.is_away(&offer.key)
                && self.total_backing(**account) >= self.chain.min_validator_stake
        })
    }

    /// All who may be validators, however many there are and whatever they run (`29` §1.8a).
    fn choose_seats(&self) -> Option<Vec<Seat>> {
        let mut chosen: Vec<_> = self.candidates().map(|(account, offer)| (self.weight(account), offer)).collect();
        chosen.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.key.cmp(&b.1.key)));
        let seats = self.seats_for(chosen.iter().map(|(_, offer)| offer.key));
        // Somebody has to go on, even if all of them want to leave.
        (!seats.is_empty()).then_some(seats)
    }

    /// The present validators without those who were punished.
    fn seats_without_the_punished(&self) -> Option<Vec<Seat>> {
        let mut seats = self.chain.seats.now.clone();
        seats.retain(|seat| !self.is_barred(&PublicKey(seat.key).to_address()));
        (!seats.is_empty()).then_some(seats)
    }

    /// Let new validators begin, and choose the next where that is due.
    ///
    /// A list may change only once. So where checkpoints can still be undone, the change waits for one from
    /// which it is certain that the change itself is final: `certified` says whether the checkpoint names
    /// enough confirmations of the one before.
    fn turn_seats(&mut self, punished: bool, certified: bool) {
        // The first checkpoint of an epoch.
        let epoch = self.now() / self.chain.epoch_seconds != self.chain.time_before / 1_000 / self.chain.epoch_seconds;
        let height = self.chain.height.saturating_sub(1);
        let turns = self.turns_now(height, certified);
        self.chain.certified_run = if certified { self.chain.certified_run + 1 } else { 0 };
        if certified && height > self.chain.replaced_at + 1 {
            self.chain.seats_before.clear();
        }
        if self.chain.seats.next.is_some() && !turns {
            self.chain.choose_again.0 |= punished;
            self.chain.choose_again.1 |= epoch;
            return;
        }
        if turns {
            self.chain.seats_before = self.chain.seats.now.clone();
            self.chain.replaced_at = height;
        }
        let (again_punished, again_epoch) = std::mem::take(&mut self.chain.choose_again);
        let (punished, epoch) = (punished || again_punished, epoch || again_epoch);
        if let Some(next) = self.chain.seats.next.take() {
            for seat in &next {
                let account = PublicKey(seat.key).to_address();
                if let Some(offer) = self.chain.offers.get(&account) {
                    self.chain.validator_platforms.insert(account, offer.platform);
                }
            }
            for seat in std::mem::replace(&mut self.chain.seats.now, next) {
                if !self.chain.seats.now.iter().any(|new| new.key == seat.key) {
                    self.chain.rules.no_longer_votes(PublicKey(seat.key).to_address());
                }
            }
        }
        let now = self.now();
        // Named three seconds ahead: the change itself has to be final before they count.
        let listed = self.chain.rules.coming_validators().filter(|(from, _)| *from <= now + 3 && *from > self.chain.listed_from).last().map(|(from, list)| (from, list.to_vec()));
        let planned = listed.map(|(from, list)| {
            self.chain.listed_from = from;
            for validator in &list {
                // They name it knowing that it was away.
                self.chain.vanished.remove(&validator.key);
                self.chain.validator_platforms.insert(validator.account(), validator.platform);
            }
            let mut seats = self.seats_for(list.iter().map(|v| v.key));
            for seat in &mut seats {
                if let Some(validator) = list.iter().find(|v| v.key == seat.key && !v.endpoint.is_empty()) {
                    seat.endpoint.clone_from(&validator.endpoint);
                }
            }
            seats.retain(|seat| !self.is_barred(&PublicKey(seat.key).to_address()));
            seats
        });
        let next = if planned.as_ref().is_some_and(|seats| !seats.is_empty()) {
            planned
        } else if self.is_open() && epoch {
            let left: Vec<Address> =
                self.chain.offers.keys().filter(|a| self.ledger.own_stake(a) == Amount::ZERO).copied().collect();
            for account in &left {
                self.chain.offers.remove(account);
            }
            self.choose_seats()
        } else if punished {
            self.seats_without_the_punished()
        } else {
            None
        };
        let next = next.unwrap_or_else(|| self.chain.seats.now.clone());
        let next = self.those_present(next);
        self.chain.seats.next = (next != self.chain.seats.now).then_some(next);
        if self.chain.seats.next.is_some() {
            self.chain.next_since = self.chain.height;
        }
    }

    /// Whether the checkpoint of `height` makes the next list the present one. It names
    /// confirmations of the one before, that one of the one before it: so the one two before
    /// is final, and the change stood in the state after it.
    fn turns_now(&self, height: u64, certified: bool) -> bool {
        self.chain.seats.next.is_some()
            && certified
            && self.chain.certified_run >= 1
            && self.chain.next_since < height
            && (self.chain.seats_before.is_empty() || height > self.chain.replaced_at + 1)
    }

    /// Whether something that may happen only once is under way: a new list of validators (`29` §1.0e, §1.8,
    /// rules 2 and 5). For that, and only for that, it counts how many have followed.
    #[must_use]
    pub fn moves_only_once(&self) -> bool {
        self.chain.seats.next.is_some() || !self.chain.seats_before.is_empty()
    }

    /// The lists that count while something is under way that may happen only once: the present one, and
    /// the one before right after a change.
    #[must_use]
    pub fn lists(&self) -> Vec<Vec<Seat>> {
        let before = Some(self.chain.seats_before.clone()).filter(|before| !before.is_empty());
        std::iter::once(self.chain.seats.now.clone()).chain(before).collect()
    }

    /// Everyone who has a vote or has registered for one, in the order of accounts.
    #[must_use]
    pub fn validator_accounts(&self) -> Vec<Address> {
        let seats = self.chain.seats.now.iter().map(|seat| PublicKey(seat.key).to_address());
        let all: std::collections::BTreeSet<Address> =
            seats.chain(self.chain.offers.keys().copied()).chain(self.chain.validator_registry.iter().copied()).collect();
        all.into_iter().filter(|account| self.ledger.own_stake(account) > Amount::ZERO || !self.is_open()).collect()
    }

    /// Whom to talk to: keys, with their addresses where known. Those who want to
    /// be validators are among them, so they can catch up first.
    #[must_use]
    pub fn peers_in_state(&self) -> BTreeMap<[u8; 32], String> {
        let seats = self.chain.seats.now.iter().chain(self.chain.seats.next.iter().flatten());
        let mut peers: BTreeMap<_, _> = seats.map(|seat| (seat.key, seat.endpoint.clone())).collect();
        peers.extend(self.candidates().map(|(_, offer)| (offer.key, offer.endpoint.clone())));
        // Whoever vanished can find its way back.
        peers.extend(self.away().map(|seat| (seat.key, seat.endpoint.clone())));
        for validator in self.chain.rules.coming_validators().flat_map(|(_, list)| list) {
            let endpoint = peers.entry(validator.key).or_default();
            if endpoint.is_empty() {
                endpoint.clone_from(&validator.endpoint);
            }
        }
        peers
    }

    /// The end of every decided round: the block before goes into the list, and
    /// validators change. Before the state root is worked out.
    pub(super) fn close_height(&mut self, punished: bool, certified: bool) {
        let before = self.chain.height.saturating_sub(1);
        if let Some(block) = self.block_hash_at_height(before) {
            for (level, place, hash) in self.chain.blocks.add(before, block) {
                self.remember(&block_list_record(level, place), &hash, true);
            }
        }
        if let Some(there) = self.attendance.take() {
            self.note_who_is_there(&there);
        }
        self.turn_seats(punished, certified);
        self.turn_rules();
    }

    /// Begin the changes of the rules decided for the next height.
    fn turn_rules(&mut self) {
        let mut book = std::mem::take(&mut self.chain.rules);
        let begun = book.turn(self.now() + 1, self.notice(), |changes| {
            self.stops(changes).inspect(|reason| tracing::warn!(reason, "a decided change of the rules does not begin"))
        });
        self.chain.rules = book;
        for change in &begun {
            if let Some(accepted) = &change.tee {
                self.accept(accepted.clone());
            }
            if change.subnet.is_some() {
                // The price starts from the new fees.
                self.chain.base_fee = None;
            }
            tracing::info!(version = self.chain.rules.number(), from = self.now() + 1, "the network's rules have changed");
        }
        // What was locked in a lane that is taken off with this checkpoint lies in the limbo lane from here on.
        self.turn_lanes();
        if !begun.is_empty() {
            self.drop_what_no_longer_may();
        }
    }

    /// Give up waiting transactions the new rules do not let in, and tell their senders.
    fn drop_what_no_longer_may(&mut self) {
        let mut waiting = std::mem::replace(&mut self.mempool, super::waiting::WaitingList::new(0));
        for (hash, reason) in waiting.drop_where(|tx| self.refusal(tx).filter(|_| !self.costs_too_much(tx))) {
            self.dropped.note(hash, reason);
        }
        self.mempool = waiting;
    }

    /// Commit a checkpoint: `lanes` in any order, `round` with every lane it covers and
    /// everybody who was there, the signatures so far in `root`. Lanes on top of the
    /// checkpoint before must have been taken back.
    ///
    /// # Errors
    /// It does not apply, or builds on another state than this node's.
    pub fn commit_checkpoint(
        &mut self,
        lanes: &[std::sync::Arc<super::lanes::ChainLane>],
        new_keys: &[super::lanes::NewKey],
        round: &aevor_client::trust::RoundLanes,
        decision: &[u8],
        root: SignedRoot,
    ) -> NodeResult<LaneRoundOutcome> {
        let picks = super::lanes::picks_by(&root.block_hash, &root.lanes);
        let ordered = self.in_order(lanes, &picks).ok_or_else(|| failed("the checkpoint leaves out a lane that another needs"))?;
        let applied = ordered.iter().map(|l| Applied::new(l, round)).collect();
        self.calculate_all(&ordered)?;
        let certified = root.round == 1;
        // None if too few have confirmed the one before.
        let time = aevor_client::trust::time_in(round);
        let outcome = self.commit_signed(applied, round, decision, root, certified, |engine| engine.cover(&ordered, new_keys, certified, time))?;
        self.know_the_list();
        self.is_covered_now(&ordered);
        Ok(outcome)
    }

    /// These pieces are covered now. What was signed in one that did not stand, and has used no version where it came
    /// to lie, is still as good as before: it is taken up again (`35` A1, A31).
    fn is_covered_now(&mut self, lanes: &[std::sync::Arc<super::lanes::ChainLane>]) {
        let mut anew = std::mem::take(&mut self.covered_anew);
        for lane in lanes {
            self.came.remove(&lane.digest());
            if anew.contains_key(&lane.digest()) {
                lane.txs.all.iter().filter(|tx| self.is_for_this_lane(tx)).cloned().collect::<Vec<_>>().iter().for_each(|tx| self.take_up_again(tx));
            }
        }
        // Of a piece that no checkpoint ever covers nobody has to know for ever when it came.
        if self.came.len() > MOST_COME {
            let long = self.margin * super::taking_up::SETTLED_AFTER;
            self.came.retain(|_, at| at.elapsed() < long);
        }
        for applied in self.signed.iter_mut().flat_map(|signed| &mut signed.lanes) {
            applied.anew = anew.remove(&applied.lane.digest());
        }
        self.forget_what_is_over();
    }

    /// Check lanes of others as every node does, and commit a checkpoint of them that nobody has
    /// confirmed. For an engine without a network, as in tests.
    ///
    /// # Errors
    /// One is false or its evidence is not accepted. Nothing of any of them stays then.
    pub fn take_unconfirmed(&mut self, lanes: &[std::sync::Arc<super::lanes::ChainLane>]) -> NodeResult<LaneRoundOutcome> {
        for lane in lanes {
            let holds = self.check_lane_alone(lane).and_then(|()| self.check_evidence_there(lane));
            let taken = holds.and_then(|()| {
                self.add_lane(lane).map_err(|trouble| match trouble {
                    super::lanes::LaneTrouble::Wrong(error) | super::lanes::LaneTrouble::False(error) | super::lanes::LaneTrouble::Elsewhere(error) | super::lanes::LaneTrouble::Key(error) => error,
                    other => failed(format!("{other:?}")),
                })
            });
            if let Err(error) = taken {
                self.back_to_checkpoint();
                return Err(error);
            }
        }
        self.commit_unconfirmed(lanes)
    }

    /// Commit a checkpoint of these lanes that nobody has confirmed, so clients cannot check what
    /// it says. For an engine without a network, as in tests.
    ///
    /// # Errors
    /// As [`Self::commit_checkpoint`].
    pub fn commit_unconfirmed(&mut self, lanes: &[std::sync::Arc<super::lanes::ChainLane>]) -> NodeResult<LaneRoundOutcome> {
        let (round, root) = self.unconfirmed(lanes);
        self.commit_checkpoint(lanes, &[], &round, b"", root)
    }

    /// As a running node takes a checkpoint: it can still be undone, and the one before it goes
    /// to disk in the background. For measurements.
    #[cfg(test)]
    pub(crate) fn open_unconfirmed(&mut self, lanes: &[std::sync::Arc<super::lanes::ChainLane>]) -> NodeResult<LaneRoundOutcome> {
        let (round, root) = self.unconfirmed(lanes);
        self.open_checkpoint(lanes, &[], &round, b"", root)
    }

    /// Goes back to the newest checkpoint, and says what the next one would sign.
    fn unconfirmed(&mut self, lanes: &[std::sync::Arc<super::lanes::ChainLane>]) -> (aevor_client::trust::RoundLanes, SignedRoot) {
        self.back_to_checkpoint();
        let mut round: aevor_client::trust::RoundLanes = lanes.iter().map(|lane| (lane.producer(), lane.digest())).collect();
        // Without validators whose clocks could say, a second for each.
        round.push(aevor_client::trust::time_mark(self.chain.time + 1_000));
        round.sort_unstable();
        let root = SignedRoot {
            height: self.chain.height,
            round: 0,
            state_root: self.state_root().0,
            block_hash: self.newest_block(),
            lanes: Hash256(aevor_client::trust::round_lanes_hash(&round)),
            signatures: Vec::new(),
        };
        (round, root)
    }

    /// As [`Self::commit_checkpoint`], but it can still be undone, and is not on disk.
    ///
    /// # Errors
    /// As there. Nothing of it stays then.
    pub fn open_checkpoint(
        &mut self,
        lanes: &[std::sync::Arc<super::lanes::ChainLane>],
        new_keys: &[super::lanes::NewKey],
        round: &aevor_client::trust::RoundLanes,
        decision: &[u8],
        root: SignedRoot,
    ) -> NodeResult<LaneRoundOutcome> {
        let (before, parts, handovers) = (self.signed.take(), self.stored_parts.clone(), self.chain.handovers);
        let start = self.begin();
        let done = self.commit_checkpoint(lanes, new_keys, round, decision, root);
        match done.and_then(|outcome| self.write_layer().map(|()| outcome)) {
            Ok(outcome) => {
                let made = (self.chain.handovers > handovers).then(|| self.recall(&handover_record(handovers), true)).flatten();
                let handover = made.and_then(|bytes| bincode::deserialize::<(u64, Handover)>(&bytes).ok()).map(|(_, h)| (handovers, h));
                self.open.push(Open { start, before, parts, handover });
                Ok(outcome)
            }
            Err(error) => {
                self.take_back(start);
                self.along.past.retain(|past| past.height < self.chain.height);
                (self.signed, self.stored_parts) = (before, parts);
                Err(error)
            }
        }
    }

    /// Write the oldest open checkpoints for good, as many as there are `decisions`: each with the
    /// signatures known by now, which may be more than when it was opened. All of them are
    /// written together.
    ///
    /// # Errors
    /// The disk refuses. They are still open then.
    pub fn close_oldest(&mut self, decisions: &[KeptDecision]) -> NodeResult<()> {
        let states: Vec<&SignedState> = self.signed_states().collect();
        let first = usize::from(self.open.first().is_some_and(|open| open.before.is_some()));
        let mut more = Vec::new();
        for ((decision, signatures), (open, state)) in decisions.iter().zip(self.open.iter().zip(&states[first..])) {
            let height = state.root.height;
            more.push((Self::round_purpose(height), decision.clone(), false));
            if let Some((number, handover)) = &open.handover {
                let mut handover = handover.clone();
                handover.answer.root.signatures.clone_from(signatures);
                more.push((handover_record(*number), bincode::serialize(&(height, handover)).map_err(failed)?, true));
            }
        }
        self.write_oldest(decisions.len(), &more)
    }

    /// Clients can rely on the state below the checkpoint of `height` from now on: with these
    /// signatures enough have confirmed it. They often arrive after it was taken. The caller has
    /// checked them against the list that counted for it.
    pub fn confirmed_by(&mut self, height: u64, signatures: Vec<([u8; 32], Vec<u8>)>) {
        let states = self.open.iter_mut().map(|open| &mut open.before).chain([&mut self.signed]).flatten();
        if let Some(state) = states.into_iter().find(|state| state.root.height == height && state.root.round == 1) {
            state.root.signatures = signatures;
            state.holds = true;
        }
    }

    /// Step back to the bookmark before the newest open one, to come in at the checkpoint of the row in which all that this
    /// node has woven in is woven in too (`29` §1.8e, §1.8f). The caller has made sure of that: nothing goes away. What
    /// is left stays a bookmark, for the lanes that name it. `false` if there is none.
    pub fn undo_checkpoint(&mut self) -> bool {
        let Some(open) = self.open.pop() else { return false };
        self.take_back(open.start);
        self.along.past.retain(|past| past.height < self.chain.height);
        (self.signed, self.stored_parts) = (open.before, open.parts);
        self.know_the_list();
        true
    }

    /// Checkpoints that are still open.
    #[must_use]
    pub fn open_checkpoints(&self) -> usize {
        self.open.len()
    }

    fn commit_signed(
        &mut self,
        applied: Vec<Applied>,
        round: &aevor_client::trust::RoundLanes,
        decision: &[u8],
        root: SignedRoot,
        certified: bool,
        work: impl FnOnce(&mut Self) -> NodeResult<LaneRoundOutcome>,
    ) -> NodeResult<LaneRoundOutcome> {
        self.state.settle();
        if root.height != self.chain.height || root.state_root != self.state.root().0 || root.block_hash != self.newest_block() {
            return Err(failed("the validators have signed another state"));
        }
        // Clients that go by how many have followed are shown a root when enough have signed it on top of
        // a state that enough had confirmed.
        let holds = certified && self.lists().iter().all(|list| root.is_signed_by(list));
        let (tree, blocks) = (self.state.clone(), self.chain.blocks.clone());
        let replaced = HashMap::from([
            (StateItem::Validators, (!self.chain.seats.now.is_empty()).then(|| self.chain.seats.to_state())),
            (StateItem::Blocks, (blocks.count > 0).then(|| blocks.to_state())),
            (StateItem::Accepted, Some(self.chain.accepted().to_state())),
            (StateItem::Rules, (self.chain.rules != RuleBook::default()).then(|| self.chain.rules.to_state())),
            (StateItem::Lanes, Some(self.chain.lanes.to_state()).filter(|_| self.chain.lanes != aevor_client::trust::Lanes::default())),
        ]);
        let (mut accounts, mut objects) = (None, super::along::Objects::new());
        let (height, block, chain) = (self.chain.height, self.newest_block().0, self.chain.clone());
        let outcome = self.as_one(|engine| {
            if engine.turns_now(root.height, certified) {
                let (area, key) = StateItem::Validators.key();
                let proof = tree.prove(area, &key, Some(&engine.chain.seats.to_state())).map_err(failed)?;
                let handover = Handover { answer: ProvenAnswer { proof, root: root.clone(), newer: None } };
                engine.remember(&handover_record(engine.chain.handovers), &(root.height, handover), true);
                engine.chain.handovers += 1;
            }
            let mark = engine.ledger.mark();
            engine.executor.remember(&Self::round_purpose(root.height), decision, false).map_err(failed)?;
            engine.attendance = Some(round.iter().map(|(producer, _)| *producer).collect());
            engine.note_who_is_back(round);
            engine.replaced_objects = Some(HashMap::new());
            let outcome = work(engine);
            objects = engine.replaced_objects.take().unwrap_or_default();
            accounts = Some(engine.ledger.then(mark));
            outcome
        })?;
        let accounts = std::sync::Arc::new(accounts.unwrap_or_else(|| self.ledger.then(self.ledger.mark())));
        let objects = std::sync::Arc::new(objects);
        let lanes = applied.iter().map(|applied| applied.lane.clone()).collect();
        self.along.note(super::along::Past { height, block, chain, tree: tree.clone(), accounts: vec![accounts.clone()], objects: vec![objects.clone()], lanes, settled_at: None, needed_at: 0 }, self.open.len());
        self.along.forget();
        self.signed = Some(SignedState { holds, tree, replaced, objects, accounts, root, blocks, lanes: applied });
        Ok(outcome)
    }

    /// The states of the checkpoints in memory, oldest first.
    fn signed_states(&self) -> impl DoubleEndedIterator<Item = &SignedState> {
        let all: Vec<&SignedState> = self.open.iter().map(|open| &open.before).chain([&self.signed]).flatten().collect();
        all.into_iter()
    }

    /// The newest state that clients can rely on, and its place among them.
    fn state_to_rely_on(&self) -> Option<(usize, &SignedState)> {
        let all: Vec<&SignedState> = self.signed_states().collect();
        all.into_iter().enumerate().rev().find(|(_, state)| state.holds)
    }

    /// Something in the newest signed state, with its proof. `None` until the first
    /// height after a start is decided.
    ///
    /// # Errors
    /// The store cannot be read or does not match the state.
    pub fn proven(&self, item: &StateItem) -> NodeResult<Option<ProvenAnswer>> {
        // What came after the newest that clients can rely on, checkpoints and lanes, is not in it.
        let Some((at, signed)) = self.state_to_rely_on() else { return Ok(None) };
        let states: Vec<&SignedState> = self.signed_states().skip(at).collect();
        let since = self.ahead.as_ref();
        let account_then = |account: &Address| {
            let kept: Vec<_> = states.iter().map(|state| state.accounts.as_ref()).collect();
            self.ledger.record_then(account, &kept, since.map(|ahead| ahead.start.mark))
        };
        let was = |state: &&SignedState| match item {
            StateItem::Object(id) => state.objects.get(id).cloned(),
            _ => state.replaced.get(item).cloned(),
        };
        let value = match (states.iter().find_map(was), item) {
            (Some(replaced), _) => replaced,
            (None, StateItem::Object(id)) if since.is_some_and(|ahead| ahead.replaced.contains_key(id)) => {
                since.and_then(|ahead| ahead.replaced.get(id).cloned()).flatten()
            }
            (None, StateItem::Object(id)) => self.executor.object(id).map_err(failed)?.map(|r| r.to_state()),
            (None, StateItem::Account(account)) => account_state(&account_then(account)),
            (None, StateItem::Validators | StateItem::Blocks | StateItem::Accepted | StateItem::Rules | StateItem::Lanes) => None,
        };
        let (area, key) = item.key();
        let proof = signed.tree.prove(area, &key, value.as_deref()).map_err(failed)?;
        let newer = match item {
            StateItem::Object(id) => signed.lanes.iter().rev().find(|lane| lane.changes(id)).and_then(|lane| lane.object(id)),
            _ => None,
        };
        Ok(Some(ProvenAnswer { proof, root: signed.root.clone(), newer: newer.transpose()? }))
    }

    /// A transaction of the newest height, with all that is needed to check it from
    /// the evidence of its lane.
    #[must_use]
    pub fn fresh_outcome(&self, hash: Hash256) -> Option<FreshOutcome> {
        let (_, signed) = self.state_to_rely_on()?;
        let of = |lane: &&Applied| lane.anew.is_none() && (lane.lane.txs.included.contains(&hash) || lane.lane.txs.failed.iter().any(|(tx, _)| *tx == hash));
        let lane = signed.lanes.iter().find(of)?;
        let transaction = lane.lane.txs.all.iter().find(|tx| tx.transaction.hash == hash)?.transaction.clone();
        Some(FreshOutcome {
            root: signed.root.clone(),
            lane: lane.fresh.clone(),
            transaction,
            included: lane.lane.txs.included.clone(),
            failed: lane.lane.txs.failed.clone(),
            events: lane.lane.txs.events.clone(),
        })
    }

    /// The block at `height` with its proof; `None` if no signed state covers it.
    ///
    /// # Errors
    /// As [`Self::proven`], or a part of the list is missing.
    pub fn proven_block(&self, height: u64) -> NodeResult<Option<ProvenBlock>> {
        let Some((_, signed)) = self.state_to_rely_on() else { return Ok(None) };
        let Some(block) = self.block(height) else { return Ok(None) };
        let root = signed.root.clone();
        if height == root.height {
            return Ok(Some(ProvenBlock { block, root, older: None }));
        }
        let (Some(way), Some(list)) = (signed.blocks.way(height), self.proven(&StateItem::Blocks)?) else { return Ok(None) };
        let mut beside = Vec::with_capacity(way.len());
        for (level, place) in way {
            let hash = if level == 0 {
                self.block_hash_at_height(signed.blocks.first + place)
            } else {
                let stored = self.executor.remembered(&block_list_record(level, place), true).map_err(failed)?;
                stored.and_then(|bytes| bincode::deserialize(&bytes).ok())
            };
            beside.push(hash.ok_or_else(|| failed("a part of the list of blocks is missing"))?);
        }
        Ok(Some(ProvenBlock { block, root, older: Some((list.proof, beside)) }))
    }

    /// The first change of validators after `height`.
    #[must_use]
    pub fn handover_after(&self, height: u64) -> Option<Handover> {
        let read = |number| bincode::deserialize::<(u64, Handover)>(&self.recall(&handover_record(number), true)?).ok();
        let (mut low, mut high) = (0, self.chain.handovers);
        while low < high {
            let middle = low + (high - low) / 2;
            if read(middle)?.0 <= height {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        read(low).map(|(_, handover)| handover)
    }

    /// The height of the newest state clients can check answers against.
    #[must_use]
    pub fn followed_height(&self) -> Option<u64> {
        self.state_to_rely_on().map(|(_, signed)| signed.root.height)
    }
}

/// An account as the state holds it; an empty one is not there.
fn account_state(record: &AccountRecord) -> Option<Vec<u8>> {
    (*record != AccountRecord::default()).then(|| bincode::serialize(record).unwrap_or_default())
}

/// See [`StakePurpose`].
pub(super) fn purpose(tx: &SignedTransaction) -> Option<StakePurpose> {
    StakePurpose::from_payload(&tx.transaction.payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aevor_consensus::slashing::{SlashingRecord, ViolationSeverity};

    fn key(n: u8) -> [u8; 32] {
        aevor_crypto::signatures::Ed25519KeyPair::from_seed([n; 32]).public_key_bytes()
    }

    fn account(n: u8) -> Address {
        PublicKey(key(n)).to_address()
    }

    fn node(name: &str, stakes: &[(u8, u128, TeePlatform)]) -> NodeEngine {
        let mut node = NodeEngine::open(
            std::env::temp_dir().join(format!("aevor-seats-{name}-{}", std::process::id())),
            Address([1; 32]),
            aevor_core::privacy::PrivacyLevel::Public,
            aevor_core::consensus::SecurityLevel::Minimal,
        )
        .unwrap();
        node.set_min_validator_stake(Amount(10));
        for (n, stake, platform) in stakes {
            node.fund(account(*n), Amount(1_000));
            node.stake(account(*n), Amount(*stake)).unwrap();
            node.offer(account(*n), Offer { key: key(*n), platform: *platform, endpoint: String::new() });
        }
        node
    }

    fn chosen(node: &NodeEngine) -> Vec<u8> {
        let seats = node.choose_seats().unwrap_or_default();
        (0..9).filter(|n| seats.iter().any(|seat| seat.key == key(*n))).collect()
    }

    fn punish(node: &mut NodeEngine, n: u8, severity: ViolationSeverity) {
        let epoch = aevor_core::primitives::EpochNumber::from_u64(0);
        node.bar(&SlashingRecord { validator: Hash256(key(n)), epoch, amount_slashed: Amount::ZERO, severity });
    }

    #[test]
    fn one_alone_on_its_platform_is_a_validator_like_any_other() {
        use TeePlatform::{AmdSev, IntelSgx, Simulation};
        let all = [(1, 10, AmdSev), (2, 10, AmdSev), (3, 10, AmdSev), (4, 900, IntelSgx), (5, 10, Simulation), (6, 10, Simulation)];
        assert_eq!(chosen(&node("platforms", &all)), [1, 2, 3, 4, 5, 6]);
        assert_eq!(chosen(&node("alone", &all[3..4])), [4], "a single validator is a network of its own");
    }

    #[test]
    fn changes_are_refused_only_if_together_they_would_stop_validators() {
        use aevor_client::rules::{Earlier, ListedValidator};
        use TeePlatform::{IntelSgx, Simulation};
        let mut node = node("stops", &[]);
        node.begin_with(node.seats_for((1..3).map(key))).unwrap();
        let none = |from_time| Change { from_time, subnet: None, tee: None, validators: None, earlier: Earlier::Keep };
        let list = |from_time, platform| {
            let validator = |n| ListedValidator { key: key(n), platform, endpoint: String::new() };
            Change { validators: Some((1..4).map(validator).collect()), ..none(from_time) }
        };
        let code = |from_time, platforms: &[TeePlatform]| {
            let mut accepted = AcceptedCode { platforms: platforms.to_vec(), ..AcceptedCode::default() };
            accepted.code.allow(aevor_tee::registry::CodeIdentity::new(IntelSgx, vec![vec![7; 32]]));
            Change { tee: Some(accepted), ..none(from_time) }
        };
        assert!(node.stops(&[&list(5, IntelSgx)]).is_some(), "no SGX build is accepted");
        let (both, sgx, simulation) = (code(4, &[]), code(6, &[IntelSgx]), code(6, &[Simulation]));
        assert_eq!(node.stops(&[&both, &list(5, IntelSgx), &sgx]), None);
        assert!(node.stops(&[&both, &list(5, IntelSgx), &simulation]).is_some());
        assert!(node.stops(&[&both, &sgx, &list(7, IntelSgx)]).is_some(), "at 6 they still use the software TEE");
        assert_eq!(node.stops(&[&list(6, IntelSgx), &sgx]), None, "at the same height");
        // Everything else is up to those who decide, one validator alone included.
        let mut alone = list(5, Simulation);
        alone.validators.as_mut().unwrap().truncate(1);
        assert_eq!(node.stops(&[&alone]), None);

        // All networks but testnet begin with the hardware platforms only, and stay so: neither
        // naming the software TEE nor leaving out the list brings it in.
        node.set_permitted_platforms([IntelSgx].into());
        for platforms in [vec![IntelSgx, TeePlatform::Simulation], Vec::new()] {
            let change = Change { tee: Some(AcceptedCode { platforms, ..AcceptedCode::default() }), ..none(5) };
            assert_eq!(node.stops(&[&change]), Some("this network does not take the software TEE"));
        }
        assert!(node.stops(&[&Change { validators: Some(Vec::new()), ..none(5) }]).is_some());
    }

    #[test]
    fn a_commitment_stands_with_its_account_and_survives_a_restart() {
        let rules = |price| aevor_client::rules::SubnetRules {
            fee: aevor_config::economics::FeeConfig { base_fee_nano: price, min_gas_price_nano: price, fee_adjustment_bps: 0, ..Default::default() },
            permissioned: false,
            members: Vec::new(),
            commit_for: 1_000,
        };
        let folder = std::env::temp_dir().join(format!("aevor-commitment-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let (privacy, level) = (aevor_core::privacy::PrivacyLevel::Public, aevor_core::consensus::SecurityLevel::Minimal);
        let open = || NodeEngine::open(folder.clone(), Address([1; 32]), privacy, level).unwrap();
        let mut node = open();
        assert!(node.begin_subnet(("s".into(), "S".into()), rules(3)));
        let root = node.state_root();
        node.govern(account(7), Action::Commit { version: 1, until: 500 }).unwrap();
        node.keep();
        assert_ne!(node.state_root(), root, "the state root covers it, so clients can prove it");
        assert!(node.govern(account(7), Action::Commit { version: 1, until: 400 }).is_err(), "it has a longer one");
        assert!(node.note_punished((key(1), [5; 32])) && !node.note_punished((key(1), [5; 32])));
        let root = node.state_root();
        drop(node);
        let mut node = open();
        assert_eq!(node.state_root(), root);
        let kept = aevor_client::rules::Commitment { version: 1, until: 500 };
        assert_eq!((node.commitment_of(&account(7)), node.commitment_of(&account(8))), (Some(kept), None));
        assert!(!node.note_punished((key(1), [5; 32])), "nobody is punished twice for one thing, restart or not");
        // Dearer rules: only who committed keeps the old price.
        node.chain.rules.versions.push(aevor_client::rules::Version { from_time: 10, change: Hash256([1; 32]), subnet: Some(rules(9)) });
        let price = |node: &NodeEngine, n| node.chain.rules.price(node.commitment_of(&account(n)), 20, 9);
        assert_eq!((price(&node, 7), price(&node, 8)), (3, 9));
        node.chain.rules.ended_before = 2;
        assert_eq!(price(&node, 7), 9, "unless the change ends earlier commitments");
    }

    #[test]
    fn a_validator_that_leaves_a_subnet_can_take_its_money_out() {
        let mut node = node("leaves", &[]);
        let rules = aevor_client::rules::SubnetRules {
            fee: aevor_config::economics::FeeConfig::feeless(),
            permissioned: true,
            members: Vec::new(),
            commit_for: 0,
        };
        assert!(node.begin_subnet(("s".into(), "S".into()), rules));
        node.begin_with(node.seats_for((1..3).map(key))).unwrap();
        assert_eq!(node.standing(&account(2)), Standing::Member);
        node.chain.seats.next = Some(node.seats_for([key(1)]));
        node.chain.next_since = node.chain.height;
        for _ in 0..2 {
            assert_eq!(node.standing(&account(2)), Standing::Member, "until the change is final");
            node.go_on_to_the_next_height();
            node.turn_seats(false, true);
        }
        assert_eq!(node.standing(&account(1)), Standing::Member);
        assert_eq!(node.standing(&account(2)), Standing::Former);
        assert_eq!(node.standing(&account(3)), Standing::Stranger);
    }

    /// `29` §1.0l: whoever is out for broken hardware is not let in again by time or by stake.
    #[test]
    fn no_time_and_no_stake_ends_an_exclusion() {
        let all: Vec<_> = (1..5).map(|n| (n, 500, TeePlatform::Simulation)).collect();
        let mut node = node("jail", &all);
        node.set_epoch(100);
        punish(&mut node, 1, ViolationSeverity::Minor);
        assert_eq!(chosen(&node), [1, 2, 3, 4], "nobody is out for something minor");
        punish(&mut node, 2, ViolationSeverity::Serious);
        assert_eq!(chosen(&node), [1, 3, 4]);
        node.begin_with(node.seats_for((1..5).map(key))).unwrap();
        node.close_height(true, true);
        assert_eq!(node.seats().next.clone().unwrap().len(), 3, "at once, not with the next epoch");
        // A later, lighter punishment does not shorten it.
        punish(&mut node, 2, ViolationSeverity::Moderate);
        node.chain.time = u64::MAX - 1;
        assert_eq!(chosen(&node), [1, 3, 4]);
    }

    /// `29` §1.8a: nobody is pushed out because others have more stake.
    #[test]
    fn however_many_validators_there_are_all_of_them_are_in() {
        let mut node = node("many", &[]);
        for n in 0..300u32 {
            let key = aevor_crypto::signatures::Ed25519KeyPair::from_seed(std::array::from_fn(|i| n.to_le_bytes().get(i).copied().unwrap_or(1))).public_key_bytes();
            let account = PublicKey(key).to_address();
            node.fund(account, Amount(1_000));
            node.stake(account, Amount(100 + u128::from(n))).unwrap();
            node.offer(account, Offer { key, platform: TeePlatform::Simulation, endpoint: String::new() });
        }
        assert_eq!(node.choose_seats().unwrap().len(), 300);
    }
}
