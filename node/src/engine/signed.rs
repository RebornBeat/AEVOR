//! Who votes, and what can be proven to a client (`29` §1.8).
//!
//! The state names the validators and their votes. They change with each epoch: the
//! state of its first height, still signed by the old ones, names the new. So
//! whoever knows the first validators can follow. Whoever registers or unstakes
//! gains or loses its vote with the next epoch; until then its stake stays bound.
//! Only a validator that is punished loses its vote at once.

use std::collections::{BTreeMap, HashMap};

use aevor_client::trust::{AcceptedCode, BlockList, FreshLane, FreshOutcome, Handover, ProvenAnswer, ProvenBlock, Seat, Seats, SignedRoot, StateItem};
use aevor_core::primitives::{Address, Amount, Hash256, PublicKey};
use aevor_core::storage::AccountRecord;
use aevor_core::tee::TeePlatform;
use aevor_core::transaction::{SignedTransaction, StakePurpose, TransactionType};
use aevor_storage::merkle::StateTree;
use serde::{Deserialize, Serialize};

use super::{LaneRoundOutcome, NodeEngine, VerifiedLane};
use crate::{NodeError, NodeResult};

/// Someone who wants to be a validator and says how.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Offer {
    pub key: [u8; 32],
    pub platform: TeePlatform,
    pub endpoint: String,
}

/// The newest state the validators have signed. The engine itself is already one
/// height further.
pub(super) struct SignedState {
    tree: StateTree,
    /// What has been different there.
    replaced: HashMap<StateItem, Option<Vec<u8>>>,
    root: SignedRoot,
    blocks: BlockList,
    /// The lanes applied on it since: those of the next height.
    lanes: Vec<Applied>,
}

/// A lane kept for those who want to check what it did.
struct Applied {
    fresh: FreshLane,
    changed: Vec<aevor_storage::objects::ObjectRecord>,
    txs: super::LaneTxs,
    /// The objects after this lane alone, worked out when first asked for.
    after: std::sync::OnceLock<StateTree>,
}

impl Applied {
    /// The object as this lane left it, if it changed it, provable from the lane's
    /// evidence alone.
    fn object(
        &self,
        before: &StateTree,
        id: &aevor_core::primitives::ObjectId,
    ) -> Option<NodeResult<(FreshLane, aevor_core::storage::MerkleProof)>> {
        let record = self.changed.iter().rev().find(|record| record.metadata.id == *id)?;
        let after = self.after.get_or_init(|| {
            let mut tree = before.clone();
            self.changed.iter().for_each(|record| NodeEngine::object_into(&mut tree, record));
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

fn handover_record(height: u64) -> Vec<u8> {
    [b"handover:".as_slice(), &height.to_le_bytes()].concat()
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
    /// ([`Self::plan_seats`]); otherwise anyone could take over for nothing.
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

    /// Have these validators vote from `height` on. Only where no stake is needed,
    /// and every node must plan the same.
    ///
    /// # Errors
    /// The network is open to anyone with stake, or the height is too early.
    pub fn plan_seats(&mut self, height: u64, keys: Vec<[u8; 32]>) -> NodeResult<()> {
        let invalid = |reason: &str| NodeError::InvalidConfiguration {
            node_type: "validator_changes".to_string(),
            reason: reason.to_string(),
        };
        if self.is_open() {
            return Err(invalid("on this network validators join with `aevor validator register` and leave by unstaking"));
        }
        if height < 2 || keys.is_empty() {
            return Err(invalid("needs validators and a height from 2 on"));
        }
        self.planned_seats.insert(height, keys);
        Ok(())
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
        self.seal_genesis();
        self.keep();
        true
    }

    /// Begin a network with fees and members of its own (`29` §7, O-7: one that runs by
    /// itself). As with [`Self::begin_accepting`], only before its first height; later
    /// the answer is whether these are the ones it began with.
    pub fn begin_subnet(&mut self, name: (String, String), mut policy: crate::subnet::SubnetPolicy) -> bool {
        policy.permitted.sort_unstable();
        policy.permitted.dedup();
        let (name, policy) = (Some(name), Some(policy));
        if self.chain.height > 0 {
            return (&self.chain.subnet_name, &self.chain.subnet) == (&name, &policy);
        }
        (self.chain.subnet_name, self.chain.subnet) = (name, policy);
        self.subnet = self.chain.subnet.clone().unwrap_or_default();
        self.seal_genesis();
        self.keep();
        true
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

    /// Whether `sender` may send transactions here. Validators always may: they report
    /// each other's misbehaviour.
    pub(super) fn admits(&self, sender: &Address) -> bool {
        self.subnet.admits(*sender)
            || self.chain.seats.now.iter().any(|seat| PublicKey(seat.key).to_address() == *sender)
    }

    /// Accept other TEE code from `height` on. Until validators can vote on it (P-20),
    /// every operator plans the same; a node that does not is left behind there.
    pub fn plan_accepted(&mut self, height: u64, accepted: AcceptedCode) {
        self.planned_accepted.insert(height, accepted);
    }

    /// Stands for the changes this node has planned and not yet made. Nodes of one
    /// network should have the same.
    #[must_use]
    pub fn planned_changes(&self) -> [u8; 32] {
        let next = self.chain.height + 1;
        let seats: Vec<_> = self.planned_seats.range(next..).collect();
        let accepted: Vec<_> = self.planned_accepted.range(next..).collect();
        aevor_crypto::hash::Blake3Hash::hash(&bincode::serialize(&(seats, accepted)).unwrap_or_default()).0 .0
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
        if self.chain.subnet.is_some() {
            hasher.update(&bincode::serialize(&(&self.chain.subnet, &self.chain.subnet_name)).unwrap_or_default());
        }
        self.chain.genesis = hasher.finalize().0;
    }

    /// Note that `account` wants to be a validator.
    pub(super) fn offer(&mut self, account: Address, offer: Offer) {
        self.chain.offers.insert(account, offer);
    }

    #[cfg(test)]
    pub(crate) fn set_epoch(&mut self, blocks: u64) {
        self.chain.blocks_per_epoch = blocks;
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
    fn is_barred(&self, account: &Address) -> bool {
        self.chain.barred.get(account).is_some_and(|until| *until > self.chain.height)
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
            self.chain.height.saturating_add(epochs.saturating_mul(self.chain.blocks_per_epoch))
        };
        let account = PublicKey(record.validator.0).to_address();
        let bar = self.chain.barred.entry(account).or_default();
        *bar = until.max(*bar);
    }

    /// Those with an offer and enough stake.
    fn candidates(&self) -> impl Iterator<Item = (&Address, &Offer)> {
        self.chain.offers.iter().filter(|(account, _)| {
            self.ledger.own_stake(account) > Amount::ZERO
                && !self.is_barred(account)
                && self.total_backing(**account) >= self.chain.min_validator_stake
        })
    }

    /// The candidates with the most stake behind them, as many as the network
    /// allows. Those on a TEE platform with too few to check each other wait, unless
    /// there is only one validator in all.
    fn choose_seats(&self) -> Option<Vec<Seat>> {
        let mut chosen: Vec<_> = self.candidates().map(|(account, offer)| (self.weight(account), offer)).collect();
        chosen.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.key.cmp(&b.1.key)));
        chosen.truncate(self.chain.max_validators);
        if chosen.len() > 1 {
            let mut on = HashMap::<TeePlatform, usize>::new();
            for (_, offer) in &chosen {
                *on.entry(offer.platform).or_default() += 1;
            }
            chosen.retain(|(_, offer)| on[&offer.platform] >= self.chain.min_per_platform);
        }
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
    fn turn_seats(&mut self, punished: bool) {
        if let Some(next) = self.chain.seats.next.take() {
            for seat in &next {
                let account = PublicKey(seat.key).to_address();
                if let Some(offer) = self.chain.offers.get(&account) {
                    self.chain.validator_platforms.insert(account, offer.platform);
                }
            }
            self.chain.seats.now = next;
        }
        let height = self.chain.height;
        let planned = self.planned_seats.get(&(height + 1)).filter(|_| !self.is_open()).map(|keys| {
            let mut seats = self.seats_for(keys.iter().copied());
            seats.retain(|seat| !self.is_barred(&PublicKey(seat.key).to_address()));
            seats
        });
        let next = if planned.as_ref().is_some_and(|seats| !seats.is_empty()) {
            planned
        } else if self.is_open() && height.is_multiple_of(self.chain.blocks_per_epoch) {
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
        self.chain.seats.next = next.filter(|next| *next != self.chain.seats.now);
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
        let planned = self.planned_seats.range(self.chain.height..).flat_map(|(_, keys)| keys);
        for key in planned {
            peers.entry(*key).or_default();
        }
        peers
    }

    /// The end of every decided round: the block before goes into the list, and
    /// validators change. Before the state root is worked out.
    pub(super) fn close_height(&mut self, punished: bool) {
        let before = self.chain.height.saturating_sub(1);
        if let Some(block) = self.block_hash_at_height(before) {
            for (level, place, hash) in self.chain.blocks.add(before, block) {
                self.write_record(&block_list_record(level, place), &hash);
            }
        }
        self.turn_seats(punished);
        if let Some(accepted) = self.planned_accepted.get(&(self.chain.height + 1)).cloned() {
            self.accept(accepted);
        }
    }

    /// Commit a decided round of verified lanes. `root` is what its votes signed:
    /// the state as it is now, before the round. From then on it can be proven.
    ///
    /// # Errors
    /// The round does not apply, or the signed state is not this node's.
    pub fn commit_signed_round(&mut self, lanes: Vec<VerifiedLane>, root: SignedRoot) -> NodeResult<LaneRoundOutcome> {
        self.state.settle();
        if root.height != self.chain.height || root.state_root != self.state.root().0 || root.block_hash != self.newest_block() {
            return Err(failed("the validators have signed another state"));
        }
        let (tree, blocks) = (self.state.clone(), self.chain.blocks.clone());
        let mut replaced = HashMap::from([
            (StateItem::Validators, (!self.chain.seats.now.is_empty()).then(|| self.chain.seats.to_state())),
            (StateItem::Blocks, (blocks.count > 0).then(|| blocks.to_state())),
            (StateItem::Accepted, Some(self.chain.accepted().to_state())),
        ]);
        let mut round: aevor_client::trust::RoundLanes =
            lanes.iter().map(|v| (v.lane.attestation.producer.0, v.lane.digest())).collect();
        round.sort_unstable();
        let applied = lanes
            .iter()
            .map(|v| Applied {
                fresh: FreshLane {
                    lane_id: v.lane.lane_id,
                    attestation: v.lane.attestation.clone(),
                    delta_hash: v.lane.delta_hash(),
                    round: round.clone(),
                },
                changed: v.lane.delta.objects.iter().chain(&v.lane.delta.contract_code).cloned().collect(),
                txs: v.txs.clone(),
                after: std::sync::OnceLock::new(),
            })
            .collect();
        let outcome = self.as_one(|engine| {
            if engine.chain.seats.next.is_some() {
                let (area, key) = StateItem::Validators.key();
                let proof = tree.prove(area, &key, Some(&engine.chain.seats.to_state())).map_err(failed)?;
                let handover = Handover { answer: ProvenAnswer { proof, root: root.clone(), newer: None } };
                engine.write_record(&handover_record(root.height), &handover);
                engine.chain.handovers.push(root.height);
            }
            let mark = engine.ledger.mark();
            engine.replaced_objects = Some(HashMap::new());
            let outcome = engine.commit_round_within(lanes);
            let objects = engine.replaced_objects.take().unwrap_or_default();
            replaced.extend(objects.into_iter().map(|(id, state)| (StateItem::Object(id), state)));
            replaced.extend(engine.ledger.before(mark).into_iter().map(|(account, record)| {
                (StateItem::Account(account), account_state(&record))
            }));
            outcome
        })?;
        self.signed = Some(SignedState { tree, replaced, root, blocks, lanes: applied });
        Ok(outcome)
    }

    /// Something in the newest signed state, with its proof. `None` until the first
    /// height after a start is decided.
    ///
    /// # Errors
    /// The store cannot be read or does not match the state.
    pub fn proven(&self, item: &StateItem) -> NodeResult<Option<ProvenAnswer>> {
        let Some(signed) = &self.signed else { return Ok(None) };
        let value = match (signed.replaced.get(item), item) {
            (Some(replaced), _) => replaced.clone(),
            (None, StateItem::Object(id)) => self.executor.object(id).map_err(failed)?.map(|r| r.to_state()),
            (None, StateItem::Account(account)) => account_state(&self.ledger.record(account)),
            (None, StateItem::Validators | StateItem::Blocks | StateItem::Accepted) => None,
        };
        let (area, key) = item.key();
        let proof = signed.tree.prove(area, &key, value.as_deref()).map_err(failed)?;
        let newer = match item {
            StateItem::Object(id) => signed.lanes.iter().find_map(|lane| lane.object(&signed.tree, id)),
            _ => None,
        };
        Ok(Some(ProvenAnswer { proof, root: signed.root.clone(), newer: newer.transpose()? }))
    }

    /// A transaction of the newest height, with all that is needed to check it from
    /// the evidence of its lane.
    #[must_use]
    pub fn fresh_outcome(&self, hash: Hash256) -> Option<FreshOutcome> {
        let signed = self.signed.as_ref()?;
        let of = |lane: &&Applied| lane.txs.included.contains(&hash) || lane.txs.failed.iter().any(|(tx, _)| *tx == hash);
        let lane = signed.lanes.iter().find(of)?;
        let transaction = lane.txs.all.iter().find(|tx| tx.transaction.hash == hash)?.transaction.clone();
        Some(FreshOutcome {
            root: signed.root.clone(),
            lane: lane.fresh.clone(),
            transaction,
            included: lane.txs.included.clone(),
            failed: lane.txs.failed.clone(),
            events: lane.txs.events.clone(),
        })
    }

    /// The block at `height` with its proof; `None` if no signed state covers it.
    ///
    /// # Errors
    /// As [`Self::proven`], or a part of the list is missing.
    pub fn proven_block(&self, height: u64) -> NodeResult<Option<ProvenBlock>> {
        let Some(signed) = &self.signed else { return Ok(None) };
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
                let stored = self.executor.metadata_object(&block_list_record(level, place)).map_err(failed)?;
                stored.and_then(|bytes| bincode::deserialize(&bytes).ok())
            };
            beside.push(hash.ok_or_else(|| failed("a part of the list of blocks is missing"))?);
        }
        Ok(Some(ProvenBlock { block, root, older: Some((list.proof, beside)) }))
    }

    /// The first change of validators after `height`.
    #[must_use]
    pub fn handover_after(&self, height: u64) -> Option<Handover> {
        let at = self.chain.handovers.partition_point(|h| *h <= height);
        let bytes = self.executor.metadata_object(&handover_record(*self.chain.handovers.get(at)?)).ok().flatten()?;
        bincode::deserialize(&bytes).ok()
    }

    /// The height of the newest state clients can check answers against.
    #[must_use]
    pub fn signed_height(&self) -> Option<u64> {
        self.signed.as_ref().map(|signed| signed.root.height)
    }
}

/// An account as the state holds it; an empty one is not there.
fn account_state(record: &AccountRecord) -> Option<Vec<u8>> {
    (*record != AccountRecord::default()).then(|| bincode::serialize(record).unwrap_or_default())
}

/// Whether applying the transaction again tells what its lane does not carry.
pub(super) fn changes_registries(tx: &SignedTransaction) -> bool {
    matches!(tx.transaction.tx_type, TransactionType::Stake | TransactionType::Unstake | TransactionType::Slash)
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
    fn a_tee_platform_takes_part_once_it_has_enough_to_check_each_other() {
        use TeePlatform::{AmdSev, IntelSgx, Simulation};
        let all = [(1, 10, AmdSev), (2, 10, AmdSev), (3, 10, AmdSev), (4, 900, IntelSgx), (5, 10, Simulation), (6, 10, Simulation)];
        let mut node = node("platforms", &all);
        assert_eq!(chosen(&node), [1, 2, 3, 5, 6], "one alone waits, whatever its stake");
        node.chain.min_per_platform = 3;
        assert_eq!(chosen(&node), [1, 2, 3]);
        node.chain.min_per_platform = 4;
        assert_eq!(chosen(&node), [0u8; 0], "so everything stays as it is");
        let alone = self::node("alone", &all[3..4]);
        assert_eq!(chosen(&alone), [4], "a single validator is a network of its own");
    }

    #[test]
    fn jail_ends_and_exclusion_does_not_whatever_the_stake() {
        let all: Vec<_> = (1..5).map(|n| (n, 500, TeePlatform::Simulation)).collect();
        let mut node = node("jail", &all);
        node.set_epoch(100);
        punish(&mut node, 1, ViolationSeverity::Minor);
        assert_eq!(chosen(&node), [1, 2, 3, 4], "no jail for something minor");
        punish(&mut node, 1, ViolationSeverity::Moderate);
        punish(&mut node, 2, ViolationSeverity::Serious);
        assert_eq!(chosen(&node), [3, 4]);
        node.begin_with(node.seats_for((1..5).map(key))).unwrap();
        node.close_height(true);
        let next = node.seats().next.clone().unwrap();
        assert_eq!(next.len(), 2, "at once, not with the next epoch");
        node.chain.height = 14 * 100 - 1;
        assert_eq!(chosen(&node), [3, 4]);
        node.chain.height = 14 * 100;
        assert_eq!(chosen(&node), [1, 3, 4]);
        // A later, lighter punishment does not shorten an earlier one.
        punish(&mut node, 2, ViolationSeverity::Moderate);
        node.chain.height = u64::MAX - 1;
        assert_eq!(chosen(&node), [1, 3, 4]);
    }
}
