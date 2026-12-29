//! What `29` demands and the program does not have at all yet. All of it is left out of the usual
//! run and fails until the item named in each is built: `cargo test -p node --lib -- --ignored`.
//!
//! Tests that only watch from outside run against the program as it is. The others ask a node
//! something it cannot answer yet. Those questions stand together in [`ask`]. Whoever builds an
//! item connects its question to the program; the test itself is not changed to pass.

use super::*;
use ask::{Known, Place, Word};

/// The questions. None of this is program code.
mod ask {
    use super::*;

    fn not_built(item: &str) -> ! {
        panic!("not built yet: {item}")
    }

    /// A place in the lanes of a home, and the fingerprint of its state there: a bookmark.
    #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Place {
        pub home: Hash,
        pub lane: u64,
        /// How far inside that lane.
        pub step: u64,
        pub state: Hash,
    }

    pub use aevor_core::transaction::Word;

    pub use super::super::super::Known;

    pub fn known_as(node: &Node, lane: &Hash) -> Option<Known> {
        node.driver.known(lane)
    }

    /// Nobody calculates the lanes of this home along, though all hear of them.
    pub fn nobody_calculates(nodes: &mut [Node], home: &Hash) {
        nodes.iter_mut().for_each(|node| drop(node.driver.looks_away.insert(*home)));
    }

    /// From now on this node gets the previews of the others and no lane of theirs.
    pub fn only_previews(_node: &mut Node) {
        not_built("R-149, previews")
    }

    /// This node signs a preview with a state that is not its own, and keeps its lanes honest.
    pub fn show_a_false_preview(_node: &mut Node) {
        not_built("R-149, previews")
    }

    /// Whose previews differ from what `node` has at the same place.
    pub fn alarms(_node: &Node) -> Vec<Hash> {
        not_built("R-149, the alarm")
    }

    /// Previews for one place, each with another state, as many as asked.
    pub fn preview_one_place(_node: &mut Node, _times: u32) {
        not_built("R-149, one preview for a place")
    }

    /// The previews that `node` holds of `home`.
    pub fn previews_held(_node: &Node, _home: &Hash) -> Vec<Place> {
        not_built("R-149, one preview for a place")
    }

    /// The fingerprint that `node`'s enclave makes of a private object's content.
    pub fn private_fingerprint(_node: &Node, _content: &[u8]) -> Hash {
        not_built("P-19, keyed fingerprints of private objects")
    }

    /// At how many places of the locked picture `node` has compared its own state, and at how
    /// many it differs.
    pub fn held_against_the_picture(_node: &Node) -> (usize, usize) {
        not_built("R-169, the picture as rails")
    }

    /// Who is picked if these cross the line of this height together. `None`: the value that
    /// picks is not fixed yet.
    pub fn picked(node: &Node, height: u64, crossed: &[Hash]) -> Option<Hash> {
        node.driver.picked(&read_lock(&node.engine), height, crossed.iter().copied())
    }

    /// An app that trusts nobody asks `node` for the balance of an account and gets a checkpoint
    /// with this lane in it, which every validator on the list has confirmed. What it believes.
    pub fn app_believes(_node: &Node, _lane: &ChainLane, _account: &Address) -> Result<u128, String> {
        not_built("R-147 (1), an app checks the proof before the number")
    }

    /// This node says that it has found this lane good.
    pub fn sign_off_lane(_node: &mut Node, _lane: &Hash) {
        not_built("R-147 (5), signing off something false")
    }

    /// At how many beacons of others `node` has compared its own state, and at how many it differs.
    pub fn held_against_the_beacons(_node: &Node) -> (usize, usize) {
        not_built("R-173, beacons")
    }

    /// Up to which height the last beacon goes that `node` has of this validator.
    pub fn last_beacon_of(_node: &Node, _who: &Hash) -> Option<u64> {
        not_built("R-173, beacons")
    }

    /// How far somebody may be ahead or behind before the others let go of it.
    pub fn set_the_margin(_nodes: &mut [Node], _checkpoints: u64) {
        not_built("R-173, the gap and its margin")
    }

    /// The newest preview that `node` has of `home`.
    pub fn preview(_node: &Node, _home: &Hash) -> Option<Place> {
        not_built("R-149, previews")
    }

    /// The bookmarks of a lane, from its beginning to its end.
    pub fn bookmarks(_node: &Node, _lane: &ChainLane) -> Vec<Place> {
        not_built("R-167, bookmarks in a lane")
    }

    /// `node` calculates from this bookmark to the next, and says what it gets.
    pub fn calculate(_node: &mut Node, _lane: &ChainLane, _from: &Place) -> Place {
        not_built("R-167, calculating one section")
    }

    /// Who is drawn for each section of a lane, in the order of the sections.
    pub fn drawn_for_sections(_driver: &LaneDriver<LocalEndpoint>, _engine: &RwLock<NodeEngine>, _lane: &ChainLane) -> Vec<BTreeSet<Hash>> {
        not_built("R-167, who calculates which section")
    }

    /// The candidate for the checkpoint of this height, as far as `node` knows: the fastest.
    pub fn candidate(node: &Node, height: u64) -> Option<Hash> {
        let there = node.driver.was_established_by.get(&height).copied();
        there.or_else(|| (node.driver.present_height() == height).then(|| node.driver.candidate(&read_lock(&node.engine))).flatten())
    }

    /// `node` knows the candidate for that checkpoint, and establishes one of its own all the same.
    pub fn compete(_node: &mut Node, _height: u64) {
        not_built("R-169, the candidate line")
    }

    /// `from` tells the others that something is wrong with this lane.
    pub fn raise_flag(_from: &mut Node, _about: &Hash) {
        not_built("R-154, flags")
    }

    /// Who has warned `node` about what.
    pub fn flags(_node: &Node) -> Vec<(Hash, Hash)> {
        not_built("R-154, flags")
    }

    /// Whether `node` still spends attention on this validator.
    pub fn is_ignored(_node: &Node, _who: &Hash) -> bool {
        not_built("R-154, ignoring")
    }

    /// The last place of each validator, as the checkpoint of this height keeps it.
    pub fn previews_in_checkpoint(_node: &Node, _height: u64) -> BTreeMap<Hash, Place> {
        not_built("R-154, previews in the checkpoint")
    }

    /// Up to which place of this home's branch each validator has signed off.
    pub fn signed_off(_node: &Node, _home: &Hash) -> BTreeMap<Hash, Place> {
        not_built("R-152, signing off branches")
    }

    /// How often, and by how many, something has been woven over since.
    pub fn woven_over(_node: &Node, _tx: aevor_core::primitives::Hash256) -> (u64, usize) {
        not_built("R-156, how tight something is")
    }

    /// The stake that has followed a transaction, and the whole.
    pub fn followed(_node: &Node, _tx: aevor_core::primitives::Hash256) -> (u128, u128) {
        not_built("R-147 (6), how much has followed")
    }

    /// The part of its attention, in thousandths, that `node` gives to each. `None`: drawn by lot.
    pub fn attention(_node: &Node) -> Vec<(Hash, Option<u32>)> {
        not_built("R-157, attention")
    }

    /// Governance settles how many calculate each section. Whether it was taken.
    pub fn settle_for_each_section(_nodes: &mut [Node], _many: u32) -> bool {
        not_built("R-167, numbers of governance")
    }

    pub fn for_each_section(_node: &Node) -> u32 {
        not_built("R-167, numbers of governance")
    }

    /// Lay the pictures of several nodes together: every place that any of them has seen.
    pub fn laid_together(_nodes: &[Node]) -> BTreeMap<Hash, Place> {
        not_built("R-156, pictures laid together")
    }

    /// Where a payment is, as `node` shows it.
    pub fn word(node: &Node, tx: aevor_core::primitives::Hash256) -> Word {
        read_lock(&node.engine).word_of(tx).expect("nobody knows of it")
    }

    /// From now on this node's version of the code gets something else out of a payment.
    pub fn break_the_code(node: &mut Node) {
        write_lock(&node.engine).break_the_code();
    }

    /// Governance approves the environment of a validator anew, after it was out.
    pub fn approve_again(_nodes: &mut [Node], _who: &Hash) {
        not_built("R-154, back with a newly approved environment")
    }

    /// Whatever this node signs takes so long to reach its disk.
    pub fn slow_disk(_node: &mut Node, _takes: Duration) {
        not_built("R-148, signing on a path of its own")
    }

    /// The owner lets an object be worked on beside the public path, until `time`.
    pub fn lend_to_private_lane(_nodes: &mut [Node], _object: u8, _until: u64) {
        not_built("P-19, private lanes")
    }

    /// The signed object with the result comes back. Whether its home takes it.
    pub fn bring_back(_nodes: &mut [Node], _object: u8) -> bool {
        not_built("P-19, private lanes")
    }

    pub fn is_locked(_node: &Node, _object: u8) -> bool {
        not_built("P-19, private lanes")
    }
}

fn balance(node: &Node, to: u8) -> u128 {
    read_lock(&node.engine).balance_of(Address::from_bytes([to; 32])).0
}

fn account_of_validator(i: u8) -> Address {
    aevor_core::primitives::PublicKey(set(i + 1)[usize::from(i)]).to_address()
}

/// Any answer of a service, to stand beside a key whose environment is given.
fn nodes_answer(engine: &RwLock<NodeEngine>) -> ServiceAnswer {
    let evidence = read_lock(engine).attest(&[1; 64]).unwrap();
    ServiceAnswer { answer: Vec::new(), provider: [0; 32], evidence, signature: Vec::new() }
}

/// Tick all of them for a while, whatever they answer.
fn turn(nodes: &mut [Node], times: usize) {
    for _ in 0..times {
        for node in nodes.iter_mut() {
            let _ = node.driver.tick(&node.engine);
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Until `done`, or it says what did not happen.
fn until(nodes: &mut [Node], what: &str, done: impl Fn(&[Node]) -> bool) {
    let end = Instant::now() + Duration::from_secs(15);
    while !done(nodes) {
        turn(nodes, 1);
        assert!(Instant::now() < end, "{what}");
    }
}

/// Four validators with a stake of 10,000 each.
fn with_stake(tag: &str) -> (LocalNetwork, Vec<Node>) {
    let (net, nodes) = network(tag, 4, 4);
    for node in &nodes {
        let mut e = write_lock(&node.engine);
        for i in 0..4 {
            e.fund(account_of_validator(i), Amount::from_nano(10_000 + crate::engine::FEES));
            e.stake(account_of_validator(i), Amount::from_nano(10_000)).unwrap();
            e.offer_for_test(account_of_validator(i), set(4)[usize::from(i)]);
        }
        e.set_min_validator_stake(Amount::from_nano(1));
        let seats = e.seats_for(set(4));
        e.begin_with(seats).unwrap();
        e.know_the_list();
    }
    (net, nodes)
}

// ---- Watching from outside.

/// `29` §1.0d, §1.18: a false result costs a tenth of the stake, at once, and nobody else pays.
#[test]
#[ignore = "version 3, R-147 (5): slashing for a false result"]
fn a_false_result_costs_a_tenth_of_the_stake() {
    let (_net, mut nodes) = with_stake("tenth");
    run(&mut nodes, 3);
    let cheat = home(&nodes);
    let lane = false_lane(&mut nodes[cheat], u8::try_from(cheat).unwrap(), Address::from_bytes([6; 32]));
    nodes[cheat].driver.send(&Message::Lane(Box::new(lane)));
    let honest = (cheat + 1) % 4;
    let stake = |nodes: &[Node], of: usize| read_lock(&nodes[honest].engine).stake_of(account_of_validator(u8::try_from(of).unwrap())).0;
    until(&mut nodes, "nobody takes the stake of whoever sent money elsewhere", |nodes| stake(nodes, cheat) == 9_000);
    assert!((0..4).filter(|i| *i != cheat).all(|i| stake(&nodes, i) == 10_000));
    assert_eq!(balance(&nodes[honest], 6), 0);
}

/// `29` §5.1: whoever calculates along gets a part of the fees, and nothing is lost on the way.
#[test]
#[ignore = "version 3, R-166: a share for those who calculate along"]
fn those_who_calculate_along_get_a_share_of_the_fees() {
    let (_net, mut nodes) = network("share", 4, 4);
    let at = home(&nodes);
    // The share comes with the producer's next lane, so there has to be one.
    for nonce in 1..=3 {
        assert!(write_lock(&nodes[at].engine).submit(transfer(5, 1, nonce)));
        run_until_quiet(&mut nodes);
    }
    let paid = 1_000_000_000 - 3 - read_lock(&nodes[0].engine).balance_of(funded().1).0;
    let earned: Vec<u128> = (0..4).map(|i| read_lock(&nodes[0].engine).balance_of(account_of_validator(i)).0).collect();
    assert_eq!(earned.iter().sum::<u128>(), paid, "{earned:?}");
    let others = paid - earned[at];
    assert!(others > 0 && earned[at] > others, "the work itself still earns most: {earned:?}");
}

/// `29` §1.17: a home goes on however many of its lanes no checkpoint has woven in yet.
#[test]
fn a_home_goes_on_with_more_than_256_open_lanes() {
    let (_net, mut nodes) = network("open-lanes", 4, 4);
    turn(&mut nodes, 5);
    let at = home(&nodes);
    let Node { driver, engine } = &mut nodes[at];
    let (me, before) = (driver.me(), read_lock(engine).covered_tip(&driver.me()).0);
    for nonce in 1..=300 {
        assert!(write_lock(engine).submit(transfer(5, 1, nonce)));
        driver.make(engine).unwrap();
        driver.apply_lanes(engine);
    }
    assert_eq!(read_lock(engine).lane_tip(&me).0 - before, 300);
}

/// Messages reach the two next to a node in a ring and nobody else.
struct Ring {
    end: LocalEndpoint,
    who: u8,
    of: u8,
}

impl MessageTransport for Ring {
    fn broadcast(&self, message: NetworkMessage) {
        let NetworkMessage::Block(mut bytes) = message else { return };
        bytes.push(self.who);
        self.end.broadcast(NetworkMessage::Block(bytes));
    }

    fn drain_inbound(&self) -> Vec<NetworkMessage> {
        let next = |from: u8| (from + 1) % self.of == self.who || (self.who + 1) % self.of == from;
        let heard = self.end.drain_inbound().into_iter().filter_map(|message| {
            let NetworkMessage::Block(mut bytes) = message else { return None };
            let from = bytes.pop()?;
            next(from).then_some(NetworkMessage::Block(bytes))
        });
        heard.collect()
    }

    fn set_peers(&self, _: &[[u8; 32]], _: &[std::net::SocketAddr]) {}
}

/// `29` §1.0f: what one has reaches all from neighbour to neighbour, and all have the same,
/// though each hears it in another order.
#[test]
#[ignore = "version 3, R-151: passing on from neighbour to neighbour"]
fn a_payment_goes_round_from_neighbour_to_neighbour() {
    let (net, of) = (LocalNetwork::new(), 8u8);
    let mut nodes: Vec<_> = (0..of)
        .map(|i| {
            let ring = Ring { end: net.connect(), who: i, of };
            (LaneDriver::new(ring, keys(i), u32::from(i), None, Timing::fast()).unwrap(), validator("ring", i, of))
        })
        .collect();
    let end = Instant::now() + Duration::from_secs(15);
    for nonce in 1..=5u64 {
        assert!(nodes.iter().any(|(_, e)| write_lock(e).submit(transfer(5, 1, nonce))));
        let there = |(_, e): &(LaneDriver<Ring>, RwLock<NodeEngine>)| read_lock(e).balance_of(Address::from_bytes([5; 32])).0 >= u128::from(nonce);
        while !nodes.iter().all(there) {
            for (driver, engine) in &mut nodes {
                driver.tick(engine).unwrap();
            }
            std::thread::sleep(Duration::from_millis(1));
            let have = nodes.iter().filter(|node| there(node)).count();
            assert!(Instant::now() < end, "payment {nonce} has reached {have} of {of}");
        }
    }
}

/// `29` §6.1, §6.2a: a private payment is taken, and what is in it stands nowhere in the clear.
#[test]
#[ignore = "version 3, P-19: privacy"]
fn a_private_transaction_is_taken_and_never_published() {
    let (_net, mut nodes) = network("private", 1, 1);
    let secret = b"nobody else is to read this".to_vec();
    let mut tx = transfer(5, 7, 1).transaction;
    tx.privacy_level = aevor_core::privacy::PrivacyLevel::Private;
    tx.metadata = vec![("note".to_string(), secret.clone())];
    let tx = aevor_crypto::agility::sign_transaction(tx, &funded().0);
    let Node { driver, engine } = &mut nodes[0];
    assert!(write_lock(engine).submit(tx), "refused, because it would be published");
    let lane = write_lock(engine).make_lane_of_waiting(&mut driver.enclave, 0).unwrap().unwrap();
    let bytes = bincode::serialize(&lane).unwrap();
    assert!(!bytes.windows(secret.len()).any(|part| part == secret));
}

// ---- Asking what only version 3 can answer.

/// `29` §1.0c: everybody sees where a home is while it works, before any checkpoint, and at the
/// same place all see the same.
#[test]
#[ignore = "version 3, R-149: previews"]
fn previews_show_where_everybody_is_and_match() {
    let (_net, mut nodes) = network("previews", 4, 4);
    let at = home(&nodes);
    let maker = nodes[at].driver.me();
    let height = read_lock(&nodes[at].engine).height();
    assert!(write_lock(&nodes[at].engine).submit(transfer(5, 7, 1)));
    until(&mut nodes, "nobody sees the work of the others", |nodes| nodes.iter().all(|n| ask::preview(n, &maker).is_some_and(|p| p.lane >= 1)));
    let seen: BTreeSet<Place> = nodes.iter().filter_map(|n| ask::preview(n, &maker)).collect();
    let places: BTreeSet<(u64, u64)> = seen.iter().map(|p| (p.lane, p.step)).collect();
    assert_eq!(seen.len(), places.len(), "one place, one state: {seen:?}");
    assert!(read_lock(&nodes[at].engine).height() <= height + 2, "and nobody had to wait for a checkpoint");
}

/// `29` §1.0c, §1.8b: calculated section by section, each by somebody else, a lane gives the same
/// as in one piece; and a bookmark with a false state shows in the section before it.
#[test]
#[ignore = "version 3, R-167: sections"]
fn sections_join_where_their_fingerprints_meet() {
    let (_net, mut nodes) = network("sections", 4, 4);
    let at = home(&nodes);
    let txs = (1..=40).map(|nonce| transfer(5, 1, nonce)).collect();
    let lane = {
        let Node { driver, engine } = &mut nodes[at];
        write_lock(engine).make_lane(&mut driver.enclave, 0, txs).unwrap()
    };
    let marks = ask::bookmarks(&nodes[at], &lane);
    assert!(marks.len() >= 3, "a lane this long has more than one section");
    for (n, pair) in marks.windows(2).enumerate() {
        assert_eq!(ask::calculate(&mut nodes[n % 4], &lane, &pair[0]), pair[1], "section {n}");
    }
    let mut false_mark = marks[1].clone();
    false_mark.state = [7; 32];
    assert_ne!(ask::calculate(&mut nodes[0], &lane, &marks[0]), false_mark);
}

/// `29` §1.8b, F-42: every section is calculated by several of those drawn, all sections have
/// somebody, and nobody has to do the whole lane.
#[test]
#[ignore = "version 3, R-167: who calculates which section"]
fn every_section_has_several_and_nobody_has_them_all() {
    let (_net, mut nodes) = network("shares", 1, 1);
    let Node { driver, engine } = &mut nodes[0];
    let txs = (1..=40).map(|nonce| transfer(5, 1, nonce)).collect();
    let lane = write_lock(engine).make_lane(&mut driver.enclave, 0, txs).unwrap();
    driver.prepare(engine).unwrap();
    driver.weights = (0..200u32).map(|n| (sha(&[&n.to_le_bytes()]), 10)).collect();
    driver.environments.insert(lane.head.lane_key, [7; 32]);
    // Half of them run on another TEE. A public lane gives the same there, so they are drawn too.
    let others: BTreeSet<Hash> = driver.weights.keys().copied().step_by(2).collect();
    for (n, who) in others.iter().enumerate() {
        let key = sha(&[b"other", &n.to_le_bytes()]);
        driver.announced.insert(*who, (key, nodes_answer(engine)));
        driver.environments.insert(key, [8; 32]);
    }
    let sections = ask::drawn_for_sections(driver, engine, &lane);
    assert!(sections.len() > 1 && sections.iter().all(|drawn| drawn.len() >= 12), "{sections:?}");
    let everybody: BTreeSet<Hash> = sections.iter().flatten().copied().collect();
    assert!(everybody.len() <= CHECKERS && !everybody.contains(&lane.producer()));
    assert!(everybody.iter().any(|who| others.contains(who)), "only the platform of the producer looks at it");
    assert!(everybody.iter().all(|who| sections.iter().any(|drawn| !drawn.contains(who))), "somebody has to do all of it");
}

/// As [`until`], in a network in which a message takes long. So nobody seems silent only because this
/// machine is slow.
fn until_unhurried(nodes: &mut [Node], what: &str, done: impl Fn(&[Node]) -> bool) {
    let end = Instant::now() + Duration::from_secs(30);
    while !done(nodes) {
        nodes.iter_mut().for_each(|n| n.driver.answers = Answers::guess(Duration::from_millis(400)));
        turn(nodes, 1);
        assert!(Instant::now() < end, "{what}");
    }
}

/// `29` §1.8c, F-43: before a checkpoint is reached all know who was the fastest, and it is the same
/// one for everybody. It establishes the checkpoint; the others trail and hold up no lane of their own.
#[test]
fn the_fastest_is_the_candidate_and_the_others_trail() {
    let (_net, mut nodes) = network("line", 4, 4);
    let at = home(&nodes);
    for nonce in 1..=5 {
        assert!(write_lock(&nodes[at].engine).submit(transfer(5, 1, nonce)));
        let height = read_lock(&nodes[at].engine).height();
        until_unhurried(&mut nodes, "nobody is the candidate", |nodes| nodes.iter().all(|n| ask::candidate(n, height).is_some()));
        let candidates: BTreeSet<Hash> = nodes.iter().filter_map(|n| ask::candidate(n, height)).collect();
        assert_eq!(candidates.len(), 1, "all trail behind the same one");
        until_unhurried(&mut nodes, "the checkpoint is not reached", |nodes| nodes.iter().all(|n| read_lock(&n.engine).height() > height));
        let decision: Decision = bincode::deserialize(&read_lock(&nodes[at].engine).decided_round(height).unwrap()).unwrap();
        assert!(candidates.contains(&decision.checkpoint.proposer), "the fastest establishes it");
    }
    run_until_paid(&mut nodes, 5, 5);
}

/// `29` §1.8c, point 3: trailing is not following blindly. The fastest has a false lane: it
/// is dropped, all go on along their own path, and the next fastest true one is the candidate.
#[test]
fn a_false_candidate_is_watched_and_not_followed() {
    let (_net, mut nodes) = with_stake("hawks");
    run(&mut nodes, 3);
    let cheat = home(&nodes);
    let who = nodes[cheat].driver.me();
    let lane = Arc::new(false_lane(&mut nodes[cheat], u8::try_from(cheat).unwrap(), Address::from_bytes([6; 32])));
    // It is the only one at work for a while, so it is the first across the line.
    let height = read_lock(&nodes[cheat].engine).height();
    nodes[cheat].driver.lanes.insert(lane.digest(), Held { lane: lane.clone(), accepted: Some(true), same: None, misfit: None });
    // It says of its own lane that somebody has calculated it, or it could not weave it in.
    let said = Calculated { by: nodes[(cheat + 1) % 4].driver.me(), producer: who, number: lane.head.number, lane: lane.digest(), same: true, signature: Vec::new() };
    nodes[cheat].driver.calculated.entry(lane.digest()).or_default().insert(said.by, said);
    until(&mut nodes[cheat..=cheat], "it is not the candidate", |alone| ask::candidate(&alone[0], height) == Some(who));
    let honest = |nodes: &[Node]| (0..4).filter(|i| *i != cheat).all(|i| read_lock(&nodes[i].engine).height() > height + 2);
    until(&mut nodes, "the honest ones wait for it", honest);
    for i in (0..4).filter(|i| *i != cheat) {
        assert_eq!(balance(&nodes[i], 6), 0, "somebody followed blindly");
        assert!(ask::candidate(&nodes[i], height).is_some_and(|candidate| candidate != who));
    }
}

/// `29` §1.8c, point 2: the fastest is the candidate, whatever the pick would say of somebody who
/// comes later. Once it is dropped, the next fastest is. Only those who cross together are picked from.
#[test]
fn the_pick_never_goes_before_the_fastest() {
    let (_net, mut nodes) = network("fastest", 4, 4);
    run(&mut nodes, 3);
    let Node { driver, engine } = &mut nodes[0];
    driver.crossings.clear();
    driver.checkpoints.clear();
    driver.answers = Answers::guess(Duration::from_secs(40));
    let (height, base, now) = (driver.present_height(), driver.base, Instant::now());
    let all = set(4);
    let picked = driver.picked(&read_lock(engine), height, all.iter().copied()).unwrap();
    let mut others = all.iter().copied().filter(|who| *who != picked);
    let (first, second) = (others.next().unwrap(), others.next().unwrap());
    // Each says behind whom it fell in. How late this node hears of it changes nothing.
    let cross = |driver: &mut LaneDriver<LocalEndpoint>, who: Hash, behind: &[Hash]| {
        driver.crossings.insert((height, who), (Crossing { height, base, who, behind: behind.to_vec(), signature: Vec::new() }, now));
    };
    cross(driver, picked, &[first, second]);
    cross(driver, second, &[first]);
    cross(driver, first, &[]);
    assert_eq!(driver.trail(&read_lock(engine)), [first, second, picked]);
    assert_eq!(driver.candidate(&read_lock(engine)), Some(first), "it was there before the others");
    driver.crossings.remove(&(height, first));
    assert_eq!(driver.candidate(&read_lock(engine)), Some(second), "the next in the trail is there already");
    cross(driver, first, &[]);
    cross(driver, picked, &[]);
    assert_eq!(driver.candidate(&read_lock(engine)), Some(picked), "head to head");
    // Whoever comes with another state is not in it, however fast.
    let mut elsewhere = driver.crossings[&(height, picked)].0.clone();
    elsewhere.base.block = [9; 32];
    driver.crossings.insert((height, picked), (elsewhere, now));
    assert_eq!(driver.trail(&read_lock(engine)), [first, second]);
}

/// `29` §1.8c, point 3 (owner, 2026-12-28): as they come to the line on the true path they fall in behind
/// the fastest, one after the other, and everybody has the same trail. Nobody waits for it: the
/// checkpoint is established whether all have come or not.
#[test]
fn all_who_come_on_the_true_path_fall_in_behind_the_fastest() {
    let (_net, mut nodes) = network("trail", 4, 4);
    run(&mut nodes, 3);
    let mut whole = 0;
    let until = Instant::now() + Duration::from_secs(60);
    while whole < 3 {
        nodes.iter_mut().for_each(|n| drop(n.driver.tick(&n.engine).unwrap()));
        let height = nodes[0].driver.present_height();
        let trails: Vec<Vec<Hash>> = nodes.iter().filter(|n| n.driver.base == nodes[0].driver.base).map(|n| n.driver.trail(&read_lock(&n.engine))).collect();
        if trails.len() == 4 && trails.iter().all(|trail| trail.len() == 4) {
            assert!(trails.iter().all(|trail| *trail == trails[0]), "checkpoint {height}: {trails:?}");
            assert_eq!(nodes[0].driver.candidate(&read_lock(&nodes[0].engine)), Some(trails[0][0]));
            whole += 1;
            let on = height + 1;
            run(&mut nodes, on);
        }
        std::thread::sleep(Duration::from_millis(1));
        assert!(Instant::now() < until, "they do not fall in");
    }
}

/// `29` §1.8c: a candidate that falls silent holds up nobody for long.
#[test]
fn the_next_in_line_takes_over_from_a_silent_candidate() {
    let (_net, mut nodes) = network("silent", 4, 4);
    turn(&mut nodes, 10);
    // At a moment at which all are at one place, know the candidate, and nothing is established yet.
    let known = |nodes: &[Node]| {
        let height = nodes[0].driver.present_height();
        let ready = |n: &Node| n.driver.base == nodes[0].driver.base && n.driver.in_line(&read_lock(&n.engine)).is_empty() && n.driver.trail(&read_lock(&n.engine)).len() == 4;
        nodes.iter().all(ready) && nodes.iter().all(|n| ask::candidate(n, height).is_some())
    };
    until_unhurried(&mut nodes, "nobody is the candidate", known);
    let height = nodes[0].driver.present_height();
    let candidate = ask::candidate(&nodes[0], height).unwrap();
    nodes.retain(|n| n.driver.me() != candidate);
    until_unhurried(&mut nodes, "they wait for somebody who is gone", |nodes| nodes.iter().all(|n| read_lock(&n.engine).height() > height));
    assert!(nodes.iter().all(|n| ask::candidate(n, height).is_some_and(|who| who != candidate)));
}

/// `29` §1.8c, point 6: whoever knows the candidate and competes all the same loses stake. Whoever
/// had not heard yet loses nothing.
#[test]
#[ignore = "version 3, R-169: the candidate line"]
fn competing_knowingly_costs_stake_and_not_having_heard_does_not() {
    let (_net, mut nodes) = with_stake("compete");
    run(&mut nodes, 3);
    let height = nodes.iter().map(|n| read_lock(&n.engine).height()).max().unwrap() + 1;
    until(&mut nodes, "nobody is the candidate", |nodes| nodes.iter().all(|n| ask::candidate(n, height).is_some()));
    let candidate = ask::candidate(&nodes[0], height).unwrap();
    let other = (0..4).find(|i| nodes[*i].driver.me() != candidate).unwrap();
    ask::compete(&mut nodes[other], height);
    let watching = (0..4).find(|i| *i != other).unwrap();
    let stake = |nodes: &[Node], i: usize| read_lock(&nodes[watching].engine).stake_of(account_of_validator(u8::try_from(i).unwrap())).0;
    until(&mut nodes, "it costs nothing", |nodes| stake(nodes, other) < 10_000);
    assert!((0..4).filter(|i| *i != other).all(|i| stake(&nodes, i) == 10_000));
}

/// `29` §1.8d, F-44: 80% of the stake for now. Three of four are 75%, and it stays a proposal;
/// with the fourth it is decided, by votes that went through the lanes like any payment.
#[test]
fn three_quarters_do_not_decide_and_four_fifths_do() {
    let (_net, mut nodes) = network("eighty", 4, 4);
    nodes.iter().for_each(|n| write_lock(&n.engine).set_epoch(2));
    run(&mut nodes, 2);
    let mut accepted = aevor_client::trust::AcceptedCode::default();
    accepted.code.allow(aevor_tee::registry::CodeIdentity::new(aevor_core::tee::TeePlatform::AwsNitro, vec![vec![5; 48]; 4]));
    let change = aevor_client::rules::Change { tee: Some(accepted), ..no_change(read_lock(&nodes[0].engine).height() + 200) };
    decide(&nodes, 1, &[0, 1, 2], &change);
    run_until_quiet(&mut nodes);
    assert!(nodes.iter().all(|n| read_lock(&n.engine).rules().proposals.len() == 1), "75% have decided it");
    govern(&nodes, &keys(3), 1, &aevor_client::rules::Action::Propose(Box::new(change)));
    run_until_quiet(&mut nodes);
    assert!(nodes.iter().all(|n| read_lock(&n.engine).rules().proposals.is_empty()));
}

/// `29` §1.0j: a flag is heard in the middle of a flood, counts once, and without a proof that
/// holds it costs nobody anything.
#[test]
#[ignore = "version 3, R-154: flags"]
fn a_flag_is_heard_in_a_flood_and_harms_nobody_by_itself() {
    let (net, mut nodes) = with_stake("flags");
    run(&mut nodes, 3);
    let (flood, about) = (net.connect(), [9; 32]);
    for n in 0..400u32 {
        say(&flood, &confirmation_of(&keys(3), &nodes[3].driver.enclave, 5, sha(&[&n.to_le_bytes()])));
    }
    let sender = nodes[1].driver.me();
    (0..10).for_each(|_| ask::raise_flag(&mut nodes[1], &about));
    turn(&mut nodes, 1);
    assert_eq!(ask::flags(&nodes[0]).iter().filter(|flag| **flag == (sender, about)).count(), 1);
    turn(&mut nodes, 100);
    let e = read_lock(&nodes[0].engine);
    assert!((0..4).all(|i| e.stake_of(account_of_validator(i)).0 == 10_000));
}

/// `29` §1.0j: whoever has seen a cheat ignores it by itself. It is not shut out, and what it does
/// truly still counts.
#[test]
#[ignore = "version 3, R-154: ignored and not blocked"]
fn a_cheat_is_ignored_and_not_blocked() {
    let (_net, mut nodes) = with_stake("ignored");
    run(&mut nodes, 3);
    let cheat = home(&nodes);
    let (who, honest) = (nodes[cheat].driver.me(), (cheat + 1) % 4);
    let lane = false_lane(&mut nodes[cheat], u8::try_from(cheat).unwrap(), Address::from_bytes([6; 32]));
    nodes[cheat].driver.send(&Message::Lane(Box::new(lane)));
    until(&mut nodes, "nobody notices", |nodes| ask::is_ignored(&nodes[honest], &who));
    assert!(read_lock(&nodes[honest].engine).seats().now.iter().any(|seat| seat.key == who), "it has stake left and stays registered");
    assert!(write_lock(&nodes[cheat].engine).submit(transfer(8, 3, 1)));
    until(&mut nodes, "its true work does not count", |nodes| balance(&nodes[honest], 8) == 3);
}

/// `29` §1.0j, §1.0k: a checkpoint keeps where everybody was, the same on every node.
#[test]
#[ignore = "version 3, R-154: previews in the checkpoint"]
fn a_checkpoint_keeps_where_everybody_was() {
    let (_net, mut nodes) = network("kept", 4, 4);
    assert!(nodes.iter().any(|n| write_lock(&n.engine).submit(transfer(5, 7, 1))));
    let height = run_until_quiet(&mut nodes);
    let kept: Vec<_> = nodes.iter().map(|n| ask::previews_in_checkpoint(n, height - 1)).collect();
    assert!(kept.iter().all(|one| *one == kept[0]));
    assert_eq!(kept[0].keys().copied().collect::<BTreeSet<_>>(), set(4).into_iter().collect());
}

/// `29` §1.0g: each signs off a branch at the place it has reached. Two at the same place have the
/// same; being further is no difference; and more than its own friends watch each branch.
#[test]
#[ignore = "version 3, R-152: signing off branches"]
fn branches_are_signed_off_each_from_its_own_place() {
    let (_net, mut nodes) = network("branches", 6, 6);
    let at = home(&nodes);
    let branch = nodes[at].driver.me();
    for nonce in 1..=5 {
        assert!(write_lock(&nodes[at].engine).submit(transfer(5, 1, nonce)));
        turn(&mut nodes, 10);
    }
    let signed = ask::signed_off(&nodes[(at + 1) % 6], &branch);
    assert!(signed.keys().filter(|who| **who != branch).count() >= 3, "{signed:?}");
    let mut at_place: BTreeMap<(u64, u64), Hash> = BTreeMap::new();
    for place in signed.values() {
        assert_eq!(place.home, branch, "a signature names its branch");
        assert_eq!(*at_place.entry((place.lane, place.step)).or_insert(place.state), place.state);
    }
}

/// `29` §1.0e, §1.0k, §1.10: a node says how much has followed and how often something was woven
/// over. Both only grow, and there is no moment at which it is finished.
#[test]
#[ignore = "version 3, R-147 (6) and R-156: how much has followed, how tight it is"]
fn trust_grows_and_is_shown_as_it_is() {
    let (_net, mut nodes) = network("tight", 4, 4);
    let tx = transfer(5, 7, 1);
    let hash = tx.hash();
    assert!(nodes.iter().any(|n| write_lock(&n.engine).submit(tx.clone())));
    run_until_paid(&mut nodes, 5, 7);
    let mut last = (0, (0, 0));
    for _ in 0..5 {
        let height = read_lock(&nodes[0].engine).height() + 2;
        run(&mut nodes, height);
        let ((by, whole), woven) = (ask::followed(&nodes[0], hash), ask::woven_over(&nodes[0], hash));
        assert!(by <= whole && by >= last.0 && woven.0 > last.1 .0 && woven.1 >= last.1 .1, "{by} of {whole}, {woven:?} after {last:?}");
        last = (by, woven);
    }
}

/// `29` §1.0n: nobody gets all the attention, and some is always given by lot, however good or
/// fast the others are.
#[test]
#[ignore = "version 3, R-157: attention"]
fn nobody_gets_all_the_attention_and_some_is_drawn() {
    let (_net, mut nodes) = network("attention", 8, 8);
    // One of them does all the work and is always first.
    let fastest = home(&nodes);
    let who = nodes[fastest].driver.me();
    for nonce in 1..=20 {
        assert!(write_lock(&nodes[fastest].engine).submit(transfer(5, 1, nonce)));
        turn(&mut nodes, 3);
    }
    for node in nodes.iter().filter(|n| n.driver.me() != who) {
        let given = ask::attention(node);
        let to = given.iter().find(|(v, _)| *v == who).and_then(|(_, part)| *part).unwrap_or(0);
        assert!(to < 500, "{to} thousandths for one");
        assert!(given.iter().any(|(_, part)| part.is_none()), "nobody is drawn");
    }
}

/// `29` §1.0n, D27: whom somebody looks at never changes what it gets.
#[test]
#[ignore = "version 3, R-157: attention changes no result"]
fn whom_one_looks_at_changes_no_result() {
    let (_net, mut nodes) = network("looks", 8, 8);
    let at = home(&nodes);
    for nonce in 1..=10 {
        assert!(write_lock(&nodes[at].engine).submit(transfer(5, 1, nonce)));
        turn(&mut nodes, 3);
    }
    run_until_quiet(&mut nodes);
    let looked: BTreeSet<Vec<(Hash, Option<u32>)>> = nodes.iter().map(ask::attention).collect();
    assert!(looked.len() > 1, "they do look at different ones");
    same_state(&mut nodes);
}

/// P12, `29` §1.0p, D38: everybody leaves beacons on its way. Whoever comes to that place later holds its own
/// state against them, and nobody ahead has to wait for it.
#[test]
#[ignore = "version 3, R-173: beacons"]
fn whoever_gets_there_later_finds_the_beacons_of_those_ahead() {
    let (_net, mut nodes) = network("beacons", 4, 4);
    let at = home(&nodes);
    let late = (at + 1) % 4;
    assert!(write_lock(&nodes[at].engine).submit(transfer(5, 1, 1)));
    let without = |nodes: &mut [Node]| (0..4).filter(|i| *i != late).for_each(|i| drop(nodes[i].driver.tick(&nodes[i].engine).unwrap()));
    let here = read_lock(&nodes[late].engine).height();
    while read_lock(&nodes[at].engine).height() < here + 4 {
        without(&mut nodes);
        std::thread::sleep(Duration::from_millis(1));
    }
    until(&mut nodes, "it never gets there", |nodes| read_lock(&nodes[late].engine).height() > here + 4);
    let (compared, differs) = ask::held_against_the_beacons(&nodes[late]);
    assert!(compared > 0 && differs == 0, "{compared} compared, {differs} differ");
}

/// P13, `29` §1.0p, D38: whoever is slow or drops out slows nobody. Its last beacon stays in the picture.
#[test]
#[ignore = "version 3, R-173: dropped baggage"]
fn dropped_baggage_slows_nobody_and_stays_in_the_picture() {
    let (_net, mut nodes) = network("baggage", 4, 4);
    run(&mut nodes, 3);
    let gone = nodes.pop().expect("four of them");
    let who = gone.driver.me();
    let last = read_lock(&gone.engine).height();
    run(&mut nodes, last + 10);
    let beacon = ask::last_beacon_of(&nodes[0], &who).expect("it is still in the picture");
    assert!(beacon <= last, "nobody makes one up for it");
}

/// F5, `29` §1.0p, D38: the margin of the gap is for attention only. The fastest is never held back by it, and
/// some are always drawn to look at it, however far ahead it is.
#[test]
#[ignore = "version 3, R-173: the gap and its margin"]
fn whoever_is_far_ahead_is_not_held_back_and_never_without_eyes() {
    let (_net, mut nodes) = network("gap", 8, 8);
    run(&mut nodes, 3);
    let (fast, start) = (nodes[0].driver.me(), read_lock(&nodes[0].engine).height());
    ask::set_the_margin(&mut nodes, 1);
    while read_lock(&nodes[0].engine).height() < start + 20 {
        for node in &mut nodes[..1] {
            node.driver.tick(&node.engine).unwrap();
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    turn(&mut nodes, 1);
    let looking = nodes[1..].iter().filter(|n| ask::attention(n).iter().any(|(who, _)| *who == fast)).count();
    assert!(looking > 0 && looking < 7, "{looking} look at it");
}

/// `29` §1.8b, F-41: what governance settles holds from the next epoch on, for everybody at once.
#[test]
#[ignore = "version 3, R-167: numbers hold for a whole epoch"]
fn what_governance_settles_holds_for_a_whole_epoch() {
    let (_net, mut nodes) = network("ground", 4, 4);
    nodes.iter().for_each(|n| write_lock(&n.engine).set_epoch(20));
    run(&mut nodes, 3);
    let before = ask::for_each_section(&nodes[0]);
    assert!(ask::settle_for_each_section(&mut nodes, before + 1));
    let epoch = |nodes: &[Node], i: usize| read_lock(&nodes[i].engine).now() / 20;
    let begun = epoch(&nodes, 0);
    while (0..4).any(|i| epoch(&nodes, i) == begun) {
        for i in 0..4 {
            let expected = if epoch(&nodes, i) == begun { before } else { before + 1 };
            assert_eq!(ask::for_each_section(&nodes[i]), expected);
        }
        turn(&mut nodes, 1);
    }
    assert!((0..4).all(|i| ask::for_each_section(&nodes[i]) == before + 1));
}

/// `29` §1.0o: the pictures of several, laid together, show more than any of them alone, and
/// everybody in them once.
#[test]
#[ignore = "version 3, R-156: pictures laid together"]
fn pictures_laid_together_show_everybody_once() {
    let (_net, mut nodes) = network("pictures", 8, 8);
    assert!(nodes.iter().any(|n| write_lock(&n.engine).submit(transfer(5, 7, 1))));
    turn(&mut nodes, 30);
    let whole = ask::laid_together(&nodes);
    assert_eq!(whole.keys().copied().collect::<BTreeSet<_>>(), set(8).into_iter().collect());
    for node in &nodes {
        for (home, place) in &whole {
            let seen = ask::preview(node, home);
            assert!(seen.is_none_or(|p| (p.lane, p.step) <= (place.lane, place.step)), "the newest place of each counts");
        }
    }
}

/// `29` §1.0b, D14: signing and writing it to disk hold up no lane.
#[test]
#[ignore = "version 3, R-148: signing on a path of its own"]
fn a_slow_disk_holds_up_no_lane() {
    let (_net, mut nodes) = network("disk", 4, 4);
    turn(&mut nodes, 10);
    let at = home(&nodes);
    let takes = Duration::from_millis(300);
    ask::slow_disk(&mut nodes[at], takes);
    let Node { driver, engine } = &mut nodes[at];
    for nonce in 1..=10 {
        let (me, began) = (driver.me(), Instant::now());
        let tip = read_lock(engine).lane_tip(&me).0;
        assert!(write_lock(engine).submit(transfer(5, 1, nonce)));
        while read_lock(engine).lane_tip(&me).0 == tip {
            driver.tick(engine).unwrap();
        }
        assert!(began.elapsed() < takes / 2, "lane {nonce} waited for the disk: {:?}", began.elapsed());
    }
}

/// `29` §1.5, §1.17, D34: cut at random and with homes that vanish, every payment is in one place
/// at any time, its word only moves forward, and in the end all have arrived.
#[test]
fn whatever_crosses_is_never_in_two_places_or_in_none() {
    let mut seed = 5u64;
    let mut roll = move |sides: u64| {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (seed >> 33) % sides
    };
    let rank = |word: Word| match word {
        Word::Declared => 0,
        Word::OnItsWay => 1,
        Word::Arrived => 2,
        Word::CameBack => panic!("a payment always arrives"),
    };
    let (_net, mut nodes) = network("crossing", 5, 5);
    let at = home(&nodes);
    let mut sent: Vec<(u8, aevor_core::primitives::Hash256, i32)> = Vec::new();
    for nonce in 1..=30u64 {
        let to = 100 + u8::try_from(nonce).unwrap();
        let tx = transfer(to, 10, nonce);
        sent.push((to, tx.hash(), 0));
        assert!(write_lock(&nodes[at].engine).submit(tx));
        // One of the others is silent for a while.
        let silent = (at + 1 + usize::try_from(roll(4)).unwrap()) % 5;
        for _ in 0..=roll(6) {
            for (i, node) in nodes.iter_mut().enumerate() {
                if i != silent {
                    node.driver.tick(&node.engine).unwrap();
                }
            }
        }
        for (to, hash, before) in &mut sent {
            let now = rank(ask::word(&nodes[at], *hash));
            assert!(now >= *before);
            assert_eq!(balance(&nodes[at], *to), if now == 2 { 10 } else { 0 }, "there exactly when it says so");
            *before = now;
        }
    }
    until(&mut nodes, "something is lost on its way", |nodes| nodes.iter().all(|n| sent.iter().all(|(to, ..)| balance(n, *to) == 10)));
}

/// `29` §1.18: when the results divide by version, the code has a fault. The lane is held back,
/// and nobody loses stake.
#[test]
fn a_fault_in_the_code_punishes_nobody() {
    let (_net, mut nodes) = with_stake("fault");
    run(&mut nodes, 3);
    let at = home(&nodes);
    // The producer and one other run a version that gets something else.
    for i in [at, (at + 1) % 4] {
        ask::break_the_code(&mut nodes[i]);
    }
    assert!(write_lock(&nodes[at].engine).submit(transfer(5, 7, 1)));
    turn(&mut nodes, 300);
    let watching = (at + 2) % 4;
    let e = read_lock(&nodes[watching].engine);
    assert!((0..4).all(|i| e.stake_of(account_of_validator(i)).0 == 10_000));
    assert_eq!(e.balance_of(Address::from_bytes([5; 32])).0, 0, "held back until governance has looked");
    // And it knows it for what it is, since the environments of the two show another version.
    super::RUNS_ANOTHER.with_borrow_mut(|others| others.extend([at, (at + 1) % 4].map(|i| nodes[i].driver.me())));
    let driver = &nodes[watching].driver;
    let lane = driver.lanes.values().find(|held| held.same == Some(false)).expect("it came and is not right here");
    assert!(driver.is_a_fault_in_the_code(&lane.lane, &e));
}

/// `29` §1.18: one against all others is a cheat, and so are several who run what the others run.
#[test]
fn a_cheat_is_not_taken_for_a_fault_in_the_code() {
    let (_net, mut nodes) = with_stake("no-fault");
    run(&mut nodes, 3);
    let cheat = home(&nodes);
    let lane = false_lane(&mut nodes[cheat], u8::try_from(cheat).unwrap(), Address::from_bytes([6; 32]));
    let friend = (cheat + 1) % 4;
    write_lock(&nodes[friend].engine).believe_every_report(true);
    nodes[cheat].driver.send(&Message::Lane(Box::new(lane.clone())));
    let watching = (cheat + 2) % 4;
    until(&mut nodes, "nobody notices", |nodes| {
        nodes[watching].driver.calculated.get(&lane.digest()).is_some_and(|by| by.len() == 3)
    });
    let e = read_lock(&nodes[watching].engine);
    assert_eq!(nodes[watching].driver.known(&lane.digest()), Some(Known::False));
    assert!(!nodes[watching].driver.is_a_fault_in_the_code(&lane, &e));
}

/// `29` §1.0l: who signed two lanes for one number is out until its environment is approved anew,
/// and then it is in again.
#[test]
#[ignore = "version 3, R-154: back with a newly approved environment"]
fn broken_hardware_is_out_until_it_is_approved_again() {
    let (_net, mut nodes) = with_stake("again");
    run(&mut nodes, 3);
    let cheat = home(&nodes);
    let (who, watching) = (nodes[cheat].driver.me(), (cheat + 1) % 4);
    let [first, second] = [1, 2].map(|amount| {
        let Node { driver, engine } = &mut nodes[cheat];
        driver.enclave.forget_for_test();
        write_lock(engine).make_lane(&mut driver.enclave, 0, vec![transfer(5, amount, 1)]).unwrap()
    });
    for lane in [first, second] {
        nodes[cheat].driver.send(&Message::Lane(Box::new(lane)));
    }
    let is_in = |nodes: &[Node]| read_lock(&nodes[watching].engine).seats().now.iter().any(|seat| seat.key == who);
    until(&mut nodes, "it is still in", |nodes| !is_in(nodes));
    ask::approve_again(&mut nodes, &who);
    until(&mut nodes, "it never comes back", |nodes| is_in(nodes));
}

/// `29` §6.2a: an object that is worked on beside the public path is locked, everything else goes
/// on, and it comes back once: with a result, or unchanged when the time is over.
#[test]
#[ignore = "version 3, P-19: private lanes"]
fn a_private_lane_takes_an_object_out_and_brings_it_back_once() {
    let (_net, mut nodes) = network("beside", 4, 4);
    run(&mut nodes, 2);
    let now = read_lock(&nodes[0].engine).time();
    ask::lend_to_private_lane(&mut nodes, 1, now + 60_000);
    ask::lend_to_private_lane(&mut nodes, 2, now + 2_000);
    assert!(ask::is_locked(&nodes[0], 1) && ask::is_locked(&nodes[0], 2));
    assert!(nodes.iter().any(|n| write_lock(&n.engine).submit(transfer(5, 7, 1))));
    run_until_paid(&mut nodes, 5, 7);
    assert!(ask::bring_back(&mut nodes, 1) && !ask::bring_back(&mut nodes, 1), "once");
    until(&mut nodes, "it is locked for ever", |nodes| !ask::is_locked(&nodes[0], 2));
    assert!(!ask::bring_back(&mut nodes, 2), "too late");
}

// ---- The rules of `29` §1.19 that had no test.

/// V5, `29` §1.17: calculated by me, by others, report only, or false. A node never mixes them up.
#[test]
fn a_node_knows_of_each_lane_how_it_knows_it() {
    let (_net, mut nodes) = network("knows", 4, 4);
    let at = home(&nodes);
    let Node { driver, engine } = &mut nodes[at];
    let lane = write_lock(engine).make_lane(&mut driver.enclave, 0, vec![transfer(5, 7, 1)]).unwrap();
    let digest = lane.digest();
    driver.send(&Message::Lane(Box::new(lane)));
    let other = (at + 1) % 4;
    assert_eq!(ask::known_as(&nodes[other], &digest), None, "it has not come yet");
    until(&mut nodes, "nobody calculates it", |nodes| ask::known_as(&nodes[other], &digest) == Some(Known::CalculatedByMe));
    assert!((0..4).all(|i| ask::known_as(&nodes[i], &digest) != Some(Known::False)));
}

/// V6, `29` §1.5: a lane that nobody has calculated goes into a later checkpoint. It holds up
/// nobody: all else is woven in meanwhile.
#[test]
fn a_lane_that_nobody_has_calculated_waits_and_holds_up_nothing() {
    let (_net, mut nodes) = network("unlooked", 4, 4);
    let at = home(&nodes);
    let who = nodes[at].driver.me();
    ask::nobody_calculates(&mut nodes, &who);
    assert!(write_lock(&nodes[at].engine).submit(transfer(5, 7, 1)));
    let height = read_lock(&nodes[0].engine).height();
    until(&mut nodes, "the checkpoints stand still", |nodes| read_lock(&nodes[0].engine).height() > height + 3);
    assert!(nodes.iter().all(|n| read_lock(&n.engine).covered_tip(&who).0 == 0), "woven in though nobody looked");
}

/// C15, D41, `29` §1.4, §1.10: "The sender can identify if shared and with whom, however many have it." It is no
/// number that anybody waits for; it is what the sender sees.
#[test]
fn the_sender_sees_with_whom_its_payment_is_shared() {
    let (_net, mut nodes) = network("shared-with", 4, 4);
    run(&mut nodes, 2);
    let at = home(&nodes);
    let me = nodes[at].driver.me();
    let tx = transfer(5, 7, 1);
    let hash = tx.hash();
    let sees = |node: &Node| read_lock(&node.engine).shared_with(hash);
    assert!(write_lock(&nodes[at].engine).submit(tx));
    assert_eq!(sees(&nodes[at]), None, "it is in no lane yet");
    let deadline = Instant::now() + Duration::from_secs(20);
    while sees(&nodes[at]).is_none() {
        let Node { driver, engine } = &mut nodes[at];
        driver.tick(engine).unwrap();
        assert!(Instant::now() < deadline, "it makes no lane");
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(sees(&nodes[at]), Some(Vec::new()), "nobody else can have it yet");
    until(&mut nodes, "nobody has it", |nodes| sees(&nodes[at]).is_some_and(|with| with.len() == 3));
    let with = sees(&nodes[at]).unwrap();
    assert!(!with.contains(&me), "its own home does not count: that is no sharing");
    assert!(with.iter().all(|who| set(4).contains(who)), "somebody who is no validator");
    // Everybody else can say so too, and nobody knows anything of what does not exist.
    until(&mut nodes, "the others do not see it", |nodes| (0..4).all(|i| sees(&nodes[i]).is_some_and(|with| with.len() == 3 && !with.contains(&me))));
    assert_eq!(read_lock(&nodes[at].engine).shared_with(aevor_core::primitives::Hash256([9; 32])), None);
}

/// X7, `29` §1.5: the lane was false, what the user signed in it was right. It is not lost.
#[test]
fn what_a_user_signed_in_a_false_lane_is_still_paid() {
    let (_net, mut nodes) = with_stake("kept-payment");
    run(&mut nodes, 3);
    let cheat = home(&nodes);
    let lane = false_lane(&mut nodes[cheat], u8::try_from(cheat).unwrap(), Address::from_bytes([6; 32]));
    nodes[cheat].driver.send(&Message::Lane(Box::new(lane)));
    let honest = (cheat + 1) % 4;
    until(&mut nodes, "the payment is lost", |nodes| balance(&nodes[honest], 5) == 7);
    assert_eq!(balance(&nodes[honest], 6), 0);
}

/// P2, `29` §1.0c: a preview is a bookmark. It is no confirmation and no proof, and moves nothing.
#[test]
#[ignore = "version 3, R-149: previews"]
fn a_preview_changes_no_balance_and_confirms_nothing() {
    let (_net, mut nodes) = network("only-preview", 4, 4);
    let at = home(&nodes);
    let (who, other) = (nodes[at].driver.me(), (at + 1) % 4);
    ask::only_previews(&mut nodes[other]);
    assert!(write_lock(&nodes[at].engine).submit(transfer(5, 7, 1)));
    until(&mut nodes, "it sees no preview", |nodes| ask::preview(&nodes[other], &who).is_some());
    turn(&mut nodes, 50);
    assert_eq!(balance(&nodes[other], 5), 0);
}

/// P3 and S4, `29` §1.0c: a difference is the alarm. It costs nothing until a proof judges.
#[test]
#[ignore = "version 3, R-149: the alarm"]
fn a_preview_that_differs_raises_the_alarm_and_takes_no_stake() {
    let (_net, mut nodes) = with_stake("alarm");
    run(&mut nodes, 3);
    let at = home(&nodes);
    let (who, other) = (nodes[at].driver.me(), (at + 1) % 4);
    ask::show_a_false_preview(&mut nodes[at]);
    assert!(write_lock(&nodes[at].engine).submit(transfer(5, 7, 1)));
    until(&mut nodes, "nobody is alarmed", |nodes| ask::alarms(&nodes[other]).contains(&who));
    turn(&mut nodes, 50);
    let e = read_lock(&nodes[other].engine);
    assert!((0..4).all(|i| e.stake_of(account_of_validator(i)).0 == 10_000));
}

/// P4, `29` §1.0c: one preview for a place and a validator, the newest.
#[test]
#[ignore = "version 3, R-149: one preview for a place"]
fn many_previews_of_one_place_are_kept_as_one() {
    let (_net, mut nodes) = network("one-preview", 4, 4);
    let who = nodes[0].driver.me();
    ask::preview_one_place(&mut nodes[0], 100);
    turn(&mut nodes, 20);
    assert_eq!(ask::previews_held(&nodes[1], &who).len(), 1);
}

/// P5, `29` §1.0c: whoever guesses the content of a private object cannot confirm the guess by
/// its fingerprint, which only enclaves can make.
#[test]
#[ignore = "version 3, P-19: keyed fingerprints of private objects"]
fn a_private_fingerprint_cannot_be_made_outside_an_enclave() {
    let (_net, nodes) = network("keyed", 4, 4);
    let content = b"yes";
    let [one, two] = [0, 1].map(|i| ask::private_fingerprint(&nodes[i], content));
    assert_eq!(one, two, "all who may calculate it get the same");
    assert_ne!(one, sha(&[content]), "anybody could try the guesses");
}

/// P8, `29` §1.8c: whoever is behind holds its own state against the locked picture.
#[test]
#[ignore = "version 3, R-169: the picture as rails"]
fn whoever_is_behind_compares_itself_with_the_picture() {
    let (net, mut nodes) = network("rails", 4, 4);
    assert!(nodes.iter().any(|n| write_lock(&n.engine).submit(transfer(5, 7, 1))));
    let height = run_until_quiet(&mut nodes) + 3;
    run(&mut nodes, height);
    nodes.push(Node { driver: driver(&net, 7), engine: seated("rails-late", 4) });
    tick_all_until(&mut nodes, height);
    let (compared, differing) = ask::held_against_the_picture(&nodes[4]);
    assert!(compared > 0 && differing == 0, "{compared} compared, {differing} differ");
}

/// C5, `29` §1.8c, §1.7a: if several cross together one is picked, the same for everybody, by a
/// value that was fixed before and that none of them chose.
#[test]
fn head_to_head_everybody_picks_the_same_and_not_always_the_same_one() {
    let (_net, mut nodes) = network("heads", 4, 4);
    run(&mut nodes, 40);
    let crossed = set(4);
    let turned: Vec<Hash> = crossed.iter().rev().copied().collect();
    let mut picked = BTreeSet::new();
    for height in 1..=30 {
        let one = ask::picked(&nodes[0], height, &crossed).expect("fixed long ago");
        assert!(crossed.contains(&one));
        assert!(nodes.iter().all(|n| ask::picked(n, height, &turned) == Some(one)), "height {height}");
        picked.insert(one);
    }
    assert!(picked.len() > 1, "always the same one is no chance");
    assert_eq!(ask::picked(&nodes[0], 1_000_000, &crossed), None, "nobody knows it beforehand");
}

/// S3, `29` §1.0: whoever signs off something false loses 1% of its stake.
#[test]
#[ignore = "version 3, R-147 (5): signing off something false"]
fn signing_off_something_false_costs_a_hundredth() {
    let (_net, mut nodes) = with_stake("hundredth");
    run(&mut nodes, 3);
    let cheat = home(&nodes);
    let (careless, honest) = ((cheat + 1) % 4, (cheat + 2) % 4);
    let lane = false_lane(&mut nodes[cheat], u8::try_from(cheat).unwrap(), Address::from_bytes([6; 32]));
    let digest = lane.digest();
    nodes[cheat].driver.send(&Message::Lane(Box::new(lane)));
    ask::sign_off_lane(&mut nodes[careless], &digest);
    let stake = |nodes: &[Node], of: usize| read_lock(&nodes[honest].engine).stake_of(account_of_validator(u8::try_from(of).unwrap())).0;
    until(&mut nodes, "it costs nothing", |nodes| stake(nodes, careless) == 9_900);
}

/// R6, `29` §1.7b E6: what was done in a version while it was approved stays. Whoever comes later
/// goes over it by the rules of its time and arrives at the same.
#[test]
fn what_was_done_in_a_version_stays_after_it_is_removed() {
    use aevor_client::rules::Change;
    use aevor_client::trust::AcceptedCode;
    use aevor_tee::registry::CodeIdentity;
    let (net, mut nodes) = network("removed", 4, 4);
    nodes.iter().for_each(|n| write_lock(&n.engine).set_epoch(2));
    assert!(nodes.iter().any(|n| write_lock(&n.engine).submit(transfer(5, 7, 1))));
    run_until_paid(&mut nodes, 5, 7);
    let from = read_lock(&nodes[0].engine).height() + 40;
    let mut accepted = AcceptedCode::default();
    accepted.code.allow(CodeIdentity::new(aevor_core::tee::TeePlatform::Simulation, vec![vec![1; 32]]));
    decide(&nodes, 1, &[0, 1, 2, 3], &Change { tee: Some(accepted), ..no_change(from) });
    run(&mut nodes, from);
    assert!(nodes.iter().all(|n| !read_lock(&n.engine).accepts_this_release()));
    assert!(nodes.iter().all(|n| balance(n, 5) == 7));
    let late = seated("removed-late", 4);
    write_lock(&late).set_epoch(2);
    nodes.push(Node { driver: driver(&net, 9), engine: late });
    tick_all_until(&mut nodes, from);
    assert_eq!(balance(&nodes[4], 5), 7);
    same_state(&mut nodes);
}

/// V1 for apps, `29` §1.0a, F-20: the proof first, then the number. That all have confirmed a false
/// lane makes no app believe it.
#[test]
#[ignore = "version 3, R-147 (1): apps check the proof before the number"]
fn an_app_believes_no_false_lane_however_many_have_confirmed_it() {
    let (_net, mut nodes) = with_stake("app");
    run(&mut nodes, 3);
    let cheat = home(&nodes);
    let thief = Address::from_bytes([6; 32]);
    let lane = false_lane(&mut nodes[cheat], u8::try_from(cheat).unwrap(), thief);
    assert!(ask::app_believes(&nodes[cheat], &lane, &thief).is_err());
}
