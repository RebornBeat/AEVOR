//! What the network does with lanes that wait for nobody. Nobody votes on a result, and
//! nobody waits for whoever is gone.

use super::*;
use aevor_core::primitives::{Address, Amount, Nonce};
use aevor_network::gossip::{LocalEndpoint, LocalNetwork};

fn engine(tag: &str) -> RwLock<NodeEngine> {
    let dir = std::env::temp_dir().join(format!("aevor-rounds-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut e = NodeEngine::open(
        dir,
        Address::from_bytes([1; 32]),
        aevor_core::privacy::PrivacyLevel::Public,
        aevor_core::consensus::SecurityLevel::Minimal,
    )
    .unwrap();
    e.fund(funded().1, Amount::from_nano(1_000_000_000));
    RwLock::new(e)
}

fn funded() -> (Ed25519KeyPair, Address) {
    use aevor_crypto::agility::Signer;
    let key = Ed25519KeyPair::from_seed([200; 32]);
    let address = aevor_crypto::agility::derive_address(&key.public_key_multi());
    (key, address)
}

fn transfer(to: u8, amount: u128, nonce: u64) -> aevor_core::transaction::SignedTransaction {
    use aevor_crypto::agility::Signer;
    let (key, _) = funded();
    let mut tx = aevor_core::transaction::Transaction::new_simple(
        key.public_key_multi(),
        Nonce(nonce),
        &[],
        &[],
        vec![to; 32],
    );
    tx.tx_type = aevor_core::transaction::TransactionType::Transfer;
    tx.value = Amount::from_nano(amount);
    aevor_crypto::agility::sign_without_program(tx, &key)
}

fn keys(i: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed([i + 10; 32])
}

fn set(n: u8) -> Vec<Hash> {
    (0..n).map(|i| keys(i).public_key_bytes()).collect()
}

fn driver(net: &LocalNetwork, i: u8) -> LaneDriver<LocalEndpoint> {
    LaneDriver::new(net.connect(), keys(i), u32::from(i), None, Timing::fast()).unwrap()
}

/// An engine of a network of `n` validators with one vote each.
fn seated(tag: &str, n: u8) -> RwLock<NodeEngine> {
    let engine = engine(tag);
    let seats = read_lock(&engine).seats_for(set(n));
    write_lock(&engine).begin_with(seats).unwrap();
    engine
}

/// The engine of validator `i`, which knows from its start whose home it is.
fn validator(tag: &str, i: u8, n: u8) -> RwLock<NodeEngine> {
    let engine = seated(&format!("{tag}-{i}"), n);
    write_lock(&engine).set_attestation_key(keys(i));
    write_lock(&engine).know_the_list();
    engine
}

struct Node {
    driver: LaneDriver<LocalEndpoint>,
    engine: RwLock<NodeEngine>,
}

fn network(tag: &str, n: u8, running: u8) -> (LocalNetwork, Vec<Node>) {
    let net = LocalNetwork::new();
    let nodes = (0..running)
        .map(|i| Node { driver: driver(&net, i), engine: validator(tag, i, n) })
        .collect();
    (net, nodes)
}

/// The node that is home to the funded account.
fn home(nodes: &[Node]) -> usize {
    nodes.iter().position(|n| read_lock(&n.engine).sender_is_assigned_to_self(&funded().1)).expect("its home is running")
}

/// Tick every node until all of them see so much money in the account.
fn run_until_paid(nodes: &mut [Node], to: u8, amount: u128) {
    let deadline = Instant::now() + Duration::from_secs(60);
    let there = |n: &Node| read_lock(&n.engine).balance_of(Address::from_bytes([to; 32])).0 >= amount;
    while !nodes.iter().all(there) {
        for node in nodes.iter_mut() {
            node.driver.tick(&node.engine).unwrap();
        }
        std::thread::sleep(Duration::from_millis(1));
        assert!(Instant::now() < deadline, "the payment does not arrive");
    }
}

/// Tick every node until all of them have reached `height`, each on its own path. Nobody's confirmation
/// is waited for (`29` §1.8c).
fn run(nodes: &mut [Node], height: u64) {
    let deadline = Instant::now() + Duration::from_secs(60);
    let there = |n: &Node| read_lock(&n.engine).height() >= height;
    while !nodes.iter().all(there) {
        for node in nodes.iter_mut() {
            node.driver.tick(&node.engine).unwrap();
        }
        std::thread::sleep(Duration::from_millis(2));
        assert!(Instant::now() < deadline, "rounds stopped at {:?}", nodes.iter().map(|n| (read_lock(&n.engine).height(), n.driver.open.len(), n.driver.seen_height)).collect::<Vec<_>>());
    }
}

/// Goes on until something is there. Nothing in the design takes a number of heights: checkpoints are as fast
/// as the fastest, and what may happen only once counts when more than half stand by it (`29` §1.8, rule 2).
fn run_until(nodes: &mut [Node], what: &str, there: impl Fn(&[Node]) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !there(nodes) {
        for node in nodes.iter_mut() {
            node.driver.tick(&node.engine).unwrap();
        }
        std::thread::sleep(Duration::from_millis(2));
        assert!(Instant::now() < deadline, "{what} never comes");
    }
}

thread_local! {
    /// Validators that run another version of the code, for the tests that need two.
    pub(super) static RUNS_ANOTHER: std::cell::RefCell<BTreeSet<Hash>> = const { std::cell::RefCell::new(BTreeSet::new()) };
}

/// Tick every node until nothing waits any more: no transaction, no call, no lane that a checkpoint
/// does not cover on every node. Returns the height all have reached.
fn run_until_quiet(nodes: &mut [Node]) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        for node in nodes.iter_mut() {
            node.driver.tick(&node.engine).unwrap();
        }
        let tips = |n: &Node| set(8).iter().map(|v| read_lock(&n.engine).lane_tip(v).0).collect::<Vec<_>>();
        let covered = |n: &Node| set(8).iter().map(|v| read_lock(&n.engine).covered_tip(v).0).collect::<Vec<_>>();
        let newest: Vec<u64> = nodes.iter().map(tips).reduce(|a, b| a.iter().zip(&b).map(|(a, b)| *a.max(b)).collect()).unwrap();
        if nodes.iter().all(|n| read_lock(&n.engine).pending_count() == 0 && read_lock(&n.engine).no_calls_under_way() && covered(n) == newest) {
            let height = nodes.iter().map(|n| read_lock(&n.engine).height()).max().unwrap() + 1;
            run(nodes, height);
            return height;
        }
        std::thread::sleep(Duration::from_millis(2));
        assert!(Instant::now() < deadline, "something waits for ever");
    }
}

/// As [`run`], but everyone goes on until the last is there: whoever has no
/// vote has to ask the others.
fn tick_all_until(nodes: &mut [Node], height: u64) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while nodes.iter().any(|n| read_lock(&n.engine).height() < height) {
        for node in nodes.iter_mut() {
            node.driver.tick(&node.engine).unwrap();
        }
        std::thread::sleep(Duration::from_millis(2));
        assert!(Instant::now() < deadline, "rounds stopped");
    }
}

/// Whoever has taken in the same lanes has the same state (`29` §1.0e, L8). Goes on until everybody has
/// heard of everything, and holds all accounts and objects against each other. Nobody has to agree on
/// anything for it, and which checkpoints they went by is not asked. (That one checkpoint gives
/// everybody the same is tried at each one in every test: [`same_result`].)
fn same_state(nodes: &mut [Node]) {
    let deadline = Instant::now() + Duration::from_secs(60);
    let taken_in = |n: &Node| set(10).iter().map(|v| read_lock(&n.engine).covered_tip(v)).collect::<Vec<_>>();
    while nodes.iter().map(taken_in).collect::<BTreeSet<_>>().len() > 1 || nodes.iter().any(|n| !read_lock(&n.engine).lanes_ahead().is_empty()) {
        for node in nodes.iter_mut() {
            node.driver.tick(&node.engine).unwrap();
        }
        std::thread::sleep(Duration::from_millis(1));
        assert!(Instant::now() < deadline, "somebody does not hear of everything");
    }
    let states: BTreeSet<_> = nodes.iter().map(|n| read_lock(&n.engine).accounts_and_objects()).collect();
    assert_eq!(states.len(), 1, "the same lanes, and another state: {states:?}");
}

/// How many validators the checkpoint of this height says were there.
fn there(node: &Node, height: u64) -> usize {
    let bytes = read_lock(&node.engine).decided_round(height);
    let decision = bytes.and_then(|bytes| bincode::deserialize::<Decision>(&bytes).ok());
    decision.map_or(0, |d| d.checkpoint.round.iter().map(|(v, _)| *v).filter(|v| *v != [0; 32]).collect::<BTreeSet<_>>().len())
}

#[test]
fn four_validators_calculate_each_others_transfers_and_get_the_same() {
    let (_net, mut nodes) = network("agree", 4, 4);
    let at = home(&nodes);
    assert!(write_lock(&nodes[at].engine).submit(transfer(5, 77, 1)));
    run(&mut nodes, 4);
    for node in &nodes {
        assert_eq!(read_lock(&node.engine).balance_of(Address::from_bytes([5; 32])), Amount::from_nano(77));
    }
    run(&mut nodes, 5);
    same_state(&mut nodes);
}

#[test]
fn one_of_four_offline_does_not_stop_the_chain_and_catches_up() {
    let (net, mut nodes) = network("offline", 4, 3);
    let at = home(&nodes);
    assert!(write_lock(&nodes[at].engine).submit(transfer(6, 5, 1)));
    run(&mut nodes, 7);
    same_state(&mut nodes);

    nodes.push(Node { driver: driver(&net, 3), engine: seated("offline-late", 4) });
    // By then it may be off the list and has to ask the others.
    tick_all_until(&mut nodes, 12);
    assert_eq!(read_lock(&nodes[3].engine).balance_of(Address::from_bytes([6; 32])), Amount::from_nano(5));
    same_state(&mut nodes);
}

/// Say something about the rules, at whichever node takes the sender's transactions.
fn govern(nodes: &[Node], who: &Ed25519KeyPair, nonce: u64, action: &aevor_client::rules::Action) {
    use aevor_crypto::agility::Signer;
    let nonce = Nonce(nonce);
    let mut tx = aevor_core::transaction::Transaction::new_simple(who.public_key_multi(), nonce, &[], &[], action.to_payload());
    tx.tx_type = aevor_core::transaction::TransactionType::Governance;
    let tx = aevor_crypto::agility::sign_transaction(tx, who);
    assert!(nodes.iter().any(|n| write_lock(&n.engine).submit(tx.clone())), "nobody took it");
}

/// These validators decide `change`; the first proposes it. 80% of the stake are needed (`29`
/// §1.8d), so where four have a vote all four say it.
fn decide(nodes: &[Node], nonce: u64, by: &[u8], change: &aevor_client::rules::Change) {
    use aevor_client::rules::Action;
    govern(nodes, &keys(by[0]), nonce, &Action::Propose(Box::new(change.clone())));
    for who in &by[1..] {
        govern(nodes, &keys(*who), nonce, &Action::Propose(Box::new(change.clone())));
    }
}

fn no_change(from_time: u64) -> aevor_client::rules::Change {
    let earlier = aevor_client::rules::Earlier::Keep;
    aevor_client::rules::Change { from_time, subnet: None, tee: None, validators: None, earlier }
}

fn tick_until(nodes: &mut [Node], height: u64) {
    let deadline = Instant::now() + Duration::from_secs(90);
    while nodes.iter().any(|n| read_lock(&n.engine).height() < height) {
        for node in nodes.iter_mut() {
            node.driver.tick(&node.engine).unwrap();
        }
        std::thread::sleep(Duration::from_millis(2));
        assert!(Instant::now() < deadline, "stopped at {:?}", nodes.iter().map(|n| (read_lock(&n.engine).height(), n.driver.open.len(), n.driver.seen_height)).collect::<Vec<_>>());
    }
}

/// The validators themselves add one and remove it again, on the chain. A node that
/// comes long after and has been told nothing arrives at the same state.
#[test]
fn who_is_a_validator_stands_in_the_rules_and_newcomers_learn_it_from_the_chain() {
    let listed = |n: u8| -> Vec<aevor_client::rules::ListedValidator> {
        let validator = |key| aevor_client::rules::ListedValidator {
            key,
            platform: aevor_core::tee::TeePlatform::Simulation,
            endpoint: String::new(),
        };
        set(n).into_iter().map(validator).collect()
    };
    let (net, mut nodes) = network("decide", 4, 4);
    nodes.push(Node { driver: driver(&net, 4), engine: seated("decide-4", 4) });
    for node in &nodes {
        write_lock(&node.engine).set_epoch(2);
    }
    let at = home(&nodes);
    assert!(write_lock(&nodes[at].engine).submit(transfer(8, 9, 1)));
    tick_until(&mut nodes, 2);
    decide(&nodes, 1, &[0, 1, 2, 3], &aevor_client::rules::Change { validators: Some(listed(5)), ..no_change(14) });
    tick_until(&mut nodes, 7);
    decide(&nodes, 2, &[1, 2, 3, 0], &aevor_client::rules::Change { validators: Some(listed(4)), ..no_change(20) });
    tick_until(&mut nodes, 24);

    let late = seated("decide-late", 4);
    write_lock(&late).set_epoch(2);
    nodes.push(Node { driver: driver(&net, 9), engine: late });
    tick_until(&mut nodes, 26);
    same_state(&mut nodes);
    let last = read_lock(&nodes[5].engine);
    assert_eq!((last.rules().number(), last.seats().now.len()), (3, 4));
    assert_eq!(last.rules().at(13).unwrap().0, 1);
    assert_eq!(last.rules().at(14).unwrap().0, 2);
    drop(last);
    // A round has the number of the state it starts from, one below its block.
    let lanes = |block: u64| there(&nodes[0], block - 1);
    let made: Vec<usize> = (1..25).map(lanes).collect();
    // It may begin and end some later where confirmations are slow, never earlier.
    let (first, second, third) = (&made[..13], &made[13..19], &made[23..]);
    assert!(first.iter().all(|n| *n <= 4) && third.iter().all(|n| *n <= 4), "{made:?}");
    assert!(second.contains(&5), "the new validator made lanes from block 14 to 19: {made:?}");
}

#[test]
fn a_node_without_a_seat_calculates_every_checkpoint_itself() {
    let (net, mut nodes) = network("follow", 4, 4);
    nodes.push(Node { driver: driver(&net, 7), engine: seated("follow-full", 4) });
    let at = home(&nodes);
    assert!(write_lock(&nodes[at].engine).submit(transfer(9, 4, 1)));
    let deadline = Instant::now() + Duration::from_secs(60);
    while nodes.iter().any(|n| read_lock(&n.engine).height() < 6) {
        for node in &mut nodes {
            node.driver.tick(&node.engine).unwrap();
        }
        std::thread::sleep(Duration::from_millis(2));
        assert!(Instant::now() < deadline, "rounds stopped");
    }
    assert_eq!(read_lock(&nodes[4].engine).balance_of(Address::from_bytes([9; 32])), Amount::from_nano(4));
}

/// Someone registers with a transaction, catches up, votes, and leaves by
/// unstaking. A client that knows only the first validators checks every answer
/// on the way.
///
/// When it is in is shown by `a_new_validator_is_in_with_the_checkpoint_that_takes_it_in`; here that
/// clients follow, whenever it is.
#[test]
fn validators_join_and_leave_on_the_chain_and_clients_follow() {
    use crate::engine::EngineConnection;
    use aevor_client::trust::{Reader, Trust};
    use aevor_core::transaction::{StakePurpose, Transaction, TransactionType};
    use aevor_crypto::agility::{sign_transaction, Signer};
    const STAKE: u128 = 1_000;
    const EPOCH: u64 = 60;
    let net = LocalNetwork::new();
    let account = |i: u8| aevor_crypto::agility::derive_address(&keys(i).public_key_multi());
    let start = |i: u8| {
        let engine = engine(&format!("join-{i}"));
        {
            let mut e = write_lock(&engine);
            e.set_min_validator_stake(Amount::from_nano(STAKE));
            e.set_epoch(EPOCH);
            for n in 0..5 {
                e.fund(account(n), Amount::from_nano(crate::engine::FEES));
            }
            for n in 0..4 {
                e.stake(account(n), Amount::from_nano(STAKE)).unwrap();
                e.offer_for_test(account(n), set(4)[usize::from(n)]);
            }
            let seats = e.seats_for(set(4));
            e.begin_with(seats).unwrap();
        }
        Node { driver: driver(&net, i), engine }
    };
    let mut nodes: Vec<Node> = (0..4).map(start).collect();
    let reader = |nodes: &[Node]| {
        let mut e = write_lock(&nodes[0].engine);
        Reader::Checked(Trust::first_contact(&EngineConnection::new(&mut e), None).unwrap())
    };
    let mut client = reader(&nodes);
    run(&mut nodes, 2);
    let submit = |nodes: &[Node], signer: u8, nonce, kind, amount, purpose: &StakePurpose| {
        let mut tx = Transaction::new_simple(keys(signer).public_key_multi(), Nonce(nonce), &[], &[], purpose.to_payload());
        tx.tx_type = kind;
        tx.value = Amount::from_nano(amount);
        let signed = sign_transaction(tx, &keys(signer));
        assert_eq!(nodes.iter().filter(|n| write_lock(&n.engine).submit(signed.clone())).count(), 1);
        signed.hash()
    };
    let platform = aevor_core::tee::TeePlatform::Simulation;
    let at = |endpoint: &str| StakePurpose::Validate { platform, endpoint: endpoint.to_string() };
    // Without an address others can reach, or with too little stake: refused.
    let nowhere = submit(&nodes, 4, 1, TransactionType::Stake, STAKE, &at("0.0.0.0:0"));
    let poor = submit(&nodes, 4, 2, TransactionType::Stake, STAKE - 1, &at("10.0.0.5:26800"));
    let joins = submit(&nodes, 4, 3, TransactionType::Stake, 2 * STAKE, &at("10.0.0.5:26800"));
    let ask = |nodes: &[Node], client: &mut Reader, hash| {
        let mut e = write_lock(&nodes[0].engine);
        client.outcome(&EngineConnection::new(&mut e), hash).unwrap().map(|found| found.outcome.succeeded)
    };
    // A client hears of it once more than half have followed it (`29` §1.10).
    let told = std::cell::RefCell::new(&mut client);
    run_until(&mut nodes, "the outcome", |nodes| [nowhere, poor, joins].iter().all(|tx| ask(nodes, &mut told.borrow_mut(), *tx).is_some()));
    assert_eq!([nowhere, poor, joins].map(|tx| ask(&nodes, &mut client, tx)), [Some(false), Some(false), Some(true)]);
    assert_eq!(read_lock(&nodes[0].engine).peers_in_state()[&set(5)[4]], "10.0.0.5:26800");
    nodes.push(start(4));
    let mut last = 6;
    while nodes.iter().any(|n| read_lock(&n.engine).seats().now.len() < 5) {
        run(&mut nodes, last);
        last += 1;
        assert!(last < EPOCH + 10, "it never gets in");
    }
    let seats = read_lock(&nodes[0].engine).seats().now.clone();
    let mut weights: Vec<u128> = seats.iter().map(|s| s.weight).collect();
    weights.sort_unstable();
    assert_eq!(weights, [STAKE, STAKE, STAKE, STAKE, 2 * STAKE]);
    let lanes = |nodes: &[Node], height| there(&nodes[0], height);
    while !(1..last).any(|h| lanes(&nodes, h) == 5) {
        last += 1;
        assert!(last < 2 * EPOCH - 12, "the new one contributes nothing");
        run(&mut nodes, last);
    }

    // The client follows, and money moved is proven, before and after.
    let moved = transfer(77, 5, 1);
    assert_eq!(nodes.iter().filter(|n| write_lock(&n.engine).submit(moved.clone())).count(), 1);
    let paid = run_until_quiet(&mut nodes);
    assert!(paid < 2 * EPOCH, "too slow for this test");
    let look = |nodes: &[Node], client: &mut Reader| {
        let mut e = write_lock(&nodes[0].engine);
        client.balance(&EngineConnection::new(&mut e), Address::from_bytes([77; 32])).unwrap()
    };
    let mut late = reader(&nodes);
    // A client that goes by how many have followed waits until that is enough for it (`29` §1.10, D18).
    let until = Instant::now() + Duration::from_secs(60);
    while look(&nodes, &mut client) != Amount::from_nano(5) || look(&nodes, &mut late) != Amount::from_nano(5) {
        nodes.iter_mut().for_each(|n| drop(n.driver.tick(&n.engine).unwrap()));
        assert!(Instant::now() < until, "nobody follows");
    }
    for client in [&mut client, &mut late] {
        assert_eq!(ask(&nodes, client, moved.hash()), Some(true));
        assert_eq!(ask(&nodes, client, joins), Some(true), "from before the change");
        let Reader::Checked(trust) = client else { unreachable!() };
        assert_eq!(trust.seats(), seats);
    }

    // It takes its stake back and leaves.
    submit(&nodes, 4, 4, TransactionType::Unstake, 2 * STAKE, &StakePurpose::Own);
    tick_all_until(&mut nodes, 2 * EPOCH + 2);
    nodes.truncate(4);
    let on = nodes.iter().map(|n| read_lock(&n.engine).height()).max().unwrap() + 3;
    run(&mut nodes, on);
    assert_eq!(read_lock(&nodes[0].engine).seats().now.len(), 4);
    assert!(!read_lock(&nodes[0].engine).peers_in_state().contains_key(&set(5)[4]));
    assert_eq!(look(&nodes, &mut client), Amount::from_nano(5));
    assert_eq!(look(&nodes, &mut late), Amount::from_nano(5));
    same_state(&mut nodes);
}

/// An object and what became of a transaction are proven by the lane that did it,
/// at once, before a checkpoint covers it.
#[test]
fn what_a_lane_did_is_proven_at_once_on_every_node() {
    use crate::engine::EngineConnection;
    use aevor_client::trust::{Reader, StateItem, Trust};
    use aevor_core::privacy::PrivacyLevel;
    use aevor_core::transaction::{created_object_id, Transaction, TransactionOutput};
    use aevor_crypto::agility::{sign_without_program, Signer};
    let (_net, mut nodes) = network("at-once", 4, 4);
    run(&mut nodes, 1);
    let (key, sender) = funded();
    let mut tx = Transaction::new_simple(key.public_key_multi(), Nonce(1), &[], &[], Vec::new());
    let output = TransactionOutput::Create { kind: 1, data: b"deed".to_vec(), privacy_level: PrivacyLevel::Public, owner: sender };
    tx.outputs.push(output);
    tx.metadata.push(("for".into(), b"the house".to_vec()));
    let tx = sign_without_program(tx, &key);
    assert_eq!(nodes.iter().filter(|n| write_lock(&n.engine).submit(tx.clone())).count(), 1);
    let id = created_object_id(&sender, &sender, Nonce(1), 0);
    let mut proven = [None; 4];
    let until = Instant::now() + Duration::from_secs(60);
    while proven.iter().any(Option::is_none) {
        assert!(Instant::now() < until);
        for (node, proven) in nodes.iter_mut().zip(&mut proven) {
            node.driver.tick(&node.engine).unwrap();
            let mut e = write_lock(&node.engine);
            if proven.is_some() || e.transaction_outcome(tx.hash()).is_none() || e.followed_height() != Some(e.height() - 1) {
                continue;
            }
            let (height, included) = (e.height(), e.transaction_height(tx.hash()).unwrap());
            let connection = EngineConnection::new(&mut e);
            let mut trust = Trust::first_contact(&connection, None).unwrap();
            let deed = trust.ask(&connection, &StateItem::Object(id)).unwrap();
            // On a slow machine the next checkpoint may be there already.
            let covered = included < height;
            assert_eq!((deed.checkpoint, deed.value.is_some()), (covered, true));
            let Some(found) = Reader::Checked(trust).outcome(&connection, tx.hash()).unwrap() else { panic!("not found") };
            assert_eq!((found.outcome.succeeded, found.checkpoint), (true, covered));
            assert_eq!(found.outcome.metadata[0].1, b"the house");
            *proven = Some(height);
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let height = proven[0].unwrap();
    // One height later a checkpoint covers it; nothing else has changed.
    run(&mut nodes, height + 4);
    let mut e = write_lock(&nodes[0].engine);
    let connection = EngineConnection::new(&mut e);
    let mut trust = Trust::first_contact(&connection, None).unwrap();
    assert!(trust.ask(&connection, &StateItem::Object(id)).unwrap().checkpoint);
    assert!(trust.ask_outcome(&connection, tx.hash()).unwrap().unwrap().checkpoint);
}

/// What a checkpoint covers is proven as it was at that checkpoint, whatever has changed since.
#[test]
fn what_a_checkpoint_covers_is_proven_as_it_was() {
    use aevor_client::trust::StateItem;
    use aevor_core::storage::AccountRecord;
    let (_net, mut nodes) = network("proven", 4, 4);
    assert!(read_lock(&nodes[0].engine).proven(&StateItem::Validators).unwrap().is_none(), "nothing signed yet");
    let target = StateItem::Account(Address::from_bytes([9; 32]));
    let mut seen = Vec::new();
    // Clients that go by how many have followed are given an answer once some have.
    let until = Instant::now() + Duration::from_secs(60);
    while nodes.iter().any(|n| read_lock(&n.engine).followed_height().is_none()) {
        nodes.iter_mut().for_each(|n| drop(n.driver.tick(&n.engine).unwrap()));
        assert!(Instant::now() < until, "nobody follows");
    }
    for n in 1..=6u64 {
        let tx = transfer(9, 10, n);
        assert_eq!(nodes.iter().filter(|node| write_lock(&node.engine).submit(tx.clone())).count(), 1);
        // Until every node has the payment, whatever height that is.
        run_until_paid(&mut nodes, 9, 10 * u128::from(n));
        for node in &nodes {
            let e = read_lock(&node.engine);
            let answer = e.proven(&target).unwrap().unwrap();
            assert!(answer.root.height <= e.height());
            let (area, key) = target.key();
            let value = answer.proof.is_inclusion.then(|| answer.proof.value.0.clone());
            assert!(answer.proof.verify_against(&answer.root.state_root, area, &key, value.as_deref()));
            let balance = value.map_or(0, |v| bincode::deserialize::<AccountRecord>(&v).unwrap().balance.0);
            seen.push((balance, e.balance_of(Address::from_bytes([9; 32])).0));
        }
    }
    assert!(seen.iter().all(|(proven, now)| proven <= now), "{seen:?}");
    let e = read_lock(&nodes[0].engine);
    let signed = e.followed_height().unwrap();
    for height in 1..=signed {
        assert!(e.proven_block(height).unwrap().is_some());
    }
    assert!(e.proven_block(signed + 1).unwrap().is_none());
}

/// `29` §1.8: nobody waits for those who are gone.
#[test]
fn a_network_goes_on_when_validators_vanish_down_to_the_last_and_takes_them_back() {
    // The first on the list, by key, is among those who stay.
    let mut order: Vec<u8> = (0..4).collect();
    order.sort_by_key(|n| keys(*n).public_key_bytes());
    let net = LocalNetwork::new();
    let mut nodes: Vec<Node> =
        order.iter().map(|i| Node { driver: driver(&net, *i), engine: validator("vanish", *i, 4) }).collect();
    assert!(nodes.iter().any(|n| write_lock(&n.engine).submit(transfer(5, 1, 1))));
    tick_until(&mut nodes, 2);
    let listed = |nodes: &[Node]| read_lock(&nodes[0].engine).seats().now.len();
    let mut gone = nodes.split_off(2);
    // Two of four at the same moment.
    while listed(&nodes) > 2 {
        let next = read_lock(&nodes[0].engine).height() + 1;
        tick_until(&mut nodes, next);
    }
    assert_eq!(listed(&nodes), 2);
    // The next tick reads the new list.
    nodes.iter_mut().for_each(|node| drop(node.driver.tick(&node.engine).unwrap()));
    assert!(nodes.iter().any(|n| write_lock(&n.engine).submit(transfer(5, 2, 2))));
    let next = read_lock(&nodes[0].engine).height() + 3;
    tick_until(&mut nodes, next);
    gone.extend(nodes.split_off(1));
    while listed(&nodes) == 2 {
        let next = read_lock(&nodes[0].engine).height() + 1;
        tick_until(&mut nodes, next);
    }
    // The next tick reads the new list.
    nodes.iter_mut().for_each(|node| drop(node.driver.tick(&node.engine).unwrap()));
    assert!(nodes.iter().any(|n| write_lock(&n.engine).submit(transfer(5, 3, 3))), "alone it takes everybody's");
    let next = read_lock(&nodes[0].engine).height() + 3;
    tick_until(&mut nodes, next);
    assert_eq!(read_lock(&nodes[0].engine).balance_of(Address::from_bytes([5; 32])), Amount::from_nano(6));

    // They come back, catch up and get their seats without anybody's doing.
    nodes.extend(gone);
    // As a live network does; without any pause nobody could catch up.
    nodes.iter_mut().for_each(|node| node.driver.timing.pause = Duration::from_millis(60));
    let until = Instant::now() + Duration::from_secs(60);
    while listed(&nodes) < 4 || nodes.iter().any(|n| !n.driver.is_member()) {
        nodes.iter_mut().for_each(|node| drop(node.driver.tick(&node.engine).unwrap()));
        std::thread::sleep(Duration::from_millis(2));
        assert!(
            Instant::now() < until,
            "{:?}",
            nodes
                .iter()
                .map(|n| {
                    let e = read_lock(&n.engine);
                    (e.height(), n.driver.is_member(), e.is_away(&n.driver.me()), e.seats().now.len(), n.driver.at_the_front.map(|w| w.elapsed()))
                })
                .collect::<Vec<_>>()
        );
    }
    let next = nodes.iter().map(|n| read_lock(&n.engine).height()).max().unwrap() + 3;
    run(&mut nodes, next);
    same_state(&mut nodes);
    assert_eq!(read_lock(&nodes[3].engine).balance_of(Address::from_bytes([5; 32])), Amount::from_nano(6));
}

/// With the clocks and the pace of a live network: whoever stops loses its seat after ten
/// seconds, not after ten checkpoints, of which there are many more by then. Payments go on all
/// the time. When it is back it catches up although nobody waits for it, and gets its seat; one
/// absence costs no stake.
#[test]
fn absence_is_measured_in_time_and_who_returns_catches_up_while_work_goes_on() {
    let mut order: Vec<u8> = (0..4).collect();
    order.sort_by_key(|n| keys(*n).public_key_bytes());
    let net = LocalNetwork::new();
    let mut nodes: Vec<Node> =
        order.iter().map(|i| Node { driver: driver(&net, *i), engine: validator("measured", *i, 4) }).collect();
    nodes.iter_mut().for_each(|node| node.driver.timing = Timing::live());
    let (mut paid, mut last) = (0u64, Instant::now());
    // A payment every 20 ms, so that there is always something to cover.
    let mut go = |nodes: &mut [Node]| {
        if last.elapsed() >= Duration::from_millis(20) {
            last = Instant::now();
            if nodes.iter().any(|n| write_lock(&n.engine).submit(transfer(5, 1, paid + 1))) {
                paid += 1;
            }
        }
        nodes.iter_mut().for_each(|node| drop(node.driver.tick(&node.engine).unwrap()));
        std::thread::sleep(Duration::from_millis(1));
        paid
    };
    let start = Instant::now();
    while nodes.iter().any(|n| read_lock(&n.engine).time() < 1_000) {
        go(&mut nodes);
        assert!(start.elapsed() < Duration::from_secs(30));
    }
    // One that is not home to the payer, or nothing would come in.
    let quiet = (1..4).find(|i| *i != home(&nodes)).unwrap();
    let gone = nodes.remove(quiet);
    let listed = |node: &Node| read_lock(&node.engine).seats().now.len();
    let (left, height) = (Instant::now(), read_lock(&nodes[0].engine).height());
    while listed(&nodes[0]) == 4 {
        go(&mut nodes);
        assert!(left.elapsed() < Duration::from_secs(25), "{}", nodes[0].driver.describe(&nodes[0].engine));
    }
    let (after, checkpoints) = (left.elapsed(), read_lock(&nodes[0].engine).height() - height);
    assert!(after > Duration::from_secs(9), "out after {after:?}");
    assert!(checkpoints > 30, "{checkpoints} checkpoints in {after:?}");
    nodes.push(gone);
    let back = Instant::now();
    while nodes.iter().any(|n| listed(n) < 4 || !n.driver.is_member()) {
        go(&mut nodes);
        assert!(back.elapsed() < Duration::from_secs(40), "{}\n{}", nodes[0].driver.describe(&nodes[0].engine), nodes[3].driver.describe(&nodes[3].engine));
    }
    let paid = go(&mut nodes);
    nodes.iter_mut().for_each(|node| node.driver.timing.idle_interval = Duration::from_millis(50));
    run_until_paid(&mut nodes, 5, u128::from(paid));
    let on = run_until_quiet(&mut nodes);
    run(&mut nodes, on + 2);
    same_state(&mut nodes);
    assert!(nodes.iter().all(|n| read_lock(&n.engine).slashings_for_test() == 0), "one absence is not punished");
}

/// Ten validators with clocks that measure and the pace of a live network, one of them silent
/// from the beginning: payments arrive, and all have the same state.
#[test]
fn ten_validators_find_together_without_a_fixed_pause() {
    let (_net, mut nodes) = network("ten", 10, 9);
    nodes.iter_mut().for_each(|node| node.driver.timing = Timing { idle_interval: Duration::from_millis(200), ..Timing::live() });
    let running = nodes.iter().any(|n| read_lock(&n.engine).sender_is_assigned_to_self(&funded().1));
    run(&mut nodes, 2);
    for n in 1..=5 {
        let took = nodes.iter().any(|node| write_lock(&node.engine).submit(transfer(6, 1, n)));
        assert_eq!(took, running);
    }
    if running {
        run_until_paid(&mut nodes, 6, 5);
    }
    let on = run_until_quiet(&mut nodes);
    run(&mut nodes, on + 2);
    same_state(&mut nodes);
}

/// A validator that was away for a few heights and is back in time keeps its seat.
#[test]
fn a_short_absence_is_forgotten() {
    let (_net, mut nodes) = network("short", 4, 4);
    tick_until(&mut nodes, 2);
    let away = nodes.pop().unwrap();
    tick_until(&mut nodes, 6);
    assert!(nodes.iter().all(|n| read_lock(&n.engine).was_missing(&away.driver.me())));
    let me = away.driver.me();
    nodes.push(away);
    nodes.iter_mut().for_each(|node| node.driver.timing.pause = Duration::from_millis(60));
    let until = Instant::now() + Duration::from_secs(30);
    while nodes.iter().any(|n| read_lock(&n.engine).was_missing(&me)) || read_lock(&nodes[3].engine).height() < 7 {
        nodes.iter_mut().for_each(|node| drop(node.driver.tick(&node.engine).unwrap()));
        std::thread::sleep(Duration::from_millis(2));
        assert!(Instant::now() < until, "still counted as missing");
    }
    let next = read_lock(&nodes[0].engine).height() + 12;
    tick_until(&mut nodes, next);
    assert!(nodes.iter().all(|n| read_lock(&n.engine).seats().now.len() == 4 && !read_lock(&n.engine).is_away(&me)));
}

/// The state says which TEE code counts, and a change the validators decide begins on
/// every node with the same height.
#[test]
fn accepted_code_changes_for_everyone_at_one_height() {
    use aevor_client::rules::{Action, Change};
    use aevor_client::trust::AcceptedCode;
    use aevor_core::tee::TeePlatform;
    use aevor_tee::registry::CodeIdentity;
    let (_net, mut nodes) = network("accepted", 4, 4);
    for node in &nodes {
        write_lock(&node.engine).set_epoch(2);
    }
    let with = |identity: CodeIdentity, platforms: Vec<TeePlatform>, from_time| {
        let mut accepted = AcceptedCode { platforms, ..AcceptedCode::default() };
        accepted.code.allow(identity);
        Change { tee: Some(accepted), ..no_change(from_time) }
    };
    let nitro = || CodeIdentity::new(TeePlatform::AwsNitro, vec![vec![5; 48]; 4]);
    let says = |node: &Node| {
        let mut e = write_lock(&node.engine);
        let mut trust = aevor_client::trust::Trust::from_genesis(e.first_validators().to_vec());
        let connection = crate::engine::EngineConnection::new(&mut e);
        (trust.accepted(&connection).unwrap(), trust.rules(&connection).unwrap().number())
    };
    run(&mut nodes, 2);
    // Far enough ahead for a slow machine.
    let first = read_lock(&nodes[0].engine).height() + 40;
    // One that leaves all validators without a platform they may use is not taken.
    let harmful = with(nitro(), vec![TeePlatform::AwsNitro], first);
    govern(&nodes, &keys(3), 1, &Action::Propose(Box::new(harmful)));
    // The fourth has used its first number for the harmful one, so its word is said by itself.
    let taken = with(nitro(), Vec::new(), first);
    decide(&nodes, 1, &[0, 1, 2], &taken);
    govern(&nodes, &keys(3), 2, &Action::Propose(Box::new(taken)));
    run_until_quiet(&mut nodes);
    assert!(nodes.iter().all(|node| read_lock(&node.engine).rules().proposals.is_empty()));
    // From some height on another release counts, so this one makes no lanes any more.
    let next_release = CodeIdentity::new(TeePlatform::Simulation, vec![vec![1; 32]]);
    let next = with(next_release, Vec::new(), first + 40);
    decide(&nodes, 2, &[0, 1, 2], &next);
    govern(&nodes, &keys(3), 3, &Action::Propose(Box::new(next)));
    assert!(nodes.iter().all(|node| !says(node).0.code.lists(TeePlatform::AwsNitro)));
    run_until_quiet(&mut nodes);
    run(&mut nodes, first + 2);
    for node in &nodes {
        let (accepted, version) = says(node);
        assert!(accepted.code.lists(TeePlatform::AwsNitro) && version == 2);
        assert!(read_lock(&node.engine).accepts_this_release());
    }
    run(&mut nodes, first + 40);
    assert!(nodes.iter().all(|node| !read_lock(&node.engine).accepts_this_release()));
}

/// A free subnet begins to charge. What the members had agreed to holds or ends, as the
/// change says; nobody pays without having agreed; who left keeps what is theirs.
#[test]
fn a_subnet_changes_its_rules_and_treats_earlier_commitments_as_decided() {
    use aevor_client::rules::{Action, Change, Earlier, SubnetRules};
    use aevor_config::economics::FeeConfig;
    use aevor_core::primitives::{GasAmount, GasPrice};
    use aevor_core::transaction::TransactionType;
    use aevor_crypto::agility::Signer;
    let member = |n: u8| Ed25519KeyPair::from_seed([n; 32]);
    let account = |n: u8| aevor_crypto::agility::derive_address(&member(n).public_key_multi());
    let rules = |price: u64, members: &[u8]| {
        let fee = match price {
            0 => FeeConfig::feeless(),
            _ => FeeConfig { base_fee_nano: price, min_gas_price_nano: price, fee_adjustment_bps: 0, ..FeeConfig::default() },
        };
        let mut members: Vec<Address> = members.iter().map(|n| account(*n)).collect();
        members.sort_unstable();
        SubnetRules { fee, permissioned: true, members, commit_for: 1_000 }
    };
    let pay = |from: u8, nonce: u64, highest: u64| {
        let mut tx = aevor_core::transaction::Transaction::new_simple(member(from).public_key_multi(), Nonce(nonce), &[], &[], vec![99; 32]);
        (tx.tx_type, tx.value) = (TransactionType::Transfer, Amount::from_nano(1));
        (tx.gas_limit, tx.max_gas_price) = (GasAmount(10_000), GasPrice(highest));
        aevor_crypto::agility::sign_transaction(tx, &member(from))
    };
    for (tag, earlier) in [("keep", Earlier::Keep), ("end", Earlier::End)] {
        let (_net, mut nodes) = network(&format!("rules-{tag}"), 1, 1);
        {
            let mut e = write_lock(&nodes[0].engine);
            (50..53).for_each(|n| assert!(e.fund(account(n), Amount::from_nano(1_000_000))));
            assert!(e.begin_subnet(("s".into(), "S".into()), rules(0, &[50, 51, 52])));
            e.set_epoch(2);
        }
        run(&mut nodes, 1);
        govern(&nodes, &member(50), 1, &Action::Commit { version: 1, until: 900 });
        let change = Change { subnet: Some(rules(3, &[50, 51])), earlier, ..no_change(8) };
        govern(&nodes, &keys(0), 1, &Action::Propose(Box::new(change)));
        run(&mut nodes, 7);
        // Signed while nothing cost anything, and too late to run then.
        let unaware = pay(51, 1, 0);
        assert_eq!(read_lock(&nodes[0].engine).rules().number(), 2);
        {
            let mut e = write_lock(&nodes[0].engine);
            assert!(!e.submit(unaware), "it never agreed to pay");
            assert!(e.submit(pay(51, 2, 5)));
            // 50 had committed to the free version.
            assert_eq!(e.submit(pay(50, 2, 0)), earlier == Earlier::Keep);
            assert_eq!(e.submit(pay(50, 3, 5)), true);
            // 52 is no longer a member. It can take its money out, and nothing else.
            assert!(e.submit(pay(52, 1, 5)));
            let mut call = pay(52, 2, 5).transaction;
            (call.tx_type, call.value) = (TransactionType::Call, Amount::ZERO);
            assert!(!e.submit(aevor_crypto::agility::sign_transaction(call, &member(52))));
        }
        let height = read_lock(&nodes[0].engine).height();
        run(&mut nodes, height + 3);
        let e = read_lock(&nodes[0].engine);
        let paid = |n: u8| 1_000_000 - e.balance_of(account(n)).0;
        let (fee_of_51, fee_of_50) = (paid(51) - 1, paid(50) - if earlier == Earlier::Keep { 2 } else { 1 });
        assert!(fee_of_51 > 0 && fee_of_51 % 3 == 0, "{fee_of_51}");
        assert_eq!(fee_of_50 == 0, earlier == Earlier::Keep, "{tag}: {fee_of_50}");
        assert!(paid(52) > 1);
        // All that was paid is in the validator's account; nothing came or went.
        let fees = fee_of_50 + fee_of_51 + paid(52) - 1;
        assert_eq!(e.balance_of(e.attestation_address()).0, fees);
    }
}

/// `29` §5.1: what the sender pays arrives, at least nine tenths at whoever made the lane and the
/// rest at those who calculated it along. Every node has the same.
#[test]
fn what_a_sender_pays_arrives_at_those_who_worked() {
    let (_net, mut nodes) = network("rewards", 4, 4);
    let sender = funded().1;
    let at = home(&nodes);
    assert!(write_lock(&nodes[at].engine).submit(transfer(9, 4, 1)));
    run_until_quiet(&mut nodes);
    let account = |i: u8| account_of_key(&keys(i));
    for node in &nodes {
        let e = read_lock(&node.engine);
        let fee = 1_000_000_000 - 4 - e.balance_of(sender).0;
        assert!(fee > 0, "the default policy charges for a transfer");
        let all: u128 = (0..4).map(|i| e.balance_of(account(i)).0).sum();
        let producer = e.balance_of(account(u8::try_from(at).unwrap())).0;
        // A share that waits for the next lane is not there yet.
        assert!(producer * 10 >= fee * 9 && all <= fee, "{producer} and {all} of {fee}");
    }
}

fn account_of_key(key: &Ed25519KeyPair) -> Address {
    aevor_core::primitives::PublicKey(key.public_key_bytes()).to_address()
}

#[test]
fn object_writes_and_staking_execute_identically_everywhere() {
    use aevor_core::primitives::ObjectId;
    use aevor_core::transaction::{Transaction, TransactionType};
    use aevor_crypto::agility::{sign_transaction, Signer};
    let (_net, mut nodes) = network("mixed", 4, 4);
    let (key, sender) = funded();
    let object = aevor_vm::cross_contract::slot_object_id(&sender, &[5; 32]);
    let word = aevor_vm::instructions::Instruction::Ld(u64::from_be_bytes([5; 8]));
    let program = [aevor_vm::instructions::Instruction::Ld(7), word, word, word, word, aevor_vm::instructions::Instruction::SlotWrite];
    let program = aevor_vm::bytecode::BytecodeCodec::encode(&program);
    let signed = |nonce: u64, writes: &[ObjectId], payload: &[u8], kind: TransactionType, value: u128| {
        let mut tx = Transaction::new_simple(key.public_key_multi(), Nonce(nonce), &[], writes, payload.to_vec());
        tx.tx_type = kind;
        tx.value = Amount::from_nano(value);
        // The money covers all that wait together.
        tx.gas_limit = aevor_core::primitives::GasAmount(100_000);
        sign_transaction(tx, &key)
    };
    let kind = Transaction::new_simple(key.public_key_multi(), Nonce(0), &[], &[], Vec::new()).tx_type;
    // A program writing one object, and a payload that is no program.
    let write = signed(1, &[object], &program, kind, 0);
    let garbage = signed(2, &[], b"data", kind, 0);
    let (written, no_program) = (write.hash(), garbage.hash());
    let holder = |nodes: &[Node]| {
        nodes.iter().position(|n| read_lock(&n.engine).sender_is_assigned_to_self(&sender)).unwrap_or(0)
    };
    run(&mut nodes, 1);
    let at = holder(&nodes);
    assert!(write_lock(&nodes[at].engine).submit(write));
    assert!(write_lock(&nodes[at].engine).submit(garbage));
    run_until_quiet(&mut nodes);
    let at = holder(&nodes);
    assert!(write_lock(&nodes[at].engine).submit(signed(3, &[], &[], TransactionType::Stake, 500)));
    run_until_quiet(&mut nodes);
    let at = holder(&nodes);
    assert!(write_lock(&nodes[at].engine).submit(signed(4, &[], &[], TransactionType::Unstake, 200)));
    run_until_quiet(&mut nodes);
    let first = read_lock(&nodes[0].engine);
    assert_eq!(first.stake_of(sender), Amount::from_nano(300));
    for node in &nodes {
        let e = read_lock(&node.engine);
        let became = |hash| e.transaction_outcome(hash).map(|o| (o.succeeded, o.failure));
        assert_eq!(became(written), Some((true, None)));
        assert_eq!(became(no_program), Some((false, Some(aevor_core::transaction::FailureReason::BadProgram))));
    }
    drop(first);
    same_state(&mut nodes);
}

/// Created, handed over with conditions, and deleted, across four validators
/// that each run only their own lane. Everyone ends with the same objects.
#[test]
fn objects_live_and_change_hands_identically_everywhere() {
    use aevor_core::privacy::PrivacyLevel;
    use aevor_core::transaction::{created_object_id, InputAccessType, Transaction, TransactionInput, TransactionOutput};
    use aevor_crypto::agility::{sign_without_program, Signer};
    let (_net, mut nodes) = network("objects", 4, 4);
    let (key, sender) = funded();
    let bob = aevor_core::primitives::Address([0xB0; 32]);
    let id = |n| created_object_id(&sender, &sender, Nonce(1), n);
    let new = |data: &[u8], level| TransactionOutput::Create { kind: 4, data: data.to_vec(), privacy_level: level, owner: sender };
    let act = |nonce, inputs: Vec<TransactionInput>, outputs: Vec<TransactionOutput>| {
        let mut tx = Transaction::new_simple(key.public_key_multi(), Nonce(nonce), &[], &[], Vec::new());
        (tx.inputs, tx.outputs) = (inputs, outputs);
        tx.metadata.push(("reference".into(), format!("no. {nonce}").into_bytes()));
        tx
    };
    let on = |id, version, access_type| TransactionInput { object_id: id, expected_version: version, content_hash: None, access_type };
    let give = |id| TransactionOutput::HandOver { object_id: id, owner: bob };

    run(&mut nodes, 1);
    let submit = |nodes: &[Node], tx: Transaction| {
        let signed = sign_without_program(tx, &key);
        nodes.iter().filter(|n| write_lock(&n.engine).submit(signed.clone())).count()
    };
    // What cannot be kept, or would do nothing, is not let in anywhere.
    let mut long_note = act(1, vec![], vec![new(b"a", PrivacyLevel::Public)]);
    long_note.metadata[0].1 = vec![0; 1024];
    let mut with_program = act(1, vec![], vec![new(b"a", PrivacyLevel::Public)]);
    with_program.payload = vec![0];
    let mut paying = act(1, vec![], vec![new(b"a", PrivacyLevel::Public)]);
    paying.tx_type = aevor_core::transaction::TransactionType::Transfer;
    for refused in [act(1, vec![], vec![]), act(1, vec![], vec![new(b"a", PrivacyLevel::Private)]), long_note, with_program, paying] {
        assert_eq!(submit(&nodes, refused), 0);
    }

    assert_eq!(submit(&nodes, act(1, vec![], vec![new(b"house", PrivacyLevel::Public), new(b"car", PrivacyLevel::Public)])), 1);
    run_until_quiet(&mut nodes);
    // The car is given away; giving the house insists on a version it does not have.
    assert_eq!(submit(&nodes, act(2, vec![on(id(1), Some(0), InputAccessType::ReadWrite)], vec![give(id(1))])), 1);
    assert_eq!(submit(&nodes, act(3, vec![on(id(0), Some(9), InputAccessType::ReadWrite)], vec![give(id(0))])), 1);
    run_until_quiet(&mut nodes);
    assert_eq!(submit(&nodes, act(4, vec![on(id(0), None, InputAccessType::Consume)], vec![])), 1);
    // No longer the sender's.
    assert_eq!(submit(&nodes, act(5, vec![on(id(1), None, InputAccessType::Consume)], vec![])), 1);
    run_until_quiet(&mut nodes);

    let look = |node: &Node, n| {
        let proof = read_lock(&node.engine).prove_object(&id(n)).unwrap();
        aevor_client::exec::object_in(&proof, id(n)).unwrap()
    };
    let (house, car) = (look(&nodes[0], 0), look(&nodes[0], 1));
    assert_eq!((house.metadata.owner, house.metadata.version, house.metadata.deleted, &house.data[..]), (sender, 1, true, &b"house"[..]));
    assert_eq!((car.metadata.owner, car.metadata.version, car.metadata.deleted, &car.data[..]), (bob, 1, false, &b"car"[..]));
    same_state(&mut nodes);
    for node in &nodes {
        assert_eq!((look(node, 0), look(node, 1)), (house.clone(), car.clone()));
        let engine = read_lock(&node.engine);
        // The car is Bob's; the house was deleted and is nobody's.
        assert_eq!((engine.objects_of(&bob, None, 9), engine.objects_of(&sender, None, 9)), (vec![id(1)], vec![]));
        for (nonce, succeeded) in [(1, true), (2, true), (3, false), (4, true), (5, false)] {
            let block = (1..=engine.height()).filter_map(|h| engine.block(h)).flat_map(|b| b.transactions);
            let found: Vec<_> = block
                .filter_map(|t| engine.transaction_outcome(t.hash))
                .filter(|o| o.metadata == [("reference".to_string(), format!("no. {nonce}").into_bytes())])
                .collect();
            assert_eq!((found.len(), found[0].succeeded), (1, succeeded), "{nonce}");
        }
    }
}

/// Nodes that never run a contract still answer for its events, and all of
/// them give a round the same block hash.
/// Each of these is alone in its lane while the other lanes are empty.
#[test]
fn every_kind_of_transaction_and_every_failure_keeps_the_chain_going() {
    use aevor_core::transaction::{SignedTransaction, TransactionType};
    let (_net, mut nodes) = network("kinds", 4, 4);
    let nothing = aevor_vm::bytecode::BytecodeCodec::encode(&[aevor_vm::instructions::Instruction::Ret]);
    let of = |kind: TransactionType, amount: u128, payload: Vec<u8>, nonce: u64| {
        let mut tx = transfer(0, amount, nonce).transaction;
        tx.tx_type = kind;
        tx.payload = payload;
        aevor_crypto::agility::sign_without_program(tx, &funded().0)
    };
    let mut upgrade_of_nothing = vec![9; 32];
    upgrade_of_nothing.extend(&nothing);
    let cases: Vec<(SignedTransaction, bool)> = vec![
        (of(TransactionType::Deploy, 0, nothing.clone(), 1), true),
        (of(TransactionType::Deploy, 0, vec![0xEE; 9], 2), false),
        (of(TransactionType::Upgrade, 0, upgrade_of_nothing, 3), false),
        (transfer(5, u128::MAX / 2, 4), false),
        (transfer(5, 6, 5), true),
        (of(TransactionType::Unstake, 5, Vec::new(), 6), false),
    ];
    for (tx, succeeds) in cases {
        let hash = tx.transaction.hash;
        let at = nodes.iter().position(|n| read_lock(&n.engine).sender_is_assigned_to_self(&funded().1)).unwrap();
        let before = read_lock(&nodes[at].engine).balance_of(funded().1);
        assert!(write_lock(&nodes[at].engine).submit(tx.clone()), "{:?}", tx.transaction.tx_type);
        run_until_quiet(&mut nodes);
        for node in &nodes {
            let engine = read_lock(&node.engine);
            let outcome = engine.transaction_outcome(hash).expect("the network processed it");
            assert_eq!(outcome.succeeded, succeeds, "{:?}", tx.transaction.tx_type);
            assert!(engine.balance_of(funded().1) < before, "every transaction pays, failed ones too");
        }
    }
    same_state(&mut nodes);
}

/// The producer and a validator that only checked the lane must agree on the
/// next base fee, and it must survive a restart.
#[test]
fn the_base_fee_follows_demand_the_same_way_on_every_validator() {
    let (producer, other) = (engine("fee-producer"), engine("fee-other"));
    let mut a = write_lock(&producer);
    let mut b = write_lock(&other);
    for e in [&mut a, &mut b] {
        e.set_attestation_key(keys(1));
        e.set_in_rounds();
    }
    let start = a.current_base_fee();
    let mut enclave = Enclave::start().unwrap();
    let mut round = |a: &mut NodeEngine, b: &mut NodeEngine, txs: Vec<aevor_core::transaction::SignedTransaction>| {
        let built = Arc::new(a.make_lane(&mut enclave, 1, txs).unwrap());
        b.check_lane_alone(&built).unwrap();
        let agreed = a.current_base_fee();
        assert_eq!(built.lane.attestation.settled_fees % u128::from(agreed), 0);
        for e in [&mut *b, &mut *a] {
            e.commit_unconfirmed(std::slice::from_ref(&built)).unwrap();
        }
        assert_eq!(a.ledger_digest(), b.ledger_digest());
        assert_eq!(a.current_base_fee(), b.current_base_fee());
        a.current_base_fee()
    };
    let idle = round(&mut a, &mut b, vec![]);
    assert!(idle < start, "an empty round makes gas cheaper");
    for e in [&mut a, &mut b] {
        e.set_block_gas_limit(100);
    }
    let busy = round(&mut a, &mut b, vec![transfer(9, 4, 1)]);
    assert!(busy > idle, "a full round makes gas dearer");

    // A sender's limit holds: the transaction waits instead of overpaying.
    let mut capped = transfer(9, 4, 2).transaction;
    capped.max_gas_price = aevor_core::primitives::GasPrice(busy - 1);
    let capped = aevor_crypto::agility::sign_transaction(capped, &funded().0);
    assert!(!a.submit(capped.clone()), "too low from the start");
    a.requeue(capped);
    assert!(a.drain_mempool().is_empty());
    assert_eq!(a.pending_count(), 1);
}

#[test]
fn staking_does_not_give_accounts_to_someone_who_produces_no_lanes() {
    use aevor_crypto::agility::Signer;
    let (_net, mut nodes) = network("outside-staker", 4, 4);
    run(&mut nodes, 1);
    let handlers = |nodes: &[Node], account: u8| {
        let account = Address::from_bytes([account; 32]);
        nodes.iter().filter(|n| read_lock(&n.engine).sender_is_assigned_to_self(&account)).count()
    };
    assert!((0..50).all(|a| handlers(&nodes, a) == 1));
    // The staker is an ordinary account, not one of the four.
    let (key, sender) = funded();
    let mut tx = aevor_core::transaction::Transaction::new_simple(key.public_key_multi(), Nonce(1), &[], &[], Vec::new());
    tx.tx_type = aevor_core::transaction::TransactionType::Stake;
    tx.value = Amount::from_nano(1_000);
    // The whole signed limit is set aside first; with the usual one nothing would be left to stake.
    tx.gas_limit = aevor_core::primitives::GasAmount(10_000);
    let tx = aevor_crypto::agility::sign_transaction(tx, &key);
    for node in &nodes {
        let mut e = write_lock(&node.engine);
        assert_eq!(e.submit(tx.clone()), e.sender_is_assigned_to_self(&sender));
    }
    run_until(&mut nodes, "the stake", |nodes| nodes.iter().all(|n| read_lock(&n.engine).stake_of(sender) == Amount::from_nano(1_000)));
    assert!((0..50).all(|a| handlers(&nodes, a) == 1));
}

/// A network that can be cut into parts. Messages carry who sent them.
struct Cable {
    end: LocalEndpoint,
    who: u8,
    /// The part each is in.
    parts: Arc<std::sync::Mutex<[u8; 8]>>,
}

impl MessageTransport for Cable {
    fn broadcast(&self, message: NetworkMessage) {
        let NetworkMessage::Block(mut bytes) = message else { return };
        bytes.push(self.who);
        bytes.push(self.parts.lock().unwrap()[usize::from(self.who)]);
        self.end.broadcast(NetworkMessage::Block(bytes));
    }

    fn drain_inbound(&self) -> Vec<NetworkMessage> {
        let own = self.parts.lock().unwrap()[usize::from(self.who)];
        let heard = self.end.drain_inbound().into_iter().filter_map(|message| {
            let NetworkMessage::Block(mut bytes) = message else { return None };
            let part = bytes.pop()?;
            bytes.pop()?;
            (part == own).then_some(NetworkMessage::Block(bytes))
        });
        heard.collect()
    }

    fn set_peers(&self, _: &[[u8; 32]], _: &[std::net::SocketAddr]) {}
}

struct Cut {
    nodes: Vec<(LaneDriver<Cable>, RwLock<NodeEngine>)>,
    parts: Arc<std::sync::Mutex<[u8; 8]>>,
    /// The last payment of the funded account that each node has carried out as its home.
    carried_out: Vec<u64>,
}

impl Cut {
    fn new(tag: &str, n: u8) -> Self {
        let (net, parts) = (LocalNetwork::new(), Arc::new(std::sync::Mutex::new([0; 8])));
        // Not a thousand empty checkpoints a second.
        let calm = Timing { idle_interval: Duration::from_millis(40), ..Timing::fast() };
        let start = |i: u8| {
            let cable = Cable { end: net.connect(), who: i, parts: parts.clone() };
            (LaneDriver::new(cable, keys(i), u32::from(i), None, calm).unwrap(), validator(tag, i, n))
        };
        Self { nodes: (0..n).map(start).collect(), parts, carried_out: vec![0; usize::from(n)] }
    }

    fn split(&self, parts: &[u8]) {
        self.parts.lock().unwrap()[..parts.len()].copy_from_slice(parts);
    }

    fn go(&mut self, which: &[usize], what: &str, done: impl Fn(&Self) -> bool) {
        let until = Instant::now() + Duration::from_secs(60);
        while !done(self) {
            for i in which {
                let (driver, engine) = &mut self.nodes[*i];
                driver.tick(engine).unwrap();
                // What a home has done is never lost (`29` §1.0, point 8). At no moment it is in no lane and
                // not waiting either. This looks only for a loss. That what is *shared* stands as it is, and is not
                // made anew, is asked by `what_both_parts_have_shared_stands_as_it_is` (§1.8f). (At another
                // home it arrives with the checkpoint that weaves it in, §1.5, so balances say nothing.)
                let e = read_lock(engine);
                if e.sender_is_assigned_to_self(&funded().1) {
                    let done = e.last_nonce_of(&funded().1).unwrap_or(0);
                    // Only what it is still going to lay counts, not what it has laid aside.
                    let to_come = driver.own_to_come(&e);
                    let held = |nonce: u64| {
                        let mut own = to_come.iter().flat_map(|digest| &driver.lanes[digest].lane.txs.all);
                        own.any(|tx| tx.sender() == funded().1 && tx.transaction.nonce.0 == nonce)
                    };
                    for nonce in done + 1..=self.carried_out[*i] {
                        assert!(held(nonce) || e.is_waiting(&funded().1, nonce), "{what}: node {i} has lost payment {nonce}");
                    }
                    self.carried_out[*i] = self.carried_out[*i].max(done);
                }
            }
            std::thread::sleep(Duration::from_millis(1));
            let heights: Vec<_> = self.nodes.iter().map(|(d, e)| (read_lock(e).height(), d.open.len())).collect();
            if Instant::now() >= until {
                self.nodes.iter().for_each(|(d, e)| eprintln!("{}", d.describe(e)));
                panic!("{what}: {heights:?}");
            }
        }
    }

    fn height(&self, i: usize) -> u64 {
        read_lock(&self.nodes[i].1).height()
    }

    fn balance(&self, i: usize, to: u8) -> u128 {
        read_lock(&self.nodes[i].1).balance_of(Address::from_bytes([to; 32])).0
    }

    /// An object never has two homes (`29` §1.0e, §1.8, rule 5): of all homes that the funded account has
    /// on any node, one at most is another than at the beginning. Checkpoints are not compared: each
    /// part establishes its own, and nobody has to agree.
    fn one_home(&self, at_first: Option<Address>) {
        let homes: BTreeSet<Address> = self.nodes.iter().filter_map(|(_, e)| read_lock(e).home_of(&funded().1)).collect();
        let moved = homes.iter().filter(|home| Some(**home) != at_first).count();
        assert!(moved <= 1, "it has moved to two homes: {homes:?}");
    }

    fn home(&self) -> Option<Address> {
        read_lock(&self.nodes[0].1).home_of(&funded().1)
    }

    /// Who is home to the funded account.
    fn at(&self) -> usize {
        (0..self.nodes.len()).find(|i| read_lock(&self.nodes[*i].1).sender_is_assigned_to_self(&funded().1)).expect("its home is running")
    }

    /// An account that is at home with somebody else than the funded one: nothing comes there but with a
    /// checkpoint that weaves the lane in (`29` §1.5).
    fn elsewhere(&self) -> u8 {
        let e = read_lock(&self.nodes[self.at()].1);
        (100..200).find(|to| !e.sender_is_assigned_to_self(&Address::from_bytes([*to; 32]))).unwrap()
    }

    /// The last payment of the funded account that is done at its home.
    fn done(&self, at: usize) -> u64 {
        read_lock(&self.nodes[at].1).last_nonce_of(&funded().1).unwrap_or(0)
    }

    /// How many lanes of this validator checkpoints have woven in, as it knows itself.
    fn woven_in(&self, at: usize) -> u64 {
        read_lock(&self.nodes[at].1).covered_tip(&self.nodes[at].0.me()).0
    }

    /// With whom node `at` says that this payment of the funded account is shared. `None`: in no lane.
    fn shared(&self, at: usize, tx: &aevor_core::transaction::SignedTransaction) -> Option<Vec<Hash>> {
        read_lock(&self.nodes[at].1).shared_with(tx.hash())
    }

    fn pay(&self, to: u8, amount: u128, nonce: u64) -> bool {
        self.nodes.iter().any(|(_, e)| write_lock(e).submit(transfer(to, amount, nonce)))
    }
}

/// `29` §1.0d, §1.8c, C9: two and two of four, without a word between them. A cut halts nobody: both
/// parts go on along the true path with what is at home there, and establish checkpoints of their own.
/// Nothing gets two homes. When they hear each other again nothing true is lost.
#[test]
fn a_split_network_goes_on_in_both_parts_and_comes_together_again() {
    let mut net = Cut::new("cut", 4);
    let all = [0, 1, 2, 3];
    net.go(&all, "beginning", |n| (0..4).all(|i| n.height(i) >= 2));
    let home = net.home();
    net.split(&[0, 0, 1, 1]);
    let before = net.height(0).max(net.height(2));
    assert!(net.pay(50, 7, 1));
    net.go(&all, "apart", |n| (0..4).all(|i| n.height(i) > before + 4));
    net.one_home(home);
    let paid = (0..4).filter(|i| net.balance(*i, 50) == 7).count();
    assert_eq!(paid, 2, "the part with its home has the payment");
    net.split(&[0, 0, 0, 0]);
    net.go(&all, "together", |n| (0..4).all(|i| n.balance(i, 50) == 7));
    net.one_home(home);
    assert!(net.pay(50, 1, 2));
    net.go(&all, "afterwards", |n| (0..4).all(|i| n.balance(i, 50) == 8));
    net.one_home(home);
}

/// Three of four vanish at the same moment. The one that stays goes on (`29` §1.0, point 9): it does its
/// own work and establishes checkpoints. What it shares with nobody is not transmitted (§1.4, D41): the money
/// is away from the sender and has not arrived anywhere. A home does not move meanwhile, since that may
/// happen only once (§1.8, rule 5). When the others are back everything goes out, and nothing is lost.
#[test]
fn one_that_is_left_alone_goes_on_and_nothing_of_it_is_lost() {
    let mut net = Cut::new("alone", 4);
    let all = [0, 1, 2, 3];
    net.go(&all, "beginning", |n| (0..4).all(|i| n.height(i) >= 2));
    let (first, home, to) = (net.home(), net.at(), net.elsewhere());
    let mut parts = [1u8; 4];
    parts[home] = 0;
    net.split(&parts);
    let woven = net.woven_in(home);
    for n in 1..=5 {
        assert!(net.pay(to, 1, n));
        net.go(&[home], "it stops working", |net| net.done(home) == n);
    }
    let start = net.height(home);
    net.go(&[home], "it stands still", |net| net.height(home) > start + 3);
    assert_eq!(net.balance(home, to), 0, "it has arrived though nobody else has it");
    assert_eq!(net.woven_in(home), woven, "a checkpoint names what only its maker has");
    net.one_home(first);
    net.split(&[0; 4]);
    net.go(&all, "back", |n| (0..4).all(|i| n.balance(i, to) == 5));
    net.one_home(first);
}

/// A node that starts again has another enclave. The network takes its lanes again after two
/// checkpoints, and it never confirms two different checkpoints for one height.
#[test]
fn after_a_restart_the_new_enclave_is_accepted_and_nothing_is_signed_twice() {
    let base = std::env::temp_dir().join(format!("aevor-restart-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let net = LocalNetwork::new();
    let home = {
        let e = validator("restart-home", 0, 4);
        let e = read_lock(&e);
        (0..4u8).find(|i| e.home_of(&funded().1) == Some(aevor_core::primitives::PublicKey(set(4)[usize::from(*i)]).to_address())).unwrap()
    };
    let new = |i: u8| LaneDriver::new(net.connect(), keys(i), u32::from(i), Some(base.join(i.to_string())), Timing::fast()).unwrap();
    let mut nodes: Vec<Node> = (0..4).map(|i| Node { driver: new(i), engine: validator("restart", i, 4) }).collect();
    assert!(write_lock(&nodes[usize::from(home)].engine).submit(transfer(60, 1, 1)));
    run(&mut nodes, 4);
    let node = &mut nodes[usize::from(home)];
    let (old, confirmed) = (node.driver.enclave.lane_key(), node.driver.journal.confirmed.unwrap());
    assert_eq!(read_lock(&node.engine).accepted_lane_key(&set(4)[usize::from(home)]), Some(old));
    // What was still open is not on disk.
    node.driver.back_to(&node.engine, 0).unwrap();
    node.driver = new(home);
    assert_eq!(node.driver.journal.confirmed, Some(confirmed));
    assert!(write_lock(&node.engine).submit(transfer(60, 2, 2)));
    let until = Instant::now() + Duration::from_secs(60);
    while nodes.iter().any(|n| read_lock(&n.engine).balance_of(Address::from_bytes([60; 32])).0 != 3) {
        nodes.iter_mut().for_each(|n| drop(n.driver.tick(&n.engine).unwrap()));
        std::thread::sleep(Duration::from_millis(1));
        assert!(Instant::now() < until, "its lanes are not taken again");
    }
    let key = read_lock(&nodes[0].engine).accepted_lane_key(&set(4)[usize::from(home)]);
    assert!(key.is_some_and(|key| key != old));
    let _ = std::fs::remove_dir_all(&base);
}

/// The enclave of a validator is broken and signs two lanes for one number. Whoever sees both
/// reports it, and it loses stake and seat, once.
#[test]
fn two_lanes_for_one_number_cost_stake_and_seat() {
    let (net, mut nodes) = network("two", 4, 4);
    let cheat = set(4)[1];
    let account = aevor_core::primitives::PublicKey(cheat).to_address();
    let stake = Amount::from_nano(10_000);
    let rich = |e: &mut NodeEngine| {
        for key in set(4) {
            let account = aevor_core::primitives::PublicKey(key).to_address();
            e.fund(account, Amount::from_nano(stake.0 + crate::engine::FEES));
            e.stake(account, stake).unwrap();
            e.offer_for_test(account, key);
        }
        e.set_min_validator_stake(Amount::from_nano(1));
        let seats = e.seats_for(set(4));
        e.begin_with(seats).unwrap();
        e.know_the_list();
    };
    let twin = validator("two-twin", 1, 4);
    rich(&mut write_lock(&twin));
    nodes.iter().for_each(|node| rich(&mut write_lock(&node.engine)));
    let mut enclave = Enclave::start().unwrap();
    let [first, second] = [1, 2].map(|amount| {
        enclave.forget_for_test();
        let mut e = write_lock(&twin);
        let tx = aevor_core::transaction::Transaction::new_simple(
            aevor_crypto::agility::Signer::public_key_multi(&keys(1)), Nonce(amount), &[], &[], vec![70; 32],
        );
        let mut tx = tx;
        tx.tx_type = aevor_core::transaction::TransactionType::Transfer;
        tx.value = Amount::from_nano(u128::from(amount));
        e.make_lane(&mut enclave, 1, vec![aevor_crypto::agility::sign_without_program(tx, &keys(1))]).unwrap()
    });
    let end = net.connect();
    for lane in [&first, &second] {
        end.broadcast(NetworkMessage::Block(bincode::serialize(&Message::Lane(Box::new(lane.clone()))).unwrap()));
    }
    // The cheat itself does not run; the others see both.
    let _ = nodes.remove(1);
    let until = Instant::now() + Duration::from_secs(60);
    while nodes.iter().any(|n| read_lock(&n.engine).seats().now.iter().any(|seat| seat.key == cheat)) {
        nodes.iter_mut().for_each(|n| drop(n.driver.tick(&n.engine).unwrap()));
        std::thread::sleep(Duration::from_millis(1));
        let dropped = nodes.iter().map(|n| {
            let e = read_lock(&n.engine);
            (e.height(), n.driver.open.len(), e.pending_count(), n.driver.lanes.len(), e.dropped_reasons(), e.slashing_history().slash_count_for(&aevor_core::primitives::Hash256(cheat)), e.seats().now.len())
        });
        if Instant::now() >= until {
            nodes.iter().for_each(|n| eprintln!("{}", n.driver.describe(&n.engine)));
            panic!("nobody punishes it: {:?}", dropped.collect::<Vec<_>>());
        }
    }
    for node in &nodes {
        let e = read_lock(&node.engine);
        assert_eq!(e.slashing_history().slash_count_for(&aevor_core::primitives::Hash256(cheat)), 1);
        assert!(e.stake_of(account) < stake);
    }
    same_state(&mut nodes);
}

/// One goes on alone for very long, and so do the others. Whoever has less is behind, not different
/// (`29` §1.0e): as soon as they hear each other it takes in what it lacks, without going through all
/// of the long stretch.
#[test]
fn one_that_was_alone_for_long_catches_up_at_once() {
    let mut net = Cut::new("long-alone", 4);
    let all = [0, 1, 2, 3];
    net.go(&all, "beginning", |n| (0..4).all(|i| n.height(i) >= 2));
    let first = net.home();
    let far = (0..4).find(|i| !read_lock(&net.nodes[*i].1).sender_is_assigned_to_self(&funded().1)).unwrap();
    let mut parts = [0u8; 4];
    parts[far] = 1;
    net.split(&parts);
    for (driver, _) in &mut net.nodes {
        driver.timing = Timing { idle_interval: Duration::ZERO, guess: Duration::from_millis(5), ..driver.timing };
    }
    let start = (0..4).map(|i| net.height(i)).max().unwrap();
    assert!(net.pay(52, 3, 1));
    net.go(&all, "alone", |n| (0..4).all(|i| n.height(i) > start + 60));
    assert_eq!(net.balance(far, 52), 0, "it has not heard of it");
    for (driver, _) in &mut net.nodes {
        driver.timing = Timing { idle_interval: Duration::from_millis(40), ..Timing::fast() };
    }
    net.split(&[0; 4]);
    // Its look through the long stretch has just passed the place that matters. Going through
    // all of it once more would take two steps for each checkpoint.
    net.nodes[far].0.ticks = 24;
    let mut steps = 0;
    while net.balance(far, 52) != 3 {
        for (driver, engine) in &mut net.nodes {
            driver.tick(engine).unwrap();
        }
        std::thread::sleep(Duration::from_millis(5));
        steps += 1;
        assert!(steps < 60, "{}", net.nodes[far].0.describe(&net.nodes[far].1));
    }
    net.one_home(first);
}

/// `29` §1.0, point 8: whoever starts a new enclave takes in the checkpoint in which the others accept its key,
/// like any other. It once refused exactly that one, went on alone each time and never got its lanes in.
#[test]
fn whoever_starts_a_new_enclave_stays_with_the_others() {
    let (_net, mut nodes) = network("own-key", 4, 4);
    run(&mut nodes, 3);
    let at = home(&nodes);
    let me = nodes[at].driver.me();
    nodes[at].driver.start_anew = true;
    let tick = |nodes: &mut [Node], i: usize| drop(nodes[i].driver.tick(&nodes[i].engine).unwrap());
    // It says its new key, and the others go on without it.
    tick(&mut nodes, at);
    let key = nodes[at].driver.enclave.lane_key();
    let deadline = Instant::now() + Duration::from_secs(60);
    let with_it = loop {
        (0..4).filter(|i| *i != at).for_each(|i| tick(&mut nodes, i));
        let mut others = nodes.iter().flat_map(|n| n.driver.checkpoints.values()).filter(|c| c.proposer != me);
        if let Some(found) = others.find(|c| c.keys.iter().filter_map(new_key).any(|new| new == (me, key))) {
            break found.clone();
        }
        assert!(Instant::now() < deadline, "nobody accepts its key");
        std::thread::sleep(Duration::from_millis(1));
    };
    let place = (with_it.height, with_it.id());
    let Node { driver, engine } = &mut nodes[at];
    driver.take_checkpoint(with_it, false, engine);
    assert!(driver.checkpoints.contains_key(&place), "it refuses what accepts its own key");
    assert!(write_lock(&nodes[at].engine).submit(transfer(5, 7, 1)));
    run_until_paid(&mut nodes, 5, 7);
}

/// V6, D41, `29` §1.4: "If a home never shares with others, then it never was transmitted." The sender sees
/// it all along, and with whom it is shared as soon as it is. Hearing somebody is not sharing with it.
#[test]
fn what_is_shared_with_nobody_was_never_transmitted() {
    let mut net = Cut::new("not-transmitted", 4);
    let all = [0, 1, 2, 3];
    net.go(&all, "beginning", |n| (0..4).all(|i| n.height(i) >= 2));
    let (at, to) = (net.at(), net.elsewhere());
    let mut parts = [0u8; 4];
    parts[at] = 1;
    net.split(&parts);
    let tx = transfer(to, 7, 1);
    assert_eq!(net.shared(at, &tx), None, "it is in no lane yet");
    let (from, woven) = (net.height(at), net.woven_in(at));
    assert!(net.pay(to, 7, 1));
    let heard = net.nodes[(at + 1) % 4].0.me();
    net.go(&[at], "it does not do its own work", |n| n.done(at) == 1);
    net.nodes[at].0.heard.insert(heard);
    // Far longer than an answer takes.
    let until = Instant::now() + net.nodes[at].0.step() * 4;
    net.go(&[at], "it stands still", |n| n.height(at) > from + 5 && Instant::now() > until);
    assert_eq!(net.shared(at, &tx), Some(Vec::new()), "nobody has it, and that is what the sender has to see");
    assert_eq!(net.balance(at, to), 0, "it has arrived though it was never sent");
    assert_eq!(net.woven_in(at), woven, "a checkpoint names what only its maker has");
    net.split(&[0; 4]);
    net.go(&all, "it is never transmitted", |n| (0..4).all(|i| n.balance(i, to) == 7));
    assert!(net.shared(at, &tx).is_none_or(|with| !with.is_empty()), "it has arrived, and nobody has it?");
}

/// C14, D40, `29` §1.8f: "If the payment is valid and made on a lane it is sent." The home of an account is with
/// one other in one part of a cut network, and pays. Meanwhile the other part gets much further. When they
/// hear each other again the payment stands **as it is**, in the very lane it was made in, on every node:
/// the same place, the same result, the same fee. Nothing is made anew because somebody else got further.
#[test]
fn what_both_parts_have_shared_stands_as_it_is() {
    let mut net = Cut::new("both-parts", 4);
    let all = [0, 1, 2, 3];
    // One payment makes gas dearer.
    net.nodes.iter().for_each(|(_, engine)| write_lock(engine).set_block_gas_limit(100));
    // Nobody is away long enough to leave the list. What may happen only once is not what this is about.
    net.nodes.iter_mut().for_each(|(driver, _)| driver.timing.counts = false);
    net.go(&all, "beginning", |n| (0..4).all(|i| n.height(i) >= 2));
    let (at, to) = (net.at(), net.elsewhere());
    // The first on the list is in this part, so the chain's time goes on here and the price can move (§1.8).
    let first = (0..4).min_by_key(|i| net.nodes[*i].0.me()).unwrap();
    let with = if first == at { (at + 1) % 4 } else { first };
    let others: Vec<usize> = (0..4).filter(|i| ![at, with].contains(i)).collect();
    let far = others[0];
    let mut parts = [1u8; 4];
    (parts[at], parts[with]) = (0, 0);
    net.split(&parts);
    for i in &others {
        net.nodes[*i].0.timing.idle_interval = Duration::ZERO;
    }
    let from = net.height(far);
    // The first ones make the price here another than there. The last one is the one that is watched.
    let price = |n: &Cut, i: usize| read_lock(&n.nodes[i].1).current_base_fee();
    let began = Instant::now();
    let mut n = 0;
    while price(&net, at) == price(&net, far) {
        assert!(began.elapsed() < Duration::from_secs(8), "both parts have the same price; this shows nothing");
        n += 1;
        assert!(net.pay(to, 1, n));
        net.go(&all, "apart", |net| net.balance(at, to) == u128::from(n) && net.balance(with, to) == u128::from(n));
    }
    let last = n + 1;
    assert!(net.pay(to, 1, last));
    net.go(&all, "apart", |n| n.balance(at, to) == u128::from(last) && n.balance(with, to) == u128::from(last) && n.height(far) > from + 60);
    // The lanes with this payment in the checkpoints that node `i` stands on.
    let tx = transfer(to, 1, last).hash();
    let lanes = |n: &Cut, i: usize| -> BTreeSet<Hash> {
        let decided = (0..n.height(i)).filter_map(|h| read_lock(&n.nodes[i].1).decided_round(h));
        let lanes = decided.filter_map(|bytes| bincode::deserialize::<Decision>(&bytes).ok()).flat_map(|d| d.lanes);
        lanes.filter(|lane| lane.txs.all.iter().any(|signed| signed.hash() == tx)).map(|lane| lane.digest()).collect()
    };
    let shared = lanes(&net, with);
    assert!(shared.len() == 1 && shared == lanes(&net, at), "nothing was shared; this shows nothing");
    for i in &others {
        net.nodes[*i].0.timing.idle_interval = Duration::from_millis(40);
    }
    net.split(&[0; 4]);
    net.go(&all, "together", |n| (0..4).all(|i| n.balance(i, to) == u128::from(last)));
    for i in all {
        assert_eq!(lanes(&net, i), shared, "node {i} has the payment, and not in the lane in which it was made");
    }
}

/// `29` §1.8, rule 4: right after a change of the list both have to agree, the one before and the new one. So whoever the
/// change has taken off still confirms what follows it. Without it the chain's time would stand still if the
/// others of the old list are not more than half.
#[test]
fn whoever_a_change_takes_off_the_list_still_confirms_for_the_old_one() {
    let (_net, mut nodes) = network("both-lists", 4, 1);
    let Node { driver, engine } = &mut nodes[0];
    driver.tick(engine).unwrap();
    let me = driver.me();
    let old = driver.weights.clone();
    let mut new = old.clone();
    new.remove(&me);
    (driver.weights, driver.lists) = (new.clone(), vec![new, old]);
    assert!(!driver.is_member() && driver.is_asked());
    driver.lists.pop();
    assert!(!driver.is_asked(), "once the old list no longer counts nobody asks it");
}

/// `29` §1.8f: what was received in one part of a cut network and passed on there stands too. The second payment uses
/// what had arrived with the first, at a checkpoint that only this part has. When the parts hear each other, both
/// arrive everywhere, and nobody who has the money already sees it go away again on the way.
#[test]
fn what_was_received_and_passed_on_in_one_part_stands_too() {
    use aevor_crypto::agility::Signer;
    let mut net = Cut::new("passed-on", 4);
    let all = [0, 1, 2, 3];
    net.nodes.iter_mut().for_each(|(driver, _)| driver.timing.counts = false);
    net.go(&all, "beginning", |n| (0..4).all(|i| n.height(i) >= 2));
    let at = net.at();
    // Somebody who is at home with another validator, and has nothing yet.
    let (with, middle) = (30..=250u8)
        .map(|seed| Ed25519KeyPair::from_seed([seed; 32]))
        .find_map(|key| Some(((0..4).find(|i| *i != at && read_lock(&net.nodes[*i].1).sender_is_assigned_to_self(&account_of_key(&key)))?, key)))
        .unwrap();
    let pays_on = |to: u8, amount: u128| {
        let mut tx = aevor_core::transaction::Transaction::new_simple(middle.public_key_multi(), Nonce(1), &[], &[], vec![to; 32]);
        tx.tx_type = aevor_core::transaction::TransactionType::Transfer;
        tx.value = Amount::from_nano(amount);
        aevor_crypto::agility::sign_without_program(tx, &middle)
    };
    let first = {
        let (key, _) = funded();
        let mut tx = aevor_core::transaction::Transaction::new_simple(key.public_key_multi(), Nonce(1), &[], &[], account_of_key(&middle).0.to_vec());
        tx.tx_type = aevor_core::transaction::TransactionType::Transfer;
        tx.value = Amount::from_nano(100_000_000);
        aevor_crypto::agility::sign_without_program(tx, &key)
    };
    let others: Vec<usize> = (0..4).filter(|i| ![at, with].contains(i)).collect();
    let mut parts = [1u8; 4];
    (parts[at], parts[with]) = (0, 0);
    net.split(&parts);
    for i in &others {
        net.nodes[*i].0.timing.idle_interval = Duration::ZERO;
    }
    let from = net.height(others[0]);
    assert!(write_lock(&net.nodes[at].1).submit(first));
    net.go(&all, "it does not arrive", |n| read_lock(&n.nodes[with].1).balance_of(account_of_key(&middle)).0 == 100_000_000);
    let to = (100..200).find(|to| read_lock(&net.nodes[at].1).sender_is_assigned_to_self(&Address::from_bytes([*to; 32]))).unwrap();
    assert!(write_lock(&net.nodes[with].1).submit(pays_on(to, 5)));
    net.go(&all, "it is not passed on", |n| [at, with].iter().all(|i| n.balance(*i, to) == 5) && n.height(others[0]) > from + 40);
    for i in &others {
        net.nodes[*i].0.timing.idle_interval = Duration::from_millis(40);
    }
    net.split(&[0; 4]);
    let gone = std::cell::Cell::new(false);
    net.go(&all, "together", |n| {
        gone.set(gone.get() || [at, with].iter().any(|i| n.balance(*i, to) != 5));
        (0..4).all(|i| n.balance(i, to) == 5)
    });
    assert!(!gone.get(), "whoever had it saw it go away again");
}

/// `29` §1.0, points 4, 8 and 9, D5, D12: the network is cut at random, again and again. That halts nobody:
/// each goes on, alone too. What is true stays true: a payment that its home has made is done there at once and
/// is never lost. It arrives elsewhere once somebody has it (§1.4). In the end everybody who has heard of
/// everything has the same, without having agreed on anything. Nobody is asked how many have confirmed what.
#[test]
fn cuts_at_random_halt_nobody_and_nothing_true_is_lost() {
    // Half of them with clocks that measure, as in a live network. Six are few: whoever changes how parts come
    // together tries many more, such as `AEVOR_SEEDS=100-199`.
    let asked_for = std::env::var("AEVOR_SEEDS").ok();
    let asked_for = asked_for.as_deref().and_then(|text| text.split_once('-')).and_then(|(from, to)| Some((from.parse().ok()?, to.parse().ok()?)));
    let (from, to) = asked_for.unwrap_or((1u64, 6));
    for seed in from..=to {
        let mut dice = seed;
        let mut roll = move |sides: u64| {
            dice = dice.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (dice >> 33) % sides
        };
        let mut net = Cut::new(&format!("random-{seed}"), 4);
        net.nodes.iter_mut().for_each(|(driver, _)| driver.timing.counts = seed % 2 == 0);
        let all = [0, 1, 2, 3];
        net.go(&all, "beginning", |n| (0..4).all(|i| n.height(i) >= 1));
        let first = net.home();
        let mut paid = 0;
        for _ in 0..12 {
            let kinds = 1 + roll(3);
            let parts: Vec<u8> = (0..4).map(|_| u8::try_from(roll(kinds)).unwrap()).collect();
            net.split(&parts);
            let home = (0..4).find(|i| read_lock(&net.nodes[*i].1).sender_is_assigned_to_self(&funded().1));
            if net.pay(80, 1, paid + 1) {
                paid += 1;
            }
            let from: Vec<u64> = (0..4).map(|i| net.height(i)).collect();
            // Whoever was away for long is off the list and home to nothing, until it says that it is back
            // (`29` §1.8, rule 4).
            net.go(&all, "a cut halts somebody", |n| (0..4).all(|i| n.height(i) > from[i] || !n.nodes[i].0.is_member()));
            if let Some(home) = home {
                net.go(&all, &format!("seed {seed}, parts {parts:?}: home {home} does not make payment {paid}"), |n| n.done(home) >= paid);
            }
            net.one_home(first);
        }
        net.split(&[0; 4]);
        net.go(&all, "at the end", |n| (0..4).all(|i| n.balance(i, 80) == u128::from(paid) && n.nodes[i].0.is_member()));
        net.one_home(first);
        assert!(paid > 3);
    }
}

/// Whoever applies a checkpoint must get the same as everybody else. Called for each one, in
/// all tests; says what differs.
pub(super) fn same_result(id: Hash, engine: &NodeEngine) {
    type Known = std::collections::HashMap<Hash, Vec<(String, String)>>;
    // Each test has a thread and a network of its own.
    thread_local!(static KNOWN: std::cell::RefCell<Known> = std::cell::RefCell::new(Known::new()));
    let now = engine.all_that_follows_from_a_checkpoint();
    let before = KNOWN.with_borrow_mut(|known| known.entry(id).or_insert_with(|| now.clone()).clone());
    for (a, b) in before.iter().zip(&now) {
        assert!(a == b, "one checkpoint, two results:\n{a:?}\n{b:?}");
    }
    assert_eq!(before.len(), now.len());
}

/// How long somebody waits for a silent validator is what the network needs to answer, without
/// a least or a most. One late answer is no reason to panic.
#[test]
fn waiting_follows_how_fast_the_network_answers() {
    let ms = Duration::from_millis;
    let mut answers = Answers::guess(ms(1_000));
    assert_eq!(answers.patience(), ms(1_000), "only a guess yet");
    [40, 44, 38, 41, 43, 40, 39, 42].into_iter().for_each(|took| answers.note(ms(took)));
    assert!((ms(80)..ms(150)).contains(&answers.patience()), "{answers:?}");
    answers.note(ms(700));
    assert!(answers.patience() > ms(500), "{answers:?}");
    (0..60).for_each(|_| answers.note(Duration::from_micros(300)));
    assert!(answers.patience() < ms(2), "side by side: {answers:?}");
    (0..60).for_each(|_| answers.note(Duration::from_secs(9)));
    assert!((Duration::from_secs(18)..Duration::from_secs(20)).contains(&answers.patience()), "to the moon: {answers:?}");
    answers.worked(Duration::from_secs(30));
    assert_eq!(answers.patience(), Duration::from_secs(60), "a slow machine does not rush others");
}

/// The chain's time runs as fast as real time, however many checkpoints there are, and is the
/// same on every node. One of four whose clock is a year ahead, and which publishes its share of
/// the checkpoints, does not move it. Stake is free after its time and not after so many
/// checkpoints. A validator that starts anew goes on with the chain's time.
#[test]
fn the_chains_time_is_measured_and_a_false_clock_changes_nothing() {
    let (net, mut nodes) = network("time", 4, 4);
    let staker = Address::from_bytes([77; 32]);
    for node in &mut nodes {
        node.driver.timing.counts = false;
        let mut e = write_lock(&node.engine);
        e.fund(staker, Amount::from_nano(1_000));
        e.stake(staker, Amount::from_nano(600)).unwrap();
        e.unstake(staker, Amount::from_nano(600), 2).unwrap();
    }
    nodes[3].driver.enclave.stand_still_at(31_536_000_000);
    run(&mut nodes, 6);
    let time = |nodes: &[Node]| read_lock(&nodes[0].engine).time();
    let (start, from, height) = (Instant::now(), time(&nodes), read_lock(&nodes[0].engine).height());
    assert_eq!(read_lock(&nodes[0].engine).balance_of(staker).0, 400, "two seconds are not over");
    while start.elapsed() < Duration::from_millis(1_500) {
        nodes.iter_mut().for_each(|node| drop(node.driver.tick(&node.engine).unwrap()));
        std::thread::sleep(Duration::from_millis(2));
    }
    let (passed, real) = (time(&nodes) - from, u64::try_from(start.elapsed().as_millis()).unwrap());
    // It is as late as the confirmations it goes by, at both looks: up to 700 ms at the first makes the
    // difference larger, up to 700 ms at the second smaller.
    assert!(passed <= real + 700 && passed + 700 >= real, "{passed} ms on the chain, {real} ms really");
    let checkpoints = read_lock(&nodes[0].engine).height() - height;
    assert!(checkpoints > 3, "{checkpoints}");
    let deadline = Instant::now() + Duration::from_secs(20);
    while nodes.iter().any(|n| read_lock(&n.engine).balance_of(staker).0 < 1_000) {
        nodes.iter_mut().for_each(|node| drop(node.driver.tick(&node.engine).unwrap()));
        std::thread::sleep(Duration::from_millis(2));
        assert!(Instant::now() < deadline);
    }
    for node in &nodes {
        let e = read_lock(&node.engine);
        let block = (1..=e.height()).filter_map(|h| e.block(h)).find(|b| b.time >= 2_000).unwrap();
        assert!(block.height <= e.height() && e.now() >= 2 && e.now() < 60);
    }
    same_state(&mut nodes);
    // After a start its clock begins at nothing and learns the chain's time.
    let again = &mut nodes[1];
    again.driver = driver(&net, 1);
    again.driver.timing.counts = false;
    again.driver.tick(&again.engine).unwrap();
    assert!(again.driver.enclave.sign_time(1, &[0; 32]).0 >= read_lock(&again.engine).time());
}

/// A confirmation that this validator really signs, of whatever it likes.
fn confirmation_of(by: &Ed25519KeyPair, enclave: &Enclave, height: u64, id: Hash) -> Message {
    let (time, signature) = enclave.sign_time(height, &id);
    let mut c = Confirmation {
        clock: Reading { time, enclave: enclave.lane_key(), signature },
        height,
        id,
        names_enough: false,
        voter: by.public_key_bytes(),
        signature: by.sign(&vote_bytes(height, 0, 1, Some(id))).0 .0.to_vec(),
        above: Vec::new(),
        above_signature: Vec::new(),
    };
    c.above_signature = by.sign(&c.above_bytes()).0 .0.to_vec();
    Message::Confirmation(c)
}

fn say(end: &LocalEndpoint, message: &Message) {
    end.broadcast(NetworkMessage::Block(bincode::serialize(message).unwrap()));
}

/// One of four says, in messages it really signs and in some that nobody signed, that the network
/// is far ahead. The others do not believe it and go on as before.
#[test]
fn one_liar_cannot_make_others_believe_they_are_behind() {
    let (net, mut nodes) = network("liar-height", 4, 4);
    run(&mut nodes, 3);
    let (liar, enclave) = (net.connect(), Enclave::start().unwrap());
    let here = nodes.iter().map(|n| read_lock(&n.engine).height()).max().unwrap();
    for height in [here + 5_000, u64::MAX] {
        say(&liar, &confirmation_of(&keys(3), &enclave, height, [9; 32]));
        let base = nodes[0].driver.base;
        let (round, proposer) = (vec![established_by(&keys(3).public_key_bytes()), stands_on(&base.before), (keys(3).public_key_bytes(), WITHOUT_LANE)], keys(3).public_key_bytes());
        let nobody = Checkpoint { height, base, round, keys: Vec::new(), before: Vec::new(), proposer, enclave: enclave.lane_key(), proof: Vec::new() };
        say(&liar, &Message::Checkpoint(Box::new(nobody)));
    }
    nodes[..3].iter_mut().for_each(|node| drop(node.driver.tick(&node.engine).unwrap()));
    for node in &nodes[..3] {
        assert!(node.driver.seen_height <= read_lock(&node.engine).height() + WINDOW, "seen {}", node.driver.seen_height);
    }
    assert!(nodes.iter().any(|n| write_lock(&n.engine).submit(transfer(71, 5, 1))));
    run_until_paid(&mut nodes, 71, 5);
}

/// One of four, whose enclave is broken, floods the others with confirmations and checkpoints of
/// its own invention. What they keep of it stays small, and they go on; what it says truly
/// afterwards still counts.
#[test]
fn one_validator_cannot_fill_the_memory_of_the_others() {
    let (net, mut nodes) = network("flood", 4, 4);
    run(&mut nodes, 3);
    let flood = net.connect();
    let height = read_lock(&nodes[0].engine).height();
    let base = nodes[0].driver.base;
    for n in 0..400u32 {
        let mut id = [7; 32];
        id[..4].copy_from_slice(&n.to_le_bytes());
        say(&flood, &confirmation_of(&keys(3), &nodes[3].driver.enclave, height + u64::from(n % 8), id));
        let round = vec![established_by(&keys(3).public_key_bytes()), stands_on(&base.before), (id, WITHOUT_LANE)];
        let mut c = Checkpoint { height: height + 1, base, round, keys: Vec::new(), before: Vec::new(), proposer: keys(3).public_key_bytes(), enclave: nodes[3].driver.enclave.lane_key(), proof: Vec::new() };
        nodes[3].driver.enclave.forget_for_test();
        c.proof = nodes[3].driver.enclave.sign_checkpoint(c.height, &c.id()).unwrap();
        say(&flood, &Message::Checkpoint(Box::new(c)));
    }
    // Few, but big: a confirmation that builds on 100,000 checkpoints, and one that names as many lanes.
    let Message::Confirmation(mut big) = confirmation_of(&keys(3), &nodes[3].driver.enclave, height + 5, [9; 32]) else { unreachable!() };
    big.above = (0..100_000u64).map(|n| (n, [1; 32])).collect();
    big.above_signature = keys(3).sign(&big.above_bytes()).0 .0.to_vec();
    say(&flood, &Message::Confirmation(big));
    let round = (0..100_000u32).map(|n| (keys(3).public_key_bytes(), std::array::from_fn(|i| n.to_be_bytes().get(i).copied().unwrap_or(1)))).collect();
    let mut wide = Checkpoint { height: height + 6, base, round, keys: Vec::new(), before: Vec::new(), proposer: keys(3).public_key_bytes(), enclave: nodes[3].driver.enclave.lane_key(), proof: Vec::new() };
    wide.proof = nodes[3].driver.enclave.sign_checkpoint(wide.height, &wide.id()).unwrap();
    say(&flood, &Message::Checkpoint(Box::new(wide)));
    nodes[..3].iter_mut().for_each(|node| node.driver.receive(&node.engine));
    for node in &nodes[..3] {
        assert!(node.driver.confirmations.values().flat_map(BTreeMap::values).all(|c| c.above.len() < 100));
        assert!(node.driver.checkpoints.values().all(|c| c.round.len() < 2_000));
        let (confirmations, checkpoints) = (node.driver.confirmations.values().map(BTreeMap::len).sum::<usize>(), node.driver.checkpoints.len());
        assert!(confirmations < 120 && checkpoints < 60, "{confirmations} confirmations, {checkpoints} checkpoints");
    }
    assert!(nodes.iter().any(|n| write_lock(&n.engine).submit(transfer(72, 5, 1))));
    run_until_paid(&mut nodes, 72, 5);
}

/// Whoever does not stand in the state as a validator cannot announce an enclave, however often.
#[test]
fn strangers_are_not_heard() {
    let (_net, mut nodes) = network("strangers", 4, 3);
    run(&mut nodes, 2);
    let node = &mut nodes[0];
    let mut announce = |by: &Ed25519KeyPair| {
        let (me, key) = (by.public_key_bytes(), Enclave::start().unwrap().lane_key());
        let e = read_lock(&node.engine);
        let data = aevor_client::service::answer_data(&me, &key_question(&e), &key);
        let evidence = e.attest(&data).unwrap();
        let signature = by.sign(&aevor_client::lane::signed_message(data.to_vec(), Some(&evidence))).0 .0.to_vec();
        drop(e);
        node.driver.take_key(ServiceAnswer { answer: key.to_vec(), provider: me, evidence, signature }, true, &node.engine);
        node.driver.announced.contains_key(&me)
    };
    assert!((100..110).all(|n| !announce(&Ed25519KeyPair::from_seed([n; 32]))));
    assert!(announce(&keys(3)), "a validator that was silent so far is heard");
}

/// Enclave keys are in the state root from the first on, before anybody has made a lane.
#[test]
fn the_root_covers_the_first_enclave_keys() {
    // Two networks that differ in nothing but the key.
    let root = |tag: &'static str| {
        let one = move || {
            let (_net, mut nodes) = network(tag, 1, 1);
            tick_until(&mut nodes, 1);
            let (e, me) = (read_lock(&nodes[0].engine), nodes[0].driver.me());
            assert!(e.lane_tip(&me).0 == 0 && e.accepted_lane_key(&me).is_some());
            (e.height(), e.checkpoint_root())
        };
        std::thread::spawn(one).join().unwrap()
    };
    let (a, b) = (root("first-key-a"), root("first-key-b"));
    assert!(a.0 == b.0 && a.1 != b.1, "{a:?} {b:?}");
}

/// Two of five that are cut off go on at their pace.
#[test]
fn a_part_that_is_cut_off_does_not_lose_patience() {
    let mut net = Cut::new("cut-pace", 5);
    net.go(&[0, 1, 2, 3, 4], "beginning", |n| (0..5).all(|i| n.height(i) >= 2));
    net.split(&[1, 1, 0, 0, 0]);
    let (from, usual) = (net.height(0), net.nodes[0].0.answers.usual);
    net.go(&[0, 1], "apart", |n| n.height(0) > from + 8);
    assert!(net.nodes[0].0.answers.usual <= usual * 2, "{:?} was {usual:?}", net.nodes[0].0.answers);
}

/// `29` §1.4: whoever has a lane says so again when its maker sends it again. Otherwise one lost message would
/// leave it "not transmitted" for ever, though somebody has it: here its maker is the only one that is fast
/// enough to establish a checkpoint, and it names no lane of its own that nobody has.
#[test]
fn that_somebody_has_a_lane_is_said_again_if_it_was_not_heard() {
    let (_net, mut nodes) = network("said-again", 2, 2);
    let maker = home(&nodes);
    let (other, me) = (1 - maker, nodes[maker].driver.me());
    nodes[other].driver.timing.pause = Duration::from_secs(3600);
    assert!(write_lock(&nodes[maker].engine).submit(transfer(5, 7, 1)));
    let calculated = |n: &Node| n.driver.lanes.values().any(|held| held.lane.producer() == me && held.same == Some(true));
    let until = Instant::now() + Duration::from_secs(30);
    while !calculated(&nodes[other]) {
        for i in [maker, other] {
            let Node { driver, engine } = &mut nodes[i];
            driver.tick(engine).unwrap();
        }
        assert!(Instant::now() < until, "the other one never has it");
        std::thread::sleep(Duration::from_millis(1));
    }
    // Its word is lost.
    drop(nodes[maker].driver.transport.drain_inbound());
    assert!(nodes[maker].driver.calculated.is_empty(), "it was heard; this shows nothing");
    run_until(&mut nodes, "that its maker hears of it", |nodes| read_lock(&nodes[maker].engine).covered_tip(&me).0 > 0);
}

/// Asking for the same lane again and again gets no more answers than somebody who needs it
/// would.
#[test]
fn small_questions_do_not_make_a_node_flood_the_network() {
    let (net, mut nodes) = network("questions", 4, 4);
    run(&mut nodes, 2);
    assert!(nodes.iter().any(|n| write_lock(&n.engine).submit(transfer(73, 5, 1))));
    let at = home(&nodes);
    let node = &mut nodes[at];
    let mut lanes = Vec::new();
    while lanes.is_empty() {
        node.driver.tick(&node.engine).unwrap();
        lanes = node.driver.lanes.values().map(|held| (held.lane.digest(), held.lane.producer(), held.lane.head.number)).collect();
    }
    let asks = net.connect();
    for _ in 0..200 {
        say(&asks, &Message::WantLaneCalled(lanes[0].0));
        say(&asks, &Message::WantLane(lanes[0].1, lanes[0].2));
    }
    // Nor does it remember questions for heights that do not exist.
    (0..1_000).chain([u64::MAX - 1_000_000]).for_each(|n| say(&asks, &Message::WantDecision(1_000_000 + n)));
    asks.drain_inbound();
    node.driver.receive(&node.engine);
    let here = read_lock(&node.engine).height();
    assert!(node.driver.served.keys().all(|height| *height <= here), "{:?} at {here}", node.driver.served.keys());
    let answers = asks.drain_inbound().len();
    assert!((1..=8).contains(&answers), "{answers} answers to 400 questions");
}

/// Whoever is not on the list is not heard, and nobody can speak for another. A checkpoint that
/// no known enclave has proven is not taken.
#[test]
fn messages_from_outsiders_and_forged_confirmations_are_ignored() {
    let (net, mut nodes) = network("forged", 2, 1);
    let outsider = net.connect();
    let node = &mut nodes[0];
    node.driver.tick(&node.engine).unwrap();
    let height = node.driver.present_height();
    let (id, forger) = ([9; 32], keys(9));
    for voter in [keys(1).public_key_bytes(), forger.public_key_bytes()] {
        let clock = Enclave::start().unwrap();
        let (time, signature) = clock.sign_time(height, &id);
        let mut c = Confirmation {
            clock: Reading { time, enclave: clock.lane_key(), signature },
            height,
            id,
            names_enough: false,
            voter,
            signature: forger.sign(&vote_bytes(height, 0, 1, Some(id))).0 .0.to_vec(),
            above: Vec::new(),
            above_signature: Vec::new(),
        };
        c.above_signature = forger.sign(&c.above_bytes()).0 .0.to_vec();
        outsider.broadcast(NetworkMessage::Block(bincode::serialize(&Message::Confirmation(c)).unwrap()));
    }
    // A checkpoint of somebody whose enclave nobody knows.
    let mut enclave = Enclave::start().unwrap();
    let mut c = Checkpoint {
        height, base: node.driver.base, round: vec![established_by(&keys(1).public_key_bytes()), stands_on(&node.driver.base.before), (keys(1).public_key_bytes(), WITHOUT_LANE)], keys: Vec::new(), before: Vec::new(),
        proposer: keys(1).public_key_bytes(), enclave: enclave.lane_key(), proof: Vec::new(),
    };
    c.proof = enclave.sign_checkpoint(height, &c.id()).unwrap();
    let forged = c.id();
    outsider.broadcast(NetworkMessage::Block(bincode::serialize(&Message::Checkpoint(Box::new(c))).unwrap()));
    node.driver.tick(&node.engine).unwrap();
    assert!(!node.driver.confirmations.contains_key(&(height, id)));
    assert!(!node.driver.checkpoints.contains_key(&(height, forged)));
}

/// Two of six are registered on SGX, which this machine lacks: they make no lanes and vouch
/// for none, but follow. The others check each other.
#[test]
fn a_lane_is_judged_only_by_validators_of_its_own_platform() {
    use aevor_core::tee::TeePlatform::IntelSgx;
    let (_net, mut nodes) = network("groups", 6, 6);
    let at = home(&nodes);
    let others: Vec<u8> = (0..6).rev().filter(|i| usize::from(*i) != at).take(2).collect();
    for node in &nodes {
        let platforms = (0..6).map(|i| (keys(i).public_key_bytes(), if others.contains(&i) { IntelSgx } else { aevor_core::tee::TeePlatform::Simulation }));
        write_lock(&node.engine).set_declared_platforms(platforms);
    }
    assert!(write_lock(&nodes[at].engine).submit(transfer(5, 7, 1)));
    let sgx: Vec<Hash> = others.iter().map(|i| keys(*i).public_key_bytes()).collect();
    let until = Instant::now() + Duration::from_secs(60);
    let mut judged = false;
    while nodes.iter().any(|n| read_lock(&n.engine).balance_of(Address::from_bytes([5; 32])) != Amount::from_nano(7)) {
        assert!(Instant::now() < until, "{:?}", nodes.iter().map(|n| read_lock(&n.engine).height()).collect::<Vec<_>>());
        for (i, node) in nodes.iter_mut().enumerate() {
            let ticked = node.driver.tick(&node.engine);
            assert!(ticked.is_ok() || others.iter().any(|o| usize::from(*o) == i), "{ticked:?}");
            let engine = read_lock(&node.engine);
            for held in node.driver.lanes.values().filter(|held| held.lane.producer() == keys(u8::try_from(at).unwrap()).public_key_bytes()) {
                let Some((_, checkers)) = node.driver.checkers(&engine, &held.lane) else { continue };
                assert_eq!(checkers.group.len(), 3, "the other validators with the software TEE");
                // Only whoever knows that platform checks its report (`29` §1.7).
                let said = node.driver.verdicts.get(&held.lane.digest());
                assert!(said.into_iter().flatten().all(|(checker, v)| !sgx.contains(checker) && v.accepted));
                judged = true;
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(judged);
    same_state(&mut nodes);
}

/// `29` §1.8c, point 7, §1.4: what an established checkpoint has woven in counts. Confirmations add up by
/// themselves and are no condition: here nobody else gives one. Somebody has to *have* the lane, though, and
/// says that it has calculated it; that is no confirmation of a checkpoint.
#[test]
fn a_checkpoint_counts_without_anybody_confirming_it() {
    let (_net, mut nodes) = network("unconfirmed", 4, 1);
    let Node { driver, engine } = &mut nodes[0];
    let me = driver.me();
    if read_lock(engine).sender_is_assigned_to_self(&funded().1) {
        assert!(write_lock(engine).submit(transfer(5, 7, 1)));
    } else {
        // Its own lane, with whatever is at home with it.
        let lane = Arc::new(write_lock(engine).make_lane(&mut driver.enclave, 0, Vec::new()).unwrap());
        write_lock(engine).add_lane(&lane).unwrap();
        driver.lanes.insert(lane.digest(), Held { lane, accepted: Some(true), same: None, misfit: None });
    }
    let until = Instant::now() + Duration::from_secs(30);
    while read_lock(engine).covered_tip(&me).0 == 0 {
        driver.tick(engine).unwrap();
        for lane in driver.lanes.values().map(|held| held.lane.clone()).collect::<Vec<_>>() {
            let mut said = Calculated { producer: me, number: lane.head.number, lane: lane.digest(), same: true, by: set(4)[1], signature: Vec::new() };
            said.signature = keys(1).sign(&said.bytes()).0 .0.to_vec();
            driver.handle(Message::Calculated(said), engine);
        }
        assert!(Instant::now() < until, "nothing is woven in: {}", driver.describe(engine));
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(driver.confirmations.values().flat_map(BTreeMap::keys).all(|who| *who == me), "somebody has confirmed; this shows nothing");
}

/// `29` §1.0a, §1.17: what others confirm stops nobody. Whoever has something else goes on by its own
/// calculation; it does not stop and does not throw its state away.
#[test]
fn a_node_keeps_to_its_own_path_whatever_others_confirm() {
    let (_net, mut nodes) = network("other-state", 4, 4);
    // Something is wrong with the state of this one from the start.
    write_lock(&nodes[3].engine).stake(funded().1, Amount::from_nano(1)).unwrap();
    let others = |node: &Node| (read_lock(&node.engine).genesis_hash(), read_lock(&node.engine).state_root());
    assert_eq!(others(&nodes[0]).0, others(&nodes[3]).0, "it is in another network; this shows nothing");
    assert_ne!(others(&nodes[0]).1, others(&nodes[3]).1, "nothing is wrong with it; this shows nothing");
    let on = read_lock(&nodes[0].engine).height() + 5;
    let until = Instant::now() + Duration::from_secs(20);
    while nodes.iter().any(|n| read_lock(&n.engine).height() < on) {
        for node in &mut nodes {
            let ticked = node.driver.tick(&node.engine);
            assert!(ticked.is_ok(), "somebody stops: {:?}", ticked.err().map(|e| e.to_string()));
        }
        assert!(Instant::now() < until, "somebody is held up: {}", nodes.iter().map(|n| n.driver.describe(&n.engine)).collect::<Vec<_>>().join("\n"));
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Nodes that never run a contract still answer for its events, and the list of events is part
/// of what a lane attests.
#[test]
fn contract_events_reach_every_node() {
    use aevor_crypto::agility::Signer;
    use aevor_vm::instructions::Instruction;
    let (_net, mut nodes) = network("events", 4, 4);
    let key = funded().0;
    let program = [Instruction::Ld(7), Instruction::Ld(42), Instruction::Emit, Instruction::Ret];
    let payload = aevor_vm::bytecode::BytecodeCodec::encode(&program);
    let tx = aevor_core::transaction::Transaction::new_simple(key.public_key_multi(), Nonce(1), &[], &[], payload);
    let tx = aevor_crypto::agility::sign_transaction(tx, &key);
    let at = home(&nodes);
    let lane = {
        let mut e = write_lock(&nodes[at].engine);
        e.set_independent();
        e.make_lane(&mut Enclave::start().unwrap(), 0, vec![tx.clone()]).unwrap()
    };
    let mut more = lane.clone();
    more.txs.events.push((tx.hash(), 1, 1));
    let e = read_lock(&nodes[0].engine);
    assert!(e.check_lane_alone(&lane).is_ok() && e.check_lane_alone(&more).is_err());
    drop(e);
    assert!(write_lock(&nodes[at].engine).submit(tx.clone()));
    run_until_quiet(&mut nodes);
    same_state(&mut nodes);
    assert!(nodes.iter().all(|n| read_lock(&n.engine).events_for_transaction(tx.hash()) == Some(vec![(7, 42)])));
}

/// What a validator registered decides which TEE attests, not what the machine has.
#[test]
fn a_validator_attests_only_with_the_tee_it_registered() {
    use aevor_core::tee::TeePlatform::{IntelSgx, Simulation};
    let (_net, mut nodes) = network("registered", 1, 1);
    assert_eq!(read_lock(&nodes[0].engine).registered_platform(), Simulation);
    write_lock(&nodes[0].engine).set_declared_platforms([(keys(0).public_key_bytes(), IntelSgx)]);
    assert!(write_lock(&nodes[0].engine).submit(transfer(5, 7, 1)));
    // No SGX here: no lane at all, and what waited for one still waits.
    let Node { driver, engine } = &mut nodes[0];
    assert!((0..50).any(|_| driver.tick(engine).is_err_and(|e| e.to_string().contains("made no report"))));
    assert!(driver.lanes.is_empty());
    assert_eq!(read_lock(engine).pending_count(), 1);
}

/// The software TEE is checked like any other platform: another program, evidence for other
/// work, a platform the network does not take, or none at all is refused.
#[test]
fn the_software_tee_is_checked_like_any_other_platform() {
    use aevor_core::tee::TeePlatform::{AmdSev, Simulation};
    use aevor_tee::evidence::AttestationEvidence;
    let (maker, checker) = (validator("checked-maker", 1, 2), validator("checked-other", 0, 2));
    let mut maker = write_lock(&maker);
    maker.set_independent();
    let lane = maker.make_lane(&mut Enclave::start().unwrap(), 1, Vec::new()).unwrap();
    let mut checker = write_lock(&checker);
    let holds = |checker: &NodeEngine, lane: &ChainLane| checker.check_lane_alone(lane).and_then(|()| checker.check_evidence(&lane.lane)).is_ok();
    assert!(holds(&checker, &lane));
    let Some(AttestationEvidence::Simulation { report }) = &lane.lane.attestation.tee_evidence else { panic!("no report") };
    let data = report.user_data.clone();
    for evidence in [
        None,
        Some(AttestationEvidence::Simulation { report: aevor_tee::software::attest(&[1; 32], &data).unwrap() }),
        Some(AttestationEvidence::Simulation { report: aevor_tee::software::attest(&report.measurement, &[0; 64]).unwrap() }),
        Some(AttestationEvidence::Keystone { report: vec![7; 1352] }),
    ] {
        let mut other = lane.clone();
        other.lane.attestation.tee_evidence = evidence;
        assert!(!holds(&checker, &other));
        // Signed by the validator all the same: it still proves nothing.
        assert!(checker.check_evidence(&other.lane).is_err());
    }
    checker.set_permitted_platforms([AmdSev].into());
    assert!(!holds(&checker, &lane));
    checker.set_permitted_platforms([Simulation].into());
    assert!(holds(&checker, &lane));
}

/// Rebuilding the state must not make a validator confirm something else for a height it has
/// confirmed; and a damaged journal stops it instead of being taken for an empty one.
#[test]
fn rebuilding_the_state_does_not_forget_what_was_confirmed() {
    let base = std::env::temp_dir().join(format!("aevor-kept-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let (old, new) = (base.join("old"), base.join("new"));
    let start = |dir: &std::path::Path| LaneDriver::new(LocalNetwork::new().connect(), keys(0), 0, Some(dir.to_path_buf()), Timing::fast());
    let mut before = start(&old).unwrap();
    let engine = validator("kept", 0, 1);
    let until = Instant::now() + Duration::from_secs(30);
    while before.journal.confirmed.is_none() {
        before.tick(&engine).unwrap();
        assert!(Instant::now() < until);
    }
    keep_signatures(&old, &new).unwrap();
    assert_eq!(start(&new).unwrap().journal.confirmed, before.journal.confirmed);
    keep_signatures(&base.join("none"), &base.join("other")).unwrap();
    std::fs::write(new.join(JOURNAL), b"x").unwrap();
    assert!(start(&new).is_err());
    let _ = std::fs::remove_dir_all(&base);
}

/// `29` §1.7, §1.8b, §1.17: a validator of another platform takes a public lane in by calculating
/// it. It waits for nobody's word; here nobody of the producer's platform is there to give one.
#[test]
fn a_lane_is_taken_in_by_calculating_and_not_by_anybodys_word() {
    use aevor_core::tee::TeePlatform::{AmdSev, Simulation};
    let (_net, mut nodes) = network("certificate", 4, 4);
    let at = home(&nodes);
    let stranger = (at + 1) % 4;
    for node in &nodes {
        let of = |i: u8| (keys(i).public_key_bytes(), if usize::from(i) == stranger { AmdSev } else { Simulation });
        write_lock(&node.engine).set_declared_platforms((0..4).map(of));
    }
    assert!(write_lock(&nodes[at].engine).submit(transfer(5, 7, 1)));
    let until = Instant::now() + Duration::from_secs(20);
    while read_lock(&nodes[stranger].engine).balance_of(Address::from_bytes([5; 32])) != Amount::from_nano(7) {
        for i in [at, stranger] {
            let node = &mut nodes[i];
            let _ = node.driver.tick(&node.engine);
        }
        assert!(Instant::now() < until, "it waits for somebody's word");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// A quiet network makes a checkpoint only now and then. A payment does not wait for that to
/// be covered.
#[test]
fn a_payment_is_covered_without_waiting_for_the_pause_of_a_quiet_network() {
    let (_net, mut nodes) = network("quiet", 4, 4);
    for node in &mut nodes {
        node.driver.timing = Timing { idle_interval: Duration::from_secs(600), ..Timing::fast() };
    }
    assert!(nodes.iter().any(|n| write_lock(&n.engine).submit(transfer(5, 7, 1))));
    let until = Instant::now() + Duration::from_secs(60);
    let there = |n: &Node| {
        let engine = read_lock(&n.engine);
        n.driver.open.iter().all(|taken| taken.checkpoint.lanes().next().is_none())
            && engine.lanes_ahead().is_empty()
            && engine.balance_of(Address::from_bytes([5; 32])) == Amount::from_nano(7)
    };
    while !nodes.iter().all(there) {
        assert!(Instant::now() < until, "{}", nodes[0].driver.describe(&nodes[0].engine));
        for node in &mut nodes {
            node.driver.tick(&node.engine).unwrap();
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let height = read_lock(&nodes[0].engine).height();
    let quiet = Instant::now() + Duration::from_millis(500);
    while Instant::now() < quiet {
        nodes.iter_mut().for_each(|n| drop(n.driver.tick(&n.engine).unwrap()));
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(read_lock(&nodes[0].engine).height() <= height + 1, "then it is quiet again");
}

/// The network knows of every validator what it runs in and what it runs. Only those with the
/// same TEE, the same code and the same version check each other's lanes.
#[test]
fn a_lane_is_checked_by_those_with_the_same_environment() {
    let (_net, mut nodes) = network("environment", 6, 6);
    run(&mut nodes, 3);
    let list = set(6);
    for node in &nodes {
        let engine = read_lock(&node.engine);
        let known: BTreeSet<_> = list.iter().map(|v| engine.accepted_environment(v)).collect();
        assert_eq!(known.len(), 1, "all run the same here");
        assert!(known.first().unwrap().is_some());
    }
    let at = home(&nodes);
    let lane = {
        let node = &mut nodes[at];
        let mut engine = write_lock(&node.engine);
        engine.make_lane(&mut node.driver.enclave, 0, vec![transfer(5, 7, 1)]).unwrap()
    };
    let producer = lane.producer();
    let watching = (at + 1) % 6;
    let Node { driver, engine } = &mut nodes[watching];
    let group = |driver: &LaneDriver<LocalEndpoint>| {
        let (_, checkers) = driver.checkers(&read_lock(engine), &lane).unwrap();
        checkers.group.into_keys().collect::<BTreeSet<Hash>>()
    };
    let others: Vec<Hash> = list.iter().copied().filter(|v| *v != producer).collect();
    assert_eq!(group(driver), others.iter().copied().collect(), "everybody but the producer");
    // Two of them run another version, on the same TEE, approved like the first.
    let me = driver.me();
    let newer: Vec<Hash> = others.iter().copied().filter(|v| *v != me).take(2).collect();
    for validator in &newer {
        let key = read_lock(engine).accepted_lane_key(validator).unwrap();
        write_lock(engine).set_environment(key, [9; 32]);
    }
    let same = group(driver);
    assert!(same.len() == 3 && newer.iter().all(|v| !same.contains(v)));
    // The producer runs what those two run: only they check it, and this node does not.
    write_lock(engine).set_environment(lane.head.lane_key, [9; 32]);
    assert_eq!(group(driver), newer.iter().copied().collect());
    let digest = lane.digest();
    let hold = |driver: &mut LaneDriver<LocalEndpoint>| {
        driver.lanes.insert(digest, Held { lane: Arc::new(lane.clone()), accepted: None, same: None, misfit: None });
        driver.judge(engine);
        driver.lanes[&digest].accepted
    };
    let _ = hold(driver);
    assert!(!driver.verdicts.get(&digest).is_some_and(|said| said.contains_key(&me)));
    // Nobody else runs it: everybody checks its evidence. That says something else than the key.
    write_lock(engine).set_environment(lane.head.lane_key, [8; 32]);
    assert!(group(driver).is_empty());
    assert_eq!(hold(driver), Some(false));
    // And if it says the same, the evidence is enough, against what the network has approved.
    let real = read_lock(engine).environment_in(lane.lane.attestation.tee_evidence.as_ref().unwrap()).unwrap();
    write_lock(engine).set_environment(lane.head.lane_key, real);
    for validator in others.iter().filter(|v| **v != me) {
        let key = read_lock(engine).accepted_lane_key(validator).unwrap();
        write_lock(engine).set_environment(key, [9; 32]);
    }
    let mine = read_lock(engine).accepted_lane_key(&me).unwrap();
    write_lock(engine).set_environment(mine, [9; 32]);
    assert!(group(driver).is_empty());
    assert_eq!(hold(driver), Some(true));
    assert!(!driver.verdicts.get(&digest).is_some_and(|said| said.contains_key(&me)), "it vouches only for its own kind");
}

fn copy_folder(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let path = entry.unwrap().path();
        let to = to.join(path.file_name().unwrap());
        if path.is_dir() {
            copy_folder(&path, &to);
        } else if std::fs::copy(&path, &to).is_err() {
            assert!(!path.exists(), "only a file that is gone by now cannot be copied");
        }
    }
}

/// The power goes out for everybody at the same moment. The newest checkpoints are only in memory,
/// but every validator has confirmed it already and may confirm nothing else for that height.
/// The network goes on all the same, and nothing is lost.
#[test]
fn all_validators_restart_at_once_and_the_network_goes_on() {
    // The last time with clocks that measure, as in a live network.
    for (n, counts) in [(1u8, true), (4, true), (4, false)] {
        let root = std::env::temp_dir().join(format!("aevor-all-restart-{n}-{counts}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut base = root.join("0");
        let open = |base: &std::path::Path, i: u8| {
            let (owner, public) = (Address::from_bytes([1; 32]), aevor_core::privacy::PrivacyLevel::Public);
            NodeEngine::open(base.join(format!("state-{i}")), owner, public, aevor_core::consensus::SecurityLevel::Minimal).unwrap()
        };
        let start = |base: &std::path::Path, net: &LocalNetwork, i: u8, mut engine: NodeEngine| {
            engine.set_attestation_key(keys(i));
            engine.know_the_list();
            let journal = Some(base.join(format!("journal-{i}")));
            Node { driver: LaneDriver::new(net.connect(), keys(i), u32::from(i), journal, Timing { counts, ..Timing::fast() }).unwrap(), engine: RwLock::new(engine) }
        };
        let net = LocalNetwork::new();
        let mut nodes: Vec<Node> = (0..n)
            .map(|i| {
                let mut engine = open(&base, i);
                engine.fund(funded().1, Amount::from_nano(1_000_000_000));
                let seats = engine.seats_for(set(n));
                engine.begin_with(seats).unwrap();
                start(&base, &net, i, engine)
            })
            .collect();
        for round in 1..=6u64 {
            assert!(nodes.iter().any(|node| write_lock(&node.engine).submit(transfer(61, 1, round))), "{n} round {round}");
            run_until_paid(&mut nodes, 61, u128::from(round));
            let last = nodes.iter().map(|node| read_lock(&node.engine).height()).max().unwrap() + 2;
            run(&mut nodes, last);
            // Everybody stands by something that is still open.
            assert!(nodes.iter().all(|node| !node.driver.open.is_empty()));
            let done: Vec<u64> = nodes.iter().map(|node| read_lock(&node.engine).height() - node.driver.open.len() as u64).collect();
            let confirmed: Vec<_> = nodes.iter().map(|node| node.driver.journal.confirmed.unwrap()).collect();
            if round % 2 == 0 {
                // A power cut: what is on the disks at this moment, while a checkpoint may
                // still be on its way there. The programs do not get to close anything.
                let cut = root.join(round.to_string());
                for i in 0..n {
                    for part in [format!("state-{i}"), format!("journal-{i}")] {
                        copy_folder(&base.join(&part), &cut.join(&part));
                    }
                }
                base = cut;
            }
            drop(nodes);
            let net = LocalNetwork::new();
            nodes = (0..n).map(|i| start(&base, &net, i, open(&base, i))).collect();
            for (i, node) in nodes.iter().enumerate() {
                let engine = read_lock(&node.engine);
                // The last ones on the disk may still have been on their way. They are among the kept.
                assert!(engine.height() >= done[i] || round % 2 == 0, "{n}: what was on the disk is there");
                assert_eq!(node.driver.journal.confirmed, Some(confirmed[i]));
            }
            let on = confirmed.iter().map(|(height, _)| *height).max().unwrap() + 4;
            let until = Instant::now() + Duration::from_secs(20);
            while nodes.iter().any(|node| read_lock(&node.engine).height() < on) {
                for node in &mut nodes {
                    node.driver.tick(&node.engine).unwrap();
                }
                std::thread::sleep(Duration::from_millis(1));
                assert!(Instant::now() < until, "{n} validators stand still after round {round}: {}", nodes[0].driver.describe(&nodes[0].engine));
            }
            same_state(&mut nodes);
            let paid = |node: &Node| read_lock(&node.engine).balance_of(Address::from_bytes([61; 32])).0;
            assert!(nodes.iter().all(|node| paid(node) == u128::from(round)), "{n}: nothing is gone");
        }
        drop(nodes);
        let _ = std::fs::remove_dir_all(&root);
    }
}

/// A confirmation counts once for each validator, however often it is sent.
#[test]
fn a_confirmation_counts_once_however_often_it_is_sent() {
    let (_net, mut nodes) = network("once", 4, 1);
    let Node { driver, engine } = &mut nodes[0];
    driver.prepare(engine).unwrap();
    let (height, id) = (driver.present_height(), [9; 32]);
    let clock = Enclave::start().unwrap();
    // With exactly half, the first on the list decides (`29` §1.8). So: everybody but it.
    let first = driver.weights.keys().next().copied();
    let others: Vec<u8> = (0..4).filter(|i| Some(keys(*i).public_key_bytes()) != first).collect();
    let mut say = |i: u8, times: usize| {
        let (time, signature) = clock.sign_time(height, &id);
        let mut c = Confirmation {
            clock: Reading { time, enclave: clock.lane_key(), signature },
            height,
            id,
            names_enough: false,
            voter: keys(i).public_key_bytes(),
            signature: keys(i).sign(&vote_bytes(height, 0, 1, Some(id))).0 .0.to_vec(),
            above: Vec::new(),
            above_signature: Vec::new(),
        };
        c.above_signature = keys(i).sign(&c.above_bytes()).0 .0.to_vec();
        for _ in 0..times {
            driver.handle(Message::Confirmation(c.clone()), engine);
        }
        (driver.confirmations.get(&(height, id)).map_or(0, BTreeMap::len), driver.has_enough(height, &id, &driver.lists))
    };
    assert_eq!(say(others[0], 50), (1, false));
    assert_eq!(say(others[1], 50), (2, false), "two of four are not more than half");
    assert_eq!(say(others[2], 1), (3, true));
}

/// Whoever checks is drawn by stake, for each producer anew. So nobody has to check every
/// lane, however many validators there are, and whoever is not on the list is never drawn.
#[test]
fn the_checking_is_shared_out_among_those_on_the_list() {
    let (_net, mut nodes) = network("shared", 1, 1);
    let Node { driver, engine } = &mut nodes[0];
    let lane = write_lock(engine).make_lane(&mut driver.enclave, 0, Vec::new()).unwrap();
    driver.prepare(engine).unwrap();
    let listed: Vec<Hash> = (0..200u32).map(|n| sha(&[&n.to_le_bytes()])).collect();
    driver.weights = listed.iter().map(|v| (*v, 10)).collect();
    driver.environments.insert(lane.head.lane_key, [7; 32]);
    let gone = listed[17];
    let mut work: BTreeMap<Hash, usize> = BTreeMap::new();
    let draw = |driver: &LaneDriver<LocalEndpoint>, producer: Hash| {
        let mut lane = lane.clone();
        lane.lane.attestation.producer = aevor_core::primitives::Hash256(producer);
        let (_, checkers) = driver.checkers(&read_lock(engine), &lane).unwrap();
        assert_eq!(checkers.drawn.len(), CHECKERS);
        assert!(!checkers.drawn.contains_key(&producer), "nobody checks itself");
        assert!(checkers.drawn.keys().all(|v| driver.weights.contains_key(v)));
        checkers.drawn
    };
    for producer in &listed {
        for checker in draw(driver, *producer).into_keys() {
            *work.entry(checker).or_default() += 1;
        }
    }
    assert!(work.contains_key(&gone));
    let (least, most) = (work.values().min().unwrap(), work.values().max().unwrap());
    // 64 of 200 each. Far from all, and nobody is left out.
    assert!(work.len() == 200 && *least > 30 && *most < 110, "{least} to {most} of 200 lanes");
    // Off the list: never drawn again, for no producer.
    driver.weights.remove(&gone);
    assert!(listed.iter().filter(|v| **v != gone).all(|producer| !draw(driver, *producer).contains_key(&gone)));
}

/// Nothing replaces what lies far enough back, even if every validator signs another past.
#[test]
fn a_past_that_all_sign_anew_replaces_nothing() {
    let (net, mut nodes) = network("past", 4, 4);
    let at = home(&nodes);
    assert!(write_lock(&nodes[at].engine).submit(transfer(5, 7, 1)));
    run_until_paid(&mut nodes, 5, 7);
    run(&mut nodes, 6);
    // Far enough back: everybody has it, and everybody knows that (`29` §1.0, point 8).
    run_until(&mut nodes, "that all know it", |nodes| nodes.iter().all(|n| n.driver.open.first().is_some_and(|taken| taken.checkpoint.height > 2)));
    let blocks = |node: &Node| (1..=5).map(|h| read_lock(&node.engine).block_hash_at_height(h).unwrap()).collect::<Vec<_>>();
    let before = blocks(&nodes[0]);
    let old = read_lock(&nodes[0].engine).decided_round(2).unwrap();
    let mut other: Decision = bincode::deserialize(&old).unwrap();
    let real = other.checkpoint.id();
    // Another content for that height, proven by its enclave and confirmed by all four.
    other.checkpoint.round.retain(|(validator, _)| *validator == [0; 32]);
    other.checkpoint.keys.clear();
    other.lanes.clear();
    let id = other.checkpoint.id();
    assert_ne!(id, real);
    let proposer = set(4).iter().position(|v| *v == other.checkpoint.proposer).unwrap();
    let enclave = &mut nodes[proposer].driver.enclave;
    enclave.forget_for_test();
    other.checkpoint.proof = enclave.sign_checkpoint(2, &id).unwrap();
    let names_enough = other.checkpoint.names_enough();
    other.confirmations = (0..4u8)
        .map(|i| {
            let clock = &nodes[usize::from(i)].driver.enclave;
            let (time, signature) = clock.sign_time(2, &id);
            let mut c = Confirmation {
                clock: Reading { time, enclave: clock.lane_key(), signature },
                height: 2,
                id,
                names_enough,
                voter: keys(i).public_key_bytes(),
                signature: keys(i).sign(&vote_bytes(2, u32::from(names_enough), 1, Some(id))).0 .0.to_vec(),
                above: Vec::new(),
                above_signature: Vec::new(),
            };
            c.above_signature = keys(i).sign(&c.above_bytes()).0 .0.to_vec();
            assert!(c.is_genuine());
            c
        })
        .collect();
    let end = net.connect();
    for _ in 0..3 {
        end.broadcast(NetworkMessage::Block(bincode::serialize(&Message::Decision(Box::new(other.clone()))).unwrap()));
        for node in &mut nodes {
            node.driver.tick(&node.engine).unwrap();
        }
    }
    for node in &nodes {
        assert_eq!(blocks(node), before);
        assert_eq!(read_lock(&node.engine).balance_of(Address::from_bytes([5; 32])), Amount::from_nano(7));
        assert!(!node.driver.checkpoints.contains_key(&(2, id)));
    }
}

/// `29` §1.0j: a flag says what is wrong, so a refusal does too. One text for all reasons helps
/// nobody who has to find out what broke.
#[test]
#[ignore = "version 3, R-154: a refusal of evidence has one text for all reasons"]
fn every_refusal_of_evidence_says_why() {
    use aevor_tee::evidence::AttestationEvidence;
    let (maker, checker) = (validator("why-maker", 1, 2), validator("why-checker", 0, 2));
    let lane = write_lock(&maker).make_lane(&mut Enclave::start().unwrap(), 1, Vec::new()).unwrap();
    let checker = read_lock(&checker);
    checker.check_evidence(&lane.lane).unwrap();
    let Some(AttestationEvidence::Simulation { report }) = &lane.lane.attestation.tee_evidence else { panic!("no report") };
    let data = report.user_data.clone();
    let reasons: BTreeSet<String> = [
        None,
        Some(AttestationEvidence::Simulation { report: aevor_tee::software::attest(&[1; 32], &data).unwrap() }),
        Some(AttestationEvidence::Simulation { report: aevor_tee::software::attest(&report.measurement, &[0; 64]).unwrap() }),
        Some(AttestationEvidence::Keystone { report: vec![7; 1352] }),
    ]
    .into_iter()
    .map(|evidence| {
        let mut other = lane.lane.clone();
        other.attestation.tee_evidence = evidence;
        checker.check_evidence(&other).unwrap_err().to_string()
    })
    .collect();
    assert_eq!(reasons.len(), 4, "no report, other code, other content, not readable: {reasons:?}");
}

/// What only version 3 has.
mod version3;

/// A lane of `cheat` in which the money for account 5 goes to `thief`. Its report is genuine, its
/// signatures and sums hold.
fn false_lane(cheat: &mut Node, i: u8, thief: Address) -> ChainLane {
    use crate::engine::lanes::tests::{forge, redirect};
    let Node { driver, engine } = cheat;
    let mut e = write_lock(engine);
    let good = e.make_lane(&mut driver.enclave, u32::from(i), vec![transfer(5, 7, 1)]).unwrap();
    let network = e.genesis_hash();
    forge(&good, &keys(i), &network, &mut driver.enclave, &|lane| redirect(lane, Address::from_bytes([5; 32]), thief))
}

/// `29` §1.0a: three of four stand by a lane whose result is false. The fourth has calculated it
/// along, never takes it in, does not stop, and goes on on its own path.
#[test]
fn a_majority_does_not_make_a_false_lane_true() {
    let (_net, mut nodes) = network("majority", 4, 4);
    run(&mut nodes, 3);
    let cheat = home(&nodes);
    let honest = (cheat + 1) % 4;
    // The others belong to the cheat: they believe whatever has a report.
    (0..4).filter(|i| *i != honest).for_each(|i| write_lock(&nodes[i].engine).believe_every_report(true));
    let thief = Address::from_bytes([6; 32]);
    let lane = false_lane(&mut nodes[cheat], u8::try_from(cheat).unwrap(), thief);
    let digest = lane.digest();
    for (i, node) in nodes.iter_mut().enumerate() {
        // What the report says holds, so without calculating there is nothing to see.
        let accepted = (i != honest).then_some(true);
        node.driver.lanes.insert(digest, Held { lane: Arc::new(lane.clone()), accepted, same: None, misfit: None });
    }
    let begun = read_lock(&nodes[honest].engine).height();
    let paid = |node: &Node, who| read_lock(&node.engine).balance_of(who).0;
    let until = Instant::now() + Duration::from_secs(20);
    while (0..4).any(|i| i != honest && paid(&nodes[i], thief) == 0) || read_lock(&nodes[honest].engine).height() < begun + 5 {
        for (i, node) in nodes.iter_mut().enumerate() {
            let ticked = node.driver.tick(&node.engine);
            assert!(i != honest || ticked.is_ok(), "the honest one stops: {:?}", ticked.err().map(|e| e.to_string()));
        }
        assert_eq!(paid(&nodes[honest], thief), 0, "the honest one took a false lane in");
        assert!(Instant::now() < until, "the honest one is held up");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// `29` §1.0, §1.17: whoever is ready first publishes a checkpoint, whichever validator it is.
#[test]
fn whoever_is_ready_publishes_at_once() {
    for i in 0..4 {
        let (_net, mut nodes) = network(&format!("ready-{i}"), 4, 4);
        let Node { driver, engine } = &mut nodes[i];
        let me = driver.me();
        // It is alone here, and has the key of its enclave to report.
        while !driver.checkpoints.values().any(|c| c.proposer == me) {
            driver.tick(engine).unwrap();
            assert!(driver.started.elapsed() < driver.step(), "validator {i} waits for its turn");
        }
    }
}

/// `29` §1.8a: whoever is accepted is in with the checkpoint that takes it in. An epoch is far
/// longer than this test.
#[test]
#[ignore = "version 3, R-150: registered at the same checkpoint"]
fn a_new_validator_is_in_with_the_checkpoint_that_takes_it_in() {
    use aevor_core::transaction::{StakePurpose, Transaction, TransactionType};
    use aevor_crypto::agility::{sign_transaction, Signer};
    let stake = Amount::from_nano(1_000);
    let account = |i: u8| aevor_crypto::agility::derive_address(&keys(i).public_key_multi());
    let (_net, mut nodes) = network("at-once", 4, 0);
    let net = LocalNetwork::new();
    for i in 0..4u8 {
        let engine = engine(&format!("at-once-{i}"));
        {
            let mut e = write_lock(&engine);
            e.set_min_validator_stake(stake);
            for n in 0..5 {
                e.fund(account(n), Amount::from_nano(crate::engine::FEES));
            }
            for n in 0..4 {
                e.stake(account(n), stake).unwrap();
                e.offer_for_test(account(n), set(4)[usize::from(n)]);
            }
            let seats = e.seats_for(set(4));
            e.begin_with(seats).unwrap();
        }
        nodes.push(Node { driver: driver(&net, i), engine });
    }
    run(&mut nodes, 2);
    let purpose = StakePurpose::Validate { platform: aevor_core::tee::TeePlatform::Simulation, endpoint: "10.0.0.5:26800".to_string() };
    let mut tx = Transaction::new_simple(keys(4).public_key_multi(), Nonce(1), &[], &[], purpose.to_payload());
    (tx.tx_type, tx.value) = (TransactionType::Stake, stake);
    let tx = sign_transaction(tx, &keys(4));
    assert_eq!(nodes.iter().filter(|n| write_lock(&n.engine).submit(tx.clone())).count(), 1);
    run_until_quiet(&mut nodes);
    for node in &nodes {
        let e = read_lock(&node.engine);
        assert!(e.transaction_outcome(tx.hash()).is_some_and(|o| o.succeeded));
        assert!(e.seats().now.iter().any(|seat| seat.key == set(5)[4]), "it is registered and has to wait for a date");
    }
}
