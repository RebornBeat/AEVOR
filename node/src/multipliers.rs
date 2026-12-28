//! The benchmark of the multipliers: how much cheaper it is to check a lane than to run it
//! again, what more cores bring, and what many lanes at once bring.
//!
//! It uses the lanes, checks and checkpoints of the running node, with the software TEE, whose
//! evidence is one signature. Every transaction has to have run, or it stops. Not part of the
//! normal tests:
//!
//! ```text
//! cargo test --release -p node --lib multipliers:: -- --ignored --nocapture --test-threads 1
//! ```
//!
//! The output goes into `docs/review/BENCHMARK_LEDGER.md`, with the machine it names.
#![allow(clippy::cast_precision_loss)] // small numbers

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use aevor_core::consensus::SecurityLevel;
use aevor_core::primitives::{Address, Amount, GasAmount, Nonce};
use aevor_core::privacy::PrivacyLevel;
use aevor_core::transaction::{SignedTransaction, Transaction, TransactionType};
use aevor_crypto::agility::{derive_address, sign_transaction, sign_without_program, Signer};
use aevor_crypto::signatures::Ed25519KeyPair;
use aevor_network::gossip::NetworkMessage;
use aevor_tee::enclave::Enclave;
use aevor_vm::instructions::Instruction as I;

use crate::engine::NodeEngine;
use crate::network::{LaneDriver, Timing};

const REPEATS: usize = 5;

fn key(n: usize) -> Ed25519KeyPair {
    let mut seed = [7; 32];
    seed[..8].copy_from_slice(&(n as u64).to_le_bytes());
    Ed25519KeyPair::from_seed(seed)
}

fn address(key: &Ed25519KeyPair) -> Address {
    derive_address(&key.public_key_multi())
}

fn validator(v: usize) -> Ed25519KeyPair {
    key(usize::MAX - v)
}

/// The account that this one pays.
fn paid_by(from: &Address) -> Address {
    let mut hasher = aevor_crypto::hash::Blake3Hasher::new();
    hasher.update(&from.0);
    Address(hasher.finalize().0 .0)
}

/// A payment to an account that nobody else pays, so that every transaction changes two.
fn transfer(from: &Ed25519KeyPair, nonce: u64) -> SignedTransaction {
    let to = paid_by(&address(from)).0;
    let mut tx = Transaction::new_simple(from.public_key_multi(), Nonce(nonce), &[], &[], to.to_vec());
    (tx.tx_type, tx.value) = (TransactionType::Transfer, Amount(1));
    sign_without_program(tx, from)
}

/// A program that writes an object of its sender.
fn program(from: &Ed25519KeyPair, nonce: u64) -> SignedTransaction {
    let word = I::Ld(u64::from_be_bytes([5; 8]));
    let code = [I::Ld(nonce), word, word, word, word, I::SlotWrite];
    let object = aevor_vm::cross_contract::slot_object_id(&address(from), &[5; 32]);
    let code = aevor_vm::bytecode::BytecodeCodec::encode(&code);
    let mut tx = Transaction::new_simple(from.public_key_multi(), Nonce(nonce), &[], &[object], code);
    tx.gas_limit = GasAmount(100_000);
    sign_transaction(tx, from)
}

/// The engine of validator `v`, on a list of so many validators.
fn engine(name: &str, v: usize, validators: usize, accounts: &[Ed25519KeyPair]) -> NodeEngine {
    let folder = std::env::temp_dir().join(format!("aevor-multipliers-{name}-{v}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    let mut engine = NodeEngine::open(folder, Address([1; 32]), PrivacyLevel::Public, SecurityLevel::Minimal).unwrap();
    engine.fund_all(accounts.iter().map(|account| (address(account), Amount(1 << 60))));
    let seats = engine.seats_for((0..validators).map(|v| validator(v).public_key_bytes()));
    engine.set_attestation_key(validator(v));
    engine.begin_with(seats).unwrap();
    engine.know_the_list();
    engine.set_independent();
    engine
}

fn ms(since: Instant) -> f64 {
    since.elapsed().as_secs_f64() * 1_000.0
}

fn median(times: &mut [f64]) -> f64 {
    times.sort_by(f64::total_cmp);
    times[times.len() / 2]
}

fn spread(times: &mut [f64]) -> String {
    let middle = median(times);
    format!("{middle:.1} ({:.1} to {:.1})", times[0], times[times.len() - 1])
}

/// Whether the machine is plugged in. On battery it is slower, so rows with both do not compare.
fn power() -> &'static str {
    let supplies = std::fs::read_dir("/sys/class/power_supply").into_iter().flatten().flatten();
    let online: Vec<_> = supplies.filter_map(|supply| std::fs::read_to_string(supply.path().join("online")).ok()).collect();
    match online.iter().map(|text| text.trim()).max() {
        Some("0") => "battery",
        Some(_) => "mains",
        None => "?",
    }
}

fn machine() {
    let about = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let line = |name: &str| about.lines().find(|l| l.starts_with(name)).and_then(|l| l.split(": ").nth(1)).unwrap_or("?");
    println!(
        "\nMachine: {}, {} threads, optimized build {}, TEEs {:?}, load before {}",
        line("model name"),
        std::thread::available_parallelism().map_or(1, usize::from),
        !cfg!(debug_assertions),
        aevor_tee::evidence::detect_platforms(),
        std::fs::read_to_string("/proc/loadavg").unwrap_or_default().trim(),
    );
}

type Make = fn(&Ed25519KeyPair, u64) -> SignedTransaction;

/// One lane: run and prove it; check it; run it again; store it.
#[test]
#[ignore = "a benchmark; see the top of this file"]
fn checking_against_running_again() {
    machine();
    println!("Milliseconds, median of {REPEATS} (least to most).\n");
    println!("| What | In one lane | Threads | Run and prove | Check the proof | Check all of the lane | Apply | Store | Run it again | Made a second | Taken a second by others | The same without the proof | Proof against running again | All together | Power |");
    println!("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|");
    let kinds: [(&str, Make); 2] = [("Payments", transfer), ("Programs that write", program)];
    let most = std::thread::available_parallelism().map_or(1, usize::from);
    for (name, make) in kinds {
        let sizes = [(1_000, most), (5_000, 1), (5_000, 2), (5_000, most), (10_000, most), (25_000, most)];
        for (size, threads) in sizes {
            let accounts: Vec<_> = (0..size).map(key).collect();
            let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).build().unwrap();
            let mut maker = engine("maker", 0, 1, &accounts);
            let mut other = engine("other", 1, 1, &accounts);
            let mut enclave = Enclave::start().unwrap();
            let mut times: [Vec<f64>; 6] = Default::default();
            for nonce in 1..=REPEATS as u64 {
                let txs: Vec<_> = accounts.iter().map(|account| make(account, nonce)).collect();
                let mut timed = |which: usize, work: &mut (dyn FnMut() + Send)| {
                    let at = Instant::now();
                    pool.install(work);
                    times[which].push(ms(at));
                };
                let (mut lane, mut given) = (None, Some(txs));
                timed(0, &mut || lane = Some(maker.make_lane(&mut enclave, 0, given.take().unwrap()).unwrap()));
                let lane = Arc::new(lane.unwrap());
                assert_eq!((lane.txs.included.len(), lane.txs.failed.len()), (size, 0), "all of them ran");
                timed(1, &mut || other.check_evidence(&lane.lane).unwrap());
                timed(2, &mut || other.check_lane_alone(&lane).unwrap());
                other.believe_every_report(true);
                timed(3, &mut || other.add_lane(&lane).unwrap());
                other.back_to_checkpoint();
                other.believe_every_report(false);
                timed(5, &mut || other.add_lane(&lane).unwrap());
                timed(4, &mut || drop(other.commit_unconfirmed(std::slice::from_ref(&lane)).unwrap()));
                maker.commit_unconfirmed(std::slice::from_ref(&lane)).unwrap();
                assert_eq!(maker.state_root(), other.state_root());
            }
            // Running again was timed together with applying.
            let again: Vec<f64> = times[5].iter().zip(&times[3]).map(|(both, apply)| both - apply).collect();
            times[5] = again;
            let middle: Vec<f64> = times.iter_mut().map(|t| median(t)).collect();
            let (with, without) = (middle[1] + middle[2] + middle[3] + middle[4], middle[5] + middle[3] + middle[4]);
            let rate = |took: f64| size as f64 / took * 1_000.0;
            println!(
                "| {name} | {size} | {threads} | {} | {:.2} | {} | {} | {} | {} | {:.0} | {:.0} | {:.0} | {:.0} times | {:.1} times | {} |",
                spread(&mut times[0]), middle[1], spread(&mut times[2]), spread(&mut times[3]), spread(&mut times[4]), spread(&mut times[5]),
                rate(middle[0]), rate(with), rate(without), middle[5] / middle[1], without / with, power(),
            );
        }
    }
}

/// Lanes of many validators at once, each from its own accounts. Each is made for itself, as on
/// a machine of its own; one node takes them all.
#[test]
#[ignore = "a benchmark; see the top of this file"]
fn many_lanes_at_one_node() {
    const SIZE: usize = 2_000;
    machine();
    println!("{SIZE} payments in a lane; median of {REPEATS}.\n");
    println!("| Lanes | Payments | Made a second in each lane | Together, if each validator has a machine like this (calculated) | Taken by one node | Taken a second (measured) | Bytes for a payment | Power |");
    println!("|---|---|---|---|---|---|---|---|");
    for lanes in [1usize, 2, 4, 8, 16, 32] {
        // Enough accounts for each validator, whose home the rule decides.
        let accounts: Vec<_> = (0..SIZE * lanes * 3 / 2 + SIZE).map(key).collect();
        let mut maker = engine("lanes-maker", 0, lanes, &accounts);
        let mut taker = engine("lanes-taker", lanes, lanes, &accounts);
        let homes: Vec<Vec<&Ed25519KeyPair>> = (0..lanes)
            .map(|v| {
                maker.set_attestation_key(validator(v));
                let own: Vec<_> = accounts.iter().filter(|a| maker.sender_is_assigned_to_self(&address(a))).take(SIZE).collect();
                own
            })
            .collect();
        let count: usize = homes.iter().map(Vec::len).sum();
        let mut enclaves: Vec<_> = (0..lanes).map(|_| Enclave::start().unwrap()).collect();
        let (mut made, mut taken, mut bytes) = (Vec::new(), Vec::new(), 0);
        for nonce in 1..=REPEATS as u64 {
            let mut all = Vec::new();
            for (v, own) in homes.iter().enumerate() {
                let txs: Vec<_> = own.iter().map(|account| transfer(account, nonce)).collect();
                maker.set_attestation_key(validator(v));
                let at = Instant::now();
                let lane = maker.make_lane(&mut enclaves[v], u32::try_from(v).unwrap(), txs).unwrap();
                made.push(own.len() as f64 / ms(at) * 1_000.0);
                assert_eq!(lane.txs.included.len(), own.len(), "all of them ran");
                all.push(Arc::new(lane));
            }
            bytes = all.iter().map(|lane| bincode::serialized_size(lane.as_ref()).unwrap()).sum::<u64>() / count as u64;
            let at = Instant::now();
            for lane in &all {
                taker.check_evidence(&lane.lane).unwrap();
                taker.check_lane_alone(lane).unwrap();
                taker.add_lane(lane).unwrap();
            }
            taker.commit_unconfirmed(&all).unwrap();
            taken.push(ms(at));
            maker.commit_unconfirmed(&all).unwrap();
            assert_eq!(maker.state_root(), taker.state_root());
        }
        let (rate, took) = (median(&mut made), median(&mut taken));
        println!(
            "| {lanes} | {count} | {rate:.0} | {:.0} | {took:.1} ms | {:.0} | {bytes} | {} |",
            rate * lanes as f64,
            count as f64 / took * 1_000.0,
            power()
        );
    }
}

/// Whole nodes with checkpoints and confirmations, all on this machine; messages take no time.
/// Until every node has every payment.
#[test]
#[ignore = "a benchmark; see the top of this file"]
fn whole_networks_on_this_machine() {
    const ACCOUNTS: usize = 4_000;
    machine();
    println!("| Validators, all on this machine | Payments | Until everybody has all of them | A second | Until all of it is final and stored everywhere | A second | Power |");
    println!("|---|---|---|---|---|---|---|");
    let accounts: Vec<_> = (0..ACCOUNTS).map(key).collect();
    let txs: Vec<_> = (1..=5).flat_map(|nonce| accounts.iter().map(move |account| transfer(account, nonce))).collect();
    let target: Vec<Address> = accounts.iter().map(|a| paid_by(&address(a))).collect();
    for validators in [1usize, 4] {
        let mut runs = Vec::new();
        let mut finals = Vec::new();
        for _ in 0..3 {
            let network = aevor_network::gossip::LocalNetwork::new();
            let engines: Vec<_> = (0..validators).map(|v| RwLock::new(engine("network", v, validators, &accounts))).collect();
            for engine in &engines {
                let mut engine = engine.write().unwrap();
                engine.set_waiting_limit(txs.len());
                for tx in &txs {
                    let _ = engine.submit(tx.clone());
                }
            }
            let ends: Vec<_> = engines.iter().map(|_| network.connect()).collect();
            let done = AtomicBool::new(false);
            let at = Instant::now();
            std::thread::scope(|scope| {
                for (v, (engine, end)) in engines.iter().zip(ends).enumerate() {
                    let done = &done;
                    scope.spawn(move || {
                        let timing = Timing::live();
                        let mut driver = LaneDriver::new(end, validator(v), u32::try_from(v).unwrap(), None, timing).unwrap();
                        while !done.load(Ordering::Relaxed) {
                            driver.tick(engine).unwrap();
                            std::thread::sleep(Duration::from_millis(1));
                        }
                    });
                }
                let all_there = |engine: &RwLock<NodeEngine>| {
                    let engine = engine.read().unwrap();
                    target.iter().all(|account| engine.balance_of(*account) == Amount(5))
                };
                while !engines.iter().all(all_there) {
                    assert!(at.elapsed() < Duration::from_mins(3), "the payments do not arrive");
                    std::thread::sleep(Duration::from_millis(5));
                }
                runs.push(ms(at));
                // Final once the last checkpoint that covers any of it is on disk everywhere.
                let mut covered: Vec<Option<u64>> = vec![None; engines.len()];
                let mut all_final = || {
                    let done = engines.iter().zip(&mut covered).map(|(engine, covered)| {
                        let engine = engine.read().unwrap();
                        if covered.is_none() && engine.lanes_ahead().is_empty() {
                            *covered = Some(engine.height());
                        }
                        covered.is_some_and(|height| engine.height() - engine.open_checkpoints() as u64 >= height)
                    });
                    done.fold(true, |all, one| all & one)
                };
                while !all_final() {
                    assert!(at.elapsed() < Duration::from_mins(3), "it does not become final");
                    std::thread::sleep(Duration::from_millis(5));
                }
                finals.push(ms(at));
                done.store(true, Ordering::Relaxed);
            });
        }
        let shown = spread(&mut runs);
        let (final_shown, rate) = (spread(&mut finals), |took: f64| txs.len() as f64 / took * 1_000.0);
        println!(
            "| {validators} | {} | {shown} ms | {:.0} | {final_shown} ms | {:.0} | {} |",
            txs.len(), rate(median(&mut runs)), rate(median(&mut finals)), power(),
        );
    }
}

/// Only storing: a checkpoint with one lane of 5,000.
#[test]
#[ignore = "a benchmark; see the top of this file"]
fn storing_a_checkpoint() {
    machine();
    for (name, make) in [("Payments", transfer as Make), ("Programs that write", program)] {
        // Many more accounts in the state than change, as in a real one.
        let accounts: Vec<_> = (0..56_000).map(key).collect();
        let (mut maker, mut other) = (engine("s-maker", 0, 1, &accounts), engine("s-other", 1, 1, &accounts));
        let (mut enclave, mut times) = (Enclave::start().unwrap(), Vec::new());
        for nonce in 1..=9 {
            let txs: Vec<_> = accounts[..5_000].iter().map(|a| make(a, nonce)).collect();
            let lane = Arc::new(maker.make_lane(&mut enclave, 0, txs).unwrap());
            other.add_lane(&lane).unwrap();
            let at = Instant::now();
            other.commit_unconfirmed(std::slice::from_ref(&lane)).unwrap();
            times.push(ms(at));
            maker.commit_unconfirmed(std::slice::from_ref(&lane)).unwrap();
            assert_eq!(maker.state_root(), other.state_root());
        }
        println!("{name}: {} ms, power {}", spread(&mut times), power());
    }
}

/// A network in which every message takes `delay` to arrive, and which counts what is sent.
struct Far {
    boxes: Vec<std::sync::Mutex<Vec<(Instant, NetworkMessage)>>>,
    delay: Duration,
    bytes: std::sync::atomic::AtomicU64,
    bells: Vec<aevor_network::gossip::Bell>,
}

impl Far {
    fn next_arrival(&self, at: usize) -> Duration {
        let inbox = self.boxes[at].lock().unwrap();
        inbox.first().map_or(Duration::MAX, |(when, _)| when.saturating_duration_since(Instant::now()))
    }
}

struct FarEnd<'a>(&'a Far, usize);

impl aevor_network::gossip::MessageTransport for FarEnd<'_> {
    fn broadcast(&self, message: NetworkMessage) {
        let size = bincode::serialized_size(&message).unwrap_or(0) * (self.0.boxes.len() as u64 - 1);
        self.0.bytes.fetch_add(size, Ordering::Relaxed);
        for (_, others) in self.0.boxes.iter().enumerate().filter(|(n, _)| *n != self.1) {
            others.lock().unwrap().push((Instant::now() + self.0.delay, message.clone()));
        }
        self.0.bells.iter().enumerate().filter(|(n, _)| *n != self.1).for_each(|(_, bell)| bell.ring());
    }

    fn drain_inbound(&self) -> Vec<NetworkMessage> {
        let mut inbox = self.0.boxes[self.1].lock().unwrap();
        let arrived = inbox.iter().take_while(|(when, _)| *when <= Instant::now()).count();
        inbox.drain(..arrived).map(|(_, message)| message).collect()
    }

    fn set_peers(&self, _: &[[u8; 32]], _: &[std::net::SocketAddr]) {}
}

/// A network to try waits with.
#[derive(Clone, Copy)]
struct Trial {
    nodes: usize,
    /// Pause between checkpoints, and how long to wait for whoever is due, in milliseconds.
    pause: u64,
    step: u64,
    /// How long a message takes.
    delay: u64,
    /// Validators that stop once the network runs.
    gone: usize,
    /// Payments that come in every 100 ms besides those that are timed.
    load: usize,
}

/// Payments one after the other in a network with the ways of a running node: woken by what
/// arrives, and everything it confirms on disk first.
fn try_waits(trial: Trial) {
    const PAYMENTS: usize = 8;
    let Trial { nodes, pause, step, delay, gone, load } = trial;
    let accounts: Vec<_> = (0..200 + load * 200).map(key).collect();
    let engines: Vec<_> = (0..nodes).map(|v| RwLock::new(engine("waits", v, nodes, &accounts))).collect();
    engines.iter().for_each(|engine| engine.write().unwrap().set_waiting_limit(accounts.len()));
    let home = |account: &Ed25519KeyPair| engines.iter().position(|e| e.read().unwrap().sender_is_assigned_to_self(&address(account))).unwrap();
    let timed: Vec<_> = accounts[..200].iter().filter(|a| home(a) < nodes - gone).take(PAYMENTS).collect();
    let others: Vec<(usize, SignedTransaction)> = accounts[200..].iter().map(|a| (home(a), transfer(a, 1))).filter(|(at, _)| *at < nodes - gone).collect();
    let far = Far { boxes: (0..nodes).map(|_| std::sync::Mutex::default()).collect(), delay: Duration::from_millis(delay), bytes: 0.into(), bells: (0..nodes).map(|_| aevor_network::gossip::Bell::default()).collect() };
    let (done, leave) = (AtomicBool::new(false), AtomicBool::new(false));
    let (mut known, mut last) = (Vec::new(), Vec::new());
    let (mut rate, mut kilobytes) = (0.0, 0.0);
    std::thread::scope(|scope| {
        for (v, engine) in engines.iter().enumerate() {
            let (done, leave, far) = (&done, &leave, &far);
            scope.spawn(move || {
                let dir = std::env::temp_dir().join(format!("aevor-waits-{nodes}-{pause}-{step}-{delay}-{gone}-{load}-{v}-{}", std::process::id()));
                let timing = Timing { guess: Duration::from_millis(step), pause: Duration::from_millis(pause), ..Timing::live() };
                let mut driver = LaneDriver::new(FarEnd(far, v), validator(v), u32::try_from(v).unwrap(), Some(dir), timing).unwrap();
                engine.write().unwrap().ring_with(far.bells[v].clone());
                while !done.load(Ordering::Relaxed) && !(v >= nodes - gone && leave.load(Ordering::Relaxed)) {
                    // What has been sent arrives later than the bell can know here.
                    far.bells[v].wait(driver.next_look().min(far.next_arrival(v)));
                    driver.tick(engine).unwrap();
                }
            });
        }
        let here = &engines[..nodes - gone];
        let until = |what: &dyn Fn(&NodeEngine) -> bool| {
            let at = Instant::now();
            while !here.iter().all(|engine| what(&engine.read().unwrap())) {
                assert!(at.elapsed() < Duration::from_secs(60), "it does not happen");
                std::thread::sleep(Duration::from_millis(2));
            }
        };
        // The enclaves are known, and the network runs evenly.
        until(&|engine| engine.height() >= 4);
        leave.store(true, Ordering::Relaxed);
        if load > 0 {
            let (engines, done, others) = (&engines, &done, &others);
            scope.spawn(move || {
                for some in others.chunks(load) {
                    if done.load(Ordering::Relaxed) {
                        return;
                    }
                    let next = Instant::now() + Duration::from_millis(100);
                    for (at, tx) in some {
                        let _ = engines[*at].write().unwrap().submit_checked(tx.clone());
                    }
                    std::thread::sleep(next.saturating_duration_since(Instant::now()));
                }
            });
        }
        let (from, sent, at) = (engines[0].read().unwrap().height(), far.bytes.load(Ordering::Relaxed), Instant::now());
        for (n, account) in timed.iter().enumerate() {
            // Not always at the same moment between two checkpoints.
            std::thread::sleep(Duration::from_millis((n as u64 + 1) * 137 % 400));
            let tx = transfer(account, 1);
            let (hash, to) = (tx.hash(), paid_by(&address(account)));
            let start = Instant::now();
            assert!(engines[home(account)].write().unwrap().submit(tx));
            until(&|engine| engine.balance_of(to) > Amount::ZERO || engine.lanes_ahead().iter().any(|lane| lane.txs.included.contains(&hash)));
            known.push(ms(start));
            until(&|engine| {
                let in_checkpoint = engine.transaction_outcome(hash).map(|outcome| outcome.height);
                in_checkpoint.is_some_and(|height| engine.height() - engine.open_checkpoints() as u64 >= height)
            });
            last.push(ms(start));
        }
        let (count, took) = (engines[0].read().unwrap().height() - from, at.elapsed().as_secs_f64());
        (rate, kilobytes) = (count as f64 / took, (far.bytes.load(Ordering::Relaxed) - sent) as f64 / 1_000.0 / took);
        done.store(true, Ordering::Relaxed);
    });
    println!(
        "| {nodes} | {gone} | {} | {pause} ms | {step} ms | {delay} ms | {} ms | {} ms | {rate:.1} | {kilobytes:.0} | {} |",
        load * 10, spread(&mut known), spread(&mut last), power()
    );
}

fn head_of_trials() {
    machine();
    println!("| Validators | Gone | Other payments a second | Pause | Wait for whoever is due | A message takes | Every node knows the payment | Final and handed to the disk on every node | Checkpoints a second | Kilobytes a second, all together | Power |");
    println!("|---|---|---|---|---|---|---|---|---|---|---|");
}

/// What the pause between checkpoints is good for (`29` §1.8): one payment after the other, with
/// validators next to each other and as far apart as continents.
#[test]
#[ignore = "a benchmark; see the top of this file"]
fn the_pause_between_checkpoints() {
    head_of_trials();
    for delay in [1, 60] {
        for pause in [1_000, 500, 250, 100, 0] {
            try_waits(Trial { nodes: 4, pause, step: 2_000, delay, gone: 0, load: 0 });
        }
    }
}

/// What the fixed waits (`29` §1.8) cost: alone, with work coming in, with more validators, and
/// when one of them is gone.
#[test]
#[ignore = "a benchmark; see the top of this file"]
fn the_waits_under_load_and_with_one_gone() {
    head_of_trials();
    let usual = Trial { nodes: 4, pause: 1_000, step: 2_000, delay: 30, gone: 0, load: 0 };
    for (pause, step) in [(1_000, 2_000), (250, 2_000), (0, 2_000), (0, 300)] {
        try_waits(Trial { pause, step, ..usual });
        try_waits(Trial { pause, step, gone: 1, ..usual });
        try_waits(Trial { pause, step, load: 200, ..usual });
    }
    for nodes in [8, 16] {
        try_waits(Trial { nodes, ..usual });
        try_waits(Trial { nodes, pause: 0, ..usual });
    }
}

/// The same payments in one lane and in many, and few or many payments in one checkpoint. Tells
/// whether lanes cost something by themselves, or only what is in them.
#[test]
#[ignore = "a benchmark; see the top of this file"]
fn the_same_payments_in_more_lanes() {
    use rayon::prelude::*;
    machine();
    println!("Milliseconds, median of {REPEATS}.\n");
    println!("| Payments in the checkpoint | Lanes | Check, one after the other | Check, side by side | Merge into the state | Checkpoint | Hand it to the disk, wait for the one before | Taken a second | Power |");
    println!("|---|---|---|---|---|---|---|---|---|");
    for (total, lanes) in [(4_000usize, 1usize), (4_000, 16), (32_000, 1), (32_000, 32)] {
        // The same accounts in the state every time.
        let accounts: Vec<_> = (0..56_000).map(key).collect();
        let mut maker = engine("same-maker", 0, lanes, &accounts);
        let mut taker = engine("same-taker", lanes, lanes, &accounts);
        let homes: Vec<Vec<&Ed25519KeyPair>> = (0..lanes)
            .map(|v| {
                maker.set_attestation_key(validator(v));
                accounts.iter().filter(|a| maker.sender_is_assigned_to_self(&address(a))).take(total / lanes).collect()
            })
            .collect();
        let count: usize = homes.iter().map(Vec::len).sum();
        let mut enclaves: Vec<_> = (0..lanes).map(|_| Enclave::start().unwrap()).collect();
        let mut times: [Vec<f64>; 5] = Default::default();
        for nonce in 1..=REPEATS as u64 {
            let mut all = Vec::new();
            for (v, own) in homes.iter().enumerate() {
                maker.set_attestation_key(validator(v));
                let txs = own.iter().map(|account| transfer(account, nonce)).collect();
                all.push(Arc::new(maker.make_lane(&mut enclaves[v], 0, txs).unwrap()));
            }
            assert_eq!(all.iter().map(|lane| lane.txs.included.len()).sum::<usize>(), count, "all of them ran");
            // Copies, so that neither way finds the fingerprints of the other.
            let copy = || all.iter().map(|lane| Arc::new(lane.as_ref().clone())).collect::<Vec<_>>();
            let check = |lane: &Arc<crate::engine::lanes::ChainLane>| {
                taker.check_evidence(&lane.lane).unwrap();
                taker.check_lane_alone(lane).unwrap();
            };
            let (first, second) = (copy(), copy());
            let at = Instant::now();
            first.iter().for_each(check);
            times[0].push(ms(at));
            let at = Instant::now();
            second.par_iter().for_each(check);
            times[1].push(ms(at));
            let at = Instant::now();
            for lane in &second {
                taker.add_lane(lane).unwrap();
            }
            times[2].push(ms(at));
            let at = Instant::now();
            taker.open_unconfirmed(&second).unwrap();
            times[3].push(ms(at));
            // The one before is final now, as in a running node.
            let at = Instant::now();
            if taker.open_checkpoints() > 1 {
                taker.close_oldest(&[(Vec::new(), Vec::new())]).unwrap();
                times[4].push(ms(at));
            }
            maker.commit_unconfirmed(&all).unwrap();
            assert_eq!(maker.state_root(), taker.state_root());
        }
        let shown: Vec<String> = times.iter_mut().map(|t| spread(t)).collect();
        let middle: Vec<f64> = times.iter_mut().map(|t| median(t)).collect();
        let took: f64 = middle[1..].iter().sum();
        println!("| {count} | {lanes} | {} | {} | {} | {} | {} | {:.0} | {} |", shown[0], shown[1], shown[2], shown[3], shown[4], count as f64 / took * 1_000.0, power());
    }
}

/// What a validator does for its lane: check each signature once when a payment comes in, then
/// make the lane of what waits. Before 2026-12-26 it checked them twice.
#[test]
#[ignore = "a benchmark; see the top of this file"]
fn a_validator_makes_its_lane() {
    use rayon::prelude::*;
    const SIZE: usize = 5_000;
    machine();
    println!("| What | In one lane | Check the signatures once, all cores | Let them wait | Make the lane of what waits | The same if checked again | Lanes alone, a second | With the signatures, a second | Power |");
    println!("|---|---|---|---|---|---|---|---|---|");
    for (name, make) in [("Payments", transfer as Make), ("Programs that write", program)] {
        let accounts: Vec<_> = (0..56_000).map(key).collect();
        let mut maker = engine("makes", 0, 1, &accounts);
        maker.set_waiting_limit(SIZE * 2);
        let mut enclave = Enclave::start().unwrap();
        let mut times: [Vec<f64>; 4] = Default::default();
        for nonce in 1..=REPEATS as u64 + 2 {
            let txs: Vec<_> = accounts[..SIZE].iter().map(|a| make(a, nonce)).collect();
            let at = Instant::now();
            assert!(txs.par_iter().all(aevor_crypto::agility::verify_transaction));
            times[0].push(ms(at));
            // On trial with another enclave, so nothing of it stays.
            if nonce == 1 {
                let at = Instant::now();
                maker.make_lane(&mut Enclave::start().unwrap(), 0, txs.clone()).unwrap();
                times[3].push(ms(at));
            }
            let at = Instant::now();
            for tx in txs {
                assert!(maker.submit_checked(tx));
            }
            times[1].push(ms(at));
            let at = Instant::now();
            let lane = Arc::new(maker.make_lane_of_waiting(&mut enclave, 0).unwrap().unwrap());
            times[2].push(ms(at));
            assert_eq!(lane.txs.included.len(), SIZE, "all of them ran");
            maker.commit_unconfirmed(std::slice::from_ref(&lane)).unwrap();
        }
        let shown: Vec<String> = times.iter_mut().map(|t| spread(t)).collect();
        let (check, wait, lane) = (median(&mut times[0]), median(&mut times[1]), median(&mut times[2]));
        let rate = |took: f64| SIZE as f64 / took * 1_000.0;
        println!(
            "| {name} | {SIZE} | {} | {} | {} | {} | {:.0} | {:.0} | {} |",
            shown[0], shown[1], shown[2], shown[3], rate(lane), rate(check + wait + lane), power()
        );
    }
}
