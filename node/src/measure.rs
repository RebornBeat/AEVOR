//! What Proof of Uncorruption costs, and what the voting on every height adds to it.
//!
//! Measured with the node's own code and the software TEE, whose evidence is one
//! signature; evidence from hardware takes longer to check. Not part of the normal tests:
//!
//! ```text
//! cargo test --release -p node --lib measure:: -- --ignored --nocapture --test-threads 1
//! ```
//!
//! `AEVOR_MEASURE_TXS` sets the transactions of one lane, 4,000 without it. The output goes into
//! `docs/review/BENCHMARK_LEDGER.md`, with the machine it names.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use aevor_core::consensus::SecurityLevel;
use aevor_core::primitives::{Address, Amount, Nonce};
use aevor_core::privacy::PrivacyLevel;
use aevor_core::transaction::{SignedTransaction, Transaction, TransactionType};
use aevor_crypto::agility::{derive_address, sign_without_program, Signer};
use aevor_crypto::signatures::Ed25519KeyPair;

use crate::engine::NodeEngine;
use crate::network::{LaneDriver, RoundDriver, RoundTiming};

const REPEATS: usize = 7;

fn per_lane() -> usize {
    std::env::var("AEVOR_MEASURE_TXS").ok().and_then(|n| n.parse().ok()).unwrap_or(4_000)
}

fn key(n: usize) -> Ed25519KeyPair {
    let mut seed = [7; 32];
    seed[..8].copy_from_slice(&(n as u64).to_le_bytes());
    Ed25519KeyPair::from_seed(seed)
}

fn address(key: &Ed25519KeyPair) -> Address {
    derive_address(&key.public_key_multi())
}

const TO: Address = Address([9; 32]);

fn transfer(from: &Ed25519KeyPair, nonce: u64) -> SignedTransaction {
    let mut tx = Transaction::new_simple(from.public_key_multi(), Nonce(nonce), &[], &[], TO.0.to_vec());
    (tx.tx_type, tx.value) = (TransactionType::Transfer, Amount(1));
    sign_without_program(tx, from)
}

fn engine(name: &str, accounts: &[Ed25519KeyPair]) -> NodeEngine {
    let folder = std::env::temp_dir().join(format!("aevor-measure-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    let mut engine = NodeEngine::open(folder, Address([1; 32]), PrivacyLevel::Public, SecurityLevel::Minimal).unwrap();
    for account in accounts {
        assert!(engine.fund(address(account), Amount(1 << 60)));
    }
    engine.set_in_rounds();
    engine
}

fn ms(since: Instant) -> f64 {
    since.elapsed().as_secs_f64() * 1_000.0
}

/// Median, smallest and largest.
fn spread(mut times: Vec<f64>) -> (f64, f64, f64) {
    times.sort_by(f64::total_cmp);
    (times[times.len() / 2], times[0], times[times.len() - 1])
}

fn machine() {
    let about = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let line = |name: &str| about.lines().find(|l| l.starts_with(name)).and_then(|l| l.split(": ").nth(1)).unwrap_or("?");
    let crypto = aevor_tee::evidence::detect_crypto_hardware();
    println!(
        "\nMachine: {}, {} threads, AES in hardware {}, SHA-256 in hardware {}, AVX2 {}, optimized build {}, TEEs {:?}\n",
        line("model name"),
        std::thread::available_parallelism().map_or(1, usize::from),
        crypto.aes,
        crypto.sha256,
        line("flags").split(' ').any(|flag| flag == "avx2"),
        !cfg!(debug_assertions),
        aevor_tee::evidence::detect_platforms(),
    );
}

/// What a producer and everybody else do for one lane, with more and more cores.
#[test]
#[ignore = "a measurement; see the top of this file"]
#[allow(clippy::cast_precision_loss)] // small numbers
fn the_steps_of_proof_of_uncorruption() {
    machine();
    let lane_size = per_lane();
    let accounts: Vec<_> = (0..lane_size).map(key).collect();
    let bytes = bincode::serialized_size(&transfer(&accounts[0], 1)).unwrap();
    println!("One lane of {lane_size} transfers from as many accounts, {bytes} bytes each; median of {REPEATS} (least to most).\n");
    println!("| Threads | Run and prove | Per second | Check the proof | Check and store, for everybody else | Per second | One transaction proven |");
    println!("|---|---|---|---|---|---|---|");
    let most = std::thread::available_parallelism().map_or(1, usize::from);
    let mut threads = 1;
    loop {
        let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).build().unwrap();
        let (mut maker, mut other) = (engine(&format!("maker-{threads}"), &accounts), engine(&format!("other-{threads}"), &accounts));
        maker.set_attestation_key(key(usize::MAX));
        let (mut make, mut check, mut store, mut single) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for nonce in 1..=REPEATS as u64 {
            let txs: Vec<_> = accounts.iter().map(|account| transfer(account, nonce)).collect();
            let one = vec![txs[0].clone()];
            let at = Instant::now();
            pool.install(|| maker.build_lane(0, one)).unwrap();
            single.push(ms(at));

            let at = Instant::now();
            let lane = pool.install(|| maker.build_lane(0, txs)).unwrap();
            make.push(ms(at));
            assert_eq!(lane.txs.included.len(), lane_size);

            let at = Instant::now();
            pool.install(|| other.check_evidence(&lane.lane)).unwrap();
            check.push(ms(at));

            let at = Instant::now();
            pool.install(|| {
                let checked = other.admit_lane(&lane.lane, lane.txs.clone()).unwrap();
                other.commit_round(vec![checked]).unwrap();
            });
            store.push(ms(at));
            pool.install(|| maker.commit_round(vec![lane])).unwrap();
        }
        assert_eq!(maker.state_root(), other.state_root());
        let show = |(median, least, most): (f64, f64, f64)| format!("{median:.2} ms ({least:.2} to {most:.2})");
        let (make, store) = (spread(make), spread(store));
        println!(
            "| {threads} | {} | {:.0} | {} | {} | {:.0} | {} |",
            show(make),
            lane_size as f64 / make.0 * 1_000.0,
            show(spread(check)),
            show(store),
            lane_size as f64 / store.0 * 1_000.0,
            show(spread(single)),
        );
        if threads == most {
            break;
        }
        threads = (threads * 2).min(most);
    }
}

/// The same work three ways: with a vote on every height, as it was until December 2025; with
/// lanes that wait for nobody and checkpoints; and by itself, with nobody asking whether the
/// rest agrees. All validators share this machine and messages take no time. Between machines
/// voting costs more, because it waits for several messages after each other.
#[test]
#[ignore = "a measurement; see the top of this file"]
#[allow(clippy::cast_precision_loss)] // small numbers
fn voting_against_lanes_that_wait_for_nobody() {
    machine();
    println!("| Validators | Transfers | Pause between heights | With voting | Lanes | The work alone | Lanes against voting | Heights with voting, with lanes |");
    println!("|---|---|---|---|---|---|---|---|");
    let quick = RoundTiming { min_interval: Duration::ZERO, idle_interval: Duration::from_millis(50), ..RoundTiming::live(Duration::from_secs(1)) };
    for validators in [1usize, 4, 7] {
        let accounts: Vec<_> = (0..per_lane() * validators).map(key).collect();
        let txs: Vec<_> = (1..=5).flat_map(|nonce| accounts.iter().map(move |account| transfer(account, nonce))).collect();
        let alone = without_voting(validators, &accounts, &txs);
        let show = |took: f64| format!("{took:.0} ms, {:.0} a second", txs.len() as f64 / took * 1_000.0);
        for (pause, timing) in [("none", quick), ("1 s, as live", RoundTiming::live(Duration::from_secs(1)))] {
            let (voting, voted) = network(validators, &accounts, &txs, |end, v| {
                let mut driver = RoundDriver::new(end, key(usize::MAX - v), u32::try_from(v).unwrap(), None, timing);
                Box::new(move |engine| drop(driver.tick(engine).unwrap()))
            });
            let (lanes, heights) = network(validators, &accounts, &txs, |end, v| {
                let mut driver = LaneDriver::new(end, key(usize::MAX - v), u32::try_from(v).unwrap(), None, timing).unwrap();
                Box::new(move |engine| drop(driver.tick(engine).unwrap()))
            });
            println!(
                "| {validators} | {} | {pause} | {} | {} | {} | {:.1} times as fast | {voted}, {heights} |",
                txs.len(), show(voting), show(lanes), show(alone), voting / lanes,
            );
        }
    }
}

fn seated(name: &str, validators: usize, accounts: &[Ed25519KeyPair]) -> Vec<NodeEngine> {
    let keys: Vec<[u8; 32]> = (0..validators).map(|v| key(usize::MAX - v).public_key_bytes()).collect();
    (0..validators)
        .map(|v| {
            let mut engine = engine(&format!("{name}-{validators}-{v}"), accounts);
            let seats = engine.seats_for(keys.iter().copied());
            engine.begin_with(seats).unwrap();
            engine.set_attestation_key(key(usize::MAX - v));
            engine.set_round_validators(&keys);
            engine
        })
        .collect()
}

/// Hand over everything; each engine takes what is its own.
fn submit_all(engine: &mut NodeEngine, txs: &[SignedTransaction]) {
    engine.set_waiting_limit(txs.len());
    for tx in txs {
        let _ = engine.submit(tx.clone());
    }
}

/// Every validator makes its lanes, checks those of the others and stores all of them, with
/// nobody asking whether the rest agrees.
fn without_voting(validators: usize, accounts: &[Ed25519KeyPair], txs: &[SignedTransaction]) -> f64 {
    let mut engines = seated("alone", validators, accounts);
    for engine in &mut engines {
        submit_all(engine, txs);
    }
    let at = Instant::now();
    while engines[0].balance_of(TO) < Amount(txs.len() as u128) {
        let lanes: Vec<_> = std::thread::scope(|scope| {
            let build = |(v, engine): (usize, &mut NodeEngine)| {
                let txs = engine.drain_mempool();
                engine.build_lane(u32::try_from(v).unwrap(), txs).unwrap()
            };
            let running: Vec<_> = engines.iter_mut().enumerate().map(|one| scope.spawn(move || build(one))).collect();
            running.into_iter().map(|one| one.join().unwrap()).collect()
        });
        std::thread::scope(|scope| {
            for engine in &mut engines {
                let lanes = &lanes;
                scope.spawn(move || {
                    let check = |lane: &crate::engine::VerifiedLane| {
                        engine.check_evidence(&lane.lane).unwrap();
                        engine.admit_lane(&lane.lane, lane.txs.clone()).unwrap()
                    };
                    let checked = lanes.iter().map(check).collect();
                    engine.commit_round(checked).unwrap();
                });
            }
        });
    }
    ms(at)
}

type Tick = Box<dyn FnMut(&std::sync::RwLock<NodeEngine>)>;

/// Run a network until every node has every payment. `driver` runs one validator.
fn network(
    validators: usize,
    accounts: &[Ed25519KeyPair],
    txs: &[SignedTransaction],
    driver: impl Fn(aevor_network::gossip::LocalEndpoint, usize) -> Tick + Sync,
) -> (f64, u64) {
    let network = aevor_network::gossip::LocalNetwork::new();
    let engines: Vec<_> = seated("network", validators, accounts).into_iter().map(std::sync::RwLock::new).collect();
    for engine in &engines {
        submit_all(&mut engine.write().unwrap(), txs);
    }
    let done = AtomicBool::new(false);
    let ends: Vec<_> = engines.iter().map(|_| network.connect()).collect();
    let at = Instant::now();
    let mut took = 0.0;
    std::thread::scope(|scope| {
        for (v, (engine, end)) in engines.iter().zip(ends).enumerate() {
            let (done, driver) = (&done, &driver);
            scope.spawn(move || {
                let mut tick = driver(end, v);
                while !done.load(Ordering::Relaxed) {
                    tick(engine);
                    std::thread::sleep(Duration::from_millis(1));
                }
            });
        }
        while engines.iter().any(|engine| engine.read().unwrap().balance_of(TO) < Amount(txs.len() as u128)) {
            assert!(at.elapsed() < Duration::from_mins(10), "the transfers do not arrive");
            std::thread::sleep(Duration::from_millis(2));
        }
        took = ms(at);
        done.store(true, Ordering::Relaxed);
    });
    let heights = engines[0].read().unwrap().height();
    (took, heights)
}
