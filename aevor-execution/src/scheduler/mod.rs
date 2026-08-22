//! Parallel transaction scheduler.

use serde::{Deserialize, Serialize};
use aevor_core::primitives::TransactionHash;
use aevor_core::execution::ExecutionLane;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SchedulingDecision {
    pub transaction: TransactionHash,
    pub lane: ExecutionLane,
    pub priority: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LaneAllocation {
    pub lane: ExecutionLane,
    pub transactions: Vec<TransactionHash>,
    pub estimated_gas: aevor_core::primitives::GasAmount,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ResourceBudget {
    pub max_gas: aevor_core::primitives::GasAmount,
    pub max_tee_slots: usize,
    pub max_memory_bytes: usize,
}

pub struct ExecutionQueue { items: std::collections::VecDeque<TransactionHash> }
impl ExecutionQueue {
    pub fn new() -> Self { Self { items: std::collections::VecDeque::new() } }
    pub fn push(&mut self, tx: TransactionHash) { self.items.push_back(tx); }
    pub fn pop(&mut self) -> Option<TransactionHash> { self.items.pop_front() }
    pub fn len(&self) -> usize { self.items.len() }
    pub fn is_empty(&self) -> bool { self.items.is_empty() }
}
impl Default for ExecutionQueue { fn default() -> Self { Self::new() } }

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct SchedulerMetrics {
    pub total_scheduled: u64,
    pub avg_lane_utilization: f64,
    pub conflict_rate: f64,
}

/// A real, hardware-resource-aware limit on how many TEE-requiring
/// transactions may execute concurrently (WU-08 `v3b`, §17.190) — the one
/// genuinely unserved need `v3`'s own investigation surfaced: rayon's
/// work-stealing (what `ComposedExecutor` actually uses for everything
/// else) has no concept of a bounded *physical* resource like available
/// enclave slots, and would happily run more TEE-requiring tasks "in
/// parallel" than the hardware genuinely supports.
///
/// A standard counting semaphore, hand-rolled over `Mutex`/`Condvar`
/// rather than pulled in as a new dependency — deliberately synchronous,
/// matching `ComposedExecutor`'s own rayon-based (not async) parallel
/// execution model, so it can be acquired directly from inside a rayon
/// closure without needing an async runtime in scope.
pub struct TeeSlotLimiter {
    state: std::sync::Mutex<usize>,
    max_slots: usize,
    cond: std::sync::Condvar,
}

impl TeeSlotLimiter {
    /// `max_slots` is clamped to at least 1 — a limiter that could never
    /// grant a slot would deadlock every TEE-requiring transaction, which
    /// is never the intended behavior even for a misconfigured `0`.
    #[must_use]
    pub fn new(max_slots: usize) -> Self {
        Self { state: std::sync::Mutex::new(0), max_slots: max_slots.max(1), cond: std::sync::Condvar::new() }
    }

    /// Block until a slot is available, then hold it until the returned
    /// guard is dropped. RAII, not a manual release call, so a panicking
    /// task inside the held section can never leak a permanently-lost slot.
    #[must_use]
    pub fn acquire(&self) -> TeeSlotGuard<'_> {
        let mut count = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        while *count >= self.max_slots {
            count = self.cond.wait(count).unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        *count += 1;
        TeeSlotGuard { limiter: self }
    }

    /// The configured maximum — exposed so tests (and metrics) can confirm
    /// concurrent usage never exceeds it, not just trust that it doesn't.
    #[must_use]
    pub fn max_slots(&self) -> usize {
        self.max_slots
    }

    fn release(&self) {
        let mut count = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        *count = count.saturating_sub(1);
        self.cond.notify_one();
    }
}

/// RAII guard for one held TEE slot — releases automatically on drop,
/// including on an early return or a panic unwinding through the held
/// section, so a slot can never be silently leaked.
pub struct TeeSlotGuard<'a> {
    limiter: &'a TeeSlotLimiter,
}

impl Drop for TeeSlotGuard<'_> {
    fn drop(&mut self) {
        self.limiter.release();
    }
}

pub struct ParallelScheduler { lane_count: usize }
impl ParallelScheduler {
    pub fn new(lane_count: usize) -> Self { Self { lane_count } }
    pub fn schedule(&self, txs: Vec<TransactionHash>) -> Vec<SchedulingDecision> {
        txs.into_iter().enumerate().map(|(i, tx)| SchedulingDecision {
            transaction: tx,
            #[allow(clippy::cast_possible_truncation)] // lane index bounded by lane_count — small value
            lane: ExecutionLane((i % self.lane_count) as u32),
            #[allow(clippy::cast_possible_truncation)] // scheduling priority index — small in practice
            priority: i as u32,
        }).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aevor_core::primitives::{GasAmount, Hash256, TransactionHash};
    use aevor_core::execution::ExecutionLane;

    fn tx(n: u8) -> TransactionHash { Hash256([n; 32]) }

    // ── ExecutionQueue ──────────────────────────────────────────

    #[test]
    fn execution_queue_push_and_pop_fifo() {
        let mut q = ExecutionQueue::new();
        q.push(tx(1));
        q.push(tx(2));
        assert_eq!(q.pop(), Some(tx(1)));
        assert_eq!(q.pop(), Some(tx(2)));
        assert_eq!(q.pop(), None);
    }

    #[test]
    fn execution_queue_len_and_is_empty() {
        let mut q = ExecutionQueue::default();
        assert!(q.is_empty());
        q.push(tx(1));
        assert_eq!(q.len(), 1);
        assert!(!q.is_empty());
    }

    // ── ResourceBudget ──────────────────────────────────────────

    #[test]
    fn resource_budget_stores_limits() {
        let budget = ResourceBudget {
            max_gas: GasAmount::from_u64(1_000_000),
            max_tee_slots: 4,
            max_memory_bytes: 256 * 1024 * 1024,
        };
        assert_eq!(budget.max_gas.as_u64(), 1_000_000);
        assert_eq!(budget.max_tee_slots, 4);
        assert_eq!(budget.max_memory_bytes, 256 * 1024 * 1024);
    }

    // ── SchedulerMetrics ─────────────────────────────────────────

    #[test]
    fn scheduler_metrics_default_is_zero() {
        let m = SchedulerMetrics::default();
        assert_eq!(m.total_scheduled, 0);
        assert_eq!(m.avg_lane_utilization, 0.0);
        assert_eq!(m.conflict_rate, 0.0);
    }

    // ── ParallelScheduler ────────────────────────────────────────

    #[test]
    fn scheduler_assigns_all_transactions() {
        let sched = ParallelScheduler::new(4);
        let txs: Vec<_> = (1..=8).map(tx).collect();
        let decisions = sched.schedule(txs);
        assert_eq!(decisions.len(), 8);
    }

    #[test]
    fn scheduler_round_robins_lanes() {
        let sched = ParallelScheduler::new(3);
        let txs: Vec<_> = (0..6).map(tx).collect();
        let decisions = sched.schedule(txs);
        assert_eq!(decisions[0].lane, ExecutionLane(0));
        assert_eq!(decisions[1].lane, ExecutionLane(1));
        assert_eq!(decisions[2].lane, ExecutionLane(2));
        assert_eq!(decisions[3].lane, ExecutionLane(0)); // wraps
    }

    #[test]
    fn scheduler_priority_increases_with_index() {
        let sched = ParallelScheduler::new(2);
        let txs: Vec<_> = (0..4).map(tx).collect();
        let d = sched.schedule(txs);
        assert_eq!(d[0].priority, 0);
        assert_eq!(d[1].priority, 1);
        assert_eq!(d[2].priority, 2);
    }

    // ── TeeSlotLimiter (WU-08 v3b) ─────────────────────────────────────

    #[test]
    fn tee_slot_limiter_never_exceeds_its_configured_maximum() {
        // Real, deterministic proof, not a timing-based assumption: a
        // shared atomic tracks the highest concurrent count any thread
        // ever observed while holding a slot. If the limiter genuinely
        // bounds concurrency, this can never exceed max_slots, regardless
        // of how many threads race to acquire at once.
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let limiter = Arc::new(TeeSlotLimiter::new(2));
        let current = Arc::new(AtomicUsize::new(0));
        let max_observed = Arc::new(AtomicUsize::new(0));

        let handles: Vec<_> = (0..8)
            .map(|_| {
                let limiter = Arc::clone(&limiter);
                let current = Arc::clone(&current);
                let max_observed = Arc::clone(&max_observed);
                std::thread::spawn(move || {
                    let _guard = limiter.acquire();
                    let now = current.fetch_add(1, Ordering::SeqCst) + 1;
                    max_observed.fetch_max(now, Ordering::SeqCst);
                    // Hold the slot briefly so genuinely concurrent
                    // acquirers have a real chance to overlap, rather than
                    // each thread finishing before the next even starts.
                    std::thread::sleep(std::time::Duration::from_millis(20));
                    current.fetch_sub(1, Ordering::SeqCst);
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }

        assert!(
            max_observed.load(Ordering::SeqCst) <= 2,
            "never more than max_slots (2) concurrent holders, observed: {}",
            max_observed.load(Ordering::SeqCst)
        );
        assert_eq!(max_observed.load(Ordering::SeqCst), 2, "with 8 threads racing for only 2 slots, real concurrency must actually reach the limit, not just stay safely under it by accident");
    }

    #[test]
    fn tee_slot_limiter_releases_on_drop_even_if_the_holder_panics() {
        // RAII, not a manual release call — a panicking task inside the
        // held section must never permanently leak its slot.
        let limiter = TeeSlotLimiter::new(1);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = limiter.acquire();
            panic!("simulated failure while holding a TEE slot");
        }));
        assert!(result.is_err());
        // If the slot leaked, this acquire would block forever; the test
        // itself timing out (rather than hanging silently) is the proof.
        let _guard = limiter.acquire();
    }

    #[test]
    fn tee_slot_limiter_clamps_zero_to_at_least_one() {
        // A misconfigured limit of 0 must never mean "grant no slot ever,
        // deadlocking every TEE-requiring transaction forever."
        let limiter = TeeSlotLimiter::new(0);
        assert_eq!(limiter.max_slots(), 1);
        let _guard = limiter.acquire(); // must not hang
    }
}
