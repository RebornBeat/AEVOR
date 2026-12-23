//! API rate limiting.
//!
//! Rate limits are **configurable policies** — the `DEFAULT_*` constants in
//! `aevor-api/src/lib.rs` are starting values that operators can override.
//! No hardcoded ceiling constrains an operator's ability to serve more requests.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The sliding window's length. One minute, matching `requests_per_minute`.
const WINDOW: Duration = Duration::from_mins(1);

/// Callers remembered before those idle for a full window are forgotten.
const MAX_TRACKED_CALLERS: usize = 10_000;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RateLimit { pub requests_per_minute: u64, pub burst: u64 }

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RateLimitPolicy { pub unauthenticated_rpm: u64, pub authenticated_rpm: u64 }

impl RateLimitPolicy {
    /// Returns `true` if authenticated requests get a higher limit.
    pub fn authenticated_has_priority(&self) -> bool {
        self.authenticated_rpm > self.unauthenticated_rpm
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub enum RateLimitResult { Allowed, Limited { retry_after_ms: u64 } }

/// One caller's request timestamps within the current tracking window.
///
/// A plain `Vec<Instant>` rather than a counter, so [`RateLimiter::check`] can
/// correctly implement a **sliding** window (evict entries older than 60s) instead
/// of a fixed window that resets abruptly and permits a 2× burst at the boundary.
#[derive(Default)]
struct CallerWindow {
    timestamps: Vec<Instant>,
}

/// A real, stateful rate limiter — a 60-second sliding window per caller key.
///
/// # Why this replaced the prior version
///
/// The previous implementation discarded its `key` parameter and unconditionally
/// returned [`RateLimitResult::Allowed`] — a rate limiter that never limits
/// anything. That is worse than having none at all: it gave every caller of this
/// module the false impression that abuse protection existed. This version
/// actually counts.
pub struct RateLimiter {
    policy: RateLimitPolicy,
    windows: Mutex<HashMap<String, CallerWindow>>,
}

impl RateLimiter {
    pub fn new(policy: RateLimitPolicy) -> Self {
        Self { policy, windows: Mutex::new(HashMap::new()) }
    }

    /// Check (and record) one request from `key`.
    ///
    /// Evicts timestamps older than 60 seconds, then admits the request only if
    /// doing so keeps the caller at or under their policy's per-minute limit.
    /// **Fails closed under lock poisoning**: a prior panicking caller must not
    /// silently disable rate limiting for everyone after it — recovering the
    /// poisoned lock's data is safe here (a partial timestamp list is still a
    /// valid, if stale, view) and strictly better than bypassing the check.
    pub fn check(&self, key: &str, authenticated: bool) -> RateLimitResult {
        let limit = if authenticated { self.policy.authenticated_rpm } else { self.policy.unauthenticated_rpm };
        let now = Instant::now();
        let mut windows = self.windows.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if windows.len() >= MAX_TRACKED_CALLERS && !windows.contains_key(key) {
            windows.retain(|_, w| w.timestamps.last().is_some_and(|t| now.duration_since(*t) < WINDOW));
        }
        let window = windows.entry(key.to_string()).or_default();
        window.timestamps.retain(|t| now.duration_since(*t) < WINDOW);

        if (window.timestamps.len() as u64) >= limit {
            // Retry-after: time until the OLDEST timestamp in the window ages out.
            let oldest = window.timestamps.iter().min().copied().unwrap_or(now);
            let elapsed = now.duration_since(oldest);
            let retry_after = WINDOW.saturating_sub(elapsed);
            return RateLimitResult::Limited { retry_after_ms: u64::try_from(retry_after.as_millis()).unwrap_or(u64::MAX) };
        }

        window.timestamps.push(now);
        RateLimitResult::Allowed
    }

    pub fn policy(&self) -> &RateLimitPolicy { &self.policy }
}

pub struct FairRateLimiter { limiter: RateLimiter }
impl FairRateLimiter {
    pub fn new(policy: RateLimitPolicy) -> Self { Self { limiter: RateLimiter::new(policy) } }
    pub fn check(&self, key: &str, authenticated: bool) -> RateLimitResult {
        self.limiter.check(key, authenticated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DEFAULT_AUTHENTICATED_RATE_LIMIT, DEFAULT_UNAUTHENTICATED_RATE_LIMIT};

    fn default_policy() -> RateLimitPolicy {
        RateLimitPolicy {
            unauthenticated_rpm: DEFAULT_UNAUTHENTICATED_RATE_LIMIT,
            authenticated_rpm: DEFAULT_AUTHENTICATED_RATE_LIMIT,
        }
    }

    #[test]
    fn default_limits_authenticated_higher_than_unauthenticated() {
        let p = default_policy();
        assert!(p.authenticated_has_priority());
    }

    #[test]
    fn rate_limiter_allows_request() {
        let limiter = RateLimiter::new(default_policy());
        let result = limiter.check("client-1", true);
        assert!(matches!(result, RateLimitResult::Allowed));
    }

    #[test]
    fn rate_limiter_unauthenticated_path() {
        let limiter = RateLimiter::new(default_policy());
        let result = limiter.check("anon", false);
        assert!(matches!(result, RateLimitResult::Allowed));
    }

    #[test]
    fn fair_rate_limiter_delegates_to_inner() {
        let limiter = FairRateLimiter::new(default_policy());
        assert!(matches!(limiter.check("user", true), RateLimitResult::Allowed));
    }

    #[test]
    fn rate_limit_stores_rpm_and_burst() {
        let rl = RateLimit { requests_per_minute: 1_000, burst: 100 };
        assert_eq!(rl.requests_per_minute, 1_000);
        assert_eq!(rl.burst, 100);
    }

    #[test]
    fn custom_policy_can_set_unlimited_authenticated() {
        // Operators may configure higher limits than the defaults
        let policy = RateLimitPolicy {
            unauthenticated_rpm: 60,
            authenticated_rpm: u64::MAX, // no artificial ceiling
        };
        assert!(policy.authenticated_has_priority());
        let limiter = RateLimiter::new(policy);
        assert_eq!(limiter.policy().authenticated_rpm, u64::MAX);
    }

    // ===== q5/q9 (WU-04): the rate limiter now actually counts =====

    fn tight_policy() -> RateLimitPolicy {
        RateLimitPolicy { unauthenticated_rpm: 3, authenticated_rpm: 6 }
    }

    // --- CAPABILITY ---

    #[test]
    fn requests_under_the_limit_are_allowed() {
        let rl = RateLimiter::new(tight_policy());
        for _ in 0..3 {
            assert!(matches!(rl.check("caller-a", false), RateLimitResult::Allowed));
        }
    }

    #[test]
    fn the_request_that_exceeds_the_limit_is_denied() {
        let rl = RateLimiter::new(tight_policy());
        for _ in 0..3 {
            rl.check("caller-a", false);
        }
        // The 4th request in the same 60s window must be denied — 3 is the limit.
        let result = rl.check("caller-a", false);
        assert!(matches!(result, RateLimitResult::Limited { .. }));
    }

    #[test]
    fn authenticated_callers_get_the_higher_limit() {
        let rl = RateLimiter::new(tight_policy());
        // Authenticated limit is 6; the 4th, 5th, 6th requests must still be
        // Allowed for an authenticated caller, unlike the unauthenticated test above.
        for i in 0..6 {
            let result = rl.check("caller-b", true);
            assert!(
                matches!(result, RateLimitResult::Allowed),
                "authenticated request {i} should be allowed under the higher limit"
            );
        }
        assert!(matches!(rl.check("caller-b", true), RateLimitResult::Limited { .. }));
    }

    #[test]
    fn limited_result_reports_a_nonzero_retry_after() {
        let rl = RateLimiter::new(tight_policy());
        for _ in 0..3 {
            rl.check("caller-c", false);
        }
        match rl.check("caller-c", false) {
            RateLimitResult::Limited { retry_after_ms } => {
                assert!(retry_after_ms > 0, "retry_after must be meaningful, not zero");
                assert!(retry_after_ms <= 60_000, "retry_after must not exceed the window length");
            }
            RateLimitResult::Allowed => panic!("expected Limited"),
        }
    }

    // --- SECURITY / NEGATIVE ---

    #[test]
    fn distinct_callers_do_not_share_a_budget() {
        // The core property a real limiter must have: caller A's usage must
        // never reduce caller B's independent budget. The OLD implementation
        // (always Allowed) would have passed this trivially — the point of
        // this test is that it must ALSO hold once the limiter actually counts.
        let rl = RateLimiter::new(tight_policy());
        for _ in 0..3 {
            rl.check("caller-d", false);
        }
        assert!(
            matches!(rl.check("caller-d", false), RateLimitResult::Limited { .. }),
            "caller-d should now be limited"
        );
        assert!(
            matches!(rl.check("caller-e", false), RateLimitResult::Allowed),
            "a completely different caller must not be affected by caller-d's usage"
        );
    }

    #[test]
    fn a_key_cannot_bypass_its_own_limit_by_toggling_authenticated_flag_per_call() {
        // A caller must not be able to reset or dodge its recorded usage by
        // flipping the `authenticated` flag between calls — the WINDOW is keyed
        // by the caller string, not by (key, authenticated), so switching flags
        // mid-window still accumulates against the same budget.
        let rl = RateLimiter::new(tight_policy());
        rl.check("caller-f", false);
        rl.check("caller-f", true); // same key, flag flipped
        rl.check("caller-f", false);
        // 3 requests recorded under "caller-f" regardless of the flag; a 4th
        // (checked at the now-active, higher authenticated_rpm=6 threshold)
        // is still allowed since 3 < 6 — but confirms the SAME window was used,
        // not two independent ones. Verify by exhausting to 6 total.
        for _ in 0..3 {
            rl.check("caller-f", true);
        }
        assert!(
            matches!(rl.check("caller-f", true), RateLimitResult::Limited { .. }),
            "6 accumulated requests under one key must trip the limit even with a flipped flag"
        );
    }

    #[test]
    fn a_poisoned_lock_from_a_prior_panic_does_not_disable_rate_limiting() {
        // Fails-closed property: recovering a poisoned mutex must not silently
        // grant unlimited access to every subsequent caller.
        let rl = std::sync::Arc::new(RateLimiter::new(tight_policy()));
        let rl2 = rl.clone();
        let _ = std::thread::spawn(move || {
            let _guard = rl2.windows.lock().unwrap();
            panic!("simulated poisoning while holding the lock");
        })
        .join(); // join returns Err on panic; the lock is now poisoned

        // The limiter must still function — not silently become unlimited.
        for _ in 0..3 {
            rl.check("caller-g", false);
        }
        assert!(
            matches!(rl.check("caller-g", false), RateLimitResult::Limited { .. }),
            "rate limiting must survive a poisoned lock from an unrelated panic"
        );
    }
}
