use std::collections::HashMap;

use crate::error::ProtocolError;

/// Maximum allowed clock skew between PC and Phone in milliseconds (`+-30_000 ms`).
pub const MAX_CLOCK_SKEW_MS: u64 = 30_000;

/// Minimum replay cache retention TTL in milliseconds (`60_000 ms`).
pub const DEFAULT_REPLAY_TTL_MS: u64 = 60_000;

/// Default maximum number of unexpired `request_id` entries retained in memory.
pub const DEFAULT_MAX_REPLAY_CAPACITY: usize = 4096;

/// Default maximum unexpired nonces per peer owner for `ScopedReplayGuard`.
pub const DEFAULT_SCOPED_MAX_PER_OWNER: usize = 32;

/// Default maximum total unexpired nonces across all owners for `ScopedReplayGuard`.
pub const DEFAULT_SCOPED_MAX_TOTAL: usize = 256;

/// Replay and clock-skew guard for incoming `FillRequest` / `SaveCommand` messages.
///
/// Uses a monotonic clock (`mono_now_ms`) for cache eviction so wall-clock rollbacks
/// cannot prematurely expire recorded nonces, and fails closed when capacity is reached.
#[derive(Debug, Clone)]
pub struct ReplayGuard {
    max_clock_skew_ms: u64,
    ttl_ms: u64,
    max_capacity: usize,
    seen: HashMap<[u8; 16], u64>,
    #[cfg(not(target_arch = "wasm32"))]
    mono_origin: std::time::Instant,
}

impl Default for ReplayGuard {
    fn default() -> Self {
        Self::new(DEFAULT_REPLAY_TTL_MS)
    }
}

impl ReplayGuard {
    /// Creates a `ReplayGuard` enforcing at least the 60-second replay cache TTL
    /// and `DEFAULT_MAX_REPLAY_CAPACITY`.
    pub fn new(ttl_ms: u64) -> Self {
        Self::with_capacity(ttl_ms, DEFAULT_MAX_REPLAY_CAPACITY)
    }

    /// Creates a `ReplayGuard` with configurable TTL (`>= 60_000 ms`) and fail-closed capacity (`>= 1`).
    pub fn with_capacity(ttl_ms: u64, max_capacity: usize) -> Self {
        Self::with_config(MAX_CLOCK_SKEW_MS, ttl_ms, max_capacity)
    }

    /// Creates a `ReplayGuard` with configurable clock skew (`1..=30_000 ms`),
    /// TTL (`>= 60_000 ms`), and fail-closed capacity (`>= 1`).
    pub fn with_config(max_clock_skew_ms: u64, ttl_ms: u64, max_capacity: usize) -> Self {
        Self {
            max_clock_skew_ms: max_clock_skew_ms.clamp(1, MAX_CLOCK_SKEW_MS),
            ttl_ms: ttl_ms.max(DEFAULT_REPLAY_TTL_MS),
            max_capacity: max_capacity.max(1),
            seen: HashMap::new(),
            #[cfg(not(target_arch = "wasm32"))]
            mono_origin: std::time::Instant::now(),
        }
    }

    /// Returns the current UTC Unix timestamp in milliseconds (native targets only).
    #[cfg(not(target_arch = "wasm32"))]
    pub fn now_ms() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0)
    }

    /// Validates `timestamp_ms` against `wall_now_ms` (`+-30_000 ms`) and ensures `request_id`
    /// has not been seen within the monotonic replay window (`mono_now_ms`).
    ///
    /// Fails closed with `ReplayCacheFull` rather than evicting unexpired entries.
    pub fn check_and_record(
        &mut self,
        request_id: &[u8; 16],
        timestamp_ms: u64,
        wall_now_ms: u64,
        mono_now_ms: u64,
    ) -> Result<(), ProtocolError> {
        self.prune(mono_now_ms);

        let skew = wall_now_ms.abs_diff(timestamp_ms);
        if skew > self.max_clock_skew_ms {
            #[cfg(feature = "conformance-trace")]
            crate::conformance_trace::emit(
                crate::conformance_trace::RuntimeTransition::ReplayChecked {
                    scoped: false,
                    req_tag: crate::conformance_trace::synthetic_req_tag(request_id),
                    outcome: crate::conformance_trace::ReplayOutcome::ClockSkewOrExpired,
                },
            );
            return Err(ProtocolError::ClockSkewOrExpired);
        }

        if self.seen.contains_key(request_id) {
            #[cfg(feature = "conformance-trace")]
            crate::conformance_trace::emit(
                crate::conformance_trace::RuntimeTransition::ReplayChecked {
                    scoped: false,
                    req_tag: crate::conformance_trace::synthetic_req_tag(request_id),
                    outcome: crate::conformance_trace::ReplayOutcome::ReplayDetected,
                },
            );
            return Err(ProtocolError::ReplayDetected);
        }

        if self.seen.len() >= self.max_capacity {
            #[cfg(feature = "conformance-trace")]
            crate::conformance_trace::emit(
                crate::conformance_trace::RuntimeTransition::ReplayChecked {
                    scoped: false,
                    req_tag: crate::conformance_trace::synthetic_req_tag(request_id),
                    outcome: crate::conformance_trace::ReplayOutcome::CacheFull,
                },
            );
            return Err(ProtocolError::ReplayCacheFull);
        }

        self.seen.insert(*request_id, mono_now_ms);
        #[cfg(feature = "conformance-trace")]
        crate::conformance_trace::emit(
            crate::conformance_trace::RuntimeTransition::ReplayChecked {
                scoped: false,
                req_tag: crate::conformance_trace::synthetic_req_tag(request_id),
                outcome: crate::conformance_trace::ReplayOutcome::Accepted,
            },
        );
        Ok(())
    }

    /// Convenience wrapper using wall-clock UTC time and monotonic `Instant` (native targets only).
    #[cfg(not(target_arch = "wasm32"))]
    pub fn check_and_record_now(
        &mut self,
        request_id: &[u8; 16],
        timestamp_ms: u64,
    ) -> Result<(), ProtocolError> {
        let mono_now_ms = u64::try_from(self.mono_origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.check_and_record(request_id, timestamp_ms, Self::now_ms(), mono_now_ms)
    }

    /// Removes entries older than `ttl_ms` on the monotonic clock.
    pub fn prune(&mut self, mono_now_ms: u64) {
        let ttl = self.ttl_ms;
        self.seen
            .retain(|_, seen_mono| mono_now_ms.saturating_sub(*seen_mono) <= ttl);
    }

    /// Number of currently tracked request IDs.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Returns `true` if the cache is empty.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// Clears all tracked request IDs.
    pub fn clear(&mut self) {
        self.seen.clear();
    }
}

/// Per-owner bounded replay guard for FEAT-08 save sessions (`SaveReplayWindow`).
///
/// WASM-compatible: requires explicit `wall_now_ms` and `mono_now_ms` clocks.
/// Retains entries for the full `ttl_ms` window (`mono_now_ms.saturating_sub(seen_mono) <= ttl_ms`).
#[derive(Debug, Clone)]
pub struct ScopedReplayGuard {
    max_clock_skew_ms: u64,
    ttl_ms: u64,
    max_per_owner: usize,
    max_total: usize,
    seen: HashMap<(String, [u8; 16]), u64>,
}

impl Default for ScopedReplayGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl ScopedReplayGuard {
    /// Creates a `ScopedReplayGuard` with spec defaults (`±30s` skew, `60s` TTL, `32` per-owner, `256` total).
    pub fn new() -> Self {
        Self {
            max_clock_skew_ms: MAX_CLOCK_SKEW_MS,
            ttl_ms: DEFAULT_REPLAY_TTL_MS,
            max_per_owner: DEFAULT_SCOPED_MAX_PER_OWNER,
            max_total: DEFAULT_SCOPED_MAX_TOTAL,
            seen: HashMap::new(),
        }
    }

    /// Validates `timestamp_ms` against `wall_now_ms` and enforces per-owner and global
    /// replay bounds on `mono_now_ms`.
    pub fn check_and_record(
        &mut self,
        owner: &str,
        request_id: &[u8; 16],
        timestamp_ms: u64,
        wall_now_ms: u64,
        mono_now_ms: u64,
    ) -> Result<(), ProtocolError> {
        if wall_now_ms.abs_diff(timestamp_ms) > self.max_clock_skew_ms {
            #[cfg(feature = "conformance-trace")]
            crate::conformance_trace::emit(
                crate::conformance_trace::RuntimeTransition::ReplayChecked {
                    scoped: true,
                    req_tag: crate::conformance_trace::synthetic_req_tag(request_id),
                    outcome: crate::conformance_trace::ReplayOutcome::ClockSkewOrExpired,
                },
            );
            return Err(ProtocolError::ClockSkewOrExpired);
        }
        let ttl = self.ttl_ms;
        self.seen
            .retain(|_, seen_mono| mono_now_ms.saturating_sub(*seen_mono) <= ttl);

        if self
            .seen
            .keys()
            .any(|(seen_owner, seen_id)| seen_owner == owner && seen_id == request_id)
        {
            #[cfg(feature = "conformance-trace")]
            crate::conformance_trace::emit(
                crate::conformance_trace::RuntimeTransition::ReplayChecked {
                    scoped: true,
                    req_tag: crate::conformance_trace::synthetic_req_tag(request_id),
                    outcome: crate::conformance_trace::ReplayOutcome::ReplayDetected,
                },
            );
            return Err(ProtocolError::ReplayDetected);
        }

        if self.seen.len() >= self.max_total {
            #[cfg(feature = "conformance-trace")]
            crate::conformance_trace::emit(
                crate::conformance_trace::RuntimeTransition::ReplayChecked {
                    scoped: true,
                    req_tag: crate::conformance_trace::synthetic_req_tag(request_id),
                    outcome: crate::conformance_trace::ReplayOutcome::CacheFull,
                },
            );
            return Err(ProtocolError::ReplayCacheFull);
        }

        let owner_count = self
            .seen
            .keys()
            .filter(|(seen_owner, _)| seen_owner == owner)
            .count();
        if owner_count >= self.max_per_owner {
            #[cfg(feature = "conformance-trace")]
            crate::conformance_trace::emit(
                crate::conformance_trace::RuntimeTransition::ReplayChecked {
                    scoped: true,
                    req_tag: crate::conformance_trace::synthetic_req_tag(request_id),
                    outcome: crate::conformance_trace::ReplayOutcome::CacheFull,
                },
            );
            return Err(ProtocolError::ReplayCacheFull);
        }

        self.seen
            .insert((owner.to_string(), *request_id), mono_now_ms);
        #[cfg(feature = "conformance-trace")]
        crate::conformance_trace::emit(
            crate::conformance_trace::RuntimeTransition::ReplayChecked {
                scoped: true,
                req_tag: crate::conformance_trace::synthetic_req_tag(request_id),
                outcome: crate::conformance_trace::ReplayOutcome::Accepted,
            },
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_replay_clock_skew_and_capacity_exhaustion_fail_closed() {
        let mut guard = ReplayGuard::with_capacity(DEFAULT_REPLAY_TTL_MS, 2);
        let req_id = [0xAAu8; 16];
        let wall_now = 1_700_000_000_000u64;
        let mono_now = 1_000u64;

        guard
            .check_and_record(&req_id, wall_now - 30_000, wall_now, mono_now)
            .unwrap();
        assert!(matches!(
            guard.check_and_record(&req_id, wall_now, wall_now, mono_now + 10),
            Err(ProtocolError::ReplayDetected)
        ));

        let req_id2 = [0xBBu8; 16];
        assert!(matches!(
            guard.check_and_record(&req_id2, wall_now - 30_001, wall_now, mono_now),
            Err(ProtocolError::ClockSkewOrExpired)
        ));
        assert!(matches!(
            guard.check_and_record(&req_id2, wall_now + 30_001, wall_now, mono_now),
            Err(ProtocolError::ClockSkewOrExpired)
        ));

        // Fill capacity to 2
        guard
            .check_and_record(&req_id2, wall_now, wall_now, mono_now + 20)
            .unwrap();

        // Capacity full must fail closed and NEVER evict req_id
        let req_id3 = [0xCCu8; 16];
        assert!(matches!(
            guard.check_and_record(&req_id3, wall_now, wall_now, mono_now + 30),
            Err(ProtocolError::ReplayCacheFull)
        ));
        assert!(matches!(
            guard.check_and_record(&req_id, wall_now, wall_now, mono_now + 31),
            Err(ProtocolError::ReplayDetected)
        ));

        // Wall-clock rollback does not prematurely evict monotonic entries
        assert!(matches!(
            guard.check_and_record(&req_id, wall_now - 10_000, wall_now - 10_000, mono_now + 40),
            Err(ProtocolError::ReplayDetected)
        ));

        // After monotonic TTL expires, cache prunes old entries
        guard
            .check_and_record(
                &req_id3,
                wall_now + 60_001,
                wall_now + 60_001,
                mono_now + 60_021,
            )
            .unwrap();
        assert_eq!(guard.len(), 1);

        // Configurable tighter skew + clear()
        let mut tight = ReplayGuard::with_config(1_000, DEFAULT_REPLAY_TTL_MS, 16);
        assert!(matches!(
            tight.check_and_record(&req_id, wall_now + 1_001, wall_now, mono_now),
            Err(ProtocolError::ClockSkewOrExpired)
        ));
        tight
            .check_and_record(&req_id, wall_now + 1_000, wall_now, mono_now)
            .unwrap();
        tight.clear();
        tight
            .check_and_record(&req_id, wall_now + 1_000, wall_now, mono_now + 1)
            .unwrap();
    }

    #[test]
    fn scoped_replay_guard_enforces_exact_60s_boundary_and_per_owner_caps() {
        let mut scoped = ScopedReplayGuard::new();
        let mut clock = 100_000u64;
        let first = [0u8; 16];

        scoped
            .check_and_record("a", &first, clock, clock, clock)
            .unwrap();
        // Exact +60_000 ms is still within the 60s retention window -> rejected
        clock += 60_000;
        assert!(matches!(
            scoped.check_and_record("a", &first, clock, clock, clock),
            Err(ProtocolError::ReplayDetected)
        ));
        // +60_001 ms total elapsed -> evicted and accepted
        clock += 1;
        scoped
            .check_and_record("a", &first, clock, clock, clock)
            .unwrap();

        // Fill remaining 31 slots for owner "a" (total 32)
        for i in 1u8..=31 {
            let id = [i; 16];
            scoped
                .check_and_record("a", &id, clock, clock, clock)
                .unwrap();
        }
        // 33rd for owner "a" fails closed
        assert!(matches!(
            scoped.check_and_record("a", &[32u8; 16], clock, clock, clock),
            Err(ProtocolError::ReplayCacheFull)
        ));
        // Owner "b" is unaffected
        scoped
            .check_and_record("b", &first, clock, clock, clock)
            .unwrap();

        // Fill global cap (256) across other owners
        let mut owner_idx = 0u32;
        while scoped.seen.len() < DEFAULT_SCOPED_MAX_TOTAL {
            owner_idx += 1;
            let owner = format!("peer-{owner_idx}");
            for i in 0u8..32 {
                if scoped.seen.len() >= DEFAULT_SCOPED_MAX_TOTAL {
                    break;
                }
                scoped
                    .check_and_record(&owner, &[i; 16], clock, clock, clock)
                    .unwrap();
            }
        }
        assert!(matches!(
            scoped.check_and_record("fresh-owner", &[99u8; 16], clock, clock, clock),
            Err(ProtocolError::ReplayCacheFull)
        ));
    }

    #[test]
    fn mutation_regression_replay_helpers_and_scoped_skew_boundaries() {
        #[cfg(not(target_arch = "wasm32"))]
        {
            // ReplayGuard::now_ms returns a realistic post-2020 UTC millisecond timestamp
            let now = ReplayGuard::now_ms();
            assert!(now > 1_577_836_800_000);

            // ReplayGuard::is_empty, len, and check_and_record_now
            let mut guard = ReplayGuard::default();
            assert!(guard.is_empty());
            assert_eq!(guard.len(), 0);

            let id1 = [0x11u8; 16];
            let id2 = [0x22u8; 16];
            guard.check_and_record_now(&id1, now).unwrap();
            assert!(!guard.is_empty());
            assert_eq!(guard.len(), 1);

            // Immediate replay via check_and_record_now must fail closed
            assert!(matches!(
                guard.check_and_record_now(&id1, now),
                Err(ProtocolError::ReplayDetected)
            ));

            guard.check_and_record_now(&id2, now).unwrap();
            assert_eq!(guard.len(), 2);

            // Out-of-window timestamp via check_and_record_now must fail closed
            assert!(matches!(
                guard.check_and_record_now(
                    &[0x33u8; 16],
                    now.saturating_sub(MAX_CLOCK_SKEW_MS + 1000)
                ),
                Err(ProtocolError::ClockSkewOrExpired)
            ));

            guard.clear();
            assert!(guard.is_empty());
            assert_eq!(guard.len(), 0);
        }

        // ScopedReplayGuard exact +-30_000 ms clock-skew boundary acceptance and +-30_001 ms rejection
        let mut scoped = ScopedReplayGuard::new();
        let wall_now = 1_700_000_000_000u64;
        let mono_now = 5_000u64;
        scoped
            .check_and_record(
                "peer-a",
                &[0x01u8; 16],
                wall_now - MAX_CLOCK_SKEW_MS,
                wall_now,
                mono_now,
            )
            .unwrap();
        scoped
            .check_and_record(
                "peer-a",
                &[0x02u8; 16],
                wall_now + MAX_CLOCK_SKEW_MS,
                wall_now,
                mono_now,
            )
            .unwrap();
        assert!(matches!(
            scoped.check_and_record(
                "peer-a",
                &[0x03u8; 16],
                wall_now - MAX_CLOCK_SKEW_MS - 1,
                wall_now,
                mono_now
            ),
            Err(ProtocolError::ClockSkewOrExpired)
        ));
        assert!(matches!(
            scoped.check_and_record(
                "peer-a",
                &[0x04u8; 16],
                wall_now + MAX_CLOCK_SKEW_MS + 1,
                wall_now,
                mono_now
            ),
            Err(ProtocolError::ClockSkewOrExpired)
        ));
    }
}
