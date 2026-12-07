use std::collections::HashMap;

use crate::error::ProtocolError;

/// Maximum allowed clock skew between PC and Phone in milliseconds (`+-30_000 ms`).
pub const MAX_CLOCK_SKEW_MS: u64 = 30_000;

/// Minimum replay cache retention TTL in milliseconds (`60_000 ms`).
pub const DEFAULT_REPLAY_TTL_MS: u64 = 60_000;

/// Default maximum number of unexpired `request_id` entries retained in memory.
pub const DEFAULT_MAX_REPLAY_CAPACITY: usize = 4096;

/// Replay and clock-skew guard for incoming `FillRequest` / `SaveCommand` messages.
///
/// Uses a monotonic clock (`mono_now_ms`) for cache eviction so wall-clock rollbacks
/// cannot prematurely expire recorded nonces, and fails closed when capacity is reached.
#[derive(Debug, Clone)]
pub struct ReplayGuard {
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
        Self {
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
        if skew > MAX_CLOCK_SKEW_MS {
            return Err(ProtocolError::ClockSkewOrExpired);
        }

        if self.seen.contains_key(request_id) {
            return Err(ProtocolError::ReplayDetected);
        }

        if self.seen.len() >= self.max_capacity {
            return Err(ProtocolError::ReplayCacheFull);
        }

        self.seen.insert(*request_id, mono_now_ms);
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
    }
}
