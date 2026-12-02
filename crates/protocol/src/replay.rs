use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::ProtocolError;

/// Maximum allowed clock skew between PC and Phone in milliseconds (`+-30_000 ms`).
pub const MAX_CLOCK_SKEW_MS: u64 = 30_000;

/// Minimum replay cache retention TTL in milliseconds (`60_000 ms`).
pub const DEFAULT_REPLAY_TTL_MS: u64 = 60_000;

/// Replay and clock-skew guard for incoming `FillRequest` messages.
#[derive(Debug, Clone)]
pub struct ReplayGuard {
    ttl_ms: u64,
    seen: HashMap<[u8; 16], u64>,
}

impl Default for ReplayGuard {
    fn default() -> Self {
        Self::new(DEFAULT_REPLAY_TTL_MS)
    }
}

impl ReplayGuard {
    /// Creates a `ReplayGuard` enforcing at least the 60-second replay cache TTL.
    pub fn new(ttl_ms: u64) -> Self {
        Self {
            ttl_ms: ttl_ms.max(DEFAULT_REPLAY_TTL_MS),
            seen: HashMap::new(),
        }
    }

    /// Returns the current UTC Unix timestamp in milliseconds.
    pub fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    /// Validates `timestamp_ms` against `now_ms` (`+-30_000 ms`) and ensures `request_id`
    /// has not been seen within the replay window.
    pub fn check_and_record(
        &mut self,
        request_id: &[u8; 16],
        timestamp_ms: u64,
        now_ms: u64,
    ) -> Result<(), ProtocolError> {
        self.prune(now_ms);

        let skew = now_ms.abs_diff(timestamp_ms);
        if skew > MAX_CLOCK_SKEW_MS {
            return Err(ProtocolError::ClockSkewOrExpired);
        }

        if self.seen.contains_key(request_id) {
            return Err(ProtocolError::ReplayDetected);
        }

        self.seen.insert(*request_id, now_ms);
        Ok(())
    }

    /// Convenience wrapper using wall-clock UTC time.
    pub fn check_and_record_now(
        &mut self,
        request_id: &[u8; 16],
        timestamp_ms: u64,
    ) -> Result<(), ProtocolError> {
        self.check_and_record(request_id, timestamp_ms, Self::now_ms())
    }

    /// Removes entries older than `ttl_ms`.
    pub fn prune(&mut self, now_ms: u64) {
        let ttl = self.ttl_ms;
        self.seen
            .retain(|_, seen_at| now_ms.saturating_sub(*seen_at) <= ttl);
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
    fn rejects_replay_and_clock_skew() {
        let mut guard = ReplayGuard::default();
        let req_id = [0xAAu8; 16];
        let now = 1_700_000_000_000u64;

        guard.check_and_record(&req_id, now - 30_000, now).unwrap();
        assert!(matches!(
            guard.check_and_record(&req_id, now, now),
            Err(ProtocolError::ReplayDetected)
        ));

        let req_id2 = [0xBBu8; 16];
        assert!(matches!(
            guard.check_and_record(&req_id2, now - 30_001, now),
            Err(ProtocolError::ClockSkewOrExpired)
        ));
        assert!(matches!(
            guard.check_and_record(&req_id2, now + 30_001, now),
            Err(ProtocolError::ClockSkewOrExpired)
        ));

        // After TTL expires, cache prunes old entry
        guard
            .check_and_record(&req_id2, now + 60_001, now + 60_001)
            .unwrap();
        assert_eq!(guard.len(), 1);
    }
}
