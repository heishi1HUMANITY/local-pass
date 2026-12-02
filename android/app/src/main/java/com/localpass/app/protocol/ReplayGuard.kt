package com.localpass.app.protocol

import kotlin.math.abs

sealed class ReplayCheckResult {
    data object Accepted : ReplayCheckResult()
    data class Rejected(val reason: String, val status: FillStatus = FillStatus.EXPIRED) :
        ReplayCheckResult()
}

/**
 * Enforces timestamp clock-skew bounds (±30s) and `request_id` replay deduplication
 * with a TTL >= 60s per spec/protocol.md Section 5.5.
 */
class ReplayGuard(
    private val maxClockSkewMs: Long = DEFAULT_MAX_SKEW_MS,
    private val cacheTtlMs: Long = DEFAULT_CACHE_TTL_MS
) {
    init {
        require(maxClockSkewMs > 0L) { "maxClockSkewMs must be positive" }
        require(cacheTtlMs >= 60_000L) { "cacheTtlMs must be at least 60,000 ms" }
    }

    private class RequestKey(val bytes: ByteArray) {
        override fun equals(other: Any?): Boolean =
            other is RequestKey && bytes.contentEquals(other.bytes)

        override fun hashCode(): Int = bytes.contentHashCode()
    }

    private val seen = LinkedHashMap<RequestKey, Long>()

    @Synchronized
    fun checkAndRecord(
        requestId: ByteArray,
        timestampMs: Long,
        nowMs: Long = System.currentTimeMillis()
    ): ReplayCheckResult {
        if (requestId.size != REQUEST_ID_BYTES) {
            return ReplayCheckResult.Rejected("Invalid request_id length: ${requestId.size}")
        }

        val skew = abs(nowMs - timestampMs)
        if (skew > maxClockSkewMs) {
            return ReplayCheckResult.Rejected(
                "Timestamp outside ±${maxClockSkewMs}ms skew window (skew=${skew}ms)"
            )
        }

        evictExpired(nowMs)

        val key = RequestKey(requestId.copyOf())
        if (seen.containsKey(key)) {
            return ReplayCheckResult.Rejected("Duplicate request_id replay detected")
        }

        seen[key] = nowMs
        return ReplayCheckResult.Accepted
    }

    @Synchronized
    fun clear() {
        seen.clear()
    }

    private fun evictExpired(nowMs: Long) {
        val iterator = seen.entries.iterator()
        while (iterator.hasNext()) {
            val entry = iterator.next()
            if (nowMs - entry.value > cacheTtlMs) {
                iterator.remove()
            } else {
                // LinkedHashMap preserves insertion order (monotonic nowMs in normal operation)
                // Keep scanning in case tests supply non-monotonic timestamps.
            }
        }
    }

    companion object {
        const val REQUEST_ID_BYTES = 16
        const val DEFAULT_MAX_SKEW_MS = 30_000L
        const val DEFAULT_CACHE_TTL_MS = 90_000L
    }
}
