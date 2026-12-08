package com.localpass.app.protocol

import uniffi.localpass_core_ffi.FfiReplayGuard
import uniffi.localpass_core_ffi.MobileFfiException

sealed class ReplayCheckResult {
    data object Accepted : ReplayCheckResult()
    data class Rejected(val reason: String, val status: FillStatus = FillStatus.EXPIRED) :
        ReplayCheckResult()
}

/**
 * Enforces timestamp clock-skew bounds (±30s) and `request_id` replay deduplication
 * with monotonic TTL retention backed by Rust `localpass-core`.
 */
class ReplayGuard(
    private val maxClockSkewMs: Long = DEFAULT_MAX_SKEW_MS,
    private val cacheTtlMs: Long = DEFAULT_CACHE_TTL_MS
) {
    init {
        require(maxClockSkewMs > 0L) { "maxClockSkewMs must be positive" }
        require(cacheTtlMs >= 60_000L) { "cacheTtlMs must be at least 60,000 ms" }
    }

    private val ffi = FfiReplayGuard(
        maxClockSkewMs = maxClockSkewMs.toULong(),
        ttlMs = cacheTtlMs.toULong(),
        maxCapacity = 4096u
    )

    fun checkAndRecord(requestId: ByteArray, timestampMs: Long): ReplayCheckResult {
        if (requestId.size != REQUEST_ID_BYTES) {
            return ReplayCheckResult.Rejected("Invalid request_id length: ${requestId.size}")
        }
        if (timestampMs < 0L) {
            return ReplayCheckResult.Rejected("Negative timestamp rejected")
        }
        return try {
            ffi.checkAndRecordNow(requestId, timestampMs.toULong())
            ReplayCheckResult.Accepted
        } catch (error: MobileFfiException) {
            ReplayCheckResult.Rejected(error.message ?: "Replay check rejected")
        }
    }

    fun checkAndRecord(
        requestId: ByteArray,
        timestampMs: Long,
        nowMs: Long,
        monoNowMs: Long = nowMs
    ): ReplayCheckResult {
        if (requestId.size != REQUEST_ID_BYTES) {
            return ReplayCheckResult.Rejected("Invalid request_id length: ${requestId.size}")
        }
        if (timestampMs < 0L || nowMs < 0L || monoNowMs < 0L) {
            return ReplayCheckResult.Rejected("Negative timestamp rejected")
        }
        return try {
            ffi.checkAndRecord(
                requestId = requestId,
                timestampMs = timestampMs.toULong(),
                wallNowMs = nowMs.toULong(),
                monoNowMs = monoNowMs.toULong()
            )
            ReplayCheckResult.Accepted
        } catch (error: MobileFfiException) {
            ReplayCheckResult.Rejected(error.message ?: "Replay check rejected")
        }
    }

    fun clear() {
        ffi.clear()
    }

    companion object {
        const val REQUEST_ID_BYTES = 16
        const val DEFAULT_MAX_SKEW_MS = 30_000L
        const val DEFAULT_CACHE_TTL_MS = 90_000L
    }
}
