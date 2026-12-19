package com.localpass.app.protocol

import com.localpass.app.conformance.RuntimeTransition
import com.localpass.app.conformance.RuntimeTransitionBus
import com.localpass.app.conformance.RuntimeTransitionListener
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
    @Volatile
    private var transitionObserver: RuntimeTransitionListener? = null

    internal constructor(
        maxClockSkewMs: Long = DEFAULT_MAX_SKEW_MS,
        cacheTtlMs: Long = DEFAULT_CACHE_TTL_MS,
        transitionObserver: RuntimeTransitionListener
    ) : this(maxClockSkewMs, cacheTtlMs) {
        this.transitionObserver = transitionObserver
    }

    init {
        require(maxClockSkewMs > 0L) { "maxClockSkewMs must be positive" }
        require(cacheTtlMs >= 60_000L) { "cacheTtlMs must be at least 60,000 ms" }
    }

    private val ffi = FfiReplayGuard(
        maxClockSkewMs = maxClockSkewMs.toULong(),
        ttlMs = cacheTtlMs.toULong(),
        maxCapacity = 4096u
    )

    private fun reqTagOf(requestId: ByteArray): Int =
        requestId.firstOrNull()?.toInt()?.and(0xFF) ?: 0

    private fun isSkewReason(reason: String): Boolean =
        reason.contains("skew", ignoreCase = true) ||
            reason.contains("timestamp", ignoreCase = true) ||
            reason.contains("expired", ignoreCase = true)

    fun checkAndRecord(requestId: ByteArray, timestampMs: Long): ReplayCheckResult {
        val tag = reqTagOf(requestId)
        if (requestId.size != REQUEST_ID_BYTES) {
            RuntimeTransitionBus.emitTo(transitionObserver) {
                RuntimeTransition.ReplayChecked(tag, accepted = false, clockSkewRejected = false)
            }
            return ReplayCheckResult.Rejected("Invalid request_id length: ${requestId.size}")
        }
        if (timestampMs < 0L) {
            RuntimeTransitionBus.emitTo(transitionObserver) {
                RuntimeTransition.ReplayChecked(tag, accepted = false, clockSkewRejected = true)
            }
            return ReplayCheckResult.Rejected("Negative timestamp rejected")
        }
        return try {
            ffi.checkAndRecordNow(requestId, timestampMs.toULong())
            RuntimeTransitionBus.emitTo(transitionObserver) {
                RuntimeTransition.ReplayChecked(tag, accepted = true, clockSkewRejected = false)
            }
            ReplayCheckResult.Accepted
        } catch (error: MobileFfiException) {
            val reason = error.message ?: "Replay check rejected"
            RuntimeTransitionBus.emitTo(transitionObserver) {
                RuntimeTransition.ReplayChecked(tag, accepted = false, clockSkewRejected = isSkewReason(reason))
            }
            ReplayCheckResult.Rejected(reason)
        }
    }

    fun checkAndRecord(
        requestId: ByteArray,
        timestampMs: Long,
        nowMs: Long,
        monoNowMs: Long = nowMs
    ): ReplayCheckResult {
        val tag = reqTagOf(requestId)
        if (requestId.size != REQUEST_ID_BYTES) {
            RuntimeTransitionBus.emitTo(transitionObserver) {
                RuntimeTransition.ReplayChecked(tag, accepted = false, clockSkewRejected = false)
            }
            return ReplayCheckResult.Rejected("Invalid request_id length: ${requestId.size}")
        }
        if (timestampMs < 0L || nowMs < 0L || monoNowMs < 0L) {
            RuntimeTransitionBus.emitTo(transitionObserver) {
                RuntimeTransition.ReplayChecked(tag, accepted = false, clockSkewRejected = true)
            }
            return ReplayCheckResult.Rejected("Negative timestamp rejected")
        }
        return try {
            ffi.checkAndRecord(
                requestId = requestId,
                timestampMs = timestampMs.toULong(),
                wallNowMs = nowMs.toULong(),
                monoNowMs = monoNowMs.toULong()
            )
            RuntimeTransitionBus.emitTo(transitionObserver) {
                RuntimeTransition.ReplayChecked(tag, accepted = true, clockSkewRejected = false)
            }
            ReplayCheckResult.Accepted
        } catch (error: MobileFfiException) {
            val reason = error.message ?: "Replay check rejected"
            RuntimeTransitionBus.emitTo(transitionObserver) {
                RuntimeTransition.ReplayChecked(tag, accepted = false, clockSkewRejected = isSkewReason(reason))
            }
            ReplayCheckResult.Rejected(reason)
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
