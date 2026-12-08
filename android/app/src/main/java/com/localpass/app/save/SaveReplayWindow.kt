package com.localpass.app.save

import uniffi.localpass_core_ffi.FfiScopedReplayGuard

/** Bounded per-peer replay state backed by Rust `localpass-core::ScopedReplayGuard`. */
internal class SaveReplayWindow(private val monotonicNow: () -> Long, private val wallNow: () -> Long) {
    private val ffi = FfiScopedReplayGuard()

    fun checkAndRecord(owner: String, requestId: ByteArray, timestamp: Long): Boolean {
        val wall = wallNow()
        val now = monotonicNow()
        if (requestId.size != 16 || timestamp < 0L || wall < 0L || now < 0L) {
            return false
        }
        return ffi.checkAndRecord(
            owner = owner,
            requestId = requestId,
            timestampMs = timestamp.toULong(),
            wallNowMs = wall.toULong(),
            monoNowMs = now.toULong()
        )
    }
}
