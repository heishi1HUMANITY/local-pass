package com.localpass.app.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ReplayGuardTest {

    @Test
    fun acceptsFreshAndRejectsDuplicateRequestId() {
        val guard = ReplayGuard()
        val id = ByteArray(16) { it.toByte() }
        val now = 1_700_000_000_000L

        assertEquals(ReplayCheckResult.Accepted, guard.checkAndRecord(id, now - 5_000L, now))
        val dup = guard.checkAndRecord(id, now - 1_000L, now + 1_000L)
        assertTrue(dup is ReplayCheckResult.Rejected)
        assertEquals(FillStatus.EXPIRED, (dup as ReplayCheckResult.Rejected).status)
    }

    @Test
    fun rejectsClockSkewBeyond30Seconds() {
        val guard = ReplayGuard()
        val now = 1_700_000_000_000L
        val idPast = ByteArray(16) { 1 }
        val idFuture = ByteArray(16) { 2 }

        val past = guard.checkAndRecord(idPast, now - 30_001L, now)
        assertTrue(past is ReplayCheckResult.Rejected)
        assertEquals(FillStatus.EXPIRED, (past as ReplayCheckResult.Rejected).status)

        val future = guard.checkAndRecord(idFuture, now + 30_001L, now)
        assertTrue(future is ReplayCheckResult.Rejected)
    }

    @Test
    fun rejectsInvalidRequestIdLengthAndEvictsAfterTtl() {
        val guard = ReplayGuard(maxClockSkewMs = 30_000L, cacheTtlMs = 60_000L)
        val shortId = ByteArray(8)
        val now = 1_700_000_000_000L
        assertTrue(guard.checkAndRecord(shortId, now, now) is ReplayCheckResult.Rejected)

        val id = ByteArray(16) { 9 }
        assertEquals(ReplayCheckResult.Accepted, guard.checkAndRecord(id, now, now))
        // After > 60s cache TTL, old entry is evicted and fresh timestamp is accepted
        val later = now + 61_000L
        assertEquals(ReplayCheckResult.Accepted, guard.checkAndRecord(id, later, later))

        // Negative signed Long timestamps (e.g. Long.MIN_VALUE) must be rejected without wraparound
        val minTs = guard.checkAndRecord(ByteArray(16) { 10 }, Long.MIN_VALUE, now)
        assertTrue(minTs is ReplayCheckResult.Rejected)
    }
}
