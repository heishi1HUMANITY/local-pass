package com.localpass.app.save

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SaveReplayWindowTest {
    @Test fun replaySkewCapacityAndExpiryFailClosed() {
        var clock = 100_000L
        val guard = SaveReplayWindow({ clock }, { clock })
        val first = ByteArray(16)
        assertTrue(guard.checkAndRecord("a", first, clock))
        assertFalse(guard.checkAndRecord("a", first, clock))
        assertFalse(guard.checkAndRecord("a", ByteArray(16) { 1 }, -1L))
        assertFalse(guard.checkAndRecord("a", ByteArray(16) { 1 }, clock - 30_001))
        for (i in 1..31) assertTrue(guard.checkAndRecord("a", ByteArray(16) { i.toByte() }, clock))
        assertFalse(guard.checkAndRecord("a", ByteArray(16) { 32 }, clock))
        assertTrue(guard.checkAndRecord("b", first, clock))
        // Exact +60_000 ms is still within the 60s retention window -> rejected
        clock += 60_000
        assertFalse(guard.checkAndRecord("a", first, clock))
        // +60_001 ms -> evicted and accepted
        clock += 1
        assertTrue(guard.checkAndRecord("a", first, clock))
    }
}
