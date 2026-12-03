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
        assertFalse(guard.checkAndRecord("a", ByteArray(16) { 1 }, clock - 30_001))
        for (i in 1..31) assertTrue(guard.checkAndRecord("a", ByteArray(16) { i.toByte() }, clock))
        assertFalse(guard.checkAndRecord("a", ByteArray(16) { 32 }, clock))
        assertTrue(guard.checkAndRecord("b", first, clock))
        clock += 60_001
        assertTrue(guard.checkAndRecord("a", first, clock))
    }
}
