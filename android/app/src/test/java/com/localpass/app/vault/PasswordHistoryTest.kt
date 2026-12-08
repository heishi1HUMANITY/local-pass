package com.localpass.app.vault

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class PasswordHistoryTest {
    @Test fun pinnedSurvivesRecentEvictionAndRoundTrip() {
        var history = PasswordHistory()
        history = history.displace("first", "second", 1)
        history = history.displace("second", "third", 2)
        history = history.displace("third", "fourth", 3)
        history = history.displace("fourth", "fifth", 4)
        assertEquals(HistoryValue("first", 1), history.pinned)
        assertEquals(listOf(HistoryValue("third", 3), HistoryValue("fourth", 4)), history.recent)
        assertEquals(history, PasswordHistory.decode(history.encode()))
        assertEquals(history, history.displace("fifth", "fifth", 5))
    }

    @Test fun largePinnedValueIsRejectedAndRecentValuesAreBounded() {
        assertThrows(IllegalArgumentException::class.java) {
            PasswordHistory().displace("x".repeat(4096), "new", 1)
        }
        val history = PasswordHistory().displace("old", "new", 1)
            .displace("x".repeat(4096), "next", 2)
        assertEquals(HistoryValue("old", 1), history.pinned)
        assertEquals(emptyList<HistoryValue>(), history.recent)
    }

    @Test fun displaceStrictEnforces4096ByteBoundaryAndPreservesPinnedAndDisplaced() {
        val base = PasswordHistory().displace("anchor", "second", 10L)
        assertEquals(HistoryValue("anchor", 10L), base.pinned)

        // Find exact password length that hits 4096 encoded bytes when combined with pinned("anchor", 10L)
        var len = 4096
        while (len > 0) {
            val candidate = "a".repeat(len)
            val size = runCatching {
                base.copy(recent = listOf(HistoryValue(candidate, 20L))).encode().size
            }.getOrNull()
            if (size == PasswordHistory.MAX_HISTORY_BYTES) break
            len--
        }
        val exactFit = "a".repeat(len)
        val belowFit = "a".repeat(len - 1)
        val overFit = "a".repeat(len + 1)

        val fitResult = base.displaceStrict(exactFit, "next", 20L)
        assertNotNull(fitResult)
        assertEquals(HistoryValue("anchor", 10L), fitResult!!.pinned)
        assertEquals(listOf(HistoryValue(exactFit, 20L)), fitResult.recent)
        assertEquals(PasswordHistory.MAX_HISTORY_BYTES, fitResult.encode().size)

        val underResult = base.displaceStrict(belowFit, "next", 20L)
        assertNotNull(underResult)
        assertEquals(PasswordHistory.MAX_HISTORY_BYTES - 1, underResult!!.encode().size)

        // Over 4096 bytes must return null instead of silently dropping `overFit` from recent!
        assertNull(base.displaceStrict(overFit, "next", 20L))

        // No-op when active == replacement returns identical history
        assertEquals(base, base.displaceStrict("second", "second", 30L))
    }
}
