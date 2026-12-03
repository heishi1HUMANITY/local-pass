package com.localpass.app.vault

import org.junit.Assert.assertEquals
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
}
