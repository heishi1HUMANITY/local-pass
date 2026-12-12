package com.localpass.app.autofill

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class PendingNativeFillStoreTest {
    private var now = 1_000L

    private fun store(max: Int = 3, ttl: Long = 60_000L) = PendingNativeFillStore<String>(max, ttl) { now }

    private fun PendingNativeFillStore<String>.addToken(token: String) = put(token) { token }

    @Test
    fun evictsOnlyTheOldestEntryAtCapacity() {
        val store = store(max = 3)
        listOf("a", "b", "c").forEach { store.addToken(it) }
        store.addToken("d")
        assertEquals(3, store.size())
        assertNull(store.take("a"))
        assertNotNull(store.take("b"))
        assertNotNull(store.take("c"))
        assertNotNull(store.take("d"))
    }

    @Test
    fun expiredEntriesArePurgedBeforeLiveOnesAreEvicted() {
        val store = store(max = 2, ttl = 10L)
        store.addToken("old")
        now += 5
        store.addToken("live")
        now += 6
        store.addToken("new")
        assertNull(store.take("old"))
        assertNotNull(store.take("live"))
        assertNotNull(store.take("new"))
    }

    @Test
    fun tokensAreSingleUseAndExpire() {
        val store = store(ttl = 10L)
        store.addToken("t")
        assertEquals("t", store.take("t"))
        assertNull(store.take("t"))
        store.addToken("late")
        now += 11
        assertNull(store.take("late"))
    }

    @Test
    fun entryReceivesTheDeadlineTheStoreEnforces() {
        val store = PendingNativeFillStore<Long>(ttlMs = 25L, clock = { now })
        store.put("t") { expires -> expires }
        assertEquals(now + 25L, store.take("t"))
    }

    @Test
    fun floodNeverClearsRecentRequests() {
        val store = store(max = PendingNativeFillStore.MAX_PENDING_FILLS)
        repeat(300) { store.addToken("t$it") }
        assertEquals(128, store.size())
        assertNotNull(store.take("t299"))
        assertNull(store.take("t0"))
    }
}
