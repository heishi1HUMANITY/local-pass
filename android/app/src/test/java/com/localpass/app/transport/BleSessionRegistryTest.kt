package com.localpass.app.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class BleSessionRegistryTest {
    private class FakeSession(val id: String) : AutoCloseable {
        var closed = 0
        override fun close() { closed++ }
    }

    @Test
    fun capRejectsFifthDistinctDeviceButKeepsExistingOnes() {
        val registry = BleSessionRegistry<FakeSession>(4)
        val sessions = (1..4).map { id ->
            (registry.getOrCreate("dev-$id") { FakeSession("$id") } as BleSessionRegistry.AcquireResult.Created).session
        }
        assertEquals(BleSessionRegistry.AcquireResult.RejectedCapReached, registry.getOrCreate("dev-5") { FakeSession("5") })
        val existing = registry.getOrCreate("dev-2") { error("must not create") } as BleSessionRegistry.AcquireResult.Existing
        assertSame(sessions[1], existing.session)
        assertEquals(4, registry.activeCount())
    }

    @Test
    fun staleCloseCannotEvictReconnectedSession() {
        val registry = BleSessionRegistry<FakeSession>(4)
        val first = (registry.getOrCreate("dev") { FakeSession("first") } as BleSessionRegistry.AcquireResult.Created).session
        assertSame(first, registry.remove("dev"))
        val second = (registry.getOrCreate("dev") { FakeSession("second") } as BleSessionRegistry.AcquireResult.Created).session
        assertFalse(registry.remove("dev", first))
        assertSame(second, registry.get("dev"))
        assertTrue(registry.remove("dev", second))
        assertEquals(0, registry.activeCount())
    }

    @Test
    fun closeAllDrainsSessionsAndBlocksNewOnesUntilReopened() {
        val registry = BleSessionRegistry<FakeSession>(4)
        val a = (registry.getOrCreate("a") { FakeSession("a") } as BleSessionRegistry.AcquireResult.Created).session
        val b = (registry.getOrCreate("b") { FakeSession("b") } as BleSessionRegistry.AcquireResult.Created).session
        registry.closeAll()
        assertEquals(1, a.closed)
        assertEquals(1, b.closed)
        assertEquals(0, registry.activeCount())
        assertEquals(BleSessionRegistry.AcquireResult.Stopped, registry.getOrCreate("c") { FakeSession("c") })
        registry.open()
        assertTrue(registry.getOrCreate("c") { FakeSession("c") } is BleSessionRegistry.AcquireResult.Created)
    }

    @Test
    fun freshRegistryAcceptsSessionsWithoutExplicitOpen() {
        val registry = BleSessionRegistry<FakeSession>()
        assertTrue(registry.getOrCreate("a") { FakeSession("a") } is BleSessionRegistry.AcquireResult.Created)
        assertEquals(BleGattTransport.MAX_CONCURRENT_SESSIONS, 4)
    }
}
