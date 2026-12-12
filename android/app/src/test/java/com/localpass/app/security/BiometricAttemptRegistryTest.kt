package com.localpass.app.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BiometricAttemptRegistryTest {
    private class Probe {
        var promptCancels = 0
        var leaseCloses = 0
        val lifecycleReasons = mutableListOf<String>()
        val lease = AutoCloseable { leaseCloses++ }
        val attempt = BiometricAttemptRegistry.Attempt(
            cancelPrompt = { promptCancels++ },
            lease = lease,
            onLifecycleCancel = { lifecycleReasons += it },
        )
    }

    @Test
    fun lifecycleStopTearsDownEveryAttemptOnceAndNotifiesWaiters() {
        val registry = BiometricAttemptRegistry()
        val a = Probe()
        val b = Probe()
        registry.register(a.attempt)
        registry.register(b.attempt)
        registry.cancelAllAndNotify("Cancelled")
        for (probe in listOf(a, b)) {
            assertEquals(1, probe.promptCancels)
            assertEquals(1, probe.leaseCloses)
            assertEquals(listOf("Cancelled"), probe.lifecycleReasons)
        }
        assertEquals(0, registry.activeCount())
        registry.cancelAllAndNotify("Cancelled")
        assertEquals(1, a.leaseCloses)
        assertEquals(1, a.lifecycleReasons.size)
    }

    @Test
    fun callerCancelReleasesLeaseWithoutNotifying() {
        val registry = BiometricAttemptRegistry()
        val probe = Probe()
        registry.register(probe.attempt)
        registry.cancel(probe.attempt)
        assertEquals(1, probe.promptCancels)
        assertEquals(1, probe.leaseCloses)
        assertTrue(probe.lifecycleReasons.isEmpty())
        registry.cancel(probe.attempt)
        assertEquals(1, probe.leaseCloses)
    }

    @Test
    fun completedAttemptIsNotTornDownByLaterStop() {
        val registry = BiometricAttemptRegistry()
        val probe = Probe()
        registry.register(probe.attempt)
        assertTrue(registry.complete(probe.attempt))
        assertFalse(registry.complete(probe.attempt))
        registry.cancelAllAndNotify("Cancelled")
        assertEquals(0, probe.promptCancels)
        assertEquals(0, probe.leaseCloses)
        assertTrue(probe.lifecycleReasons.isEmpty())
    }

    @Test
    fun failingTeardownStepsDoNotStrandOtherAttempts() {
        val registry = BiometricAttemptRegistry()
        val broken = BiometricAttemptRegistry.Attempt({ error("prompt") }, AutoCloseable { error("lease") }) { error("notify") }
        val healthy = Probe()
        registry.register(broken)
        registry.register(healthy.attempt)
        registry.cancelAllAndNotify("Cancelled")
        assertEquals(1, healthy.leaseCloses)
        assertEquals(listOf("Cancelled"), healthy.lifecycleReasons)
    }
}
