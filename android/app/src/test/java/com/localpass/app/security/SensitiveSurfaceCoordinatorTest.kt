package com.localpass.app.security

import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class SensitiveSurfaceCoordinatorTest {
    @Test fun surfacesAndPromptsNeverPreemptAndStaleLeasesCannotReleaseOwners() {
        val coordinator = SensitiveSurfaceCoordinator()
        val first = coordinator.tryAcquire(SensitiveSurfaceCoordinator.Kind.PC_FILL)!!
        assertNull(coordinator.tryAcquire(SensitiveSurfaceCoordinator.Kind.SAVE_REVIEW))
        val prompt = first.tryAcquireBiometric()!!
        assertNull(first.tryAcquireBiometric())
        first.close()
        assertNull(first.tryAcquireBiometric())
        assertNull(coordinator.tryAcquire(SensitiveSurfaceCoordinator.Kind.NATIVE_FILL))
        prompt.close()
        val second = coordinator.tryAcquire(SensitiveSurfaceCoordinator.Kind.HISTORY_RECOVERY)!!
        val nextPrompt = second.tryAcquireBiometric()!!
        first.close(); prompt.close()
        assertNull(coordinator.tryAcquire(SensitiveSurfaceCoordinator.Kind.MANUAL_VAULT))
        assertNull(second.tryAcquireBiometric())
        nextPrompt.close()
        val thirdPrompt = second.tryAcquireBiometric()!!
        nextPrompt.close()
        assertNull(second.tryAcquireBiometric())
        thirdPrompt.close(); second.close(); second.close()
        assertNotNull(coordinator.tryAcquire(SensitiveSurfaceCoordinator.Kind.SAVE_REVIEW))
    }

    @Test fun concurrentAcquisitionsHaveExactlyOneOwner() {
        val coordinator = SensitiveSurfaceCoordinator()
        val pool = Executors.newFixedThreadPool(12)
        val start = CountDownLatch(1)
        val done = CountDownLatch(12)
        val attempted = CountDownLatch(12)
        val release = CountDownLatch(1)
        val owners = java.util.concurrent.atomic.AtomicInteger()
        repeat(12) {
            pool.execute {
                start.await()
                val lease = coordinator.tryAcquire(SensitiveSurfaceCoordinator.Kind.SAVE_REVIEW)
                if (lease != null) owners.incrementAndGet()
                attempted.countDown()
                if (lease != null) { release.await(); lease.close() }
                done.countDown()
            }
        }
        start.countDown()
        assertTrue(attempted.await(5, TimeUnit.SECONDS))
        assertEquals(1, owners.get())
        release.countDown()
        assertTrue(done.await(5, TimeUnit.SECONDS))
        assertEquals(1, owners.get())
        pool.shutdownNow()
    }
}
