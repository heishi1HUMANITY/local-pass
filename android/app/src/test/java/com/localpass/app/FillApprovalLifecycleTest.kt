package com.localpass.app

import com.localpass.app.protocol.CanonicalOrigin
import com.localpass.app.protocol.FillAction
import com.localpass.app.protocol.FillRequest
import com.localpass.app.protocol.FillStatus
import com.localpass.app.security.SensitiveSurfaceCoordinator
import com.localpass.app.ui.PendingApprovalUiModel
import com.localpass.app.vault.PairedPcRecord
import com.localpass.app.crypto.zeroize
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.Job
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

class FillApprovalLifecycleTest {
    private fun session(id: String = "pc", key: ByteArray = byteArrayOf(1)): PendingApprovalSession {
        val origin = CanonicalOrigin("https", "example.com", null, false)
        val request = FillRequest(ByteArray(16), 0, 1000, "https://example.com", "https://example.com", FillAction.LOGIN)
        val ui = PendingApprovalUiModel("00", id, request.origin, request.topLevelOrigin, origin, false, request.action)
        val lease = SensitiveSurfaceCoordinator().tryAcquire(SensitiveSurfaceCoordinator.Kind.PC_FILL)!!
        return PendingApprovalSession(id, key, 42, request, origin, ui, lease)
    }

    @Test fun registryRevokesAndBindsPeer() = runBlocking {
        val registry = FillApprovalRegistry()
        val pending = session()
        assertFalse(registry.publishIfAllowed(pending) { false })
        assertNull(registry.pendingApproval.value)
        assertTrue(registry.publishIfAllowed(pending) { true })
        assertFalse(registry.cancelMatchingPeer("other", byteArrayOf(2)))
        assertSame(pending, registry.pendingApproval.value)
        assertTrue(registry.cancelMatchingPeer("other", byteArrayOf(1)))
        assertNull(registry.pendingApproval.value)
        assertEquals(FillStatus.DENIED, pending.deferred.await().status)
        assertTrue(pending.isStillPairedWith(PairedPcRecord("pc", "name", byteArrayOf(1), 42, null)))
        assertFalse(pending.isStillPairedWith(PairedPcRecord("pc", "name", byteArrayOf(1), 43, null)))
        assertFalse(pending.isStillPairedWith(PairedPcRecord("pc", "name", byteArrayOf(2), 42, null)))
        pending.pcPub.fill(0)
        assertTrue(pending.matchesPeer("other", byteArrayOf(1)))
    }

    @Test fun cancellationZeroizesImmediatelyAndOldAttemptCannotClearNew() {
        val pending = session()
        var promptCancelled = false
        var leaseClosed = false
        val selection = CompletableDeferred<String>()
        val controller = FillApprovalAttemptController { selection.cancel() }
        val first = controller.begin(pending, AutoCloseable { leaseClosed = true })
        controller.setPrompt(first, FillPromptHandle { promptCancelled = true })
        val key = byteArrayOf(1, 2, 3)
        controller.setDek(first, key)
        val ioKey = controller.copyDekForIo(first)!!
        val job = Job()
        controller.setJob(first, job)
        controller.cancelActiveAttempt()
        assertArrayEquals(byteArrayOf(0, 0, 0), key)
        assertArrayEquals(byteArrayOf(1, 2, 3), ioKey)
        ioKey.fill(0)
        assertTrue(promptCancelled && leaseClosed && job.isCancelled && selection.isCancelled)
        assertFalse(controller.isAttemptActive(first, pending))
        val second = controller.begin(pending, AutoCloseable {})
        controller.finish(first)
        assertTrue(controller.isAttemptActive(second, pending))
        controller.cancelActiveAttempt()
    }

    @Test fun registryCompletesOutsideLock() {
        val registry = FillApprovalRegistry()
        val pending = session()
        registry.publishIfAllowed(pending) { true }
        var completed = false
        pending.deferred.invokeOnCompletion {
            val thread = Thread { registry.cancelAll("other"); completed = true }
            thread.start()
            thread.join(1000)
        }
        assertTrue(registry.cancelAll("stopped"))
        assertTrue(completed)
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test fun stoppedDuringSelectionErasesKeyBeforeCoroutinesResume() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val pending = session()
        val selection = CompletableDeferred<String?>()
        var promptCancelled = 0
        var leaseClosed = 0
        val controller = FillApprovalAttemptController { selection.cancel() }
        val token = controller.begin(pending, AutoCloseable { leaseClosed++ })
        controller.setPrompt(token, FillPromptHandle { promptCancelled++ })
        val key = byteArrayOf(1, 2, 3)
        controller.setDek(token, key)
        var enteredSelection = false
        var unwound = false
        val job = launch(dispatcher) {
            try {
                enteredSelection = true
                select<String?> {
                    selection.onAwait { it }
                    pending.deferred.onJoin { null }
                }
            } finally {
                unwound = true
                controller.finish(token)
            }
        }
        controller.setJob(token, job)
        runCurrent()
        assertTrue(enteredSelection)
        controller.cancelActiveAttempt()
        assertArrayEquals(byteArrayOf(0, 0, 0), key)
        assertEquals(1, promptCancelled)
        assertEquals(1, leaseClosed)
        assertTrue(job.isCancelled)
        assertTrue(selection.isCancelled)
        assertTrue(pending.deferred.isActive)
        assertFalse(unwound)
        val second = controller.begin(pending, AutoCloseable {})
        runCurrent()
        assertTrue(unwound)
        assertTrue(controller.isAttemptActive(second, pending))
        controller.cancelActiveAttempt()
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test fun ioCopyHasIndependentLifetimeAndIsZeroizedInFinally() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val pending = session()
        val controller = FillApprovalAttemptController { }
        val token = controller.begin(pending, AutoCloseable {})
        val key = byteArrayOf(3, 2, 1)
        controller.setDek(token, key)
        val ioKey = controller.copyDekForIo(token)!!
        val block = CompletableDeferred<Unit>()
        var enteredIo = false
        val job = launch(dispatcher) {
            try {
                enteredIo = true
                block.await()
            } finally {
                ioKey.zeroize()
            }
        }
        controller.setJob(token, job)
        runCurrent()
        assertTrue(enteredIo)
        controller.cancelActiveAttempt()
        assertArrayEquals(byteArrayOf(0, 0, 0), key)
        assertArrayEquals(byteArrayOf(3, 2, 1), ioKey)
        assertNull(controller.copyDekForIo(token))
        runCurrent()
        assertArrayEquals(byteArrayOf(0, 0, 0), ioKey)
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test fun lateBiometricCallbacksCannotAffectSurvivingSession() = runTest {
        val pending = session()
        val controller = FillApprovalAttemptController { }
        val token = controller.begin(pending, AutoCloseable {})
        var unwraps = 0
        var releases = 0
        val onAuthenticated = {
            controller.ifActive(token, pending) { unwraps++; releases++ }
        }
        val onError = {
            controller.ifActive(token, pending) {
                pending.deferred.complete(com.localpass.app.protocol.FillResponse(pending.request.requestId, FillStatus.DENIED))
            }
            Unit
        }
        controller.cancelActiveAttempt()
        val next = controller.begin(pending, AutoCloseable {})
        onAuthenticated()
        onError()
        assertEquals(0, unwraps)
        assertEquals(0, releases)
        assertTrue(pending.deferred.isActive)
        assertTrue(controller.isAttemptActive(next, pending))
        controller.cancelActiveAttempt()
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test fun unpairBeforeReleaseDeniesWithoutReleasing() = runTest {
        val pending = session()
        var peer: PairedPcRecord? = PairedPcRecord("pc", "name", byteArrayOf(1), 42, null)
        assertTrue(pending.isStillPairedWith(peer))
        peer = null
        var releases = 0
        val (allowed, credential) = releaseIfStillPaired(pending, { peer }) { releases++; "secret" }
        val status = if (allowed) FillStatus.APPROVED else FillStatus.DENIED
        assertEquals(FillStatus.DENIED, status)
        assertNull(credential)
        assertEquals(0, releases)
    }

    @Test fun nativeTeardownIsIdempotentAndFreesSurfaceImmediately() {
        val coordinator = SensitiveSurfaceCoordinator()
        val surface = coordinator.tryAcquire(SensitiveSurfaceCoordinator.Kind.NATIVE_FILL)!!
        val biometric = surface.tryAcquireBiometric()!!
        val teardown = NativeFillTeardown()
        val key = byteArrayOf(9, 8, 7)
        var prompts = 0
        var biometricCloses = 0
        var surfaceCloses = 0
        var dismissals = 0
        var expiryCancellations = 0
        teardown.prompt = FillPromptHandle { prompts++ }
        teardown.biometricLease = AutoCloseable { biometricCloses++; biometric.close() }
        teardown.surfaceLease = AutoCloseable { surfaceCloses++; surface.close() }
        teardown.dialogDismiss = { dismissals++ }
        teardown.cancelExpiry = { expiryCancellations++ }
        teardown.dek = key
        teardown.teardown()
        assertTrue(teardown.tornDown)
        assertArrayEquals(byteArrayOf(0, 0, 0), key)
        assertNull(teardown.dek)
        assertNull(teardown.prompt)
        val next = coordinator.tryAcquire(SensitiveSurfaceCoordinator.Kind.NATIVE_FILL)
        assertNotNull(next)
        teardown.teardown()
        teardown.teardown()
        assertEquals(1, prompts)
        assertEquals(1, biometricCloses)
        assertEquals(1, surfaceCloses)
        assertEquals(1, dismissals)
        assertEquals(1, expiryCancellations)
        next?.close()
    }


    @Test fun authenticationAfterStopClosesAttemptAndAllowsRetry() {
        val pending = session()
        var leaseClosed = false
        var unwrapped = false
        val controller = FillApprovalAttemptController { }
        val token = controller.begin(pending, AutoCloseable { leaseClosed = true })
        val started = false
        controller.ifActive(token, pending) {
            if (!started) {
                controller.finish(token)
                return@ifActive
            }
            unwrapped = true
        }
        assertTrue(leaseClosed)
        assertFalse(controller.hasActiveAttempt)
        assertFalse(unwrapped)
        assertTrue(pending.deferred.isActive)
        val retry = controller.begin(pending, AutoCloseable {})
        assertTrue(controller.isAttemptActive(retry, pending))
        controller.finish(retry)
    }

    @Test fun nativeFillSuccessfulResultSurvivesFinishAndStop() {
        val coordinator = SensitiveSurfaceCoordinator()
        val surface = coordinator.tryAcquire(SensitiveSurfaceCoordinator.Kind.NATIVE_FILL)!!
        val key = byteArrayOf(7, 8, 9)
        val teardown = NativeFillTeardown()
        var surfaceCloses = 0
        teardown.surfaceLease = AutoCloseable { surfaceCloses++; surface.close() }
        teardown.dek = key
        class ActivityState {
            var result = 0
            var isFinishing = false
            fun finish() {
                teardown.teardown()
                isFinishing = true
            }
            fun onStop() {
                teardown.teardown()
                if (!isFinishing) finish()
            }
        }
        val activity = ActivityState()
        val resultOk = -1
        activity.result = resultOk
        activity.finish()
        activity.onStop()
        assertEquals(resultOk, activity.result)
        assertTrue(teardown.tornDown)
        assertEquals(1, surfaceCloses)
        assertArrayEquals(byteArrayOf(0, 0, 0), key)
        val next = coordinator.tryAcquire(SensitiveSurfaceCoordinator.Kind.NATIVE_FILL)
        assertNotNull(next)
        next?.close()
    }

}
