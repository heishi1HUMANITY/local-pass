package com.localpass.app

import com.localpass.app.crypto.NoiseCrypto
import com.localpass.app.crypto.PairingKeyWrapper
import com.localpass.app.protocol.FillAction
import com.localpass.app.protocol.FillRequest
import com.localpass.app.protocol.FillStatus
import com.localpass.app.security.SensitiveSurfaceCoordinator
import com.localpass.app.vault.PairedPcRecord
import com.localpass.app.vault.PairingStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class FillSessionCoordinatorTest {
    @get:Rule val temp = TemporaryFolder()

    private class Sink : ApprovalNotificationSink {
        var shown = 0
        var cleared = 0
        override fun showApproval() { shown++ }
        override fun clearApproval() { cleared++ }
    }

    private val pairKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    private val wrapper = object : PairingKeyWrapper {
        override fun protect(plaintext: ByteArray): ByteArray {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, pairKey) }
            return cipher.iv + cipher.doFinal(plaintext)
        }
        override fun unprotect(ciphertext: ByteArray): ByteArray {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.DECRYPT_MODE, pairKey, GCMParameterSpec(128, ciphertext, 0, 12))
            }
            return cipher.doFinal(ciphertext, 12, ciphertext.size - 12)
        }
    }

    private val peer = NoiseCrypto.generateX25519KeyPair().publicKey
    private val pc = PairedPcRecord("pc", "Laptop", peer, 0, null)
    private val sink = Sink()
    private val surfaces = SensitiveSurfaceCoordinator()
    private lateinit var coordinator: FillSessionCoordinator

    private fun newCoordinator(): FillSessionCoordinator {
        val store = PairingStore(temp.newFolder(), wrapper)
        store.savePairedPc(pc)
        return FillSessionCoordinator(
            pairingStore = store,
            surfaceCoordinator = surfaces,
            mainDispatcher = Dispatchers.Unconfined,
            notifications = sink,
        ).also { coordinator = it }
    }

    private fun request(id: Int, origin: String = "https://example.com") = FillRequest(
        ByteArray(16) { id.toByte() }, System.currentTimeMillis(), 5_000, origin, origin, FillAction.LOGIN
    )

    private suspend fun run(req: FillRequest, background: Boolean = false) = coordinator.processFillRequest(
        pc, req, allowDevLocalhost = { false }, isUiVisible = { true }, isBackgroundListening = { background }
    )

    @Test
    fun replayedRequestIdIsRejectedWithoutPublishingApproval() = runBlocking {
        newCoordinator()
        val first = async { run(request(1)) }
        coordinator.pendingApproval.first { it != null }
        coordinator.cancelAll("test")
        assertEquals(FillStatus.DENIED, first.await().status)
        val replay = run(request(1))
        assertEquals(FillStatus.EXPIRED, replay.status)
        assertNull(coordinator.pendingApproval.value)
    }

    @Test
    fun crossOriginRequestIsRejectedBeforeSurfaceIsTaken() = runBlocking {
        newCoordinator()
        val bad = request(2).copy(topLevelOrigin = "https://bank.example")
        assertTrue(run(bad).status != FillStatus.APPROVED)
        assertNull(coordinator.pendingApproval.value)
        assertNotNull(surfaces.tryAcquire(SensitiveSurfaceCoordinator.Kind.NATIVE_FILL))
    }

    @Test
    fun secondConcurrentRequestIsDeniedAndPeerRemovalCancelsTheFirst() = runBlocking {
        newCoordinator()
        val first = async { run(request(3)) }
        val session = coordinator.pendingApproval.first { it != null }!!
        val second = run(request(4))
        assertEquals(FillStatus.DENIED, second.status)
        assertTrue(coordinator.cancelMatchingPeer(session.pcId, null))
        val cancelled = first.await()
        assertEquals(FillStatus.DENIED, cancelled.status)
        assertEquals("Paired PC removed", cancelled.error)
        assertNull(coordinator.pendingApproval.value)
        assertEquals(1, sink.cleared)
        assertNotNull(surfaces.tryAcquire(SensitiveSurfaceCoordinator.Kind.PC_FILL))
    }

    @Test
    fun backgroundListeningPostsNotificationWhenUiIsHidden() = runBlocking {
        newCoordinator()
        val pending = async {
            coordinator.processFillRequest(
                pc, request(5), allowDevLocalhost = { false }, isUiVisible = { false }, isBackgroundListening = { true }
            )
        }
        coordinator.pendingApproval.first { it != null }
        assertEquals(1, sink.shown)
        coordinator.cancelAll("done")
        assertEquals(FillStatus.DENIED, pending.await().status)
    }

    @Test
    fun stoppedListenerDeniesWithoutPublishing() = runBlocking {
        newCoordinator()
        val response = coordinator.processFillRequest(
            pc, request(6), allowDevLocalhost = { false }, isUiVisible = { false }, isBackgroundListening = { false }
        )
        assertEquals(FillStatus.DENIED, response.status)
        assertEquals("Listener stopped", response.error)
        assertNull(coordinator.pendingApproval.value)
    }
}
