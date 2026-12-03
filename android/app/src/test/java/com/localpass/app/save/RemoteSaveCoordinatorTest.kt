package com.localpass.app.save

import com.localpass.app.crypto.NoiseCrypto
import com.localpass.app.crypto.PairingKeyWrapper
import com.localpass.app.protocol.SaveCommand
import com.localpass.app.vault.PairedPcRecord
import com.localpass.app.vault.PairingStore
import com.localpass.app.vault.VaultRepository
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class RemoteSaveCoordinatorTest {
    @get:Rule val temp = TemporaryFolder()
    private val vaultKey = SecretKeySpec(ByteArray(32) { 7 }, "AES")
    private val dek = ByteArray(32) { 9 }
    private val peer = NoiseCrypto.generateX25519KeyPair().publicKey
    private var now = 100_000L
    private val pairKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    private val wrapper = object : PairingKeyWrapper {
        override fun protect(plaintext: ByteArray): ByteArray {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, pairKey)
            return cipher.iv + cipher.doFinal(plaintext)
        }
        override fun unprotect(ciphertext: ByteArray): ByteArray {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, pairKey, GCMParameterSpec(128, ciphertext, 0, 12))
            return cipher.doFinal(ciphertext, 12, ciphertext.size - 12)
        }
    }
    private fun setup(): Triple<VaultRepository, PairingStore, RemoteSaveCoordinator> {
        val vault = VaultRepository(temp.newFolder())
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, vaultKey) }
        vault.initializeNewVault(dek, cipher.iv + cipher.doFinal(dek))
        val store = PairingStore(temp.newFolder(), wrapper)
        store.savePairedPc(PairedPcRecord("pc", "Laptop", peer, 0, null))
        store.updateSavePolicy(vault, true, false, setOf(Base64.getEncoder().encodeToString(peer))) { _, _ -> }
        return Triple(vault, store, RemoteSaveCoordinator(vault, store, { now }, { now }, { }, { }, { }))
    }
    private fun nonce(i: Int) = ByteArray(16) { i.toByte() }
    private fun unwrap(wrap: VaultRepository.DeviceWrap): Cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
        init(Cipher.DECRYPT_MODE, vaultKey, GCMParameterSpec(128, wrap.bytes, 0, 12))
    }
    private fun candidate(id: ByteArray) = SaveCommand.Password(nonce(2), now, id, "https://example.com", "alice", "create", "secret".toByteArray())

    @Test fun duplicateAndForeignCancelDoNotDisturbPendingCandidate() {
        val (_, _, coordinator) = setup()
        coordinator.use {
            val session = Any()
            val quote = requireNotNull(coordinator.quote(peer, session, nonce(1), now))
            candidate(quote.operationId).use { request ->
                assertEquals(RemoteSaveCoordinator.Status.PENDING, coordinator.admit(peer, session, request))
                assertEquals(RemoteSaveCoordinator.Status.NOT_SAVED, coordinator.admit(peer, session, request))
            }
            assertEquals(RemoteSaveCoordinator.Status.UNKNOWN, coordinator.cancel(ByteArray(32), nonce(3), now, quote.operationId))
            assertEquals(RemoteSaveCoordinator.Status.PENDING, coordinator.status(peer, nonce(4), now, quote.operationId))
            assertEquals(RemoteSaveCoordinator.Status.NOT_SAVED, coordinator.cancel(peer, nonce(5), now, quote.operationId))
            assertNull(coordinator.prepareReview(peer, quote.operationId, ::unwrap))
        }
    }

    @Test fun approvedResolutionConsumesBoundChallengeOnce() {
        val (vault, _, coordinator) = setup()
        coordinator.use {
            val session = Any()
            val quote = requireNotNull(coordinator.quote(peer, session, nonce(1), now))
            candidate(quote.operationId).use { assertEquals(RemoteSaveCoordinator.Status.PENDING, coordinator.admit(peer, session, it)) }
            val challenge = requireNotNull(coordinator.prepareReview(peer, quote.operationId, ::unwrap))
            assertEquals(RemoteSaveCoordinator.Status.NOT_SAVED,
                coordinator.finishReview(peer, quote.operationId, challenge, challenge.cipher, false, true))
            assertEquals(RemoteSaveCoordinator.Status.DONE,
                coordinator.finishReview(peer, quote.operationId, challenge, challenge.cipher, true, true))
            assertEquals(RemoteSaveCoordinator.Status.NOT_SAVED,
                coordinator.finishReview(peer, quote.operationId, challenge, challenge.cipher, true, true))
            assertFalse(vault.isUnlocked())
            assertEquals(RemoteSaveCoordinator.Status.DONE, coordinator.status(peer, nonce(4), now, quote.operationId))
        }
    }

    @Test fun quoteIsSessionBoundAndReviewExpiresAfterThirtySeconds() {
        val (_, _, coordinator) = setup()
        coordinator.use {
            val session = Any()
            val quote = requireNotNull(coordinator.quote(peer, session, nonce(1), now))
            candidate(quote.operationId).use { request ->
                assertEquals(RemoteSaveCoordinator.Status.NOT_SAVED, coordinator.admit(peer, Any(), request))
                assertEquals(RemoteSaveCoordinator.Status.PENDING, coordinator.admit(peer, session, request))
            }
            val challenge = requireNotNull(coordinator.prepareReview(peer, quote.operationId, ::unwrap))
            now += 30_001
            assertEquals(RemoteSaveCoordinator.Status.NOT_SAVED,
                coordinator.finishReview(peer, quote.operationId, challenge, challenge.cipher, true, true))
            assertEquals(RemoteSaveCoordinator.Status.NOT_SAVED, coordinator.status(peer, nonce(3), now, quote.operationId))
        }
    }

    @Test fun staleQuoteCannotAdmitCandidate() {
        val (vault, _, coordinator) = setup()
        coordinator.use {
            val session = Any()
            val quote = requireNotNull(coordinator.quote(peer, session, nonce(1), now))
            vault.addOrUpdateEntry("https://other.example", "bob", "old", expectedGeneration = vault.currentGeneration())
            candidate(quote.operationId).use {
                assertEquals(RemoteSaveCoordinator.Status.NOT_SAVED, coordinator.admit(peer, session, it))
            }
            assertNull(coordinator.prepareReview(peer, quote.operationId, ::unwrap))
        }
    }

    @Test fun cancelLocallyAndRevokeAllClearPendingSummariesAndCloseReviews() {
        val (vault, store, _) = setup()
        val peer2 = NoiseCrypto.generateX25519KeyPair().publicKey
        store.savePairedPc(PairedPcRecord("pc2", "Desktop", peer2, 0, null))
        store.updateSavePolicy(
            vault, true, false,
            setOf(Base64.getEncoder().encodeToString(peer), Base64.getEncoder().encodeToString(peer2))
        ) { _, _ -> }
        val closed = mutableListOf<String>()
        var pendingChanges = 0
        RemoteSaveCoordinator(
            vault, store, { now }, { now },
            onResolution = { },
            onReviewClosed = { closed += it },
            onPendingChanged = { pendingChanges++ }
        ).use { coordinator ->
            val s1 = Any()
            val q1 = requireNotNull(coordinator.quote(peer, s1, nonce(1), now))
            candidate(q1.operationId).use {
                assertEquals(RemoteSaveCoordinator.Status.PENDING, coordinator.admit(peer, s1, it))
            }
            val s2 = Any()
            val q2 = requireNotNull(coordinator.quote(peer2, s2, nonce(20), now))
            SaveCommand.Password(nonce(21), now, q2.operationId, "https://example.com", "bob", "create", "secret2".toByteArray()).use {
                assertEquals(RemoteSaveCoordinator.Status.PENDING, coordinator.admit(peer2, s2, it))
            }
            assertEquals(setOf("Laptop", "Desktop"), coordinator.pendingSummaries().map { it.source }.toSet())

            val ch1 = requireNotNull(coordinator.prepareReview(peer, q1.operationId, ::unwrap))
            coordinator.cancelLocally(peer, q1.operationId)
            assertEquals(1, closed.size)
            assertEquals(RemoteSaveCoordinator.Status.NOT_SAVED, coordinator.status(peer, nonce(3), now, q1.operationId))
            assertEquals(
                RemoteSaveCoordinator.Status.NOT_SAVED,
                coordinator.finishReview(peer, q1.operationId, ch1, ch1.cipher, true, true)
            )
            assertEquals(listOf("Desktop"), coordinator.pendingSummaries().map { it.source })

            val ch2 = requireNotNull(coordinator.prepareReview(peer2, q2.operationId, ::unwrap))
            coordinator.revokeAll()
            assertEquals(2, closed.size)
            assertTrue(coordinator.pendingSummaries().isEmpty())
            assertEquals(RemoteSaveCoordinator.Status.UNKNOWN, coordinator.status(peer2, nonce(4), now, q2.operationId))
            assertEquals(
                RemoteSaveCoordinator.Status.NOT_SAVED,
                coordinator.finishReview(peer2, q2.operationId, ch2, ch2.cipher, true, true)
            )
            assertTrue(pendingChanges >= 4)
        }
    }

    @Test fun sharedExternalPoolBlocksAdmissionWithoutEviction() {
        val (vault, store, _) = setup()
        var externalSlots = 4
        RemoteSaveCoordinator(
            vault, store, { now }, { now },
            onResolution = { }, onReviewClosed = { }, onPendingChanged = { },
            otherActiveCount = { externalSlots }
        ).use { coordinator ->
            assertNull(coordinator.quote(peer, Any(), nonce(10), now))
            externalSlots = 3
            val session = Any()
            val quote = requireNotNull(coordinator.quote(peer, session, nonce(11), now))
            externalSlots = 4
            SaveCommand.Password(nonce(12), now, quote.operationId, "https://example.com", "alice", "create", "secret".toByteArray()).use {
                assertEquals(RemoteSaveCoordinator.Status.NOT_SAVED, coordinator.admit(peer, session, it))
            }
            coordinator.endSession(session)
            externalSlots = 3
            val session2 = Any()
            val q2 = requireNotNull(coordinator.quote(peer, session2, nonce(13), now))
            SaveCommand.Password(nonce(14), now, q2.operationId, "https://example.com", "alice", "create", "secret".toByteArray()).use {
                assertEquals(RemoteSaveCoordinator.Status.PENDING, coordinator.admit(peer, session2, it))
            }
            assertEquals(1, coordinator.activeSlotCount())
        }
    }
}
