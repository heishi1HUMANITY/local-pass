package com.localpass.app.save

import com.localpass.app.autofill.BrowserIdentity
import com.localpass.app.autofill.BrowserSaveAuthorization
import com.localpass.app.autofill.BrowserSaveCandidate
import com.localpass.app.autofill.BrowserSaveMode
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

class BrowserSaveCoordinatorTest {
    @get:Rule val temp = TemporaryFolder()
    private val vaultKey = SecretKeySpec(ByteArray(32) { 7 }, "AES")
    private val dek = ByteArray(32) { 9 }
    private val identity = BrowserIdentity("org.example.browser", setOf("signer-a"), 42L)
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

    private data class Harness(
        val vault: VaultRepository,
        val store: PairingStore,
        val browser: BrowserSaveCoordinator,
        val remote: RemoteSaveCoordinator,
        val peer: ByteArray,
        val closedTokens: MutableList<String>,
        val resolutions: MutableList<VaultRepository.AutomaticWriteResult>,
    )

    private fun setup(browserEnabled: Boolean = true, pcEnabled: Boolean = true): Harness {
        val vault = VaultRepository(temp.newFolder())
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, vaultKey) }
        vault.initializeNewVault(dek, cipher.iv + cipher.doFinal(dek))
        val store = PairingStore(temp.newFolder(), wrapper)
        val peer = NoiseCrypto.generateX25519KeyPair().publicKey
        store.savePairedPc(PairedPcRecord("pc-1", "Laptop", peer, 0, null))
        val peers = if (pcEnabled) setOf(Base64.getEncoder().encodeToString(peer)) else emptySet()
        store.updateSavePolicy(vault, pcEnabled, browserEnabled, peers) { _, _ -> }
        val closedTokens = mutableListOf<String>()
        val resolutions = mutableListOf<VaultRepository.AutomaticWriteResult>()
        lateinit var browser: BrowserSaveCoordinator
        lateinit var remote: RemoteSaveCoordinator
        remote = RemoteSaveCoordinator(
            vault = vault,
            pairings = store,
            elapsed = { now },
            wall = { now },
            onResolution = { },
            onReviewClosed = { },
            onPendingChanged = { },
            otherActiveCount = { browser.activeSlotCount() }
        )
        browser = BrowserSaveCoordinator(
            vault = vault,
            pairings = store,
            elapsed = { now },
            otherActiveCount = { remote.activeSlotCount() },
            createReviewIntentSender = { null },
            onResolution = { resolutions += it },
            onReviewClosed = { closedTokens += it },
            isBuildSupported = { true },
        )
        return Harness(vault, store, browser, remote, peer, closedTokens, resolutions)
    }

    @Test
    fun defaultBuildFailsClosedEvenWhenPolicyPersistedBrowserEnabled() {
        val h = setup(browserEnabled = true)
        val unsupported = BrowserSaveCoordinator(
            vault = h.vault,
            pairings = h.store,
            elapsed = { now },
            otherActiveCount = { 0 },
            createReviewIntentSender = { null },
            onResolution = { },
            onReviewClosed = { },
        )
        assertTrue(h.store.savePolicy().browserEnabled)
        assertNull(unsupported.authorizationIfEnabled())
        val explicitlyUnsupported = BrowserSaveCoordinator(
            vault = h.vault,
            pairings = h.store,
            elapsed = { now },
            otherActiveCount = { 0 },
            createReviewIntentSender = { null },
            onResolution = { },
            onReviewClosed = { },
            isBuildSupported = { false },
        )
        assertNull(explicitlyUnsupported.authorizationIfEnabled())
        assertNotNull(h.browser.authorizationIfEnabled())
    }

    private fun unwrap(wrap: VaultRepository.DeviceWrap): Cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
        init(Cipher.DECRYPT_MODE, vaultKey, GCMParameterSpec(128, wrap.bytes, 0, 12))
    }

    private fun candidate(
        auth: BrowserSaveAuthorization,
        mode: BrowserSaveMode = BrowserSaveMode.CREATE,
        origin: String = "https://example.com",
        username: String = "alice",
        password: String = "browser-secret",
        deadline: Long = now + 60_000L,
    ) = BrowserSaveCandidate(
        identity = identity,
        adapterId = "verified-adapter",
        origin = origin,
        mode = mode,
        authorization = auth,
        deadlineElapsedMs = deadline,
        username = username.toByteArray(Charsets.UTF_8),
        password = password.toByteArray(Charsets.UTF_8),
    )

    @Test
    fun authorizationRequiresBrowserSwitchAndAdmitRechecksPolicyGenerationEpochAndDeadline() {
        val h = setup(browserEnabled = false)
        h.browser.use { browser ->
            h.remote.use {
                assertNull(browser.authorizationIfEnabled())
                val rejectedOff = candidate(BrowserSaveAuthorization(h.vault.currentGeneration(), 0L))
                assertNull(browser.admitCandidate(rejectedOff))
                assertTrue(rejectedOff.username.all { it == 0.toByte() })
                assertTrue(rejectedOff.password.all { it == 0.toByte() })

                h.store.updateSavePolicy(h.vault, false, true, emptySet()) { _, after ->
                    browser.onPolicyChanged(after.browserEnabled)
                }
                val auth = requireNotNull(browser.authorizationIfEnabled())
                assertEquals(h.vault.currentGeneration(), auth.generation)
                assertEquals(1L, auth.policyEpoch)

                // Stale generation rejected and zeroized.
                val staleGen = candidate(auth.copy(generation = auth.generation - 1))
                assertNull(browser.admitCandidate(staleGen))
                assertTrue(staleGen.password.all { it == 0.toByte() })

                // Stale epoch rejected and zeroized.
                val staleEpoch = candidate(auth.copy(policyEpoch = 0L))
                assertNull(browser.admitCandidate(staleEpoch))
                assertTrue(staleEpoch.password.all { it == 0.toByte() })

                // Expired deadline rejected and zeroized.
                val expired = candidate(auth, deadline = now)
                assertNull(browser.admitCandidate(expired))
                assertTrue(expired.password.all { it == 0.toByte() })

                // Failed PendingIntent issuance rolls back without holding a slot.
                val rollback = candidate(auth)
                assertNull(browser.admit(rollback))
                assertTrue(rollback.username.all { it == 0.toByte() })
                assertTrue(rollback.password.all { it == 0.toByte() })
                assertEquals(0, browser.activeSlotCount())
            }
        }
    }

    @Test
    fun approvedReviewWritesOnceAndLocksVault() {
        val h = setup(browserEnabled = true)
        h.browser.use { browser ->
            h.remote.use {
                val auth = requireNotNull(browser.authorizationIfEnabled())
                val first = candidate(auth, mode = BrowserSaveMode.CREATE, password = "initial-browser-pass")
                val token = requireNotNull(browser.admitCandidate(first))
                assertTrue(first.username.all { it == 0.toByte() })
                assertTrue(first.password.all { it == 0.toByte() })

                val challenge = requireNotNull(browser.prepareReview(token, ::unwrap))
                assertEquals("https://example.com", challenge.review().origin)
                assertEquals("alice", challenge.review().username)
                assertEquals(identity.packageName, challenge.review().source)
                // Cannot prepare a second challenge for the same token.
                assertNull(browser.prepareReview(token, ::unwrap))

                // Unconfirmed checkboxes do not consume the review.
                assertEquals(
                    VaultRepository.AutomaticWriteResult.NOT_SAVED,
                    browser.finishReview(token, challenge, challenge.cipher, serviceConfirmed = false, valueConfirmed = true)
                )
                assertEquals(
                    VaultRepository.AutomaticWriteResult.DONE,
                    browser.finishReview(token, challenge, challenge.cipher, serviceConfirmed = true, valueConfirmed = true)
                )
                assertEquals(
                    VaultRepository.AutomaticWriteResult.NOT_SAVED,
                    browser.finishReview(token, challenge, challenge.cipher, serviceConfirmed = true, valueConfirmed = true)
                )
                assertFalse(h.vault.isUnlocked())
                assertEquals(listOf(VaultRepository.AutomaticWriteResult.DONE), h.resolutions)
                assertEquals(listOf(token), h.closedTokens)
                assertEquals(0, browser.activeSlotCount())

                h.vault.unlockWithDek(dek)
                assertEquals("initial-browser-pass", h.vault.exportSnapshot().entries.single().secret)
            }
        }
    }

    @Test
    fun sharedFourSlotPoolCoordinatesBrowserAndRemoteWithoutEviction() {
        val h = setup(browserEnabled = true, pcEnabled = true)
        h.browser.use { browser ->
            h.remote.use { remote ->
                val auth = requireNotNull(browser.authorizationIfEnabled())
                val t1 = requireNotNull(browser.admitCandidate(candidate(auth, username = "u1")))
                val t2 = requireNotNull(browser.admitCandidate(candidate(auth, username = "u2")))
                assertEquals(2, browser.activeSlotCount())

                // Admit 1 remote save + 1 more browser save -> total 4 slots.
                val session = Any()
                val quote = requireNotNull(remote.quote(h.peer, session, ByteArray(16) { 1 }, now))
                SaveCommand.Password(
                    ByteArray(16) { 2 }, now, quote.operationId,
                    "https://example.com", "remote-user", "create", "remote-secret".toByteArray()
                ).use { req ->
                    assertEquals(RemoteSaveCoordinator.Status.PENDING, remote.admit(h.peer, session, req))
                }
                val t3 = requireNotNull(browser.admitCandidate(candidate(auth, username = "u3")))
                assertEquals(3, browser.activeSlotCount())
                assertEquals(1, remote.activeSlotCount())

                // 5th browser candidate must be rejected without evicting existing entries.
                val fifth = candidate(auth, username = "u4")
                assertNull(browser.admitCandidate(fifth))
                assertTrue(fifth.password.all { it == 0.toByte() })

                // A second PC peer cannot quote while the shared 4-slot pool is full.
                val peer2 = NoiseCrypto.generateX25519KeyPair().publicKey
                h.store.savePairedPc(PairedPcRecord("pc-2", "Desktop", peer2, 0, null))
                h.store.updateSavePolicy(
                    h.vault, true, true,
                    setOf(Base64.getEncoder().encodeToString(h.peer), Base64.getEncoder().encodeToString(peer2))
                ) { _, _ -> }
                assertNull(remote.quote(peer2, Any(), ByteArray(16) { 3 }, now))

                // Cancelling one browser slot frees capacity for a new admission, while live slots stay intact.
                browser.cancel(t1)
                assertEquals(2, browser.activeSlotCount())
                assertNotNull(browser.prepareReview(t2, ::unwrap))
                assertNotNull(browser.prepareReview(t3, ::unwrap))
            }
        }
    }

    @Test
    fun policyRevocationClearsPendingReviewsAndReenableCannotReviveOldAuth() {
        val h = setup(browserEnabled = true)
        h.browser.use { browser ->
            h.remote.use {
                val authBefore = requireNotNull(browser.authorizationIfEnabled())
                val token = requireNotNull(browser.admitCandidate(candidate(authBefore)))
                val challenge = requireNotNull(browser.prepareReview(token, ::unwrap))

                // Disable browser saving (allowed even when locked).
                h.vault.lock()
                h.store.updateSavePolicy(h.vault, false, false, emptySet()) { _, after ->
                    browser.onPolicyChanged(after.browserEnabled)
                }
                assertEquals(listOf(token), h.closedTokens)
                assertEquals(0, browser.activeSlotCount())
                assertNull(browser.authorizationIfEnabled())
                assertEquals(
                    VaultRepository.AutomaticWriteResult.NOT_SAVED,
                    browser.finishReview(token, challenge, challenge.cipher, serviceConfirmed = true, valueConfirmed = true)
                )

                // Unlock and re-enable: policyEpoch advanced so authBefore is rejected.
                h.vault.unlockWithDek(dek)
                h.store.updateSavePolicy(h.vault, false, true, emptySet()) { _, after ->
                    browser.onPolicyChanged(after.browserEnabled)
                }
                val authAfter = requireNotNull(browser.authorizationIfEnabled())
                assertNotEquals(authBefore.policyEpoch, authAfter.policyEpoch)
                assertNull(browser.admitCandidate(candidate(authBefore)))
                assertNotNull(browser.admitCandidate(candidate(authAfter)))
            }
        }
    }

    @Test
    fun reviewExpiresAfterThirtySeconds() {
        val h = setup(browserEnabled = true)
        h.browser.use { browser ->
            h.remote.use {
                val auth = requireNotNull(browser.authorizationIfEnabled())
                val token = requireNotNull(browser.admitCandidate(candidate(auth)))
                val challenge = requireNotNull(browser.prepareReview(token, ::unwrap))
                now += 30_001L
                assertEquals(
                    VaultRepository.AutomaticWriteResult.NOT_SAVED,
                    browser.finishReview(token, challenge, challenge.cipher, serviceConfirmed = true, valueConfirmed = true)
                )
                assertEquals(listOf(token), h.closedTokens)
                assertEquals(0, browser.activeSlotCount())
            }
        }
    }
}
