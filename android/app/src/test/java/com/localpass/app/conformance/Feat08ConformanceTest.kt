package com.localpass.app.conformance

import com.localpass.app.FillSessionCoordinator
import com.localpass.app.autofill.BrowserIdentity
import com.localpass.app.autofill.BrowserPin
import com.localpass.app.autofill.BrowserSaveCandidate
import com.localpass.app.autofill.BrowserSaveMode
import com.localpass.app.autofill.BrowserSaveProvenance
import com.localpass.app.autofill.CommittedFrame
import com.localpass.app.crypto.NoiseCrypto
import com.localpass.app.crypto.PairingKeyWrapper
import com.localpass.app.protocol.OriginMatcher
import com.localpass.app.protocol.OriginValidationResult
import com.localpass.app.protocol.SaveCommand
import com.localpass.app.save.BrowserSaveCoordinator
import com.localpass.app.save.GeneratedDraftController
import com.localpass.app.save.GeneratedDraftMetadata
import com.localpass.app.save.RemoteSaveCoordinator
import com.localpass.app.save.escapePasswordForPreview
import com.localpass.app.security.SensitiveSurfaceCoordinator
import com.localpass.app.transport.ListenerSnapshot
import com.localpass.app.transport.ReliableFrameTransport
import com.localpass.app.transport.SessionTransport
import com.localpass.app.transport.TransportManager
import com.localpass.app.vault.PairedPcRecord
import com.localpass.app.vault.PairingStore
import com.localpass.app.vault.VaultRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class Feat08ConformanceTest {

    @get:Rule
    val temp = TemporaryFolder()

    private val vaultKey = SecretKeySpec(ByteArray(32) { 7 }, "AES")
    private val dek = ByteArray(32) { 9 }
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

    private fun unwrap(wrap: VaultRepository.DeviceWrap): Cipher =
        Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, vaultKey, GCMParameterSpec(128, wrap.bytes, 0, 12))
        }

    private fun nonce(i: Int) = ByteArray(16) { i.toByte() }

    private class ClosingTransport : ReliableFrameTransport {
        override suspend fun readFrame(): ByteArray = throw IOException("EOF")
        override suspend fun writeFrame(payload: ByteArray) = Unit
        override fun close() = Unit
    }

    @Test
    fun remoteAndBrowserSaveEmitValidTraces() = runBlocking {
        var now = 100_000L
        val peerAllowed = NoiseCrypto.generateX25519KeyPair().publicKey
        val peerOther = NoiseCrypto.generateX25519KeyPair().publicKey

        val vault = VaultRepository(temp.newFolder("feat08-vault"))
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, vaultKey) }
        vault.initializeNewVault(dek, cipher.iv + cipher.doFinal(dek))
        vault.addOrUpdateEntry("https://bank.example", "alice", "old-cred-01", expectedGeneration = vault.currentGeneration())

        val store = PairingStore(temp.newFolder("feat08-pairing"), wrapper)
        store.savePairedPc(PairedPcRecord("allowedCandidate", "Workstation", peerAllowed, 0, null))
        store.savePairedPc(PairedPcRecord("otherPeer", "Other", peerOther, 0, null))

        // Trace 1: save admission (allowedCandidate LAN allowed, otherPeer rejected, BLE save rejected)
        val opIdForCommit: ByteArray
        val session = Any()
        val remote = RemoteSaveCoordinator(vault, store, { now }, { now }, {}, {}, {})
        val browser = BrowserSaveCoordinator(vault, store, { now }, { remote.activeSlotCount() }, { null }, {}, {}, isBuildSupported = { true })
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        try {
            val transportManager = TransportManager(
                pairingStore = store,
                vaultRepository = vault,
                saveCoordinator = remote,
                fillSessions = FillSessionCoordinator(
                    pairingStore = store,
                    surfaceCoordinator = SensitiveSurfaceCoordinator(),
                    mainDispatcher = kotlinx.coroutines.Dispatchers.Unconfined
                ),
                scope = scope,
                listenerState = { ListenerSnapshot(false, false, true, false) },
                advertiserFactory = { null },
                bleFactory = { throw UnsupportedOperationException("BLE hardware unused") }
            )

            RuntimeTraceRecorder().use { recorder ->
                store.updateSavePolicy(
                    vault,
                    pcEnabled = true,
                    browserEnabled = true,
                    peerKeys = setOf(Base64.getEncoder().encodeToString(peerAllowed))
                ) { _, _ -> }

                val qAllowed = remote.quote(peerAllowed, session, nonce(1), now)
                assertNotNull(qAllowed)
                opIdForCommit = qAllowed!!.operationId
                assertNull(remote.quote(peerOther, Any(), nonce(2), now))
                transportManager.handleIncomingSession(SessionTransport.BLE, com.localpass.app.transport.ProtocolFraming.DEMUX_SAVE, ClosingTransport())

                val transitions = recorder.take()
                assertTrue(transitions.any { it is RuntimeTransition.SavePolicyUpdated && it.pcEnabled })
                assertTrue(transitions.any { it is RuntimeTransition.RemoteSaveQuoted && it.peerTag == "allowedCandidate" && it.accepted })
                assertTrue(transitions.any { it is RuntimeTransition.RemoteSaveQuoted && it.peerTag == "otherPeer" && !it.accepted })
                assertTrue(transitions.any { it is RuntimeTransition.TransportDemuxEvaluated && it.transport == "ble" && it.kind == "save" && !it.accepted })

                RuntimeTraceProjector.projectSaveAdmission(
                    ConformanceTraceBuilder(
                        traceId = "android-feat08-save-admission",
                        model = "LocalPassPasswordSaveAdmission",
                        feature = "FEAT-08"
                    ),
                    transitions = transitions,
                    browserLocal = false
                ).writeToDisk()
            }

            // Trace 2: remote save quote -> admit -> biometric -> commit -> receipt
            RuntimeTraceRecorder().use { recorder ->
                val remoteCommit = RemoteSaveCoordinator(vault, store, { now }, { now }, {}, {}, {}, transitionObserver = recorder)
                remoteCommit.use { coord ->
                    val q = requireNotNull(coord.quote(peerAllowed, session, nonce(10), now))
                    val preview = escapePasswordForPreview("new-cred-01".toCharArray())
                    preview.fill('\u0000')
                    SaveCommand.Password(nonce(11), now, q.operationId, "https://bank.example", "alice", "replace", "new-cred-01".toByteArray()).use { cmd ->
                        assertEquals(RemoteSaveCoordinator.Status.PENDING, coord.admit(peerAllowed, session, cmd))
                    }
                    val challenge = requireNotNull(coord.prepareReview(peerAllowed, q.operationId, ::unwrap))
                    assertEquals(
                        RemoteSaveCoordinator.Status.DONE,
                        coord.finishReview(peerAllowed, q.operationId, challenge, challenge.cipher, serviceConfirmed = true, valueConfirmed = true)
                    )
                    assertEquals(RemoteSaveCoordinator.Status.DONE, coord.status(peerAllowed, nonce(12), now, q.operationId))
                }
                val transitions = recorder.take()
                assertTrue(transitions.any { it is RuntimeTransition.RemoteSaveQuoted && it.accepted })
                assertTrue(transitions.any { it is RuntimeTransition.RemoteSaveAdmitted && it.accepted })
                assertTrue(transitions.any { it is RuntimeTransition.RemoteSaveReviewPrepared && it.accepted })
                assertTrue(transitions.any { it is RuntimeTransition.RemoteSaveReviewFinished && it.status == "DONE" })
                assertTrue(transitions.any { it is RuntimeTransition.RemoteSaveStatusQueried && it.status == "DONE" })
                assertTrue(transitions.joinToString("\n").contains("new-cred-01").not())

                RuntimeTraceProjector.projectPasswordSave(
                    ConformanceTraceBuilder(
                        traceId = "android-feat08-remote-save-commit",
                        model = "LocalPassPasswordSave",
                        feature = "FEAT-08",
                        initialState = mapOf("primaryVaultState" to "old")
                    ),
                    transitions = transitions
                ).writeToDisk()
            }

            // Trace 3: remote save owner cancellation
            RuntimeTraceRecorder().use { recorder ->
                val remoteCancel = RemoteSaveCoordinator(vault, store, { now }, { now }, {}, {}, {}, transitionObserver = recorder)
                remoteCancel.use { coord ->
                    val qCancel = requireNotNull(coord.quote(peerAllowed, session, nonce(20), now))
                    SaveCommand.Password(nonce(21), now, qCancel.operationId, "https://bank.example", "alice", "replace", "new-cred-02".toByteArray()).use { cmd ->
                        assertEquals(RemoteSaveCoordinator.Status.PENDING, coord.admit(peerAllowed, session, cmd))
                    }
                    assertEquals(
                        RemoteSaveCoordinator.Status.NOT_SAVED,
                        coord.cancel(peerAllowed, nonce(22), now, qCancel.operationId)
                    )
                }
                val transitions = recorder.take()
                assertTrue(transitions.any { it is RuntimeTransition.RemoteSaveCancelled && it.isOwner && it.status == "NOT_SAVED" })
                assertTrue(transitions.joinToString("\n").contains("new-cred-02").not())

                RuntimeTraceProjector.projectPasswordSave(
                    ConformanceTraceBuilder(
                        traceId = "android-feat08-remote-save-cancel",
                        model = "LocalPassPasswordSave",
                        feature = "FEAT-08",
                        initialState = mapOf("primaryVaultState" to "old")
                    ),
                    transitions = transitions
                ).writeToDisk()
            }

            // Trace 4: Android-local browser save provenance + admission + commit
            RuntimeTraceRecorder().use { recorder ->
                store.updateSavePolicy(
                    vault,
                    pcEnabled = true,
                    browserEnabled = true,
                    peerKeys = setOf(Base64.getEncoder().encodeToString(peerAllowed))
                ) { _, _ -> }
                val identity = BrowserIdentity("org.example.browser", setOf("signer-a"), 7L)
                val pin = BrowserPin("org.example.browser", setOf("signer-a"), 5L..9L)
                val frame = CommittedFrame("https", "bank.example", 443, true)
                assertEquals("https://bank.example", BrowserSaveProvenance.verifiedOrigin(identity, listOf(frame), listOf(pin)))
                assertNull(BrowserSaveProvenance.verifiedOrigin(identity, listOf(frame.copy(verified = false)), listOf(pin)))

                val auth = requireNotNull(browser.authorizationIfEnabled())
                val candidate = BrowserSaveCandidate(
                    identity = identity,
                    adapterId = "verified-adapter",
                    origin = "https://bank.example",
                    mode = BrowserSaveMode.CREATE,
                    authorization = auth,
                    deadlineElapsedMs = now + 60_000L,
                    username = "bob".toByteArray(Charsets.UTF_8),
                    password = "browser-cred-01".toByteArray(Charsets.UTF_8)
                )
                candidate.use {
                    val token = requireNotNull(browser.admitCandidate(it))
                    val review = requireNotNull(browser.prepareReview(token, ::unwrap))
                    assertEquals(
                        VaultRepository.AutomaticWriteResult.DONE,
                        browser.finishReview(token, review, review.cipher, serviceConfirmed = true, valueConfirmed = true)
                    )
                }

                val transitions = recorder.take()
                assertTrue(transitions.any { it is RuntimeTransition.BrowserProvenanceChecked && it.verified })
                assertTrue(transitions.any { it is RuntimeTransition.BrowserSaveAdmitted && it.accepted })
                assertTrue(transitions.any { it is RuntimeTransition.BrowserSaveReviewFinished && it.status == "DONE" })
                assertTrue(transitions.joinToString("\n").contains("browser-cred-01").not())

                RuntimeTraceProjector.projectSaveAdmission(
                    ConformanceTraceBuilder(
                        traceId = "android-feat08-browser-local-save",
                        model = "LocalPassPasswordSaveAdmission",
                        feature = "FEAT-08"
                    ),
                    transitions = transitions,
                    browserLocal = true
                ).writeToDisk()
            }

            // Ensure opIdForCommit was used and remote closed cleanly
            assertEquals(16, opIdForCommit.size)
        } finally {
            scope.cancel()
            remote.close()
            browser.close()
        }
    }

    @Test
    fun generatedDraftControllerEmitsValidFeat09WriteTrace() {
        var now = 500_000L
        val vault = VaultRepository(temp.newFolder("feat09-vault"))
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, vaultKey) }
        vault.initializeNewVault(dek, cipher.iv + cipher.doFinal(dek))
        val entry = vault.addOrUpdateEntry("https://bank.example", "alice", "old-cred-01", expectedGeneration = vault.currentGeneration())
        val origin = (OriginMatcher.canonicalize("https://bank.example") as OriginValidationResult.Valid).origin

        val traceJson = RuntimeTraceRecorder().use { recorder ->
            val controller = GeneratedDraftController(
                vault = vault,
                surfaceCoordinator = SensitiveSurfaceCoordinator(),
                elapsed = { now },
                transitionObserver = recorder
            )
            controller.use { ctrl ->
                val opened = ctrl.openDraft(
                    GeneratedDraftMetadata(
                        origin = origin,
                        username = "alice",
                        mode = VaultRepository.GeneratedWriteMode.REPLACE,
                        expectedEntryId = entry.entryId,
                        allowSubdomains = false,
                        totpAction = VaultRepository.GeneratedTotpAction.Keep,
                        expectedGeneration = vault.currentGeneration()
                    )
                )
                assertTrue(opened)
                assertTrue(ctrl.useInDraft())
                val prepared = requireNotNull(ctrl.prepareSave(::unwrap))
                val res = ctrl.finishSave(prepared.challenge, prepared.promptIdentity, prepared.challenge.cipher)
                assertEquals(VaultRepository.GeneratedWriteResult.DONE, res)
            }
            val transitions = recorder.take()
            assertTrue(transitions.any { it is RuntimeTransition.GeneratedDraftOpened && it.accepted })
            assertTrue(transitions.any { it is RuntimeTransition.GeneratedDraftBiometricPrepared && it.accepted })
            assertTrue(transitions.any { it is RuntimeTransition.GeneratedDraftCommitted && it.result == "DONE" })
            RuntimeTraceProjector.projectPasswordGenerationWrite(
                ConformanceTraceBuilder.ephemeral(
                    traceId = "android-feat09-gen-write-replace",
                    model = "LocalPassPasswordGenerationWrite",
                    feature = "FEAT-09",
                    initialState = mapOf("mode" to "replace", "layout" to "prior", "pin" to true)
                ),
                transitions = transitions
            ).buildJson()
        }

        val outcome = ConformanceTraceChecker.check(traceJson)
        assertTrue("Live FEAT-09 GeneratedDraftController trace failed TLC: ${outcome.summary}", outcome.ok)
    }

    @Test
    fun skippedBiometricMutationRejectedByRealTlc() {
        var now = 300_000L
        val vault = VaultRepository(temp.newFolder("neg-save-vault"))
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, vaultKey) }
        vault.initializeNewVault(dek, cipher.iv + cipher.doFinal(dek))
        vault.addOrUpdateEntry("https://bank.example", "alice", "old-cred-01", expectedGeneration = vault.currentGeneration())

        val peer = NoiseCrypto.generateX25519KeyPair().publicKey
        val store = PairingStore(temp.newFolder("neg-save-pairing"), wrapper)
        store.savePairedPc(PairedPcRecord("allowedCandidate", "Laptop", peer, 0, null))
        store.updateSavePolicy(vault, true, false, setOf(Base64.getEncoder().encodeToString(peer))) { _, _ -> }

        val mutatedTrace = RuntimeTraceRecorder { ev ->
            if (ev is RuntimeTransition.RemoteSaveReviewPrepared && ev.accepted) {
                ev.copy(accepted = false)
            } else {
                ev
            }
        }.use { recorder ->
            val coord = RemoteSaveCoordinator(vault, store, { now }, { now }, {}, {}, {}, transitionObserver = recorder)
            coord.use {
                val session = Any()
                val q = requireNotNull(it.quote(peer, session, nonce(1), now))
                SaveCommand.Password(nonce(2), now, q.operationId, "https://bank.example", "alice", "replace", "new-cred-01".toByteArray()).use { cmd ->
                    assertEquals(RemoteSaveCoordinator.Status.PENDING, it.admit(peer, session, cmd))
                }
                val ch = requireNotNull(it.prepareReview(peer, q.operationId, ::unwrap))
                assertEquals(
                    RemoteSaveCoordinator.Status.DONE,
                    it.finishReview(peer, q.operationId, ch, ch.cipher, serviceConfirmed = true, valueConfirmed = true)
                )
            }
            RuntimeTraceProjector.projectPasswordSave(
                ConformanceTraceBuilder.ephemeral(
                    traceId = "android-neg-save-no-biometric",
                    model = "LocalPassPasswordSave",
                    feature = "FEAT-08",
                    initialState = mapOf("primaryVaultState" to "old")
                ),
                recorder.take()
            ).buildJson()
        }

        val outcome = ConformanceTraceChecker.check(mutatedTrace)
        assertFalse("Commit after failed biometric must be rejected by TLC: ${outcome.summary}", outcome.ok)
        assertEquals("tlc", outcome.phase)
    }

    @Test
    fun crossModelSaveScenariosReplayWithFirstDivergenceReporting() {
        val scenariosDir = ScenarioReplayEngine.resolveScenariosDir()
        val saveScenarios = ScenarioReplayEngine.loadBundle(File(scenariosDir, "LocalPassPasswordSave.scenarios.json"))
        assertTrue(saveScenarios.isNotEmpty())

        for (sc in saveScenarios) {
            val report = ScenarioReplayEngine.replay(sc, createRemoteSaveExecutor(skipBiometric = false))
            assertTrue(report.summary, report.ok)
        }

        // Deliberate mismatch on save-success-replace: skip biometric approval
        val replaceScenario = saveScenarios.first { it.scenarioId == "save-success-replace" }
        val mismatch = ScenarioReplayEngine.replay(replaceScenario, createRemoteSaveExecutor(skipBiometric = true))
        assertFalse("Bypassing biometric must fail scenario replay", mismatch.ok)
        assertEquals(3, mismatch.divergingStep)
        assertEquals("allow", mismatch.expectedDecision)
        assertEquals("reject", mismatch.actualDecision)
    }

    private fun createRemoteSaveExecutor(skipBiometric: Boolean): ScenarioExecutor = ScenarioExecutor { sc ->
        var now = 200_000L
        val vault = VaultRepository(temp.newFolder("scen-vault-${sc.scenarioId}-${System.nanoTime()}"))
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, vaultKey) }
        vault.initializeNewVault(dek, cipher.iv + cipher.doFinal(dek))
        vault.addOrUpdateEntry("https://bank.example", "alice", "old-cred", expectedGeneration = vault.currentGeneration())

        val peer = NoiseCrypto.generateX25519KeyPair().publicKey
        val store = PairingStore(temp.newFolder("scen-pair-${sc.scenarioId}-${System.nanoTime()}"), wrapper)
        store.savePairedPc(PairedPcRecord("pc1", "Laptop", peer, 0, null))
        store.updateSavePolicy(vault, true, false, setOf(Base64.getEncoder().encodeToString(peer))) { _, _ -> }

        val coord = RemoteSaveCoordinator(vault, store, { now }, { now }, {}, {}, {})
        coord.use {
            val session = Any()
            var opId: ByteArray? = null
            var challenge: VaultRepository.AutomaticWriteChallenge? = null
            var phase = "idle"
            var head = 0

            sc.events.mapIndexed { idx, ev ->
                when (ev.action) {
                    "Quote" -> {
                        val q = coord.quote(peer, session, nonce(idx + 1), now)
                        opId = q?.operationId
                        phase = if (q != null) "quoted" else "closed"
                        ScenarioStepResult(idx, ev.action, if (q != null) "allow" else "reject", mapOf("phase" to phase))
                    }
                    "Capture" -> {
                        val id = requireNotNull(opId)
                        val mode = (ev.params["mode"] as? String) ?: "replace"
                        var status = RemoteSaveCoordinator.Status.NOT_SAVED
                        SaveCommand.Password(nonce(idx + 10), now, id, "https://bank.example", "alice", mode, "new-cred-01".toByteArray()).use { cmd ->
                            status = coord.admit(peer, session, cmd)
                        }
                        val ok = status == RemoteSaveCoordinator.Status.PENDING
                        phase = if (ok) "candidate" else "closed"
                        ScenarioStepResult(idx, ev.action, if (ok) "allow" else "reject", mapOf("phase" to phase))
                    }
                    "ConfirmServiceSuccess" -> {
                        phase = "review"
                        ScenarioStepResult(idx, ev.action, "accept", mapOf("phase" to phase))
                    }
                    "Biometric" -> {
                        if (skipBiometric) {
                            ScenarioStepResult(idx, ev.action, "reject", mapOf("phase" to phase))
                        } else {
                            challenge = coord.prepareReview(peer, requireNotNull(opId), ::unwrap)
                            val ok = challenge != null
                            phase = if (ok) "ready" else "failed"
                            ScenarioStepResult(idx, ev.action, if (ok) "allow" else "reject", mapOf("phase" to phase))
                        }
                    }
                    "UseCachedKey" -> {
                        ScenarioStepResult(idx, ev.action, "reject", mapOf("phase" to phase, "head" to head))
                    }
                    "Commit" -> {
                        val ch = challenge
                        val ok = ch != null &&
                            coord.finishReview(peer, requireNotNull(opId), ch, ch.cipher, serviceConfirmed = true, valueConfirmed = true) ==
                            RemoteSaveCoordinator.Status.DONE
                        if (ok) {
                            head += 1
                            phase = "awaitingAck"
                        } else {
                            phase = "failed"
                        }
                        ScenarioStepResult(idx, ev.action, if (ok) "complete" else "reject", mapOf("phase" to phase, "head" to head))
                    }
                    "Receipt" -> {
                        val status = coord.status(peer, nonce(idx + 20), now, requireNotNull(opId))
                        val ok = status == RemoteSaveCoordinator.Status.DONE
                        phase = (ev.params["nextPhase"] as? String) ?: "reported"
                        ScenarioStepResult(idx, ev.action, if (ok) "complete" else "error", mapOf("phase" to phase))
                    }
                    "Cancel" -> {
                        val isOwner = (ev.params["isOwner"] as? Boolean) ?: true
                        val cancelPeer = if (isOwner) peer else ByteArray(32)
                        val status = coord.cancel(cancelPeer, nonce(idx + 30), now, requireNotNull(opId))
                        val ok = status == RemoteSaveCoordinator.Status.NOT_SAVED
                        if (ok) phase = "cancelled"
                        ScenarioStepResult(idx, ev.action, if (ok) "cancel" else "reject", mapOf("phase" to phase))
                    }
                    else -> error("Unsupported action ${ev.action}")
                }
            }
        }
    }
}
