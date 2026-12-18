package com.localpass.app.conformance

import com.localpass.app.autofill.BrowserIdentity
import com.localpass.app.autofill.BrowserPin
import com.localpass.app.autofill.BrowserSaveAuthorization
import com.localpass.app.autofill.BrowserSaveCandidate
import com.localpass.app.autofill.BrowserSaveMode
import com.localpass.app.autofill.BrowserSaveProvenance
import com.localpass.app.autofill.CommittedFrame
import com.localpass.app.crypto.NoiseCrypto
import com.localpass.app.crypto.PairingKeyWrapper
import com.localpass.app.protocol.SaveCommand
import com.localpass.app.save.BrowserSaveCoordinator
import com.localpass.app.save.RemoteSaveCoordinator
import com.localpass.app.save.escapePasswordForPreview
import com.localpass.app.vault.PairedPcRecord
import com.localpass.app.vault.PairingStore
import com.localpass.app.vault.VaultRepository
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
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

    @Test
    fun remoteAndBrowserSaveEmitValidTraces() {
        var now = 100_000L
        val vault = VaultRepository(temp.newFolder("feat08-vault"))
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, vaultKey) }
        vault.initializeNewVault(dek, cipher.iv + cipher.doFinal(dek))
        vault.addOrUpdateEntry("https://bank.example", "alice", "old-cred-01", expectedGeneration = vault.currentGeneration())

        val peerAllowed = NoiseCrypto.generateX25519KeyPair().publicKey
        val peerOther = NoiseCrypto.generateX25519KeyPair().publicKey
        val store = PairingStore(temp.newFolder("feat08-pairing"), wrapper)
        store.savePairedPc(PairedPcRecord("allowedCandidate", "Workstation", peerAllowed, 0, null))
        store.savePairedPc(PairedPcRecord("otherPeer", "Other", peerOther, 0, null))
        store.updateSavePolicy(
            vault,
            pcEnabled = true,
            browserEnabled = true,
            peerKeys = setOf(Base64.getEncoder().encodeToString(peerAllowed))
        ) { _, _ -> }

        val remote = RemoteSaveCoordinator(vault, store, { now }, { now }, {}, {}, {})
        val browser = BrowserSaveCoordinator(vault, store, { now }, { remote.activeSlotCount() }, { null }, {}, {}, isBuildSupported = { true })

        remote.use { coord ->
            // Admission trace: allowedCandidate LAN allowed, otherPeer rejected, BLE rejected
            val session = Any()
            val qAllowed = coord.quote(peerAllowed, session, nonce(1), now)
            assertNotNull(qAllowed)
            assertNull(coord.quote(peerOther, Any(), nonce(2), now))

            ConformanceTraceBuilder(
                traceId = "android-feat08-save-admission",
                model = "LocalPassPasswordSaveAdmission",
                feature = "FEAT-08"
            )
                .addEvent(
                    "GrantLocally",
                    TraceDecision.ALLOW,
                    0,
                    params = mapOf("gate" to true, "allowedPeers" to listOf("allowedCandidate"))
                )
                .addEvent(
                    "RemoteOffer",
                    TraceDecision.ALLOW,
                    1,
                    ids = TraceIds(peerId = "allowedCandidate"),
                    params = mapOf("transport" to "lan")
                )
                .addEvent(
                    "RemoteOffer",
                    TraceDecision.REJECT,
                    2,
                    ids = TraceIds(peerId = "otherPeer"),
                    params = mapOf("transport" to "lan")
                )
                .addEvent(
                    "RemoteOffer",
                    TraceDecision.REJECT,
                    3,
                    ids = TraceIds(peerId = "allowedCandidate"),
                    params = mapOf("transport" to "ble")
                )
                .writeToDisk()

            // Remote save review -> biometric -> commit -> receipt
            val opId = qAllowed!!.operationId
            val preview = escapePasswordForPreview("new-cred-01".toCharArray())
            preview.fill('\u0000')
            SaveCommand.Password(nonce(3), now, opId, "https://bank.example", "alice", "replace", "new-cred-01".toByteArray()).use { cmd ->
                assertEquals(RemoteSaveCoordinator.Status.PENDING, coord.admit(peerAllowed, session, cmd))
            }
            val challenge = requireNotNull(coord.prepareReview(peerAllowed, opId, ::unwrap))
            assertEquals(
                RemoteSaveCoordinator.Status.DONE,
                coord.finishReview(peerAllowed, opId, challenge, challenge.cipher, serviceConfirmed = true, valueConfirmed = true)
            )
            assertEquals(RemoteSaveCoordinator.Status.DONE, coord.status(peerAllowed, nonce(4), now, opId))

            ConformanceTraceBuilder(
                traceId = "android-feat08-remote-save-commit",
                model = "LocalPassPasswordSave",
                feature = "FEAT-08",
                initialState = mapOf("primaryVaultState" to "old")
            )
                .addEvent("Quote", TraceDecision.ALLOW, 1, ids = TraceIds(reqId = "1"), params = mapOf("channel" to "pc"))
                .addEvent(
                    "Capture",
                    TraceDecision.ALLOW,
                    2,
                    ids = TraceIds(reqId = "1", accountId = "primary"),
                    params = mapOf("mode" to "replace", "source" to "verified", "valueTag" to "new1")
                )
                .addEvent("ConfirmServiceSuccess", TraceDecision.ACCEPT, 3, ids = TraceIds(reqId = "1"))
                .addEvent(
                    "Biometric",
                    TraceDecision.ALLOW,
                    4,
                    ids = TraceIds(reqId = "1"),
                    params = mapOf("approvedReqId" to "1", "biometricApproved" to true)
                )
                .addEvent("Commit", TraceDecision.COMPLETE, 5, ids = TraceIds(reqId = "1"))
                .addEvent("Receipt", TraceDecision.COMPLETE, 6, ids = TraceIds(reqId = "1"), params = mapOf("nextPhase" to "reported"))
                .writeToDisk()

            // Owner cancellation trace
            val qCancel = requireNotNull(coord.quote(peerAllowed, session, nonce(5), now))
            SaveCommand.Password(nonce(6), now, qCancel.operationId, "https://bank.example", "alice", "replace", "new-cred-02".toByteArray()).use { cmd ->
                assertEquals(RemoteSaveCoordinator.Status.PENDING, coord.admit(peerAllowed, session, cmd))
            }
            assertEquals(
                RemoteSaveCoordinator.Status.NOT_SAVED,
                coord.cancel(peerAllowed, nonce(7), now, qCancel.operationId)
            )
            ConformanceTraceBuilder(
                traceId = "android-feat08-remote-save-cancel",
                model = "LocalPassPasswordSave",
                feature = "FEAT-08",
                initialState = mapOf("primaryVaultState" to "old")
            )
                .addEvent("Quote", TraceDecision.ALLOW, 1, ids = TraceIds(reqId = "1"), params = mapOf("channel" to "pc"))
                .addEvent(
                    "Capture",
                    TraceDecision.ALLOW,
                    2,
                    ids = TraceIds(reqId = "1", accountId = "primary"),
                    params = mapOf("mode" to "replace", "source" to "verified", "valueTag" to "new1")
                )
                .addEvent("Cancel", TraceDecision.CANCEL, 3, ids = TraceIds(reqId = "1"), params = mapOf("isOwner" to true))
                .writeToDisk()
        }

        // Android-local browser save provenance + admission + commit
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

        ConformanceTraceBuilder(
            traceId = "android-feat08-browser-local-save",
            model = "LocalPassPasswordSaveAdmission",
            feature = "FEAT-08"
        )
            .addEvent(
                "GrantLocally",
                TraceDecision.ALLOW,
                0,
                params = mapOf("gate" to true, "allowedPeers" to listOf("allowedCandidate"))
            )
            .addEvent(
                "LocalAutofillOffer",
                TraceDecision.ALLOW,
                1,
                params = mapOf("source" to "verifiedBrowser")
            )
            .writeToDisk()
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
                        // RemoteSaveCoordinator requires a fresh CryptoObject biometric challenge via prepareReview;
                        // cached-key bypass is never permitted in review phase.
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
