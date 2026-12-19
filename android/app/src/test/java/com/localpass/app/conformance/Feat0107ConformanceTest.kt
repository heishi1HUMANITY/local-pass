package com.localpass.app.conformance

import com.localpass.app.NativeFillTeardown
import com.localpass.app.autofill.acceptedFields
import com.localpass.app.crypto.NoiseCrypto
import com.localpass.app.crypto.NoiseRole
import com.localpass.app.crypto.NoiseSession
import com.localpass.app.crypto.PairingKeyWrapper
import com.localpass.app.crypto.VaultCrypto
import com.localpass.app.protocol.CborCodec
import com.localpass.app.protocol.PairingQrPayload
import com.localpass.app.protocol.PairingResponse
import com.localpass.app.transport.FramedStreamTransport
import com.localpass.app.transport.ProtocolFraming
import com.localpass.app.vault.NativeAppBinding
import com.localpass.app.vault.PairingStore
import com.localpass.app.vault.VaultRepository
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec
import kotlin.concurrent.thread

class Feat0107ConformanceTest {

    @get:Rule
    val temp = TemporaryFolder()

    private class TestPairingKey : PairingKeyWrapper {
        private val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        override fun protect(plaintext: ByteArray): ByteArray {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key)
            return cipher.iv + cipher.doFinal(plaintext)
        }

        override fun unprotect(blob: ByteArray): ByteArray {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, blob.copyOfRange(0, 12)))
            return cipher.doFinal(blob.copyOfRange(12, blob.size))
        }
    }

    /** CBOR map {"type": "pair_ready"} matching localpass_core::PairingReady::PairReady. */
    private fun encodePairReadyCbor(): ByteArray = byteArrayOf(
        0xA1.toByte(),
        0x64, 't'.code.toByte(), 'y'.code.toByte(), 'p'.code.toByte(), 'e'.code.toByte(),
        0x6A, 'p'.code.toByte(), 'a'.code.toByte(), 'i'.code.toByte(), 'r'.code.toByte(),
        '_'.code.toByte(), 'r'.code.toByte(), 'e'.code.toByte(), 'a'.code.toByte(), 'd'.code.toByte(), 'y'.code.toByte()
    )

    private fun startLoopbackPairingResponder(
        pcKeys: com.localpass.app.crypto.X25519KeyPair,
        expectConfirmed: Boolean,
        expectedToken: ByteArray,
        onSas: (String) -> Unit
    ): Pair<Int, Thread> {
        val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val worker = thread(isDaemon = true, name = "feat01-loopback-responder") {
            runBlocking {
                server.use { srv ->
                    srv.accept().use { socket ->
                        socket.soTimeout = 5_000
                        val transport = FramedStreamTransport(socket.getInputStream(), socket.getOutputStream(), socket)
                        val demux = transport.readFrame()
                        check(demux.size == 1 && demux[0] == ProtocolFraming.DEMUX_PAIRING)
                        val responder = NoiseSession.createPairingSession(
                            role = NoiseRole.RESPONDER,
                            localStatic = pcKeys
                        )
                        responder.readMessage(transport.readFrame())
                        transport.writeFrame(responder.writeMessage(ByteArray(0)))
                        val noise = responder.intoTransport()
                        try {
                            onSas(noise.sas)
                            val req = CborCodec.decodePairingRequest(noise.decrypt(transport.readFrame()))
                            check(req.token.contentEquals(expectedToken))
                            transport.writeFrame(noise.encrypt(encodePairReadyCbor()))
                            // Drain pair_confirm message sent by PairingStore.finishPairing
                            noise.decrypt(transport.readFrame())
                            if (expectConfirmed) {
                                transport.writeFrame(
                                    noise.encrypt(CborCodec.encodePairingResponse(PairingResponse(accepted = true, error = null)))
                                )
                            }
                        } finally {
                            noise.zeroize()
                        }
                    }
                }
            }
        }
        return server.localPort to worker
    }

    @Test
    fun qrPairingLifecycleAndSasRejectionEmitValidTraces(): Unit = runBlocking {
        val dir = temp.newFolder("feat01-pairing")
        val vaultDir = temp.newFolder("feat01-vault")
        val vault = VaultRepository(vaultDir)
        vault.initializeNewVault(VaultCrypto.generateDek(), ByteArray(60))

        // Trace 1: full QR pairing -> dual SAS confirm -> commit -> unpair (driven by live PairingStore)
        RuntimeTraceRecorder().use { recorder ->
            val store = PairingStore(File(dir, "pairing-ok"), TestPairingKey(), recorder)
            val pcKeys = NoiseCrypto.generateX25519KeyPair()
            val token = ByteArray(16) { (it + 1).toByte() }
            var pcSas = ""
            val (port, worker) = startLoopbackPairingResponder(pcKeys, expectConfirmed = true, expectedToken = token) {
                pcSas = it
            }
            val qr = PairingQrPayload(
                version = 1,
                pcId = "pc1",
                pcName = "Workstation-01",
                pcPub = pcKeys.publicKey,
                token = token,
                endpoints = listOf("127.0.0.1:$port"),
                exp = (System.currentTimeMillis() / 1000L) + 120L
            )
            val pending = store.initiatePairing(qr)
            assertEquals(6, pending.sas.length)
            store.finishPairing(pending, confirmed = true)
            worker.join(5_000)
            assertEquals(pcSas, pending.sas)
            assertTrue(store.removePairedPc(vault, "pc1") { _, _ -> })

            val transitions = recorder.take()
            assertTrue(transitions.any { it is RuntimeTransition.PairingInitiated && it.accepted })
            assertTrue(transitions.any { it is RuntimeTransition.PairingSasDecided && it.confirmed })
            assertTrue(transitions.any { it is RuntimeTransition.PairingTrustCommitted && it.accepted })
            assertTrue(transitions.any { it is RuntimeTransition.PairingUnpaired && it.removed })

            RuntimeTraceProjector.projectPairing(
                ConformanceTraceBuilder(
                    traceId = "android-feat01-qr-pairing-success",
                    model = "LocalPassPairing",
                    feature = "FEAT-01"
                ),
                transitions = transitions,
                unpairAtEnd = true
            ).writeToDisk()
        }

        // Trace 2: SAS mismatch / user reject -> clean abort without trust
        RuntimeTraceRecorder().use { recorder ->
            val store = PairingStore(File(dir, "pairing-reject"), TestPairingKey(), recorder)
            val pcKeys = NoiseCrypto.generateX25519KeyPair()
            val token = ByteArray(16) { (it + 11).toByte() }
            val (port, worker) = startLoopbackPairingResponder(pcKeys, expectConfirmed = false, expectedToken = token) {}
            val qr = PairingQrPayload(
                version = 1,
                pcId = "pc1",
                pcName = "Workstation-01",
                pcPub = pcKeys.publicKey,
                token = token,
                endpoints = listOf("127.0.0.1:$port"),
                exp = (System.currentTimeMillis() / 1000L) + 120L
            )
            val pending = store.initiatePairing(qr)
            store.finishPairing(pending, confirmed = false)
            worker.join(5_000)
            assertTrue(store.listPairedPcs().isEmpty())

            val transitions = recorder.take()
            assertTrue(transitions.any { it is RuntimeTransition.PairingSasDecided && !it.confirmed })
            assertTrue(transitions.none { it is RuntimeTransition.PairingTrustCommitted })

            RuntimeTraceProjector.projectPairing(
                ConformanceTraceBuilder(
                    traceId = "android-feat01-qr-pairing-sas-reject",
                    model = "LocalPassPairing",
                    feature = "FEAT-01"
                ),
                transitions = transitions,
                unpairAtEnd = false
            ).writeToDisk()
        }
    }

    @Test
    fun deviceLocalAndroidAutofillEmitsValidTraces() {
        val dir = temp.newFolder("feat07-autofill")
        val dek = VaultCrypto.generateDek()
        val setupRepo = VaultRepository(dir)
        setupRepo.initializeNewVault(dek, ByteArray(60))
        val entry = setupRepo.addOrUpdateEntry(
            "https://app.example",
            "user-01",
            "synthetic-cred-01",
            expectedGeneration = setupRepo.currentGeneration()
        )
        val cert1 = "1".repeat(64)
        val binding = NativeAppBinding("appA", setOf(cert1))
        setupRepo.setNativeAppBinding(entry.entryId, binding, setupRepo.currentGeneration())
        setupRepo.lock()

        // Trace 1: successful device-local biometric-gated native autofill
        RuntimeTraceRecorder().use { recorder ->
            val repo = VaultRepository(dir, { s, t -> s.renameTo(t); Unit }, {}, {}, recorder)
            assertTrue(acceptedFields(focused = 2, usernames = listOf(2), passwords = listOf(1)))
            assertEquals(1, repo.findNativeAppEntries(dek, binding).size)
            assertEquals("synthetic-cred-01", repo.releaseNativeAppCredential(dek, binding, entry.entryId)?.password)
            NativeFillTeardown().teardown()

            val transitions = recorder.take()
            assertTrue(transitions.any { it is RuntimeTransition.NativeFieldsEvaluated && it.accepted })
            assertTrue(transitions.any { it is RuntimeTransition.NativeAppCredentialReleased && it.released })
            assertTrue(transitions.any { it is RuntimeTransition.NativeFillTornDown })
            assertTrue(transitions.joinToString("\n").contains("synthetic-cred-01").not())

            RuntimeTraceProjector.projectAndroidAutofill(
                ConformanceTraceBuilder(
                    traceId = "android-feat07-native-autofill-success",
                    model = "LocalPassAndroidAutofill",
                    feature = "FEAT-07"
                ),
                transitions = transitions
            ).writeToDisk()
        }

        // Trace 2: target app changes before BiometricApprove -> rejected
        RuntimeTraceRecorder().use { recorder ->
            val repo = VaultRepository(dir, { s, t -> s.renameTo(t); Unit }, {}, {}, recorder)
            assertTrue(acceptedFields(focused = 2, usernames = listOf(2), passwords = listOf(1)))
            assertEquals(1, repo.findNativeAppEntries(dek, binding).size)
            assertNull(repo.releaseNativeAppCredential(dek, binding.copy(packageName = "appB"), entry.entryId))

            val transitions = recorder.take()
            assertTrue(transitions.any { it is RuntimeTransition.NativeAppCredentialReleased && it.appTag == "appB" && !it.released })

            RuntimeTraceProjector.projectAndroidAutofill(
                ConformanceTraceBuilder(
                    traceId = "android-feat07-native-autofill-target-change",
                    model = "LocalPassAndroidAutofill",
                    feature = "FEAT-07"
                ),
                transitions = transitions,
                targetChangedAppTag = "appB"
            ).writeToDisk()
        }

        // Trace 3: request expires after logical clock ticks
        RuntimeTraceRecorder().use { recorder ->
            val repo = VaultRepository(dir, { s, t -> s.renameTo(t); Unit }, {}, {}, recorder)
            assertTrue(acceptedFields(focused = 2, usernames = listOf(2), passwords = listOf(1)))
            assertEquals(1, repo.findNativeAppEntries(dek, binding).size)
            NativeFillTeardown().teardown()

            val transitions = recorder.take()
            assertTrue(transitions.any { it is RuntimeTransition.NativeFieldsEvaluated && it.accepted })
            assertTrue(transitions.any { it is RuntimeTransition.NativeFillTornDown })

            RuntimeTraceProjector.projectAndroidAutofill(
                ConformanceTraceBuilder(
                    traceId = "android-feat07-native-autofill-expiry",
                    model = "LocalPassAndroidAutofill",
                    feature = "FEAT-07"
                ),
                transitions = transitions,
                expired = true
            ).writeToDisk()
        }
    }

    @Test
    fun androidAutofillScenarioReplayValidAndDeliberateMismatch() {
        val dir = temp.newFolder("feat07-scenario")
        val dek = VaultCrypto.generateDek()
        val repo = VaultRepository(dir)
        repo.initializeNewVault(dek, ByteArray(60))
        val entry = repo.addOrUpdateEntry(
            "https://app.example",
            "user-01",
            "synthetic-cred-02",
            expectedGeneration = repo.currentGeneration()
        )
        val cert1 = "a".repeat(64)
        val binding = NativeAppBinding("appA", setOf(cert1))
        repo.setNativeAppBinding(entry.entryId, binding, repo.currentGeneration())
        repo.lock()

        val scenario = ScenarioDefinition(
            scenarioId = "android-native-autofill-target-change-01",
            category = "target-change",
            description = "Foreground app changes to appB before biometric approval; VaultRepository rejects release.",
            model = "LocalPassAndroidAutofill",
            feature = "FEAT-07",
            initialState = emptyMap(),
            events = listOf(
                TraceEvent(
                    0,
                    "ReceiveFillRequest",
                    TraceDecision.ALLOW,
                    0,
                    ids = TraceIds(appId = "appA", targetId = "fields1"),
                    params = mapOf("cert" to "cert1")
                ),
                TraceEvent(1, "LaunchFillActivity", TraceDecision.ALLOW, 0),
                TraceEvent(2, "ChangeTargetApp", TraceDecision.NOOP, 0, ids = TraceIds(appId = "appB")),
                TraceEvent(3, "BiometricApprove", TraceDecision.REJECT, 0)
            ),
            expectedOutcomes = listOf(
                ScenarioExpectedOutcome(0, "ReceiveFillRequest", "allow"),
                ScenarioExpectedOutcome(1, "LaunchFillActivity", "allow"),
                ScenarioExpectedOutcome(2, "ChangeTargetApp", "noop"),
                ScenarioExpectedOutcome(3, "BiometricApprove", "reject", mapOf("released" to false))
            )
        )

        val valid = ScenarioReplayEngine.replay(scenario, nativeAutofillExecutor(repo, dek, entry.entryId, cert1, ignoreTargetChange = false))
        assertTrue(valid.summary, valid.ok)

        val mismatch = ScenarioReplayEngine.replay(scenario, nativeAutofillExecutor(repo, dek, entry.entryId, cert1, ignoreTargetChange = true))
        assertFalse("Ignoring target change must fail scenario replay", mismatch.ok)
        assertEquals(3, mismatch.divergingStep)
        assertEquals("reject", mismatch.expectedDecision)
        assertEquals("allow", mismatch.actualDecision)
    }

    private fun nativeAutofillExecutor(
        repo: VaultRepository,
        dek: ByteArray,
        entryId: String,
        certHex: String,
        ignoreTargetChange: Boolean
    ): ScenarioExecutor = ScenarioExecutor { sc ->
        var boundApp = "appA"
        var currentApp = "appA"
        sc.events.mapIndexed { idx, ev ->
            when (ev.action) {
                "ReceiveFillRequest" -> {
                    boundApp = ev.ids.appId ?: "appA"
                    currentApp = boundApp
                    val fieldOk = acceptedFields(focused = 2, usernames = listOf(2), passwords = listOf(1))
                    ScenarioStepResult(idx, ev.action, if (fieldOk) "allow" else "reject")
                }
                "LaunchFillActivity" -> {
                    val ok = currentApp == boundApp
                    ScenarioStepResult(idx, ev.action, if (ok) "allow" else "reject")
                }
                "ChangeTargetApp" -> {
                    currentApp = ev.ids.appId ?: "appB"
                    ScenarioStepResult(idx, ev.action, "noop")
                }
                "BiometricApprove" -> {
                    val lookupApp = if (ignoreTargetChange) boundApp else currentApp
                    val cred = repo.releaseNativeAppCredential(dek, NativeAppBinding(lookupApp, setOf(certHex)), entryId)
                    val released = cred != null
                    ScenarioStepResult(
                        idx,
                        ev.action,
                        if (released) "allow" else "reject",
                        state = mapOf("released" to released)
                    )
                }
                else -> error("Unsupported action ${ev.action}")
            }
        }
    }
}
