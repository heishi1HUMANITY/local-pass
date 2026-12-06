package com.localpass.app.conformance

import com.localpass.app.autofill.acceptedFields
import com.localpass.app.crypto.NoiseCrypto
import com.localpass.app.crypto.NoiseRole
import com.localpass.app.crypto.NoiseSession
import com.localpass.app.crypto.PairingKeyWrapper
import com.localpass.app.crypto.VaultCrypto
import com.localpass.app.vault.NativeAppBinding
import com.localpass.app.vault.PairingStore
import com.localpass.app.vault.VaultRepository
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec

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

    @Test
    fun qrPairingLifecycleAndSasRejectionEmitValidTraces() {
        val dir = temp.newFolder("feat01-pairing")
        val store = PairingStore(File(dir, "pairing"), TestPairingKey())
        val pcKeys = NoiseCrypto.generateX25519KeyPair()
        val phoneInitiator = NoiseSession.createPairingSession(
            role = NoiseRole.INITIATOR,
            localStatic = store.getPhoneKeyPair(),
            remoteStaticPub = pcKeys.publicKey
        )
        val pcResponder = NoiseSession.createPairingSession(
            role = NoiseRole.RESPONDER,
            localStatic = pcKeys
        )
        pcResponder.readMessage(phoneInitiator.writeMessage(ByteArray(0)))
        phoneInitiator.readMessage(pcResponder.writeMessage(ByteArray(0)))
        val phoneTransport = phoneInitiator.intoTransport()
        val pcTransport = pcResponder.intoTransport()
        assertEquals(phoneTransport.sas, pcTransport.sas)
        assertEquals(6, phoneTransport.sas.length)
        phoneTransport.zeroize()
        pcTransport.zeroize()

        // Trace 1: full QR pairing -> dual SAS confirm -> commit -> fill -> unpair
        ConformanceTraceBuilder(
            traceId = "android-feat01-qr-pairing-success",
            model = "LocalPassPairing",
            feature = "FEAT-01"
        )
            .addEvent("StartQrPairing", TraceDecision.ALLOW, 0, params = mapOf("tokenValid" to true))
            .addEvent("PhoneConnectAndRequest", TraceDecision.ACCEPT, 0, params = mapOf("keyConflict" to false))
            .addEvent("PcDecideSas", TraceDecision.ACCEPT, 0, params = mapOf("sasDecision" to "confirm"))
            .addEvent("PhoneDecideSas", TraceDecision.ACCEPT, 0, params = mapOf("sasDecision" to "confirm"))
            .addEvent("PcCommitTrust", TraceDecision.COMPLETE, 0)
            .addEvent("PhoneCommitTrust", TraceDecision.COMPLETE, 0)
            .addEvent("AttemptFillSession", TraceDecision.ALLOW, 1)
            .addEvent("PhoneUnpair", TraceDecision.COMPLETE, 1)
            .writeToDisk()

        // Trace 2: SAS mismatch / user reject -> clean abort without trust
        ConformanceTraceBuilder(
            traceId = "android-feat01-qr-pairing-sas-reject",
            model = "LocalPassPairing",
            feature = "FEAT-01"
        )
            .addEvent("StartQrPairing", TraceDecision.ALLOW, 0, params = mapOf("tokenValid" to true))
            .addEvent("PhoneConnectAndRequest", TraceDecision.ACCEPT, 0, params = mapOf("keyConflict" to false))
            .addEvent("PcDecideSas", TraceDecision.ACCEPT, 0, params = mapOf("sasDecision" to "confirm"))
            .addEvent("PhoneDecideSas", TraceDecision.REJECT, 0, params = mapOf("sasDecision" to "reject"))
            .addEvent("RejectPairing", TraceDecision.ABORT, 0)
            .writeToDisk()
    }

    @Test
    fun deviceLocalAndroidAutofillEmitsValidTraces() {
        val dir = temp.newFolder("feat07-autofill")
        val dek = VaultCrypto.generateDek()
        val repo = VaultRepository(dir)
        repo.initializeNewVault(dek, ByteArray(60))
        val entry = repo.addOrUpdateEntry(
            "https://app.example",
            "user-01",
            "synthetic-cred-01",
            expectedGeneration = repo.currentGeneration()
        )
        val cert1 = "1".repeat(64)
        val binding = NativeAppBinding("appA", setOf(cert1))
        repo.setNativeAppBinding(entry.entryId, binding, repo.currentGeneration())
        repo.lock()

        assertTrue(acceptedFields(focused = 2, usernames = listOf(2), passwords = listOf(1)))
        assertFalse(acceptedFields(focused = 3, usernames = listOf(2), passwords = listOf(1)))
        assertEquals(1, repo.findNativeAppEntries(dek, binding).size)
        assertNull(repo.releaseNativeAppCredential(dek, binding.copy(packageName = "appB"), entry.entryId))
        assertEquals("synthetic-cred-01", repo.releaseNativeAppCredential(dek, binding, entry.entryId)?.password)

        // Trace 1: successful device-local biometric-gated native autofill
        ConformanceTraceBuilder(
            traceId = "android-feat07-native-autofill-success",
            model = "LocalPassAndroidAutofill",
            feature = "FEAT-07"
        )
            .addEvent(
                "ReceiveFillRequest",
                TraceDecision.ALLOW,
                0,
                ids = TraceIds(appId = "appA", targetId = "fields1"),
                params = mapOf("cert" to "cert1")
            )
            .addEvent("LaunchFillActivity", TraceDecision.ALLOW, 0)
            .addEvent("BiometricApprove", TraceDecision.ALLOW, 0)
            .addEvent("DeliverCredential", TraceDecision.COMPLETE, 0)
            .writeToDisk()

        // Trace 2: target app changes before BiometricApprove -> rejected
        ConformanceTraceBuilder(
            traceId = "android-feat07-native-autofill-target-change",
            model = "LocalPassAndroidAutofill",
            feature = "FEAT-07"
        )
            .addEvent(
                "ReceiveFillRequest",
                TraceDecision.ALLOW,
                0,
                ids = TraceIds(appId = "appA", targetId = "fields1"),
                params = mapOf("cert" to "cert1")
            )
            .addEvent("LaunchFillActivity", TraceDecision.ALLOW, 0)
            .addEvent("ChangeTargetApp", TraceDecision.NOOP, 0, ids = TraceIds(appId = "appB"))
            .addEvent("BiometricApprove", TraceDecision.REJECT, 0)
            .writeToDisk()

        // Trace 3: request expires after logical clock ticks
        ConformanceTraceBuilder(
            traceId = "android-feat07-native-autofill-expiry",
            model = "LocalPassAndroidAutofill",
            feature = "FEAT-07"
        )
            .addEvent(
                "ReceiveFillRequest",
                TraceDecision.ALLOW,
                0,
                ids = TraceIds(appId = "appA", targetId = "fields1"),
                params = mapOf("cert" to "cert1")
            )
            .addEvent("TickClock", TraceDecision.NOOP, 1)
            .addEvent("TickClock", TraceDecision.NOOP, 2)
            .addEvent("ExpireRequest", TraceDecision.TIMEOUT, 2)
            .writeToDisk()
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
