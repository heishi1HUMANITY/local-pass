package com.localpass.app.conformance

import android.security.keystore.KeyPermanentlyInvalidatedException
import com.localpass.app.FillSessionCoordinator
import com.localpass.app.VaultUnlockSession
import com.localpass.app.crypto.BackupCrypto
import com.localpass.app.crypto.BackupVaultEntry
import com.localpass.app.crypto.BackupVaultSnapshot
import com.localpass.app.crypto.PairingKeyWrapper
import com.localpass.app.crypto.VaultCrypto
import com.localpass.app.crypto.isUnavailableVaultKey
import com.localpass.app.save.RemoteSaveCoordinator
import com.localpass.app.security.SensitiveSurfaceCoordinator
import com.localpass.app.transport.BleChunkCodec
import com.localpass.app.transport.BleFrameReassembler
import com.localpass.app.transport.BleGattTransport
import com.localpass.app.transport.ListenerSnapshot
import com.localpass.app.transport.ProtocolFraming
import com.localpass.app.transport.ReliableFrameTransport
import com.localpass.app.transport.SessionTransport
import com.localpass.app.transport.TransportManager
import com.localpass.app.ui.BackupDraft
import com.localpass.app.ui.BackupPicker
import com.localpass.app.ui.PendingBackupPicker
import com.localpass.app.vault.PairingStore
import com.localpass.app.vault.VaultRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.IOException
import java.security.InvalidKeyException
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec

class Feat040506ConformanceTest {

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

    private class ClosingFrameTransport(
        private val onBeforeClose: () -> Unit = {}
    ) : ReliableFrameTransport {
        var closed = false
        override suspend fun readFrame(): ByteArray {
            onBeforeClose()
            throw IOException("EOF")
        }
        override suspend fun writeFrame(payload: ByteArray) = Unit
        override fun close() { closed = true }
    }

    private fun newTransportManager(
        recorder: RuntimeTraceRecorder
    ): Pair<TransportManager, CoroutineScope> {
        val vault = VaultRepository(temp.newFolder("t-vault-${System.nanoTime()}"), { s, t -> s.renameTo(t); Unit }, {}, {}, recorder)
        vault.initializeNewVault(VaultCrypto.generateDek(), ByteArray(60) { 1 })
        val pairings = PairingStore(temp.newFolder("t-pair-${System.nanoTime()}"), TestPairingKey(), recorder)
        val save = RemoteSaveCoordinator(vault, pairings, { 0L }, { 0L }, {}, {}, {}, transitionObserver = recorder)
        val fills = FillSessionCoordinator(
            pairings,
            SensitiveSurfaceCoordinator(),
            mainDispatcher = Dispatchers.Unconfined,
            transitionObserver = recorder
        )
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        val manager = TransportManager(
            pairingStore = pairings,
            vaultRepository = vault,
            saveCoordinator = save,
            fillSessions = fills,
            scope = scope,
            listenerState = { ListenerSnapshot(visible = false, backgroundListening = false, experimentalBle = true, allowDevLocalhost = false) },
            advertiserFactory = { null },
            bleFactory = { throw UnsupportedOperationException("BLE hardware unused in JVM unit test") },
            transitionObserver = recorder
        )
        return manager to scope
    }

    @Test
    fun vaultUnlockWriteRelockAndKeyLossRecoveryEmitValidTraces() {
        val dir = temp.newFolder("feat04-vault")
        val dek1 = VaultCrypto.generateDek()
        val setupRepo = VaultRepository(dir)
        setupRepo.initializeNewVault(dek1, ByteArray(60) { 1 })
        setupRepo.lock()

        // Trace 1: live unlock -> write -> commit -> relock
        RuntimeTraceRecorder().use { recorder ->
            val repo = VaultRepository(dir, { s, t -> s.renameTo(t); Unit }, {}, {}, recorder)
            repo.unlockWithDek(dek1)
            assertTrue(repo.isUnlocked())
            repo.addOrUpdateEntry(
                "https://bank.example",
                "user-01",
                "synthetic-val-01",
                expectedGeneration = repo.currentGeneration()
            )
            repo.lock()
            assertFalse(repo.isUnlocked())

            val transitions = recorder.take()
            assertTrue(transitions.any { it is RuntimeTransition.VaultUnlocked })
            assertTrue(transitions.any { it is RuntimeTransition.VaultWriteStarted })
            assertTrue(transitions.any { it is RuntimeTransition.VaultWriteCommitted })
            assertTrue(transitions.any { it is RuntimeTransition.VaultLocked && it.wasUnlocked })
            assertTrue(transitions.joinToString("\n").contains("synthetic-val-01").not())

            RuntimeTraceProjector.projectVault(
                ConformanceTraceBuilder(
                    traceId = "android-feat04-vault-unlock-write-relock",
                    model = "LocalPassVault",
                    feature = "FEAT-04"
                ),
                transitions = transitions
            ).writeToDisk()
        }

        // Trace 2: live unlock -> Keystore invalidation -> recovery -> unlock with new key
        RuntimeTraceRecorder().use { recorder ->
            val repo = VaultRepository(dir, { s, t -> s.renameTo(t); Unit }, {}, {}, recorder)
            repo.unlockWithDek(dek1)
            assertTrue(
                InvalidKeyException("Unable to initialize cipher", KeyPermanentlyInvalidatedException())
                    .isUnavailableVaultKey()
            )
            val snapshot = BackupVaultSnapshot(
                createdAt = 1,
                entries = listOf(
                    BackupVaultEntry(
                        entryId = "recovered-01",
                        origin = "https://bank.example",
                        allowSubdomains = false,
                        username = "user-01",
                        secret = "synthetic-val-02",
                        createdAt = 1,
                        updatedAt = 1
                    )
                )
            )
            val recoveryKey = BackupCrypto.generateRecoveryKey()
            val lpbk = BackupCrypto.exportBackup(snapshot, recoveryKey, passphrase = null)
            val restored = BackupCrypto.restoreBackup(lpbk, recoveryKey, passphrase = null)
            val dek2 = VaultCrypto.generateDek()
            val keyId2 = UUID.randomUUID()
            val restoredCount = repo.recoverFromSnapshot(
                checkNotNull(repo.readDeviceWrap()),
                restored,
                dek2,
                repo.currentGeneration()
            ) {
                VaultRepository.DeviceWrap(ByteArray(60) { 2 }, keyId2)
            }
            assertEquals(1, restoredCount)
            assertFalse(repo.isUnlocked())
            repo.unlockWithDek(dek2)
            assertTrue(repo.isUnlocked())

            val transitions = recorder.take()
            assertTrue(transitions.any { it is RuntimeTransition.VaultKeyUnavailable && it.invalidated })
            assertTrue(transitions.any { it is RuntimeTransition.VaultRecoveryStarted })
            assertTrue(transitions.any { it is RuntimeTransition.VaultRecoveryCommitted })

            RuntimeTraceProjector.projectVault(
                ConformanceTraceBuilder(
                    traceId = "android-feat04-vault-key-loss-recovery",
                    model = "LocalPassVault",
                    feature = "FEAT-04"
                ),
                transitions = transitions
            ).writeToDisk()
        }
    }

    @Test
    fun backupSessionExpiryPickerRejectionAndAtomicRestoreEmitValidTraces() {
        val dir = temp.newFolder("feat05-backup")
        val dek = VaultCrypto.generateDek()
        val setupRepo = VaultRepository(dir)
        setupRepo.initializeNewVault(dek, ByteArray(60) { 1 })
        setupRepo.lock()

        RuntimeTraceRecorder().use { recorder ->
            val repo = VaultRepository(dir, { s, t -> s.renameTo(t); Unit }, {}, {}, recorder)
            // Session 1: unlock -> launch picker -> lock -> reject stale picker
            repo.unlockWithDek(dek)
            val session1 = VaultUnlockSession()
            val draft1 = BackupDraft(session1).apply { importPassphrase = "synthetic-passphrase" }
            val picker1 = PendingBackupPicker(BackupPicker.Import, session1)
            draft1.clearIfSessionEnded(null)
            assertEquals("", draft1.importPassphrase)
            assertFalse(picker1.canComplete(draft1, null))

            // Session 2: unlock -> launch picker -> allow -> atomic restore
            repo.unlockWithDek(dek)
            val session2 = VaultUnlockSession()
            val draft2 = BackupDraft(session2)
            val picker2 = PendingBackupPicker(BackupPicker.Import, session2)
            assertTrue(picker2.canComplete(draft2, session2))

            val snapshot = BackupVaultSnapshot(
                createdAt = 1,
                entries = listOf(
                    BackupVaultEntry(
                        entryId = "entry-01",
                        origin = "https://bank.example",
                        allowSubdomains = false,
                        username = "user-01",
                        secret = "synthetic-cred-01",
                        createdAt = 1,
                        updatedAt = 1
                    )
                )
            )
            val recoveryKey = BackupCrypto.generateRecoveryKey()
            val lpbk = BackupCrypto.exportBackup(snapshot, recoveryKey, passphrase = null)
            val restored = BackupCrypto.restoreBackup(lpbk, recoveryKey, passphrase = null)
            repo.importSnapshot(restored, merge = false, expectedGeneration = repo.currentGeneration())
            assertEquals(1, repo.listEntries().size)

            val transitions = recorder.take()
            assertTrue(transitions.any { it is RuntimeTransition.BackupSessionLocked })
            assertTrue(transitions.any { it is RuntimeTransition.BackupPickerEvaluated && !it.allowed })
            assertTrue(transitions.any { it is RuntimeTransition.BackupPickerEvaluated && it.allowed })
            assertTrue(transitions.any { it is RuntimeTransition.BackupRestoreCommitted })
            assertTrue(transitions.joinToString("\n").contains("synthetic-passphrase").not())

            RuntimeTraceProjector.projectBackup(
                ConformanceTraceBuilder(
                    traceId = "android-feat05-backup-session-expiry",
                    model = "LocalPassBackup",
                    feature = "FEAT-05"
                ),
                transitions = transitions
            ).writeToDisk()
        }

        // Scenario replay for expired unlock-session picker rejection (valid + deliberate mismatch)
        val scenario = ScenarioDefinition(
            scenarioId = "android-backup-stale-picker-01",
            category = "refusal",
            description = "SAF picker launched in session 1 is rejected after session relocks.",
            model = "LocalPassBackup",
            feature = "FEAT-05",
            initialState = emptyMap(),
            events = listOf(
                TraceEvent(0, "UnlockSession", TraceDecision.ALLOW, 0),
                TraceEvent(1, "LaunchPicker", TraceDecision.ALLOW, 1),
                TraceEvent(2, "LockSession", TraceDecision.COMPLETE, 2),
                TraceEvent(3, "CompletePicker", TraceDecision.REJECT, 3)
            ),
            expectedOutcomes = listOf(
                ScenarioExpectedOutcome(0, "UnlockSession", "allow"),
                ScenarioExpectedOutcome(1, "LaunchPicker", "allow"),
                ScenarioExpectedOutcome(2, "LockSession", "complete"),
                ScenarioExpectedOutcome(3, "CompletePicker", "reject", mapOf("outcome" to "rejected_stale_session"))
            )
        )

        val valid = ScenarioReplayEngine.replay(scenario, backupExecutor(allowStalePicker = false))
        assertTrue(valid.summary, valid.ok)

        val mismatch = ScenarioReplayEngine.replay(scenario, backupExecutor(allowStalePicker = true))
        assertFalse(mismatch.ok)
        assertEquals(3, mismatch.divergingStep)
    }

    @Test
    fun bleChunkReassemblyAndResetEmitValidTraces(): Unit = runBlocking {
        // Trace 1: BLE session demux -> chunk -> complete -> out-of-order reset -> disconnect
        RuntimeTraceRecorder().use { recorder ->
            val (manager, scope) = newTransportManager(recorder)
            try {
                val payload = ByteArray(30) { (it + 1).toByte() }
                val chunks = BleChunkCodec.chunkFramePayload(payload, mtu = 23)
                assertEquals("Expected 2 BLE chunks within MaxSeq=2", 2, chunks.size)

                val frame = ClosingFrameTransport {
                    val reassembler = BleFrameReassembler(transitionObserver = recorder)
                    var completed: ByteArray? = null
                    for (chunk in chunks) {
                        completed = reassembler.feedChunk(chunk)
                    }
                    assertNotNull(completed)
                    assertArrayEquals(payload, completed)

                    assertThrows(IOException::class.java) {
                        reassembler.feedChunk(chunks.last())
                    }
                }
                manager.handleIncomingSession(SessionTransport.BLE, ProtocolFraming.DEMUX_FILL, frame)
                assertTrue(frame.closed)

                val transitions = recorder.take()
                assertTrue(transitions.any { it is RuntimeTransition.TransportDemuxEvaluated && it.transport == "ble" && it.accepted })
                assertTrue(transitions.any { it is RuntimeTransition.BleChunkProcessed && it.outcome == "completed" })
                assertTrue(transitions.any { it is RuntimeTransition.BleChunkProcessed && it.outcome == "reset" })
                assertTrue(transitions.any { it is RuntimeTransition.TransportDisconnected && it.transport == "ble" })

                RuntimeTraceProjector.projectTransport(
                    ConformanceTraceBuilder(
                        traceId = "android-feat06-ble-reassembly-reset",
                        model = "LocalPassTransport",
                        feature = "FEAT-06"
                    ),
                    transitions = transitions
                ).writeToDisk()
            } finally {
                scope.cancel()
            }
        }

        // Trace 2: save-over-BLE rejected by live TransportManager
        RuntimeTraceRecorder().use { recorder ->
            val (manager, scope) = newTransportManager(recorder)
            try {
                val frame = ClosingFrameTransport()
                manager.handleIncomingSession(SessionTransport.BLE, ProtocolFraming.DEMUX_SAVE, frame)
                assertTrue(frame.closed)

                val transitions = recorder.take()
                assertTrue(transitions.any { it is RuntimeTransition.TransportDemuxEvaluated && it.transport == "ble" && it.kind == "save" && !it.accepted })

                RuntimeTraceProjector.projectTransport(
                    ConformanceTraceBuilder(
                        traceId = "android-feat06-save-over-ble-rejected",
                        model = "LocalPassTransport",
                        feature = "FEAT-06"
                    ),
                    transitions = transitions
                ).writeToDisk()
            } finally {
                scope.cancel()
            }
        }
    }

    @Test
    fun saveOverBleAllowedMutationRejectedByRealTlc() = runBlocking {
        val mutatedTrace = RuntimeTraceRecorder { ev ->
            if (ev is RuntimeTransition.TransportDemuxEvaluated && ev.transport == "ble" && ev.kind == "save") {
                ev.copy(accepted = true)
            } else {
                ev
            }
        }.use { recorder ->
            val (manager, scope) = newTransportManager(recorder)
            try {
                manager.handleIncomingSession(SessionTransport.BLE, ProtocolFraming.DEMUX_SAVE, ClosingFrameTransport())
                RuntimeTraceProjector.projectTransport(
                    ConformanceTraceBuilder.ephemeral(
                        traceId = "android-neg-ble-save",
                        model = "LocalPassTransport",
                        feature = "FEAT-06"
                    ),
                    recorder.take()
                ).buildJson()
            } finally {
                scope.cancel()
            }
        }
        val outcome = ConformanceTraceChecker.check(mutatedTrace)
        assertFalse("Mutated save-over-BLE allow must be rejected by TLC: ${outcome.summary}", outcome.ok)
        assertEquals("tlc", outcome.phase)
    }

    private fun backupExecutor(allowStalePicker: Boolean): ScenarioExecutor = ScenarioExecutor { sc ->
        var currentSession: VaultUnlockSession? = null
        var draft: BackupDraft? = null
        var picker: PendingBackupPicker? = null
        sc.events.mapIndexed { idx, ev ->
            when (ev.action) {
                "UnlockSession" -> {
                    val s = VaultUnlockSession()
                    currentSession = s
                    draft = BackupDraft(s)
                    ScenarioStepResult(idx, ev.action, "allow")
                }
                "LaunchPicker" -> {
                    val s = checkNotNull(currentSession)
                    picker = PendingBackupPicker(BackupPicker.Import, s)
                    ScenarioStepResult(idx, ev.action, "allow")
                }
                "LockSession" -> {
                    currentSession = null
                    draft?.clearIfSessionEnded(null)
                    ScenarioStepResult(idx, ev.action, "complete")
                }
                "CompletePicker" -> {
                    val p = picker
                    val d = draft
                    val allowed = if (allowStalePicker) {
                        p != null && d != null
                    } else {
                        p != null && d != null && p.canComplete(d, currentSession)
                    }
                    ScenarioStepResult(
                        idx,
                        ev.action,
                        if (allowed) "allow" else "reject",
                        state = mapOf("outcome" to if (allowed) "restored" else "rejected_stale_session")
                    )
                }
                else -> error("Unsupported action ${ev.action}")
            }
        }
    }
}
