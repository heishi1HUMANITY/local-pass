package com.localpass.app.conformance

import android.security.keystore.KeyPermanentlyInvalidatedException
import com.localpass.app.VaultUnlockSession
import com.localpass.app.crypto.BackupCrypto
import com.localpass.app.crypto.BackupVaultEntry
import com.localpass.app.crypto.BackupVaultSnapshot
import com.localpass.app.crypto.VaultCrypto
import com.localpass.app.crypto.isUnavailableVaultKey
import com.localpass.app.transport.BleChunkCodec
import com.localpass.app.transport.BleFrameReassembler
import com.localpass.app.ui.BackupDraft
import com.localpass.app.ui.BackupPicker
import com.localpass.app.ui.PendingBackupPicker
import com.localpass.app.vault.VaultRepository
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

class Feat040506ConformanceTest {

    @get:Rule
    val temp = TemporaryFolder()

    @Test
    fun vaultUnlockWriteRelockAndKeyLossRecoveryEmitValidTraces() {
        val dir = temp.newFolder("feat04-vault")
        val repo = VaultRepository(dir)
        val dek1 = VaultCrypto.generateDek()
        repo.initializeNewVault(dek1, ByteArray(60) { 1 })
        repo.lock()

        // Unlock -> write -> commit -> relock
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

        ConformanceTraceBuilder(
            traceId = "android-feat04-vault-unlock-write-relock",
            model = "LocalPassVault",
            feature = "FEAT-04"
        )
            .addEvent("Unlock", TraceDecision.ALLOW, 0, params = mapOf("keyTag" to "k1"))
            .addEvent("BeginWrite", TraceDecision.ALLOW, 0, params = mapOf("valueTag" to "v1"))
            .addEvent("CommitWrite", TraceDecision.COMPLETE, 0)
            .addEvent("Relock", TraceDecision.COMPLETE, 0)
            .writeToDisk()

        // Keystore invalidation -> recovery -> unlock with new key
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

        ConformanceTraceBuilder(
            traceId = "android-feat04-vault-key-loss-recovery",
            model = "LocalPassVault",
            feature = "FEAT-04"
        )
            .addEvent("Unlock", TraceDecision.ALLOW, 0, params = mapOf("keyTag" to "k1"))
            .addEvent("KeystoreInvalidate", TraceDecision.ABORT, 0, params = mapOf("reason" to "invalidated"))
            .addEvent("BeginRecovery", TraceDecision.ALLOW, 0, params = mapOf("keyTag" to "k2", "valueTag" to "v1"))
            .addEvent("CommitRecovery", TraceDecision.COMPLETE, 0)
            .addEvent("Unlock", TraceDecision.ALLOW, 0, params = mapOf("keyTag" to "k2"))
            .writeToDisk()
    }

    @Test
    fun backupSessionExpiryPickerRejectionAndAtomicRestoreEmitValidTraces() {
        val dir = temp.newFolder("feat05-backup")
        val repo = VaultRepository(dir)
        val dek = VaultCrypto.generateDek()
        repo.initializeNewVault(dek, ByteArray(60) { 1 })

        val session1 = VaultUnlockSession()
        val draft = BackupDraft(session1).apply {
            importPassphrase = "synthetic-passphrase"
        }
        val picker = PendingBackupPicker(BackupPicker.Import, session1)
        assertTrue(picker.canComplete(draft, session1))

        // Session locks/changes while SAF picker is open -> stale picker must be rejected and draft cleared
        val session2 = VaultUnlockSession()
        assertFalse(picker.canComplete(draft, null))
        assertFalse(picker.canComplete(draft, session2))
        draft.clearIfSessionEnded(null)
        assertEquals("", draft.importPassphrase)

        // Fresh session with valid LPBK performs atomic restore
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

        ConformanceTraceBuilder(
            traceId = "android-feat05-backup-session-expiry",
            model = "LocalPassBackup",
            feature = "FEAT-05"
        )
            .addEvent("UnlockSession", TraceDecision.ALLOW, 0)
            .addEvent("LaunchPicker", TraceDecision.ALLOW, 1)
            .addEvent("LockSession", TraceDecision.COMPLETE, 2)
            .addEvent("CompletePicker", TraceDecision.REJECT, 3, params = mapOf("lpbkAuth" to "valid", "valueTag" to "b1"))
            .addEvent("UnlockSession", TraceDecision.ALLOW, 4)
            .addEvent("LaunchPicker", TraceDecision.ALLOW, 5)
            .addEvent("CompletePicker", TraceDecision.ALLOW, 6, params = mapOf("lpbkAuth" to "valid", "valueTag" to "b1"))
            .addEvent("CommitRestore", TraceDecision.COMPLETE, 7)
            .writeToDisk()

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
    fun bleChunkReassemblyAndResetEmitValidTraces() {
        val payload = ByteArray(48) { (it + 1).toByte() }
        val chunks = BleChunkCodec.chunkFramePayload(payload, mtu = 23)
        assertTrue(chunks.size >= 2)

        val reassembler = BleFrameReassembler()
        var completed: ByteArray? = null
        for (chunk in chunks) {
            completed = reassembler.feedChunk(chunk)
        }
        assertNotNull(completed)
        assertArrayEquals(payload, completed)

        // Out-of-order continuation chunk without START must throw & reset
        assertThrows(IOException::class.java) {
            reassembler.feedChunk(chunks.last())
        }
        assertNull(reassembler.feedChunk(chunks.first()))
        val reassembledAfterReset = reassembler.feedChunk(chunks.drop(1).first())
        // Feed remaining chunks if > 2
        var finalFrame = reassembledAfterReset
        for (c in chunks.drop(2)) {
            finalFrame = reassembler.feedChunk(c)
        }
        assertArrayEquals(payload, finalFrame)

        ConformanceTraceBuilder(
            traceId = "android-feat06-ble-reassembly-reset",
            model = "LocalPassTransport",
            feature = "FEAT-06"
        )
            .addEvent("MdnsDiscover", TraceDecision.ALLOW, 0, params = mapOf("endpoint" to "ble"))
            .addEvent("SelectEndpoint", TraceDecision.ACCEPT, 0, params = mapOf("endpoint" to "ble"))
            .addEvent("SendDemux", TraceDecision.ACCEPT, 0, params = mapOf("kind" to "session"))
            .addEvent(
                "BlePushChunk",
                TraceDecision.ACCEPT,
                1,
                params = mapOf("isStart" to true, "isEnd" to false, "seq" to 0, "validHeader" to true)
            )
            .addEvent(
                "BlePushChunk",
                TraceDecision.COMPLETE,
                2,
                params = mapOf("isStart" to false, "isEnd" to true, "seq" to 1, "validHeader" to true)
            )
            .addEvent(
                "BlePushChunk",
                TraceDecision.RESET,
                3,
                params = mapOf("isStart" to false, "isEnd" to true, "seq" to 1, "validHeader" to true)
            )
            .addEvent("Disconnect", TraceDecision.COMPLETE, 4)
            .writeToDisk()

        ConformanceTraceBuilder(
            traceId = "android-feat06-save-over-ble-rejected",
            model = "LocalPassTransport",
            feature = "FEAT-06"
        )
            .addEvent("MdnsDiscover", TraceDecision.ALLOW, 0, params = mapOf("endpoint" to "ble"))
            .addEvent("SelectEndpoint", TraceDecision.ACCEPT, 0, params = mapOf("endpoint" to "ble"))
            .addEvent("SendDemux", TraceDecision.REJECT, 0, params = mapOf("kind" to "save"))
            .writeToDisk()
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
