package com.localpass.app.crypto

import com.localpass.app.vault.BackupMergeConflictKind
import com.localpass.app.vault.BackupMergeDecision
import com.localpass.app.vault.NativeAppBinding
import com.localpass.app.vault.VaultRepository
import java.nio.file.Files
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class BackupMergeTest {
    private fun unwrapCipher(key: SecretKeySpec, wrap: VaultRepository.DeviceWrap): Cipher =
        Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, wrap.bytes, 0, 12))
        }

    @Test
    fun encryptedLpbkMergePreservesNewerLocalEntryHistoryAndBindingAcrossReload() {
        val dir = Files.createTempDirectory("localpass-merge-reload").toFile()
        try {
            val key = SecretKeySpec(ByteArray(32) { 7 }, "AES")
            val dek = ByteArray(32) { 13 }
            val wrapCipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
            val repo = VaultRepository(dir)
            repo.initializeNewVault(dek, wrapCipher.iv + wrapCipher.doFinal(dek))

            val binding = NativeAppBinding("bank.example.app", setOf("a".repeat(64)))
            repo.addOrUpdateEntry(
                "https://bank.example", "alice", "pw-initial",
                entryId = "entry-bank", nowEpochSec = 80L, expectedGeneration = repo.currentGeneration()
            )
            repo.setNativeAppBinding("entry-bank", binding, repo.currentGeneration())

            // Export older encrypted LPBK backup containing only entry-bank (pw-initial) and an unrelated entry
            val oldSnapshot = repo.exportSnapshot(nowEpochSec = 100L)
            val olderPlusNew = oldSnapshot.copy(
                entries = oldSnapshot.entries + BackupVaultEntry(
                    entryId = "entry-shop",
                    origin = "https://shop.example",
                    allowSubdomains = false,
                    username = "bob",
                    secret = "shop-pw",
                    totpSecret = null,
                    createdAt = 90L,
                    updatedAt = 95L
                )
            )
            val recoveryKey = BackupCrypto.generateRecoveryKey()
            val lpbkBytes = BackupCrypto.exportBackup(olderPlusNew, recoveryKey, passphrase = null)

            // Rotate password locally so local entry is newer and carries PasswordHistory
            val prompt = Any()
            val ch = repo.prepareAutomaticWrite(
                "pc", "op-1", "https://bank.example", "alice",
                VaultRepository.AutomaticWriteMode.REPLACE, "pw-newer".toByteArray(),
                repo.currentGeneration(), prompt, { unwrapCipher(key, it) }
            )
            assertEquals(
                VaultRepository.AutomaticWriteResult.DONE,
                repo.finishAutomaticWrite(ch, prompt, ch.cipher, { _, _ -> true }, nowEpochSec = 500L)
            )
            repo.unlockWithDek(dek)
            val beforeMergeMeta = repo.listEntries().single { it.entryId == "entry-bank" }

            // Restore older LPBK and preview plan
            val restored = BackupCrypto.restoreBackup(lpbkBytes, recoveryKey, passphrase = null)
            val plan = repo.planMergeSnapshot(restored, repo.currentGeneration(), repo.currentUnlockEpoch())
            assertEquals(1, plan.addCount)
            assertEquals(0, plan.unchangedCount)
            assertEquals(1, plan.conflicts.size)
            val conflict = plan.conflicts.single()
            assertEquals(BackupMergeConflictKind.SAME_ID, conflict.kind)
            assertTrue(conflict.localHasHistory)
            assertTrue(conflict.localHasNativeAppBinding)
            assertTrue(conflict.localUpdatedAt > conflict.backupUpdatedAt)

            // Default merge (empty decisions) keeps newer local entry, history, and nativeAppBinding, adds shop entry
            repo.importSnapshot(restored, merge = true, expectedGeneration = repo.currentGeneration(), expectedUnlockEpoch = repo.currentUnlockEpoch())
            repo.lock()

            // Reopen fresh VaultRepository from disk and verify survival
            val reopened = VaultRepository(dir)
            val entries = reopened.unlockWithDek(dek)
            assertEquals(2, entries.size)
            val bankAfter = entries.single { it.entryId == "entry-bank" }
            assertEquals(beforeMergeMeta.updatedAt, bankAfter.updatedAt)
            assertEquals(binding, bankAfter.nativeAppBinding)
            val bankOrigin = (com.localpass.app.protocol.OriginMatcher.canonicalize("https://bank.example") as com.localpass.app.protocol.OriginValidationResult.Valid).origin
            val shopOrigin = (com.localpass.app.protocol.OriginMatcher.canonicalize("https://shop.example") as com.localpass.app.protocol.OriginValidationResult.Valid).origin
            assertEquals("pw-newer", reopened.releaseSingleCredential(dek, bankOrigin)?.second?.secret)
            assertEquals("shop-pw", reopened.releaseSingleCredential(dek, shopOrigin)?.second?.secret)

            // Confirm PasswordHistory survived merge and reload
            val histCh = reopened.prepareRecovery(
                "entry-bank", VaultRepository.RecoveryAction.ListHistory,
                reopened.currentGeneration(), prompt, { unwrapCipher(key, it) }
            )
            val hist = reopened.finishRecovery(histCh, prompt, histCh.cipher) as VaultRepository.RecoveryResult.History
            assertEquals(1, hist.options.size)
            assertTrue(hist.options.single().pinned)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun sameIdUsernameChangeClearsHistoryAndOriginDivergenceRequiresRebindConfirmation() {
        val dir = Files.createTempDirectory("localpass-merge-rules").toFile()
        try {
            val key = SecretKeySpec(ByteArray(32) { 3 }, "AES")
            val dek = ByteArray(32) { 9 }
            val wrapCipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
            val repo = VaultRepository(dir)
            repo.initializeNewVault(dek, wrapCipher.iv + wrapCipher.doFinal(dek))
            val binding = NativeAppBinding("svc.example.app", setOf("b".repeat(64)))
            repo.addOrUpdateEntry("https://svc.example", "alice", "pw-a1", entryId = "e1", nowEpochSec = 100L, expectedGeneration = repo.currentGeneration())
            repo.setNativeAppBinding("e1", binding, repo.currentGeneration())
            val prompt = Any()
            val ch = repo.prepareAutomaticWrite(
                "pc", "op-2", "https://svc.example", "alice",
                VaultRepository.AutomaticWriteMode.REPLACE, "pw-a2".toByteArray(),
                repo.currentGeneration(), prompt, { unwrapCipher(key, it) }
            )
            assertEquals(VaultRepository.AutomaticWriteResult.DONE, repo.finishAutomaticWrite(ch, prompt, ch.cipher, { _, _ -> true }, nowEpochSec = 200L))
            repo.unlockWithDek(dek)

            // SAME_ID username change clears PasswordHistory but preserves nativeAppBinding
            val diffUserSnap = BackupVaultSnapshot(
                version = 1,
                createdAt = 300L,
                entries = listOf(BackupVaultEntry("e1", "https://svc.example", false, "bob", "pw-b1", null, 10L, 300L))
            )
            val diffUserPlan = repo.planMergeSnapshot(diffUserSnap, repo.currentGeneration())
            assertTrue(diffUserPlan.conflicts.single().usernameChanged)
            assertThrows(IllegalArgumentException::class.java) {
                repo.importSnapshot(diffUserSnap, merge = true, expectedGeneration = repo.currentGeneration(),
                    mergeResolutions = mapOf("e1" to BackupMergeDecision.replaceLocal(confirmed = false)))
            }
            repo.importSnapshot(diffUserSnap, merge = true, expectedGeneration = repo.currentGeneration(),
                mergeResolutions = mapOf("e1" to BackupMergeDecision.replaceLocal(confirmed = true)), nowEpochSec = 310L)
            assertEquals(binding, repo.listEntries().single().nativeAppBinding)
            val h1 = repo.prepareRecovery("e1", VaultRepository.RecoveryAction.ListHistory, repo.currentGeneration(), prompt, { unwrapCipher(key, it) })
            assertTrue((repo.finishRecovery(h1, prompt, h1.cipher) as VaultRepository.RecoveryResult.History).options.isEmpty())

            repo.unlockWithDek(dek)
            // ORIGIN_DIVERGENCE requires originRebindConfirmed and clears nativeAppBinding
            val divSnap = BackupVaultSnapshot(
                version = 1,
                createdAt = 400L,
                entries = listOf(BackupVaultEntry("e1", "https://moved.example", false, "bob", "pw-moved", null, 20L, 400L))
            )
            assertThrows(IllegalArgumentException::class.java) {
                repo.importSnapshot(divSnap, merge = true, expectedGeneration = repo.currentGeneration(),
                    mergeResolutions = mapOf("e1" to BackupMergeDecision.replaceLocal(confirmed = true, originRebindConfirmed = false)))
            }
            assertThrows(IllegalArgumentException::class.java) {
                repo.importSnapshot(divSnap, merge = true, expectedGeneration = repo.currentGeneration(),
                    mergeResolutions = mapOf("e1" to BackupMergeDecision.keepBoth()))
            }
            repo.importSnapshot(divSnap, merge = true, expectedGeneration = repo.currentGeneration(),
                mergeResolutions = mapOf("e1" to BackupMergeDecision.replaceLocal(confirmed = true, originRebindConfirmed = true)))
            val moved = repo.listEntries().single()
            assertEquals("https://moved.example", moved.canonicalOrigin)
            assertNull(moved.nativeAppBinding)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun validationAndRedactionAndStaleGenerationGuards() {
        val entry = BackupVaultEntry("e1", "https://a.example", false, "alice", "SUPER_SECRET_PW", "JBSWY3DPEHPK3PXP", 1L, 2L)
        assertFalse(entry.toString().contains("SUPER_SECRET_PW"))
        assertFalse(entry.toString().contains("JBSWY3DPEHPK3PXP"))
        assertTrue(entry.toString().contains("[REDACTED]"))

        val dir = Files.createTempDirectory("localpass-merge-guards").toFile()
        try {
            val dek = VaultCrypto.generateDek()
            val repo = VaultRepository(dir)
            repo.initializeNewVault(dek, ByteArray(60))
            val gen0 = repo.currentGeneration()
            val epoch0 = repo.currentUnlockEpoch()
            repo.addOrUpdateEntry("https://app.example", "alice", "local-pw", entryId = "loc-1", expectedGeneration = gen0)

            // Stale generation / epoch rejected
            val okSnap = BackupVaultSnapshot(1, 10L, listOf(BackupVaultEntry("bak-1", "https://app.example", false, "alice", "bak-pw", null, 5L, 6L)))
            assertThrows(IllegalStateException::class.java) {
                repo.planMergeSnapshot(okSnap, expectedGeneration = gen0, expectedUnlockEpoch = epoch0)
            }

            // Bidi override username rejected
            val bidiSnap = BackupVaultSnapshot(1, 10L, listOf(BackupVaultEntry("bak-2", "https://app.example", false, "alice\u202Eevil", "pw", null, 5L, 6L)))
            assertThrows(IllegalArgumentException::class.java) {
                repo.planMergeSnapshot(bidiSnap, expectedGeneration = repo.currentGeneration(), expectedUnlockEpoch = epoch0)
            }

            // Double REPLACE_LOCAL targeting same local entry rejected
            val doubleSnap = BackupVaultSnapshot(1, 20L, listOf(
                BackupVaultEntry("bak-a", "https://app.example", false, "alice", "pw-a", null, 5L, 15L),
                BackupVaultEntry("bak-b", "https://app.example", false, "alice", "pw-b", null, 6L, 16L)
            ))
            assertThrows(IllegalArgumentException::class.java) {
                repo.importSnapshot(
                    doubleSnap, merge = true, expectedGeneration = repo.currentGeneration(), expectedUnlockEpoch = epoch0,
                    mergeResolutions = mapOf(
                        "bak-a" to BackupMergeDecision.replaceLocal(confirmed = true),
                        "bak-b" to BackupMergeDecision.replaceLocal(confirmed = true)
                    )
                )
            }

            // KEEP_BOTH succeeds
            repo.importSnapshot(
                doubleSnap, merge = true, expectedGeneration = repo.currentGeneration(), expectedUnlockEpoch = epoch0,
                mergeResolutions = mapOf(
                    "bak-a" to BackupMergeDecision.keepBoth(),
                    "bak-b" to BackupMergeDecision.keepLocal()
                )
            )
            assertEquals(2, repo.listEntries().size)
        } finally {
            dir.deleteRecursively()
        }
    }
}
