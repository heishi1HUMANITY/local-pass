package com.localpass.app.crypto

import com.localpass.app.vault.VaultRepository
import java.nio.file.Files
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BackupCryptoTest {

    @Test
    fun recoveryKeyFormatAndChecksumValidation() {
        val raw = ByteArray(32) { i -> (i * 7 + 3).toByte() }
        val encoded = BackupCrypto.encodeRecoveryKey(raw)

        // 56 Base32 chars grouped as 14x4 with 13 hyphens = 69 chars
        assertEquals(69, encoded.length)
        val stripped = encoded.replace("-", "")
        assertEquals(56, stripped.length)

        // Normalizes lowercase and whitespace
        val decoded = BackupCrypto.decodeRecoveryKey(encoded.lowercase().replace("-", " "))
        assertArrayEquals(raw, decoded)

        // Single-character flip must fail BLAKE2s 20-bit checksum
        val chars = encoded.toCharArray()
        chars[0] = if (chars[0] == 'A') 'B' else 'A'
        var failed = false
        try {
            BackupCrypto.decodeRecoveryKey(String(chars))
        } catch (_: IllegalArgumentException) {
            failed = true
        }
        assertTrue("Expected checksum mismatch on modified recovery key", failed)
    }

    @Test
    fun lpbkExportAndRestoreWithoutAndWithPassphrase() {
        val recoveryKey = BackupCrypto.generateRecoveryKey()
        val snapshot = BackupVaultSnapshot(
            version = 1,
            createdAt = 1796194800L,
            entries = listOf(
                BackupVaultEntry(
                    entryId = "entry-1",
                    origin = "https://github.com",
                    allowSubdomains = true,
                    username = "octocat",
                    secret = "ghp_secret_123",
                    totpSecret = "JBSWY3DPEHPK3PXP",
                    createdAt = 1796194000L,
                    updatedAt = 1796194800L
                )
            )
        )

        // Without passphrase
        val lpbkNoPass = BackupCrypto.exportBackup(snapshot, recoveryKey, passphrase = null)
        assertArrayEquals(BackupCrypto.MAGIC, lpbkNoPass.copyOfRange(0, 6))
        val restoredNoPass = BackupCrypto.restoreBackup(lpbkNoPass, recoveryKey, passphrase = null)
        assertEquals(snapshot, restoredNoPass)

        // With Argon2id passphrase
        val lpbkWithPass = BackupCrypto.exportBackup(snapshot, recoveryKey, passphrase = "correct-horse-battery")
        val restoredWithPass = BackupCrypto.restoreBackup(lpbkWithPass, recoveryKey, passphrase = "correct-horse-battery")
        assertEquals(snapshot, restoredWithPass)

        // Wrong passphrase must fail
        var wrongPassFailed = false
        try {
            BackupCrypto.restoreBackup(lpbkWithPass, recoveryKey, passphrase = "wrong-passphrase")
        } catch (_: Exception) {
            wrongPassFailed = true
        }
        assertTrue(wrongPassFailed)

        // Tampered header AAD (magic or header byte) must fail
        val tampered = lpbkNoPass.copyOf()
        tampered[12] = (tampered[12].toInt() xor 0x01).toByte()
        var tamperFailed = false
        try {
            BackupCrypto.restoreBackup(tampered, recoveryKey, passphrase = null)
        } catch (_: Exception) {
            tamperFailed = true
        }
        assertTrue(tamperFailed)
    }

    @Test
    fun passwordHistoryNeverAppearsInLpbkExportOrRestore() {
        val dir = Files.createTempDirectory("localpass-lpbk-history").toFile()
        val restoreDir = Files.createTempDirectory("localpass-lpbk-restore").toFile()
        try {
            val key = SecretKeySpec(ByteArray(32) { 5 }, "AES")
            val dek = ByteArray(32) { 11 }
            val wrapCipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
            val vault = VaultRepository(dir)
            vault.initializeNewVault(dek, wrapCipher.iv + wrapCipher.doFinal(dek))
            vault.addOrUpdateEntry(
                "https://example.com", "alice", "history-pinned-alpha",
                entryId = "entry-1", expectedGeneration = vault.currentGeneration()
            )
            fun unwrap(wrap: VaultRepository.DeviceWrap) = Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, wrap.bytes, 0, 12))
            }
            val prompt = Any()
            for (next in listOf("history-recent-beta", "active-current-gamma")) {
                val ch = vault.prepareAutomaticWrite(
                    "pc", "op-$next", "https://example.com", "alice",
                    VaultRepository.AutomaticWriteMode.REPLACE, next.toByteArray(),
                    vault.currentGeneration(), prompt, ::unwrap
                )
                assertEquals(
                    VaultRepository.AutomaticWriteResult.DONE,
                    vault.finishAutomaticWrite(ch, prompt, ch.cipher, { _, _ -> true })
                )
            }
            // Confirm history is present in the live vault before backup.
            val checkHistory = vault.prepareRecovery(
                "entry-1", VaultRepository.RecoveryAction.ListHistory,
                vault.currentGeneration(), prompt, ::unwrap
            )
            val options = vault.finishRecovery(checkHistory, prompt, checkHistory.cipher) as VaultRepository.RecoveryResult.History
            assertEquals(2, options.options.size)

            vault.unlockWithDek(dek)
            val snapshot = vault.exportSnapshot()
            assertEquals(1, snapshot.entries.size)
            assertEquals("active-current-gamma", snapshot.entries.single().secret)

            val recoveryKey = BackupCrypto.generateRecoveryKey()
            val lpbk = BackupCrypto.exportBackup(snapshot, recoveryKey, passphrase = null)
            val lpbkText = lpbk.toString(Charsets.ISO_8859_1)
            assertFalse(lpbkText.contains("history-pinned-alpha"))
            assertFalse(lpbkText.contains("history-recent-beta"))

            val restoredSnapshot = BackupCrypto.restoreBackup(lpbk, recoveryKey, passphrase = null)
            assertEquals("active-current-gamma", restoredSnapshot.entries.single().secret)
            assertFalse(restoredSnapshot.toString().contains("history-pinned-alpha"))
            assertFalse(restoredSnapshot.toString().contains("history-recent-beta"))

            // Restoring into a fresh vault must not carry any history.
            val restoredVault = VaultRepository(restoreDir)
            val wrapCipher2 = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
            restoredVault.initializeNewVault(dek, wrapCipher2.iv + wrapCipher2.doFinal(dek))
            restoredVault.importSnapshot(restoredSnapshot, merge = false, expectedGeneration = restoredVault.currentGeneration())
            val listRestored = restoredVault.prepareRecovery(
                "entry-1", VaultRepository.RecoveryAction.ListHistory,
                restoredVault.currentGeneration(), prompt, ::unwrap
            )
            val restoredHistory = restoredVault.finishRecovery(listRestored, prompt, listRestored.cipher) as VaultRepository.RecoveryResult.History
            assertTrue(restoredHistory.options.isEmpty())
        } finally {
            dir.deleteRecursively()
            restoreDir.deleteRecursively()
        }
    }
}
