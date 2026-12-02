package com.localpass.app.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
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
}
