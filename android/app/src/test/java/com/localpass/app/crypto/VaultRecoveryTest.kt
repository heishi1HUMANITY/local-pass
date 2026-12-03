package com.localpass.app.crypto

import android.security.keystore.KeyPermanentlyInvalidatedException
import com.localpass.app.vault.VaultRepository
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.security.InvalidKeyException
import java.util.concurrent.CancellationException
import javax.crypto.AEADBadTagException
import java.util.UUID

class VaultRecoveryTest {
    @get:Rule
    val temp = TemporaryFolder()

    private val entry = BackupVaultEntry(
        entryId = "recovered-entry",
        origin = "https://example.com",
        allowSubdomains = false,
        username = "recovered account",
        secret = "restored password",
        createdAt = 1,
        updatedAt = 1
    )
    private val snapshot = BackupVaultSnapshot(createdAt = 1, entries = listOf(entry))

    @Test
    fun onlyPermanentKeyLossOffersRecovery() {
        assertTrue(InvalidKeyException("Unable to initialize cipher", KeyPermanentlyInvalidatedException())
            .isUnavailableVaultKey())
        assertTrue(InvalidKeyException("Unable to initialize cipher", MissingDeviceKekException())
            .isUnavailableVaultKey())
        assertFalse(InvalidKeyException("User authentication required").isUnavailableVaultKey())
        assertFalse(CancellationException("Authentication cancelled").isUnavailableVaultKey())
        assertFalse(AEADBadTagException("Invalid ciphertext").isUnavailableVaultKey())
    }

    @Test
    fun restoreAnAuthenticatedBackupWithANewKeyAndReopenIt() {
        val dir = temp.newFolder()
        val repo = VaultRepository(dir)
        val oldDek = VaultCrypto.generateDek()
        val newDek = VaultCrypto.generateDek()
        val newKeyId = UUID.randomUUID()
        val replacement = ByteArray(60) { 2 }
        repo.initializeNewVault(oldDek, ByteArray(60) { 1 })
        repo.lock()

        val recoveryKey = BackupCrypto.generateRecoveryKey()
        val backup = BackupCrypto.exportBackup(snapshot, recoveryKey, null)
        val authenticated = BackupCrypto.restoreBackup(backup, recoveryKey, null)
        val count = repo.recoverFromSnapshot(checkNotNull(repo.readDeviceWrap()), authenticated, newDek, repo.currentGeneration()) {
            assertArrayEquals(newDek, it)
            VaultRepository.DeviceWrap(replacement, newKeyId)
        }
        assertEquals(1, count)
        assertFalse(repo.isUnlocked())

        val reopened = VaultRepository(dir)
        val wrap = checkNotNull(reopened.readDeviceWrap())
        assertEquals(newKeyId, wrap.keyId)
        assertArrayEquals(replacement, wrap.bytes)
        assertThrows(AEADBadTagException::class.java) { reopened.unlockWithDek(oldDek) }
        reopened.unlockWithDek(newDek)
        assertEquals(snapshot, reopened.exportSnapshot(nowEpochSec = 1))
        reopened.addOrUpdateEntry("https://example.org", "new account", "new password", null, false, expectedGeneration = reopened.currentGeneration())
        assertEquals(newKeyId, VaultRepository(dir).readDeviceWrap()?.keyId)
    }

    @Test
    fun failedRecoveryKeepsThePreviousVaultAndKeyReference() {
        val dir = temp.newFolder()
        val repo = VaultRepository(dir)
        val oldDek = VaultCrypto.generateDek()
        val newDek = VaultCrypto.generateDek()
        repo.initializeNewVault(oldDek, ByteArray(60) { 1 })
        repo.addOrUpdateEntry("https://example.org", "old account", "old password", null, false, expectedGeneration = repo.currentGeneration())
        repo.lock()
        val previous = checkNotNull(repo.readDeviceWrap())
        val original = File(dir, "vault.enc").readBytes()

        assertThrows(IllegalArgumentException::class.java) {
            repo.recoverFromSnapshot(previous, snapshot.copy(entries = listOf(entry, entry)), newDek, repo.currentGeneration()) {
                error("Invalid snapshot must be rejected before the key wrap")
            }
        }
        assertThrows(IllegalStateException::class.java) {
            repo.recoverFromSnapshot(previous, snapshot, newDek, repo.currentGeneration()) { error("Key authorization failed") }
        }
        assertThrows(IllegalArgumentException::class.java) {
            repo.recoverFromSnapshot(previous, snapshot, newDek, repo.currentGeneration()) {
                VaultRepository.DeviceWrap(ByteArray(1), UUID.randomUUID())
            }
        }

        assertArrayEquals(original, File(dir, "vault.enc").readBytes())
        assertTrue(repo.readDeviceWrap()?.bytes?.contentEquals(previous.bytes) == true)
        assertFalse(repo.isUnlocked())
        assertEquals("old account", repo.unlockWithDek(oldDek).single().username)
    }
}
