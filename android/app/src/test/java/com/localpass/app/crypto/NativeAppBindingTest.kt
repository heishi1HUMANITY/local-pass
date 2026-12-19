package com.localpass.app.crypto

import com.localpass.app.vault.NativeAppBinding
import com.localpass.app.vault.VaultRepository
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class NativeAppBindingTest {
    @get:Rule val temp = TemporaryFolder()

    @Test fun bindingIsDeviceLocalAndRequiresExactSignerSet() {
        val dir = temp.newFolder()
        val dek = VaultCrypto.generateDek()
        val repo = VaultRepository(dir)
        repo.initializeNewVault(dek, ByteArray(60))
        val entry = repo.addOrUpdateEntry("https://example.com", "user", "secret", expectedGeneration = repo.currentGeneration())
        val binding = NativeAppBinding("example.app", setOf("a".repeat(64), "b".repeat(64)))
        repo.setNativeAppBinding(entry.entryId, binding, repo.currentGeneration())
        val snapshot = repo.exportSnapshot(1)
        // Even an unlocked GUI session cannot substitute its cached key for the supplied key.
        org.junit.Assert.assertThrows(Exception::class.java) {
            repo.findNativeAppEntries(VaultCrypto.generateDek(), binding)
        }
        repo.lock()
        assertEquals(listOf(entry.entryId), repo.findNativeAppEntries(dek, binding).map { it.entryId })
        assertTrue(repo.findNativeAppEntries(dek, binding.copy(signerSha256 = setOf("a".repeat(64)))).isEmpty())
        assertNull(repo.releaseNativeAppCredential(dek, binding.copy(packageName = "other.app"), entry.entryId))
        assertEquals("secret", repo.releaseNativeAppCredential(dek, binding, entry.entryId)?.password)
        repo.unlockWithDek(dek)
        repo.addOrUpdateEntry("https://other.example", "user", "secret", entryId = entry.entryId, expectedGeneration = repo.currentGeneration())
        assertNull(repo.listEntries().single().nativeAppBinding)
        repo.setNativeAppBinding(entry.entryId, binding, repo.currentGeneration())
        // Default merge must preserve the newer local entry and its native app binding on origin divergence.
        repo.importSnapshot(snapshot, merge = true, expectedGeneration = repo.currentGeneration())
        assertEquals("https://other.example", repo.listEntries().single().canonicalOrigin)
        assertEquals(binding, repo.listEntries().single().nativeAppBinding)
        // Explicit REPLACE_LOCAL with originRebindConfirmed updates origin and clears the old native app binding.
        val rebindDecision = mapOf(
            entry.entryId to com.localpass.app.vault.BackupMergeDecision.replaceLocal(
                confirmed = true,
                originRebindConfirmed = true
            )
        )
        repo.importSnapshot(
            snapshot,
            merge = true,
            expectedGeneration = repo.currentGeneration(),
            mergeResolutions = rebindDecision
        )
        assertEquals("https://example.com", repo.listEntries().single().canonicalOrigin)
        assertNull(repo.listEntries().single().nativeAppBinding)
    }
}
