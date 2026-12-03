package com.localpass.app.vault

import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class VaultWriterTest {
    @get:Rule val temp = TemporaryFolder()
    private val key = SecretKeySpec(ByteArray(32) { 7 }, "AES")
    private val dek = ByteArray(32) { 9 }

    private fun repository(): VaultRepository {
        val repository = VaultRepository(temp.newFolder())
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        repository.initializeNewVault(dek, cipher.iv + cipher.doFinal(dek))
        return repository
    }
    private fun unwrap(wrap: VaultRepository.DeviceWrap): Cipher =
        Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, wrap.bytes, 0, 12))
        }
    private fun prepare(repository: VaultRepository, mode: VaultRepository.AutomaticWriteMode,
                        password: ByteArray, prompt: Any, generation: Long = repository.currentGeneration()) =
        repository.prepareAutomaticWrite("browser", "operation", "https://example.com", "alice",
            mode, password, generation, prompt, ::unwrap)

    @Test fun challengeBindsCipherSnapshotAndConsumesOnce() {
        val repository = repository()
        val prompt = Any()
        val candidate = "one".toByteArray()
        val challenge = prepare(repository, VaultRepository.AutomaticWriteMode.CREATE, candidate, prompt)
        candidate.fill(0)
        challenge.reviewValue { assertEquals("one", it.toString(Charsets.UTF_8)) }
        assertEquals(VaultRepository.AutomaticWriteResult.NOT_SAVED,
            repository.finishAutomaticWrite(challenge, Any(), challenge.cipher, { _, _ -> true }))
        assertEquals(VaultRepository.AutomaticWriteResult.NOT_SAVED,
            repository.finishAutomaticWrite(challenge, prompt, challenge.cipher, { _, _ -> true }))
        assertTrue(repository.listEntries().isEmpty())
        val next = prepare(repository, VaultRepository.AutomaticWriteMode.CREATE, "one".toByteArray(), prompt)
        assertEquals(VaultRepository.AutomaticWriteResult.DONE,
            repository.finishAutomaticWrite(next, prompt, next.cipher, { _, _ -> true }))
        assertFalse(repository.isUnlocked())
        assertEquals("one", repository.unlockWithDek(dek).single().let {
            repository.exportSnapshot().entries.single().secret
        })
    }

    @Test fun staleDraftNoOpAndDuplicateAccountsAreRejected() {
        val repository = repository()
        val start = repository.currentGeneration()
        repository.addOrUpdateEntry("https://example.com", "alice", "old", entryId = "a", expectedGeneration = start)
        assertThrows(IllegalStateException::class.java) {
            repository.addOrUpdateEntry("https://example.com", "alice", "manual", entryId = "a", expectedGeneration = start)
        }
        val prompt = Any()
        val stale = prepare(repository, VaultRepository.AutomaticWriteMode.REPLACE, "other".toByteArray(), prompt)
        val noOp = prepare(repository, VaultRepository.AutomaticWriteMode.REPLACE, "old".toByteArray(), prompt)
        assertEquals(VaultRepository.AutomaticWriteResult.DONE,
            repository.finishAutomaticWrite(noOp, prompt, noOp.cipher, { _, _ -> true }))
        assertEquals(VaultRepository.AutomaticWriteResult.NOT_SAVED,
            repository.finishAutomaticWrite(stale, prompt, stale.cipher, { _, _ -> true }))
        repository.unlockWithDek(dek)
        repository.addOrUpdateEntry("https://example.com", "alice", "duplicate", entryId = "b",
            expectedGeneration = repository.currentGeneration())
        for (mode in VaultRepository.AutomaticWriteMode.entries) {
            val candidate = prepare(repository, mode, "new".toByteArray(), prompt)
            assertEquals(VaultRepository.AutomaticWriteResult.NOT_SAVED,
                repository.finishAutomaticWrite(candidate, prompt, candidate.cipher, { _, _ -> true }))
        }
        assertEquals(setOf("old", "duplicate"), repository.exportSnapshot().entries.map { it.secret }.toSet())
    }

    @Test fun historyRestoreKeepsAnchorAndBackupContainsOnlyActiveValue() {
        val repository = repository()
        repository.addOrUpdateEntry("https://example.com", "alice", "first", entryId = "a",
            expectedGeneration = repository.currentGeneration())
        val prompt = Any()
        for (password in listOf("second", "third")) {
            val challenge = prepare(repository, VaultRepository.AutomaticWriteMode.REPLACE, password.toByteArray(), prompt)
            assertEquals(VaultRepository.AutomaticWriteResult.DONE,
                repository.finishAutomaticWrite(challenge, prompt, challenge.cipher, { _, _ -> true }))
        }
        val generation = repository.currentGeneration()
        val list = repository.prepareRecovery("a", VaultRepository.RecoveryAction.ListHistory, generation, prompt, ::unwrap)
        val options = repository.finishRecovery(list, prompt, list.cipher) as VaultRepository.RecoveryResult.History
        assertEquals(listOf(true, false), options.options.map { it.pinned })
        val restore = repository.prepareRecovery("a", VaultRepository.RecoveryAction.RestorePinned, generation, prompt, ::unwrap)
        assertEquals(VaultRepository.RecoveryResult.Done, repository.finishRecovery(restore, prompt, restore.cipher))
        repository.unlockWithDek(dek)
        assertEquals("first", repository.exportSnapshot().entries.single().secret)
        val secondList = repository.prepareRecovery("a", VaultRepository.RecoveryAction.ListHistory,
            repository.currentGeneration(), prompt, ::unwrap)
        val after = repository.finishRecovery(secondList, prompt, secondList.cipher) as VaultRepository.RecoveryResult.History
        assertEquals(3, after.options.size)
    }
    @Test fun uncertainMoveLocksVaultAndInvalidatesQuotes() {
        var fail = false
        val directory = temp.newFolder()
        val repository = VaultRepository(directory) { source, target ->
            if (fail) throw java.io.IOException("move outcome unavailable")
            java.nio.file.Files.move(source.toPath(), target.toPath(),
                java.nio.file.StandardCopyOption.ATOMIC_MOVE, java.nio.file.StandardCopyOption.REPLACE_EXISTING)
            Unit
        }
        val wrap = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
        repository.initializeNewVault(dek, wrap.iv + wrap.doFinal(dek))
        repository.addOrUpdateEntry("https://example.com", "alice", "old", entryId = "a",
            expectedGeneration = repository.currentGeneration())
        val prompt = Any()
        val pending = prepare(repository, VaultRepository.AutomaticWriteMode.REPLACE, "new".toByteArray(), prompt)
        val stale = prepare(repository, VaultRepository.AutomaticWriteMode.REPLACE, "later".toByteArray(), prompt)
        fail = true
        assertEquals(VaultRepository.AutomaticWriteResult.UNKNOWN,
            repository.finishAutomaticWrite(pending, prompt, pending.cipher, { _, _ -> true }))
        assertFalse(repository.isUnlocked())
        assertEquals(VaultRepository.AutomaticWriteResult.NOT_SAVED,
            repository.finishAutomaticWrite(stale, prompt, stale.cipher, { _, _ -> true }))
        repository.unlockWithDek(dek)
        assertEquals("old", repository.exportSnapshot().entries.single().secret)
    }

    @Test fun swappedCipherAndRevokedSourceCannotWrite() {
        val repository = repository()
        val prompt = Any()
        val first = prepare(repository, VaultRepository.AutomaticWriteMode.CREATE, "one".toByteArray(), prompt)
        val other = prepare(repository, VaultRepository.AutomaticWriteMode.CREATE, "two".toByteArray(), prompt)
        assertEquals(VaultRepository.AutomaticWriteResult.NOT_SAVED,
            repository.finishAutomaticWrite(first, prompt, other.cipher, { _, _ -> true }))
        assertEquals(VaultRepository.AutomaticWriteResult.NOT_SAVED,
            repository.finishAutomaticWrite(other, prompt, other.cipher, { _, _ -> false }))
        assertTrue(repository.listEntries().isEmpty())
    }
    @Test fun manualMetadataEditRetainsHistoryButPasswordEditClearsIt() {
        val repository = repository()
        repository.addOrUpdateEntry("https://example.com", "alice", "old", entryId = "a",
            expectedGeneration = repository.currentGeneration())
        val prompt = Any()
        val save = prepare(repository, VaultRepository.AutomaticWriteMode.REPLACE, "new".toByteArray(), prompt)
        assertEquals(VaultRepository.AutomaticWriteResult.DONE,
            repository.finishAutomaticWrite(save, prompt, save.cipher, { _, _ -> true }))
        repository.unlockWithDek(dek)
        repository.addOrUpdateEntry("https://example.com", "alice", "new", allowSubdomains = true,
            entryId = "a", expectedGeneration = repository.currentGeneration())
        fun historyCount(): Int {
            val challenge = repository.prepareRecovery("a", VaultRepository.RecoveryAction.ListHistory,
                repository.currentGeneration(), prompt, ::unwrap)
            return (repository.finishRecovery(challenge, prompt, challenge.cipher) as VaultRepository.RecoveryResult.History)
                .options.size
        }
        assertEquals(1, historyCount())
        repository.addOrUpdateEntry("https://example.com", "alice", "manual", entryId = "a",
            expectedGeneration = repository.currentGeneration())
        assertEquals(0, historyCount())
    }
    @Test fun expiryAtFinalCheckLeavesOldEnvelopeAndNoOpUnresolved() {
        val repository = repository()
        repository.addOrUpdateEntry("https://example.com", "alice", "old", entryId = "a",
            expectedGeneration = repository.currentGeneration())
        val prompt = Any()
        for (password in listOf("new", "old")) {
            var checks = 0
            val generation = repository.currentGeneration()
            val challenge = prepare(repository, VaultRepository.AutomaticWriteMode.REPLACE, password.toByteArray(), prompt)
            assertEquals(VaultRepository.AutomaticWriteResult.NOT_SAVED,
                repository.finishAutomaticWrite(challenge, prompt, challenge.cipher, { _, _ -> ++checks == 1 }))
            assertEquals(2, checks)
            assertEquals(generation, repository.currentGeneration())
            assertEquals("old", repository.exportSnapshot().entries.single().secret)
        }
    }
    @Test fun cancellationSerializesWithFinalCommit() {
        val repository = repository()
        val prompt = Any()
        val challenge = prepare(repository, VaultRepository.AutomaticWriteMode.CREATE, "new".toByteArray(), prompt)
        val entered = java.util.concurrent.CountDownLatch(1)
        val attempted = java.util.concurrent.CountDownLatch(1)
        val release = java.util.concurrent.CountDownLatch(1)
        val pool = java.util.concurrent.Executors.newFixedThreadPool(2)
        var cancelled = false
        try {
            val commit = pool.submit<VaultRepository.AutomaticWriteResult> {
                repository.finishAutomaticWrite(challenge, prompt, challenge.cipher, { _, _ ->
                    entered.countDown()
                    check(release.await(10, java.util.concurrent.TimeUnit.SECONDS))
                    !cancelled
                })
            }
            assertTrue(entered.await(10, java.util.concurrent.TimeUnit.SECONDS))
            val cancellation = pool.submit {
                attempted.countDown()
                repository.withWriterAuthority { cancelled = true }
            }
            assertTrue(attempted.await(10, java.util.concurrent.TimeUnit.SECONDS))
            release.countDown()
            assertEquals(VaultRepository.AutomaticWriteResult.DONE, commit.get(10, java.util.concurrent.TimeUnit.SECONDS))
            cancellation.get(10, java.util.concurrent.TimeUnit.SECONDS)
            assertTrue(cancelled)
        } finally {
            release.countDown()
            pool.shutdownNow()
        }
    }
    @Test fun invalidUtf8AndDirectionalAccountAreRejectedBeforeReview() {
        val repository = repository()
        val malformed = byteArrayOf(0xc3.toByte(), 0x28)
        assertThrows(Exception::class.java) {
            prepare(repository, VaultRepository.AutomaticWriteMode.CREATE, malformed, Any())
        }
        assertArrayEquals(byteArrayOf(0, 0), malformed)
        val password = "valid".toByteArray()
        assertThrows(IllegalArgumentException::class.java) {
            repository.prepareAutomaticWrite("browser", "operation", "https://example.com", "a\u202eb",
                VaultRepository.AutomaticWriteMode.CREATE, password, repository.currentGeneration(), Any(), ::unwrap)
        }
        assertArrayEquals(ByteArray(password.size), password)
    }
    @Test fun uncertainMoveCanHaveCommittedAndCannotBeRetried() {
        var failAfterMove = false
        val directory = temp.newFolder()
        val repository = VaultRepository(directory) { source, target ->
            java.nio.file.Files.move(source.toPath(), target.toPath(),
                java.nio.file.StandardCopyOption.ATOMIC_MOVE, java.nio.file.StandardCopyOption.REPLACE_EXISTING)
            if (failAfterMove) throw java.io.IOException("directory sync failed")
        }
        val wrap = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
        repository.initializeNewVault(dek, wrap.iv + wrap.doFinal(dek))
        repository.addOrUpdateEntry("https://example.com", "alice", "old", entryId = "a",
            expectedGeneration = repository.currentGeneration())
        val prompt = Any()
        val challenge = prepare(repository, VaultRepository.AutomaticWriteMode.REPLACE, "new".toByteArray(), prompt)
        failAfterMove = true
        assertEquals(VaultRepository.AutomaticWriteResult.UNKNOWN,
            repository.finishAutomaticWrite(challenge, prompt, challenge.cipher, { _, _ -> true }))
        assertEquals(VaultRepository.AutomaticWriteResult.NOT_SAVED,
            repository.finishAutomaticWrite(challenge, prompt, challenge.cipher, { _, _ -> true }))
        repository.unlockWithDek(dek)
        assertEquals("new", repository.exportSnapshot().entries.single().secret)
    }
    @Test fun vaultIndexIsNeverDecryptedBeforeBoundAuthorization() {
        var indexReads = 0
        val directory = temp.newFolder()
        val repository = VaultRepository(directory, { source, target ->
            java.nio.file.Files.move(source.toPath(), target.toPath(),
                java.nio.file.StandardCopyOption.ATOMIC_MOVE, java.nio.file.StandardCopyOption.REPLACE_EXISTING)
            Unit
        }, { indexReads++ })
        val wrap = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
        repository.initializeNewVault(dek, wrap.iv + wrap.doFinal(dek))
        val prompt = Any()
        val wrongPrompt = prepare(repository, VaultRepository.AutomaticWriteMode.CREATE, "one".toByteArray(), prompt)
        assertEquals(VaultRepository.AutomaticWriteResult.NOT_SAVED,
            repository.finishAutomaticWrite(wrongPrompt, Any(), wrongPrompt.cipher, { _, _ -> true }))
        val revoked = prepare(repository, VaultRepository.AutomaticWriteMode.CREATE, "two".toByteArray(), prompt)
        assertEquals(VaultRepository.AutomaticWriteResult.NOT_SAVED,
            repository.finishAutomaticWrite(revoked, prompt, revoked.cipher, { _, _ -> false }))
        val wrongCipher = prepare(repository, VaultRepository.AutomaticWriteMode.CREATE, "three".toByteArray(), prompt)
        val another = prepare(repository, VaultRepository.AutomaticWriteMode.CREATE, "four".toByteArray(), prompt)
        assertEquals(VaultRepository.AutomaticWriteResult.NOT_SAVED,
            repository.finishAutomaticWrite(wrongCipher, prompt, another.cipher, { _, _ -> true }))
        assertEquals(0, indexReads)
        assertEquals(VaultRepository.AutomaticWriteResult.DONE,
            repository.finishAutomaticWrite(another, prompt, another.cipher, { _, _ -> true }))
        assertEquals(1, indexReads)
    }
}
