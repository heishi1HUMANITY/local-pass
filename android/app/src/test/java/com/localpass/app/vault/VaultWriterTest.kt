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

    @Test fun singleEntryEditAndEpochFailClosed() {
        val decrypted = mutableListOf<String>()
        val repository = VaultRepository(temp.newFolder(), { source, target ->
            java.nio.file.Files.move(source.toPath(), target.toPath(),
                java.nio.file.StandardCopyOption.ATOMIC_MOVE, java.nio.file.StandardCopyOption.REPLACE_EXISTING)
            Unit
        }, {}, { decrypted.add(it) })
        repository.initializeNewVault(dek, ByteArray(60))
        repository.addOrUpdateEntry("https://example.com", "alice", "first", entryId = "a", expectedGeneration = repository.currentGeneration())
        repository.addOrUpdateEntry("https://example.com", "bob", "second", entryId = "b", expectedGeneration = repository.currentGeneration())
        decrypted.clear()
        repository.updateEntryMetadataAndSecret("a", "https://example.com", "alice", allowSubdomains = true, expectedGeneration = repository.currentGeneration())
        assertEquals(listOf("a"), decrypted)
        assertEquals("first", repository.exportSnapshot().entries.first { it.entryId == "a" }.secret)
        val snapshot = repository.exportSnapshot()
        val generation = repository.currentGeneration()
        val epoch = repository.currentUnlockEpoch()!!
        assertThrows(IllegalStateException::class.java) {
            repository.updateEntryMetadataAndSecret("missing", "https://example.com", "alice", allowSubdomains = false, expectedGeneration = generation)
        }
        for (name in listOf("", "  ", "a\u0001", "a\u202e")) assertThrows(IllegalArgumentException::class.java) {
            repository.updateEntryMetadataAndSecret("a", "https://example.com", name, allowSubdomains = false, expectedGeneration = generation)
        }
        assertThrows(IllegalArgumentException::class.java) {
            repository.updateEntryMetadataAndSecret("a", "https://example.com", "alice", newSecret = "", allowSubdomains = false, expectedGeneration = generation)
        }
        assertThrows(IllegalArgumentException::class.java) {
            repository.updateEntryMetadataAndSecret("a", "https://example.com", "alice", newTotpSecret = "ABC", clearTotp = true, allowSubdomains = false, expectedGeneration = generation)
        }
        assertThrows(IllegalStateException::class.java) {
            repository.updateEntryMetadataAndSecret("a", "https://example.com", "alice", allowSubdomains = false, expectedGeneration = generation - 1)
        }
        repository.lock()
        assertThrows(IllegalStateException::class.java) {
            repository.updateEntryMetadataAndSecret("a", "https://example.com", "alice", allowSubdomains = false, expectedGeneration = generation)
        }
        repository.unlockWithDek(dek)
        assertEquals(generation, repository.currentGeneration())
        assertThrows(IllegalStateException::class.java) { repository.exportSnapshot(expectedUnlockEpoch = epoch) }
        assertThrows(IllegalStateException::class.java) { repository.importSnapshot(snapshot, expectedGeneration = generation, expectedUnlockEpoch = epoch) }
    }

    @Test fun editPreservesAndChangesCredentialsAndOriginBinding() {
        val repository = repository()
        val totp = "JBSWY3DPEHPK3PXP"
        repository.addOrUpdateEntry("https://example.com", "alice", "first", totpSecret = totp,
            entryId = "a", expectedGeneration = repository.currentGeneration())
        val binding = NativeAppBinding("com.example.app", setOf("a".repeat(64)))
        repository.setNativeAppBinding("a", binding, repository.currentGeneration())
        fun edit(origin: String = "https://example.com", secret: String? = null, token: String? = null, clear: Boolean = false) =
            repository.updateEntryMetadataAndSecret("a", origin, "alice", newSecret = secret, newTotpSecret = token,
                clearTotp = clear, allowSubdomains = false, expectedGeneration = repository.currentGeneration())
        edit()
        assertEquals(totp, repository.exportSnapshot().entries.single().totpSecret)
        edit(secret = "second", clear = true)
        assertEquals("second", repository.exportSnapshot().entries.single().secret)
        assertNull(repository.exportSnapshot().entries.single().totpSecret)
        edit(token = totp)
        assertEquals(totp, repository.exportSnapshot().entries.single().totpSecret)
        assertNull(edit(origin = "https://other.example.com").nativeAppBinding)
        repository.lock()
        repository.unlockWithDek(dek)
        assertEquals("second", repository.exportSnapshot().entries.single().secret)
    }

    @Test fun metadataEditKeepsHistoryAndPasswordEditClearsIt() {
        val repository = repository()
        repository.addOrUpdateEntry("https://example.com", "alice", "first", entryId = "a", expectedGeneration = repository.currentGeneration())
        val prompt = Any()
        val challenge = prepare(repository, VaultRepository.AutomaticWriteMode.REPLACE, "second".toByteArray(), prompt)
        assertEquals(VaultRepository.AutomaticWriteResult.DONE,
            repository.finishAutomaticWrite(challenge, prompt, challenge.cipher, { _, _ -> true }))
        repository.unlockWithDek(dek)
        fun history(): VaultRepository.RecoveryResult.History {
            val request = repository.prepareRecovery("a", VaultRepository.RecoveryAction.ListHistory,
                repository.currentGeneration(), prompt, ::unwrap)
            return repository.finishRecovery(request, prompt, request.cipher) as VaultRepository.RecoveryResult.History
        }
        assertEquals(1, history().options.size)
        repository.updateEntryMetadataAndSecret("a", "https://example.com", "alice", allowSubdomains = true,
            expectedGeneration = repository.currentGeneration())
        assertEquals(1, history().options.size)
        repository.updateEntryMetadataAndSecret("a", "https://example.com", "alice", newSecret = "third", allowSubdomains = true,
            expectedGeneration = repository.currentGeneration())
        assertTrue(history().options.isEmpty())
    }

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

    @Test fun totpMetadataEditKeepsHistoryRestoreIsReversibleAndResetClearsHistory() {
        val repository = repository()
        repository.addOrUpdateEntry(
            "https://example.com", "alice", "first",
            totpSecret = "JBSWY3DPEHPK3PXP", allowSubdomains = false,
            entryId = "a", expectedGeneration = repository.currentGeneration()
        )
        val prompt = Any()
        for (pw in listOf("second", "third")) {
            val ch = prepare(repository, VaultRepository.AutomaticWriteMode.REPLACE, pw.toByteArray(), prompt)
            assertEquals(
                VaultRepository.AutomaticWriteResult.DONE,
                repository.finishAutomaticWrite(ch, prompt, ch.cipher, { _, _ -> true })
            )
        }
        // Metadata edit (allowSubdomains + TOTP) keeping same password preserves history.
        repository.unlockWithDek(dek)
        repository.addOrUpdateEntry(
            "https://example.com", "alice", "third",
            totpSecret = "JBSWY3DPEHPK3PXQ", allowSubdomains = true,
            entryId = "a", expectedGeneration = repository.currentGeneration()
        )
        fun listHistory(): List<VaultRepository.HistoryOption> {
            val ch = repository.prepareRecovery("a", VaultRepository.RecoveryAction.ListHistory,
                repository.currentGeneration(), prompt, ::unwrap)
            return (repository.finishRecovery(ch, prompt, ch.cipher) as VaultRepository.RecoveryResult.History).options
        }
        val beforeRestore = listHistory()
        assertEquals(listOf(true, false), beforeRestore.map { it.pinned })

        // Restore pinned ("first"); previous active ("third") moves to recent so restore is reversible.
        val restorePinned = repository.prepareRecovery("a", VaultRepository.RecoveryAction.RestorePinned,
            repository.currentGeneration(), prompt, ::unwrap)
        assertEquals(VaultRepository.RecoveryResult.Done, repository.finishRecovery(restorePinned, prompt, restorePinned.cipher))
        assertFalse(repository.isUnlocked())
        repository.unlockWithDek(dek)
        assertEquals("first", repository.exportSnapshot().entries.single().secret)
        val afterFirstRestore = listHistory()
        assertEquals(3, afterFirstRestore.size)

        // Reverse by restoring the most recent displaced password ("third" at recentIndex = 1).
        val lastRecent = afterFirstRestore.last { !it.pinned }
        val restoreRecent = repository.prepareRecovery(
            "a", VaultRepository.RecoveryAction.RestoreRecent(requireNotNull(lastRecent.recentIndex)),
            repository.currentGeneration(), prompt, ::unwrap
        )
        assertEquals(VaultRepository.RecoveryResult.Done, repository.finishRecovery(restoreRecent, prompt, restoreRecent.cipher))
        repository.unlockWithDek(dek)
        assertEquals("third", repository.exportSnapshot().entries.single().secret)

        // Reset history clears both pinned and recent while keeping active password intact.
        val reset = repository.prepareRecovery("a", VaultRepository.RecoveryAction.ResetHistory,
            repository.currentGeneration(), prompt, ::unwrap)
        assertEquals(VaultRepository.RecoveryResult.Done, repository.finishRecovery(reset, prompt, reset.cipher))
        assertFalse(repository.isUnlocked())
        repository.unlockWithDek(dek)
        assertEquals("third", repository.exportSnapshot().entries.single().secret)
        assertTrue(listHistory().isEmpty())
    }

    @Test fun generatedWriterCreateReplaceMetadataAndRelock() {
        val repository = repository()
        val prompt = Any()
        val create = repository.prepareGeneratedWrite(
            operationId = "op-1", revision = 1L, source = "local-generator",
            origin = "https://example.com", username = "alice",
            mode = VaultRepository.GeneratedWriteMode.CREATE, expectedEntryId = null,
            password = "gen-password-1".toByteArray(), allowSubdomains = true,
            totpAction = VaultRepository.GeneratedTotpAction.Set("JBSWY3DPEHPK3PXQ"),
            expectedGeneration = repository.currentGeneration(),
            expiresAtElapsedMs = 60_000L, elapsedNowMs = 1_000L, promptIdentity = prompt,
            createCipher = ::unwrap
        )
        assertEquals(
            VaultRepository.GeneratedWriteResult.DONE,
            repository.finishGeneratedWrite(create, prompt, create.cipher, elapsedNowMs = 2_000L, { _, _, _ -> true })
        )
        assertFalse(repository.isUnlocked())
        repository.unlockWithDek(dek)
        val created = repository.exportSnapshot().entries.single()
        assertEquals("gen-password-1", created.secret)
        assertEquals("JBSWY3DPEHPK3PXQ", created.totpSecret)
        assertTrue(created.allowSubdomains)

        // Replace with Clear TOTP and Keep subdomains=false
        val replace = repository.prepareGeneratedWrite(
            operationId = "op-2", revision = 1L, source = "local-generator",
            origin = "https://example.com", username = "alice",
            mode = VaultRepository.GeneratedWriteMode.REPLACE, expectedEntryId = created.entryId,
            password = "gen-password-2".toByteArray(), allowSubdomains = false,
            totpAction = VaultRepository.GeneratedTotpAction.Clear,
            expectedGeneration = repository.currentGeneration(),
            expiresAtElapsedMs = 60_000L, elapsedNowMs = 1_000L, promptIdentity = prompt,
            createCipher = ::unwrap
        )
        assertEquals(
            VaultRepository.GeneratedWriteResult.DONE,
            repository.finishGeneratedWrite(replace, prompt, replace.cipher, elapsedNowMs = 2_000L, { _, _, _ -> true })
        )
        assertFalse(repository.isUnlocked())
        repository.unlockWithDek(dek)
        val updated = repository.exportSnapshot().entries.single()
        assertEquals("gen-password-2", updated.secret)
        assertNull(updated.totpSecret)
        assertFalse(updated.allowSubdomains)
    }

    @Test fun generatedWriterRejectsTwinEqualPasswordDistinctEntriesWrongCipherPromptStaleAndExpired() {
        val repository = repository()
        val g0 = repository.currentGeneration()
        repository.addOrUpdateEntry("https://example.com", "alice", "same-secret", entryId = "a", expectedGeneration = g0)
        repository.addOrUpdateEntry("https://example.com", "alice", "same-secret", entryId = "b", expectedGeneration = repository.currentGeneration())

        val prompt = Any()
        // Twin equal-password distinct entries -> TARGET_CONFLICT for both CREATE and REPLACE
        val dupReplace = repository.prepareGeneratedWrite(
            operationId = "op-dup-r", revision = 1L, source = "local-generator",
            origin = "https://example.com", username = "alice",
            mode = VaultRepository.GeneratedWriteMode.REPLACE, expectedEntryId = "a",
            password = "new-secret".toByteArray(), allowSubdomains = false,
            totpAction = VaultRepository.GeneratedTotpAction.Keep,
            expectedGeneration = repository.currentGeneration(),
            expiresAtElapsedMs = 60_000L, elapsedNowMs = 1_000L, promptIdentity = prompt,
            createCipher = ::unwrap
        )
        assertEquals(
            VaultRepository.GeneratedWriteResult.TARGET_CONFLICT,
            repository.finishGeneratedWrite(dupReplace, prompt, dupReplace.cipher, elapsedNowMs = 2_000L, { _, _, _ -> true })
        )
        val dupCreate = repository.prepareGeneratedWrite(
            operationId = "op-dup-c", revision = 1L, source = "local-generator",
            origin = "https://example.com", username = "alice",
            mode = VaultRepository.GeneratedWriteMode.CREATE, expectedEntryId = null,
            password = "new-secret".toByteArray(), allowSubdomains = false,
            totpAction = VaultRepository.GeneratedTotpAction.Keep,
            expectedGeneration = repository.currentGeneration(),
            expiresAtElapsedMs = 60_000L, elapsedNowMs = 1_000L, promptIdentity = prompt,
            createCipher = ::unwrap
        )
        assertEquals(
            VaultRepository.GeneratedWriteResult.TARGET_CONFLICT,
            repository.finishGeneratedWrite(dupCreate, prompt, dupCreate.cipher, elapsedNowMs = 2_000L, { _, _, _ -> true })
        )

        // Wrong promptIdentity, wrong cipher, expired deadline, stale version
        val c1 = repository.prepareGeneratedWrite(
            operationId = "op-w1", revision = 1L, source = "local-generator",
            origin = "https://other.com", username = "bob",
            mode = VaultRepository.GeneratedWriteMode.CREATE, expectedEntryId = null,
            password = "p1".toByteArray(), allowSubdomains = false,
            totpAction = VaultRepository.GeneratedTotpAction.Keep,
            expectedGeneration = repository.currentGeneration(),
            expiresAtElapsedMs = 10_000L, elapsedNowMs = 1_000L, promptIdentity = prompt,
            createCipher = ::unwrap
        )
        assertEquals(
            VaultRepository.GeneratedWriteResult.NOT_SAVED,
            repository.finishGeneratedWrite(c1, Any(), c1.cipher, elapsedNowMs = 2_000L, { _, _, _ -> true })
        )

        val c2 = repository.prepareGeneratedWrite(
            operationId = "op-w2", revision = 1L, source = "local-generator",
            origin = "https://other.com", username = "bob",
            mode = VaultRepository.GeneratedWriteMode.CREATE, expectedEntryId = null,
            password = "p2".toByteArray(), allowSubdomains = false,
            totpAction = VaultRepository.GeneratedTotpAction.Keep,
            expectedGeneration = repository.currentGeneration(),
            expiresAtElapsedMs = 10_000L, elapsedNowMs = 1_000L, promptIdentity = prompt,
            createCipher = ::unwrap
        )
        assertEquals(
            VaultRepository.GeneratedWriteResult.NOT_SAVED,
            repository.finishGeneratedWrite(c2, prompt, c2.cipher, elapsedNowMs = 10_000L, { _, _, _ -> true })
        )

        val c4 = repository.prepareGeneratedWrite(
            operationId = "op-w4", revision = 1L, source = "local-generator",
            origin = "https://other.com", username = "bob",
            mode = VaultRepository.GeneratedWriteMode.CREATE, expectedEntryId = null,
            password = "p4".toByteArray(), allowSubdomains = false,
            totpAction = VaultRepository.GeneratedTotpAction.Keep,
            expectedGeneration = repository.currentGeneration(),
            expiresAtElapsedMs = 60_000L, elapsedNowMs = 1_000L, promptIdentity = prompt,
            createCipher = ::unwrap
        )
        // Concurrent manual write increments generation without locking -> c4 sees STALE_VERSION
        repository.addOrUpdateEntry("https://third.com", "carol", "p-manual", entryId = "c", expectedGeneration = repository.currentGeneration())
        assertEquals(
            VaultRepository.GeneratedWriteResult.STALE_VERSION,
            repository.finishGeneratedWrite(c4, prompt, c4.cipher, elapsedNowMs = 2_000L, { _, _, _ -> true })
        )
        // Successful generated write locks vault and invalidates concurrent pending generated challenges
        val c3 = repository.prepareGeneratedWrite(
            operationId = "op-w3", revision = 1L, source = "local-generator",
            origin = "https://other.com", username = "bob",
            mode = VaultRepository.GeneratedWriteMode.CREATE, expectedEntryId = null,
            password = "p3".toByteArray(), allowSubdomains = false,
            totpAction = VaultRepository.GeneratedTotpAction.Keep,
            expectedGeneration = repository.currentGeneration(),
            expiresAtElapsedMs = 60_000L, elapsedNowMs = 1_000L, promptIdentity = prompt,
            createCipher = ::unwrap
        )
        val c5 = repository.prepareGeneratedWrite(
            operationId = "op-w5", revision = 1L, source = "local-generator",
            origin = "https://other.com", username = "bob",
            mode = VaultRepository.GeneratedWriteMode.CREATE, expectedEntryId = null,
            password = "p5".toByteArray(), allowSubdomains = false,
            totpAction = VaultRepository.GeneratedTotpAction.Keep,
            expectedGeneration = repository.currentGeneration(),
            expiresAtElapsedMs = 60_000L, elapsedNowMs = 1_000L, promptIdentity = prompt,
            createCipher = ::unwrap
        )
        assertEquals(
            VaultRepository.GeneratedWriteResult.DONE,
            repository.finishGeneratedWrite(c3, prompt, c3.cipher, elapsedNowMs = 2_000L, { _, _, _ -> true })
        )
        assertEquals(
            VaultRepository.GeneratedWriteResult.NOT_SAVED,
            repository.finishGeneratedWrite(c5, prompt, c5.cipher, elapsedNowMs = 2_000L, { _, _, _ -> true })
        )
    }

    @Test fun strictHistoryCapacityAbortsBothRemoteAndGeneratedReplacementWithoutMutatingVault() {
        val repository = repository()
        repository.addOrUpdateEntry("https://example.com", "alice", "x".repeat(4000), entryId = "a", expectedGeneration = repository.currentGeneration())
        val prompt = Any()
        // Displace "x"*4000 into pinned (fits under 4096 bytes)
        val firstReplace = prepare(repository, VaultRepository.AutomaticWriteMode.REPLACE, "y".repeat(200).toByteArray(), prompt)
        assertEquals(VaultRepository.AutomaticWriteResult.DONE,
            repository.finishAutomaticWrite(firstReplace, prompt, firstReplace.cipher, { _, _ -> true }))

        // Now pinned="x"*4000, active="y"*200. Displacing active exceeds 4096 bytes -> must abort!
        val remoteFail = prepare(repository, VaultRepository.AutomaticWriteMode.REPLACE, "new-remote".toByteArray(), prompt)
        assertEquals(VaultRepository.AutomaticWriteResult.NOT_SAVED,
            repository.finishAutomaticWrite(remoteFail, prompt, remoteFail.cipher, { _, _ -> true }))

        val genFail = repository.prepareGeneratedWrite(
            operationId = "op-cap", revision = 1L, source = "local-generator",
            origin = "https://example.com", username = "alice",
            mode = VaultRepository.GeneratedWriteMode.REPLACE, expectedEntryId = "a",
            password = "new-gen".toByteArray(), allowSubdomains = false,
            totpAction = VaultRepository.GeneratedTotpAction.Keep,
            expectedGeneration = repository.currentGeneration(),
            expiresAtElapsedMs = 60_000L, elapsedNowMs = 1_000L, promptIdentity = prompt,
            createCipher = ::unwrap
        )
        assertEquals(
            VaultRepository.GeneratedWriteResult.HISTORY_CAPACITY_EXCEEDED,
            repository.finishGeneratedWrite(genFail, prompt, genFail.cipher, elapsedNowMs = 2_000L, { _, _, _ -> true })
        )

        repository.unlockWithDek(dek)
        assertEquals("y".repeat(200), repository.exportSnapshot().entries.single().secret)
    }
}
