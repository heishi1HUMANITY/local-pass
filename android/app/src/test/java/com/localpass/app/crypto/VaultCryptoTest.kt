package com.localpass.app.crypto

import com.localpass.app.protocol.OriginMatcher
import com.localpass.app.protocol.OriginValidationResult
import com.localpass.app.vault.VaultRepository
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.file.Files
import javax.crypto.AEADBadTagException

class VaultCryptoTest {

    @Test
    fun entryEncryptionRoundtripAndAadBinding() {
        val dek = VaultCrypto.generateDek()
        val entryId = "550e8400-e29b-41d4-a716-446655440000"
        val origin = "https://accounts.example.com"
        val secret = "s3cr3t-passw0rd".toByteArray(Charsets.UTF_8)

        val blob = VaultCrypto.encryptEntry(dek, entryId, origin, secret)
        val decrypted = VaultCrypto.decryptEntry(dek, entryId, origin, blob)
        assertArrayEquals(secret, decrypted)

        // Wrong origin AAD must fail authentication
        var wrongOriginFailed = false
        try {
            VaultCrypto.decryptEntry(dek, entryId, "https://phish.example.com", blob)
        } catch (_: AEADBadTagException) {
            wrongOriginFailed = true
        }
        assertTrue("Expected AEADBadTagException for mismatched origin AAD", wrongOriginFailed)

        // Wrong entryId must fail
        var wrongEntryFailed = false
        try {
            VaultCrypto.decryptEntry(dek, "other-id", origin, blob)
        } catch (_: AEADBadTagException) {
            wrongEntryFailed = true
        }
        assertTrue("Expected AEADBadTagException for mismatched entryId", wrongEntryFailed)

        dek.zeroize()
        assertTrue(dek.all { it == 0.toByte() })
    }

    @Test
    fun zeroKnowledgeDiskStorageContainsNoPlaintext() {
        val tempDir = Files.createTempDirectory("localpass_vault_test").toFile()
        try {
            val repo = VaultRepository(tempDir)
            val dek = VaultCrypto.generateDek()
            val fakeWrapped = ByteArray(60) { 0x42 }
            repo.initializeNewVault(dek, fakeWrapped)

            repo.addOrUpdateEntry(
                rawOrigin = "https://secretbank.example.com",
                username = "alice.wonderland",
                secret = "hunter2-super-secret",
                totpSecret = "JBSWY3DPEHPK3PXP",
                allowSubdomains = false,
                expectedGeneration = repo.currentGeneration()
            )
            repo.lock()
            assertEquals(listOf("vault.enc"), tempDir.list()?.toList())
            assertFalse(repo.isUnlocked())

            // Scan every file in tempDir for any plaintext leak
            val diskStrings = tempDir.walkTopDown()
                .filter { it.isFile }
                .map { it.readBytes().toString(Charsets.ISO_8859_1) }
                .toList()

            val sensitiveTokens = listOf(
                "secretbank",
                "example.com",
                "alice.wonderland",
                "hunter2-super-secret",
                "JBSWY3DPEHPK3PXP"
            )
            for (content in diskStrings) {
                for (token in sensitiveTokens) {
                    assertFalse(
                        "Found plaintext token '$token' in locked vault file!",
                        content.contains(token)
                    )
                }
            }

            // Single-credential release via transient DEK without keeping vault unlocked
            val reqOrigin = (OriginMatcher.canonicalize("https://secretbank.example.com")
                as OriginValidationResult.Valid).origin
            val match = repo.releaseSingleCredential(dek, reqOrigin)
            assertNotNull(match)
            assertEquals("alice.wonderland", match!!.second.username)
            assertEquals("hunter2-super-secret", match.second.secret)

            val otherOrigin = (OriginMatcher.canonicalize("https://other.example.com")
                as OriginValidationResult.Valid).origin
            assertNull(repo.releaseSingleCredential(dek, otherOrigin))
            dek.zeroize()
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun totpRfc6238Vector() {
        // RFC 6238 SHA1 test secret "12345678901234567890" -> Base32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        val base32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        // At t = 59s, step = 1 -> 8-digit 94287082, 6-digit = 287082
        assertEquals("287082", VaultRepository.generateTotpCode(base32, nowEpochSec = 59L))
    }
}
