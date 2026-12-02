package com.localpass.app

import com.localpass.app.vault.VaultRepository
import com.localpass.app.crypto.BackupCrypto
import com.localpass.app.crypto.BackupVaultEntry
import com.localpass.app.crypto.BackupVaultSnapshot
import com.localpass.app.crypto.NoiseCrypto
import com.localpass.app.crypto.VaultCrypto
import com.localpass.app.protocol.CborCodec
import com.localpass.app.protocol.CredentialPayload
import com.localpass.app.protocol.FillAction
import com.localpass.app.protocol.FillRequest
import com.localpass.app.protocol.FillResponse
import com.localpass.app.protocol.FillStatus
import com.localpass.app.protocol.OriginMatcher
import com.localpass.app.protocol.OriginValidationResult
import com.localpass.app.protocol.PairingRequest
import com.localpass.app.protocol.PairingResponse
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Verifies exact wire & cryptographic compatibility against `spec/test-vectors.json`.
 */
class TestVectorsTest {

    private fun loadVectors(): JSONObject {
        val candidates = listOf(
            File("../../spec/test-vectors.json"),
            File("../spec/test-vectors.json"),
            File("spec/test-vectors.json")
        )
        val file = candidates.firstOrNull { it.exists() }
            ?: error("Could not locate spec/test-vectors.json from ${File(".").absolutePath}")
        return JSONObject(file.readText(Charsets.UTF_8))
    }

    private fun hexToBytes(hex: String): ByteArray {
        require(hex.length % 2 == 0) { "Odd hex length" }
        return ByteArray(hex.length / 2) { i ->
            hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    private fun bytesToHex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it) }

    @Test
    fun sasVectorMatchesSpec() {
        val root = loadVectors().getJSONObject("sas")
        val hsHash = hexToBytes(root.getString("handshake_hash_hex"))
        val expected = root.getString("expected_sas")
        assertEquals(expected, NoiseCrypto.deriveSas(hsHash))
    }

    @Test
    fun hkdfEntryKeyVectorMatchesSpec() {
        val root = loadVectors().getJSONObject("hkdf_entry_key")
        val dek = hexToBytes(root.getString("dek_hex"))
        val entryId = root.getString("entry_id")
        val expected = root.getString("expected_entry_key_hex")
        val derived = VaultCrypto.deriveEntryKey(dek, entryId)
        assertEquals(expected, bytesToHex(derived))
    }

    @Test
    fun aesGcmEntryVectorMatchesSpec() {
        val root = loadVectors().getJSONObject("aes_gcm_entry")
        val dek = hexToBytes(root.getString("dek_hex"))
        val entryId = root.getString("entry_id")
        val origin = root.getString("canonical_origin")
        val nonce = hexToBytes(root.getString("nonce_hex"))
        val plaintext = hexToBytes(root.getString("plaintext_hex"))
        val expectedAad = root.getString("expected_aad_utf8")
        val expectedCtHex = root.getString("expected_ciphertext_hex")

        assertEquals(expectedAad, VaultCrypto.entryAad(entryId, origin).toString(Charsets.UTF_8))

        val blob = VaultCrypto.encryptEntry(dek, entryId, origin, plaintext, nonce)
        assertEquals(root.getString("nonce_hex") + expectedCtHex, bytesToHex(blob))

        val decrypted = VaultCrypto.decryptEntry(dek, entryId, origin, blob)
        assertArrayEquals(plaintext, decrypted)
    }

    @Test
    fun cborMessageVectorsMatchSpec() {
        val cbor = loadVectors().getJSONObject("cbor_messages")

        // PairingRequest
        val prVec = cbor.getJSONObject("pairing_request")
        val prExpected = hexToBytes(prVec.getString("cbor_hex"))
        val pr = PairingRequest(
            token = hexToBytes(prVec.getString("token_hex")),
            phoneId = prVec.getString("phone_id"),
            phoneName = prVec.getString("phone_name")
        )
        assertArrayEquals(prExpected, CborCodec.encodePairingRequest(pr))
        assertEquals(pr, CborCodec.decodePairingRequest(prExpected))

        CborCodec.requirePairingReady(hexToBytes(cbor.getString("pairing_ready_hex")))
        assertArrayEquals(hexToBytes(cbor.getString("pairing_confirm_true_hex")), CborCodec.encodePairingConfirmation(true))
        assertArrayEquals(hexToBytes(cbor.getString("pairing_confirm_false_hex")), CborCodec.encodePairingConfirmation(false))

        // PairingResponse (accepted)
        val presVec = cbor.getJSONObject("pairing_response_accepted")
        val presExpected = hexToBytes(presVec.getString("cbor_hex"))
        val pres = PairingResponse(accepted = presVec.getBoolean("accepted"), error = null)
        assertArrayEquals(presExpected, CborCodec.encodePairingResponse(pres))
        assertEquals(pres, CborCodec.decodePairingResponse(presExpected))

        // FillRequest
        val frVec = cbor.getJSONObject("fill_request")
        val frExpected = hexToBytes(frVec.getString("cbor_hex"))
        val fr = FillRequest(
            requestId = hexToBytes(frVec.getString("request_id_hex")),
            timestampMs = frVec.getLong("timestamp_ms"),
            timeoutMs = frVec.getLong("timeout_ms"),
            origin = frVec.getString("origin"),
            topLevelOrigin = frVec.getString("top_level_origin"),
            action = FillAction.fromWire(frVec.getString("action"))
        )
        assertArrayEquals(frExpected, CborCodec.encodeFillRequest(fr))
        assertEquals(fr, CborCodec.decodeFillRequest(frExpected))

        // FillResponse (APPROVED)
        val fresAppVec = cbor.getJSONObject("fill_response_approved")
        val fresAppExpected = hexToBytes(fresAppVec.getString("cbor_hex"))
        val fresApp = FillResponse(
            requestId = hexToBytes(fresAppVec.getString("request_id_hex")),
            status = FillStatus.fromWire(fresAppVec.getString("status")),
            credential = CredentialPayload(
                username = fresAppVec.getString("username"),
                secret = fresAppVec.getString("secret"),
                maxUseTtlMs = fresAppVec.getLong("max_use_ttl_ms")
            )
        )
        assertArrayEquals(fresAppExpected, CborCodec.encodeFillResponse(fresApp))
        assertEquals(fresApp, CborCodec.decodeFillResponse(fresAppExpected))

        // FillResponse (DENIED)
        val fresDenVec = cbor.getJSONObject("fill_response_denied")
        val fresDenExpected = hexToBytes(fresDenVec.getString("cbor_hex"))
        val fresDen = FillResponse(
            requestId = hexToBytes(fresDenVec.getString("request_id_hex")),
            status = FillStatus.fromWire(fresDenVec.getString("status")),
            credential = null,
            error = fresDenVec.getString("error")
        )
        assertArrayEquals(fresDenExpected, CborCodec.encodeFillResponse(fresDen))
        assertEquals(fresDen, CborCodec.decodeFillResponse(fresDenExpected))
    }

    @Test
    fun recoveryKeyVectorMatchesSpec() {
        val rk = loadVectors().getJSONObject("recovery_key")
        val raw = hexToBytes(rk.getString("raw_key_hex"))
        val encoded = rk.getString("encoded")
        assertEquals(encoded, BackupCrypto.encodeRecoveryKey(raw))
        assertArrayEquals(raw, BackupCrypto.decodeRecoveryKey(encoded))

        val invalid = rk.getString("invalid_checksum_example")
        var failed = false
        try {
            BackupCrypto.decodeRecoveryKey(invalid)
        } catch (_: IllegalArgumentException) {
            failed = true
        }
        assertTrue(failed)
    }

    @Test
    fun lpbkBackupVectorsMatchSpec() {
        val lpbk = loadVectors().getJSONObject("lpbk_backup")
        verifyLpbkCase(lpbk.getJSONObject("without_passphrase"))
        verifyLpbkCase(lpbk.getJSONObject("with_passphrase"))
    }

    private fun verifyLpbkCase(vec: JSONObject) {
        val recoveryKey = hexToBytes(vec.getString("recovery_key_hex"))
        val passphrase = if (vec.isNull("passphrase")) null else vec.getString("passphrase")
        val salt = hexToBytes(vec.getString("salt_hex"))
        val nonce = hexToBytes(vec.getString("nonce_hex"))
        val expectedBytes = hexToBytes(vec.getString("lpbk_hex"))

        val snapJson = vec.getJSONObject("snapshot")
        val entriesJson = snapJson.getJSONArray("entries")
        val entries = List(entriesJson.length()) { i ->
            val e = entriesJson.getJSONObject(i)
            BackupVaultEntry(
                entryId = e.getString("entry_id"),
                origin = e.getString("origin"),
                allowSubdomains = e.getBoolean("allow_subdomains"),
                username = e.getString("username"),
                secret = e.getString("secret"),
                totpSecret = if (e.isNull("totp_secret")) null else e.getString("totp_secret"),
                createdAt = e.getLong("created_at"),
                updatedAt = e.getLong("updated_at")
            )
        }
        val expectedSnapshot = BackupVaultSnapshot(
            version = snapJson.getInt("v"),
            createdAt = snapJson.getLong("created_at"),
            entries = entries
        )

        val restoredFromSpec = BackupCrypto.restoreBackup(expectedBytes, recoveryKey, passphrase)
        assertEquals(expectedSnapshot, restoredFromSpec)

        val reExported = BackupCrypto.exportBackup(
            snapshot = expectedSnapshot,
            recoveryKey = recoveryKey,
            passphrase = passphrase,
            salt = salt,
            nonce = nonce
        )
        assertArrayEquals(expectedBytes, reExported)
    }

    @Test
    fun totpVectorsMatchSpec() {
        val totp = loadVectors().getJSONObject("totp")
        val key = totp.getString("base32_secret")
        val cases = totp.getJSONArray("cases")
        for (index in 0 until cases.length()) {
            val entry = cases.getJSONObject(index)
            assertEquals(entry.getString("code"), VaultRepository.generateTotpCode(key, entry.getLong("unix_secs")))
        }
        for (invalid in listOf("", "A", "JBSWY3DPEHPK3PXP====", "JBSWY3DPEHPK3PX0")) {
            org.junit.Assert.assertThrows(IllegalArgumentException::class.java) {
                VaultRepository.generateTotpCode(invalid, 59)
            }
        }
    }

    @Test
    fun originValidationVectorsMatchSpec() {
        val cases = loadVectors().getJSONArray("origin_validation")
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val name = c.getString("name")
            val origin = c.getString("origin")
            val topLevel = c.getString("top_level_origin")
            val allowDev = c.getBoolean("allow_dev_localhost")
            val expectedValid = c.getBoolean("expected_valid")

            val result = OriginMatcher.validateRequestOrigins(origin, topLevel, allowDev)
            if (expectedValid) {
                assertTrue("Case '$name' should be valid", result is OriginValidationResult.Valid)
                val valid = (result as OriginValidationResult.Valid).origin
                assertEquals("Case '$name' canonical", c.getString("expected_canonical"), valid.canonicalString)
                assertEquals("Case '$name' idnWarning", c.getBoolean("expected_idn_warning"), valid.idnWarning)

                if (!c.isNull("entry_origin")) {
                    val entryOrigin = c.getString("entry_origin")
                    val allowSub = c.getBoolean("allow_subdomains")
                    val expectedMatch = c.getBoolean("expected_matches_entry")
                    assertEquals(
                        "Case '$name' matchesEntry",
                        expectedMatch,
                        OriginMatcher.matchesEntry(valid, entryOrigin, allowSub, allowDev)
                    )
                }
            } else {
                assertTrue("Case '$name' should be rejected", result is OriginValidationResult.Rejected)
            }
        }
    }
}
