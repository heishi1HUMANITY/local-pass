package com.localpass.app.vault

import com.localpass.app.crypto.NoiseCrypto
import com.localpass.app.crypto.PairingKeyWrapper
import java.io.File
import java.nio.file.Files
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test

class PairingStoreTest {
    @Test
    fun migratesLegacyIdentityToAuthenticatedStorage() {
        val directory = Files.createTempDirectory("localpass-pairing-test").toFile()
        try {
            val wrapper = TestKey()
            val phone = NoiseCrypto.generateX25519KeyPair()
            val pc = NoiseCrypto.generateX25519KeyPair()
            val legacy = File(directory, "pairing_store.json")
            val b64 = Base64.getEncoder()
            legacy.writeText(JSONObject().apply {
                put("phone_id", "phone-id")
                put("phone_name", "Registered Phone")
                put("phone_priv", b64.encodeToString(phone.privateKey))
                put("pcs", JSONArray().put(JSONObject().apply {
                    put("pc_id", "pc-id")
                    put("pc_name", "Registered Laptop")
                    put("pc_pub", b64.encodeToString(pc.publicKey))
                    put("paired_at", 12345)
                }))
            }.toString())

            val initial = PairingStore(directory, wrapper)
            assertArrayEquals(phone.privateKey, initial.getPhoneKeyPair().privateKey)
            assertFalse(legacy.exists())
            val path = File(directory, "pairing_store.enc")
            val encrypted = path.readBytes()
            val diskText = encrypted.toString(Charsets.ISO_8859_1)
            for (text in listOf("phone_priv", "Registered Phone", "Registered Laptop", b64.encodeToString(phone.privateKey))) {
                assertFalse(diskText.contains(text))
            }
            val reopened = PairingStore(directory, wrapper)
            assertEquals("phone-id", reopened.phoneId)
            assertEquals("Registered Laptop", reopened.listPairedPcs().single().pcName)
            assertArrayEquals(pc.publicKey, reopened.listPairedPcs().single().pcPub)
            encrypted[encrypted.lastIndex] = (encrypted.last().toInt() xor 1).toByte()
            path.writeBytes(encrypted)
            assertThrows(javax.crypto.AEADBadTagException::class.java) { PairingStore(directory, wrapper) }
        } finally {
            directory.deleteRecursively()
        }
    }

    private class TestKey : PairingKeyWrapper {
        private val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()

        override fun protect(plaintext: ByteArray): ByteArray {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key)
            return cipher.iv + cipher.doFinal(plaintext)
        }

        override fun unprotect(ciphertext: ByteArray): ByteArray {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, ciphertext, 0, 12))
            return cipher.doFinal(ciphertext, 12, ciphertext.size - 12)
        }
    }
}
