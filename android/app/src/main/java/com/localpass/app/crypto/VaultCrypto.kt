package com.localpass.app.crypto

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Zeroes out sensitive byte/char arrays immediately after use.
 */
fun ByteArray.zeroize() {
    fill(0)
}

fun CharArray.zeroize() {
    fill('\u0000')
}

/**
 * Vault cryptography matching spec/protocol.md Section 6:
 * - HKDF-SHA256 with salt="localpass-vault-v1" and info=entryId (or "__index__")
 * - AES-256-GCM with 12-byte nonce and AAD="{entryId}|{canonicalOrigin}|v1"
 * - Locked zero-knowledge index encryption with AAD="localpass-vault-index-v1"
 */
object VaultCrypto {
    const val KEY_SIZE_BYTES = 32
    const val NONCE_SIZE_BYTES = 12
    const val TAG_SIZE_BITS = 128
    const val TAG_SIZE_BYTES = 16

    val VAULT_HKDF_SALT: ByteArray = "localpass-vault-v1".toByteArray(Charsets.UTF_8)
    val INDEX_INFO: ByteArray = "__index__".toByteArray(Charsets.UTF_8)
    val INDEX_AAD: ByteArray = "localpass-vault-index-v1".toByteArray(Charsets.UTF_8)

    private val secureRandom = SecureRandom()

    fun generateRandomBytes(length: Int): ByteArray =
        ByteArray(length).also { secureRandom.nextBytes(it) }

    fun generateDek(): ByteArray = generateRandomBytes(KEY_SIZE_BYTES)

    /**
     * HKDF-SHA256 key derivation.
     */
    fun hkdfSha256(
        ikm: ByteArray,
        salt: ByteArray,
        info: ByteArray,
        outputLength: Int = KEY_SIZE_BYTES
    ): ByteArray {
        val generator = HKDFBytesGenerator(SHA256Digest())
        generator.init(HKDFParameters(ikm, salt, info))
        val out = ByteArray(outputLength)
        generator.generateBytes(out, 0, outputLength)
        return out
    }

    /**
     * Derives the 32-byte per-entry encryption key from the DEK and entry ID.
     */
    fun deriveEntryKey(dek: ByteArray, entryId: String): ByteArray {
        require(dek.size == KEY_SIZE_BYTES) { "DEK must be $KEY_SIZE_BYTES bytes" }
        return hkdfSha256(
            ikm = dek,
            salt = VAULT_HKDF_SALT,
            info = entryId.toByteArray(Charsets.UTF_8),
            outputLength = KEY_SIZE_BYTES
        )
    }

    /**
     * Derives the 32-byte key used to encrypt the on-disk zero-knowledge vault index.
     */
    fun deriveIndexKey(dek: ByteArray): ByteArray {
        require(dek.size == KEY_SIZE_BYTES) { "DEK must be $KEY_SIZE_BYTES bytes" }
        return hkdfSha256(
            ikm = dek,
            salt = VAULT_HKDF_SALT,
            info = INDEX_INFO,
            outputLength = KEY_SIZE_BYTES
        )
    }

    /**
     * Builds the canonical AAD for entry AEAD encryption: `"{entryId}|{canonicalOrigin}|v1"`.
     */
    fun entryAad(entryId: String, canonicalOrigin: String): ByteArray =
        "$entryId|$canonicalOrigin|v1".toByteArray(Charsets.UTF_8)

    /**
     * Encrypts plaintext with AES-256-GCM, returning `ciphertext || tag`.
     */
    fun encryptAesGcm(
        key: ByteArray,
        nonce: ByteArray,
        plaintext: ByteArray,
        aad: ByteArray
    ): ByteArray {
        require(key.size == KEY_SIZE_BYTES) { "AES-256 key must be $KEY_SIZE_BYTES bytes" }
        require(nonce.size == NONCE_SIZE_BYTES) { "GCM nonce must be $NONCE_SIZE_BYTES bytes" }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(key, "AES"),
            GCMParameterSpec(TAG_SIZE_BITS, nonce)
        )
        if (aad.isNotEmpty()) {
            cipher.updateAAD(aad)
        }
        return cipher.doFinal(plaintext)
    }

    /**
     * Decrypts AES-256-GCM `ciphertext || tag`.
     */
    fun decryptAesGcm(
        key: ByteArray,
        nonce: ByteArray,
        ciphertextWithTag: ByteArray,
        aad: ByteArray
    ): ByteArray {
        require(key.size == KEY_SIZE_BYTES) { "AES-256 key must be $KEY_SIZE_BYTES bytes" }
        require(nonce.size == NONCE_SIZE_BYTES) { "GCM nonce must be $NONCE_SIZE_BYTES bytes" }
        require(ciphertextWithTag.size >= TAG_SIZE_BYTES) { "Ciphertext shorter than GCM tag" }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.DECRYPT_MODE,
            SecretKeySpec(key, "AES"),
            GCMParameterSpec(TAG_SIZE_BITS, nonce)
        )
        if (aad.isNotEmpty()) {
            cipher.updateAAD(aad)
        }
        return cipher.doFinal(ciphertextWithTag)
    }

    /**
     * Encrypts an entry payload, returning `nonce(12) || ciphertext_with_tag`.
     */
    fun encryptEntry(
        dek: ByteArray,
        entryId: String,
        canonicalOrigin: String,
        plaintext: ByteArray,
        nonce: ByteArray = generateRandomBytes(NONCE_SIZE_BYTES)
    ): ByteArray {
        val entryKey = deriveEntryKey(dek, entryId)
        try {
            val aad = entryAad(entryId, canonicalOrigin)
            val ct = encryptAesGcm(entryKey, nonce, plaintext, aad)
            return nonce + ct
        } finally {
            entryKey.zeroize()
        }
    }

    /**
     * Decrypts an entry blob (`nonce(12) || ciphertext_with_tag`).
     */
    fun decryptEntry(
        dek: ByteArray,
        entryId: String,
        canonicalOrigin: String,
        blob: ByteArray
    ): ByteArray {
        require(blob.size >= NONCE_SIZE_BYTES + TAG_SIZE_BYTES) {
            "Encrypted entry blob too short"
        }
        val nonce = blob.copyOfRange(0, NONCE_SIZE_BYTES)
        val ct = blob.copyOfRange(NONCE_SIZE_BYTES, blob.size)
        val entryKey = deriveEntryKey(dek, entryId)
        try {
            val aad = entryAad(entryId, canonicalOrigin)
            return decryptAesGcm(entryKey, nonce, ct, aad)
        } finally {
            entryKey.zeroize()
        }
    }

    /**
     * Encrypts the serialized vault index for zero-knowledge on-disk persistence.
     * Output format: `nonce(12) || ciphertext_with_tag`.
     */
    fun encryptIndex(
        dek: ByteArray,
        indexPlaintext: ByteArray,
        nonce: ByteArray = generateRandomBytes(NONCE_SIZE_BYTES)
    ): ByteArray {
        val indexKey = deriveIndexKey(dek)
        try {
            val ct = encryptAesGcm(indexKey, nonce, indexPlaintext, INDEX_AAD)
            return nonce + ct
        } finally {
            indexKey.zeroize()
        }
    }

    /**
     * Decrypts the on-disk zero-knowledge vault index (`nonce(12) || ciphertext_with_tag`).
     */
    fun decryptIndex(dek: ByteArray, blob: ByteArray): ByteArray {
        require(blob.size >= NONCE_SIZE_BYTES + TAG_SIZE_BYTES) {
            "Encrypted index blob too short"
        }
        val nonce = blob.copyOfRange(0, NONCE_SIZE_BYTES)
        val ct = blob.copyOfRange(NONCE_SIZE_BYTES, blob.size)
        val indexKey = deriveIndexKey(dek)
        try {
            return decryptAesGcm(indexKey, nonce, ct, INDEX_AAD)
        } finally {
            indexKey.zeroize()
        }
    }
}
