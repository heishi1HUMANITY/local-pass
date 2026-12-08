package com.localpass.app.crypto

import uniffi.localpass_core_ffi.MobileFfiException
import uniffi.localpass_core_ffi.generateDek as ffiGenerateDek
import uniffi.localpass_core_ffi.generateRandomBytes as ffiGenerateRandomBytes
import uniffi.localpass_core_ffi.vaultDecryptEntry as ffiVaultDecryptEntry
import uniffi.localpass_core_ffi.vaultDecryptIndex as ffiVaultDecryptIndex
import uniffi.localpass_core_ffi.vaultDeriveEntryKey as ffiVaultDeriveEntryKey
import uniffi.localpass_core_ffi.vaultDeriveIndexKey as ffiVaultDeriveIndexKey
import uniffi.localpass_core_ffi.vaultEncryptEntry as ffiVaultEncryptEntry
import uniffi.localpass_core_ffi.vaultEncryptIndex as ffiVaultEncryptIndex
import uniffi.localpass_core_ffi.vaultEntryAad as ffiVaultEntryAad
import javax.crypto.AEADBadTagException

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
 * Vault cryptography backed by Rust `localpass-vault` via UniFFI (`localpass-core-ffi`).
 */
object VaultCrypto {
    const val KEY_SIZE_BYTES = 32
    const val NONCE_SIZE_BYTES = 12
    const val TAG_SIZE_BITS = 128
    const val TAG_SIZE_BYTES = 16

    private inline fun <T> mapCryptoErrors(block: () -> T): T = try {
        block()
    } catch (error: MobileFfiException.Crypto) {
        throw AEADBadTagException(error.message ?: "AEAD authentication failed")
    } catch (error: MobileFfiException) {
        throw IllegalArgumentException(error.message ?: "Vault crypto error", error)
    }

    fun generateRandomBytes(length: Int): ByteArray {
        require(length >= 0) { "length must be non-negative" }
        return mapCryptoErrors { ffiGenerateRandomBytes(length.toUInt()) }
    }

    fun generateDek(): ByteArray = ffiGenerateDek()

    fun deriveEntryKey(dek: ByteArray, entryId: String): ByteArray = mapCryptoErrors {
        ffiVaultDeriveEntryKey(dek, entryId)
    }

    fun deriveIndexKey(dek: ByteArray): ByteArray = mapCryptoErrors {
        ffiVaultDeriveIndexKey(dek)
    }

    fun entryAad(entryId: String, canonicalOrigin: String): ByteArray =
        ffiVaultEntryAad(entryId, canonicalOrigin)

    fun encryptEntry(
        dek: ByteArray,
        entryId: String,
        canonicalOrigin: String,
        plaintext: ByteArray,
        nonce: ByteArray? = null
    ): ByteArray = mapCryptoErrors {
        ffiVaultEncryptEntry(dek, entryId, canonicalOrigin, plaintext, nonce)
    }

    fun decryptEntry(
        dek: ByteArray,
        entryId: String,
        canonicalOrigin: String,
        blob: ByteArray
    ): ByteArray = mapCryptoErrors {
        ffiVaultDecryptEntry(dek, entryId, canonicalOrigin, blob)
    }

    fun encryptIndex(
        dek: ByteArray,
        indexPlaintext: ByteArray,
        nonce: ByteArray? = null
    ): ByteArray = mapCryptoErrors {
        ffiVaultEncryptIndex(dek, indexPlaintext, nonce)
    }

    fun decryptIndex(dek: ByteArray, blob: ByteArray): ByteArray = mapCryptoErrors {
        ffiVaultDecryptIndex(dek, blob)
    }
}
