package com.localpass.app.crypto

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import uniffi.localpass_core_ffi.FfiDeviceKeyWrapper
import uniffi.localpass_core_ffi.MobileFfiException
import java.security.InvalidKeyException
import java.security.KeyStore
import java.security.ProviderException
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/**
 * Manages the hardware-backed Device KEK (AES-256-GCM) in Android Keystore.
 *
 * Security properties:
 * - StrongBox preferred, with automatic fallback to TEE if StrongBox is unavailable.
 * - Requires Strong biometric authentication on every DEK wrap/unwrap operation
 *   via [androidx.biometric.BiometricPrompt.CryptoObject].
 * - Supports optional invalidation on new biometric enrollment.
 */
interface PairingKeyWrapper {
    fun protect(plaintext: ByteArray): ByteArray
    fun unprotect(ciphertext: ByteArray): ByteArray
}

class MissingDeviceKekException : InvalidKeyException("Device vault key is missing")

internal fun Throwable.isUnavailableVaultKey(): Boolean {
    val unavailable = generateSequence(this) { it.cause }.take(8).any {
        it is KeyPermanentlyInvalidatedException || it is MissingDeviceKekException
    }
    if (unavailable) {
        val invalidated = generateSequence(this) { it.cause }.take(8).any {
            it is KeyPermanentlyInvalidatedException
        }
        com.localpass.app.conformance.RuntimeTransitionBus.emit {
            com.localpass.app.conformance.RuntimeTransition.VaultKeyUnavailable(invalidated = invalidated)
        }
    }
    return unavailable
}

class KeystoreManager(
    private val context: Context,
    private val keyAlias: String = DEFAULT_KEY_ALIAS
) {
    private val keyStore: KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply {
        load(null)
    }

    fun forVaultKey(keyId: UUID?): KeystoreManager =
        if (keyId == null) this else KeystoreManager(context, "$DEFAULT_KEY_ALIAS-$keyId")

    fun pairingKeyWrapper(): PairingKeyWrapper = object : PairingKeyWrapper {
        override fun protect(plaintext: ByteArray): ByteArray {
            val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, pairingKey(create = true))
            cipher.updateAAD(PAIRING_AAD)
            return cipher.iv + cipher.doFinal(plaintext)
        }

        override fun unprotect(ciphertext: ByteArray): ByteArray {
            require(ciphertext.size >= GCM_IV_BYTES + GCM_TAG_BYTES) { "Invalid pairing store" }
            val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, pairingKey(create = false),
                GCMParameterSpec(GCM_TAG_BITS, ciphertext, 0, GCM_IV_BYTES))
            cipher.updateAAD(PAIRING_AAD)
            return cipher.doFinal(ciphertext, GCM_IV_BYTES, ciphertext.size - GCM_IV_BYTES)
        }
    }

    @Synchronized
    private fun pairingKey(create: Boolean): SecretKey {
        val existing = keyStore.getEntry(PAIRING_KEY_ALIAS, null) as? KeyStore.SecretKeyEntry
        val newlyCreated = existing == null
        val key = existing?.secretKey ?: run {
            check(create) { "Android Keystore pairing key is missing" }
            val strongBox = context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
            if (strongBox) {
                try {
                    generatePairingKey(true)
                } catch (_: ProviderException) {
                    generatePairingKey(false)
                }
            } else {
                generatePairingKey(false)
            }
        }
        requireHardwareBacked(key, PAIRING_KEY_ALIAS, deleteOnFailure = newlyCreated)
        return key
    }

    private fun generatePairingKey(strongBox: Boolean): SecretKey {
        val spec = KeyGenParameterSpec.Builder(
            PAIRING_KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        ).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(false)
            .setIsStrongBoxBacked(strongBox)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE).run {
            init(spec)
            generateKey()
        }
    }

    fun hasDeviceKek(): Boolean = keyStore.containsAlias(keyAlias)

    fun deleteDeviceKek() {
        if (keyStore.containsAlias(keyAlias)) {
            keyStore.deleteEntry(keyAlias)
        }
    }

    /**
     * Generates the Device KEK if not already present.
     * Attempts StrongBox first when supported by the device, falling back to TEE.
     *
     * @return true if the resulting key is StrongBox-backed, false if TEE-backed.
     */
    fun ensureDeviceKek(invalidatedByBiometricEnrollment: Boolean = true): Boolean {
        val existing = getSecretKeyOrNull()
        if (existing != null) {
            requireHardwareBacked(existing, keyAlias, deleteOnFailure = false)
            return isStrongBoxBacked()
        }

        val hasStrongBoxFeature = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        } else {
            false
        }

        var generatedKey: SecretKey? = null
        if (hasStrongBoxFeature) {
            try {
                generatedKey = generateKey(
                    useStrongBox = true,
                    invalidatedByBiometricEnrollment = invalidatedByBiometricEnrollment
                )
            } catch (_: StrongBoxUnavailableException) {
                // Fall back to TEE below
            } catch (_: ProviderException) {
                // Some OEM StrongBox HALs throw ProviderException on generation failure
            }
        }

        if (generatedKey == null) {
            generatedKey = generateKey(
                useStrongBox = false,
                invalidatedByBiometricEnrollment = invalidatedByBiometricEnrollment
            )
        }

        requireHardwareBacked(generatedKey, keyAlias, deleteOnFailure = true)
        return isStrongBoxBacked()
    }

    private fun generateKey(
        useStrongBox: Boolean,
        invalidatedByBiometricEnrollment: Boolean
    ): SecretKey {
        val builder = KeyGenParameterSpec.Builder(
            keyAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(invalidatedByBiometricEnrollment)
            .setRandomizedEncryptionRequired(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        } else {
            @Suppress("DEPRECATION")
            builder.setUserAuthenticationValidityDurationSeconds(-1)
        }

        if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }

        val keyGenerator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES,
            ANDROID_KEYSTORE
        )
        keyGenerator.init(builder.build())
        return keyGenerator.generateKey()
    }

    fun isStrongBoxBacked(): Boolean {
        val secretKey = getSecretKeyOrNull() ?: return false
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                val factory = SecretKeyFactory.getInstance(secretKey.algorithm, ANDROID_KEYSTORE)
                val keyInfo = factory.getKeySpec(secretKey, KeyInfo::class.java) as KeyInfo
                keyInfo.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX
            } else {
                // API 29-30 KeyInfo cannot distinguish StrongBox from TEE post-creation.
                false
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun requireHardwareBacked(key: SecretKey, alias: String, deleteOnFailure: Boolean) {
        val hardwareBacked = try {
            val factory = SecretKeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE)
            val keyInfo = factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                keyInfo.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX ||
                    keyInfo.securityLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT
            } else {
                @Suppress("DEPRECATION")
                keyInfo.isInsideSecureHardware
            }
        } catch (_: Exception) {
            false
        }
        if (!hardwareBacked) {
            if (deleteOnFailure) {
                runCatching { keyStore.deleteEntry(alias) }
            }
            throw IllegalStateException("Keystore key '$alias' requires hardware-backed TEE or StrongBox")
        }
    }

    fun asDeviceKeyWrapper(authenticatedCipher: Cipher): FfiDeviceKeyWrapper =
        authenticatedKeyWrapper(authenticatedCipher)

    /**
     * Creates an unauthenticated ENCRYPT Cipher bound to the Device KEK.
     * Pass into `BiometricPrompt.CryptoObject(cipher)` before calling [wrapDek].
     */
    @Throws(KeyPermanentlyInvalidatedException::class)
    fun createWrapCipher(): Cipher {
        val secretKey = requireSecretKey()
        return Cipher.getInstance(AES_GCM_TRANSFORMATION).apply {
            init(Cipher.ENCRYPT_MODE, secretKey)
        }
    }

    /**
     * Creates an unauthenticated DECRYPT Cipher bound to the Device KEK and wrapped DEK IV.
     * Pass into `BiometricPrompt.CryptoObject(cipher)` before calling [unwrapDek].
     */
    @Throws(KeyPermanentlyInvalidatedException::class)
    fun createUnwrapCipher(wrappedDek: ByteArray): Cipher {
        require(wrappedDek.size >= GCM_IV_BYTES + GCM_TAG_BYTES) {
            "Wrapped DEK too short: ${wrappedDek.size} bytes"
        }
        val iv = wrappedDek.copyOfRange(0, GCM_IV_BYTES)
        val secretKey = requireSecretKey()
        return Cipher.getInstance(AES_GCM_TRANSFORMATION).apply {
            init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, iv))
        }
    }

    /**
     * Wraps a 32-byte DEK using a biometric-authenticated [Cipher] from [createWrapCipher].
     * Output format: `iv(12) || ciphertext_with_tag`.
     */
    fun wrapDek(authenticatedCipher: Cipher, dek: ByteArray): ByteArray {
        require(dek.size == VaultCrypto.KEY_SIZE_BYTES) {
            "DEK must be ${VaultCrypto.KEY_SIZE_BYTES} bytes"
        }
        val iv = authenticatedCipher.iv
        require(iv != null && iv.size == GCM_IV_BYTES) {
            "Expected $GCM_IV_BYTES-byte GCM IV from Keystore cipher"
        }
        val ciphertext = authenticatedCipher.doFinal(dek)
        return ByteArray(iv.size + ciphertext.size).apply {
            System.arraycopy(iv, 0, this, 0, iv.size)
            System.arraycopy(ciphertext, 0, this, iv.size, ciphertext.size)
        }
    }

    /**
     * Unwraps a 32-byte DEK using a biometric-authenticated [Cipher] from [createUnwrapCipher].
     */
    fun unwrapDek(authenticatedCipher: Cipher, wrappedDek: ByteArray): ByteArray {
        require(wrappedDek.size >= GCM_IV_BYTES + VaultCrypto.KEY_SIZE_BYTES + GCM_TAG_BYTES) {
            "Wrapped DEK malformed"
        }
        val ciphertext = wrappedDek.copyOfRange(GCM_IV_BYTES, wrappedDek.size)
        val dek = authenticatedCipher.doFinal(ciphertext)
        require(dek.size == VaultCrypto.KEY_SIZE_BYTES) {
            "Unwrapped DEK has unexpected length: ${dek.size}"
        }
        return dek
    }

    private fun getSecretKeyOrNull(): SecretKey? {
        val entry = keyStore.getEntry(keyAlias, null) as? KeyStore.SecretKeyEntry
        return entry?.secretKey
    }

    private fun requireSecretKey(): SecretKey {
        val key = getSecretKeyOrNull() ?: throw MissingDeviceKekException()
        requireHardwareBacked(key, keyAlias, deleteOnFailure = false)
        return key
    }

    companion object {
        fun authenticatedKeyWrapper(authenticatedCipher: Cipher): FfiDeviceKeyWrapper =
            object : FfiDeviceKeyWrapper {
                override fun wrapDek(dek: ByteArray): ByteArray = try {
                    require(dek.size == VaultCrypto.KEY_SIZE_BYTES) {
                        "DEK must be ${VaultCrypto.KEY_SIZE_BYTES} bytes"
                    }
                    val iv = authenticatedCipher.iv
                    require(iv != null && iv.size == GCM_IV_BYTES) {
                        "Expected $GCM_IV_BYTES-byte GCM IV from Keystore cipher"
                    }
                    val ciphertext = authenticatedCipher.doFinal(dek)
                    ByteArray(iv.size + ciphertext.size).apply {
                        System.arraycopy(iv, 0, this, 0, iv.size)
                        System.arraycopy(ciphertext, 0, this, iv.size, ciphertext.size)
                    }
                } catch (error: Exception) {
                    throw MobileFfiException.KeyWrapper(error.message ?: "wrapDek failed")
                } finally {
                    dek.zeroize()
                }

                override fun unwrapDek(wrappedDek: ByteArray): ByteArray = try {
                    require(wrappedDek.size >= GCM_IV_BYTES + VaultCrypto.KEY_SIZE_BYTES + GCM_TAG_BYTES) {
                        "Wrapped DEK malformed"
                    }
                    val ciphertext = wrappedDek.copyOfRange(GCM_IV_BYTES, wrappedDek.size)
                    val dek = authenticatedCipher.doFinal(ciphertext)
                    require(dek.size == VaultCrypto.KEY_SIZE_BYTES) {
                        "Unwrapped DEK has unexpected length: ${dek.size}"
                    }
                    // Note: UniFFI JNA FfiConverterByteArray.lower() copies this ByteArray into RustBuffer
                    // before Rust wraps it in Zeroizing<[u8; 32]> (tracked in Issue #59 Threat Model).
                    dek
                } catch (error: Exception) {
                    throw MobileFfiException.KeyWrapper(error.message ?: "unwrapDek failed")
                }
            }
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val PAIRING_KEY_ALIAS = "localpass_pairing_kek_v1"
        private val PAIRING_AAD = "localpass-pairing-store-v1".toByteArray(Charsets.UTF_8)
        private const val DEFAULT_KEY_ALIAS = "localpass_device_kek_v1"
        private const val AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding"
        const val GCM_IV_BYTES = 12
        const val GCM_TAG_BYTES = 16
        const val GCM_TAG_BITS = 128
    }
}
