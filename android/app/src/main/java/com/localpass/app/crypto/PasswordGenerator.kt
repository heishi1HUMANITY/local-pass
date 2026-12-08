package com.localpass.app.crypto

import uniffi.localpass_core_ffi.FfiCharacterClassPolicy
import uniffi.localpass_core_ffi.FfiPasswordPolicy
import uniffi.localpass_core_ffi.FfiPolicyValidationResult
import uniffi.localpass_core_ffi.MobileFfiException
import uniffi.localpass_core_ffi.generatePasswordBytes as ffiGeneratePasswordBytes
import uniffi.localpass_core_ffi.mapByteToAlphabetIndexFfi as ffiMapByteToAlphabetIndex
import uniffi.localpass_core_ffi.minimumSatisfyingLength as ffiMinimumSatisfyingLength
import uniffi.localpass_core_ffi.sanitizePasswordExclusions as ffiSanitizePasswordExclusions
import uniffi.localpass_core_ffi.validatePasswordPolicy as ffiValidatePasswordPolicy
import java.util.concurrent.CancellationException

/** Configuration for a single character class in password generation. */
data class CharacterClassPolicy(
    val enabled: Boolean = true,
    val required: Boolean = true,
) {
    internal fun toFfi(): FfiCharacterClassPolicy = FfiCharacterClassPolicy(enabled, required)
}

/** Policy parameters for FEAT-09 random password generation. */
data class PasswordGenerationPolicy(
    val length: Int = DEFAULT_LENGTH,
    val uppercase: CharacterClassPolicy = CharacterClassPolicy(),
    val lowercase: CharacterClassPolicy = CharacterClassPolicy(),
    val digits: CharacterClassPolicy = CharacterClassPolicy(),
    val symbols: CharacterClassPolicy = CharacterClassPolicy(),
    val excludedChars: String = "",
) {
    internal fun toFfi(): FfiPasswordPolicy = FfiPasswordPolicy(
        length = length.coerceAtLeast(0).toUInt(),
        uppercase = uppercase.toFfi(),
        lowercase = lowercase.toFfi(),
        digits = digits.toFfi(),
        symbols = symbols.toFfi(),
        excludedChars = excludedChars,
    )

    companion object {
        const val MIN_LENGTH = 16
        const val MAX_LENGTH = 128
        const val DEFAULT_LENGTH = 24
    }
}

sealed class PolicyValidationResult {
    data class Valid(
        val alphabetSize: Int,
        val strengthBits: Int,
        internal val alphabet: CharArray,
    ) : PolicyValidationResult() {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Valid) return false
            return alphabetSize == other.alphabetSize &&
                strengthBits == other.strengthBits &&
                alphabet.contentEquals(other.alphabet)
        }

        override fun hashCode(): Int {
            var result = alphabetSize
            result = 31 * result + strengthBits
            result = 31 * result + alphabet.contentHashCode()
            return result
        }
    }

    data class Invalid(
        val reason: String,
        val minSatisfyingLength: Int? = null,
    ) : PolicyValidationResult()
}

class PasswordGenerationException(message: String, cause: Throwable? = null) : RuntimeException(message, cause)

/**
 * Cryptographically strong password generator backed by Rust `localpass-core::password_gen`
 * via UniFFI (`localpass-core-ffi`).
 */
object PasswordGenerator {
    const val MIN_STRENGTH_BITS = 128

    /** Canonical 94 visible non-space ASCII characters in ascending code-point order. */
    val CANONICAL_ASCII_CHARS: CharArray = ('\u0021'..'\u007E').toList().toCharArray()

    /** Sanitizes and deduplicates user-entered exclusion characters in insertion order. */
    fun sanitizeExclusions(raw: String): String = ffiSanitizePasswordExclusions(raw)

    fun validatePolicy(policy: PasswordGenerationPolicy): PolicyValidationResult {
        if (policy.length < 0) {
            return PolicyValidationResult.Invalid(
                "Password length must be between ${PasswordGenerationPolicy.MIN_LENGTH} and ${PasswordGenerationPolicy.MAX_LENGTH}."
            )
        }
        return when (val result = ffiValidatePasswordPolicy(policy.toFfi())) {
            is FfiPolicyValidationResult.Valid -> {
                val chars = result.alphabet.toCharArray()
                PolicyValidationResult.Valid(
                    alphabetSize = chars.size,
                    strengthBits = result.strengthBits.toInt(),
                    alphabet = chars,
                )
            }
            is FfiPolicyValidationResult.Invalid -> PolicyValidationResult.Invalid(
                reason = result.reason,
                minSatisfyingLength = result.minSatisfyingLength?.toInt(),
            )
        }
    }

    /** Computes the smallest length in 16..128 that achieves >= 2^128 valid passwords, or null if impossible. */
    fun minimumSatisfyingLength(policy: PasswordGenerationPolicy): Int? =
        ffiMinimumSatisfyingLength(policy.toFfi())?.toInt()

    internal fun mapByteToAlphabetIndex(byte: Int, alphabetSize: Int): Int? {
        if (byte !in 0..255 || alphabetSize <= 0) return null
        return ffiMapByteToAlphabetIndex(byte.toUByte(), alphabetSize.toUInt())?.toInt()
    }

    /**
     * Generates a password matching [policy] using Rust `OsRng` and unbiased rejection sampling.
     * Caller owns the returned [CharArray] and must zeroize it after use.
     */
    fun generate(
        policy: PasswordGenerationPolicy,
        deadlineElapsedMs: Long = Long.MAX_VALUE,
        elapsed: () -> Long = { 0L },
        isCancelled: () -> Boolean = { false },
    ): CharArray {
        checkAbort(deadlineElapsedMs, elapsed, isCancelled)
        val rawBytes = try {
            ffiGeneratePasswordBytes(policy.toFfi())
        } catch (error: MobileFfiException.PasswordPolicy) {
            throw IllegalArgumentException(error.message ?: "Invalid password policy", error)
        } catch (error: MobileFfiException) {
            throw PasswordGenerationException(error.message ?: "Password generation failed", error)
        }
        return try {
            checkAbort(deadlineElapsedMs, elapsed, isCancelled)
            CharArray(rawBytes.size) { idx -> (rawBytes[idx].toInt() and 0xFF).toChar() }
        } finally {
            rawBytes.zeroize()
        }
    }

    private fun checkAbort(deadlineElapsedMs: Long, elapsed: () -> Long, isCancelled: () -> Boolean) {
        if (isCancelled()) throw CancellationException("Password generation cancelled")
        if (elapsed() >= deadlineElapsedMs) throw PasswordGenerationException("Password generation deadline exceeded")
    }
}
