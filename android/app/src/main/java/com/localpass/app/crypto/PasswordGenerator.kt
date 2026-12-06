package com.localpass.app.crypto

import java.math.BigInteger
import java.security.SecureRandom
import java.util.concurrent.CancellationException

/** Configuration for a single character class in password generation. */
data class CharacterClassPolicy(
    val enabled: Boolean = true,
    val required: Boolean = true,
)

/** Policy parameters for FEAT-09 random password generation. */
data class PasswordGenerationPolicy(
    val length: Int = DEFAULT_LENGTH,
    val uppercase: CharacterClassPolicy = CharacterClassPolicy(),
    val lowercase: CharacterClassPolicy = CharacterClassPolicy(),
    val digits: CharacterClassPolicy = CharacterClassPolicy(),
    val symbols: CharacterClassPolicy = CharacterClassPolicy(),
    val excludedChars: String = "",
) {
    companion object {
        const val MIN_LENGTH = 16
        const val MAX_LENGTH = 128
        const val DEFAULT_LENGTH = 24
    }
}

sealed class PolicyValidationResult {
    data class Valid(
        val alphabetSize: Int,
        val validCount: BigInteger,
        val strengthBits: Int,
        internal val alphabet: CharArray,
        internal val requiredClasses: List<Set<Char>>,
    ) : PolicyValidationResult() {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Valid) return false
            return alphabetSize == other.alphabetSize &&
                validCount == other.validCount &&
                strengthBits == other.strengthBits &&
                alphabet.contentEquals(other.alphabet) &&
                requiredClasses == other.requiredClasses
        }

        override fun hashCode(): Int {
            var result = alphabetSize
            result = 31 * result + validCount.hashCode()
            result = 31 * result + strengthBits
            result = 31 * result + alphabet.contentHashCode()
            result = 31 * result + requiredClasses.hashCode()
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
 * Cryptographically strong password generator with exact BigInteger inclusion-exclusion
 * strength verification and unbiased rejection sampling.
 */
object PasswordGenerator {
    const val MIN_STRENGTH_BITS = 128
    private const val MAX_BYTE_DRAWS_PER_POSITION = 128
    private const val MAX_WORD_ATTEMPTS = 128

    private val MIN_VALID_COUNT: BigInteger = BigInteger.ONE.shiftLeft(MIN_STRENGTH_BITS)

    private val UPPERCASE_CHARS: CharArray = ('A'..'Z').toList().toCharArray()
    private val LOWERCASE_CHARS: CharArray = ('a'..'z').toList().toCharArray()
    private val DIGIT_CHARS: CharArray = ('0'..'9').toList().toCharArray()
    private val SYMBOL_CHARS: CharArray = buildList {
        for (c in '\u0021'..'\u002F') add(c)
        for (c in '\u003A'..'\u0040') add(c)
        for (c in '\u005B'..'\u0060') add(c)
        for (c in '\u007B'..'\u007E') add(c)
    }.toCharArray()

    /** Canonical 94 visible non-space ASCII characters in ascending code-point order. */
    val CANONICAL_ASCII_CHARS: CharArray = ('\u0021'..'\u007E').toList().toCharArray()

    private val CANONICAL_SET: Set<Char> = CANONICAL_ASCII_CHARS.toHashSet()

    /** Sanitizes and deduplicates user-entered exclusion characters for UI state. */
    fun sanitizeExclusions(raw: String): String {
        val seen = LinkedHashSet<Char>()
        for (ch in raw) {
            if (ch in CANONICAL_SET) seen.add(ch)
        }
        return seen.joinToString("")
    }

    fun validatePolicy(policy: PasswordGenerationPolicy): PolicyValidationResult {
        if (policy.length !in PasswordGenerationPolicy.MIN_LENGTH..PasswordGenerationPolicy.MAX_LENGTH) {
            return PolicyValidationResult.Invalid(
                "Password length must be between ${PasswordGenerationPolicy.MIN_LENGTH} and ${PasswordGenerationPolicy.MAX_LENGTH}."
            )
        }

        val seenExclusions = HashSet<Char>()
        for (ch in policy.excludedChars) {
            if (ch !in CANONICAL_SET) {
                return PolicyValidationResult.Invalid(
                    "Excluded characters must be visible non-space ASCII characters (0x21..0x7E)."
                )
            }
            if (!seenExclusions.add(ch)) {
                return PolicyValidationResult.Invalid("Excluded characters must not contain duplicates.")
            }
        }

        val classDefs = listOf(
            "Uppercase" to (policy.uppercase to UPPERCASE_CHARS),
            "Lowercase" to (policy.lowercase to LOWERCASE_CHARS),
            "Digits" to (policy.digits to DIGIT_CHARS),
            "Symbols" to (policy.symbols to SYMBOL_CHARS),
        )

        val enabledSet = HashSet<Char>()
        val requiredPools = ArrayList<Set<Char>>(4)

        for ((name, pair) in classDefs) {
            val (classPolicy, sourceChars) = pair
            if (!classPolicy.enabled && classPolicy.required) {
                return PolicyValidationResult.Invalid("$name cannot be required when disabled.")
            }
            if (classPolicy.enabled) {
                val filtered = sourceChars.filterTo(HashSet()) { it !in seenExclusions }
                if (filtered.isEmpty()) {
                    return PolicyValidationResult.Invalid("$name has no remaining characters after exclusions.")
                }
                enabledSet.addAll(filtered)
                if (classPolicy.required) {
                    requiredPools.add(filtered)
                }
            }
        }

        if (enabledSet.isEmpty()) {
            return PolicyValidationResult.Invalid("At least one character class must be enabled.")
        }

        val alphabet = CANONICAL_ASCII_CHARS.filter { it in enabledSet }.toCharArray()
        val requiredSizes = requiredPools.map { it.size }
        val count = countValidWords(policy.length, alphabet.size, requiredSizes)
        val strengthBits = if (count > BigInteger.ZERO) count.bitLength() - 1 else 0

        if (count < MIN_VALID_COUNT) {
            val minLen = findMinimumSatisfyingLength(alphabet.size, requiredSizes)
            val reason = if (minLen != null) {
                "Password strength is $strengthBits bits (minimum 128 bits required). Increase length to at least $minLen or enable more characters."
            } else {
                "Selected character set cannot reach 128 bits of strength even at ${PasswordGenerationPolicy.MAX_LENGTH} characters."
            }
            return PolicyValidationResult.Invalid(reason, minLen)
        }

        return PolicyValidationResult.Valid(
            alphabetSize = alphabet.size,
            validCount = count,
            strengthBits = strengthBits,
            alphabet = alphabet,
            requiredClasses = requiredPools,
        )
    }

    /** Computes the smallest length in 16..128 that achieves >= 2^128 valid passwords, or null if impossible. */
    fun minimumSatisfyingLength(policy: PasswordGenerationPolicy): Int? {
        val structural = validateStructure(policy) ?: return null
        return findMinimumSatisfyingLength(structural.first, structural.second)
    }

    private fun validateStructure(policy: PasswordGenerationPolicy): Pair<Int, List<Int>>? {
        val seenExclusions = HashSet<Char>()
        for (ch in policy.excludedChars) {
            if (ch !in CANONICAL_SET || !seenExclusions.add(ch)) return null
        }
        val classDefs = listOf(
            policy.uppercase to UPPERCASE_CHARS,
            policy.lowercase to LOWERCASE_CHARS,
            policy.digits to DIGIT_CHARS,
            policy.symbols to SYMBOL_CHARS,
        )
        var alphabetSize = 0
        val requiredSizes = ArrayList<Int>(4)
        for ((classPolicy, sourceChars) in classDefs) {
            if (!classPolicy.enabled && classPolicy.required) return null
            if (classPolicy.enabled) {
                val count = sourceChars.count { it !in seenExclusions }
                if (count == 0) return null
                alphabetSize += count
                if (classPolicy.required) requiredSizes.add(count)
            }
        }
        if (alphabetSize == 0) return null
        return alphabetSize to requiredSizes
    }

    private fun findMinimumSatisfyingLength(alphabetSize: Int, requiredSizes: List<Int>): Int? {
        for (len in PasswordGenerationPolicy.MIN_LENGTH..PasswordGenerationPolicy.MAX_LENGTH) {
            if (countValidWords(len, alphabetSize, requiredSizes) >= MIN_VALID_COUNT) {
                return len
            }
        }
        return null
    }

    internal fun countValidWords(length: Int, alphabetSize: Int, requiredSizes: List<Int>): BigInteger {
        if (length <= 0 || alphabetSize <= 0 || requiredSizes.size > length) return BigInteger.ZERO
        val k = requiredSizes.size
        val subsets = 1 shl k
        var total = BigInteger.ZERO
        for (mask in 0 until subsets) {
            var omitted = 0
            var bits = 0
            for (i in 0 until k) {
                if ((mask and (1 shl i)) != 0) {
                    omitted += requiredSizes[i]
                    bits++
                }
            }
            val remaining = alphabetSize - omitted
            if (remaining <= 0) continue
            val term = BigInteger.valueOf(remaining.toLong()).pow(length)
            total = if (bits % 2 == 0) total.add(term) else total.subtract(term)
        }
        return total
    }

    /**
     * Generates a password matching [policy] using unbiased rejection sampling.
     * Caller owns the returned [CharArray] and must zeroize it after use.
     */
    fun generate(
        policy: PasswordGenerationPolicy,
        deadlineElapsedMs: Long = Long.MAX_VALUE,
        elapsed: () -> Long = { 0L },
        isCancelled: () -> Boolean = { false },
    ): CharArray = generateWithRandom(policy, SecureRandom(), deadlineElapsedMs, elapsed, isCancelled)

    /** Test-only entry point for deterministic rejection-sampling verification. */
    internal fun generateForTest(
        policy: PasswordGenerationPolicy,
        random: SecureRandom,
        deadlineElapsedMs: Long = Long.MAX_VALUE,
        elapsed: () -> Long = { 0L },
        isCancelled: () -> Boolean = { false },
    ): CharArray = generateWithRandom(policy, random, deadlineElapsedMs, elapsed, isCancelled)

    private fun generateWithRandom(
        policy: PasswordGenerationPolicy,
        random: SecureRandom,
        deadlineElapsedMs: Long,
        elapsed: () -> Long,
        isCancelled: () -> Boolean,
    ): CharArray {
        val validated = when (val result = validatePolicy(policy)) {
            is PolicyValidationResult.Valid -> result
            is PolicyValidationResult.Invalid -> throw IllegalArgumentException(result.reason)
        }

        val alphabet = validated.alphabet
        val n = alphabet.size
        val limit = 256 - (256 % n)
        val length = policy.length
        val candidate = CharArray(length)
        val singleByte = ByteArray(1)
        var succeeded = false

        try {
            for (attempt in 0 until MAX_WORD_ATTEMPTS) {
                checkAbort(deadlineElapsedMs, elapsed, isCancelled)
                for (pos in 0 until length) {
                    checkAbort(deadlineElapsedMs, elapsed, isCancelled)
                    var drawn = false
                    for (draw in 0 until MAX_BYTE_DRAWS_PER_POSITION) {
                        checkAbort(deadlineElapsedMs, elapsed, isCancelled)
                        try {
                            random.nextBytes(singleByte)
                        } catch (error: Exception) {
                            throw PasswordGenerationException("SecureRandom failed during password generation", error)
                        }
                        val unsigned = singleByte[0].toInt() and 0xff
                        if (unsigned < limit) {
                            candidate[pos] = alphabet[unsigned % n]
                            drawn = true
                            break
                        }
                    }
                    if (!drawn) {
                        throw PasswordGenerationException("Rejection sampling exceeded draw budget")
                    }
                }

                if (satisfiesRequiredClasses(candidate, validated.requiredClasses)) {
                    succeeded = true
                    return candidate.copyOf()
                }
                candidate.fill('\u0000')
            }
            throw PasswordGenerationException("Password generation exceeded attempt budget")
        } finally {
            singleByte.fill(0)
            candidate.fill('\u0000')
            if (!succeeded) {
                // Ensure no partial data lingers
            }
        }
    }

    private fun satisfiesRequiredClasses(candidate: CharArray, requiredClasses: List<Set<Char>>): Boolean {
        for (reqSet in requiredClasses) {
            var found = false
            for (ch in candidate) {
                if (ch in reqSet) {
                    found = true
                    break
                }
            }
            if (!found) return false
        }
        return true
    }

    private fun checkAbort(deadlineElapsedMs: Long, elapsed: () -> Long, isCancelled: () -> Boolean) {
        if (isCancelled()) throw CancellationException("Password generation cancelled")
        if (elapsed() >= deadlineElapsedMs) throw PasswordGenerationException("Password generation deadline exceeded")
    }
}
