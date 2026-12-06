package com.localpass.app.crypto

import java.math.BigInteger
import java.security.SecureRandom
import java.util.concurrent.CancellationException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class PasswordGeneratorTest {
    private class ScriptedSecureRandom(
        private val bytes: IntArray,
        private val failAtCall: Int = Int.MAX_VALUE,
    ) : SecureRandom() {
        private var index = 0
        var calls = 0
            private set

        override fun nextBytes(buf: ByteArray) {
            for (i in buf.indices) {
                calls++
                if (calls >= failAtCall) throw IllegalStateException("RNG provider error")
                buf[i] = bytes[index % bytes.size].toByte()
                index++
            }
        }
    }

    @Test fun canonicalAsciiHas94VisibleCharsInAscendingOrder() {
        val chars = PasswordGenerator.CANONICAL_ASCII_CHARS
        assertEquals(94, chars.size)
        for (i in 1 until chars.size) {
            assertTrue(chars[i - 1] < chars[i])
        }
        assertEquals('\u0021', chars.first())
        assertEquals('\u007E', chars.last())
    }

    @Test fun sanitizeExclusionsStripsOutOfRangeAndDeduplicates() {
        assertEquals("l1O0", PasswordGenerator.sanitizeExclusions("l 1\tO0l\n\u007F\u00201"))
    }

    @Test fun policyValidationRejectsInvalidConfigurations() {
        assertTrue(PasswordGenerator.validatePolicy(PasswordGenerationPolicy(length = 15)) is PolicyValidationResult.Invalid)
        assertTrue(PasswordGenerator.validatePolicy(PasswordGenerationPolicy(length = 129)) is PolicyValidationResult.Invalid)
        assertTrue(PasswordGenerator.validatePolicy(PasswordGenerationPolicy(excludedChars = "aa")) is PolicyValidationResult.Invalid)
        assertTrue(PasswordGenerator.validatePolicy(PasswordGenerationPolicy(excludedChars = " ")) is PolicyValidationResult.Invalid)
        assertTrue(
            PasswordGenerator.validatePolicy(
                PasswordGenerationPolicy(symbols = CharacterClassPolicy(enabled = false, required = true))
            ) is PolicyValidationResult.Invalid
        )
        assertTrue(
            PasswordGenerator.validatePolicy(
                PasswordGenerationPolicy(digits = CharacterClassPolicy(enabled = true, required = false), excludedChars = "0123456789")
            ) is PolicyValidationResult.Invalid
        )
        assertTrue(
            PasswordGenerator.validatePolicy(
                PasswordGenerationPolicy(
                    uppercase = CharacterClassPolicy(false, false),
                    lowercase = CharacterClassPolicy(false, false),
                    digits = CharacterClassPolicy(false, false),
                    symbols = CharacterClassPolicy(false, false),
                )
            ) is PolicyValidationResult.Invalid
        )
    }

    @Test fun inclusionExclusionAndMinimumLengthMatchExact128BitFloor() {
        // Default 4-required-class 157-bit policy
        val defaultPolicy = PasswordGenerator.validatePolicy(PasswordGenerationPolicy()) as PolicyValidationResult.Valid
        assertEquals(157, defaultPolicy.strengthBits)
        assertEquals(94, defaultPolicy.alphabetSize)

        // Exact 2^128 floor vectors: [16],(),32 == 2^128 vs [15,1],(1,),32 < 2^128
        assertEquals(BigInteger.ONE.shiftLeft(128), PasswordGenerator.countValidWords(32, 16, emptyList()))
        val exactFloor = PasswordGenerator.countValidWords(32, 16, listOf(1))
        assertTrue(exactFloor < BigInteger.ONE.shiftLeft(128))
        assertEquals(127, exactFloor.bitLength() - 1)

        // [26,0,10,0],(),32 == 36^32
        val upperDigits32 = PasswordGenerator.countValidWords(32, 36, emptyList())
        assertEquals(BigInteger.valueOf(36L).pow(32), upperDigits32)

        // Impossible minSatisfyingLength == null (only 1 digit remaining)
        val impossible = PasswordGenerationPolicy(
            length = 24,
            uppercase = CharacterClassPolicy(false, false),
            lowercase = CharacterClassPolicy(false, false),
            digits = CharacterClassPolicy(true, true),
            symbols = CharacterClassPolicy(false, false),
            excludedChars = "012345678",
        )
        assertNull(PasswordGenerator.minimumSatisfyingLength(impossible))

        // 16 and 128 length bounds
        assertTrue(PasswordGenerator.validatePolicy(PasswordGenerationPolicy(length = 16)) is PolicyValidationResult.Invalid)
        assertTrue(PasswordGenerator.validatePolicy(PasswordGenerationPolicy(length = 128)) is PolicyValidationResult.Valid)

        // Digits only (10 chars): 10^38 < 2^128 <= 10^39
        val digitsOnly = PasswordGenerationPolicy(
            length = 38,
            uppercase = CharacterClassPolicy(false, false),
            lowercase = CharacterClassPolicy(false, false),
            digits = CharacterClassPolicy(true, true),
            symbols = CharacterClassPolicy(false, false),
        )
        val invalid38 = PasswordGenerator.validatePolicy(digitsOnly) as PolicyValidationResult.Invalid
        assertEquals(39, invalid38.minSatisfyingLength)
        assertEquals(39, PasswordGenerator.minimumSatisfyingLength(digitsOnly))

        val valid39 = PasswordGenerator.validatePolicy(digitsOnly.copy(length = 39)) as PolicyValidationResult.Valid
        assertEquals(129, valid39.strengthBits)
        assertTrue(valid39.validCount >= BigInteger.ONE.shiftLeft(128))

        // Lowercase only (26 chars), optional (R empty)
        val lowerOptional = PasswordGenerationPolicy(
            length = 24,
            uppercase = CharacterClassPolicy(false, false),
            lowercase = CharacterClassPolicy(true, false),
            digits = CharacterClassPolicy(false, false),
            symbols = CharacterClassPolicy(false, false),
        )
        val minLower = PasswordGenerator.minimumSatisfyingLength(lowerOptional)
        assertNotNull(minLower)
        // 26^27 < 2^128 <= 26^28
        assertEquals(28, minLower)
    }

    @Test fun sharedSixByteVectorsForAlphabet94() {
        // Shared vectors for n = 94: [(0,0),(127,33),(128,34),(187,93),(188,null),(255,null)]
        val policy = PasswordGenerationPolicy(
            length = 24,
            uppercase = CharacterClassPolicy(true, false),
            lowercase = CharacterClassPolicy(true, false),
            digits = CharacterClassPolicy(true, false),
            symbols = CharacterClassPolicy(true, false),
        )
        val alphabet = PasswordGenerator.CANONICAL_ASCII_CHARS
        val expectedAccepted = listOf(0 to 0, 127 to 33, 128 to 34, 187 to 93)
        for ((byteVal, idx) in expectedAccepted) {
            val out = PasswordGenerator.generateForTest(policy, ScriptedSecureRandom(intArrayOf(byteVal)))
            try {
                assertEquals(alphabet[idx], out[0])
            } finally {
                out.fill('\u0000')
            }
        }
        for (rejected in listOf(188, 255)) {
            assertThrows(PasswordGenerationException::class.java) {
                PasswordGenerator.generateForTest(policy, ScriptedSecureRandom(intArrayOf(rejected)))
            }
        }
    }

    @Test fun rejectionSamplingSkipsBiasedBytesAndRetriesWholeWordWithoutPatching() {
        // Digits only length 39: alphabet size n = 10, limit = 256 - (256 % 10) = 250.
        // Byte 250..255 must be rejected.
        // First word: all 39 positions get 0 ('0'), which satisfies digits-required.
        // Now test required classes: 2 classes (upper + lower), length 28.
        // First 28 draws = 0 ('A', upper only -> missing lower -> whole word rejected!),
        // next 28 draws = 255 (rejected >= 208 for n=52), then 0 ('A') and 26 ('a') alternating -> accepted!
        val policy = PasswordGenerationPolicy(
            length = 28,
            uppercase = CharacterClassPolicy(true, true),
            lowercase = CharacterClassPolicy(true, true),
            digits = CharacterClassPolicy(false, false),
            symbols = CharacterClassPolicy(false, false),
        )
        // n = 52, 256 % 52 = 48, limit = 208.
        val script = IntArray(28 + 28 + 28) { idx ->
            when {
                idx < 28 -> 0 // 'A' only -> fails required lowercase check
                idx < 56 -> 255 // rejected by unbiased sampling (>= 208)
                idx == 56 -> 0 // 'A'
                else -> 26 // 'a'
            }
        }
        val rng = ScriptedSecureRandom(script)
        val generated = PasswordGenerator.generateForTest(policy, rng)
        try {
            assertEquals(28, generated.size)
            assertTrue(generated.any { it in 'A'..'Z' })
            assertTrue(generated.any { it in 'a'..'z' })
            assertEquals('A', generated[0])
            assertEquals('a', generated[1])
            assertEquals(84, rng.calls)
        } finally {
            generated.fill('\u0000')
        }
    }

    @Test fun abortsOnDrawBudgetAttemptBudgetProviderErrorDeadlineAndCancel() {
        val policy = PasswordGenerationPolicy(length = 24)

        // Draw budget exceeded (> 128 rejected bytes for position 0; n=94, limit=188)
        assertThrows(PasswordGenerationException::class.java) {
            PasswordGenerator.generateForTest(policy, ScriptedSecureRandom(intArrayOf(250)))
        }

        // Attempt budget exceeded (always draws 'A', never satisfies lowercase/digits/symbols)
        assertThrows(PasswordGenerationException::class.java) {
            PasswordGenerator.generateForTest(policy, ScriptedSecureRandom(intArrayOf(32))) // index 32 in 0x21..0x7E is 'A'
        }

        // Provider error
        assertThrows(PasswordGenerationException::class.java) {
            PasswordGenerator.generateForTest(policy, ScriptedSecureRandom(intArrayOf(0), failAtCall = 5))
        }

        // Deadline exceeded
        assertThrows(PasswordGenerationException::class.java) {
            PasswordGenerator.generateForTest(policy, ScriptedSecureRandom(intArrayOf(0, 1, 2)), deadlineElapsedMs = 10L, elapsed = { 10L })
        }

        // Cancelled
        assertThrows(CancellationException::class.java) {
            PasswordGenerator.generateForTest(policy, ScriptedSecureRandom(intArrayOf(0, 1, 2)), isCancelled = { true })
        }
    }
}
