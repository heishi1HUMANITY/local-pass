package com.localpass.app.crypto

import java.util.concurrent.CancellationException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class PasswordGeneratorTest {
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
        val defaultPolicy = PasswordGenerator.validatePolicy(PasswordGenerationPolicy()) as PolicyValidationResult.Valid
        assertEquals(157, defaultPolicy.strengthBits)
        assertEquals(94, defaultPolicy.alphabetSize)

        val impossible = PasswordGenerationPolicy(
            length = 24,
            uppercase = CharacterClassPolicy(false, false),
            lowercase = CharacterClassPolicy(false, false),
            digits = CharacterClassPolicy(true, true),
            symbols = CharacterClassPolicy(false, false),
            excludedChars = "012345678",
        )
        assertNull(PasswordGenerator.minimumSatisfyingLength(impossible))

        assertTrue(PasswordGenerator.validatePolicy(PasswordGenerationPolicy(length = 16)) is PolicyValidationResult.Invalid)
        assertTrue(PasswordGenerator.validatePolicy(PasswordGenerationPolicy(length = 128)) is PolicyValidationResult.Valid)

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

        val lowerOptional = PasswordGenerationPolicy(
            length = 24,
            uppercase = CharacterClassPolicy(false, false),
            lowercase = CharacterClassPolicy(true, false),
            digits = CharacterClassPolicy(false, false),
            symbols = CharacterClassPolicy(false, false),
        )
        val minLower = PasswordGenerator.minimumSatisfyingLength(lowerOptional)
        assertNotNull(minLower)
        assertEquals(28, minLower)
    }

    @Test fun sharedSixByteVectorsForAlphabet94() {
        val expectedAccepted = listOf(0 to 0, 127 to 33, 128 to 34, 187 to 93)
        for ((byteVal, idx) in expectedAccepted) {
            assertEquals(idx, PasswordGenerator.mapByteToAlphabetIndex(byteVal, 94))
        }
        for (rejected in listOf(188, 255)) {
            assertNull(PasswordGenerator.mapByteToAlphabetIndex(rejected, 94))
        }
    }

    @Test fun generateProducesPolicyCompliantPasswordsAndRespectsAbortHooks() {
        val policy = PasswordGenerationPolicy(length = 24)
        val generated = PasswordGenerator.generate(policy)
        try {
            assertEquals(24, generated.size)
            assertTrue(generated.any { it in 'A'..'Z' })
            assertTrue(generated.any { it in 'a'..'z' })
            assertTrue(generated.any { it in '0'..'9' })
            assertTrue(generated.any { it in PasswordGenerator.CANONICAL_ASCII_CHARS && !it.isLetterOrDigit() })
        } finally {
            generated.zeroize()
        }

        assertThrows(PasswordGenerationException::class.java) {
            PasswordGenerator.generate(policy, deadlineElapsedMs = 10L, elapsed = { 10L })
        }

        assertThrows(CancellationException::class.java) {
            PasswordGenerator.generate(policy, isCancelled = { true })
        }
    }
}
