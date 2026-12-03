package com.localpass.app.save

import org.junit.Assert.assertEquals
import org.junit.Test

class SaveReviewScreenTest {
    @Test fun previewEscapesControlsDirectionAndWhitespace() {
        val original = "a \u202Eb\n\u2069".toCharArray()
        val preview = escapePasswordForPreview(original)
        try {
            assertEquals("a\\u{20}\\u{202E}b\\u{A}\\u{2069}", String(preview))
            assertEquals("a \u202Eb\n\u2069", String(original))
        } finally {
            preview.fill('\u0000')
            original.fill('\u0000')
        }
    }

    @Test fun previewPreservesSupplementaryCharactersAndEscapesUnpairedSurrogates() {
        val input = charArrayOf('x', '\uD83D', '\uDE00', '\uD800')
        val preview = escapePasswordForPreview(input)
        try { assertEquals("x😀\\u{D800}", String(preview)) }
        finally { preview.fill('\u0000'); input.fill('\u0000') }
    }
    @Test fun escapesCannotBeConfusedWithLiteralBackslashText() {
        val invisible = charArrayOf('\u202e')
        val literal = "\\u{202E}".toCharArray()
        val a = escapePasswordForPreview(invisible)
        val b = escapePasswordForPreview(literal)
        val defaultIgnorable = escapePasswordForPreview(charArrayOf('\uFE0F'))
        try {
            assertEquals("\\u{202E}", String(a))
            assertEquals("\\u{5C}u{202E}", String(b))
            assertEquals("\\u{FE0F}", String(defaultIgnorable))
        } finally {
            invisible.fill('\u0000'); literal.fill('\u0000'); a.fill('\u0000'); b.fill('\u0000'); defaultIgnorable.fill('\u0000')
        }
    }

}
