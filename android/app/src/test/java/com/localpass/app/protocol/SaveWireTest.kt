package com.localpass.app.protocol

import java.io.ByteArrayOutputStream
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SaveWireTest {
    private fun encodeText(text: String): ByteArray {
        val utf8 = text.toByteArray(Charsets.UTF_8)
        return encodeMajor(3, utf8.size) + utf8
    }

    private fun encodeBytes(bytes: ByteArray): ByteArray =
        encodeMajor(2, bytes.size) + bytes

    private fun encodeUInt(value: Long): ByteArray =
        encodeMajor(0, value.toInt())

    private fun encodeMajor(major: Int, value: Int): ByteArray {
        val prefix = major shl 5
        return when {
            value <= 23 -> byteArrayOf((prefix or value).toByte())
            value <= 0xFF -> byteArrayOf((prefix or 24).toByte(), value.toByte())
            else -> byteArrayOf((prefix or 25).toByte(), (value ushr 8).toByte(), value.toByte())
        }
    }

    private fun encodeMap(entries: List<Pair<String, ByteArray>>): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(encodeMajor(5, entries.size))
        for ((k, v) in entries) {
            out.write(encodeText(k))
            out.write(v)
        }
        return out.toByteArray()
    }

    private fun quoteEntries(): MutableList<Pair<String, ByteArray>> = mutableListOf(
        "type" to encodeText("save_quote_req"),
        "request_id" to encodeBytes(ByteArray(16) { 1 }),
        "timestamp_ms" to encodeUInt(123)
    )

    @Test fun quoteRoundTripAndStrictFields() {
        val bytes = encodeMap(quoteEntries())
        val decoded = SaveWire.decode(bytes)
        assertTrue(decoded is SaveCommand.Quote)
        assertArrayEquals(ByteArray(16) { 1 }, decoded.requestId)
        val bad = quoteEntries().apply { add("unexpected" to encodeText("x")) }
        assertTrue(runCatching { SaveWire.decode(encodeMap(bad)) }.isFailure)
        assertTrue(runCatching { SaveWire.decode(bytes + byteArrayOf(0)) }.isFailure)
    }

    @Test fun malformedUtf8IsRejectedButReplacementCharacterIsValid() {
        val valid = mutableListOf(
            "type" to encodeText("save_req"),
            "request_id" to encodeBytes(ByteArray(16) { 1 }),
            "timestamp_ms" to encodeUInt(123),
            "operation_id" to encodeBytes(ByteArray(16) { 2 }),
            "origin" to encodeText("https://example.com"),
            "top_level_origin" to encodeText("https://example.com"),
            "mode" to encodeText("create"),
            "username" to encodeText("alice"),
            "new_password" to encodeText("\uFFFD")
        )
        val encoded = encodeMap(valid)
        val good = SaveWire.decode(encoded) as SaveCommand.Password
        assertArrayEquals("\uFFFD".toByteArray(Charsets.UTF_8), good.password)
        good.close()
        val malformed = encoded.copyOf()
        val marker = "alice".toByteArray()
        val start = malformed.indices.first { i ->
            i + marker.size <= malformed.size &&
                marker.indices.all { j -> malformed[i + j] == marker[j] }
        }
        malformed[start] = 0xff.toByte()
        assertTrue(runCatching { SaveWire.decode(malformed) }.isFailure)
    }

    @Test fun duplicateMapKeysAreRejected() {
        val encoded = encodeMap(quoteEntries())
        // Append a second encoded `type` pair to the definite-length map.
        val duplicate = encoded.copyOf().apply { this[0] = 0xa4.toByte() } +
            byteArrayOf(0x64, 0x74, 0x79, 0x70, 0x65, 0x61, 0x78)
        assertTrue(runCatching { SaveWire.decode(duplicate) }.isFailure)
    }

    @Test fun candidateIsCanonicalAndCleared() {
        val candidate = mutableListOf(
            "type" to encodeText("save_req"),
            "request_id" to encodeBytes(ByteArray(16) { 1 }),
            "timestamp_ms" to encodeUInt(123),
            "operation_id" to encodeBytes(ByteArray(16) { 2 }),
            "origin" to encodeText("https://example.com"),
            "top_level_origin" to encodeText("https://example.com"),
            "mode" to encodeText("replace"),
            "username" to encodeText("alice"),
            "new_password" to encodeText("new secret")
        )
        val decoded = SaveWire.decode(encodeMap(candidate)) as SaveCommand.Password
        assertArrayEquals("new secret".toByteArray(), decoded.password)
        decoded.close()
        assertTrue(decoded.password.all { it == 0.toByte() })
        candidate[5] = "top_level_origin" to encodeText("https://other.example")
        assertTrue(runCatching { SaveWire.decode(encodeMap(candidate)) }.isFailure)
    }
}
