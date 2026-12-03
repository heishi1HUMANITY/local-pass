package com.localpass.app.protocol

import co.nstant.`in`.cbor.CborEncoder
import co.nstant.`in`.cbor.model.ByteString
import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.Map as CborMap
import co.nstant.`in`.cbor.model.UnicodeString
import co.nstant.`in`.cbor.model.UnsignedInteger
import java.io.ByteArrayOutputStream
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SaveWireTest {
    private fun encode(map: CborMap): ByteArray = ByteArrayOutputStream().also {
        CborEncoder(it).nonCanonical().encode(listOf<DataItem>(map))
    }.toByteArray()
    private fun quote(): CborMap = CborMap().apply {
        put(UnicodeString("type"), UnicodeString("save_quote_req"))
        put(UnicodeString("request_id"), ByteString(ByteArray(16) { 1 }))
        put(UnicodeString("timestamp_ms"), UnsignedInteger(123))
    }
    @Test fun quoteRoundTripAndStrictFields() {
        val bytes = encode(quote())
        val decoded = SaveWire.decode(bytes)
        assertTrue(decoded is SaveCommand.Quote)
        assertArrayEquals(ByteArray(16) { 1 }, decoded.requestId)
        val bad = quote().apply { put(UnicodeString("unexpected"), UnicodeString("x")) }
        assertTrue(runCatching { SaveWire.decode(encode(bad)) }.isFailure)
        assertTrue(runCatching { SaveWire.decode(bytes + byteArrayOf(0)) }.isFailure)
    }
    @Test fun malformedUtf8IsRejectedButReplacementCharacterIsValid() {
        val valid = quote().apply {
            put(UnicodeString("type"), UnicodeString("save_req"))
            put(UnicodeString("operation_id"), ByteString(ByteArray(16) { 2 }))
            put(UnicodeString("origin"), UnicodeString("https://example.com"))
            put(UnicodeString("top_level_origin"), UnicodeString("https://example.com"))
            put(UnicodeString("mode"), UnicodeString("create"))
            put(UnicodeString("username"), UnicodeString("alice"))
            put(UnicodeString("new_password"), UnicodeString("�"))
        }
        val encoded = encode(valid)
        val good = SaveWire.decode(encoded) as SaveCommand.Password
        assertArrayEquals("�".toByteArray(Charsets.UTF_8), good.password)
        good.close()
        val malformed = encoded.copyOf()
        val marker = "alice".toByteArray()
        val start = malformed.indices.first { i -> i + marker.size <= malformed.size &&
            marker.indices.all { j -> malformed[i + j] == marker[j] } }
        malformed[start] = 0xff.toByte()
        assertTrue(runCatching { SaveWire.decode(malformed) }.isFailure)
    }

    @Test fun duplicateMapKeysAreRejected() {
        val encoded = encode(quote())
        // Append a second encoded `type` pair to the definite-length map.
        val duplicate = encoded.copyOf().apply { this[0] = 0xa4.toByte() } +
            byteArrayOf(0x64, 0x74, 0x79, 0x70, 0x65, 0x61, 0x78)
        assertTrue(runCatching { SaveWire.decode(duplicate) }.isFailure)
    }
    @Test fun candidateIsCanonicalAndCleared() {
        val candidate = quote().apply {
            put(UnicodeString("type"), UnicodeString("save_req"))
            put(UnicodeString("operation_id"), ByteString(ByteArray(16) { 2 }))
            put(UnicodeString("origin"), UnicodeString("https://example.com"))
            put(UnicodeString("top_level_origin"), UnicodeString("https://example.com"))
            put(UnicodeString("mode"), UnicodeString("replace"))
            put(UnicodeString("username"), UnicodeString("alice"))
            put(UnicodeString("new_password"), UnicodeString("new secret"))
        }
        val decoded = SaveWire.decode(encode(candidate)) as SaveCommand.Password
        assertArrayEquals("new secret".toByteArray(), decoded.password)
        decoded.close()
        assertTrue(decoded.password.all { it == 0.toByte() })
        candidate.put(UnicodeString("top_level_origin"), UnicodeString("https://other.example"))
        assertTrue(runCatching { SaveWire.decode(encode(candidate)) }.isFailure)
    }

}
