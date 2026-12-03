package com.localpass.app.protocol

import co.nstant.`in`.cbor.CborDecoder
import co.nstant.`in`.cbor.CborEncoder
import co.nstant.`in`.cbor.model.ByteString
import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.Map as CborMap
import co.nstant.`in`.cbor.model.UnicodeString
import co.nstant.`in`.cbor.model.UnsignedInteger
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction

/** Strict input for the dedicated save session; never used by the fill decoder. */
internal sealed class SaveCommand : Closeable {
    abstract val requestId: ByteArray
    abstract val timestampMs: Long
    override fun close() = Unit
    class Quote(override val requestId: ByteArray, override val timestampMs: Long) : SaveCommand()
    class Control(override val requestId: ByteArray, override val timestampMs: Long,
                  val operationId: ByteArray, val cancel: Boolean) : SaveCommand()
    class Password(override val requestId: ByteArray, override val timestampMs: Long,
                   val operationId: ByteArray, val origin: String, val username: String,
                   val mode: String, val password: ByteArray) : SaveCommand() {
        override fun close() = password.fill(0)
    }
}

internal object SaveWire {
    fun encodeQuote(requestId: ByteArray, operationId: ByteArray?, ttlMs: Long?): ByteArray {
        require(requestId.size == 16)
        val ready = operationId != null
        require(if (ready) operationId!!.size == 16 && ttlMs != null && ttlMs in 1..120_000 else ttlMs == null)
        val map = CborMap().apply {
            put(UnicodeString("type"), UnicodeString("save_quote_res"))
            put(UnicodeString("request_id"), ByteString(requestId))
            put(UnicodeString("status"), UnicodeString(if (ready) "READY" else "NOT_SAVED"))
            if (ready) {
                put(UnicodeString("operation_id"), ByteString(operationId!!))
                put(UnicodeString("ttl_ms"), UnsignedInteger(ttlMs!!))
            }
        }
        return ByteArrayOutputStream().also { CborEncoder(it).nonCanonical().encode(listOf<DataItem>(map)) }.toByteArray()
    }

    fun encodeReceipt(type: String, requestId: ByteArray, operationId: ByteArray, status: String): ByteArray {
        require(type in setOf("save_res", "save_status_res", "save_cancel_res"))
        require(requestId.size == 16 && operationId.size == 16)
        require(status in setOf("PENDING", "DONE", "NOT_SAVED", "UNKNOWN"))
        val map = CborMap().apply {
            put(UnicodeString("type"), UnicodeString(type))
            put(UnicodeString("request_id"), ByteString(requestId))
            put(UnicodeString("operation_id"), ByteString(operationId))
            put(UnicodeString("status"), UnicodeString(status))
        }
        return ByteArrayOutputStream().also { CborEncoder(it).nonCanonical().encode(listOf<DataItem>(map)) }.toByteArray()
    }
    /** Reject malformed UTF-8 and unsupported CBOR before the library constructs Strings. */
    private fun validateFlatFrame(bytes: ByteArray) {
        var at = 0
        fun header(): Pair<Int, Long> {
            require(at < bytes.size)
            val first = bytes[at++].toInt() and 255
            val major = first ushr 5
            val additional = first and 31
            val width = when (additional) { in 0..23 -> 0; 24 -> 1; 25 -> 2; 26 -> 4; 27 -> 8; else -> throw IllegalArgumentException("indefinite CBOR") }
            require(at + width <= bytes.size)
            var value = if (width == 0) additional.toLong() else 0L
            repeat(width) {
                require(value <= (Long.MAX_VALUE ushr 8))
                value = (value shl 8) or (bytes[at++].toLong() and 255)
            }
            return major to value
        }
        val (mapType, count) = header()
        require(mapType == 5 && count in 1..16)
        repeat(count.toInt() * 2) { index ->
            val (type, length) = header()
            require(if (index % 2 == 0) type == 3 else type in setOf(0, 2, 3))
            if (type == 2 || type == 3) {
                require(length <= bytes.size - at)
                val size = length.toInt()
                if (type == 3) {
                    val decoded = Charsets.UTF_8.newDecoder()
                        .onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT)
                        .decode(ByteBuffer.wrap(bytes, at, size))
                    if (decoded.hasArray()) decoded.array().fill(0.toChar())
                }
                at += size
            }
        }
        require(at == bytes.size)
    }

    fun decode(bytes: ByteArray): SaveCommand {
        require(bytes.size in 1..65536)
        validateFlatFrame(bytes)
        val decoder = CborDecoder(ByteArrayInputStream(bytes)).apply {
            setRejectDuplicateKeys(true)
            setMaxPreallocationSize(65536)
        }
        val items = decoder.decode()
        require(items.size == 1 && items[0] is CborMap)
        val map = items[0] as CborMap
        fun text(key: String): String = (map.get(UnicodeString(key)) as? UnicodeString)?.string
            ?: throw IllegalArgumentException("invalid $key")
        fun id(key: String): ByteArray = ((map.get(UnicodeString(key)) as? ByteString)?.bytes
            ?: throw IllegalArgumentException("invalid $key")).also { require(it.size == 16) }.copyOf()
        val type = text("type")
        val expected = when (type) {
            "save_quote_req" -> setOf("type", "request_id", "timestamp_ms")
            "save_status_req", "save_cancel_req" -> setOf("type", "request_id", "timestamp_ms", "operation_id")
            "save_req" -> setOf("type", "request_id", "timestamp_ms", "operation_id", "origin", "top_level_origin", "mode", "username", "new_password")
            else -> throw IllegalArgumentException("invalid save command")
        }
        require(map.keys.map { (it as? UnicodeString)?.string }.toSet() == expected)
        val request = id("request_id")
        val timestamp = (map.get(UnicodeString("timestamp_ms")) as? UnsignedInteger)?.value
            ?: throw IllegalArgumentException("invalid timestamp")
        require(timestamp.bitLength() <= 63)
        val time = timestamp.toLong()
        if (type == "save_quote_req") return SaveCommand.Quote(request, time)
        val operation = id("operation_id")
        if (type != "save_req") return SaveCommand.Control(request, time, operation, type == "save_cancel_req")
        val origin = text("origin")
        val top = text("top_level_origin")
        val validation = OriginMatcher.validateRequestOrigins(origin, top, false)
        require(validation is OriginValidationResult.Valid && validation.origin.canonicalString == origin && top == origin)
        val mode = text("mode")
        require(mode == "create" || mode == "replace")
        val username = text("username")
        require(username.toByteArray(Charsets.UTF_8).size in 1..512 && username.none {
            it.isISOControl() || it in '\u202a'..'\u202e' || it in '\u2066'..'\u2069' || it in "\u061c\u200e\u200f"
        })
        val password = text("new_password").toByteArray(Charsets.UTF_8)
        if (password.size !in 1..1024) { password.fill(0); throw IllegalArgumentException("invalid password") }
        return SaveCommand.Password(request, time, operation, origin, username, mode, password)
    }
}
