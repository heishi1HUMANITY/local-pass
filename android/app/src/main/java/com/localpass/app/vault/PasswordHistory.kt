package com.localpass.app.vault

import co.nstant.`in`.cbor.CborDecoder
import co.nstant.`in`.cbor.CborEncoder
import co.nstant.`in`.cbor.model.Array as CborArray
import co.nstant.`in`.cbor.model.Map as CborMap
import co.nstant.`in`.cbor.model.UnicodeString
import co.nstant.`in`.cbor.model.UnsignedInteger
import com.localpass.app.crypto.zeroize
import java.io.ByteArrayOutputStream

/** Runtime-only encrypted payload; never included in fill or LPBK types. */
internal data class HistoryValue(val password: String, val replacedAt: Long) {
    override fun toString(): String = "HistoryValue(password=[REDACTED], replacedAt=$replacedAt)"
}
internal data class PasswordHistory(val pinned: HistoryValue? = null, val recent: List<HistoryValue> = emptyList()) {
    init { require(recent.size <= 2) }
    override fun toString(): String = "PasswordHistory(pinned=${pinned != null}, recentCount=${recent.size})"

    fun displace(active: String, replacement: String, now: Long): PasswordHistory {
        if (active == replacement) return this
        require(now >= 0)
        val value = HistoryValue(active, now)
        var result = if (pinned == null) copy(pinned = value) else if (active == pinned.password) this else
            copy(recent = (recent.filterNot { it.password == active } + value).takeLast(2))
        while (result.encodedSize() > MAX_HISTORY_BYTES && result.recent.isNotEmpty()) {
            result = result.copy(recent = result.recent.drop(1))
        }
        require(result.encodedSize() <= MAX_HISTORY_BYTES) { "Password history exceeds limit" }
        return result
    }

    fun displaceStrict(active: String, replacement: String, now: Long): PasswordHistory? {
        if (active == replacement) return this
        if (now < 0) return null
        val value = HistoryValue(active, now)
        var proposed = if (pinned == null) {
            copy(pinned = value)
        } else if (active == pinned.password) {
            this
        } else {
            copy(recent = (recent.filterNot { it.password == active } + value).takeLast(2))
        }
        while (proposed.encodedSize() > MAX_HISTORY_BYTES && proposed.recent.isNotEmpty()) {
            proposed = proposed.copy(recent = proposed.recent.drop(1))
        }
        val encoded = proposed.encode()
        val withinLimit = try {
            encoded.size <= MAX_HISTORY_BYTES
        } finally {
            encoded.zeroize()
        }
        if (!withinLimit) return null
        if (proposed.recent.size > 2) return null
        val pinnedPreserved = if (pinned != null) {
            proposed.pinned == pinned
        } else {
            proposed.pinned == value
        }
        if (!pinnedPreserved) return null
        val activePreserved = proposed.pinned?.password == active || proposed.recent.any { it.password == active }
        if (!activePreserved) return null
        return proposed
    }

    private fun encodedSize(): Int {
        val bytes = encode()
        return try { bytes.size } finally { bytes.zeroize() }
    }

    fun encode(): ByteArray {
        val map = CborMap()
        pinned?.let { map.put(UnicodeString("pinned"), encodeValue(it)) }
        val array = CborArray()
        recent.forEach { array.add(encodeValue(it)) }
        map.put(UnicodeString("recent"), array)
        val output = ZeroizingByteArrayOutputStream()
        return try {
            CborEncoder(output).encode(map)
            output.toByteArray()
        } finally {
            output.clear()
        }
    }

    companion object {
        const val MAX_HISTORY_BYTES = 4096
        private fun encodeValue(value: HistoryValue) = CborMap().apply {
            put(UnicodeString("password"), UnicodeString(value.password))
            put(UnicodeString("replaced_at"), UnsignedInteger(value.replacedAt))
        }
        private fun decodeValue(map: CborMap) = HistoryValue(
            (map.get(UnicodeString("password")) as UnicodeString).string,
            (map.get(UnicodeString("replaced_at")) as UnsignedInteger).value.longValueExact()
        )
        fun decode(bytes: ByteArray): PasswordHistory {
            require(bytes.size <= MAX_HISTORY_BYTES)
            val items = CborDecoder.decode(bytes)
            require(items.size == 1 && items[0] is CborMap)
            val map = items[0] as CborMap
            val pinned = (map.get(UnicodeString("pinned")) as? CborMap)?.let(::decodeValue)
            val recent = (map.get(UnicodeString("recent")) as CborArray).dataItems.map { decodeValue(it as CborMap) }
            return PasswordHistory(pinned, recent)
        }
    }
}

internal class ZeroizingByteArrayOutputStream : ByteArrayOutputStream() {
    fun clear() { buf.fill(0); reset() }
}
