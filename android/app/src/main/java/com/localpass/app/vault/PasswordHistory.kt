package com.localpass.app.vault

import uniffi.localpass_core_ffi.FfiHistoryValue
import uniffi.localpass_core_ffi.FfiPasswordHistory
import uniffi.localpass_core_ffi.MobileFfiException
import uniffi.localpass_core_ffi.passwordHistoryDecode as ffiPasswordHistoryDecode
import uniffi.localpass_core_ffi.passwordHistoryDisplace as ffiPasswordHistoryDisplace
import uniffi.localpass_core_ffi.passwordHistoryDisplaceStrict as ffiPasswordHistoryDisplaceStrict
import uniffi.localpass_core_ffi.passwordHistoryEncode as ffiPasswordHistoryEncode

/** Runtime-only encrypted payload; never included in fill or LPBK types. */
internal data class HistoryValue(val password: String, val replacedAt: Long) {
    override fun toString(): String = "HistoryValue(password=[REDACTED], replacedAt=$replacedAt)"
}

internal data class PasswordHistory(
    val pinned: HistoryValue? = null,
    val recent: List<HistoryValue> = emptyList()
) {
    init {
        require(recent.size <= 2)
    }

    override fun toString(): String = "PasswordHistory(pinned=${pinned != null}, recentCount=${recent.size})"

    fun displace(active: String, replacement: String, now: Long): PasswordHistory {
        require(now >= 0L)
        return try {
            fromFfi(ffiPasswordHistoryDisplace(toFfi(), active, replacement, now.toULong()))
        } catch (error: MobileFfiException) {
            throw IllegalArgumentException(error.message ?: "Password history exceeds limit", error)
        }
    }

    fun displaceStrict(active: String, replacement: String, now: Long): PasswordHistory? {
        if (now < 0L) return null
        return try {
            ffiPasswordHistoryDisplaceStrict(toFfi(), active, replacement, now.toULong())?.let(::fromFfi)
        } catch (_: MobileFfiException) {
            null
        }
    }

    fun encode(): ByteArray = try {
        ffiPasswordHistoryEncode(toFfi())
    } catch (error: MobileFfiException) {
        throw IllegalArgumentException(error.message ?: "Password history encode failed", error)
    }

    internal fun toFfi(): FfiPasswordHistory = FfiPasswordHistory(
        pinned = pinned?.let { FfiHistoryValue(it.password, it.replacedAt.toULong()) },
        recent = recent.map { FfiHistoryValue(it.password, it.replacedAt.toULong()) }
    )

    companion object {
        const val MAX_HISTORY_BYTES = 4096

        internal fun fromFfi(ffi: FfiPasswordHistory): PasswordHistory = PasswordHistory(
            pinned = ffi.pinned?.let { HistoryValue(it.password, it.replacedAt.toLong()) },
            recent = ffi.recent.map { HistoryValue(it.password, it.replacedAt.toLong()) }
        )

        fun decode(bytes: ByteArray): PasswordHistory = try {
            fromFfi(ffiPasswordHistoryDecode(bytes))
        } catch (error: MobileFfiException) {
            throw IllegalArgumentException(error.message ?: "Invalid password history CBOR", error)
        }
    }
}
