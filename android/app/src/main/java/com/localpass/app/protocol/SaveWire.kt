package com.localpass.app.protocol

import com.localpass.app.crypto.zeroize
import uniffi.localpass_core_ffi.FfiSaveCommand
import uniffi.localpass_core_ffi.FfiSaveReceiptType
import uniffi.localpass_core_ffi.FfiSaveStatus
import uniffi.localpass_core_ffi.MobileFfiException
import uniffi.localpass_core_ffi.decodeSaveCommand as ffiDecodeSaveCommand
import uniffi.localpass_core_ffi.encodeSaveQuoteReply as ffiEncodeSaveQuoteReply
import uniffi.localpass_core_ffi.encodeSaveReceipt as ffiEncodeSaveReceipt
import java.io.Closeable

/** Strict input for the dedicated save session; never used by the fill decoder. */
internal sealed class SaveCommand : Closeable {
    abstract val requestId: ByteArray
    abstract val timestampMs: Long
    override fun close() = Unit

    class Quote(override val requestId: ByteArray, override val timestampMs: Long) : SaveCommand()
    class Control(
        override val requestId: ByteArray,
        override val timestampMs: Long,
        val operationId: ByteArray,
        val cancel: Boolean
    ) : SaveCommand()

    class Password(
        override val requestId: ByteArray,
        override val timestampMs: Long,
        val operationId: ByteArray,
        val origin: String,
        val username: String,
        val mode: String,
        val password: ByteArray
    ) : SaveCommand() {
        override fun close() = password.zeroize()
    }
}

internal object SaveWire {
    fun encodeQuote(requestId: ByteArray, operationId: ByteArray?, ttlMs: Long?): ByteArray {
        require(requestId.size == 16)
        val ready = operationId != null
        require(if (ready) operationId!!.size == 16 && ttlMs != null && ttlMs in 1..120_000 else ttlMs == null)
        return try {
            ffiEncodeSaveQuoteReply(requestId, operationId, ttlMs?.toUInt())
        } catch (error: MobileFfiException) {
            throw IllegalArgumentException(error.message ?: "Invalid save quote", error)
        }
    }

    fun encodeReceipt(type: String, requestId: ByteArray, operationId: ByteArray, status: String): ByteArray {
        val receiptType = when (type) {
            "save_res" -> FfiSaveReceiptType.SAVE_RES
            "save_status_res" -> FfiSaveReceiptType.SAVE_STATUS_RES
            "save_cancel_res" -> FfiSaveReceiptType.SAVE_CANCEL_RES
            else -> throw IllegalArgumentException("Unknown save receipt type: $type")
        }
        val ffiStatus = when (status) {
            "PENDING" -> FfiSaveStatus.PENDING
            "DONE" -> FfiSaveStatus.DONE
            "NOT_SAVED" -> FfiSaveStatus.NOT_SAVED
            "UNKNOWN" -> FfiSaveStatus.UNKNOWN
            else -> throw IllegalArgumentException("Unknown save status: $status")
        }
        return try {
            ffiEncodeSaveReceipt(receiptType, requestId, operationId, ffiStatus)
        } catch (error: MobileFfiException) {
            throw IllegalArgumentException(error.message ?: "Invalid save receipt", error)
        }
    }

    fun decode(bytes: ByteArray): SaveCommand {
        val decoded = try {
            ffiDecodeSaveCommand(bytes)
        } catch (error: MobileFfiException) {
            throw IllegalArgumentException(error.message ?: "Invalid save command", error)
        }
        return when (decoded) {
            is FfiSaveCommand.Quote -> SaveCommand.Quote(
                requestId = decoded.requestId,
                timestampMs = decoded.timestampMs.toLong()
            )
            is FfiSaveCommand.Control -> SaveCommand.Control(
                requestId = decoded.requestId,
                timestampMs = decoded.timestampMs.toLong(),
                operationId = decoded.operationId,
                cancel = decoded.cancel
            )
            is FfiSaveCommand.Password -> SaveCommand.Password(
                requestId = decoded.requestId,
                timestampMs = decoded.timestampMs.toLong(),
                operationId = decoded.operationId,
                origin = decoded.origin,
                username = decoded.username,
                mode = decoded.mode,
                password = decoded.passwordBytes
            )
        }
    }
}
