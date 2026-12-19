package com.localpass.app.transport

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import uniffi.localpass_core_ffi.FfiBleChunkCodec
import uniffi.localpass_core_ffi.MobileFfiException
import uniffi.localpass_core_ffi.decodeWireFrameLength as ffiDecodeWireFrameLength
import uniffi.localpass_core_ffi.encodeWireFrame as ffiEncodeWireFrame
import java.io.Closeable
import java.io.DataInputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream

/**
 * Common length-prefixed reliable frame transport abstraction shared by LAN TCP and BLE GATT.
 * Frame format: `[u32 BE len][payload]` with `1 <= len <= MAX_FRAME_BYTES`.
 */
interface ReliableFrameTransport : Closeable {
    suspend fun readFrame(): ByteArray
    suspend fun writeFrame(payload: ByteArray)
    fun awaitingApproval(active: Boolean) {}
    fun setReadTimeoutMs(timeoutMs: Int) {}
}

object ProtocolFraming {
    const val MAX_FRAME_BYTES = 65536
    const val DEMUX_PAIRING: Byte = 0x01
    const val DEMUX_FILL: Byte = 0x02
    const val DEMUX_SAVE: Byte = 0x03

    fun encodeFrame(payload: ByteArray): ByteArray = try {
        ffiEncodeWireFrame(payload)
    } catch (error: MobileFfiException) {
        throw IllegalArgumentException(error.message ?: "Invalid frame payload", error)
    }

    fun decodeFrameLength(header4: ByteArray): Int {
        require(header4.size == 4) { "Expected 4-byte length header" }
        return try {
            ffiDecodeWireFrameLength(header4).toInt()
        } catch (error: MobileFfiException) {
            throw IOException(error.message ?: "Invalid frame length", error)
        }
    }
}

/**
 * Stream-backed [ReliableFrameTransport] for sockets / pipes.
 */
class FramedStreamTransport(
    private val input: InputStream,
    private val output: OutputStream,
    private val closeable: Closeable? = null,
    private val onApprovalWait: (Boolean) -> Unit = {},
    private val onReadTimeout: (Int) -> Unit = {}
) : ReliableFrameTransport {
    private val dataInput = DataInputStream(input)
    private val readMutex = Mutex()
    private val writeMutex = Mutex()

    override suspend fun readFrame(): ByteArray = readMutex.withLock {
        withContext(Dispatchers.IO) {
            val lenBuf = ByteArray(4)
            try {
                dataInput.readFully(lenBuf)
            } catch (e: EOFException) {
                throw IOException("Stream closed while reading frame header", e)
            }
            val length = try {
                ProtocolFraming.decodeFrameLength(lenBuf)
            } catch (e: IOException) {
                close()
                throw e
            }
            val payload = ByteArray(length)
            dataInput.readFully(payload)
            payload
        }
    }

    override suspend fun writeFrame(payload: ByteArray) = writeMutex.withLock {
        val framed = ProtocolFraming.encodeFrame(payload)
        withContext(Dispatchers.IO) {
            output.write(framed)
            output.flush()
        }
    }

    override fun awaitingApproval(active: Boolean) = onApprovalWait(active)
    override fun setReadTimeoutMs(timeoutMs: Int) = onReadTimeout(timeoutMs)

    override fun close() {
        runCatching { closeable?.close() }
        runCatching { input.close() }
        runCatching { output.close() }
    }
}

/**
 * BLE GATT chunking & reassembly backed by Rust `localpass-core::BleChunkCodec`.
 */
object BleChunkCodec {
    const val HEADER_BYTES = 3
    const val MIN_MTU = 20
    const val FLAG_START: Byte = 0x01
    const val FLAG_END: Byte = 0x02

    fun chunkFramePayload(framePayload: ByteArray, mtu: Int): List<ByteArray> {
        require(mtu >= MIN_MTU) { "BLE MTU must be >= $MIN_MTU (got $mtu)" }
        return try {
            FfiBleChunkCodec(mtu.toUInt()).encodeFrame(framePayload)
        } catch (error: MobileFfiException) {
            throw IllegalArgumentException(error.message ?: "Invalid BLE chunk payload", error)
        }
    }
}

class BleFrameReassembler(
    maxChunkSize: Int = ProtocolFraming.MAX_FRAME_BYTES + BleChunkCodec.HEADER_BYTES
) {
    @Volatile
    private var transitionObserver: com.localpass.app.conformance.RuntimeTransitionListener? = null

    internal constructor(
        maxChunkSize: Int = ProtocolFraming.MAX_FRAME_BYTES + BleChunkCodec.HEADER_BYTES,
        transitionObserver: com.localpass.app.conformance.RuntimeTransitionListener
    ) : this(maxChunkSize) {
        this.transitionObserver = transitionObserver
    }
    private val codec = FfiBleChunkCodec(maxChunkSize.coerceAtLeast(BleChunkCodec.MIN_MTU).toUInt())

    @Synchronized
    fun reset() {
        codec.reset()
        com.localpass.app.conformance.RuntimeTransitionBus.emitTo(transitionObserver) {
            com.localpass.app.conformance.RuntimeTransition.BleReassemblerReset
        }
    }

    @Synchronized
    fun feedChunk(packet: ByteArray): ByteArray? {
        require(packet.size > BleChunkCodec.HEADER_BYTES) {
            "BLE chunk too short: ${packet.size} bytes"
        }
        val flags = packet[0].toInt() and 0xFF
        val isStart = (flags and 0x01) != 0
        val isEnd = (flags and 0x02) != 0
        val seq = ((packet[1].toInt() and 0xFF) shl 8) or (packet[2].toInt() and 0xFF)
        return try {
            val completed = codec.pushChunk(packet)
            com.localpass.app.conformance.RuntimeTransitionBus.emitTo(transitionObserver) {
                com.localpass.app.conformance.RuntimeTransition.BleChunkProcessed(
                    isStart = isStart,
                    isEnd = isEnd,
                    seq = seq,
                    validHeader = true,
                    outcome = if (completed != null) "completed" else "accepted"
                )
            }
            completed
        } catch (error: MobileFfiException) {
            com.localpass.app.conformance.RuntimeTransitionBus.emitTo(transitionObserver) {
                com.localpass.app.conformance.RuntimeTransition.BleChunkProcessed(
                    isStart = isStart,
                    isEnd = isEnd,
                    seq = seq,
                    validHeader = true,
                    outcome = "reset"
                )
            }
            throw IOException(error.message ?: "BLE chunk reassembly failed", error)
        }
    }
}
