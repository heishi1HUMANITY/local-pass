package com.localpass.app.transport

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.Closeable
import java.io.DataInputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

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

    fun encodeFrame(payload: ByteArray): ByteArray {
        require(payload.isNotEmpty() && payload.size <= MAX_FRAME_BYTES) {
            "Frame payload length ${payload.size} out of bounds (1..$MAX_FRAME_BYTES)"
        }
        val out = ByteArray(4 + payload.size)
        ByteBuffer.wrap(out, 0, 4).order(ByteOrder.BIG_ENDIAN).putInt(payload.size)
        System.arraycopy(payload, 0, out, 4, payload.size)
        return out
    }

    fun decodeFrameLength(header4: ByteArray): Int {
        require(header4.size == 4) { "Expected 4-byte length header" }
        val lenLong = ByteBuffer.wrap(header4).order(ByteOrder.BIG_ENDIAN).int.toLong() and 0xFFFFFFFFL
        if (lenLong == 0L || lenLong > MAX_FRAME_BYTES.toLong()) {
            throw IOException("Invalid frame length: $lenLong (must be 1..$MAX_FRAME_BYTES)")
        }
        return lenLong.toInt()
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
 * BLE GATT chunking & reassembly per spec/protocol.md Section 1.5:
 * Chunk layout: `[u8 flags][u16 BE seq][chunk_payload]`
 * - `flags & 0x01`: START
 * - `flags & 0x02`: END
 * - `mtu >= 20`, max chunk payload = `mtu - 3`
 * - Reassembles the exact `[u32 BE frame_len][frame_payload]` stream and enforces `MAX_FRAME_BYTES`.
 */
object BleChunkCodec {
    const val HEADER_BYTES = 3
    const val MIN_MTU = 20
    const val FLAG_START: Byte = 0x01
    const val FLAG_END: Byte = 0x02

    fun chunkFramePayload(framePayload: ByteArray, mtu: Int): List<ByteArray> {
        val framed = ProtocolFraming.encodeFrame(framePayload)
        return chunkRawStream(framed, mtu)
    }

    fun chunkRawStream(framedBytes: ByteArray, mtu: Int): List<ByteArray> {
        require(mtu >= MIN_MTU) { "BLE MTU must be >= $MIN_MTU (got $mtu)" }
        require(framedBytes.isNotEmpty()) { "Cannot chunk empty stream" }
        val maxPayload = mtu - HEADER_BYTES
        val totalChunks = (framedBytes.size + maxPayload - 1) / maxPayload
        require(totalChunks <= 65535) { "Too many BLE chunks: $totalChunks" }

        val chunks = ArrayList<ByteArray>(totalChunks)
        var offset = 0
        for (seq in 0 until totalChunks) {
            val end = minOf(offset + maxPayload, framedBytes.size)
            val sliceLen = end - offset
            var flags = 0
            if (seq == 0) flags = flags or FLAG_START.toInt()
            if (seq == totalChunks - 1) flags = flags or FLAG_END.toInt()

            val packet = ByteArray(HEADER_BYTES + sliceLen)
            packet[0] = flags.toByte()
            packet[1] = ((seq ushr 8) and 0xFF).toByte()
            packet[2] = (seq and 0xFF).toByte()
            System.arraycopy(framedBytes, offset, packet, HEADER_BYTES, sliceLen)
            chunks.add(packet)
            offset = end
        }
        return chunks
    }
}

class BleFrameReassembler {
    private var inProgress = false
    private var expectedSeq = 0
    private val buffer = ArrayList<Byte>()

    @Synchronized
    fun reset() {
        inProgress = false
        expectedSeq = 0
        buffer.clear()
    }

    /**
     * Feeds one BLE chunk `[u8 flags][u16 BE seq][payload]`.
     * Returns the complete frame payload once END is received and validated, or null if more chunks are needed.
     */
    @Synchronized
    fun feedChunk(packet: ByteArray): ByteArray? {
        require(packet.size > BleChunkCodec.HEADER_BYTES) {
            "BLE chunk too short: ${packet.size} bytes"
        }
        val flags = packet[0].toInt() and 0xFF
        val seq = ((packet[1].toInt() and 0xFF) shl 8) or (packet[2].toInt() and 0xFF)
        val isStart = (flags and BleChunkCodec.FLAG_START.toInt()) != 0
        val isEnd = (flags and BleChunkCodec.FLAG_END.toInt()) != 0

        if (isStart) {
            reset()
            inProgress = true
            expectedSeq = 0
        }
        if (!inProgress) {
            throw IOException("Received non-START BLE chunk without active frame")
        }
        if (seq != expectedSeq) {
            reset()
            throw IOException("Unexpected BLE chunk seq=$seq (expected $expectedSeq)")
        }
        expectedSeq = (expectedSeq + 1) and 0xFFFF

        val payloadLen = packet.size - BleChunkCodec.HEADER_BYTES
        if (buffer.size + payloadLen > 4 + ProtocolFraming.MAX_FRAME_BYTES) {
            reset()
            throw IOException("BLE reassembly exceeded MAX_FRAME_BYTES")
        }
        for (i in BleChunkCodec.HEADER_BYTES until packet.size) {
            buffer.add(packet[i])
        }

        if (!isEnd) {
            return null
        }

        val raw = ByteArray(buffer.size) { idx -> buffer[idx] }
        reset()

        if (raw.size < 4) {
            throw IOException("Reassembled BLE frame missing 4-byte length prefix")
        }
        val declaredLen = ProtocolFraming.decodeFrameLength(raw.copyOfRange(0, 4))
        if (raw.size - 4 != declaredLen) {
            throw IOException("Reassembled BLE length mismatch: declared=$declaredLen actual=${raw.size - 4}")
        }
        return raw.copyOfRange(4, raw.size)
    }
}
