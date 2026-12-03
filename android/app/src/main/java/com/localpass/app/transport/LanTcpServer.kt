package com.localpass.app.transport

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import java.util.concurrent.ConcurrentHashMap
import java.io.Closeable
import java.io.IOException
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket

/**
 * Local LAN TCP server accepting framed Noise sessions from PC Native Helper.
 * Reads the initial 1-byte demultiplex frame (`0x01` = pairing, `0x02` = fill)
 * and delegates to the caller's session handler.
 */
class LanTcpServer(
    private val scope: CoroutineScope,
    private val onSession: suspend (demuxByte: Byte, transport: ReliableFrameTransport) -> Unit
) : Closeable {

    // Save sessions have separate capacity so four armed saves leave eight slots for fill.
    private val connections = Semaphore(12)
    private val saveConnections = Semaphore(4)
    private val clients = ConcurrentHashMap.newKeySet<Socket>()
    private var serverSocket: ServerSocket? = null
    private var acceptJob: Job? = null

    val localPort: Int
        get() = serverSocket?.localPort ?: -1

    fun start(port: Int = DEFAULT_PORT): Int {
        if (serverSocket != null) return localPort
        val socket = ServerSocket().apply {
            reuseAddress = true
            bind(InetSocketAddress(port))
        }
        serverSocket = socket

        acceptJob = scope.launch(Dispatchers.IO) {
            while (isActive && !socket.isClosed) {
                val client: Socket = try {
                    socket.accept()
                } catch (_: IOException) {
                    break
                }
                if (!connections.tryAcquire()) {
                    client.close()
                    continue
                }
                clients.add(client)
                launch(Dispatchers.IO) {
                    try {
                        handleClient(client)
                    } finally {
                        clients.remove(client)
                        client.close()
                        connections.release()
                    }
                }

            }
        }
        return socket.localPort
    }

    private suspend fun handleClient(socket: Socket) {
        socket.soTimeout = 10_000
        val transport = FramedStreamTransport(
            input = socket.getInputStream(),
            output = socket.getOutputStream(),
            closeable = socket,
            onApprovalWait = { socket.soTimeout = if (it) 65_000 else 10_000 },
            onReadTimeout = { socket.soTimeout = it.coerceIn(1, 120_000) }
        )
        try {
            socket.tcpNoDelay = true
            val demuxFrame = transport.readFrame()
            if (demuxFrame.size != 1) {
                transport.close()
                return
            }
            val demux = demuxFrame[0]
            if (demux != ProtocolFraming.DEMUX_PAIRING && demux != ProtocolFraming.DEMUX_FILL &&
                demux != ProtocolFraming.DEMUX_SAVE) {
                transport.close()
                return
            }
            if (demux == ProtocolFraming.DEMUX_SAVE) {
                if (!saveConnections.tryAcquire()) return
                try {
                    onSession(demux, transport)
                } finally {
                    saveConnections.release()
                }
            } else {
                onSession(demux, transport)
            }
        } catch (_: Exception) {
            transport.close()
        }
    }

    override fun close() {
        acceptJob?.cancel()
        acceptJob = null
        runCatching { serverSocket?.close() }
        serverSocket = null
        clients.forEach { runCatching { it.close() } }
    }

    companion object {
        const val DEFAULT_PORT = 54321
    }
}
