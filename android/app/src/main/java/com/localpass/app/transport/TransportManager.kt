package com.localpass.app.transport

import android.os.SystemClock
import com.localpass.app.FillSessionCoordinator
import com.localpass.app.crypto.NoiseRole
import com.localpass.app.crypto.NoiseSession
import com.localpass.app.crypto.zeroize
import com.localpass.app.protocol.CborCodec
import com.localpass.app.protocol.FillResponse
import com.localpass.app.protocol.FillStatus
import com.localpass.app.protocol.SaveCommand
import com.localpass.app.protocol.SaveWire
import com.localpass.app.save.RemoteSaveCoordinator
import com.localpass.app.vault.PairedPcRecord
import com.localpass.app.vault.PairingStore
import com.localpass.app.vault.VaultRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.util.Base64

internal enum class SessionTransport { LAN, BLE }

/** What the transports need to know about the UI/runtime at the moment they act. */
internal data class ListenerSnapshot(
    val visible: Boolean,
    val backgroundListening: Boolean,
    val experimentalBle: Boolean,
    val allowDevLocalhost: Boolean,
)

internal typealias SessionHandler = suspend (demuxByte: Byte, transport: ReliableFrameTransport) -> Unit

/**
 * Owns LAN/mDNS/BLE listeners and the per-peer save sessions.
 *
 * Lock ordering: this class takes no monitor of its own. `saveSessions` is only mutated inside
 * [VaultRepository.withWriterAuthority] (the same authority PairingStore policy updates hold), and
 * transports are closed after being removed from the map.
 */
internal class TransportManager(
    private val pairingStore: PairingStore,
    private val vaultRepository: VaultRepository,
    private val saveCoordinator: RemoteSaveCoordinator,
    private val fillSessions: FillSessionCoordinator,
    private val scope: CoroutineScope,
    private val listenerState: () -> ListenerSnapshot,
    private val elapsedRealtime: () -> Long = SystemClock::elapsedRealtime,
    private val lanServerFactory: (SessionHandler) -> LanTcpServer = { handler -> LanTcpServer(scope, handler) },
    private val advertiserFactory: () -> NsdAdvertiser?,
    private val bleFactory: (SessionHandler) -> BleGattTransport,
    private val transitionObserver: com.localpass.app.conformance.RuntimeTransitionListener? = null,
) {
    private var lan: LanTcpServer? = null
    private var advertiser: NsdAdvertiser? = null
    private var ble: BleGattTransport? = null
    private val saveSessions = mutableMapOf<String, MutableSet<ReliableFrameTransport>>()

    fun stopAll() {
        advertiser?.stop()
        advertiser = null
        lan?.close()
        lan = null
        ble?.stop()
        ble = null
    }

    /** Starts the listeners the current settings require. Returns false when BLE was requested but unavailable. */
    fun ensureListening(experimentalBle: Boolean): Boolean {
        if (lan == null) {
            val server = lanServerFactory { demux, transport -> handleIncomingSession(SessionTransport.LAN, demux, transport) }
            val port = runCatching { server.start() }.getOrElse { runCatching { server.start(0) }.getOrDefault(-1) }
            if (port > 0) {
                lan = server
                advertiser = advertiserFactory()?.also { it.start(port, pairingStore.phoneId) }
            }
        }
        var bleAvailable = true
        if (experimentalBle && ble == null) {
            val server = bleFactory { demux, transport -> handleIncomingSession(SessionTransport.BLE, demux, transport) }
            if (runCatching { server.start() }.getOrDefault(false)) ble = server else bleAvailable = false
        } else if (!experimentalBle) {
            ble?.stop()
            ble = null
        }
        return bleAvailable
    }

    fun closeAllSaveSessions() {
        val closing = vaultRepository.withWriterAuthority {
            saveSessions.values.flatten().also { saveSessions.clear() }
        }
        closing.forEach { runCatching { it.close() } }
    }

    fun closeSaveSessionsForPeer(encodedPeerKey: String) {
        val closing = vaultRepository.withWriterAuthority { saveSessions.remove(encodedPeerKey)?.toList().orEmpty() }
        closing.forEach { runCatching { it.close() } }
    }

    internal suspend fun handleIncomingSession(source: SessionTransport, demux: Byte, transport: ReliableFrameTransport) {
        val transportTag = source.name.lowercase()
        val kindTag = when (demux) {
            ProtocolFraming.DEMUX_PAIRING -> "pairing"
            ProtocolFraming.DEMUX_FILL -> "session"
            ProtocolFraming.DEMUX_SAVE -> "save"
            else -> "unknown"
        }
        try {
            if (source == SessionTransport.LAN && demux == ProtocolFraming.DEMUX_SAVE) {
                com.localpass.app.conformance.RuntimeTransitionBus.emitTo(transitionObserver) {
                    com.localpass.app.conformance.RuntimeTransition.TransportDemuxEvaluated(transportTag, kindTag, accepted = true)
                }
                handleSaveSession(transport)
                return
            }
            if (source == SessionTransport.BLE && demux == ProtocolFraming.DEMUX_SAVE) {
                com.localpass.app.conformance.RuntimeTransitionBus.emitTo(transitionObserver) {
                    com.localpass.app.conformance.RuntimeTransition.TransportDemuxEvaluated(transportTag, kindTag, accepted = false)
                }
                transport.close()
                return
            }
            if (demux != ProtocolFraming.DEMUX_FILL) {
                com.localpass.app.conformance.RuntimeTransitionBus.emitTo(transitionObserver) {
                    com.localpass.app.conformance.RuntimeTransition.TransportDemuxEvaluated(transportTag, kindTag, accepted = false)
                }
                transport.close()
                return
            }
            com.localpass.app.conformance.RuntimeTransitionBus.emitTo(transitionObserver) {
                com.localpass.app.conformance.RuntimeTransition.TransportDemuxEvaluated(transportTag, kindTag, accepted = true)
            }

            // Noise_KK_25519_ChaChaPoly_BLAKE2s: PC = Initiator, Phone = Responder
            // Read KK msg 1 -> e, es, ss
            val msg1 = transport.readFrame()
            // Try matching against known paired PCs; each paired PC key is tested
            var matchedPc: PairedPcRecord? = null
            var noiseSession: NoiseSession? = null

            for (pc in pairingStore.listPairedPcs()) {
                val candidate = NoiseSession.createAuthenticatedSession(
                    role = NoiseRole.RESPONDER,
                    localStatic = pairingStore.getPhoneKeyPair(),
                    remoteStaticPub = pc.pcPub
                )
                val decrypted = runCatching { candidate.readMessage(msg1) }.getOrNull()
                if (decrypted != null) {
                    matchedPc = pc
                    noiseSession = candidate
                    break
                }
            }

            if (matchedPc == null || noiseSession == null) {
                transport.close()
                return
            }

            // Complete KK msg 2 <- e, ee, se
            val msg2 = noiseSession.writeMessage(ByteArray(0))
            transport.writeFrame(msg2)
            val session = noiseSession.intoTransport()

            try {
                val fillReqCipher = transport.readFrame()
                val fillReqPlain = session.decrypt(fillReqCipher)
                val fillReq = try {
                    CborCodec.decodeFillRequest(fillReqPlain)
                } finally {
                    fillReqPlain.zeroize()
                }

                var response = try {
                    transport.awaitingApproval(true)
                    val state = listenerState
                    fillSessions.processFillRequest(
                        matchedPc, fillReq,
                        allowDevLocalhost = { state().allowDevLocalhost },
                        isUiVisible = { state().visible },
                        isBackgroundListening = { state().backgroundListening },
                    )
                } finally {
                    transport.awaitingApproval(false)
                }
                if (response.status == FillStatus.APPROVED && pairingStore.findByPublicKey(matchedPc.pcPub)?.let {
                    it.pcId == matchedPc.pcId && it.pairedAtEpochSec == matchedPc.pairedAtEpochSec
                } != true) response = FillResponse(fillReq.requestId, FillStatus.DENIED, error = "Paired PC removed")
                val resBytes = CborCodec.encodeFillResponse(response)
                try {
                    transport.writeFrame(session.encrypt(resBytes))
                } finally {
                    resBytes.zeroize()
                }
            } finally {
                session.zeroize()
            }
        } catch (_: Exception) {
            // Connection closed or failed authentication
        } finally {
            transport.close()
            com.localpass.app.conformance.RuntimeTransitionBus.emitTo(transitionObserver) {
                com.localpass.app.conformance.RuntimeTransition.TransportDisconnected(transportTag)
            }
        }
    }

    /** LAN-only save protocol. Fail-closed via PairingStore policy and coordinator authorization. */
    private suspend fun handleSaveSession(transport: ReliableFrameTransport) {
        val first = transport.readFrame()
        var peer: PairedPcRecord? = null
        var handshake: NoiseSession? = null
        for (pc in pairingStore.listPairedPcs()) {
            val candidate = NoiseSession.createSaveSession(NoiseRole.RESPONDER, pairingStore.getPhoneKeyPair(), pc.pcPub)
            if (runCatching { candidate.readMessage(first) }.isSuccess) {
                peer = pc
                handshake = candidate
                break
            }
        }
        val matched = peer ?: return
        val authenticated = handshake ?: return
        transport.writeFrame(authenticated.writeMessage(ByteArray(0)))
        val noise = authenticated.intoTransport()
        val sessionIdentity = Any()
        val owner = Base64.getEncoder().encodeToString(matched.pcPub)
        var registered = false
        try {
            registered = vaultRepository.withWriterAuthority {
                if (!saveCoordinator.isAuthorized(matched.pcPub)) false
                else { saveSessions.getOrPut(owner) { mutableSetOf() }.add(transport); true }
            }
            if (!registered) return
            val frame = transport.readFrame()
            if (!saveCoordinator.isAuthorized(matched.pcPub)) return
            val plain = noise.decrypt(frame)
            val command = try { SaveWire.decode(plain) } finally { plain.zeroize() }
            command.use {
                when (command) {
                    is SaveCommand.Quote -> {
                        val started = elapsedRealtime()
                        val quote = saveCoordinator.quote(matched.pcPub, sessionIdentity, command.requestId, command.timestampMs)
                        val reply = SaveWire.encodeQuote(command.requestId, quote?.operationId, quote?.ttlMs)
                        try { transport.writeFrame(noise.encrypt(reply)) } finally { reply.zeroize() }
                        if (quote == null) return
                        val deadline = started + quote.ttlMs
                        val remaining = deadline - elapsedRealtime()
                        if (remaining <= 0) return
                        transport.setReadTimeoutMs(remaining.coerceAtMost(120_000).toInt())
                        val expiry = scope.launch(Dispatchers.IO) {
                            delay(remaining)
                            transport.close()
                        }
                        try {
                            val nextFrame = transport.readFrame()
                            if (!saveCoordinator.isAuthorized(matched.pcPub)) return
                            val nextPlain = noise.decrypt(nextFrame)
                            val next = try { SaveWire.decode(nextPlain) } finally { nextPlain.zeroize() }
                            next.use {
                                when (next) {
                                    is SaveCommand.Password -> {
                                        val status = if (next.operationId.contentEquals(quote.operationId))
                                            saveCoordinator.admit(matched.pcPub, sessionIdentity, next)
                                        else RemoteSaveCoordinator.Status.NOT_SAVED
                                        val receipt = SaveWire.encodeReceipt("save_res", next.requestId, next.operationId, status.name)
                                        try { transport.writeFrame(noise.encrypt(receipt)) } finally { receipt.zeroize() }
                                    }
                                    is SaveCommand.Control -> if (next.cancel && next.operationId.contentEquals(quote.operationId)) {
                                        val status = saveCoordinator.cancel(matched.pcPub, next.requestId, next.timestampMs, next.operationId)
                                        val receipt = SaveWire.encodeReceipt("save_cancel_res", next.requestId, next.operationId, status.name)
                                        try { transport.writeFrame(noise.encrypt(receipt)) } finally { receipt.zeroize() }
                                    }
                                    is SaveCommand.Quote -> Unit
                                }
                            }
                        } finally {
                            expiry.cancel()
                        }
                    }
                    is SaveCommand.Control -> {
                        val status = if (command.cancel) saveCoordinator.cancel(matched.pcPub, command.requestId, command.timestampMs, command.operationId)
                            else saveCoordinator.status(matched.pcPub, command.requestId, command.timestampMs, command.operationId)
                        val type = if (command.cancel) "save_cancel_res" else "save_status_res"
                        val receipt = SaveWire.encodeReceipt(type, command.requestId, command.operationId, status.name)
                        try { transport.writeFrame(noise.encrypt(receipt)) } finally { receipt.zeroize() }
                    }
                    is SaveCommand.Password -> {
                        val receipt = SaveWire.encodeReceipt("save_res", command.requestId, command.operationId, "NOT_SAVED")
                        try { transport.writeFrame(noise.encrypt(receipt)) } finally { receipt.zeroize() }
                    }
                }
            }
        } finally {
            saveCoordinator.endSession(sessionIdentity)
            if (registered) vaultRepository.withWriterAuthority {
                saveSessions[owner]?.let { sessions ->
                    sessions.remove(transport)
                    if (sessions.isEmpty()) saveSessions.remove(owner)
                }
            }
            noise.zeroize()
        }
    }
}
