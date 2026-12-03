package com.localpass.app

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import com.localpass.app.crypto.KeystoreManager
import com.localpass.app.crypto.NoiseRole
import com.localpass.app.crypto.NoiseSession
import com.localpass.app.crypto.zeroize
import com.localpass.app.protocol.CanonicalOrigin
import com.localpass.app.protocol.CborCodec
import com.localpass.app.protocol.FillRequest
import com.localpass.app.protocol.FillResponse
import com.localpass.app.protocol.FillStatus
import com.localpass.app.protocol.OriginMatcher
import com.localpass.app.protocol.OriginValidationResult
import com.localpass.app.protocol.ReplayCheckResult
import com.localpass.app.protocol.ReplayGuard
import com.localpass.app.transport.BleGattTransport
import com.localpass.app.transport.LanTcpServer
import com.localpass.app.transport.NsdAdvertiser
import com.localpass.app.transport.ProtocolFraming
import com.localpass.app.transport.ReliableFrameTransport
import com.localpass.app.ui.PendingApprovalUiModel
import com.localpass.app.vault.PairedPcRecord
import com.localpass.app.vault.PairingStore
import com.localpass.app.vault.VaultEntryMetadata
import com.localpass.app.vault.VaultRepository
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File

class LocalPassApplication : Application() {
    internal val runtime by lazy { LocalPassRuntime(this) }
}

internal data class PendingApprovalSession(
    val request: FillRequest,
    val canonicalOrigin: CanonicalOrigin,
    val ui: PendingApprovalUiModel,
    val deferred: CompletableDeferred<FillResponse> = CompletableDeferred()
)

internal enum class SessionTransport { LAN, BLE }

internal class VaultUnlockSession

internal data class VaultSessionState(
    val initialized: Boolean,
    val unlockSession: VaultUnlockSession?,
    val strongBox: Boolean,
    val entries: List<VaultEntryMetadata>,
    val generation: Long
) {
    val unlocked: Boolean get() = unlockSession != null
}

internal data class ListenerSettings(
    val backgroundListening: Boolean = false,
    val experimentalBle: Boolean = false,
    val allowDevLocalhost: Boolean = false
)

class MainViewModel(application: Application) : AndroidViewModel(application) {
    internal val runtime = (application as LocalPassApplication).runtime
    internal val pendingApproval = runtime.pendingApproval
    internal val vault = runtime.vault
    internal val settings = runtime.settings
}

/** Application-owned transports and approval state. Lifecycle mutations are made on the main thread. */
internal class LocalPassRuntime(private val application: LocalPassApplication) {
    val keystore = KeystoreManager(application)
    val vaultRepository = VaultRepository(File(application.filesDir, "vault"))
    val pairingStore = PairingStore(File(application.filesDir, "pairing"), keystore.pairingKeyWrapper())
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val replayGuard = ReplayGuard()
    private val approvalMutex = Mutex()
    private val _pendingApproval = MutableStateFlow<PendingApprovalSession?>(null)
    val pendingApproval = _pendingApproval.asStateFlow()
    private val _vault = MutableStateFlow(readVaultState())
    val vault = _vault.asStateFlow()
    private val _settings = MutableStateFlow(ListenerSettings())
    val settings = _settings.asStateFlow()

    private var lan: LanTcpServer? = null
    private var advertiser: NsdAdvertiser? = null
    private var ble: BleGattTransport? = null
    private var idle: Job? = null
    var visible: Boolean = false
        private set

    fun showUi() {
        visible = true
        LocalPassNotifications.clearApproval(application)
        updateListeners()
        recordInteraction()
    }

    fun hideUi(changingConfigurations: Boolean, pickingFile: Boolean) {
        if (changingConfigurations) return
        visible = false
        if (!pickingFile) lockVault()
        if (settings.value.backgroundListening && pendingApproval.value != null) {
            LocalPassNotifications.showApproval(application)
        }
        updateListeners()
    }

    fun recordInteraction() {
        idle?.cancel()
        if (vault.value.unlocked || settings.value.allowDevLocalhost) {
            idle = scope.launch {
                delay(60_000L)
                lockVault()
            }
        }
    }

    fun lockVault() {
        idle?.cancel()
        idle = null
        _settings.update { it.copy(allowDevLocalhost = false) }
        vaultRepository.lock()
        _vault.value = readVaultState()
    }

    fun refreshVault() {
        _vault.value = readVaultState(_vault.value.unlockSession)
        recordInteraction()
    }

    fun setDevLocalhost(enabled: Boolean) {
        _settings.update { it.copy(allowDevLocalhost = enabled) }
        recordInteraction()
    }

    fun setBackgroundListening(enabled: Boolean) {
        _settings.update { it.copy(backgroundListening = enabled) }
        updateListeners()
    }

    fun setExperimentalBle(enabled: Boolean) {
        _settings.update { it.copy(experimentalBle = enabled) }
        updateListeners()
    }

    fun removePairedPc(pcId: String) {
        pairingStore.removePairedPc(vaultRepository, pcId) { _, _ ->
            lan?.close()
            lan = null
        }
        updateListeners()
    }

    private fun readVaultState(previousSession: VaultUnlockSession? = null): VaultSessionState = vaultRepository.withWriterAuthority { VaultSessionState(
        initialized = vaultRepository.isInitialized(),
        unlockSession = if (vaultRepository.isUnlocked()) previousSession ?: VaultUnlockSession() else null,
        strongBox = runCatching {
            keystore.forVaultKey(vaultRepository.readDeviceWrap()?.keyId).isStrongBoxBacked()
        }.getOrDefault(false),
        entries = if (vaultRepository.isUnlocked()) vaultRepository.listEntries() else emptyList(),
        generation = vaultRepository.currentGeneration()
    ) }

    private fun updateListeners() {
        if (!visible && !settings.value.backgroundListening) {
            _pendingApproval.value?.let {
                it.deferred.complete(FillResponse(it.request.requestId, FillStatus.DENIED, error = "Listener stopped"))
            }
            advertiser?.stop()
            advertiser = null
            lan?.close()
            lan = null
            ble?.stop()
            ble = null
            return
        }
        if (lan == null) {
            val server = LanTcpServer(scope) { demux, transport ->
                handleIncomingSession(SessionTransport.LAN, demux, transport)
            }
            val port = runCatching { server.start() }.getOrElse { runCatching { server.start(0) }.getOrDefault(-1) }
            if (port > 0) {
                lan = server
                advertiser = NsdAdvertiser(application).also { it.start(port, pairingStore.phoneId) }
            }
        }
        if (settings.value.experimentalBle && ble == null) {
            val server = BleGattTransport(application, scope) { demux, transport ->
                handleIncomingSession(SessionTransport.BLE, demux, transport)
            }
            if (runCatching { server.start() }.getOrDefault(false)) {
                ble = server
            } else {
                _settings.update { it.copy(experimentalBle = false) }
            }
        } else if (!settings.value.experimentalBle) {
            ble?.stop()
            ble = null
        }
    }

    private suspend fun handleIncomingSession(
        source: SessionTransport,
        demux: Byte,
        transport: ReliableFrameTransport
    ) {
        try {
            if (source == SessionTransport.BLE && demux == ProtocolFraming.DEMUX_SAVE) {
                transport.close()
                return
            }
            // Save sessions are rejected until their authenticated coordinator is installed.
            if (demux != ProtocolFraming.DEMUX_FILL) {
                transport.close()
                return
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

                val response = try {
                    transport.awaitingApproval(true)
                    processFillRequest(matchedPc, fillReq)
                } finally {
                    transport.awaitingApproval(false)
                }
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
        }
    }

    private suspend fun processFillRequest(
        pc: PairedPcRecord,
        req: FillRequest
    ): FillResponse {
        // 1. Replay & clock skew check (±30s, unique 16-byte request_id)
        when (val replay = replayGuard.checkAndRecord(req.requestId, req.timestampMs)) {
            is ReplayCheckResult.Rejected -> {
                return FillResponse(
                    requestId = req.requestId,
                    status = FillStatus.EXPIRED,
                    error = replay.reason
                )
            }
            ReplayCheckResult.Accepted -> Unit
        }

        // 2. Origin & cross-origin iframe validation
        val originResult = OriginMatcher.validateRequestOrigins(
            originRaw = req.origin,
            topLevelOriginRaw = req.topLevelOrigin,
            allowDevLocalhost = settings.value.allowDevLocalhost
        )
        val canonicalOrigin = when (originResult) {
            is OriginValidationResult.Valid -> originResult.origin
            is OriginValidationResult.Rejected -> {
                return FillResponse(
                    requestId = req.requestId,
                    status = originResult.status,
                    error = originResult.reason
                )
            }
        }

        if (!approvalMutex.tryLock()) {
            return FillResponse(req.requestId, FillStatus.DENIED,
                error = "Another approval request is already pending")
        }
        val session = PendingApprovalSession(req, canonicalOrigin, PendingApprovalUiModel(
            requestIdHex = req.requestId.joinToString("") { "%02x".format(it) },
            pcName = pc.pcName,
            rawOrigin = req.origin,
            rawTopLevelOrigin = req.topLevelOrigin,
            canonicalOrigin = canonicalOrigin,
            isCrossOrigin = false,
            action = req.action
        ))
        try {
            withContext(Dispatchers.Main.immediate) {
                _pendingApproval.value = session
                if (!visible && settings.value.backgroundListening) LocalPassNotifications.showApproval(application)
            }
            return withTimeoutOrNull(req.timeoutMs.coerceIn(1_000L, 60_000L)) { session.deferred.await() }
                ?: FillResponse(req.requestId, FillStatus.EXPIRED, error = "Approval timed out")
        } finally {
            session.deferred.cancel()
            withContext(NonCancellable + Dispatchers.Main.immediate) {
                if (_pendingApproval.value === session) {
                    _pendingApproval.value = null
                    LocalPassNotifications.clearApproval(application)
                }
            }
            approvalMutex.unlock()
        }
    }

}
