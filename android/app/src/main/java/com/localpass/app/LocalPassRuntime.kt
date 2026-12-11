package com.localpass.app

import android.app.Application
import android.app.PendingIntent
import android.content.Intent
import android.content.ClipboardManager
import android.content.IntentSender
import android.os.SystemClock
import androidx.lifecycle.AndroidViewModel
import com.localpass.app.autofill.BrowserAutofillSession
import com.localpass.app.autofill.BrowserSaveReviewActivity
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
import com.localpass.app.protocol.SaveCommand
import com.localpass.app.protocol.SaveWire
import com.localpass.app.save.BrowserSaveCoordinator
import com.localpass.app.save.GeneratedDraftController
import com.localpass.app.save.RemoteSaveCoordinator
import com.localpass.app.security.SensitiveSurfaceCoordinator
import com.localpass.app.transport.BleGattTransport
import com.localpass.app.transport.LanTcpServer
import com.localpass.app.transport.NsdAdvertiser
import com.localpass.app.transport.ProtocolFraming
import com.localpass.app.transport.ReliableFrameTransport
import com.localpass.app.ui.AndroidRecoveryKeyClipboard
import com.localpass.app.ui.RecoveryKeyClipboardController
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
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File
import java.util.Base64
import java.util.concurrent.atomic.AtomicInteger

class LocalPassApplication : Application() {
    internal val runtime by lazy { LocalPassRuntime(this) }
}

internal enum class SessionTransport { LAN, BLE }

internal class VaultUnlockSession(val epoch: Long? = null)

internal fun focusedWindowAfterChange(current: Any?, owner: Any, hasFocus: Boolean): Any? =
    if (hasFocus) owner else if (current === owner) null else current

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
    internal val savePolicy = runtime.savePolicy
    internal val pendingSaves = runtime.pendingSaves
    internal val reviewClosed = runtime.reviewClosed
    internal val generatedDraft = runtime.generatedDraft
    internal val generatedDraftClosed = runtime.generatedDraftClosed
}

/** Application-owned transports and approval state. Lifecycle mutations are made on the main thread. */
internal class LocalPassRuntime(private val application: LocalPassApplication) {
    val keystore = KeystoreManager(application)
    val vaultRepository = VaultRepository(File(application.filesDir, "vault"))
    val pairingStore = PairingStore(File(application.filesDir, "pairing"), keystore.pairingKeyWrapper())
    val surfaceCoordinator = SensitiveSurfaceCoordinator()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var focusedWindowOwner: Any? = null
    internal val recoveryKeyClipboard = RecoveryKeyClipboardController(
        AndroidRecoveryKeyClipboard(application.getSystemService(ClipboardManager::class.java)) { focusedWindowOwner != null }, scope
    )
    private val replayGuard = ReplayGuard()
    private val saveSessions = mutableMapOf<String, MutableSet<ReliableFrameTransport>>()
    private val browserReviewRequestCodes = AtomicInteger(10_000)
    private val _reviewClosed = MutableSharedFlow<String>(extraBufferCapacity = 16)
    val reviewClosed = _reviewClosed.asSharedFlow()
    private val _generatedDraftClosed = MutableSharedFlow<String>(extraBufferCapacity = 8)
    val generatedDraftClosed = _generatedDraftClosed.asSharedFlow()
    val generatedDraftController = GeneratedDraftController(
        vault = vaultRepository,
        surfaceCoordinator = surfaceCoordinator,
        elapsed = SystemClock::elapsedRealtime,
        onExpiredOrClosed = { reason -> if (reason != null) _generatedDraftClosed.tryEmit(reason) }
    )
    val generatedDraft = generatedDraftController.uiState
    private val _savePolicy = MutableStateFlow(pairingStore.savePolicy())
    val savePolicy = _savePolicy.asStateFlow()
    private val _pendingSaves = MutableStateFlow<List<RemoteSaveCoordinator.PendingSummary>>(emptyList())
    val pendingSaves = _pendingSaves.asStateFlow()
    val saveCoordinator = RemoteSaveCoordinator(
        vault = vaultRepository,
        pairings = pairingStore,
        elapsed = SystemClock::elapsedRealtime,
        wall = System::currentTimeMillis,
        onResolution = { _vault.value = readVaultState() },
        onReviewClosed = { operation -> _reviewClosed.tryEmit(operation) },
        onPendingChanged = { publishPendingSaves() },
        otherActiveCount = { browserActiveSlots() }
    )
    val browserSaveCoordinator = BrowserSaveCoordinator(
        vault = vaultRepository,
        pairings = pairingStore,
        elapsed = SystemClock::elapsedRealtime,
        otherActiveCount = { saveCoordinator.activeSlotCount() },
        createReviewIntentSender = ::createBrowserSaveReviewSender,
        onResolution = { _vault.value = readVaultState() },
        onReviewClosed = { token -> _reviewClosed.tryEmit(token) }
    )
    private val approvalMutex = Mutex()
    private val fillApprovalRegistry = FillApprovalRegistry()
    val pendingApproval = fillApprovalRegistry.pendingApproval
    private val _vault = MutableStateFlow(readVaultState())
    val vault = _vault.asStateFlow()
    private val _settings = MutableStateFlow(ListenerSettings())
    val settings = _settings.asStateFlow()

    init {
        BrowserAutofillSession.installAdmission(browserSaveCoordinator)
    }

    private fun browserActiveSlots(): Int = browserSaveCoordinator.activeSlotCount()

    private fun createBrowserSaveReviewSender(token: String): IntentSender {
        val intent = Intent(application, BrowserSaveReviewActivity::class.java)
            .putExtra(BrowserSaveReviewActivity.EXTRA_TOKEN, token)
        return PendingIntent.getActivity(
            application,
            browserReviewRequestCodes.incrementAndGet(),
            intent,
            PendingIntent.FLAG_ONE_SHOT or PendingIntent.FLAG_IMMUTABLE
        ).intentSender
    }

    private fun publishPendingSaves() {
        val list = saveCoordinator.pendingSummaries()
        _pendingSaves.value = list
        if (list.isEmpty()) {
            LocalPassNotifications.clearPendingSave(application)
        } else if (!visible && settings.value.backgroundListening) {
            LocalPassNotifications.showPendingSave(application)
        }
    }

    private var lan: LanTcpServer? = null
    private var advertiser: NsdAdvertiser? = null
    private var ble: BleGattTransport? = null
    private var idle: Job? = null
    var visible: Boolean = false
        private set

    fun showUi() {
        visible = true
        LocalPassNotifications.clearApproval(application)
        LocalPassNotifications.clearPendingSave(application)
        _savePolicy.value = pairingStore.savePolicy()
        _pendingSaves.value = saveCoordinator.pendingSummaries()
        updateListeners()
        recordInteraction()
    }

    fun hideUi(changingConfigurations: Boolean, pickingFile: Boolean) {
        if (changingConfigurations) return
        visible = false
        if (!pickingFile) lockVault()
        if (settings.value.backgroundListening) {
            if (pendingApproval.value != null) {
                LocalPassNotifications.showApproval(application)
            }
            if (_pendingSaves.value.isNotEmpty()) {
                LocalPassNotifications.showPendingSave(application)
            }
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

    fun onWindowFocusChanged(owner: Any, hasFocus: Boolean) {
        focusedWindowOwner = focusedWindowAfterChange(focusedWindowOwner, owner, hasFocus)
        if (hasFocus) recoveryKeyClipboard.onWindowFocusGained()
    }

    fun lockVault() {
        recoveryKeyClipboard.clearNow()
        idle?.cancel()
        idle = null
        generatedDraftController.discard()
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

    fun setPcSaveEnabled(enabled: Boolean) {
        val current = pairingStore.savePolicy()
        updateSavePolicy(enabled, current.browserEnabled, current.peerKeys)
    }

    fun setBrowserSaveEnabled(enabled: Boolean) {
        val current = pairingStore.savePolicy()
        updateSavePolicy(current.pcEnabled, enabled, current.peerKeys)
    }

    fun setPeerSaveGrant(pcId: String, enabled: Boolean) {
        val pc = pairingStore.findById(pcId) ?: error("Paired PC not found")
        val key = Base64.getEncoder().encodeToString(pc.pcPub)
        val current = pairingStore.savePolicy()
        val nextPeers = if (enabled) current.peerKeys + key else current.peerKeys - key
        updateSavePolicy(current.pcEnabled, current.browserEnabled, nextPeers)
    }

    private fun updateSavePolicy(pcEnabled: Boolean, browserEnabled: Boolean, peerKeys: Set<String>) {
        try {
            pairingStore.updateSavePolicy(vaultRepository, pcEnabled, browserEnabled, peerKeys, ::onSavePolicyRevoked)
        } finally {
            _savePolicy.value = pairingStore.savePolicy()
            _pendingSaves.value = saveCoordinator.pendingSummaries()
        }
    }

    private fun onSavePolicyRevoked(before: PairingStore.SavePolicy, after: PairingStore.SavePolicy) {
        if (before.pcEnabled && !after.pcEnabled) {
            saveCoordinator.revokeAll()
            saveSessions.values.flatten().forEach { runCatching { it.close() } }
            saveSessions.clear()
        } else {
            val revokedKeys = before.peerKeys - after.peerKeys
            for (encoded in revokedKeys) {
                runCatching { Base64.getDecoder().decode(encoded) }.getOrNull()?.let { saveCoordinator.revoke(it) }
                saveSessions.remove(encoded)?.forEach { runCatching { it.close() } }
            }
        }
        if (before.browserEnabled != after.browserEnabled) {
            browserSaveCoordinator.onPolicyChanged(after.browserEnabled)
        }
    }

    fun removePairedPc(pcId: String) {
        val publicKey = pairingStore.findById(pcId)?.pcPub?.copyOf()
        try {
            pairingStore.removePairedPc(vaultRepository, pcId) { before, after ->
                onSavePolicyRevoked(before, after)
                if (publicKey != null) {
                    saveCoordinator.revoke(publicKey)
                    val key = Base64.getEncoder().encodeToString(publicKey)
                    saveSessions.remove(key)?.forEach { runCatching { it.close() } }
                }
            }
        } finally {
            fillApprovalRegistry.cancelMatchingPeer(pcId, publicKey)
            _savePolicy.value = pairingStore.savePolicy()
            _pendingSaves.value = saveCoordinator.pendingSummaries()
            updateListeners()
        }
    }

    private fun readVaultState(previousSession: VaultUnlockSession? = null): VaultSessionState = vaultRepository.withWriterAuthority { VaultSessionState(
        initialized = vaultRepository.isInitialized(),
        unlockSession = if (vaultRepository.isUnlocked()) previousSession?.takeIf { it.epoch == vaultRepository.currentUnlockEpoch() }
            ?: VaultUnlockSession(vaultRepository.currentUnlockEpoch()) else null,
        strongBox = runCatching {
            keystore.forVaultKey(vaultRepository.readDeviceWrap()?.keyId).isStrongBoxBacked()
        }.getOrDefault(false),
        entries = if (vaultRepository.isUnlocked()) vaultRepository.listEntries() else emptyList(),
        generation = vaultRepository.currentGeneration()
    ) }

    private fun updateListeners() {
        if (!visible && !settings.value.backgroundListening) {
            fillApprovalRegistry.cancelAll("Listener stopped")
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
            if (source == SessionTransport.LAN && demux == ProtocolFraming.DEMUX_SAVE) {
                handleSaveSession(transport)
                return
            }
            if (source == SessionTransport.BLE && demux == ProtocolFraming.DEMUX_SAVE) {
                transport.close()
                return
            }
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

                var response = try {
                    transport.awaitingApproval(true)
                    processFillRequest(matchedPc, fillReq)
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
                        val started = SystemClock.elapsedRealtime()
                        val quote = saveCoordinator.quote(matched.pcPub, sessionIdentity, command.requestId, command.timestampMs)
                        val reply = SaveWire.encodeQuote(command.requestId, quote?.operationId, quote?.ttlMs)
                        try { transport.writeFrame(noise.encrypt(reply)) } finally { reply.zeroize() }
                        if (quote == null) return
                        val deadline = started + quote.ttlMs
                        val remaining = deadline - SystemClock.elapsedRealtime()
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
        val surfaceLease = surfaceCoordinator.tryAcquire(SensitiveSurfaceCoordinator.Kind.PC_FILL)
        if (surfaceLease == null) {
            approvalMutex.unlock()
            return FillResponse(req.requestId, FillStatus.DENIED,
                error = "Another protected screen is active")
        }
        val session = PendingApprovalSession(pc.pcId, pc.pcPub, pc.pairedAtEpochSec, req, canonicalOrigin, PendingApprovalUiModel(
            requestIdHex = req.requestId.joinToString("") { "%02x".format(it) },
            pcName = pc.pcName,
            rawOrigin = req.origin,
            rawTopLevelOrigin = req.topLevelOrigin,
            canonicalOrigin = canonicalOrigin,
            isCrossOrigin = false,
            action = req.action
        ), surfaceLease)
        try {
            val denied = withContext(Dispatchers.Main.immediate) {
                if (!visible && !settings.value.backgroundListening) "Listener stopped"
                else if (!fillApprovalRegistry.publishIfAllowed(session) {
                    (visible || settings.value.backgroundListening) && session.isStillPairedWith(pairingStore.findByPublicKey(pc.pcPub))
                }) { if (!visible && !settings.value.backgroundListening) "Listener stopped" else "Paired PC removed" }
                else {
                    if (!visible && settings.value.backgroundListening && pendingApproval.value === session) LocalPassNotifications.showApproval(application)
                    null
                }
            }
            if (denied != null) return FillResponse(req.requestId, FillStatus.DENIED, error = denied)
            return withTimeoutOrNull(req.timeoutMs.coerceIn(1_000L, 60_000L)) { session.deferred.await() }
                ?: FillResponse(req.requestId, FillStatus.EXPIRED, error = "Approval timed out")
        } finally {
            session.deferred.cancel()
            withContext(NonCancellable + Dispatchers.Main.immediate) {
                fillApprovalRegistry.clear(session)
                LocalPassNotifications.clearApproval(application)
            }
            surfaceLease.close()
            approvalMutex.unlock()
        }
    }

}
