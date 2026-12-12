package com.localpass.app

import android.app.Application
import android.app.PendingIntent
import android.content.ClipboardManager
import android.content.Intent
import android.content.IntentSender
import android.os.SystemClock
import com.localpass.app.autofill.BrowserAutofillSession
import com.localpass.app.autofill.BrowserSaveReviewActivity
import com.localpass.app.di.AppContainer
import com.localpass.app.save.BrowserSaveCoordinator
import com.localpass.app.save.GeneratedDraftController
import com.localpass.app.save.RemoteSaveCoordinator
import com.localpass.app.transport.BleGattTransport
import com.localpass.app.transport.ListenerSnapshot
import com.localpass.app.transport.NsdAdvertiser
import com.localpass.app.transport.TransportManager
import com.localpass.app.ui.AndroidRecoveryKeyClipboard
import com.localpass.app.ui.RecoveryKeyClipboardController
import com.localpass.app.ui.viewmodel.SettingsRuntimeBridge
import com.localpass.app.vault.PairingStore
import com.localpass.app.vault.VaultEntryMetadata
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.util.Base64
import java.util.concurrent.atomic.AtomicInteger

class LocalPassApplication : Application() {
    internal val container by lazy { AppContainer(this) }
    internal val runtime get() = container.runtime
}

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

/**
 * Application-owned lifecycle facade: UI visibility, idle locking, vault session state, settings and
 * save policy. Transport handling lives in [TransportManager] and fill admission in [FillSessionCoordinator].
 * Lifecycle mutations are made on the main thread.
 */
internal class LocalPassRuntime(
    private val application: LocalPassApplication,
    container: AppContainer,
    private val browserSaveSupported: () -> Boolean = BrowserAutofillSession::isSupportedInBuild,
) : SettingsRuntimeBridge {
    val keystore = container.keystore
    val vaultRepository = container.vaultRepository
    val pairingStore = container.pairingStore
    val surfaceCoordinator = container.surfaceCoordinator
    private val scope = container.appScope
    private val fillSessions = container.fillSessions
    private var focusedWindowOwner: Any? = null
    internal val recoveryKeyClipboard = RecoveryKeyClipboardController(
        AndroidRecoveryKeyClipboard(application.getSystemService(ClipboardManager::class.java)) { focusedWindowOwner != null }, scope
    )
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
    override val savePolicy = _savePolicy.asStateFlow()
    private val _pendingSaves = MutableStateFlow<List<RemoteSaveCoordinator.PendingSummary>>(emptyList())
    val pendingSaves = _pendingSaves.asStateFlow()
    val saveCoordinator: RemoteSaveCoordinator = RemoteSaveCoordinator(
        vault = vaultRepository,
        pairings = pairingStore,
        elapsed = SystemClock::elapsedRealtime,
        wall = System::currentTimeMillis,
        onResolution = { _vault.value = readVaultState() },
        onReviewClosed = { operation -> _reviewClosed.tryEmit(operation) },
        onPendingChanged = { publishPendingSaves() },
        otherActiveCount = { browserSaveCoordinator.activeSlotCount() }
    )
    val browserSaveCoordinator: BrowserSaveCoordinator = BrowserSaveCoordinator(
        vault = vaultRepository,
        pairings = pairingStore,
        elapsed = SystemClock::elapsedRealtime,
        otherActiveCount = { saveCoordinator.activeSlotCount() },
        createReviewIntentSender = ::createBrowserSaveReviewSender,
        onResolution = { _vault.value = readVaultState() },
        onReviewClosed = { token -> _reviewClosed.tryEmit(token) }
    )
    val pendingApproval = fillSessions.pendingApproval
    private val _vault = MutableStateFlow(readVaultState())
    val vault = _vault.asStateFlow()
    private val _settings = MutableStateFlow(ListenerSettings())
    override val settings = _settings.asStateFlow()

    private val transportManager = TransportManager(
        pairingStore = pairingStore,
        vaultRepository = vaultRepository,
        saveCoordinator = saveCoordinator,
        fillSessions = fillSessions,
        scope = scope,
        listenerState = {
            ListenerSnapshot(visible, _settings.value.backgroundListening, _settings.value.experimentalBle, _settings.value.allowDevLocalhost)
        },
        advertiserFactory = { NsdAdvertiser(application) },
        bleFactory = { handler -> BleGattTransport(application, scope, handler) },
    )

    init {
        BrowserAutofillSession.installAdmission(browserSaveCoordinator)
    }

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

    override fun isVaultUnlocked(): Boolean = vault.value.unlocked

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

    override fun setDevLocalhost(enabled: Boolean) {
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

    override fun setPcSaveEnabled(enabled: Boolean) {
        val current = pairingStore.savePolicy()
        updateSavePolicy(enabled, current.browserEnabled && browserSaveSupported(), current.peerKeys)
    }

    override fun setBrowserSaveEnabled(enabled: Boolean) {
        check(!enabled || browserSaveSupported()) { "No supported Android browser in this build." }
        val current = pairingStore.savePolicy()
        updateSavePolicy(current.pcEnabled, enabled, current.peerKeys)
    }

    fun setPeerSaveGrant(pcId: String, enabled: Boolean) {
        val pc = pairingStore.findById(pcId) ?: error("Paired PC not found")
        val key = Base64.getEncoder().encodeToString(pc.pcPub)
        val current = pairingStore.savePolicy()
        val nextPeers = if (enabled) current.peerKeys + key else current.peerKeys - key
        updateSavePolicy(current.pcEnabled, current.browserEnabled && browserSaveSupported(), nextPeers)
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
            transportManager.closeAllSaveSessions()
        } else {
            val revokedKeys = before.peerKeys - after.peerKeys
            for (encoded in revokedKeys) {
                runCatching { Base64.getDecoder().decode(encoded) }.getOrNull()?.let { saveCoordinator.revoke(it) }
                transportManager.closeSaveSessionsForPeer(encoded)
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
                    transportManager.closeSaveSessionsForPeer(Base64.getEncoder().encodeToString(publicKey))
                }
            }
        } finally {
            fillSessions.cancelMatchingPeer(pcId, publicKey)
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
            fillSessions.cancelAll("Listener stopped")
            transportManager.stopAll()
            return
        }
        if (!transportManager.ensureListening(settings.value.experimentalBle)) {
            _settings.update { it.copy(experimentalBle = false) }
        }
    }
}
