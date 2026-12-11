package com.localpass.app

import android.Manifest
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.MotionEvent
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import com.localpass.app.crypto.BackupCrypto
import com.localpass.app.crypto.VaultCrypto
import com.localpass.app.crypto.isUnavailableVaultKey
import com.localpass.app.crypto.zeroize
import com.localpass.app.protocol.CanonicalOrigin
import com.localpass.app.protocol.CborCodec
import com.localpass.app.protocol.CredentialPayload
import com.localpass.app.protocol.FillAction
import com.localpass.app.protocol.FillResponse
import com.localpass.app.protocol.FillStatus
import com.localpass.app.protocol.OriginMatcher
import com.localpass.app.protocol.OriginValidationResult
import com.localpass.app.save.GeneratedDraftMetadata
import com.localpass.app.save.GeneratedDraftUiState
import com.localpass.app.save.RemoteSaveCoordinator
import com.localpass.app.save.SaveCandidatePreview
import com.localpass.app.save.SaveRevealController
import com.localpass.app.save.SaveReviewMode
import com.localpass.app.save.SaveReviewScreen
import com.localpass.app.security.SensitiveSurfaceCoordinator
import com.localpass.app.security.SensitiveWindow
import com.localpass.app.ui.AppLanguage
import com.localpass.app.ui.AppPreferences
import com.localpass.app.ui.ApprovalGateScreen
import com.localpass.app.ui.BackupRestoreScreen
import com.localpass.app.ui.GeneratedPasswordScreen
import com.localpass.app.ui.LocalAppStrings
import com.localpass.app.ui.LocalPassScaffold
import com.localpass.app.ui.LocalPassTheme
import com.localpass.app.ui.OnboardingScreen
import com.localpass.app.ui.PasswordHistoryDialog
import com.localpass.app.ui.PasswordHistoryItem
import com.localpass.app.ui.PendingSaveItem
import com.localpass.app.ui.QrPairingScreen
import com.localpass.app.ui.SettingsScreen
import com.localpass.app.ui.VaultRecoveryDialog
import com.localpass.app.ui.VaultScreen
import com.localpass.app.ui.stringsFor
import com.localpass.app.vault.PairedPcRecord
import com.localpass.app.vault.PendingPairingHandshake
import com.localpass.app.vault.VaultEntryMetadata
import com.localpass.app.vault.VaultRepository
import uniffi.localpass_core_ffi.vaultUnwrapDekWithWrapper
import uniffi.localpass_core_ffi.vaultWrapDekWithWrapper
import java.io.File
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.util.UUID
import javax.crypto.Cipher
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext

class MainActivity : FragmentActivity() {
    private val windowFocusOwner = Any()
    private val model by lazy { ViewModelProvider(this)[MainViewModel::class.java] }
    private val runtime get() = model.runtime
    private val keystoreManager get() = runtime.keystore
    private val vaultRepository get() = runtime.vaultRepository
    private val pairingStore get() = runtime.pairingStore
    private val pendingApproval get() = runtime.pendingApproval.value
    private val fillApprovalController = FillApprovalAttemptController {
        accountSelection?.selected?.cancel()
        accountSelection = null
    }

    private data class AccountSelection(
        val session: PendingApprovalSession,
        val entries: List<VaultEntryMetadata>,
        val selected: CompletableDeferred<String?> = CompletableDeferred()
    )

    private class ActiveSaveReview(
        val summary: RemoteSaveCoordinator.PendingSummary,
        val operationIdHex: String,
        val challenge: VaultRepository.AutomaticWriteChallenge,
        val canonicalOrigin: CanonicalOrigin,
        val review: VaultRepository.AutomaticReview,
        val preview: SaveCandidatePreview,
        val lease: SensitiveSurfaceCoordinator.SurfaceLease,
        val revealController: SaveRevealController,
        var prompt: BiometricPrompt? = null,
        var biometricLease: SensitiveSurfaceCoordinator.BiometricLease? = null,
        var finishing: Boolean = false
    )

    private class HistorySession(
        val entry: VaultEntryMetadata,
        val generation: Long,
        val items: List<PasswordHistoryItem>,
        val lease: SensitiveSurfaceCoordinator.SurfaceLease,
        var prompt: BiometricPrompt? = null,
        var biometricLease: SensitiveSurfaceCoordinator.BiometricLease? = null,
        var challenge: VaultRepository.RecoveryChallenge? = null
    )

    private var accountSelection by mutableStateOf<AccountSelection?>(null)
    private var activeSaveReview by mutableStateOf<ActiveSaveReview?>(null)
    private var historySession by mutableStateOf<HistorySession?>(null)
    private var historyBusy by mutableStateOf(false)
    private var pendingHistoryLease: SensitiveSurfaceCoordinator.SurfaceLease? = null
    private var pendingHistoryBiometricLease: SensitiveSurfaceCoordinator.BiometricLease? = null
    private var pendingHistoryPrompt: BiometricPrompt? = null
    private var pendingHistoryChallenge: VaultRepository.RecoveryChallenge? = null
    private val generatedRevealController = SaveRevealController()
    private var activeGeneratedPrompt: BiometricPrompt? = null
    private var generatedSaveInProgress = false

    private var pickingBackupFile = false
    private var vaultOperation by mutableStateOf<Job?>(null)
    private val vaultOperationInProgress get() = vaultOperation != null
    private var recoverableWrap by mutableStateOf<VaultRepository.DeviceWrap?>(null)
    private var recoveryFileUri by mutableStateOf<Uri?>(null)
    private var recoveryGeneration: Long? = null

    private lateinit var uiPrefs: AppPreferences
    private var appLanguage by mutableStateOf(AppLanguage.EN)
    private var showOnboarding by mutableStateOf(false)
    private var startDevicesInScan by mutableStateOf(false)
    private var activeTab by mutableIntStateOf(0)
    private var pairedPcs by mutableStateOf<List<PairedPcRecord>>(emptyList())
    private var pendingPairing by mutableStateOf<PendingPairingHandshake?>(null)
    private var statusMessage by mutableStateOf<String?>(null)
    private var pairingStatus by mutableStateOf<String?>(null)

    private val blePermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { granted ->
        if (granted.values.all { it }) {
            runtime.setExperimentalBle(true)
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        if (granted) LocalPassListenerService.setEnabled(this, true)
    }

    private val recoveryFilePicker = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (recoverableWrap != null) recoveryFileUri = uri
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        SensitiveWindow.protect(window)
        window.decorView.filterTouchesWhenObscured = true

        pairedPcs = pairingStore.listPairedPcs()
        uiPrefs = AppPreferences(File(filesDir, "ui_prefs.json"))
        appLanguage = uiPrefs.loadLanguage()
        if (savedInstanceState != null) {
            showOnboarding = savedInstanceState.getBoolean(KEY_SHOW_ONBOARDING, false)
            activeTab = savedInstanceState.getInt(KEY_ACTIVE_TAB, 0)
            startDevicesInScan = savedInstanceState.getBoolean(KEY_START_DEVICES_SCAN, false)
        } else {
            showOnboarding = !vaultRepository.isInitialized() && !uiPrefs.isOnboardingCompleted()
        }

        lifecycleScope.launch {
            runtime.pendingApproval.collect { current ->
                if (fillApprovalController.hasActiveAttempt && current !== fillApprovalController.activeSession) cancelActiveFillApproval()
            }
        }
        lifecycleScope.launch {
            model.reviewClosed.collect { closedId ->
                val current = activeSaveReview
                if (current != null && current.operationIdHex == closedId && !current.finishing) {
                    closeActiveSaveReview(current, cancelLocally = false)
                    statusMessage = "Pending password save expired or was cancelled."
                }
            }
        }
        lifecycleScope.launch {
            model.generatedDraftClosed.collect { reason ->
                generatedRevealController.remask()
                activeGeneratedPrompt?.cancelAuthentication()
                activeGeneratedPrompt = null
                generatedSaveInProgress = false
                statusMessage = reason
            }
        }

        setContent {
            CompositionLocalProvider(LocalAppStrings provides stringsFor(appLanguage)) {
                LocalPassTheme {
                val approval by model.pendingApproval.collectAsStateWithLifecycle()
                val vault by model.vault.collectAsStateWithLifecycle()
                val settings by model.settings.collectAsStateWithLifecycle()
                val savePolicy by model.savePolicy.collectAsStateWithLifecycle()
                val pendingSaves by model.pendingSaves.collectAsStateWithLifecycle()
                val currentGeneratedDraft by model.generatedDraft.collectAsStateWithLifecycle()
                val activeApproval = approval
                val currentSaveReview = activeSaveReview
                if (activeApproval != null) {
                    ApprovalGateScreen(
                        request = activeApproval.ui,
                        onApproveWithBiometric = { handleApproveFill(activeApproval) },
                        onDeny = {
                            activeApproval.deferred.complete(
                                FillResponse(
                                    requestId = activeApproval.request.requestId,
                                    status = FillStatus.DENIED,
                                    error = "Denied by user"
                                )
                            )
                        }
                    )
                    accountSelection?.takeIf { it.session === activeApproval }?.let { selection ->
                        val dialogStrings = LocalAppStrings.current
                        AlertDialog(
                            onDismissRequest = { selection.selected.complete(null) },
                            title = { Text(dialogStrings.selectAccountTitle) },
                            text = {
                                Column(Modifier.heightIn(max = 360.dp).verticalScroll(rememberScrollState())) {
                                    selection.entries.forEachIndexed { index, entry ->
                                        TextButton(onClick = { selection.selected.complete(entry.entryId) }) {
                                            Text(entry.username.ifBlank { "Account ${index + 1}" })
                                        }
                                    }
                                }
                            },
                            confirmButton = {
                                TextButton(onClick = { selection.selected.complete(null) }) { Text(dialogStrings.cancel) }
                            },
                            properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn)
                        )
                    }
                } else if (currentSaveReview != null) {
                    val mode = if (currentSaveReview.review.mode == VaultRepository.AutomaticWriteMode.CREATE) {
                        SaveReviewMode.CREATE
                    } else {
                        SaveReviewMode.REPLACE
                    }
                    SaveReviewScreen(
                        origin = currentSaveReview.canonicalOrigin,
                        account = currentSaveReview.review.username,
                        source = currentSaveReview.summary.source,
                        operation = mode,
                        preview = currentSaveReview.preview,
                        revealController = currentSaveReview.revealController,
                        onApproveWithBiometric = { approveRemoteSave(currentSaveReview) },
                        onCancel = {
                            closeActiveSaveReview(currentSaveReview, cancelLocally = true)
                            statusMessage = "LocalPass did not save this password."
                        }
                    )
                } else if (currentGeneratedDraft != null) {
                    val draft = currentGeneratedDraft!!
                    GeneratedPasswordScreen(
                        state = draft,
                        revealController = generatedRevealController,
                        onPolicyChange = { policy -> runtime.generatedDraftController.updatePolicy(policy) },
                        onUseInDraft = { runtime.generatedDraftController.useInDraft() },
                        onRegenerate = { runtime.generatedDraftController.regenerate() },
                        onDiscard = {
                            generatedRevealController.remask()
                            runtime.generatedDraftController.discard()
                            statusMessage = "Generated password discarded."
                        },
                        onSaveWithBiometric = { saveGeneratedPassword(draft) }
                    )
                } else {
                    if (showOnboarding) {
                        OnboardingScreen(
                            isVaultInitialized = vault.initialized,
                            pairedPcCount = pairedPcs.size,
                            vaultOperationInProgress = vaultOperationInProgress,
                            statusMessage = statusMessage,
                            onCreateVault = { triggerVaultUnlockOrInit() },
                            onRecoverVault = recoverableWrap?.let {
                                { recoveryGeneration = vaultRepository.currentGeneration(); recoveryFilePicker.launch(arrayOf("*/*")) }
                            },
                            onPairPcNow = {
                                uiPrefs.setOnboardingCompleted(true)
                                showOnboarding = false
                                startDevicesInScan = true
                                activeTab = 1
                            },
                            onEnableAutofill = ::enableNativeAutofill,
                            onFinish = {
                                uiPrefs.setOnboardingCompleted(true)
                                showOnboarding = false
                                activeTab = 0
                            }
                        )
                    } else {
                        LocalPassScaffold(activeTab, onSelectTab = {
                            if (it != 1) startDevicesInScan = false
                            activeTab = it
                        }) {
                            when (activeTab) {
                                0 -> VaultScreen(
                                    isInitialized = vault.initialized,
                                    isUnlocked = vault.unlocked,
                                    isStrongBoxBacked = vault.strongBox,
                                    entries = vault.entries,
                                    statusMessage = statusMessage,
                                    onUnlockVault = { triggerVaultUnlockOrInit() },
                                    vaultOperationInProgress = vaultOperationInProgress,
                                    onRecoverVault = recoverableWrap?.let {
                                        { recoveryGeneration = vaultRepository.currentGeneration(); recoveryFilePicker.launch(arrayOf("*/*")) }
                                    },
                                    onLockVault = {
                                        closeHistorySession()
                                        runtime.lockVault()
                                        statusMessage = "Vault locked."
                                    },
                                    currentGeneration = vaultRepository::currentGeneration,
                                    onAddEntry = { origin, user, pass, totp, sub, generation ->
                                        val result = runCatching {
                                            vaultRepository.addOrUpdateEntry(
                                                rawOrigin = origin,
                                                username = user,
                                                secret = pass,
                                                totpSecret = totp,
                                                allowSubdomains = sub,
                                                allowDevLocalhost = settings.allowDevLocalhost,
                                                expectedGeneration = generation
                                            )
                                        }.onSuccess {
                                            runtime.refreshVault()
                                            statusMessage = "Saved ${it.canonicalOrigin}"
                                        }.onFailure {
                                            if (!vaultRepository.isUnlocked()) runtime.refreshVault()
                                            statusMessage = "Failed: ${it.message}"
                                        }
                                        result.isSuccess
                                    },
                                    onBindEntry = { entryId -> chooseNativeApp(entryId, vault.generation) },
                                    onDeleteEntry = { entryId ->
                                        runCatching { vaultRepository.deleteEntry(entryId, vault.generation) }
                                            .onFailure { statusMessage = "Vault changed; review the updated entries." }
                                        runtime.refreshVault()
                                    },
                                    pendingSaves = pendingSaves.map { PendingSaveItem(toHex(it.operationId), it.source) },
                                    onReviewPendingSave = ::startRemoteSaveReview,
                                    onDismissPendingSave = ::dismissPendingSave,
                                    onEditEntry = ::editVaultEntry,
                                    onOpenPasswordHistory = ::openPasswordHistory,
                                    onOpenGeneratedPassword = ::openGeneratedPassword
                                )

                                1 -> QrPairingScreen(
                                    pairedPcs = pairedPcs,
                                    pendingHandshake = pendingPairing,
                                    pairingStatus = pairingStatus,
                                    onQrScanned = { json -> startQrPairing(json) },
                                    onConfirmSas = { pending -> finishQrPairing(pending, true) },
                                    onCancelSas = { pendingPairing?.let { finishQrPairing(it, false) } },
                                    onRemovePc = { pcId ->
                                        runCatching { runtime.removePairedPc(pcId) }
                                            .onFailure { pairingStatus = "Could not remove the paired PC." }
                                        pairedPcs = pairingStore.listPairedPcs()
                                    },
                                    savePeerKeys = savePolicy.peerKeys,
                                    onSetPeerSaveGrant = { pcId, enabled ->
                                        runCatching { runtime.setPeerSaveGrant(pcId, enabled) }
                                            .onSuccess {
                                                pairingStatus = if (enabled) {
                                                    "Password saving enabled for this PC."
                                                } else {
                                                    "Password saving disabled for this PC."
                                                }
                                            }
                                            .onFailure { error ->
                                                pairingStatus = formatSavePolicyError(error)
                                            }
                                    },
                                    startInScan = startDevicesInScan
                                )

                                2 -> BackupRestoreScreen(
                                    vault = model.vault,
                                    statusMessage = statusMessage,
                                    clipboardController = runtime.recoveryKeyClipboard,
                                    onFilePickerActive = { active ->
                                        pickingBackupFile = active
                                        if (!active && !runtime.visible) {
                                            ContextCompat.getMainExecutor(this@MainActivity).execute {
                                                if (!pickingBackupFile && !runtime.visible) runtime.lockVault()
                                            }
                                        }
                                    },
                                    onExportBackupBytes = { _, _ -> error("Session required") },
                                    onExportBackupBytesWithEpoch = { recoveryKey, passphrase, epoch ->
                                        val requiredEpoch = checkNotNull(epoch) { "Session required" }
                                        val snapshot = vaultRepository.exportSnapshot(expectedUnlockEpoch = requiredEpoch)
                                        BackupCrypto.exportBackup(snapshot, recoveryKey, passphrase)
                                    },
                                    currentGeneration = vaultRepository::currentGeneration,
                                    onImportBackupBytes = { _, _, _, _, _ -> error("Session required") },
                                    onImportBackupBytesWithEpoch = { bytes, recoveryKey, passphrase, merge, generation, epoch ->
                                        val requiredEpoch = checkNotNull(epoch) { "Session required" }
                                        val snapshot = BackupCrypto.restoreBackup(bytes, recoveryKey, passphrase)
                                        currentCoroutineContext().ensureActive()
                                        try {
                                            val count = vaultRepository.importSnapshot(snapshot, merge, generation, expectedUnlockEpoch = requiredEpoch)
                                            withContext(Dispatchers.Main.immediate) { runtime.refreshVault() }
                                            count
                                        } catch (error: VaultRepository.UncertainVaultWriteException) {
                                            withContext(NonCancellable + Dispatchers.Main.immediate) { runtime.refreshVault() }
                                            throw error
                                        }
                                    },
                                    onStatusMessage = { msg -> statusMessage = msg },
                                    onGoToVault = { activeTab = 0 }
                                )

                                3 -> SettingsScreen(
                                    language = appLanguage,
                                    onSelectLanguage = { chosen ->
                                        appLanguage = chosen
                                        uiPrefs.saveLanguage(chosen)
                                    },
                                    backgroundListening = settings.backgroundListening,
                                    pcSaveEnabled = savePolicy.pcEnabled,
                                    browserSaveEnabled = savePolicy.browserEnabled,
                                    experimentalBle = settings.experimentalBle,
                                    allowDevLocalhost = settings.allowDevLocalhost,
                                    onSetBackgroundListening = ::setBackgroundListening,
                                    onSetPcSaveEnabled = { enabled -> updateSavePolicyUi { runtime.setPcSaveEnabled(enabled) } },
                                    onSetBrowserSaveEnabled = { enabled -> updateSavePolicyUi { runtime.setBrowserSaveEnabled(enabled) } },
                                    onSetExperimentalBle = ::setExperimentalBle,
                                    onSetDevLocalhost = runtime::setDevLocalhost,
                                    onEnableAutofill = ::enableNativeAutofill,
                                    onReplayTutorial = { showOnboarding = true },
                                    statusMessage = statusMessage
                                )
                            }
                        }
                        historySession?.let { session ->
                            PasswordHistoryDialog(
                                origin = session.entry.canonicalOrigin,
                                username = session.entry.username,
                                items = session.items,
                                busy = historyBusy,
                                onRestore = { item ->
                                    val action = if (item.pinned) {
                                        VaultRepository.RecoveryAction.RestorePinned
                                    } else {
                                        VaultRepository.RecoveryAction.RestoreRecent(item.recentIndex ?: 0)
                                    }
                                    runHistoryMutation(session, action, "Restore Previous Password")
                                },
                                onResetHistory = {
                                    runHistoryMutation(session, VaultRepository.RecoveryAction.ResetHistory, "Reset Password History")
                                },
                                onDismiss = { closeHistorySession() }
                            )
                        }
                    }
                    recoveryFileUri?.let { uri ->
                        VaultRecoveryDialog(
                            onDismiss = { recoveryFileUri = null },
                            onRestore = { keyText, passphrase -> recoverVault(uri, keyText, passphrase) }
                        )
                    }
                }
            }
            }
        }
    }

    private fun formatSavePolicyError(error: Throwable): String {
        val message = error.message
        return if (!runtime.vault.value.unlocked && message?.contains("Unlock the vault", ignoreCase = true) == true) {
            "Unlock the vault to enable password saving."
        } else {
            message ?: "Could not update password saving settings."
        }
    }

    private fun updateSavePolicyUi(action: () -> Unit) {
        runCatching(action).onFailure { error ->
            statusMessage = formatSavePolicyError(error)
        }
    }

    private fun startRemoteSaveReview(operationIdHex: String) {
        if (activeSaveReview != null) return
        val summary = runtime.pendingSaves.value.firstOrNull { toHex(it.operationId) == operationIdHex }
        if (summary == null) {
            statusMessage = "Pending password save is no longer available."
            return
        }
        val lease = runtime.surfaceCoordinator.tryAcquire(SensitiveSurfaceCoordinator.Kind.SAVE_REVIEW)
        if (lease == null) {
            statusMessage = "Another protected screen is active."
            return
        }
        val challenge = runCatching {
            runtime.saveCoordinator.prepareReview(summary.peer, summary.operationId) { wrap ->
                keystoreManager.forVaultKey(wrap.keyId).createUnwrapCipher(wrap.bytes)
            }
        }.getOrNull()
        if (challenge == null) {
            lease.close()
            statusMessage = "Pending password save expired or is no longer available."
            return
        }
        val review = runCatching { challenge.review() }.getOrNull()
        val canonicalOrigin = review?.let {
            (OriginMatcher.canonicalize(it.origin, allowDevLocalhost = false) as? OriginValidationResult.Valid)?.origin
        }
        if (review == null || canonicalOrigin == null) {
            runtime.saveCoordinator.cancelLocally(summary.peer, summary.operationId)
            challenge.close()
            lease.close()
            statusMessage = "LocalPass did not save this password."
            return
        }
        val preview = SaveCandidatePreview { block ->
            challenge.reviewValue { bytes -> withDecodedChars(bytes, block) }
        }
        activeSaveReview = ActiveSaveReview(
            summary = summary,
            operationIdHex = operationIdHex,
            challenge = challenge,
            canonicalOrigin = canonicalOrigin,
            review = review,
            preview = preview,
            lease = lease,
            revealController = SaveRevealController()
        )
    }

    private fun dismissPendingSave(operationIdHex: String) {
        val summary = runtime.pendingSaves.value.firstOrNull { toHex(it.operationId) == operationIdHex } ?: return
        runtime.saveCoordinator.cancelLocally(summary.peer, summary.operationId)
        statusMessage = "LocalPass did not save this password."
    }

    private fun approveRemoteSave(active: ActiveSaveReview) {
        active.revealController.remask()
        if (activeSaveReview !== active || active.finishing) return
        val bioLease = active.lease.tryAcquireBiometric() ?: return
        active.biometricLease = bioLease
        active.prompt = authenticateBiometric(
            title = "Save Password",
            subtitle = "${active.summary.source} → ${active.canonicalOrigin.canonicalString}",
            cipher = active.challenge.cipher,
            onAuthenticated = { authedCipher ->
                active.biometricLease?.close()
                active.biometricLease = null
                active.prompt = null
                if (activeSaveReview !== active || active.finishing) return@authenticateBiometric
                active.finishing = true
                lifecycleScope.launch {
                    try {
                        val status = withContext(Dispatchers.IO) {
                            runtime.saveCoordinator.finishReview(
                                peer = active.summary.peer,
                                operationId = active.summary.operationId,
                                challenge = active.challenge,
                                authenticatedCipher = authedCipher,
                                serviceConfirmed = true,
                                valueConfirmed = true
                            )
                        }
                        closeActiveSaveReview(active, cancelLocally = false)
                        statusMessage = when (status) {
                            RemoteSaveCoordinator.Status.DONE ->
                                "Password saved to your vault. Unlock your vault to manage logins."
                            RemoteSaveCoordinator.Status.NOT_SAVED, RemoteSaveCoordinator.Status.PENDING ->
                                "LocalPass did not save this password."
                            RemoteSaveCoordinator.Status.UNKNOWN ->
                                "Save outcome is uncertain. Unlock your vault and verify whether the password was saved before retrying."
                        }
                    } finally {
                        active.finishing = false
                        if (activeSaveReview === active) closeActiveSaveReview(active, cancelLocally = false)
                    }
                }
            },
            onError = { error ->
                active.biometricLease?.close()
                active.biometricLease = null
                active.prompt = null
                closeActiveSaveReview(active, cancelLocally = true)
                statusMessage = "LocalPass did not save this password ($error)."
            }
        )
    }

    private fun closeActiveSaveReview(active: ActiveSaveReview, cancelLocally: Boolean) {
        active.revealController.remask()
        active.prompt?.cancelAuthentication()
        active.prompt = null
        active.biometricLease?.close()
        active.biometricLease = null
        if (cancelLocally) {
            runtime.saveCoordinator.cancelLocally(active.summary.peer, active.summary.operationId)
        }
        active.challenge.close()
        active.lease.close()
        if (activeSaveReview === active) activeSaveReview = null
    }

    private fun editVaultEntry(
        entryId: String,
        origin: String,
        username: String,
        newPassword: String?,
        newTotp: String?,
        clearTotp: Boolean,
        allowSubdomains: Boolean,
        generation: Long
    ): Boolean {
        val result = runCatching {
            vaultRepository.updateEntryMetadataAndSecret(
                entryId = entryId, rawOrigin = origin, username = username,
                newSecret = newPassword, newTotpSecret = newTotp, clearTotp = clearTotp,
                allowSubdomains = allowSubdomains,
                allowDevLocalhost = runtime.settings.value.allowDevLocalhost,
                expectedGeneration = generation
            )
        }.onSuccess {
            runtime.refreshVault()
            statusMessage = "Updated ${it.canonicalOrigin}"
        }.onFailure {
            if (!vaultRepository.isUnlocked()) runtime.refreshVault()
            statusMessage = "Failed: ${it.message}"
        }
        return result.isSuccess
    }

    private fun openPasswordHistory(entry: VaultEntryMetadata) {
        if (historySession != null || pendingHistoryLease != null || vaultOperationInProgress) return
        val lease = runtime.surfaceCoordinator.tryAcquire(SensitiveSurfaceCoordinator.Kind.HISTORY_RECOVERY)
        if (lease == null) {
            statusMessage = "Another protected screen is active."
            return
        }
        val generation = vaultRepository.currentGeneration()
        val promptIdentity = Any()
        val challenge = runCatching {
            vaultRepository.prepareRecovery(
                entryId = entry.entryId,
                action = VaultRepository.RecoveryAction.ListHistory,
                expectedGeneration = generation,
                promptIdentity = promptIdentity
            ) { wrap -> keystoreManager.forVaultKey(wrap.keyId).createUnwrapCipher(wrap.bytes) }
        }.getOrElse { error ->
            lease.close()
            statusMessage = "Could not open password history: ${error.message ?: "Vault unavailable"}"
            return
        }
        val bioLease = lease.tryAcquireBiometric()
        if (bioLease == null) {
            challenge.close()
            lease.close()
            statusMessage = "Another biometric prompt is active."
            return
        }
        pendingHistoryLease = lease
        pendingHistoryBiometricLease = bioLease
        pendingHistoryChallenge = challenge
        pendingHistoryPrompt = authenticateBiometric(
            title = "View Password History",
            subtitle = "${entry.canonicalOrigin} — ${entry.username}",
            cipher = challenge.cipher,
            onAuthenticated = { authedCipher ->
                pendingHistoryBiometricLease?.close()
                pendingHistoryBiometricLease = null
                pendingHistoryPrompt = null
                lifecycleScope.launch {
                    val result = withContext(Dispatchers.IO) {
                        vaultRepository.finishRecovery(challenge, promptIdentity, authedCipher)
                    }
                    if (pendingHistoryLease !== lease || !runtime.visible || isFinishing || isDestroyed) {
                        lease.close()
                        return@launch
                    }
                    pendingHistoryChallenge = null
                    pendingHistoryLease = null
                    when (result) {
                        is VaultRepository.RecoveryResult.History -> {
                            historyBusy = false
                            historySession = HistorySession(
                                entry = entry,
                                generation = generation,
                                items = result.options.map { PasswordHistoryItem(it.pinned, it.recentIndex, it.replacedAt) },
                                lease = lease
                            )
                        }
                        else -> {
                            lease.close()
                            statusMessage = "Could not load password history."
                        }
                    }
                }
            },
            onError = { error ->
                pendingHistoryChallenge?.close()
                pendingHistoryChallenge = null
                pendingHistoryBiometricLease?.close()
                pendingHistoryBiometricLease = null
                pendingHistoryPrompt = null
                pendingHistoryLease?.close()
                pendingHistoryLease = null
                statusMessage = "Password history cancelled: $error"
            }
        )
    }

    private fun runHistoryMutation(
        session: HistorySession,
        action: VaultRepository.RecoveryAction,
        title: String
    ) {
        if (historySession !== session || historyBusy) return
        val bioLease = session.lease.tryAcquireBiometric() ?: return
        val promptIdentity = Any()
        val challenge = runCatching {
            vaultRepository.prepareRecovery(
                entryId = session.entry.entryId,
                action = action,
                expectedGeneration = session.generation,
                promptIdentity = promptIdentity
            ) { wrap -> keystoreManager.forVaultKey(wrap.keyId).createUnwrapCipher(wrap.bytes) }
        }.getOrElse { error ->
            bioLease.close()
            statusMessage = "Could not start recovery: ${error.message ?: "Vault unavailable"}"
            return
        }
        historyBusy = true
        session.biometricLease = bioLease
        session.challenge = challenge
        session.prompt = authenticateBiometric(
            title = title,
            subtitle = "${session.entry.canonicalOrigin} — ${session.entry.username}",
            cipher = challenge.cipher,
            onAuthenticated = { authedCipher ->
                session.biometricLease?.close()
                session.biometricLease = null
                session.prompt = null
                lifecycleScope.launch {
                    val result = withContext(Dispatchers.IO) {
                        vaultRepository.finishRecovery(challenge, promptIdentity, authedCipher)
                    }
                    session.challenge = null
                    runtime.refreshVault()
                    if (historySession === session) closeHistorySession()
                    statusMessage = when (result) {
                        VaultRepository.RecoveryResult.Done -> {
                            if (action == VaultRepository.RecoveryAction.ResetHistory) {
                                "Password history cleared. Unlock your vault to continue."
                            } else {
                                "Previous password restored. Unlock your vault to continue."
                            }
                        }
                        VaultRepository.RecoveryResult.NotSaved ->
                            "Password history change was not applied."
                        VaultRepository.RecoveryResult.Unknown ->
                            "Vault write outcome is uncertain. Unlock your vault and verify your login before retrying."
                        is VaultRepository.RecoveryResult.History -> null
                    }
                }
            },
            onError = { error ->
                session.challenge?.close()
                session.challenge = null
                session.biometricLease?.close()
                session.biometricLease = null
                session.prompt = null
                historyBusy = false
                statusMessage = "Action cancelled: $error"
            }
        )
    }

    private fun closeHistorySession() {
        pendingHistoryPrompt?.cancelAuthentication()
        pendingHistoryPrompt = null
        pendingHistoryChallenge?.close()
        pendingHistoryChallenge = null
        pendingHistoryBiometricLease?.close()
        pendingHistoryBiometricLease = null
        pendingHistoryLease?.close()
        pendingHistoryLease = null

        val session = historySession
        if (session != null) {
            session.prompt?.cancelAuthentication()
            session.prompt = null
            session.challenge?.close()
            session.challenge = null
            session.biometricLease?.close()
            session.biometricLease = null
            session.lease.close()
            historySession = null
        }
        historyBusy = false
    }

    private fun remaskSensitiveContent() {
        activeSaveReview?.revealController?.remask()
        generatedRevealController.remask()
    }

    private fun openGeneratedPassword(metadata: GeneratedDraftMetadata) {
        if (!runtime.generatedDraftController.openDraft(metadata)) {
            statusMessage = "Could not open password generator (another protected screen is active or the vault changed)."
        }
    }

    private fun saveGeneratedPassword(state: GeneratedDraftUiState) {
        generatedRevealController.remask()
        if (generatedSaveInProgress) return
        val prepared = runtime.generatedDraftController.prepareSave { wrap ->
            keystoreManager.forVaultKey(wrap.keyId).createUnwrapCipher(wrap.bytes)
        }
        if (prepared == null) {
            statusMessage = "Generated password draft expired or is unavailable."
            return
        }
        activeGeneratedPrompt = authenticateBiometric(
            title = "Save Generated Password",
            subtitle = "${state.metadata.origin.canonicalString} — ${state.metadata.username}",
            cipher = prepared.challenge.cipher,
            onAuthenticated = { authedCipher ->
                activeGeneratedPrompt = null
                generatedSaveInProgress = true
                lifecycleScope.launch {
                    try {
                        val result = withContext(Dispatchers.IO) {
                            runtime.generatedDraftController.finishSave(
                                prepared.challenge,
                                prepared.promptIdentity,
                                authedCipher
                            )
                        }
                        runtime.refreshVault()
                        statusMessage = when (result) {
                            VaultRepository.GeneratedWriteResult.DONE ->
                                "Generated password saved to your vault on this phone. Unlock your vault to manage logins."
                            VaultRepository.GeneratedWriteResult.TARGET_CONFLICT ->
                                "Could not save generated password: target entry changed or a duplicate login exists."
                            VaultRepository.GeneratedWriteResult.HISTORY_CAPACITY_EXCEEDED ->
                                "Could not save generated password: password history capacity exceeded; existing password was kept."
                            VaultRepository.GeneratedWriteResult.STALE_VERSION ->
                                "Could not save generated password: vault changed before confirmation."
                            VaultRepository.GeneratedWriteResult.NOT_SAVED ->
                                "Generated password was not saved (draft expired or cancelled)."
                            VaultRepository.GeneratedWriteResult.UNKNOWN ->
                                "Save outcome is uncertain. Unlock your vault and verify whether the password was saved before retrying."
                        }
                    } finally {
                        generatedSaveInProgress = false
                    }
                }
            },
            onError = { error ->
                activeGeneratedPrompt = null
                runtime.generatedDraftController.cancelBiometric()
                statusMessage = "Biometric confirmation cancelled ($error)."
            }
        )
    }

    private fun setBackgroundListening(enabled: Boolean) {
        if (enabled && Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            LocalPassListenerService.setEnabled(this, enabled)
        }
    }

    private fun setExperimentalBle(enabled: Boolean) {
        if (enabled && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val permissions = arrayOf(Manifest.permission.BLUETOOTH_ADVERTISE, Manifest.permission.BLUETOOTH_CONNECT)
            if (permissions.any { ContextCompat.checkSelfPermission(this, it) != PackageManager.PERMISSION_GRANTED }) {
                blePermissionLauncher.launch(permissions)
                return
            }
        }
        runtime.setExperimentalBle(enabled)
    }

    override fun onStart() {
        super.onStart()
        pickingBackupFile = false
        runtime.showUi()
    }

    override fun onStop() {
        cancelActiveFillApproval()
        remaskSensitiveContent()
        recoveryFileUri = null
        vaultOperation?.cancel()
        activeSaveReview?.takeIf { !it.finishing }?.let { closeActiveSaveReview(it, cancelLocally = true) }
        if (!generatedSaveInProgress) {
            activeGeneratedPrompt?.cancelAuthentication()
            activeGeneratedPrompt = null
            runtime.generatedDraftController.discard()
        }
        closeHistorySession()
        if (!isChangingConfigurations && !pickingBackupFile) runtime.recoveryKeyClipboard.clearNow()
        runtime.hideUi(isChangingConfigurations, pickingBackupFile)
        super.onStop()
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        runtime.onWindowFocusChanged(windowFocusOwner, hasFocus)
        if (!hasFocus) remaskSensitiveContent()
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        runtime.recordInteraction()
    }

    private fun cancelActiveFillApproval() = fillApprovalController.cancelActiveAttempt()

    private fun handleApproveFill(session: PendingApprovalSession) {
        if (!lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED) || !runtime.visible ||
            pendingApproval !== session || !session.deferred.isActive || fillApprovalController.hasActiveAttempt) return
        val requestId = session.request.requestId
        if (vaultOperationInProgress) {
            session.deferred.complete(FillResponse(requestId, FillStatus.DENIED, error = "Vault operation in progress"))
            return
        }
        val (deviceWrap, key, cipher) = try {
            val wrap = vaultRepository.readDeviceWrap()
            if (wrap == null) {
                session.deferred.complete(FillResponse(requestId, FillStatus.NOT_FOUND, error = "Vault not initialized"))
                return
            }
            val vaultKey = keystoreManager.forVaultKey(wrap.keyId)
            Triple(wrap, vaultKey, vaultKey.createUnwrapCipher(wrap.bytes))
        } catch (_: Exception) {
            session.deferred.complete(FillResponse(requestId, FillStatus.DENIED, error = "Vault key unavailable"))
            return
        }

        val bioLease = session.surfaceLease.tryAcquireBiometric() ?: return
        val token = fillApprovalController.begin(session, bioLease)
        val prompt = authenticateBiometric(
            title = "Approve Autofill",
            subtitle = "${session.ui.pcName} → ${session.canonicalOrigin.canonicalString}",
            cipher = cipher,
            onAuthenticated = { activated ->
                fillApprovalController.ifActive(token, session) {
                    if (!lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) {
                        fillApprovalController.finish(token)
                        return@ifActive
                    }
                    fillApprovalController.authenticated(token)
                    val job = lifecycleScope.launch(start = CoroutineStart.LAZY) {
                        try {
                            if (pendingApproval !== session || !session.deferred.isActive || !fillApprovalController.isAttemptActive(token, session)) return@launch
                            val dek = key.unwrapDek(activated, deviceWrap.bytes)
                            fillApprovalController.setDek(token, dek)
                            val response = selectAndRelease(session) { fillApprovalController.copyDekForIo(token) }
                            if (fillApprovalController.isAttemptActive(token, session)) session.deferred.complete(response)
                        } catch (error: CancellationException) {
                            throw error
                        } catch (_: Exception) {
                            if (fillApprovalController.isAttemptActive(token, session)) {
                                session.deferred.complete(FillResponse(requestId, FillStatus.DENIED, error = "Vault unavailable"))
                            }
                        } finally {
                            fillApprovalController.finish(token)
                        }
                    }
                    fillApprovalController.setJob(token, job)
                    job.start()
                }
            },
            onError = { error ->
                fillApprovalController.ifActive(token, session) {
                    fillApprovalController.finish(token)
                    session.deferred.complete(FillResponse(requestId, FillStatus.DENIED, error = error))
                }
            }
        )
        fillApprovalController.setPrompt(token, FillPromptHandle { prompt.cancelAuthentication() })
    }

    private suspend fun selectAndRelease(session: PendingApprovalSession, copyDekForIo: () -> ByteArray?): FillResponse {
        val requestId = session.request.requestId
        val origin = session.canonicalOrigin
        val totp = session.request.action == FillAction.TOTP
        val allowDev = runtime.settings.value.allowDevLocalhost
        if (origin.scheme == "http" && !allowDev) {
            return FillResponse(requestId, FillStatus.DENIED, error = "Development mode expired")
        }
        fun paired() = session.isStillPairedWith(pairingStore.findByPublicKey(session.pcPub))
        fun removed() = FillResponse(requestId, FillStatus.DENIED, error = "Paired PC removed")
        if (!paired()) return removed()
        val matchingDek = copyDekForIo() ?: return FillResponse(requestId, FillStatus.DENIED, error = "Approval cancelled")
        val matches = try { withContext(Dispatchers.IO) {
            try { vaultRepository.findMatchingEntries(matchingDek, origin, allowDev).filter { !totp || it.hasTotp } }
            finally { matchingDek.zeroize() }
        } } finally { matchingDek.zeroize() }
        val target = when (matches.size) {
            0 -> return FillResponse(requestId, FillStatus.NOT_FOUND)
            1 -> matches.single().entryId
            else -> {
                val selection = AccountSelection(session, matches)
                accountSelection = selection
                try {
                    select<String?> {
                        selection.selected.onAwait { it }
                        session.deferred.onJoin { null }
                    }
                } finally {
                    if (accountSelection === selection) accountSelection = null
                    selection.selected.cancel()
                } ?: return FillResponse(requestId, FillStatus.DENIED, error = "Account selection cancelled")
            }
        }
        if (!paired()) return removed()
        if (pendingApproval !== session || !session.deferred.isActive) {
            return FillResponse(requestId, FillStatus.EXPIRED)
        }
        val releaseDek = copyDekForIo() ?: return FillResponse(requestId, FillStatus.DENIED, error = "Approval cancelled")
        val (stillPaired, secret) = try {
            releaseIfStillPaired(session, { pairingStore.findByPublicKey(session.pcPub) }) {
                withContext(Dispatchers.IO) {
                    try {
                        if (!paired()) return@withContext null
                        vaultRepository.releaseCredential(releaseDek, origin, target, runtime.settings.value.allowDevLocalhost)
                    }
                    finally { releaseDek.zeroize() }
                }
            }
        } finally { releaseDek.zeroize() }
        if (!stillPaired || !paired()) return removed()
        if (pendingApproval !== session || !session.deferred.isActive) return FillResponse(requestId, FillStatus.EXPIRED)
        if (secret == null) return FillResponse(requestId, FillStatus.NOT_FOUND)
        val value = if (totp) {
            try {
                secret.totpSecret?.let { VaultRepository.generateTotpCode(it) }
            } catch (_: IllegalArgumentException) {
                null
            } ?: return FillResponse(requestId, FillStatus.NOT_FOUND, error = "No valid TOTP seed")
        } else secret.secret
        return FillResponse(requestId, FillStatus.APPROVED, credential = CredentialPayload(
            username = if (totp) "" else secret.username,
            secret = value,
            maxUseTtlMs = CredentialPayload.DEFAULT_MAX_USE_TTL_MS
        ))
    }

    override fun dispatchTouchEvent(event: MotionEvent): Boolean {
        if (SensitiveWindow.rejectTouch(event, ::remaskSensitiveContent)) return true
        return super.dispatchTouchEvent(event)
    }

    private fun triggerVaultUnlockOrInit() {
        runVaultOperation { surfaceLease ->
            val wrap = vaultRepository.readDeviceWrap()
            try {
                if (wrap == null) {
                    keystoreManager.ensureDeviceKek()
                    val cipher = authenticateVault(
                        surfaceLease,
                        "Initialize LocalPass Vault",
                        "Protect your vault with strong biometrics",
                        keystoreManager.createWrapCipher()
                    )
                    if (!runtime.visible) return@runVaultOperation
                    val dek = VaultCrypto.generateDek()
                    try {
                        vaultRepository.initializeNewVault(
                            dek,
                            vaultWrapDekWithWrapper(keystoreManager.asDeviceKeyWrapper(cipher), dek)
                        )
                    } finally {
                        dek.zeroize()
                    }
                } else {
                    val key = keystoreManager.forVaultKey(wrap.keyId)
                    val cipher = authenticateVault(
                        surfaceLease,
                        "Unlock LocalPass Vault",
                        "Unlock with strong biometrics",
                        key.createUnwrapCipher(wrap.bytes)
                    )
                    if (!runtime.visible) return@runVaultOperation
                    val dek = vaultUnwrapDekWithWrapper(key.asDeviceKeyWrapper(cipher), wrap.bytes)
                    try {
                        vaultRepository.unlockWithDek(dek)
                    } finally {
                        dek.zeroize()
                    }
                }
                recoverableWrap = null
                runtime.refreshVault()
                statusMessage = if (wrap == null) "Vault initialized." else "Vault unlocked."
            } catch (error: Exception) {
                if (wrap == null || !error.isUnavailableVaultKey()) throw error
                runtime.lockVault()
                recoverableWrap = wrap
                statusMessage = "The vault key is unavailable. Restore an encrypted backup to recover your vault."
            }
        }
    }

    private fun recoverVault(uri: Uri, keyText: String, passphrase: String?) {
        val previous = recoverableWrap ?: return
        val generation = recoveryGeneration ?: return
        recoveryGeneration = null
        recoveryFileUri = null
        runVaultOperation { surfaceLease ->
            val snapshot = withContext(Dispatchers.IO) {
                val recoveryKey = BackupCrypto.decodeRecoveryKey(keyText)
                try {
                    val backup = contentResolver.openInputStream(uri)?.use { it.readBytes() }
                        ?: error("Unable to read backup file")
                    BackupCrypto.restoreBackup(backup, recoveryKey, passphrase)
                } finally {
                    recoveryKey.zeroize()
                }
            }
            if (!runtime.visible) return@runVaultOperation
            val keyId = UUID.randomUUID()
            val key = keystoreManager.forVaultKey(keyId)
            var installed = false
            var uncertain = false
            try {
                key.ensureDeviceKek()
                val cipher = authenticateVault(
                    surfaceLease,
                    "Recover LocalPass Vault",
                    "Authorize a new vault key",
                    key.createWrapCipher()
                )
                if (!runtime.visible) return@runVaultOperation
                val count = withContext(Dispatchers.IO) {
                    val dek = VaultCrypto.generateDek()
                    try {
                        vaultRepository.recoverFromSnapshot(previous, snapshot, dek, generation) {
                            VaultRepository.DeviceWrap(
                                vaultWrapDekWithWrapper(key.asDeviceKeyWrapper(cipher), it),
                                keyId
                            )
                        }.also {
                            installed = true
                            // The stored envelope now points only to the new alias.
                            runCatching { keystoreManager.forVaultKey(previous.keyId).deleteDeviceKek() }
                        }
                    } finally {
                        dek.zeroize()
                    }
                }
                statusMessage = "Restored $count entries. Unlock your recovered vault to continue."
            } catch (error: VaultRepository.UncertainVaultWriteException) {
                uncertain = true
                throw error
            } finally {
                if (installed) {
                    recoverableWrap = null
                    uiPrefs.setOnboardingCompleted(true)
                    showOnboarding = false
                    runtime.refreshVault()
                } else if (!uncertain) {
                    runCatching { key.deleteDeviceKek() }
                }
            }
        }
    }

    private fun runVaultOperation(operation: suspend (SensitiveSurfaceCoordinator.SurfaceLease) -> Unit) {
        if (vaultOperationInProgress || fillApprovalController.hasActiveAttempt) return
        val surfaceLease = runtime.surfaceCoordinator.tryAcquire(SensitiveSurfaceCoordinator.Kind.MANUAL_VAULT)
        if (surfaceLease == null) {
            statusMessage = "Another protected screen is active."
            return
        }
        vaultOperation = lifecycleScope.launch(start = CoroutineStart.LAZY) {
            try {
                operation(surfaceLease)
            } catch (error: CancellationException) {
                throw error
            } catch (error: Exception) {
                statusMessage = "Vault operation failed: ${error.message ?: "Vault unavailable"}"
            } finally {
                surfaceLease.close()
                vaultOperation = null
            }
        }
        vaultOperation?.start()
    }

    private suspend fun authenticateVault(
        surfaceLease: SensitiveSurfaceCoordinator.SurfaceLease,
        title: String,
        subtitle: String,
        cipher: Cipher
    ): Cipher = suspendCancellableCoroutine { continuation ->
        val bioLease = surfaceLease.tryAcquireBiometric()
        if (bioLease == null) {
            if (continuation.isActive) continuation.resumeWithException(IllegalStateException("Another biometric prompt is active"))
            return@suspendCancellableCoroutine
        }
        val prompt = authenticateBiometric(
            title,
            subtitle,
            cipher,
            onAuthenticated = { authed ->
                bioLease.close()
                if (continuation.isActive) continuation.resume(authed)
            },
            onError = { err ->
                bioLease.close()
                if (continuation.isActive) continuation.resumeWithException(IllegalStateException(err))
            }
        )
        continuation.invokeOnCancellation {
            ContextCompat.getMainExecutor(this).execute {
                prompt.cancelAuthentication()
                bioLease.close()
            }
        }
    }

    private fun authenticateBiometric(
        title: String,
        subtitle: String,
        cipher: Cipher,
        onAuthenticated: (Cipher) -> Unit,
        onError: (String) -> Unit
    ): BiometricPrompt {
        val executor = ContextCompat.getMainExecutor(this)
        val prompt = BiometricPrompt(
            this,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authedCipher = result.cryptoObject?.cipher
                    if (authedCipher == null) {
                        onError("Biometric CryptoObject cipher missing")
                        return
                    }
                    onAuthenticated(authedCipher)
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    onError(errString.toString())
                }
            }
        )

        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setNegativeButtonText("Cancel")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()

        prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(cipher))
        return prompt
    }

    private fun enableNativeAutofill() {
        val request = android.content.Intent(
            android.provider.Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE,
            android.net.Uri.parse("package:$packageName")
        )
        runCatching { startActivity(request) }.onFailure {
            runCatching { startActivity(android.content.Intent(android.provider.Settings.ACTION_SETTINGS)) }
        }
    }

    private fun chooseNativeApp(entryId: String, generation: Long) {
        val launcher = android.content.Intent(android.content.Intent.ACTION_MAIN)
            .addCategory(android.content.Intent.CATEGORY_LAUNCHER)
        @Suppress("DEPRECATION")
        val apps = packageManager.queryIntentActivities(launcher, 0).distinctBy { it.activityInfo.packageName }
            .filter { it.activityInfo.packageName != packageName }.mapNotNull { app ->
                val binding = com.localpass.app.autofill.installedAppBinding(packageManager, app.activityInfo.packageName)
                    ?: return@mapNotNull null
                val label = app.loadLabel(packageManager).toString().filter {
                    !it.isISOControl() && Character.getType(it) != Character.FORMAT.toInt()
                }
                label to binding
            }.sortedBy { it.first.lowercase() }
        val labels = listOf("Remove association") + apps.map { "${it.first}\n${it.second.packageName}" }
        val dialog = android.app.AlertDialog.Builder(this).setTitle("Choose an Android app")
            .setItems(labels.toTypedArray()) { _, index ->
                val binding = if (index == 0) null else apps[index - 1].second
                if (binding != null && com.localpass.app.autofill.installedAppBinding(packageManager, binding.packageName) != binding) {
                    statusMessage = "The app changed; choose it again."
                } else {
                    runCatching { vaultRepository.setNativeAppBinding(entryId, binding, generation) }
                        .onFailure { statusMessage = "Could not update app association." }
                    runtime.refreshVault()
                }
            }.setNegativeButton("Cancel", null).create()
        dialog.window?.let { SensitiveWindow.protect(it) }
        dialog.setOnShowListener {
            dialog.window?.let { dialogWindow ->
                dialogWindow.callback = SensitiveWindow.guardedCallback(dialogWindow.callback, ::remaskSensitiveContent)
            }
        }
        dialog.show()
    }

    private fun startQrPairing(qrJson: String) {
        if (pendingPairing != null || pairingStatus == "Connecting to PC...") return
        lifecycleScope.launch {
            pairingStatus = "Connecting to PC..."
            runCatching {
                val qr = CborCodec.parsePairingQr(qrJson)
                pairingStore.initiatePairing(qr)
            }.onSuccess { pending ->
                pendingPairing = pending
                pairingStatus = "Verify SAS code on your PC."
                lifecycleScope.launch {
                    kotlinx.coroutines.delay((pending.qrPayload.exp * 1000L - System.currentTimeMillis()).coerceAtLeast(0))
                    if (pendingPairing === pending) {
                        pendingPairing = null
                        pending.close()
                        pairingStatus = "Pairing expired."
                    }
                }
            }.onFailure { err ->
                pairingStatus = "Pairing failed: ${err.message}"
            }
        }
    }

    private fun finishQrPairing(pending: PendingPairingHandshake, confirmed: Boolean) {
        if (pendingPairing !== pending) return
        pendingPairing = null
        lifecycleScope.launch {
            pairingStatus = if (confirmed) "Waiting for PC confirmation..." else "Rejecting pairing..."
            runCatching { pairingStore.finishPairing(pending, confirmed) }
                .onSuccess {
                    pairedPcs = pairingStore.listPairedPcs()
                    pairingStatus = if (confirmed) "Paired with ${pending.qrPayload.pcName}" else "Pairing rejected."
                }
                .onFailure { pairingStatus = "Pairing failed: ${it.message}" }
        }
    }

    private fun toHex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    private fun withDecodedChars(bytes: ByteArray, block: (CharArray) -> Unit) {
        val decoded = Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(bytes))
        val chars = CharArray(decoded.remaining())
        try {
            decoded.get(chars)
            block(chars)
        } finally {
            chars.fill('\u0000')
            if (decoded.hasArray()) decoded.array().fill('\u0000')
        }
    }

    override fun onDestroy() {
        runtime.onWindowFocusChanged(windowFocusOwner, false)
        if (!isChangingConfigurations) runtime.recoveryKeyClipboard.clearNow()
        remaskSensitiveContent()
        cancelActiveFillApproval()
        activeSaveReview?.let { closeActiveSaveReview(it, cancelLocally = !it.finishing) }
        activeGeneratedPrompt?.cancelAuthentication()
        activeGeneratedPrompt = null
        runtime.generatedDraftController.discard()
        closeHistorySession()
        pendingPairing?.close()
        super.onDestroy()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBoolean(KEY_SHOW_ONBOARDING, showOnboarding)
        outState.putInt(KEY_ACTIVE_TAB, activeTab)
        outState.putBoolean(KEY_START_DEVICES_SCAN, startDevicesInScan)
    }

    private companion object {
        const val KEY_SHOW_ONBOARDING = "localpass.showOnboarding"
        const val KEY_ACTIVE_TAB = "localpass.activeTab"
        const val KEY_START_DEVICES_SCAN = "localpass.startDevicesInScan"
    }
}
