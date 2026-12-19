package com.localpass.app

import android.Manifest
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.MotionEvent
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.localpass.app.protocol.CanonicalOrigin
import com.localpass.app.save.SaveReviewMode
import com.localpass.app.save.SaveReviewScreen
import com.localpass.app.security.BiometricAuthCoordinator
import com.localpass.app.security.BiometricAuthenticator
import com.localpass.app.security.SensitiveSurfaceCoordinator
import com.localpass.app.security.SensitiveWindow
import com.localpass.app.ui.AppPreferences
import com.localpass.app.ui.ApprovalGateScreen
import com.localpass.app.ui.BackupRestoreScreen
import com.localpass.app.ui.GeneratedPasswordScreen
import com.localpass.app.ui.LocalAppStrings
import com.localpass.app.ui.LocalPassScaffold
import com.localpass.app.ui.LocalPassTheme
import com.localpass.app.ui.LocalRemaskSensitiveContent
import com.localpass.app.ui.OnboardingScreen
import com.localpass.app.ui.PasswordHistoryDialog
import com.localpass.app.ui.PendingSaveItem
import com.localpass.app.ui.QrPairingScreen
import com.localpass.app.ui.SecureAlertDialog
import com.localpass.app.ui.SettingsScreen
import com.localpass.app.ui.VaultRecoveryDialog
import com.localpass.app.ui.VaultScreen
import com.localpass.app.ui.stringsFor
import com.localpass.app.ui.viewmodel.FillApprovalViewModel
import com.localpass.app.ui.viewmodel.PairingViewModel
import com.localpass.app.ui.viewmodel.SaveViewModel
import com.localpass.app.ui.viewmodel.SettingsViewModel
import com.localpass.app.ui.viewmodel.VaultViewModel
import com.localpass.app.vault.VaultRepository
import java.io.File
import javax.crypto.Cipher

class MainActivity : FragmentActivity() {
    private val windowFocusOwner = Any()
    private val container get() = (application as LocalPassApplication).container
    private val runtime get() = container.runtime
    private val uiStatus get() = container.uiStatus
    private lateinit var uiPrefs: AppPreferences
    private val viewModelProvider by lazy { ViewModelProvider(this, container.viewModelFactory(uiPrefs)) }
    private val vaultViewModel by lazy { viewModelProvider[VaultViewModel::class.java] }
    private val pairingViewModel by lazy { viewModelProvider[PairingViewModel::class.java] }
    private val saveViewModel by lazy { viewModelProvider[SaveViewModel::class.java] }
    private val settingsViewModel by lazy { viewModelProvider[SettingsViewModel::class.java] }
    private val fillApprovalViewModel by lazy { viewModelProvider[FillApprovalViewModel::class.java] }

    private val biometricAuthCoordinator by lazy { BiometricAuthCoordinator(this) }

    /** Binds every prompt to its cipher through a CryptoObject and the caller's surface lease. */
    private val biometricAuthenticator = object : BiometricAuthenticator {
        override fun authenticate(
            title: String,
            subtitle: String,
            cipher: Cipher,
            biometricLease: AutoCloseable?,
            onAuthenticated: (Cipher) -> Unit,
            onError: (String) -> Unit,
        ): FillPromptHandle = biometricAuthCoordinator.authenticate(
            title, subtitle, BiometricPrompt.CryptoObject(cipher), biometricLease, onAuthenticated, onError
        )

        override suspend fun authenticateSuspend(
            surfaceLease: SensitiveSurfaceCoordinator.SurfaceLease,
            title: String,
            subtitle: String,
            cipher: Cipher,
        ): Cipher = biometricAuthCoordinator.authenticateSuspend(
            surfaceLease, title, subtitle, BiometricPrompt.CryptoObject(cipher)
        )
    }

    private var pickingBackupFile = false
    private var recoveryFileUri by mutableStateOf<Uri?>(null)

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
        if (vaultViewModel.recoverableWrap.value != null) recoveryFileUri = uri
    }

    private fun isFillApprovalActive() = fillApprovalViewModel.hasActiveAttempt

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        SensitiveWindow.protect(window)
        window.decorView.filterTouchesWhenObscured = true

        uiPrefs = AppPreferences(File(filesDir, "ui_prefs.json"))
        settingsViewModel.initializeUiState(
            saved = savedInstanceState != null,
            showOnboarding = savedInstanceState?.getBoolean(KEY_SHOW_ONBOARDING, false) ?: false,
            activeTab = savedInstanceState?.getInt(KEY_ACTIVE_TAB, 0) ?: 0,
            startDevicesInScan = savedInstanceState?.getBoolean(KEY_START_DEVICES_SCAN, false) ?: false,
            vaultInitialized = runtime.vaultRepository.isInitialized(),
        )

        setContent {
            val appLanguage by settingsViewModel.appLanguage.collectAsStateWithLifecycle()
            val remask = remember { { remaskSensitiveContent() } }
            CompositionLocalProvider(
                LocalAppStrings provides stringsFor(appLanguage),
                LocalRemaskSensitiveContent provides remask,
            ) {
                LocalPassTheme {
                    val approval by fillApprovalViewModel.pendingApproval.collectAsStateWithLifecycle()
                    val accountSelection by fillApprovalViewModel.accountSelection.collectAsStateWithLifecycle()
                    val vault by vaultViewModel.vault.collectAsStateWithLifecycle()
                    val vaultBusy by vaultViewModel.vaultOperationInProgress.collectAsStateWithLifecycle()
                    val recoverableWrap by vaultViewModel.recoverableWrap.collectAsStateWithLifecycle()
                    val historySession by vaultViewModel.historySession.collectAsStateWithLifecycle()
                    val historyBusy by vaultViewModel.historyBusy.collectAsStateWithLifecycle()
                    val statusMessage by uiStatus.statusMessage.collectAsStateWithLifecycle()
                    val settings by settingsViewModel.settings.collectAsStateWithLifecycle()
                    val savePolicy by settingsViewModel.savePolicy.collectAsStateWithLifecycle()
                    val showOnboarding by settingsViewModel.showOnboarding.collectAsStateWithLifecycle()
                    val activeTab by settingsViewModel.activeTab.collectAsStateWithLifecycle()
                    val startDevicesInScan by settingsViewModel.startDevicesInScan.collectAsStateWithLifecycle()
                    val pendingSaves by saveViewModel.pendingSaves.collectAsStateWithLifecycle()
                    val activeSaveReview by saveViewModel.activeSaveReview.collectAsStateWithLifecycle()
                    val generatedDraft by saveViewModel.generatedDraft.collectAsStateWithLifecycle()
                    val pairedPcs by pairingViewModel.pairedPcs.collectAsStateWithLifecycle()
                    val pendingPairing by pairingViewModel.pendingPairing.collectAsStateWithLifecycle()
                    val pairingStatus by pairingViewModel.pairingStatus.collectAsStateWithLifecycle()

                    val activeApproval = approval
                    val currentSaveReview = activeSaveReview
                    val draft = generatedDraft
                    val openRecoveryPicker: (() -> Unit)? = recoverableWrap?.let {
                        {
                            vaultViewModel.beginRecoveryFileSelection()
                            recoveryFilePicker.launch(arrayOf("*/*"))
                        }
                    }
                    if (activeApproval != null) {
                        ApprovalGateScreen(
                            request = activeApproval.ui,
                            onApproveWithBiometric = { handleApproveFill(activeApproval) },
                            onDeny = { fillApprovalViewModel.denyFill(activeApproval) }
                        )
                        accountSelection?.takeIf { it.session === activeApproval }?.let { selection ->
                            val dialogStrings = LocalAppStrings.current
                            SecureAlertDialog(
                                onDismissRequest = { fillApprovalViewModel.chooseAccount(selection, null) },
                                title = { Text(dialogStrings.selectAccountTitle) },
                                text = {
                                    Column(Modifier.heightIn(max = 360.dp).verticalScroll(rememberScrollState())) {
                                        selection.entries.forEachIndexed { index, entry ->
                                            TextButton(onClick = { fillApprovalViewModel.chooseAccount(selection, entry.entryId) }) {
                                                Text(entry.username.ifBlank { "Account ${index + 1}" })
                                            }
                                        }
                                    }
                                },
                                confirmButton = {
                                    TextButton(onClick = { fillApprovalViewModel.chooseAccount(selection, null) }) { Text(dialogStrings.cancel) }
                                },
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
                            onApproveWithBiometric = { saveViewModel.approveRemoteSave(currentSaveReview, biometricAuthenticator) },
                            onCancel = { saveViewModel.cancelRemoteSaveReview(currentSaveReview) }
                        )
                    } else if (draft != null) {
                        GeneratedPasswordScreen(
                            state = draft,
                            revealController = saveViewModel.generatedRevealController,
                            onPolicyChange = saveViewModel::updateGeneratedPolicy,
                            onUseInDraft = saveViewModel::useGeneratedInDraft,
                            onRegenerate = saveViewModel::regenerateGenerated,
                            onDiscard = saveViewModel::discardGeneratedDraft,
                            onSaveWithBiometric = { saveViewModel.saveGeneratedPassword(draft, biometricAuthenticator) }
                        )
                    } else {
                        if (showOnboarding) {
                            OnboardingScreen(
                                isVaultInitialized = vault.initialized,
                                pairedPcCount = pairedPcs.size,
                                vaultOperationInProgress = vaultBusy,
                                statusMessage = statusMessage,
                                onCreateVault = { vaultViewModel.triggerVaultUnlockOrInit(biometricAuthenticator, ::isFillApprovalActive) },
                                onRecoverVault = openRecoveryPicker,
                                onPairPcNow = { settingsViewModel.completeOnboarding(openDeviceScan = true) },
                                onEnableAutofill = ::enableNativeAutofill,
                                onFinish = { settingsViewModel.completeOnboarding(openDeviceScan = false) }
                            )
                        } else {
                            LocalPassScaffold(activeTab, onSelectTab = settingsViewModel::selectTab) {
                                when (activeTab) {
                                    0 -> VaultScreen(
                                        isInitialized = vault.initialized,
                                        isUnlocked = vault.unlocked,
                                        isStrongBoxBacked = vault.strongBox,
                                        entries = vault.entries,
                                        statusMessage = statusMessage,
                                        onUnlockVault = { vaultViewModel.triggerVaultUnlockOrInit(biometricAuthenticator, ::isFillApprovalActive) },
                                        vaultOperationInProgress = vaultBusy,
                                        onRecoverVault = openRecoveryPicker,
                                        onLockVault = vaultViewModel::lockVault,
                                        currentGeneration = vaultViewModel::currentGeneration,
                                        onAddEntry = vaultViewModel::addEntry,
                                        onBindEntry = { entryId -> chooseNativeApp(entryId, vault.generation) },
                                        onDeleteEntry = vaultViewModel::deleteEntry,
                                        pendingSaves = pendingSaves.map { PendingSaveItem(toHex(it.operationId), it.source) },
                                        onReviewPendingSave = saveViewModel::startRemoteSaveReview,
                                        onDismissPendingSave = saveViewModel::dismissPendingSave,
                                        onEditEntry = vaultViewModel::editVaultEntry,
                                        onOpenPasswordHistory = { entry ->
                                            vaultViewModel.openPasswordHistory(entry, biometricAuthenticator) { !isFinishing && !isDestroyed }
                                        },
                                        onOpenGeneratedPassword = saveViewModel::openGeneratedPassword
                                    )

                                    1 -> QrPairingScreen(
                                        pairedPcs = pairedPcs,
                                        pendingHandshake = pendingPairing,
                                        pairingStatus = pairingStatus,
                                        onQrScanned = pairingViewModel::startQrPairing,
                                        onConfirmSas = { pending -> pairingViewModel.finishQrPairing(pending, true) },
                                        onCancelSas = pairingViewModel::cancelPendingPairing,
                                        onRemovePc = pairingViewModel::removePairedPc,
                                        savePeerKeys = savePolicy.peerKeys,
                                        onSetPeerSaveGrant = pairingViewModel::setPeerSaveGrant,
                                        startInScan = startDevicesInScan
                                    )

                                    2 -> BackupRestoreScreen(
                                        vault = vaultViewModel.vault,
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
                                            vaultViewModel.exportBackupWithEpoch(recoveryKey, passphrase, epoch)
                                        },
                                        currentGeneration = vaultViewModel::currentGeneration,
                                        onImportBackupBytes = { _, _, _, _, _ -> error("Session required") },
                                        onImportBackupBytesWithEpoch = { bytes, recoveryKey, passphrase, merge, generation, epoch ->
                                            vaultViewModel.importBackupWithEpoch(bytes, recoveryKey, passphrase, merge, generation, epoch)
                                        },
                                        onPrepareBackupMergeWithEpoch = { bytes, recoveryKey, passphrase, generation, epoch ->
                                            vaultViewModel.prepareBackupMergeWithEpoch(bytes, recoveryKey, passphrase, generation, epoch)
                                        },
                                        onCommitBackupMergeWithEpoch = { pending, decisions ->
                                            vaultViewModel.commitBackupMergeWithEpoch(pending, decisions)
                                        },
                                        onStatusMessage = uiStatus::post,
                                        onGoToVault = { settingsViewModel.goToTab(0) }
                                    )

                                    3 -> SettingsScreen(
                                        language = appLanguage,
                                        onSelectLanguage = settingsViewModel::selectLanguage,
                                        backgroundListening = settings.backgroundListening,
                                        pcSaveEnabled = savePolicy.pcEnabled,
                                        browserSaveEnabled = savePolicy.browserEnabled,
                                        experimentalBle = settings.experimentalBle,
                                        allowDevLocalhost = settings.allowDevLocalhost,
                                        onSetBackgroundListening = ::setBackgroundListening,
                                        onSetPcSaveEnabled = settingsViewModel::setPcSaveEnabled,
                                        onSetBrowserSaveEnabled = settingsViewModel::setBrowserSaveEnabled,
                                        onSetExperimentalBle = ::setExperimentalBle,
                                        onSetDevLocalhost = settingsViewModel::setDevLocalhost,
                                        onEnableAutofill = ::enableNativeAutofill,
                                        onReplayTutorial = settingsViewModel::replayTutorial,
                                        statusMessage = statusMessage,
                                        browserSaveSupported = settingsViewModel.browserSaveSupportedInBuild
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
                                        vaultViewModel.runHistoryMutation(session, action, "Restore Previous Password", biometricAuthenticator)
                                    },
                                    onResetHistory = {
                                        vaultViewModel.runHistoryMutation(
                                            session, VaultRepository.RecoveryAction.ResetHistory, "Reset Password History", biometricAuthenticator
                                        )
                                    },
                                    onDismiss = vaultViewModel::closeHistorySession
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

    private fun recoverVault(uri: Uri, keyText: String, passphrase: String?) {
        recoveryFileUri = null
        val resolver = applicationContext.contentResolver
        vaultViewModel.recoverVault(
            readBackupBytes = { resolver.openInputStream(uri)?.use { it.readBytes() } ?: error("Unable to read backup file") },
            keyText = keyText,
            passphrase = passphrase,
            authenticator = biometricAuthenticator,
            isFillApprovalActive = ::isFillApprovalActive,
            onRecoveryInstalled = settingsViewModel::markOnboardingCompleted,
        )
    }

    private fun handleApproveFill(session: PendingApprovalSession) {
        fillApprovalViewModel.handleApproveFill(
            session,
            isActivityStarted = { lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED) },
            isVaultBusy = { vaultViewModel.vaultOperationInProgress.value },
            authenticator = biometricAuthenticator,
        )
    }

    private fun cancelActiveFillApproval() = fillApprovalViewModel.cancelActiveFillApproval()

    private fun remaskSensitiveContent() {
        saveViewModel.remaskSensitiveContent()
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
        vaultViewModel.onActivityStop()
        saveViewModel.onActivityStop()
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

    override fun dispatchTouchEvent(event: MotionEvent): Boolean {
        if (SensitiveWindow.rejectTouch(event, ::remaskSensitiveContent)) return true
        return super.dispatchTouchEvent(event)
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
                    uiStatus.post("The app changed; choose it again.")
                } else {
                    vaultViewModel.bindNativeApp(entryId, binding, generation)
                }
            }.setNegativeButton("Cancel", null).create()
        SensitiveWindow.protectDialog(dialog, ::remaskSensitiveContent)
        dialog.show()
    }

    private fun toHex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    override fun onDestroy() {
        runtime.onWindowFocusChanged(windowFocusOwner, false)
        if (!isChangingConfigurations) runtime.recoveryKeyClipboard.clearNow()
        remaskSensitiveContent()
        cancelActiveFillApproval()
        super.onDestroy()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBoolean(KEY_SHOW_ONBOARDING, settingsViewModel.showOnboarding.value)
        outState.putInt(KEY_ACTIVE_TAB, settingsViewModel.activeTab.value)
        outState.putBoolean(KEY_START_DEVICES_SCAN, settingsViewModel.startDevicesInScan.value)
    }

    private companion object {
        const val KEY_SHOW_ONBOARDING = "localpass.showOnboarding"
        const val KEY_ACTIVE_TAB = "localpass.activeTab"
        const val KEY_START_DEVICES_SCAN = "localpass.startDevicesInScan"
    }
}
