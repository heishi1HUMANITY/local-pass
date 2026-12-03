package com.localpass.app

import android.Manifest
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.MotionEvent
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.TextButton
import androidx.compose.material3.Text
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
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.localpass.app.crypto.BackupCrypto
import com.localpass.app.crypto.VaultCrypto
import com.localpass.app.crypto.isUnavailableVaultKey
import com.localpass.app.crypto.zeroize
import com.localpass.app.protocol.CborCodec
import com.localpass.app.protocol.CredentialPayload
import com.localpass.app.protocol.FillAction
import com.localpass.app.protocol.FillResponse
import com.localpass.app.protocol.FillStatus
import com.localpass.app.ui.ApprovalGateScreen
import com.localpass.app.ui.BackupRestoreScreen
import com.localpass.app.ui.LocalPassScaffold
import com.localpass.app.ui.LocalPassTheme
import com.localpass.app.ui.QrPairingScreen
import com.localpass.app.ui.VaultRecoveryDialog
import com.localpass.app.ui.VaultScreen
import com.localpass.app.vault.PairedPcRecord
import com.localpass.app.vault.PendingPairingHandshake
import com.localpass.app.vault.VaultRepository
import com.localpass.app.vault.VaultEntryMetadata
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.withContext
import java.util.UUID
import javax.crypto.Cipher
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

class MainActivity : FragmentActivity() {
    private val model by lazy { ViewModelProvider(this)[MainViewModel::class.java] }
    private val runtime get() = model.runtime
    private val keystoreManager get() = runtime.keystore
    private val vaultRepository get() = runtime.vaultRepository
    private val pairingStore get() = runtime.pairingStore
    private val pendingApproval get() = runtime.pendingApproval.value
    private var biometricsInProgress: PendingApprovalSession? = null
    private data class AccountSelection(
        val session: PendingApprovalSession,
        val entries: List<VaultEntryMetadata>,
        val selected: CompletableDeferred<String?> = CompletableDeferred()
    )
    private var accountSelection by mutableStateOf<AccountSelection?>(null)
    private var pickingBackupFile = false
    private var vaultOperation by mutableStateOf<Job?>(null)
    private val vaultOperationInProgress get() = vaultOperation != null
    private var recoverableWrap by mutableStateOf<VaultRepository.DeviceWrap?>(null)
    private var recoveryFileUri by mutableStateOf<Uri?>(null)
    private var recoveryGeneration: Long? = null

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
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) window.setHideOverlayWindows(true)
        window.decorView.filterTouchesWhenObscured = true

        pairedPcs = pairingStore.listPairedPcs()

        setContent {
            LocalPassTheme {
                val approval by model.pendingApproval.collectAsStateWithLifecycle()
                val vault by model.vault.collectAsStateWithLifecycle()
                val settings by model.settings.collectAsStateWithLifecycle()
                val activeApproval = approval
                if (activeApproval != null) {
                    ApprovalGateScreen(
                        request = activeApproval.ui,
                        onApproveWithBiometric = { handleApproveFill(activeApproval) },
                        onDeny = { activeApproval.deferred.complete(FillResponse(
                            requestId = activeApproval.request.requestId, status = FillStatus.DENIED, error = "Denied by user"
                        )) }
                    )
                    accountSelection?.takeIf { it.session === activeApproval }?.let { selection ->
                        AlertDialog(
                            onDismissRequest = { selection.selected.complete(null) },
                            title = { Text("Select an account") },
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
                                TextButton(onClick = { selection.selected.complete(null) }) { Text("Cancel") }
                            },
                            properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn)
                        )
                    }
                } else {
                    LocalPassScaffold(activeTab, onSelectTab = { activeTab = it }) {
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
                                    runtime.lockVault()
                                    statusMessage = "Vault locked."
                                },
                                currentGeneration = vaultRepository::currentGeneration,
                                onAddEntry = { origin, user, pass, totp, sub, generation ->
                                    runCatching {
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
                                        statusMessage = "Failed: ${it.message}"
                                    }
                                },
                                backgroundListening = settings.backgroundListening,
                                experimentalBle = settings.experimentalBle,
                                allowDevLocalhost = settings.allowDevLocalhost,
                                onSetBackgroundListening = ::setBackgroundListening,
                                onSetExperimentalBle = ::setExperimentalBle,
                                onSetDevLocalhost = runtime::setDevLocalhost,
                                onEnableAutofill = ::enableNativeAutofill,
                                onBindEntry = { entryId -> chooseNativeApp(entryId, vault.generation) },
                                onDeleteEntry = { entryId ->
                                    runCatching { vaultRepository.deleteEntry(entryId, vault.generation) }
                                        .onFailure { statusMessage = "Vault changed; review the updated entries." }
                                    runtime.refreshVault()
                                }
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
                                        .onFailure { statusMessage = "Could not remove the paired PC." }
                                    pairedPcs = pairingStore.listPairedPcs()
                                }
                            )

                            2 -> BackupRestoreScreen(
                                vault = model.vault,
                                statusMessage = statusMessage,
                                onFilePickerActive = { active ->
                                    pickingBackupFile = active
                                    if (!active && !runtime.visible) runtime.lockVault()
                                },
                                onExportBackupBytes = { recoveryKey, passphrase ->
                                    val snapshot = vaultRepository.exportSnapshot()
                                    BackupCrypto.exportBackup(snapshot, recoveryKey, passphrase)
                                },
                                currentGeneration = vaultRepository::currentGeneration,
                                onImportBackupBytes = { bytes, recoveryKey, passphrase, merge, generation ->
                                    val snapshot = BackupCrypto.restoreBackup(bytes, recoveryKey, passphrase)
                                    val count = vaultRepository.importSnapshot(snapshot, merge, generation)
                                    runtime.refreshVault()
                                    count
                                },
                                onStatusMessage = { msg -> statusMessage = msg }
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
        recoveryFileUri = null
        vaultOperation?.cancel()
        runtime.hideUi(isChangingConfigurations, pickingBackupFile)
        super.onStop()
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        runtime.recordInteraction()
    }

    private fun handleApproveFill(session: PendingApprovalSession) {
        if (pendingApproval !== session || !session.deferred.isActive || biometricsInProgress === session) return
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

        biometricsInProgress = session
        authenticateBiometric(
            title = "Approve Autofill",
            subtitle = "${session.ui.pcName} → ${session.canonicalOrigin.canonicalString}",
            cipher = cipher,
            onAuthenticated = { activated ->
                lifecycleScope.launch {
                    try {
                        if (pendingApproval !== session || !session.deferred.isActive) return@launch
                        val dek = key.unwrapDek(activated, deviceWrap.bytes)
                        try {
                            session.deferred.complete(selectAndRelease(session, dek))
                        } finally {
                            dek.zeroize()
                        }
                    } catch (error: CancellationException) {
                        throw error
                    } catch (_: Exception) {
                        session.deferred.complete(FillResponse(requestId, FillStatus.DENIED, error = "Vault unavailable"))
                    } finally {
                        if (biometricsInProgress === session) biometricsInProgress = null
                    }
                }
            },
            onError = { error ->
                if (biometricsInProgress === session) biometricsInProgress = null
                session.deferred.complete(FillResponse(requestId, FillStatus.DENIED, error = error))
            }
        )
    }

    private suspend fun selectAndRelease(session: PendingApprovalSession, dek: ByteArray): FillResponse {
        val requestId = session.request.requestId
        val origin = session.canonicalOrigin
        val totp = session.request.action == FillAction.TOTP
        val allowDev = runtime.settings.value.allowDevLocalhost
        if (origin.scheme == "http" && !allowDev) {
            return FillResponse(requestId, FillStatus.DENIED, error = "Development mode expired")
        }
        val matches = withContext(Dispatchers.IO) {
            vaultRepository.findMatchingEntries(dek, origin, allowDev).filter { !totp || it.hasTotp }
        }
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
        if (pendingApproval !== session || !session.deferred.isActive) {
            return FillResponse(requestId, FillStatus.EXPIRED)
        }
        val secret = withContext(Dispatchers.IO) {
            vaultRepository.releaseCredential(dek, origin, target, runtime.settings.value.allowDevLocalhost)
        } ?: return FillResponse(requestId, FillStatus.NOT_FOUND)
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
        val obscured = MotionEvent.FLAG_WINDOW_IS_OBSCURED or MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED
        if (event.flags and obscured != 0) return false
        return super.dispatchTouchEvent(event)
    }

    private fun triggerVaultUnlockOrInit() {
        runVaultOperation {
            val wrap = vaultRepository.readDeviceWrap()
            try {
                if (wrap == null) {
                    keystoreManager.ensureDeviceKek()
                    val cipher = authenticateVault(
                        "Initialize LocalPass Vault",
                        "Protect your vault with strong biometrics",
                        keystoreManager.createWrapCipher()
                    )
                    if (!runtime.visible) return@runVaultOperation
                    val dek = VaultCrypto.generateDek()
                    try {
                        vaultRepository.initializeNewVault(dek, keystoreManager.wrapDek(cipher, dek))
                    } finally {
                        dek.zeroize()
                    }
                } else {
                    val key = keystoreManager.forVaultKey(wrap.keyId)
                    val cipher = authenticateVault("Unlock LocalPass Vault", "Unlock with strong biometrics",
                        key.createUnwrapCipher(wrap.bytes))
                    if (!runtime.visible) return@runVaultOperation
                    val dek = key.unwrapDek(cipher, wrap.bytes)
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
        runVaultOperation {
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
                val cipher = authenticateVault("Recover LocalPass Vault", "Authorize a new vault key",
                    key.createWrapCipher())
                if (!runtime.visible) return@runVaultOperation
                val count = withContext(Dispatchers.IO) {
                    val dek = VaultCrypto.generateDek()
                    try {
                        vaultRepository.recoverFromSnapshot(previous, snapshot, dek, generation) {
                            VaultRepository.DeviceWrap(key.wrapDek(cipher, it), keyId)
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
                    runtime.refreshVault()
                } else if (!uncertain) {
                    runCatching { key.deleteDeviceKek() }
                }
            }
        }
    }

    private fun runVaultOperation(operation: suspend () -> Unit) {
        if (vaultOperationInProgress || biometricsInProgress != null) return
        vaultOperation = lifecycleScope.launch(start = CoroutineStart.LAZY) {
            try {
                operation()
            } catch (error: CancellationException) {
                throw error
            } catch (error: Exception) {
                statusMessage = "Vault operation failed: ${error.message ?: "Vault unavailable"}"
            } finally {
                vaultOperation = null
            }
        }
        vaultOperation?.start()
    }

    private suspend fun authenticateVault(title: String, subtitle: String, cipher: Cipher): Cipher =
        suspendCancellableCoroutine { continuation ->
            val prompt = authenticateBiometric(title, subtitle, cipher,
                onAuthenticated = { if (continuation.isActive) continuation.resume(it) },
                onError = { if (continuation.isActive) continuation.resumeWithException(IllegalStateException(it)) })
            continuation.invokeOnCancellation {
                ContextCompat.getMainExecutor(this).execute { prompt.cancelAuthentication() }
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
        val request = android.content.Intent(android.provider.Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE,
            android.net.Uri.parse("package:$packageName"))
        runCatching { startActivity(request) }.onFailure {
            runCatching { startActivity(android.content.Intent(android.provider.Settings.ACTION_SETTINGS)) }
        }
    }

    private fun chooseNativeApp(entryId: String, generation: Long) {
        val intent = android.content.Intent(android.content.Intent.ACTION_MAIN).addCategory(android.content.Intent.CATEGORY_LAUNCHER)
        @Suppress("DEPRECATION")
        val apps = packageManager.queryIntentActivities(intent, 0).distinctBy { it.activityInfo.packageName }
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
        dialog.window?.setFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE, android.view.WindowManager.LayoutParams.FLAG_SECURE)
        if (android.os.Build.VERSION.SDK_INT >= 31) dialog.window?.setHideOverlayWindows(true)
        dialog.setOnShowListener {
            dialog.window?.let { dialogWindow ->
                val callback = dialogWindow.callback
                dialogWindow.callback = object : android.view.Window.Callback by callback {
                    override fun dispatchTouchEvent(event: MotionEvent): Boolean {
                        val obscured = MotionEvent.FLAG_WINDOW_IS_OBSCURED or MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED
                        return if (event.flags and obscured != 0) true else callback.dispatchTouchEvent(event)
                    }
                }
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

    override fun onDestroy() {
        pendingPairing?.close()
        super.onDestroy()
    }
}
