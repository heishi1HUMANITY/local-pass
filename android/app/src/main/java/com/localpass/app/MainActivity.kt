package com.localpass.app

import android.Manifest
import android.content.pm.PackageManager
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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Backup
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.TextButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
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
import com.localpass.app.crypto.zeroize
import com.localpass.app.protocol.CborCodec
import com.localpass.app.protocol.CredentialPayload
import com.localpass.app.protocol.FillAction
import com.localpass.app.protocol.FillResponse
import com.localpass.app.protocol.FillStatus
import com.localpass.app.ui.ApprovalGateScreen
import com.localpass.app.ui.BackupRestoreScreen
import com.localpass.app.ui.QrPairingScreen
import com.localpass.app.ui.VaultScreen
import com.localpass.app.vault.PairedPcRecord
import com.localpass.app.vault.PendingPairingHandshake
import com.localpass.app.vault.VaultRepository
import com.localpass.app.vault.VaultEntryMetadata
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.withContext
import javax.crypto.Cipher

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

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) window.setHideOverlayWindows(true)
        window.decorView.filterTouchesWhenObscured = true

        pickingBackupFile = savedInstanceState?.getBoolean("pickingBackupFile") ?: false
        pairedPcs = pairingStore.listPairedPcs()

        setContent {
            MaterialTheme {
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
                    Scaffold(
                        bottomBar = {
                            NavigationBar {
                                NavigationBarItem(
                                    selected = activeTab == 0,
                                    onClick = { activeTab = 0 },
                                    icon = { Icon(Icons.Default.Lock, contentDescription = null) },
                                    label = { Text("Vault") }
                                )
                                NavigationBarItem(
                                    selected = activeTab == 1,
                                    onClick = { activeTab = 1 },
                                    icon = { Icon(Icons.Default.QrCodeScanner, contentDescription = null) },
                                    label = { Text("Pair PC") }
                                )
                                NavigationBarItem(
                                    selected = activeTab == 2,
                                    onClick = { activeTab = 2 },
                                    icon = { Icon(Icons.Default.Backup, contentDescription = null) },
                                    label = { Text("Backup") }
                                )
                            }
                        }
                    ) { innerPadding ->
                        when (activeTab) {
                            0 -> VaultScreen(
                                isInitialized = vault.initialized,
                                isUnlocked = vault.unlocked,
                                isStrongBoxBacked = vault.strongBox,
                                entries = vault.entries,
                                statusMessage = statusMessage,
                                onUnlockVault = { triggerVaultUnlockOrInit() },
                                onLockVault = {
                                    runtime.lockVault()
                                    statusMessage = "Vault locked."
                                },
                                onAddEntry = { origin, user, pass, totp, sub ->
                                    runCatching {
                                        vaultRepository.addOrUpdateEntry(
                                            rawOrigin = origin,
                                            username = user,
                                            secret = pass,
                                            totpSecret = totp,
                                            allowSubdomains = sub,
                                            allowDevLocalhost = settings.allowDevLocalhost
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
                                onDeleteEntry = { entryId ->
                                    vaultRepository.deleteEntry(entryId)
                                    runtime.refreshVault()
                                },
                                modifier = Modifier.padding(innerPadding)
                            )

                            1 -> QrPairingScreen(
                                pairedPcs = pairedPcs,
                                pendingHandshake = pendingPairing,
                                pairingStatus = pairingStatus,
                                onQrScanned = { json -> startQrPairing(json) },
                                onConfirmSas = { pending -> finishQrPairing(pending, true) },
                                onCancelSas = { pendingPairing?.let { finishQrPairing(it, false) } },
                                onRemovePc = { pcId ->
                                    pairingStore.removePairedPc(pcId)
                                    pairedPcs = pairingStore.listPairedPcs()
                                },
                                modifier = Modifier.padding(innerPadding)
                            )

                            2 -> BackupRestoreScreen(
                                isVaultUnlocked = vault.unlocked,
                                statusMessage = statusMessage,
                                onFilePickerActive = { active ->
                                    pickingBackupFile = active
                                    if (!active && !runtime.visible) runtime.lockVault()
                                },
                                onExportBackupBytes = { recoveryKey, passphrase ->
                                    val snapshot = vaultRepository.exportSnapshot()
                                    BackupCrypto.exportBackup(snapshot, recoveryKey, passphrase)
                                },
                                onImportBackupBytes = { bytes, recoveryKey, passphrase, merge ->
                                    val snapshot = BackupCrypto.restoreBackup(bytes, recoveryKey, passphrase)
                                    val count = vaultRepository.importSnapshot(snapshot, merge)
                                    runtime.refreshVault()
                                    count
                                },
                                onStatusMessage = { msg -> statusMessage = msg },
                                modifier = Modifier.padding(innerPadding)
                            )
                        }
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
        runtime.showUi()
    }

    override fun onStop() {
        runtime.hideUi(isChangingConfigurations, pickingBackupFile)
        super.onStop()
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        runtime.recordInteraction()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        outState.putBoolean("pickingBackupFile", pickingBackupFile)
        super.onSaveInstanceState(outState)
    }

    private fun handleApproveFill(session: PendingApprovalSession) {
        if (pendingApproval !== session || !session.deferred.isActive || biometricsInProgress === session) return
        val requestId = session.request.requestId
        val wrappedDek = vaultRepository.readWrappedDek()
        if (wrappedDek == null) {
            session.deferred.complete(FillResponse(requestId, FillStatus.NOT_FOUND, error = "Vault not initialized"))
            return
        }
        val cipher = try {
            keystoreManager.createUnwrapCipher(wrappedDek)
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
                        val dek = keystoreManager.unwrapDek(activated, wrappedDek)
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
        if (pendingApproval != null && event.flags and obscured != 0) return false
        return super.dispatchTouchEvent(event)
    }

    private fun triggerVaultUnlockOrInit() {
        if (!vaultRepository.isInitialized()) {
            keystoreManager.ensureDeviceKek(invalidatedByBiometricEnrollment = true)
            val cipher = keystoreManager.createWrapCipher()
            authenticateBiometric(
                title = "Initialize LocalPass Vault",
                subtitle = "Protect your vault DEK with Strong Biometrics",
                cipher = cipher,
                onAuthenticated = { authCipher ->
                    if (!runtime.visible) return@authenticateBiometric
                    val dek = VaultCrypto.generateDek()
                    try {
                        val wrapped = keystoreManager.wrapDek(authCipher, dek)
                        vaultRepository.initializeNewVault(dek, wrapped)
                        runtime.refreshVault()
                        statusMessage = "Vault initialized."
                    } finally {
                        dek.zeroize()
                    }
                },
                onError = { statusMessage = it }
            )
        } else {
            val wrappedDek = vaultRepository.readWrappedDek() ?: return
            val cipher = keystoreManager.createUnwrapCipher(wrappedDek)
            authenticateBiometric(
                title = "Unlock LocalPass Vault",
                subtitle = "Decrypt zero-knowledge vault index",
                cipher = cipher,
                onAuthenticated = { authCipher ->
                    if (!runtime.visible) return@authenticateBiometric
                    val dek = keystoreManager.unwrapDek(authCipher, wrappedDek)
                    try {
                        vaultRepository.unlockWithDek(dek)
                        runtime.refreshVault()
                        statusMessage = "Vault unlocked."
                    } finally {
                        dek.zeroize()
                    }
                },
                onError = { statusMessage = it }
            )
        }
    }

    private fun authenticateBiometric(
        title: String,
        subtitle: String,
        cipher: Cipher,
        onAuthenticated: (Cipher) -> Unit,
        onError: (String) -> Unit
    ) {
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
