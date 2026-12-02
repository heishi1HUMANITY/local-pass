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
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Backup
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.QrCodeScanner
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
import kotlinx.coroutines.launch
import javax.crypto.Cipher

class MainActivity : FragmentActivity() {
    private val model by lazy { ViewModelProvider(this)[MainViewModel::class.java] }
    private val runtime get() = model.runtime
    private val keystoreManager get() = runtime.keystore
    private val vaultRepository get() = runtime.vaultRepository
    private val pairingStore get() = runtime.pairingStore
    private val pendingApproval get() = runtime.pendingApproval.value
    private var biometricsInProgress: PendingApprovalSession? = null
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
        val req = session.request
        val canonical = session.canonicalOrigin
        val wrappedDek = vaultRepository.readWrappedDek()
        if (wrappedDek == null) {
            session.deferred.complete(
                FillResponse(
                    requestId = req.requestId,
                    status = FillStatus.NOT_FOUND,
                    error = "Vault not initialized"
                )
            )
            return
        }

        val cipher = try {
            keystoreManager.createUnwrapCipher(wrappedDek)
        } catch (e: Exception) {
            session.deferred.complete(
                FillResponse(
                    requestId = req.requestId,
                    status = FillStatus.DENIED,
                    error = "Keystore key error: ${e.message}"
                )
            )
            return
        }

        biometricsInProgress = session
        authenticateBiometric(
            title = "Approve Autofill",
            subtitle = "${session.ui.pcName} → ${canonical.canonicalString}",
            cipher = cipher,
            onAuthenticated = { authCipher ->
                if (biometricsInProgress === session) biometricsInProgress = null
                if (pendingApproval !== session || !session.deferred.isActive) return@authenticateBiometric
                if (canonical.scheme == "http" && !runtime.settings.value.allowDevLocalhost) {
                    session.deferred.complete(FillResponse(req.requestId, FillStatus.DENIED, error = "Development mode expired"))
                    return@authenticateBiometric
                }
                val dek = try {
                    keystoreManager.unwrapDek(authCipher, wrappedDek)
                } catch (_: Exception) {
                    session.deferred.complete(FillResponse(req.requestId, FillStatus.DENIED, error = "Vault key unavailable"))
                    return@authenticateBiometric
                }
                try {
                    val match = vaultRepository.releaseSingleCredential(dek, canonical, runtime.settings.value.allowDevLocalhost)
                    if (match == null) {
                        session.deferred.complete(
                            FillResponse(
                                requestId = req.requestId,
                                status = FillStatus.NOT_FOUND,
                                error = "No credential for ${canonical.canonicalString}"
                            )
                        )
                    } else {
                        val (_, secret) = match
                        val releasedSecret = when (req.action) {
                            FillAction.LOGIN -> secret.secret
                            FillAction.TOTP -> {
                                val code = secret.totpSecret?.let {
                                    try {
                                        VaultRepository.generateTotpCode(it)
                                    } catch (_: IllegalArgumentException) {
                                        null
                                    }
                                }
                                if (code == null) {
                                    session.deferred.complete(
                                        FillResponse(
                                            requestId = req.requestId,
                                            status = FillStatus.NOT_FOUND,
                                            error = "No TOTP secret configured"
                                        )
                                    )
                                    return@authenticateBiometric
                                }
                                code
                            }
                        }
                        session.deferred.complete(
                            FillResponse(
                                requestId = req.requestId,
                                status = FillStatus.APPROVED,
                                credential = CredentialPayload(
                                    username = if (req.action == FillAction.TOTP) "" else secret.username,
                                    secret = releasedSecret,
                                    maxUseTtlMs = CredentialPayload.DEFAULT_MAX_USE_TTL_MS
                                )
                            )
                        )
                    }
                } finally {
                    dek.zeroize()
                }
            },
            onError = { err ->
                if (biometricsInProgress === session) biometricsInProgress = null
                session.deferred.complete(
                    FillResponse(
                        requestId = req.requestId,
                        status = FillStatus.DENIED,
                        error = err
                    )
                )
            }
        )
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
