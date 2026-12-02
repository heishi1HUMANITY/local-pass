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
import com.localpass.app.crypto.BackupCrypto
import com.localpass.app.crypto.KeystoreManager
import com.localpass.app.crypto.NoiseRole
import com.localpass.app.crypto.NoiseSession
import com.localpass.app.crypto.VaultCrypto
import com.localpass.app.crypto.zeroize
import com.localpass.app.protocol.CanonicalOrigin
import com.localpass.app.protocol.CborCodec
import com.localpass.app.protocol.CredentialPayload
import com.localpass.app.protocol.FillAction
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
import com.localpass.app.ui.ApprovalGateScreen
import com.localpass.app.ui.BackupRestoreScreen
import com.localpass.app.ui.PendingApprovalUiModel
import com.localpass.app.ui.QrPairingScreen
import com.localpass.app.ui.VaultScreen
import com.localpass.app.vault.PairedPcRecord
import com.localpass.app.vault.PairingStore
import com.localpass.app.vault.PendingPairingHandshake
import com.localpass.app.vault.VaultEntryMetadata
import com.localpass.app.vault.VaultRepository
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.withContext
import kotlinx.coroutines.sync.Mutex
import java.io.File
import javax.crypto.Cipher

private data class PendingApprovalSession(
    val request: FillRequest,
    val canonicalOrigin: CanonicalOrigin,
    val ui: PendingApprovalUiModel,
    val deferred: CompletableDeferred<FillResponse> = CompletableDeferred()
)

class MainActivity : FragmentActivity() {
    private lateinit var keystoreManager: KeystoreManager
    private lateinit var vaultRepository: VaultRepository
    private lateinit var pairingStore: PairingStore

    private val replayGuard = ReplayGuard()
    private var lanServer: LanTcpServer? = null
    private var nsdAdvertiser: NsdAdvertiser? = null
    private var bleGattTransport: BleGattTransport? = null

    private var activeTab by mutableIntStateOf(0)
    private var isVaultInitialized by mutableStateOf(false)
    private var isVaultUnlocked by mutableStateOf(false)
    private var isStrongBoxBacked by mutableStateOf(false)
    private var vaultEntries by mutableStateOf<List<VaultEntryMetadata>>(emptyList())
    private var pairedPcs by mutableStateOf<List<PairedPcRecord>>(emptyList())
    private var pendingPairing by mutableStateOf<PendingPairingHandshake?>(null)
    private var statusMessage by mutableStateOf<String?>(null)
    private var pairingStatus by mutableStateOf<String?>(null)

    private val approvalMutex = Mutex()
    private var pendingApproval by mutableStateOf<PendingApprovalSession?>(null)
    private var biometricsInProgress: PendingApprovalSession? = null

    private val blePermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { granted ->
        if (granted.values.all { it }) {
            bleGattTransport?.start()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) window.setHideOverlayWindows(true)
        window.decorView.filterTouchesWhenObscured = true

        keystoreManager = KeystoreManager(applicationContext)
        vaultRepository = VaultRepository(File(filesDir, "vault"))
        pairingStore = PairingStore(File(filesDir, "pairing"), keystoreManager.pairingKeyWrapper())

        isVaultInitialized = vaultRepository.isInitialized()
        isStrongBoxBacked = keystoreManager.isStrongBoxBacked()
        pairedPcs = pairingStore.listPairedPcs()

        startTransports()

        setContent {
            MaterialTheme {
                val approval = pendingApproval
                if (approval != null) {
                    ApprovalGateScreen(
                        request = approval.ui,
                        onApproveWithBiometric = { handleApproveFill(approval) },
                        onDeny = { approval.deferred.complete(FillResponse(
                            requestId = approval.request.requestId, status = FillStatus.DENIED, error = "Denied by user"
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
                                isInitialized = isVaultInitialized,
                                isUnlocked = isVaultUnlocked,
                                isStrongBoxBacked = isStrongBoxBacked,
                                entries = vaultEntries,
                                statusMessage = statusMessage,
                                onUnlockVault = { triggerVaultUnlockOrInit() },
                                onLockVault = {
                                    vaultRepository.lock()
                                    isVaultUnlocked = false
                                    vaultEntries = emptyList()
                                    statusMessage = "Vault locked."
                                },
                                onAddEntry = { origin, user, pass, totp, sub ->
                                    runCatching {
                                        vaultRepository.addOrUpdateEntry(
                                            rawOrigin = origin,
                                            username = user,
                                            secret = pass,
                                            totpSecret = totp,
                                            allowSubdomains = sub
                                        )
                                    }.onSuccess {
                                        vaultEntries = vaultRepository.listEntries()
                                        statusMessage = "Saved ${it.canonicalOrigin}"
                                    }.onFailure {
                                        statusMessage = "Failed: ${it.message}"
                                    }
                                },
                                onDeleteEntry = { entryId ->
                                    vaultRepository.deleteEntry(entryId)
                                    vaultEntries = vaultRepository.listEntries()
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
                                isVaultUnlocked = isVaultUnlocked,
                                statusMessage = statusMessage,
                                onExportBackupBytes = { recoveryKey, passphrase ->
                                    val snapshot = vaultRepository.exportSnapshot()
                                    BackupCrypto.exportBackup(snapshot, recoveryKey, passphrase)
                                },
                                onImportBackupBytes = { bytes, recoveryKey, passphrase, merge ->
                                    val snapshot = BackupCrypto.restoreBackup(bytes, recoveryKey, passphrase)
                                    val count = vaultRepository.importSnapshot(snapshot, merge)
                                    vaultEntries = vaultRepository.listEntries()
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

    private fun startTransports() {
        val server = LanTcpServer(lifecycleScope) { demux, transport ->
            handleIncomingSession(demux, transport)
        }
        val port = runCatching { server.start(LanTcpServer.DEFAULT_PORT) }.getOrElse {
            runCatching { server.start(0) }.getOrDefault(-1)
        }
        lanServer = server
        if (port > 0) {
            nsdAdvertiser = NsdAdvertiser(applicationContext).also {
                it.start(port = port, phoneId = pairingStore.phoneId)
            }
        }

        val ble = BleGattTransport(applicationContext, lifecycleScope) { demux, transport ->
            handleIncomingSession(demux, transport)
        }
        bleGattTransport = ble
        if (hasBlePermissions()) {
            ble.start()
        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            blePermissionLauncher.launch(
                arrayOf(
                    Manifest.permission.BLUETOOTH_ADVERTISE,
                    Manifest.permission.BLUETOOTH_CONNECT
                )
            )
        }
    }

    private fun hasBlePermissions(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            ContextCompat.checkSelfPermission(this, Manifest.permission.BLUETOOTH_ADVERTISE) ==
                PackageManager.PERMISSION_GRANTED &&
                ContextCompat.checkSelfPermission(this, Manifest.permission.BLUETOOTH_CONNECT) ==
                PackageManager.PERMISSION_GRANTED
        } else {
            true
        }
    }

    private suspend fun handleIncomingSession(
        demux: Byte,
        transport: ReliableFrameTransport
    ) {
        try {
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
                val fillReq = CborCodec.decodeFillRequest(fillReqPlain)

                val response = processFillRequest(matchedPc, fillReq)
                val resBytes = CborCodec.encodeFillResponse(response)
                transport.writeFrame(session.encrypt(resBytes))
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
            topLevelOriginRaw = req.topLevelOrigin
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
            withContext(Dispatchers.Main.immediate) { pendingApproval = session }
            return withTimeoutOrNull(req.timeoutMs.coerceIn(1_000L, 60_000L)) { session.deferred.await() }
                ?: FillResponse(req.requestId, FillStatus.EXPIRED, error = "Approval timed out")
        } finally {
            session.deferred.cancel()
            withContext(NonCancellable + Dispatchers.Main.immediate) {
                if (pendingApproval === session) pendingApproval = null
                if (biometricsInProgress === session) biometricsInProgress = null
            }
            approvalMutex.unlock()
        }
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
                if (pendingApproval !== session || !session.deferred.isActive) return@authenticateBiometric
                val dek = try {
                    keystoreManager.unwrapDek(authCipher, wrappedDek)
                } catch (_: Exception) {
                    session.deferred.complete(FillResponse(req.requestId, FillStatus.DENIED, error = "Vault key unavailable"))
                    return@authenticateBiometric
                }
                try {
                    val match = vaultRepository.releaseSingleCredential(dek, canonical)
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
            isStrongBoxBacked = keystoreManager.ensureDeviceKek(invalidatedByBiometricEnrollment = true)
            val cipher = keystoreManager.createWrapCipher()
            authenticateBiometric(
                title = "Initialize LocalPass Vault",
                subtitle = "Protect your vault DEK with Strong Biometrics",
                cipher = cipher,
                onAuthenticated = { authCipher ->
                    val dek = VaultCrypto.generateDek()
                    try {
                        val wrapped = keystoreManager.wrapDek(authCipher, dek)
                        vaultRepository.initializeNewVault(dek, wrapped)
                        isVaultInitialized = true
                        isVaultUnlocked = true
                        vaultEntries = vaultRepository.listEntries()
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
                    val dek = keystoreManager.unwrapDek(authCipher, wrappedDek)
                    try {
                        vaultEntries = vaultRepository.unlockWithDek(dek)
                        isVaultUnlocked = true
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
        vaultRepository.lock()
        nsdAdvertiser?.stop()
        lanServer?.close()
        bleGattTransport?.stop()
    }
}
