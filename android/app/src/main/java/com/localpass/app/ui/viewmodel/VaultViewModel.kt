package com.localpass.app.ui.viewmodel

import androidx.lifecycle.ViewModel
import com.localpass.app.FillPromptHandle
import com.localpass.app.LocalPassRuntime
import com.localpass.app.crypto.BackupCrypto
import com.localpass.app.vault.BackupMergeDecision
import com.localpass.app.ui.PendingBackupMerge
import com.localpass.app.crypto.VaultCrypto
import com.localpass.app.crypto.isUnavailableVaultKey
import com.localpass.app.crypto.zeroize
import com.localpass.app.security.BiometricAuthenticator
import com.localpass.app.security.SensitiveSurfaceCoordinator
import com.localpass.app.ui.PasswordHistoryItem
import com.localpass.app.vault.VaultEntryMetadata
import com.localpass.app.vault.VaultRepository
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.localpass_core_ffi.vaultUnwrapDekWithWrapper
import uniffi.localpass_core_ffi.vaultWrapDekWithWrapper
import java.util.UUID

internal class HistorySession(
    val entry: VaultEntryMetadata,
    val generation: Long,
    val items: List<PasswordHistoryItem>,
    val lease: SensitiveSurfaceCoordinator.SurfaceLease,
    var prompt: FillPromptHandle? = null,
    var biometricLease: SensitiveSurfaceCoordinator.BiometricLease? = null,
    var challenge: VaultRepository.RecoveryChallenge? = null
)

/** Vault unlock/initialize/recover, manual entry edits, password history, and backup conversion. */
internal class VaultViewModel(
    private val runtime: LocalPassRuntime,
    private val uiStatus: UiStatusHolder,
    dispatcher: CoroutineDispatcher = Dispatchers.Main.immediate,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
) : ViewModel() {
    private val scope = CoroutineScope(SupervisorJob() + dispatcher)
    private val mainDispatcher = dispatcher
    private val vaultRepository get() = runtime.vaultRepository
    private val keystoreManager get() = runtime.keystore

    val vault = runtime.vault
    val statusMessage = uiStatus.statusMessage

    private val _vaultOperation = MutableStateFlow<Job?>(null)
    private val _operationInProgress = MutableStateFlow(false)
    val vaultOperationInProgress: StateFlow<Boolean> = _operationInProgress.asStateFlow()

    private val _recoverableWrap = MutableStateFlow<VaultRepository.DeviceWrap?>(null)
    val recoverableWrap: StateFlow<VaultRepository.DeviceWrap?> = _recoverableWrap.asStateFlow()
    private var recoveryGeneration: Long? = null

    private val _historySession = MutableStateFlow<HistorySession?>(null)
    val historySession: StateFlow<HistorySession?> = _historySession.asStateFlow()
    private val _historyBusy = MutableStateFlow(false)
    val historyBusy: StateFlow<Boolean> = _historyBusy.asStateFlow()
    private var pendingHistoryLease: SensitiveSurfaceCoordinator.SurfaceLease? = null
    private var pendingHistoryBiometricLease: SensitiveSurfaceCoordinator.BiometricLease? = null
    private var pendingHistoryPrompt: FillPromptHandle? = null
    private var pendingHistoryChallenge: VaultRepository.RecoveryChallenge? = null

    fun currentGeneration(): Long = vaultRepository.currentGeneration()

    fun beginRecoveryFileSelection() {
        recoveryGeneration = vaultRepository.currentGeneration()
    }

    fun lockVault() {
        closeHistorySession()
        runtime.lockVault()
        uiStatus.post("Vault locked.")
    }

    fun addEntry(
        origin: String, username: String, password: String, totpSecret: String?, allowSubdomains: Boolean, generation: Long
    ): Boolean {
        val result = runCatching {
            vaultRepository.addOrUpdateEntry(
                rawOrigin = origin,
                username = username,
                secret = password,
                totpSecret = totpSecret,
                allowSubdomains = allowSubdomains,
                allowDevLocalhost = runtime.settings.value.allowDevLocalhost,
                expectedGeneration = generation
            )
        }.onSuccess {
            runtime.refreshVault()
            uiStatus.post("Saved ${it.canonicalOrigin}")
        }.onFailure {
            if (!vaultRepository.isUnlocked()) runtime.refreshVault()
            uiStatus.post("Failed: ${it.message}")
        }
        return result.isSuccess
    }

    fun editVaultEntry(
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
            uiStatus.post("Updated ${it.canonicalOrigin}")
        }.onFailure {
            if (!vaultRepository.isUnlocked()) runtime.refreshVault()
            uiStatus.post("Failed: ${it.message}")
        }
        return result.isSuccess
    }

    fun deleteEntry(entryId: String) {
        runCatching { vaultRepository.deleteEntry(entryId, runtime.vault.value.generation) }
            .onFailure { uiStatus.post("Vault changed; review the updated entries.") }
        runtime.refreshVault()
    }

    fun bindNativeApp(entryId: String, binding: com.localpass.app.vault.NativeAppBinding?, generation: Long) {
        runCatching { vaultRepository.setNativeAppBinding(entryId, binding, generation) }
            .onFailure { uiStatus.post("Could not update app association.") }
        runtime.refreshVault()
    }

    suspend fun exportBackupWithEpoch(recoveryKey: ByteArray, passphrase: String?, epoch: Long?): ByteArray {
        val requiredEpoch = checkNotNull(epoch) { "Session required" }
        val snapshot = vaultRepository.exportSnapshot(expectedUnlockEpoch = requiredEpoch)
        return BackupCrypto.exportBackup(snapshot, recoveryKey, passphrase)
    }

    internal suspend fun prepareBackupMergeWithEpoch(
        bytes: ByteArray,
        recoveryKey: ByteArray,
        passphrase: String?,
        generation: Long,
        epoch: Long?
    ): PendingBackupMerge {
        val requiredEpoch = checkNotNull(epoch) { "Session required" }
        val snapshot = BackupCrypto.restoreBackup(bytes, recoveryKey, passphrase)
        currentCoroutineContext().ensureActive()
        val plan = vaultRepository.planMergeSnapshot(
            snapshot = snapshot,
            expectedGeneration = generation,
            expectedUnlockEpoch = requiredEpoch
        )
        return PendingBackupMerge(
            snapshot = snapshot,
            plan = plan,
            expectedGeneration = generation,
            expectedUnlockEpoch = requiredEpoch
        )
    }

    internal suspend fun commitBackupMergeWithEpoch(
        pending: PendingBackupMerge,
        decisions: Map<String, BackupMergeDecision>
    ): Int {
        try {
            val count = vaultRepository.importSnapshot(
                snapshot = pending.snapshot,
                merge = true,
                expectedGeneration = pending.expectedGeneration,
                expectedUnlockEpoch = pending.expectedUnlockEpoch,
                mergeResolutions = decisions
            )
            withContext(mainDispatcher) { runtime.refreshVault() }
            return count
        } catch (error: VaultRepository.UncertainVaultWriteException) {
            withContext(NonCancellable + mainDispatcher) { runtime.refreshVault() }
            throw error
        }
    }

    suspend fun importBackupWithEpoch(
        bytes: ByteArray, recoveryKey: ByteArray, passphrase: String?, merge: Boolean, generation: Long, epoch: Long?
    ): Int {
        val requiredEpoch = checkNotNull(epoch) { "Session required" }
        val snapshot = BackupCrypto.restoreBackup(bytes, recoveryKey, passphrase)
        currentCoroutineContext().ensureActive()
        try {
            val count = vaultRepository.importSnapshot(snapshot, merge, generation, expectedUnlockEpoch = requiredEpoch)
            withContext(mainDispatcher) { runtime.refreshVault() }
            return count
        } catch (error: VaultRepository.UncertainVaultWriteException) {
            withContext(NonCancellable + mainDispatcher) { runtime.refreshVault() }
            throw error
        }
    }

    fun triggerVaultUnlockOrInit(authenticator: BiometricAuthenticator, isFillApprovalActive: () -> Boolean) {
        runVaultOperation(isFillApprovalActive) { surfaceLease ->
            val wrap = vaultRepository.readDeviceWrap()
            try {
                if (wrap == null) {
                    keystoreManager.ensureDeviceKek()
                    val cipher = authenticator.authenticateSuspend(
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
                    val cipher = authenticator.authenticateSuspend(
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
                _recoverableWrap.value = null
                runtime.refreshVault()
                uiStatus.post(if (wrap == null) "Vault initialized." else "Vault unlocked.")
            } catch (error: Exception) {
                if (wrap == null || !error.isUnavailableVaultKey()) throw error
                runtime.lockVault()
                _recoverableWrap.value = wrap
                uiStatus.post("The vault key is unavailable. Restore an encrypted backup to recover your vault.")
            }
        }
    }

    fun recoverVault(
        readBackupBytes: suspend () -> ByteArray,
        keyText: String,
        passphrase: String?,
        authenticator: BiometricAuthenticator,
        isFillApprovalActive: () -> Boolean,
        onRecoveryInstalled: () -> Unit,
    ) {
        val previous = _recoverableWrap.value ?: return
        val generation = recoveryGeneration ?: return
        recoveryGeneration = null
        runVaultOperation(isFillApprovalActive) { surfaceLease ->
            val snapshot = withContext(ioDispatcher) {
                val recoveryKey = BackupCrypto.decodeRecoveryKey(keyText)
                try {
                    BackupCrypto.restoreBackup(readBackupBytes(), recoveryKey, passphrase)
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
                val cipher = authenticator.authenticateSuspend(
                    surfaceLease,
                    "Recover LocalPass Vault",
                    "Authorize a new vault key",
                    key.createWrapCipher()
                )
                if (!runtime.visible) return@runVaultOperation
                val count = withContext(ioDispatcher) {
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
                uiStatus.post("Restored $count entries. Unlock your recovered vault to continue.")
            } catch (error: VaultRepository.UncertainVaultWriteException) {
                uncertain = true
                throw error
            } finally {
                if (installed) {
                    _recoverableWrap.value = null
                    onRecoveryInstalled()
                    runtime.refreshVault()
                } else if (!uncertain) {
                    runCatching { key.deleteDeviceKek() }
                }
            }
        }
    }

    private fun runVaultOperation(
        isFillApprovalActive: () -> Boolean,
        operation: suspend (SensitiveSurfaceCoordinator.SurfaceLease) -> Unit
    ) {
        if (_vaultOperation.value != null || isFillApprovalActive()) return
        val surfaceLease = runtime.surfaceCoordinator.tryAcquire(SensitiveSurfaceCoordinator.Kind.MANUAL_VAULT)
        if (surfaceLease == null) {
            uiStatus.post("Another protected screen is active.")
            return
        }
        val job = scope.launch(start = CoroutineStart.LAZY) {
            try {
                operation(surfaceLease)
            } catch (error: CancellationException) {
                throw error
            } catch (error: Exception) {
                uiStatus.post("Vault operation failed: ${error.message ?: "Vault unavailable"}")
            } finally {
                surfaceLease.close()
                _vaultOperation.value = null
                _operationInProgress.value = false
            }
        }
        _vaultOperation.value = job
        _operationInProgress.value = true
        job.start()
    }

    fun openPasswordHistory(entry: VaultEntryMetadata, authenticator: BiometricAuthenticator, isActivityUsable: () -> Boolean) {
        if (_historySession.value != null || pendingHistoryLease != null || _vaultOperation.value != null) return
        val lease = runtime.surfaceCoordinator.tryAcquire(SensitiveSurfaceCoordinator.Kind.HISTORY_RECOVERY)
        if (lease == null) {
            uiStatus.post("Another protected screen is active.")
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
            uiStatus.post("Could not open password history: ${error.message ?: "Vault unavailable"}")
            return
        }
        val bioLease = lease.tryAcquireBiometric()
        if (bioLease == null) {
            challenge.close()
            lease.close()
            uiStatus.post("Another biometric prompt is active.")
            return
        }
        pendingHistoryLease = lease
        pendingHistoryBiometricLease = bioLease
        pendingHistoryChallenge = challenge
        pendingHistoryPrompt = authenticator.authenticate(
            title = "View Password History",
            subtitle = "${entry.canonicalOrigin} — ${entry.username}",
            cipher = challenge.cipher,
            onAuthenticated = { authedCipher ->
                pendingHistoryBiometricLease?.close()
                pendingHistoryBiometricLease = null
                pendingHistoryPrompt = null
                scope.launch {
                    val result = withContext(ioDispatcher) {
                        vaultRepository.finishRecovery(challenge, promptIdentity, authedCipher)
                    }
                    if (pendingHistoryLease !== lease || !runtime.visible || !isActivityUsable()) {
                        lease.close()
                        return@launch
                    }
                    pendingHistoryChallenge = null
                    pendingHistoryLease = null
                    when (result) {
                        is VaultRepository.RecoveryResult.History -> {
                            _historyBusy.value = false
                            _historySession.value = HistorySession(
                                entry = entry,
                                generation = generation,
                                items = result.options.map { PasswordHistoryItem(it.pinned, it.recentIndex, it.replacedAt) },
                                lease = lease
                            )
                        }
                        else -> {
                            lease.close()
                            uiStatus.post("Could not load password history.")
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
                uiStatus.post("Password history cancelled: $error")
            }
        )
    }

    fun runHistoryMutation(
        session: HistorySession,
        action: VaultRepository.RecoveryAction,
        title: String,
        authenticator: BiometricAuthenticator
    ) {
        if (_historySession.value !== session || _historyBusy.value) return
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
            uiStatus.post("Could not start recovery: ${error.message ?: "Vault unavailable"}")
            return
        }
        _historyBusy.value = true
        session.biometricLease = bioLease
        session.challenge = challenge
        session.prompt = authenticator.authenticate(
            title = title,
            subtitle = "${session.entry.canonicalOrigin} — ${session.entry.username}",
            cipher = challenge.cipher,
            onAuthenticated = { authedCipher ->
                session.biometricLease?.close()
                session.biometricLease = null
                session.prompt = null
                scope.launch {
                    val result = withContext(ioDispatcher) {
                        vaultRepository.finishRecovery(challenge, promptIdentity, authedCipher)
                    }
                    session.challenge = null
                    runtime.refreshVault()
                    if (_historySession.value === session) closeHistorySession()
                    uiStatus.post(when (result) {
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
                    })
                }
            },
            onError = { error ->
                session.challenge?.close()
                session.challenge = null
                session.biometricLease?.close()
                session.biometricLease = null
                session.prompt = null
                _historyBusy.value = false
                uiStatus.post("Action cancelled: $error")
            }
        )
    }

    fun closeHistorySession() {
        pendingHistoryPrompt?.cancelAuthentication()
        pendingHistoryPrompt = null
        pendingHistoryChallenge?.close()
        pendingHistoryChallenge = null
        pendingHistoryBiometricLease?.close()
        pendingHistoryBiometricLease = null
        pendingHistoryLease?.close()
        pendingHistoryLease = null

        val session = _historySession.value
        if (session != null) {
            session.prompt?.cancelAuthentication()
            session.prompt = null
            session.challenge?.close()
            session.challenge = null
            session.biometricLease?.close()
            session.biometricLease = null
            session.lease.close()
            _historySession.value = null
        }
        _historyBusy.value = false
    }

    /** Deterministic teardown when the screen stops: cancel any vault operation and release history custody. */
    fun onActivityStop() {
        _vaultOperation.value?.cancel()
        closeHistorySession()
    }

    override fun onCleared() {
        onActivityStop()
        scope.cancel()
    }
}
