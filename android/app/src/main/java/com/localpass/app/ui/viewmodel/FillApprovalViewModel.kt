package com.localpass.app.ui.viewmodel

import androidx.lifecycle.ViewModel
import com.localpass.app.FillApprovalAttemptController
import com.localpass.app.LocalPassRuntime
import com.localpass.app.PendingApprovalSession
import com.localpass.app.crypto.zeroize
import com.localpass.app.protocol.CredentialPayload
import com.localpass.app.protocol.FillAction
import com.localpass.app.protocol.FillResponse
import com.localpass.app.protocol.FillStatus
import com.localpass.app.releaseIfStillPaired
import com.localpass.app.security.BiometricAuthenticator
import com.localpass.app.vault.VaultEntryMetadata
import com.localpass.app.vault.VaultRepository
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.withContext

internal class AccountSelection(
    val session: PendingApprovalSession,
    val entries: List<VaultEntryMetadata>,
    val selected: CompletableDeferred<String?> = CompletableDeferred()
)

/** PC fill approval: biometric gate, DEK handling, account choice, and deterministic teardown. */
internal class FillApprovalViewModel(
    private val runtime: LocalPassRuntime,
    dispatcher: CoroutineDispatcher = Dispatchers.Main.immediate,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
) : ViewModel() {
    private val scope = CoroutineScope(SupervisorJob() + dispatcher)
    private val vaultRepository get() = runtime.vaultRepository
    private val keystoreManager get() = runtime.keystore
    private val pairingStore get() = runtime.pairingStore
    private val _accountSelection = MutableStateFlow<AccountSelection?>(null)
    val accountSelection: StateFlow<AccountSelection?> = _accountSelection.asStateFlow()
    val pendingApproval = runtime.pendingApproval

    private val fillApprovalController = FillApprovalAttemptController {
        _accountSelection.value?.selected?.cancel()
        _accountSelection.value = null
    }
    val hasActiveAttempt: Boolean get() = fillApprovalController.hasActiveAttempt

    init {
        scope.launch {
            runtime.pendingApproval.collect { current ->
                if (fillApprovalController.hasActiveAttempt && current !== fillApprovalController.activeSession) cancelActiveFillApproval()
            }
        }
    }

    fun cancelActiveFillApproval() = fillApprovalController.cancelActiveAttempt()

    fun denyFill(session: PendingApprovalSession, reason: String = "Denied by user") {
        session.deferred.complete(FillResponse(session.request.requestId, FillStatus.DENIED, error = reason))
    }

    fun chooseAccount(selection: AccountSelection, entryId: String?) {
        selection.selected.complete(entryId)
    }

    fun handleApproveFill(
        session: PendingApprovalSession,
        isActivityStarted: () -> Boolean,
        isVaultBusy: () -> Boolean,
        authenticator: BiometricAuthenticator,
    ) {
        if (!isActivityStarted() || !runtime.visible ||
            runtime.pendingApproval.value !== session || !session.deferred.isActive || fillApprovalController.hasActiveAttempt) return
        val requestId = session.request.requestId
        if (isVaultBusy()) {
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
        val handle = authenticator.authenticate(
            title = "Approve Autofill",
            subtitle = "${session.ui.pcName} → ${session.canonicalOrigin.canonicalString}",
            cipher = cipher,
            onAuthenticated = { activated ->
                fillApprovalController.ifActive(token, session) {
                    if (!isActivityStarted()) {
                        fillApprovalController.finish(token)
                        return@ifActive
                    }
                    fillApprovalController.authenticated(token)
                    val job = scope.launch(start = CoroutineStart.LAZY) {
                        try {
                            if (runtime.pendingApproval.value !== session || !session.deferred.isActive ||
                                !fillApprovalController.isAttemptActive(token, session)) return@launch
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
        fillApprovalController.setPrompt(token, handle)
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
        val matches = try { withContext(ioDispatcher) {
            try { vaultRepository.findMatchingEntries(matchingDek, origin, allowDev).filter { !totp || it.hasTotp } }
            finally { matchingDek.zeroize() }
        } } finally { matchingDek.zeroize() }
        val target = when (matches.size) {
            0 -> return FillResponse(requestId, FillStatus.NOT_FOUND)
            1 -> matches.single().entryId
            else -> {
                val selection = AccountSelection(session, matches)
                _accountSelection.value = selection
                try {
                    select<String?> {
                        selection.selected.onAwait { it }
                        session.deferred.onJoin { null }
                    }
                } finally {
                    if (_accountSelection.value === selection) _accountSelection.value = null
                    selection.selected.cancel()
                } ?: return FillResponse(requestId, FillStatus.DENIED, error = "Account selection cancelled")
            }
        }
        if (!paired()) return removed()
        if (runtime.pendingApproval.value !== session || !session.deferred.isActive) {
            return FillResponse(requestId, FillStatus.EXPIRED)
        }
        val releaseDek = copyDekForIo() ?: return FillResponse(requestId, FillStatus.DENIED, error = "Approval cancelled")
        val (stillPaired, secret) = try {
            releaseIfStillPaired(session, { pairingStore.findByPublicKey(session.pcPub) }) {
                withContext(ioDispatcher) {
                    try {
                        if (!paired()) return@withContext null
                        vaultRepository.releaseCredential(releaseDek, origin, target, runtime.settings.value.allowDevLocalhost)
                    }
                    finally { releaseDek.zeroize() }
                }
            }
        } finally { releaseDek.zeroize() }
        if (!stillPaired || !paired()) return removed()
        if (runtime.pendingApproval.value !== session || !session.deferred.isActive) return FillResponse(requestId, FillStatus.EXPIRED)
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

    override fun onCleared() {
        cancelActiveFillApproval()
        scope.cancel()
    }
}
