package com.localpass.app.ui.viewmodel

import androidx.lifecycle.ViewModel
import com.localpass.app.FillPromptHandle
import com.localpass.app.LocalPassRuntime
import com.localpass.app.crypto.PasswordGenerationPolicy
import com.localpass.app.protocol.CanonicalOrigin
import com.localpass.app.protocol.OriginMatcher
import com.localpass.app.protocol.OriginValidationResult
import com.localpass.app.save.GeneratedDraftMetadata
import com.localpass.app.save.GeneratedDraftUiState
import com.localpass.app.save.RemoteSaveCoordinator
import com.localpass.app.save.SaveCandidatePreview
import com.localpass.app.save.SaveRevealController
import com.localpass.app.security.BiometricAuthenticator
import com.localpass.app.security.SensitiveSurfaceCoordinator
import com.localpass.app.vault.VaultRepository
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction

internal class ActiveSaveReview(
    val summary: RemoteSaveCoordinator.PendingSummary,
    val operationIdHex: String,
    val challenge: VaultRepository.AutomaticWriteChallenge,
    val canonicalOrigin: CanonicalOrigin,
    val review: VaultRepository.AutomaticReview,
    val preview: SaveCandidatePreview,
    val lease: SensitiveSurfaceCoordinator.SurfaceLease,
    val revealController: SaveRevealController,
    var prompt: FillPromptHandle? = null,
    var biometricLease: SensitiveSurfaceCoordinator.BiometricLease? = null,
    var finishing: Boolean = false
)

/** Remote (PC) save review and the local generated-password draft, with their biometric commits. */
internal class SaveViewModel(
    private val runtime: LocalPassRuntime,
    private val uiStatus: UiStatusHolder,
    dispatcher: CoroutineDispatcher = Dispatchers.Main.immediate,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
) : ViewModel() {
    private val scope = CoroutineScope(SupervisorJob() + dispatcher)
    private val keystoreManager get() = runtime.keystore

    val pendingSaves = runtime.pendingSaves
    val generatedDraft = runtime.generatedDraft
    val generatedRevealController = SaveRevealController()

    private val _activeSaveReview = MutableStateFlow<ActiveSaveReview?>(null)
    val activeSaveReview: StateFlow<ActiveSaveReview?> = _activeSaveReview.asStateFlow()
    private var activeGeneratedPrompt: FillPromptHandle? = null
    private var generatedSaveInProgress = false

    init {
        scope.launch {
            runtime.reviewClosed.collect { closedId ->
                val current = _activeSaveReview.value
                if (current != null && current.operationIdHex == closedId && !current.finishing) {
                    closeActiveSaveReview(current, cancelLocally = false)
                    uiStatus.post("Pending password save expired or was cancelled.")
                }
            }
        }
        scope.launch {
            runtime.generatedDraftClosed.collect { reason ->
                generatedRevealController.remask()
                activeGeneratedPrompt?.cancelAuthentication()
                activeGeneratedPrompt = null
                generatedSaveInProgress = false
                uiStatus.post(reason)
            }
        }
    }

    fun remaskSensitiveContent() {
        _activeSaveReview.value?.revealController?.remask()
        generatedRevealController.remask()
    }

    fun startRemoteSaveReview(operationIdHex: String) {
        if (_activeSaveReview.value != null) return
        val summary = runtime.pendingSaves.value.firstOrNull { toHex(it.operationId) == operationIdHex }
        if (summary == null) {
            uiStatus.post("Pending password save is no longer available.")
            return
        }
        val lease = runtime.surfaceCoordinator.tryAcquire(SensitiveSurfaceCoordinator.Kind.SAVE_REVIEW)
        if (lease == null) {
            uiStatus.post("Another protected screen is active.")
            return
        }
        val challenge = runCatching {
            runtime.saveCoordinator.prepareReview(summary.peer, summary.operationId) { wrap ->
                keystoreManager.forVaultKey(wrap.keyId).createUnwrapCipher(wrap.bytes)
            }
        }.getOrNull()
        if (challenge == null) {
            lease.close()
            uiStatus.post("Pending password save expired or is no longer available.")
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
            uiStatus.post("LocalPass did not save this password.")
            return
        }
        val preview = SaveCandidatePreview { block ->
            challenge.reviewValue { bytes -> withDecodedChars(bytes, block) }
        }
        _activeSaveReview.value = ActiveSaveReview(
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

    fun dismissPendingSave(operationIdHex: String) {
        val summary = runtime.pendingSaves.value.firstOrNull { toHex(it.operationId) == operationIdHex } ?: return
        runtime.saveCoordinator.cancelLocally(summary.peer, summary.operationId)
        uiStatus.post("LocalPass did not save this password.")
    }

    fun cancelRemoteSaveReview(active: ActiveSaveReview) {
        closeActiveSaveReview(active, cancelLocally = true)
        uiStatus.post("LocalPass did not save this password.")
    }

    fun approveRemoteSave(active: ActiveSaveReview, authenticator: BiometricAuthenticator) {
        active.revealController.remask()
        if (_activeSaveReview.value !== active || active.finishing) return
        val bioLease = active.lease.tryAcquireBiometric() ?: return
        active.biometricLease = bioLease
        active.prompt = authenticator.authenticate(
            title = "Save Password",
            subtitle = "${active.summary.source} → ${active.canonicalOrigin.canonicalString}",
            cipher = active.challenge.cipher,
            biometricLease = bioLease,
            onAuthenticated = { authedCipher ->
                active.biometricLease?.close()
                active.biometricLease = null
                active.prompt = null
                if (_activeSaveReview.value !== active || active.finishing) return@authenticate
                active.finishing = true
                scope.launch {
                    try {
                        val status = withContext(ioDispatcher) {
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
                        uiStatus.post(when (status) {
                            RemoteSaveCoordinator.Status.DONE ->
                                "Password saved to your vault. Unlock your vault to manage logins."
                            RemoteSaveCoordinator.Status.NOT_SAVED, RemoteSaveCoordinator.Status.PENDING ->
                                "LocalPass did not save this password."
                            RemoteSaveCoordinator.Status.UNKNOWN ->
                                "Save outcome is uncertain. Unlock your vault and verify whether the password was saved before retrying."
                        })
                    } finally {
                        active.finishing = false
                        if (_activeSaveReview.value === active) closeActiveSaveReview(active, cancelLocally = false)
                    }
                }
            },
            onError = { error ->
                active.biometricLease?.close()
                active.biometricLease = null
                active.prompt = null
                closeActiveSaveReview(active, cancelLocally = true)
                uiStatus.post("LocalPass did not save this password ($error).")
            }
        )
    }

    fun closeActiveSaveReview(active: ActiveSaveReview, cancelLocally: Boolean) {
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
        if (_activeSaveReview.value === active) _activeSaveReview.value = null
    }

    fun openGeneratedPassword(metadata: GeneratedDraftMetadata) {
        if (!runtime.generatedDraftController.openDraft(metadata)) {
            uiStatus.post("Could not open password generator (another protected screen is active or the vault changed).")
        }
    }

    fun updateGeneratedPolicy(policy: PasswordGenerationPolicy) { runtime.generatedDraftController.updatePolicy(policy) }

    fun useGeneratedInDraft() { runtime.generatedDraftController.useInDraft() }

    fun regenerateGenerated() { runtime.generatedDraftController.regenerate() }

    fun discardGeneratedDraft() {
        generatedRevealController.remask()
        runtime.generatedDraftController.discard()
        uiStatus.post("Generated password discarded.")
    }

    fun saveGeneratedPassword(state: GeneratedDraftUiState, authenticator: BiometricAuthenticator) {
        generatedRevealController.remask()
        if (generatedSaveInProgress) return
        val prepared = runtime.generatedDraftController.prepareSave { wrap ->
            keystoreManager.forVaultKey(wrap.keyId).createUnwrapCipher(wrap.bytes)
        }
        if (prepared == null) {
            uiStatus.post("Generated password draft expired or is unavailable.")
            return
        }
        activeGeneratedPrompt = authenticator.authenticate(
            title = "Save Generated Password",
            subtitle = "${state.metadata.origin.canonicalString} — ${state.metadata.username}",
            cipher = prepared.challenge.cipher,
            onAuthenticated = { authedCipher ->
                activeGeneratedPrompt = null
                generatedSaveInProgress = true
                scope.launch {
                    try {
                        val result = withContext(ioDispatcher) {
                            runtime.generatedDraftController.finishSave(
                                prepared.challenge,
                                prepared.promptIdentity,
                                authedCipher
                            )
                        }
                        runtime.refreshVault()
                        uiStatus.post(when (result) {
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
                        })
                    } finally {
                        generatedSaveInProgress = false
                    }
                }
            },
            onError = { error ->
                activeGeneratedPrompt = null
                runtime.generatedDraftController.cancelBiometric()
                uiStatus.post("Biometric confirmation cancelled ($error).")
            }
        )
    }

    /** Deterministic teardown when the screen stops. */
    fun onActivityStop() {
        remaskSensitiveContent()
        _activeSaveReview.value?.takeIf { !it.finishing }?.let { closeActiveSaveReview(it, cancelLocally = true) }
        if (!generatedSaveInProgress) {
            activeGeneratedPrompt?.cancelAuthentication()
            activeGeneratedPrompt = null
            runtime.generatedDraftController.discard()
        }
    }

    override fun onCleared() {
        remaskSensitiveContent()
        _activeSaveReview.value?.let { closeActiveSaveReview(it, cancelLocally = !it.finishing) }
        activeGeneratedPrompt?.cancelAuthentication()
        activeGeneratedPrompt = null
        runtime.generatedDraftController.discard()
        scope.cancel()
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
}
