package com.localpass.app

import com.localpass.app.crypto.zeroize
import com.localpass.app.protocol.*
import com.localpass.app.security.SensitiveSurfaceCoordinator
import com.localpass.app.ui.PendingApprovalUiModel
import com.localpass.app.vault.PairedPcRecord
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

internal class PendingApprovalSession(
    val pcId: String, pcPub: ByteArray, val pairedAtEpochSec: Long,
    val request: FillRequest, val canonicalOrigin: CanonicalOrigin,
    val ui: PendingApprovalUiModel, val surfaceLease: SensitiveSurfaceCoordinator.SurfaceLease,
    val deferred: CompletableDeferred<FillResponse> = CompletableDeferred()
) {
    private val key = pcPub.copyOf()
    val pcPub get() = key.copyOf()
    fun matchesPeer(pcId: String, pcPub: ByteArray?) = this.pcId == pcId || (pcPub != null && key.contentEquals(pcPub))
    fun isStillPairedWith(record: PairedPcRecord?) = record != null && record.pcId == pcId &&
        record.pairedAtEpochSec == pairedAtEpochSec && key.contentEquals(record.pcPub)
}

internal class FillApprovalRegistry {
    private val lock = Any()
    private val state = MutableStateFlow<PendingApprovalSession?>(null)
    val pendingApproval = state.asStateFlow()
    fun publishIfAllowed(session: PendingApprovalSession, isAllowed: () -> Boolean): Boolean = synchronized(lock) {
        if (!isAllowed()) false else { state.value = session; true }
    }
    fun cancelMatchingPeer(pcId: String, pcPub: ByteArray?, reason: String = "Paired PC removed"): Boolean =
        cancel(reason) { it.matchesPeer(pcId, pcPub) }
    fun cancelAll(reason: String): Boolean = cancel(reason) { true }
    private fun cancel(reason: String, matches: (PendingApprovalSession) -> Boolean): Boolean {
        val current = synchronized(lock) {
            state.value?.takeIf(matches)?.also { state.value = null }
        } ?: return false
        current.deferred.complete(FillResponse(current.request.requestId, FillStatus.DENIED, error = reason))
        return true
    }
    fun clear(session: PendingApprovalSession) = synchronized(lock) {
        if (state.value === session) state.value = null
    }
}

internal fun interface FillPromptHandle { fun cancelAuthentication() }

internal class FillApprovalAttemptController(private val clearSelection: () -> Unit) {
    internal class AttemptToken
    private var activeAttempt: AttemptToken? = null
    var activeSession: PendingApprovalSession? = null
        private set
    private var prompt: FillPromptHandle? = null
    private var lease: AutoCloseable? = null
    private var dek: ByteArray? = null
    private var job: Job? = null
    val hasActiveAttempt get() = activeAttempt != null
    fun begin(session: PendingApprovalSession, biometricLease: AutoCloseable): AttemptToken {
        check(!hasActiveAttempt)
        return AttemptToken().also { activeAttempt = it; activeSession = session; lease = biometricLease }
    }
    fun isAttemptActive(token: AttemptToken, session: PendingApprovalSession) = activeAttempt === token && activeSession === session
    fun ifActive(token: AttemptToken, session: PendingApprovalSession, action: () -> Unit) {
        if (isAttemptActive(token, session)) action()
    }
    fun setPrompt(token: AttemptToken, handle: FillPromptHandle) { if (activeAttempt === token) prompt = handle else handle.cancelAuthentication() }
    fun authenticated(token: AttemptToken) { if (activeAttempt === token) { lease?.close(); lease = null; prompt = null } }
    fun setDek(token: AttemptToken, value: ByteArray) { if (activeAttempt === token) dek = value else value.zeroize() }
    fun copyDekForIo(token: AttemptToken): ByteArray? = if (activeAttempt === token) dek?.copyOf() else null
    fun setJob(token: AttemptToken, value: Job) { if (activeAttempt === token) job = value else value.cancel() }
    fun finish(token: AttemptToken) { if (activeAttempt === token) cancelActiveAttempt() }
    fun cancelActiveAttempt() {
        activeAttempt = null
        activeSession = null
        val oldPrompt = prompt; prompt = null
        oldPrompt?.cancelAuthentication()
        lease?.close(); lease = null
        dek?.zeroize(); dek = null
        job?.cancel(); job = null
        clearSelection()
    }
}

/** Owns the native fill resources and releases them once, including on expiry. */
internal class NativeFillTeardown {
    var tornDown = false
        private set
    var prompt: FillPromptHandle? = null
    var biometricLease: AutoCloseable? = null
    var dialogDismiss: (() -> Unit)? = null
    var dek: ByteArray? = null
    var surfaceLease: AutoCloseable? = null
    var cancelExpiry: (() -> Unit)? = null

    fun teardown() {
        if (tornDown) return
        tornDown = true
        com.localpass.app.conformance.RuntimeTransitionBus.emit {
            com.localpass.app.conformance.RuntimeTransition.NativeFillTornDown(alreadyTornDown = false)
        }
        val expiry = cancelExpiry; cancelExpiry = null
        expiry?.invoke()
        val activePrompt = prompt; prompt = null
        activePrompt?.cancelAuthentication()
        val activeBiometricLease = biometricLease; biometricLease = null
        activeBiometricLease?.close()
        val dismiss = dialogDismiss; dialogDismiss = null
        dismiss?.invoke()
        dek?.zeroize(); dek = null
        val activeSurfaceLease = surfaceLease; surfaceLease = null
        activeSurfaceLease?.close()
    }
}

internal suspend fun <T> releaseIfStillPaired(
    session: PendingApprovalSession,
    findPeer: () -> PairedPcRecord?,
    release: suspend () -> T
): Pair<Boolean, T?> {
    if (!session.isStillPairedWith(findPeer())) return false to null
    val result = release()
    return if (session.isStillPairedWith(findPeer())) true to result else false to null
}
