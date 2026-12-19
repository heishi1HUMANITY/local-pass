package com.localpass.app

import com.localpass.app.conformance.RuntimeTransition
import com.localpass.app.conformance.RuntimeTransitionBus
import com.localpass.app.conformance.RuntimeTransitionListener
import com.localpass.app.conformance.sanitizeOriginTag
import com.localpass.app.protocol.FillRequest
import com.localpass.app.protocol.FillResponse
import com.localpass.app.protocol.FillStatus
import com.localpass.app.protocol.OriginMatcher
import com.localpass.app.protocol.OriginValidationResult
import com.localpass.app.protocol.ReplayCheckResult
import com.localpass.app.protocol.ReplayGuard
import com.localpass.app.security.SensitiveSurfaceCoordinator
import com.localpass.app.ui.PendingApprovalUiModel
import com.localpass.app.vault.PairedPcRecord
import com.localpass.app.vault.PairingStore
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/** Notification side effects of a pending approval; injected so JVM tests never touch the platform. */
internal interface ApprovalNotificationSink {
    fun showApproval()
    fun clearApproval()
}

internal object NoopApprovalNotificationSink : ApprovalNotificationSink {
    override fun showApproval() = Unit
    override fun clearApproval() = Unit
}

/** Admission, replay protection, and approval publication for PC fill requests. */
internal class FillSessionCoordinator(
    private val pairingStore: PairingStore,
    private val surfaceCoordinator: SensitiveSurfaceCoordinator,
    private val replayGuard: ReplayGuard = ReplayGuard(),
    private val approvalRegistry: FillApprovalRegistry = FillApprovalRegistry(),
    private val mainDispatcher: CoroutineDispatcher = Dispatchers.Main.immediate,
    private val notifications: ApprovalNotificationSink = NoopApprovalNotificationSink,
    private val transitionObserver: RuntimeTransitionListener? = null,
) {
    private val approvalMutex = Mutex()
    val pendingApproval = approvalRegistry.pendingApproval

    fun cancelMatchingPeer(pcId: String, pcPub: ByteArray?, reason: String = "Paired PC removed"): Boolean = approvalRegistry.cancelMatchingPeer(pcId, pcPub, reason)

    fun cancelAll(reason: String): Boolean = approvalRegistry.cancelAll(reason)

    suspend fun processFillRequest(
        pc: PairedPcRecord,
        req: FillRequest,
        allowDevLocalhost: () -> Boolean,
        isUiVisible: () -> Boolean,
        isBackgroundListening: () -> Boolean,
    ): FillResponse {
        val reqTag = req.requestId.firstOrNull()?.toInt()?.and(0xFF) ?: 0
        // 1. Replay & clock skew check (±30s, unique 16-byte request_id)
        when (val replay = replayGuard.checkAndRecord(req.requestId, req.timestampMs)) {
            is ReplayCheckResult.Rejected -> {
                RuntimeTransitionBus.emitTo(transitionObserver) {
                    RuntimeTransition.FillRequestRejected(
                        reqTag,
                        sanitizeOriginTag(req.origin),
                        sanitizeOriginTag(req.topLevelOrigin),
                        "replay_or_skew"
                    )
                }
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
            topLevelOriginRaw = req.topLevelOrigin,
            allowDevLocalhost = allowDevLocalhost()
        )
        val canonicalOrigin = when (originResult) {
            is OriginValidationResult.Valid -> originResult.origin
            is OriginValidationResult.Rejected -> {
                RuntimeTransitionBus.emitTo(transitionObserver) {
                    RuntimeTransition.FillRequestRejected(
                        reqTag,
                        sanitizeOriginTag(req.origin),
                        sanitizeOriginTag(req.topLevelOrigin),
                        "origin_mismatch"
                    )
                }
                return FillResponse(
                    requestId = req.requestId,
                    status = originResult.status,
                    error = originResult.reason
                )
            }
        }

        if (!approvalMutex.tryLock()) {
            RuntimeTransitionBus.emitTo(transitionObserver) {
                RuntimeTransition.FillRequestRejected(
                    reqTag,
                    sanitizeOriginTag(canonicalOrigin.canonicalString),
                    sanitizeOriginTag(req.topLevelOrigin),
                    "busy"
                )
            }
            return FillResponse(req.requestId, FillStatus.DENIED,
                error = "Another approval request is already pending")
        }
        val surfaceLease = surfaceCoordinator.tryAcquire(SensitiveSurfaceCoordinator.Kind.PC_FILL)
        if (surfaceLease == null) {
            approvalMutex.unlock()
            RuntimeTransitionBus.emitTo(transitionObserver) {
                RuntimeTransition.FillRequestRejected(
                    reqTag,
                    sanitizeOriginTag(canonicalOrigin.canonicalString),
                    sanitizeOriginTag(req.topLevelOrigin),
                    "surface_busy"
                )
            }
            return FillResponse(req.requestId, FillStatus.DENIED,
                error = "Another protected screen is active")
        }
        val session = PendingApprovalSession(pc.pcId, pc.pcPub, pc.pairedAtEpochSec, req, canonicalOrigin, PendingApprovalUiModel(
            requestIdHex = req.requestId.joinToString("") { "%02x".format(it) },
            pcName = pc.pcName,
            rawOrigin = req.origin,
            rawTopLevelOrigin = req.topLevelOrigin,
            canonicalOrigin = canonicalOrigin,
            isCrossOrigin = false,
            action = req.action
        ), surfaceLease)
        try {
            val denied = withContext(mainDispatcher) {
                val listening = isUiVisible() || isBackgroundListening()
                if (!listening) "Listener stopped"
                else if (!approvalRegistry.publishIfAllowed(session) {
                    (isUiVisible() || isBackgroundListening()) && session.isStillPairedWith(pairingStore.findByPublicKey(pc.pcPub))
                }) { if (!isUiVisible() && !isBackgroundListening()) "Listener stopped" else "Paired PC removed" }
                else {
                    if (!isUiVisible() && isBackgroundListening() && pendingApproval.value === session) notifications.showApproval()
                    null
                }
            }
            if (denied != null) {
                RuntimeTransitionBus.emitTo(transitionObserver) {
                    RuntimeTransition.FillRequestRejected(
                        reqTag,
                        sanitizeOriginTag(canonicalOrigin.canonicalString),
                        sanitizeOriginTag(req.topLevelOrigin),
                        "listener_or_unpaired"
                    )
                }
                return FillResponse(req.requestId, FillStatus.DENIED, error = denied)
            }
            RuntimeTransitionBus.emitTo(transitionObserver) {
                RuntimeTransition.FillRequestAdmitted(
                    reqTag,
                    sanitizeOriginTag(canonicalOrigin.canonicalString),
                    sanitizeOriginTag(req.topLevelOrigin),
                    req.action.name.lowercase()
                )
            }
            val response = withTimeoutOrNull(req.timeoutMs.coerceIn(1_000L, 60_000L)) { session.deferred.await() }
                ?: FillResponse(req.requestId, FillStatus.EXPIRED, error = "Approval timed out")
            RuntimeTransitionBus.emitTo(transitionObserver) {
                RuntimeTransition.FillRequestResolved(reqTag, response.status.name)
            }
            return response
        } finally {
            session.deferred.cancel()
            withContext(NonCancellable + mainDispatcher) {
                approvalRegistry.clear(session)
                notifications.clearApproval()
            }
            surfaceLease.close()
            approvalMutex.unlock()
        }
    }
}
