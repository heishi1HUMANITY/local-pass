package com.localpass.app.conformance

import com.localpass.app.protocol.FillAction
import com.localpass.app.protocol.FillStatus
import com.localpass.app.protocol.OriginMatcher
import com.localpass.app.protocol.OriginValidationResult
import com.localpass.app.protocol.ReplayCheckResult
import com.localpass.app.protocol.ReplayGuard
import com.localpass.app.ui.PendingApprovalUiModel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class Feat0203ConformanceTest {

    private fun syntheticRequestId(reqNum: Int): ByteArray =
        ByteArray(ReplayGuard.REQUEST_ID_BYTES) { idx -> if (idx == 0) reqNum.toByte() else 0x10 }

    @Test
    fun originReplayAdmissionOrderAndApprovalLifecycleEmitsValidTraces() {
        val guard = ReplayGuard(maxClockSkewMs = 1_000L, cacheTtlMs = 60_000L)
        val baseWallMs = 1_700_000_000_000L

        // Trace 1: paired peer + valid origin + fresh reqId -> approve subdomain -> reject replay
        val trace1 = ConformanceTraceBuilder(
            traceId = "android-feat03-origin-replay-valid",
            model = "LocalPassOriginReplay",
            feature = "FEAT-03"
        )

        val origin1 = "https://app.bank.example"
        val originCheck1 = OriginMatcher.validateRequestOrigins(origin1, origin1)
        assertTrue(originCheck1 is OriginValidationResult.Valid)
        val canonical1 = (originCheck1 as OriginValidationResult.Valid).origin
        val reqId1 = syntheticRequestId(1)
        val replay1 = guard.checkAndRecord(reqId1, timestampMs = baseWallMs, nowMs = baseWallMs)
        assertEquals(ReplayCheckResult.Accepted, replay1)

        val approvalUi = PendingApprovalUiModel(
            requestIdHex = "01",
            pcName = "Workstation-01",
            rawOrigin = origin1,
            rawTopLevelOrigin = origin1,
            canonicalOrigin = canonical1,
            isCrossOrigin = false,
            action = FillAction.LOGIN
        )
        assertFalse(approvalUi.isCrossOrigin)
        trace1.addEvent(
            action = "AdmitRequest",
            decision = TraceDecision.ALLOW,
            logicalTime = 0,
            ids = TraceIds(peerId = "paired1", reqId = "1", originId = "origin-app-bank", targetId = "origin-app-bank"),
            params = mapOf("noiseAuth" to true)
        )

        val matched = OriginMatcher.matchesEntry(canonical1, "https://bank.example", allowSubdomains = true)
        assertTrue(matched)
        trace1.addEvent(
            action = "BiometricApprove",
            decision = TraceDecision.COMPLETE,
            logicalTime = 0,
            ids = TraceIds(reqId = "1", originId = "origin-app-bank"),
            params = mapOf("entryOrigin" to "origin-bank", "allowSubdomains" to true)
        )

        val replayDup = guard.checkAndRecord(reqId1, timestampMs = baseWallMs, nowMs = baseWallMs)
        assertTrue(replayDup is ReplayCheckResult.Rejected)
        assertEquals(FillStatus.EXPIRED, (replayDup as ReplayCheckResult.Rejected).status)
        trace1.addEvent(
            action = "AdmitRequest",
            decision = TraceDecision.REJECT,
            logicalTime = 0,
            ids = TraceIds(peerId = "paired1", reqId = "1", originId = "origin-app-bank", targetId = "origin-app-bank"),
            params = mapOf("noiseAuth" to true)
        )
        trace1.writeToDisk()

        // Trace 2: cross-origin iframe rejection + out-of-window clock skew rejection
        val guard2 = ReplayGuard(maxClockSkewMs = 1_000L, cacheTtlMs = 60_000L)
        val trace2 = ConformanceTraceBuilder(
            traceId = "android-feat03-cross-origin-skew-reject",
            model = "LocalPassOriginReplay",
            feature = "FEAT-03"
        )
        val crossOriginRes = OriginMatcher.validateRequestOrigins(
            originRaw = "https://bank.example",
            topLevelOriginRaw = "https://evilbank.example"
        )
        assertTrue(crossOriginRes is OriginValidationResult.Rejected)
        assertEquals(FillStatus.ORIGIN_MISMATCH, (crossOriginRes as OriginValidationResult.Rejected).status)
        val blockedUi = PendingApprovalUiModel(
            requestIdHex = "01",
            pcName = "Workstation-01",
            rawOrigin = "https://bank.example",
            rawTopLevelOrigin = "https://evilbank.example",
            canonicalOrigin = null,
            isCrossOrigin = true,
            action = FillAction.LOGIN,
            rejectionReason = crossOriginRes.reason
        )
        assertTrue(blockedUi.isCrossOrigin)
        trace2.addEvent(
            action = "AdmitRequest",
            decision = TraceDecision.REJECT,
            logicalTime = 0,
            ids = TraceIds(
                peerId = "paired1",
                reqId = "1",
                originId = "origin-bank",
                targetId = "origin-phish"
            ),
            params = mapOf("noiseAuth" to true)
        )

        val skewRes = guard2.checkAndRecord(
            syntheticRequestId(1),
            timestampMs = baseWallMs + 2_000L,
            nowMs = baseWallMs
        )
        assertTrue(skewRes is ReplayCheckResult.Rejected)
        assertEquals(FillStatus.EXPIRED, (skewRes as ReplayCheckResult.Rejected).status)
        trace2.addEvent(
            action = "AdmitRequest",
            decision = TraceDecision.REJECT,
            logicalTime = 2,
            ids = TraceIds(
                peerId = "paired1",
                reqId = "1",
                originId = "origin-bank",
                targetId = "origin-bank"
            ),
            params = mapOf("noiseAuth" to true)
        )
        trace2.writeToDisk()
    }

    @Test
    fun autofillApprovalLifecycleEmitsValidTraces() {
        val approvedTrace = ConformanceTraceBuilder(
            traceId = "android-feat02-autofill-approval",
            model = "LocalPassAutofill",
            feature = "FEAT-02"
        )
        val originCheck = OriginMatcher.validateRequestOrigins("https://bank.example", "https://bank.example")
        assertTrue(originCheck is OriginValidationResult.Valid)
        val canonical = (originCheck as OriginValidationResult.Valid).origin
        val ui = PendingApprovalUiModel(
            requestIdHex = "01",
            pcName = "Workstation-01",
            rawOrigin = "https://bank.example",
            rawTopLevelOrigin = "https://bank.example",
            canonicalOrigin = canonical,
            isCrossOrigin = false,
            action = FillAction.LOGIN
        )
        assertEquals(FillAction.LOGIN, ui.action)

        approvedTrace
            .addEvent(
                action = "StartFillRequest",
                decision = TraceDecision.ALLOW,
                logicalTime = 0,
                ids = TraceIds(reqId = "1", originId = "origin-bank"),
                params = mapOf("credentialKind" to "login")
            )
            .addEvent(
                action = "PhoneApprove",
                decision = TraceDecision.ALLOW,
                logicalTime = 1,
                ids = TraceIds(reqId = "1", accountId = "acc1")
            )
            .addEvent(
                action = "ReceivePhoneResponse",
                decision = TraceDecision.ACCEPT,
                logicalTime = 1,
                ids = TraceIds(reqId = "1")
            )
            .addEvent(
                action = "DeliverCredential",
                decision = TraceDecision.COMPLETE,
                logicalTime = 1,
                ids = TraceIds(reqId = "1")
            )
            .writeToDisk()

        val deniedTrace = ConformanceTraceBuilder(
            traceId = "android-feat02-autofill-deny",
            model = "LocalPassAutofill",
            feature = "FEAT-02"
        )
        deniedTrace
            .addEvent(
                action = "StartFillRequest",
                decision = TraceDecision.ALLOW,
                logicalTime = 0,
                ids = TraceIds(reqId = "1", originId = "origin-bank"),
                params = mapOf("credentialKind" to "login")
            )
            .addEvent(
                action = "PhoneDeny",
                decision = TraceDecision.DENY,
                logicalTime = 1,
                ids = TraceIds(reqId = "1")
            )
            .addEvent(
                action = "ReceivePhoneResponse",
                decision = TraceDecision.REJECT,
                logicalTime = 1,
                ids = TraceIds(reqId = "1")
            )
            .writeToDisk()
    }

    @Test
    fun deterministicScenarioReplayPassesValidAndDetectsDeliberateMismatch() {
        val scenario = ScenarioDefinition(
            scenarioId = "android-origin-replay-01",
            category = "refusal",
            description = "Valid origin admitted, biometric approved, duplicate replay rejected by ReplayGuard.",
            model = "LocalPassOriginReplay",
            feature = "FEAT-03",
            initialState = emptyMap(),
            events = listOf(
                TraceEvent(
                    step = 0,
                    action = "AdmitRequest",
                    decision = TraceDecision.ALLOW,
                    logicalTime = 0,
                    ids = TraceIds(
                        peerId = "paired1",
                        reqId = "1",
                        originId = "https://bank.example",
                        targetId = "https://bank.example"
                    ),
                    params = mapOf("noiseAuth" to true)
                ),
                TraceEvent(
                    step = 1,
                    action = "BiometricApprove",
                    decision = TraceDecision.COMPLETE,
                    logicalTime = 0,
                    ids = TraceIds(reqId = "1", originId = "https://bank.example"),
                    params = mapOf("entryOrigin" to "https://bank.example", "allowSubdomains" to false)
                ),
                TraceEvent(
                    step = 2,
                    action = "AdmitRequest",
                    decision = TraceDecision.REJECT,
                    logicalTime = 0,
                    ids = TraceIds(
                        peerId = "paired1",
                        reqId = "1",
                        originId = "https://bank.example",
                        targetId = "https://bank.example"
                    ),
                    params = mapOf("noiseAuth" to true)
                )
            ),
            expectedOutcomes = listOf(
                ScenarioExpectedOutcome(0, "AdmitRequest", "allow", mapOf("pending" to true)),
                ScenarioExpectedOutcome(1, "BiometricApprove", "complete", mapOf("pending" to false)),
                ScenarioExpectedOutcome(2, "AdmitRequest", "reject", mapOf("pending" to false))
            )
        )

        val validReport = ScenarioReplayEngine.replay(scenario, createOriginReplayExecutor(bypassReplay = false))
        assertTrue(validReport.summary, validReport.ok)

        val mismatchReport = ScenarioReplayEngine.replay(scenario, createOriginReplayExecutor(bypassReplay = true))
        assertFalse("Deliberate replay bypass must fail scenario replay", mismatchReport.ok)
        assertEquals(2, mismatchReport.divergingStep)
        assertEquals("reject", mismatchReport.expectedDecision)
        assertEquals("allow", mismatchReport.actualDecision)
        assertTrue(mismatchReport.summary.contains("First divergence at step 2"))
    }

    private fun createOriginReplayExecutor(bypassReplay: Boolean): ScenarioExecutor = ScenarioExecutor { sc ->
        val guard = ReplayGuard(maxClockSkewMs = 1_000L, cacheTtlMs = 60_000L)
        val baseWallMs = 1_700_000_000_000L
        var pendingOrigin: String? = null
        sc.events.mapIndexed { idx, ev ->
            when (ev.action) {
                "AdmitRequest" -> {
                    val peerOk = ev.ids.peerId == "paired1"
                    val noiseOk = (ev.params["noiseAuth"] as? Boolean) ?: true
                    val origin = ev.ids.originId ?: "https://bank.example"
                    val target = ev.ids.targetId ?: origin
                    val originValid = OriginMatcher.validateRequestOrigins(origin, target) is OriginValidationResult.Valid
                    val reqNum = ev.ids.reqId?.toIntOrNull() ?: 1
                    val reqBytes = syntheticRequestId(reqNum)
                    val wallTs = baseWallMs + ev.logicalTime * 1_000L
                    val replayOk = if (bypassReplay) {
                        true
                    } else {
                        guard.checkAndRecord(reqBytes, timestampMs = wallTs, nowMs = baseWallMs) is ReplayCheckResult.Accepted
                    }
                    val admitted = peerOk && noiseOk && originValid && replayOk && pendingOrigin == null
                    if (admitted) pendingOrigin = origin
                    ScenarioStepResult(
                        step = idx,
                        action = ev.action,
                        decision = if (admitted) "allow" else "reject",
                        state = mapOf("pending" to (pendingOrigin != null))
                    )
                }
                "BiometricApprove" -> {
                    val cur = pendingOrigin
                    val entryOrigin = (ev.params["entryOrigin"] as? String) ?: "https://bank.example"
                    val allowSub = (ev.params["allowSubdomains"] as? Boolean) ?: false
                    val matched = cur != null &&
                        (OriginMatcher.canonicalize(cur) as? OriginValidationResult.Valid)?.let {
                            OriginMatcher.matchesEntry(it.origin, entryOrigin, allowSub)
                        } == true
                    pendingOrigin = null
                    ScenarioStepResult(
                        step = idx,
                        action = ev.action,
                        decision = if (matched) "complete" else "reject",
                        state = mapOf("pending" to false)
                    )
                }
                else -> error("Unsupported action ${ev.action}")
            }
        }
    }
}
