package com.localpass.app.conformance

import com.localpass.app.FillSessionCoordinator
import com.localpass.app.crypto.NoiseCrypto
import com.localpass.app.crypto.PairingKeyWrapper
import com.localpass.app.protocol.FillAction
import com.localpass.app.protocol.FillRequest
import com.localpass.app.protocol.FillResponse
import com.localpass.app.protocol.FillStatus
import com.localpass.app.protocol.OriginMatcher
import com.localpass.app.protocol.OriginValidationResult
import com.localpass.app.protocol.ReplayCheckResult
import com.localpass.app.protocol.ReplayGuard
import com.localpass.app.security.SensitiveSurfaceCoordinator
import com.localpass.app.vault.PairedPcRecord
import com.localpass.app.vault.PairingStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec

class Feat0203ConformanceTest {

    @get:Rule
    val temp = TemporaryFolder()

    private class TestPairingKey : PairingKeyWrapper {
        private val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        override fun protect(plaintext: ByteArray): ByteArray {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key)
            return cipher.iv + cipher.doFinal(plaintext)
        }

        override fun unprotect(blob: ByteArray): ByteArray {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, blob.copyOfRange(0, 12)))
            return cipher.doFinal(blob.copyOfRange(12, blob.size))
        }
    }

    private fun syntheticRequestId(reqNum: Int): ByteArray =
        ByteArray(ReplayGuard.REQUEST_ID_BYTES) { idx -> if (idx == 0) reqNum.toByte() else 0x10 }

    @Test
    fun originReplayAdmissionOrderAndApprovalLifecycleEmitsValidTraces() {
        val baseWallMs = 1_700_000_000_000L

        // Trace 1: paired peer + valid origin + fresh reqId -> approve subdomain -> reject replay
        RuntimeTraceRecorder().use { recorder ->
            val guard = ReplayGuard(maxClockSkewMs = 1_000L, cacheTtlMs = 60_000L, transitionObserver = recorder)
            val origin1 = "https://app.bank.example"
            val originCheck1 = OriginMatcher.validateRequestOrigins(origin1, origin1)
            assertTrue(originCheck1 is OriginValidationResult.Valid)
            val canonical1 = (originCheck1 as OriginValidationResult.Valid).origin
            val reqId1 = syntheticRequestId(1)
            assertEquals(ReplayCheckResult.Accepted, guard.checkAndRecord(reqId1, timestampMs = baseWallMs, nowMs = baseWallMs))
            assertTrue(OriginMatcher.matchesEntry(canonical1, "https://bank.example", allowSubdomains = true))
            val replayDup = guard.checkAndRecord(reqId1, timestampMs = baseWallMs, nowMs = baseWallMs)
            assertTrue(replayDup is ReplayCheckResult.Rejected)
            assertEquals(FillStatus.EXPIRED, (replayDup as ReplayCheckResult.Rejected).status)

            val transitions = recorder.take()
            assertTrue(transitions.any { it is RuntimeTransition.OriginValidated && it.allowed })
            assertTrue(transitions.any { it is RuntimeTransition.OriginEntryMatched && it.matched })
            assertTrue(transitions.any { it is RuntimeTransition.ReplayChecked && !it.accepted })

            RuntimeTraceProjector.projectOriginReplay(
                ConformanceTraceBuilder(
                    traceId = "android-feat03-origin-replay-valid",
                    model = "LocalPassOriginReplay",
                    feature = "FEAT-03"
                ),
                transitions = transitions
            ).writeToDisk()
        }

        // Trace 2: cross-origin iframe rejection + out-of-window clock skew rejection
        RuntimeTraceRecorder().use { recorder ->
            val guard2 = ReplayGuard(maxClockSkewMs = 1_000L, cacheTtlMs = 60_000L, transitionObserver = recorder)
            val crossOriginRes = OriginMatcher.validateRequestOrigins(
                originRaw = "https://bank.example",
                topLevelOriginRaw = "https://evilbank.example"
            )
            assertTrue(crossOriginRes is OriginValidationResult.Rejected)
            assertEquals(FillStatus.ORIGIN_MISMATCH, (crossOriginRes as OriginValidationResult.Rejected).status)

            val skewRes = guard2.checkAndRecord(
                syntheticRequestId(1),
                timestampMs = baseWallMs + 2_000L,
                nowMs = baseWallMs
            )
            assertTrue(skewRes is ReplayCheckResult.Rejected)
            assertEquals(FillStatus.EXPIRED, (skewRes as ReplayCheckResult.Rejected).status)

            val transitions = recorder.take()
            assertTrue(transitions.any { it is RuntimeTransition.OriginValidated && !it.allowed && it.crossOrigin })
            assertTrue(transitions.any { it is RuntimeTransition.ReplayChecked && !it.accepted && it.clockSkewRejected })

            RuntimeTraceProjector.projectOriginReplay(
                ConformanceTraceBuilder(
                    traceId = "android-feat03-cross-origin-skew-reject",
                    model = "LocalPassOriginReplay",
                    feature = "FEAT-03"
                ),
                transitions = transitions
            ).writeToDisk()
        }
    }

    @Test
    fun autofillApprovalLifecycleEmitsValidTraces(): Unit = runBlocking {
        val pcKeys = NoiseCrypto.generateX25519KeyPair()
        val pc = PairedPcRecord("paired1", "Workstation-01", pcKeys.publicKey, 100L, null)
        val store = PairingStore(temp.newFolder("feat02-pairing"), TestPairingKey())
        store.savePairedPc(pc)

        // Trace 1: live FillSessionCoordinator approval
        RuntimeTraceRecorder().use { recorder ->
            val coord = FillSessionCoordinator(
                pairingStore = store,
                surfaceCoordinator = SensitiveSurfaceCoordinator(),
                replayGuard = ReplayGuard(transitionObserver = recorder),
                mainDispatcher = Dispatchers.Unconfined,
                transitionObserver = recorder
            )
            val req = FillRequest(
                requestId = syntheticRequestId(1),
                timestampMs = System.currentTimeMillis(),
                timeoutMs = 5_000L,
                origin = "https://bank.example",
                topLevelOrigin = "https://bank.example",
                action = FillAction.LOGIN
            )
            val deferredResponse = async {
                coord.processFillRequest(
                    pc = pc,
                    req = req,
                    allowDevLocalhost = { false },
                    isUiVisible = { true },
                    isBackgroundListening = { false }
                )
            }
            val session = coord.pendingApproval.filterNotNull().first()
            session.deferred.complete(
                FillResponse(
                    req.requestId,
                    FillStatus.APPROVED,
                    credential = com.localpass.app.protocol.CredentialPayload(
                        username = "acct-user",
                        secret = "synthetic-cred-01"
                    )
                )
            )
            val res = deferredResponse.await()
            assertEquals(FillStatus.APPROVED, res.status)

            val transitions = recorder.take()
            assertTrue(transitions.any { it is RuntimeTransition.FillRequestAdmitted })
            assertTrue(transitions.any { it is RuntimeTransition.FillRequestResolved && it.status == "APPROVED" })
            assertTrue(transitions.joinToString("\n").contains("synthetic-cred-01").not())

            RuntimeTraceProjector.projectAutofill(
                ConformanceTraceBuilder(
                    traceId = "android-feat02-autofill-approval",
                    model = "LocalPassAutofill",
                    feature = "FEAT-02"
                ),
                transitions = transitions
            ).writeToDisk()
        }

        // Trace 2: live FillSessionCoordinator denial
        RuntimeTraceRecorder().use { recorder ->
            val coord = FillSessionCoordinator(
                pairingStore = store,
                surfaceCoordinator = SensitiveSurfaceCoordinator(),
                replayGuard = ReplayGuard(transitionObserver = recorder),
                mainDispatcher = Dispatchers.Unconfined,
                transitionObserver = recorder
            )
            val req = FillRequest(
                requestId = syntheticRequestId(1),
                timestampMs = System.currentTimeMillis(),
                timeoutMs = 5_000L,
                origin = "https://bank.example",
                topLevelOrigin = "https://bank.example",
                action = FillAction.LOGIN
            )
            val deferredResponse = async {
                coord.processFillRequest(
                    pc = pc,
                    req = req,
                    allowDevLocalhost = { false },
                    isUiVisible = { true },
                    isBackgroundListening = { false }
                )
            }
            val session = coord.pendingApproval.filterNotNull().first()
            session.deferred.complete(FillResponse(req.requestId, FillStatus.DENIED, error = "User denied"))
            val res = deferredResponse.await()
            assertEquals(FillStatus.DENIED, res.status)

            val transitions = recorder.take()
            assertTrue(transitions.any { it is RuntimeTransition.FillRequestResolved && it.status == "DENIED" })

            RuntimeTraceProjector.projectAutofill(
                ConformanceTraceBuilder(
                    traceId = "android-feat02-autofill-deny",
                    model = "LocalPassAutofill",
                    feature = "FEAT-02"
                ),
                transitions = transitions
            ).writeToDisk()
        }
    }

    @Test
    fun replayBypassMutationRejectedByRealTlc() {
        val baseWallMs = 1_700_000_000_000L
        val mutatedTrace = RuntimeTraceRecorder { ev ->
            if (ev is RuntimeTransition.ReplayChecked && !ev.accepted && !ev.clockSkewRejected) {
                ev.copy(accepted = true)
            } else {
                ev
            }
        }.use { recorder ->
            val guard = ReplayGuard(maxClockSkewMs = 1_000L, cacheTtlMs = 60_000L, transitionObserver = recorder)
            val reqId = syntheticRequestId(1)
            assertTrue(OriginMatcher.validateRequestOrigins("https://bank.example", "https://bank.example") is OriginValidationResult.Valid)
            assertEquals(ReplayCheckResult.Accepted, guard.checkAndRecord(reqId, baseWallMs, baseWallMs))
            assertTrue(guard.checkAndRecord(reqId, baseWallMs, baseWallMs) is ReplayCheckResult.Rejected)
            RuntimeTraceProjector.projectOriginReplay(
                ConformanceTraceBuilder.ephemeral(
                    traceId = "android-neg-replay-bypass",
                    model = "LocalPassOriginReplay",
                    feature = "FEAT-03"
                ),
                recorder.take()
            ).buildJson()
        }
        val outcome = ConformanceTraceChecker.check(mutatedTrace)
        assertFalse("Mutated replay bypass must be rejected by TLC: ${outcome.summary}", outcome.ok)
        assertEquals("tlc", outcome.phase)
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
