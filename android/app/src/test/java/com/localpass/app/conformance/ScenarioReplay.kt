package com.localpass.app.conformance

import org.json.JSONArray
import org.json.JSONObject
import java.io.File

data class ScenarioExpectedOutcome(
    val step: Int,
    val action: String,
    val expectedDecision: String,
    val expectedState: Map<String, Any?>? = null
)

data class ScenarioDefinition(
    val scenarioId: String,
    val category: String,
    val description: String,
    val model: String,
    val feature: String,
    val initialState: Map<String, Any?>,
    val events: List<TraceEvent>,
    val expectedOutcomes: List<ScenarioExpectedOutcome>
)

data class ScenarioStepResult(
    val step: Int,
    val action: String,
    val decision: String,
    val state: Map<String, Any?> = emptyMap()
)

data class ScenarioReplayReport(
    val ok: Boolean,
    val scenarioId: String,
    val model: String,
    val divergingStep: Int? = null,
    val expectedDecision: String? = null,
    val actualDecision: String? = null,
    val expectedState: Map<String, Any?>? = null,
    val actualState: Map<String, Any?>? = null,
    val summary: String
)

fun interface ScenarioExecutor {
    fun execute(scenario: ScenarioDefinition): List<ScenarioStepResult>
}

object ScenarioReplayEngine {
    fun replay(scenario: ScenarioDefinition, executor: ScenarioExecutor): ScenarioReplayReport {
        val actualSteps = try {
            executor.execute(scenario)
        } catch (err: Throwable) {
            val firstExp = scenario.expectedOutcomes.firstOrNull()
            return ScenarioReplayReport(
                ok = false,
                scenarioId = scenario.scenarioId,
                model = scenario.model,
                divergingStep = 0,
                expectedDecision = firstExp?.expectedDecision,
                actualDecision = null,
                summary = "Android runner threw on scenario '${scenario.scenarioId}': ${err.message}"
            )
        }

        for (i in scenario.expectedOutcomes.indices) {
            val exp = scenario.expectedOutcomes[i]
            val act = actualSteps.getOrNull(i)
                ?: return ScenarioReplayReport(
                    ok = false,
                    scenarioId = scenario.scenarioId,
                    model = scenario.model,
                    divergingStep = i,
                    expectedDecision = exp.expectedDecision,
                    actualDecision = null,
                    summary = "Android runner stopped early at step $i (${exp.action}) in '${scenario.scenarioId}'."
                )

            if (act.action != exp.action || act.decision != exp.expectedDecision) {
                return ScenarioReplayReport(
                    ok = false,
                    scenarioId = scenario.scenarioId,
                    model = scenario.model,
                    divergingStep = i,
                    expectedDecision = exp.expectedDecision,
                    actualDecision = act.decision,
                    summary = "First divergence at step $i (${exp.action}) in '${scenario.scenarioId}': expected decision '${exp.expectedDecision}', got '${act.decision}'."
                )
            }

            val expState = exp.expectedState
            if (expState != null) {
                for ((key, expVal) in expState) {
                    val actVal = act.state[key]
                    if (actVal != expVal) {
                        return ScenarioReplayReport(
                            ok = false,
                            scenarioId = scenario.scenarioId,
                            model = scenario.model,
                            divergingStep = i,
                            expectedDecision = exp.expectedDecision,
                            actualDecision = act.decision,
                            expectedState = expState,
                            actualState = act.state,
                            summary = "First state divergence at step $i (${exp.action}) in '${scenario.scenarioId}': key '$key' expected '$expVal', got '$actVal'."
                        )
                    }
                }
            }
        }

        return ScenarioReplayReport(
            ok = true,
            scenarioId = scenario.scenarioId,
            model = scenario.model,
            summary = "Scenario '${scenario.scenarioId}' (${scenario.expectedOutcomes.size} steps) replayed with zero divergence."
        )
    }

    fun resolveScenariosDir(): File {
        val candidates = listOf(
            File("formal/conformance/scenarios"),
            File("../formal/conformance/scenarios"),
            File("../../formal/conformance/scenarios"),
            File("../../../formal/conformance/scenarios")
        )
        return candidates.firstOrNull { it.isDirectory }
            ?: error("Could not locate formal/conformance/scenarios from ${File(".").absolutePath}")
    }

    fun loadBundle(file: File): List<ScenarioDefinition> {
        val root = JSONObject(file.readText(Charsets.UTF_8))
        val model = root.getString("model")
        val feature = root.getString("feature")
        val arr = root.getJSONArray("scenarios")
        val out = mutableListOf<ScenarioDefinition>()
        for (i in 0 until arr.length()) {
            val sc = arr.getJSONObject(i)
            val traceObj = sc.getJSONObject("trace")
            val initialState = traceObj.optJSONObject("initialState")?.toMap() ?: emptyMap()
            val events = parseEvents(traceObj.getJSONArray("events"))
            val outcomesArr = sc.getJSONArray("expectedOutcomes")
            val outcomes = mutableListOf<ScenarioExpectedOutcome>()
            for (j in 0 until outcomesArr.length()) {
                val o = outcomesArr.getJSONObject(j)
                outcomes += ScenarioExpectedOutcome(
                    step = o.getInt("step"),
                    action = o.getString("action"),
                    expectedDecision = o.getString("expectedDecision"),
                    expectedState = o.optJSONObject("expectedState")?.takeIf { it != JSONObject.NULL }?.toMap()
                )
            }
            out += ScenarioDefinition(
                scenarioId = sc.getString("scenarioId"),
                category = sc.getString("category"),
                description = sc.getString("description"),
                model = model,
                feature = feature,
                initialState = initialState,
                events = events,
                expectedOutcomes = outcomes
            )
        }
        return out
    }

    private fun parseEvents(arr: JSONArray): List<TraceEvent> {
        val out = mutableListOf<TraceEvent>()
        for (i in 0 until arr.length()) {
            val ev = arr.getJSONObject(i)
            val idsObj = ev.optJSONObject("ids")
            val ids = if (idsObj != null) {
                TraceIds(
                    reqId = idsObj.optString("reqId", null),
                    targetId = idsObj.optString("targetId", null),
                    accountId = idsObj.optString("accountId", null),
                    peerId = idsObj.optString("peerId", null),
                    sessionId = idsObj.optString("sessionId", null),
                    originId = idsObj.optString("originId", null),
                    appId = idsObj.optString("appId", null),
                    frameId = idsObj.optString("frameId", null)
                )
            } else TraceIds()
            val decisionWire = ev.getString("decision")
            val decision = TraceDecision.entries.first { it.wire == decisionWire }
            out += TraceEvent(
                step = ev.optInt("step", i),
                action = ev.getString("action"),
                decision = decision,
                logicalTime = ev.getInt("logicalTime"),
                ids = ids,
                params = ev.optJSONObject("params")?.toMap() ?: emptyMap(),
                expectedState = ev.optJSONObject("expectedState")?.toMap() ?: emptyMap()
            )
        }
        return out
    }
}

private fun JSONObject.toMap(): Map<String, Any?> {
    val map = linkedMapOf<String, Any?>()
    for (k in keys()) {
        val v = get(k)
        map[k] = when (v) {
            JSONObject.NULL -> null
            is JSONObject -> v.toMap()
            is JSONArray -> (0 until v.length()).map { v.get(it) }
            else -> v
        }
    }
    return map
}
