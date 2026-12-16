package com.localpass.app.conformance

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.time.Instant
import java.util.UUID

enum class TraceDecision(val wire: String) {
    ALLOW("allow"),
    DENY("deny"),
    ACCEPT("accept"),
    REJECT("reject"),
    TIMEOUT("timeout"),
    CANCEL("cancel"),
    COMPLETE("complete"),
    ABORT("abort"),
    NOOP("noop"),
    ERROR("error"),
    RESET("reset")
}

data class TraceIds(
    val reqId: String? = null,
    val targetId: String? = null,
    val accountId: String? = null,
    val peerId: String? = null,
    val sessionId: String? = null,
    val originId: String? = null,
    val appId: String? = null,
    val frameId: String? = null
) {
    fun isEmpty(): Boolean =
        reqId == null && targetId == null && accountId == null && peerId == null &&
            sessionId == null && originId == null && appId == null && frameId == null

    fun toJson(): JSONObject = JSONObject().apply {
        reqId?.let { put("reqId", it) }
        targetId?.let { put("targetId", it) }
        accountId?.let { put("accountId", it) }
        peerId?.let { put("peerId", it) }
        sessionId?.let { put("sessionId", it) }
        originId?.let { put("originId", it) }
        appId?.let { put("appId", it) }
        frameId?.let { put("frameId", it) }
    }
}

data class TraceEvent(
    val step: Int,
    val action: String,
    val decision: TraceDecision,
    val logicalTime: Int,
    val ids: TraceIds = TraceIds(),
    val params: Map<String, Any?> = emptyMap(),
    val expectedState: Map<String, Any?> = emptyMap()
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("step", step)
        put("action", action)
        put("decision", decision.wire)
        put("logicalTime", logicalTime)
        if (!ids.isEmpty()) {
            put("ids", ids.toJson())
        }
        if (params.isNotEmpty()) {
            put("params", mapToJson(params))
        }
        if (expectedState.isNotEmpty()) {
            put("expectedState", mapToJson(expectedState))
        }
    }
}

class ConformanceTraceBuilder(
    private val traceId: String,
    private val model: String,
    private val feature: String,
    private val initialState: Map<String, Any?> = emptyMap(),
    private val metadata: Map<String, Any?> = emptyMap()
) {
    private val events = mutableListOf<TraceEvent>()

    fun addEvent(
        action: String,
        decision: TraceDecision,
        logicalTime: Int,
        ids: TraceIds = TraceIds(),
        params: Map<String, Any?> = emptyMap(),
        expectedState: Map<String, Any?> = emptyMap()
    ): ConformanceTraceBuilder {
        events += TraceEvent(
            step = events.size,
            action = action,
            decision = decision,
            logicalTime = logicalTime,
            ids = ids,
            params = params,
            expectedState = expectedState
        )
        return this
    }

    fun buildJson(): JSONObject {
        require(events.isNotEmpty()) { "Trace '$traceId' must contain at least one event" }
        val reservedKeys = setOf("runner", "gitRev", "buildId", "generatedAtUtc")
        val conflictingKey = metadata.keys.firstOrNull { it in reservedKeys }
        require(conflictingKey == null) {
            "Trace '$traceId' metadata cannot override reserved provenance key '$conflictingKey'"
        }
        val mergedMetadata = LinkedHashMap<String, Any?>(metadata.size + 4)
        mergedMetadata.putAll(metadata)
        mergedMetadata["runner"] = "android-junit"
        mergedMetadata["gitRev"] = ConformanceTraceWriter.currentGitRev()
        mergedMetadata["buildId"] = ConformanceTraceWriter.currentBuildId()
        mergedMetadata["generatedAtUtc"] = Instant.now().toString()

        return JSONObject().apply {
            put("schemaVersion", "1.0.0")
            put("traceId", traceId)
            put("model", model)
            put("feature", feature)
            if (initialState.isNotEmpty()) {
                put("initialState", mapToJson(initialState))
            }
            put("metadata", mapToJson(mergedMetadata))
            put("events", JSONArray().apply {
                events.forEach { put(it.toJson()) }
            })
        }
    }

    fun writeToDisk(): File = ConformanceTraceWriter.write(traceId, buildJson())
}

object ConformanceTraceWriter {
    private val writtenTraceIds = mutableSetOf<String>()
    private val jvmStartEpochMs = System.currentTimeMillis()
    private val jvmRunToken = UUID.randomUUID().toString().replace("-", "").substring(0, 8)
    private val hex40Regex = Regex("^[0-9a-fA-F]{40}$")

    fun normalizeGitRev(raw: String?): String {
        val trimmed = raw?.trim().orEmpty()
        if (trimmed.isEmpty()) {
            return "git:unspecified"
        }
        val stripped = if (trimmed.startsWith("git:")) trimmed.removePrefix("git:") else trimmed
        val normalized = if (hex40Regex.matches(stripped)) stripped.lowercase() else stripped
        return "git:$normalized"
    }

    fun normalizeBuildId(raw: String?): String {
        val trimmed = raw?.trim().orEmpty()
        if (trimmed.isEmpty()) {
            return "run:jvm-$jvmRunToken-$jvmStartEpochMs"
        }
        return if (trimmed.startsWith("build:") || trimmed.startsWith("run:")) {
            trimmed
        } else {
            "build:$trimmed"
        }
    }

    fun currentGitRev(): String {
        val prop = System.getProperty("localpass.conformance.gitRev")
        val env = System.getenv("LOCALPASS_CONFORMANCE_GIT_REV")
        return normalizeGitRev(if (!prop.isNullOrBlank()) prop else env)
    }

    fun currentBuildId(): String {
        val prop = System.getProperty("localpass.conformance.buildId")
        val env = System.getenv("LOCALPASS_CONFORMANCE_BUILD_ID")
        return normalizeBuildId(if (!prop.isNullOrBlank()) prop else env)
    }

    fun resolveTraceDir(): File {
        val override = System.getProperty("localpass.conformance.traceDir")
            ?.trim()
            ?.takeIf { it.isNotEmpty() }
            ?: System.getenv("LOCALPASS_CONFORMANCE_TRACE_DIR")
                ?.trim()
                ?.takeIf { it.isNotEmpty() }
        if (override != null) {
            return File(override)
        }
        val androidAppBuild = File("build")
        if (androidAppBuild.exists() || File("src/test").exists()) {
            return File("build/conformance-traces")
        }
        val nested = File("android/app")
        if (nested.exists()) {
            return File(nested, "build/conformance-traces")
        }
        return File("build/conformance-traces")
    }

    @Synchronized
    fun write(traceId: String, traceJson: JSONObject): File {
        val dir = resolveTraceDir()
        if (!dir.exists()) {
            dir.mkdirs()
        }
        val dedupeKey = "${dir.canonicalPath}::$traceId"
        if (!writtenTraceIds.add(dedupeKey)) {
            throw IllegalStateException("Duplicate conformance traceId '$traceId' written in same run")
        }
        val out = File(dir, "$traceId.json")
        out.writeText(traceJson.toString(2) + "\n", Charsets.UTF_8)
        return out
    }
}

internal fun mapToJson(map: Map<String, Any?>): JSONObject = JSONObject().apply {
    for ((k, v) in map) {
        put(k, valueToJson(v))
    }
}

private fun valueToJson(value: Any?): Any = when (value) {
    null -> JSONObject.NULL
    is Map<*, *> -> JSONObject().apply {
        for ((k, v) in value) {
            if (k is String) put(k, valueToJson(v))
        }
    }
    is Iterable<*> -> JSONArray().apply {
        value.forEach { put(valueToJson(it)) }
    }
    else -> value
}
