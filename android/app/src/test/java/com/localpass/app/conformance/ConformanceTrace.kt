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

    companion object {
        /**
         * Creates an ephemeral trace builder validated in a temp directory via
         * [ConformanceTraceChecker] and never written to `build/conformance-traces/`.
         */
        fun ephemeral(
            traceId: String,
            model: String,
            feature: String,
            initialState: Map<String, Any?> = emptyMap(),
            metadata: Map<String, Any?> = emptyMap()
        ): ConformanceTraceBuilder = ConformanceTraceBuilder(traceId, model, feature, initialState, metadata)
    }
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

/**
 * Synchronized capture scope installing a [RuntimeTransitionListener] on [RuntimeTransitionBus].
 * Also directly passable into coordinator constructors accepting `transitionObserver`.
 * Supports an optional test-only [mutator] to prove negative traces are rejected by TLC.
 */
internal class RuntimeTraceRecorder(
    private val mutator: ((RuntimeTransition) -> RuntimeTransition)? = null
) : RuntimeTransitionListener, AutoCloseable {
    private val lock = Any()
    private val captured = mutableListOf<RuntimeTransition>()

    init {
        RuntimeTransitionBus.setListener(this)
    }

    override fun onTransition(transition: RuntimeTransition) {
        val recorded = if (mutator != null) mutator.invoke(transition) else transition
        synchronized(lock) {
            captured += recorded
        }
    }

    fun snapshot(): List<RuntimeTransition> = synchronized(lock) {
        captured.toList()
    }

    fun take(): List<RuntimeTransition> = synchronized(lock) {
        val copy = captured.toList()
        captured.clear()
        copy
    }

    override fun close() {
        RuntimeTransitionBus.setListener(null)
    }
}

internal data class TraceCheckOutcome(
    val ok: Boolean,
    val phase: String,
    val summary: String,
    val rawJson: JSONObject
)

/**
 * Invokes `formal/conformance/trace-checker.mjs` on a temporary trace file (never polluting
 * `android/app/build/conformance-traces/`) so JUnit tests can verify both positive and
 * deliberately mutated negative traces against real TLC v1.7.4.
 */
internal object ConformanceTraceChecker {
    private fun resolveRepoRoot(): File {
        val candidates = listOf(
            File("."),
            File(".."),
            File("../.."),
            File("../../..")
        )
        return candidates.firstOrNull { File(it, "formal/conformance/trace-checker.mjs").isFile }
            ?.canonicalFile
            ?: error("Unable to locate formal/conformance/trace-checker.mjs from ${File(".").absolutePath}")
    }

    fun check(traceJson: JSONObject): TraceCheckOutcome {
        val repoRoot = resolveRepoRoot()
        val checkerScript = File(repoRoot, "formal/conformance/trace-checker.mjs")
        val tmpDir = java.nio.file.Files.createTempDirectory("localpass-android-trace-check-").toFile()
        val traceId = traceJson.optString("traceId", "android-trace-check")
        val traceFile = File(tmpDir, "$traceId.json")
        return try {
            traceFile.writeText(traceJson.toString(2) + "\n", Charsets.UTF_8)
            val pb = ProcessBuilder("node", checkerScript.absolutePath, traceFile.absolutePath, "--json")
                .directory(repoRoot)
                .redirectErrorStream(false)
            val process = pb.start()
            val stdout = process.inputStream.bufferedReader(Charsets.UTF_8).readText()
            val stderr = process.errorStream.bufferedReader(Charsets.UTF_8).readText()
            val finished = process.waitFor(60, java.util.concurrent.TimeUnit.SECONDS)
            if (!finished) {
                process.destroyForcibly()
                error("trace-checker.mjs timed out for trace '$traceId'")
            }
            require(stdout.isNotBlank()) {
                "trace-checker.mjs produced empty stdout for '$traceId' (exit=${process.exitValue()}): $stderr"
            }
            val parsed = JSONObject(stdout)
            TraceCheckOutcome(
                ok = parsed.optBoolean("ok", false),
                phase = parsed.optString("phase", "unknown"),
                summary = parsed.optString("summary", ""),
                rawJson = parsed
            )
        } finally {
            tmpDir.deleteRecursively()
        }
    }
}
