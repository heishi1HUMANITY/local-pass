package com.localpass.app.autofill

import java.io.Closeable
import java.nio.CharBuffer
import java.nio.charset.CodingErrorAction
import java.security.SecureRandom
import java.util.Base64

/** Evidence is produced only by a release-reviewed browser-specific adapter. */
internal enum class BrowserNodeKind { VERIFIED_FORM, NATIVE_APP, EMBEDDED_WEBVIEW, OMNIBOX, UNKNOWN }
internal enum class BrowserSaveMode { CREATE, REPLACE }
internal data class BrowserField<I>(
    val id: I, val formOwner: String, val kind: BrowserNodeKind,
    val ancestry: List<CommittedFrame>,
)
internal data class BrowserFormEvidence<I>(
    val identity: BrowserIdentity,
    val adapterId: String,
    val root: String,
    val mode: BrowserSaveMode,
    val account: BrowserField<I>,
    val newPassword: BrowserField<I>,
    val confirmation: BrowserField<I>?,
    val existingPassword: BrowserField<I>?,
)

/** Inspection must not read AutofillValue or node text. Only trusted adapters can provide evidence. */
internal interface BrowserSaveAdapter<S, I> {
    val id: String
    fun inspect(structure: S, identity: BrowserIdentity): BrowserFormEvidence<I>?
    /** Reject values longer than maxChars before allocating the owned copy. */
    fun readValue(structure: S, field: I, maxChars: Int): CharArray?
}
internal data class BrowserAdapterRegistration<S, I>(val pin: BrowserPin, val adapter: BrowserSaveAdapter<S, I>)
/** Epoch must change under writer authority on every browser-save policy transition. */
internal data class BrowserSaveAuthorization(val generation: Long, val policyEpoch: Long)
internal data class BrowserSavePreparation<I>(val token: String, val account: I, val newPassword: I, val confirmation: I?)

/** Single-owner candidate; consumers must close it on every path. */
internal class BrowserSaveCandidate(
    val identity: BrowserIdentity, val adapterId: String, val origin: String,
    val mode: BrowserSaveMode, val authorization: BrowserSaveAuthorization, val deadlineElapsedMs: Long,
    val username: ByteArray, val password: ByteArray,
) : Closeable {
    override fun close() { username.fill(0); password.fill(0) }
}

/** Bounded volatile framework-session bindings; no candidate is read during preparation. */
internal class BrowserSaveSessions<S, I>(
    private val registrations: List<BrowserAdapterRegistration<S, I>>,
    private val now: () -> Long,
    private val random: SecureRandom = SecureRandom(),
) {
    private data class Binding<I>(val evidence: BrowserFormEvidence<I>, val origin: String, val authorization: BrowserSaveAuthorization, val deadline: Long)
    private val sessions = mutableMapOf<String, Binding<I>>()

    @Synchronized fun prepare(structure: S, identity: BrowserIdentity, authorization: BrowserSaveAuthorization?): BrowserSavePreparation<I>? {
        if (authorization == null) return null
        expire()
        if (sessions.size >= MAX_SESSIONS) return null
        val registration = registration(identity) ?: return null
        val evidence = registration.adapter.inspect(structure, identity) ?: return null
        val origin = validate(evidence, identity, registration) ?: return null
        val tokenBytes = ByteArray(16).also(random::nextBytes)
        val token = try { Base64.getUrlEncoder().withoutPadding().encodeToString(tokenBytes) } finally { tokenBytes.fill(0) }
        if (sessions.containsKey(token)) return null
        sessions[token] = Binding(copyEvidence(evidence), origin, authorization, now() + TTL_MS)
        return BrowserSavePreparation(token, evidence.account.id, evidence.newPassword.id, evidence.confirmation?.id)
    }

    /** Claims a token once; reinspection and pin checks happen before the first value read. */
    @Synchronized fun take(structure: S, identity: BrowserIdentity, token: String, currentAuthorization: BrowserSaveAuthorization?): BrowserSaveCandidate? {
        expire()
        val binding = sessions.remove(token) ?: return null
        if (currentAuthorization == null || currentAuthorization != binding.authorization || now() >= binding.deadline) return null
        val registration = registration(identity) ?: return null
        val fresh = registration.adapter.inspect(structure, identity) ?: return null
        if (validate(fresh, identity, registration) != binding.origin || fresh != binding.evidence) return null
        var account: CharArray? = null
        var password: CharArray? = null
        var confirmation: CharArray? = null
        var accountBytes: ByteArray? = null
        var passwordBytes: ByteArray? = null
        try {
            account = registration.adapter.readValue(structure, fresh.account.id, 512) ?: return null
            if (now() >= binding.deadline) return null
            password = registration.adapter.readValue(structure, fresh.newPassword.id, 1024) ?: return null
            if (now() >= binding.deadline) return null
            if (fresh.confirmation != null) {
                confirmation = registration.adapter.readValue(structure, fresh.confirmation.id, 1024) ?: return null
                if (!password.contentEquals(confirmation)) return null
            }
            if (account.size > 512 || password.size > 1024 || confirmation?.size?.let { it > 1024 } == true || !validAccount(account)) return null
            accountBytes = encodeUtf8(account, 512) ?: return null
            passwordBytes = encodeUtf8(password, 1024) ?: return null
            if (now() >= binding.deadline) return null
            return BrowserSaveCandidate(identity.copy(signerSha256 = identity.signerSha256.toSet()), fresh.adapterId, binding.origin,
                fresh.mode, binding.authorization, binding.deadline, accountBytes, passwordBytes).also { accountBytes = null; passwordBytes = null }
        } finally {
            account?.fill('\u0000'); password?.fill('\u0000'); confirmation?.fill('\u0000')
            accountBytes?.fill(0); passwordBytes?.fill(0)
        }
    }

    private fun registration(identity: BrowserIdentity): BrowserAdapterRegistration<S, I>? = registrations.singleOrNull {
        it.pin.packageName == identity.packageName && it.pin.signerSha256.isNotEmpty() &&
            it.pin.signerSha256 == identity.signerSha256 && identity.version in it.pin.versions
    }
    private fun validate(evidence: BrowserFormEvidence<I>, identity: BrowserIdentity, registration: BrowserAdapterRegistration<S, I>): String? {
        if (evidence.identity != identity || evidence.adapterId != registration.adapter.id || evidence.root.isBlank()) return null
        val fields = listOfNotNull(evidence.account, evidence.newPassword, evidence.confirmation, evidence.existingPassword)
        if (fields.map { it.id }.toSet().size != fields.size || fields.any { it.kind != BrowserNodeKind.VERIFIED_FORM || it.formOwner.isBlank() || it.formOwner != evidence.account.formOwner }) return null
        if (evidence.mode == BrowserSaveMode.CREATE && evidence.existingPassword != null ||
            evidence.mode == BrowserSaveMode.REPLACE && evidence.existingPassword == null) return null
        var origin: String? = null
        for (field in fields) {
            val fieldOrigin = BrowserSaveProvenance.verifiedOrigin(identity, field.ancestry, listOf(registration.pin)) ?: return null
            if (origin != null && origin != fieldOrigin) return null
            origin = fieldOrigin
        }
        return origin
    }
    private fun copyEvidence(e: BrowserFormEvidence<I>): BrowserFormEvidence<I> {
        fun field(f: BrowserField<I>) = f.copy(ancestry = f.ancestry.toList())
        return e.copy(identity = e.identity.copy(signerSha256 = e.identity.signerSha256.toSet()), account = field(e.account),
            newPassword = field(e.newPassword), confirmation = e.confirmation?.let(::field), existingPassword = e.existingPassword?.let(::field))
    }
    private fun expire() { val time = now(); sessions.entries.removeAll { it.value.deadline <= time } }
    private companion object { const val MAX_SESSIONS = 16; const val TTL_MS = 60_000L }
}

private fun validAccount(value: CharArray): Boolean {
    var i = 0
    while (i < value.size) {
        val code = Character.codePointAt(value, i)
        if (Character.isISOControl(code) || code == 0x061c || code == 0x200e || code == 0x200f || code in 0x202a..0x202e || code in 0x2066..0x2069) return false
        i += Character.charCount(code)
    }
    return true
}
private fun encodeUtf8(value: CharArray, limit: Int): ByteArray? {
    val output = java.nio.ByteBuffer.allocate(limit + 1)
    return try {
        val encoder = Charsets.UTF_8.newEncoder().onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        val input = CharBuffer.wrap(value)
        if (!encoder.encode(input, output, true).isUnderflow || input.hasRemaining()) return null
        if (!encoder.flush(output).isUnderflow || output.position() !in 1..limit) return null
        output.flip()
        ByteArray(output.remaining()).also(output::get)
    } finally { output.array().fill(0) }
}
