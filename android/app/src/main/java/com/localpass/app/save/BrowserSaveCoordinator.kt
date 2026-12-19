package com.localpass.app.save

import android.content.IntentSender
import com.localpass.app.autofill.BrowserAutofillSession
import com.localpass.app.autofill.BrowserSaveAdmission
import com.localpass.app.autofill.BrowserSaveAuthorization
import com.localpass.app.autofill.BrowserSaveCandidate
import com.localpass.app.autofill.BrowserSaveMode
import com.localpass.app.conformance.RuntimeTransition
import com.localpass.app.conformance.RuntimeTransitionBus
import com.localpass.app.conformance.RuntimeTransitionListener
import com.localpass.app.vault.PairingStore
import com.localpass.app.vault.VaultRepository
import java.io.Closeable
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/** Runtime-owned authority for verified Android browser save candidates. */
internal class BrowserSaveCoordinator(
    private val vault: VaultRepository,
    private val pairings: PairingStore,
    private val elapsed: () -> Long,
    private val otherActiveCount: () -> Int,
    private val createReviewIntentSender: (String) -> IntentSender?,
    private val onResolution: (VaultRepository.AutomaticWriteResult) -> Unit,
    private val onReviewClosed: (String) -> Unit,
    private val random: SecureRandom = SecureRandom(),
    private val isBuildSupported: () -> Boolean = BrowserAutofillSession::isSupportedInBuild,
    private val transitionObserver: RuntimeTransitionListener? = null,
) : BrowserSaveAdmission, Closeable {
    private class Pending(
        val source: String,
        val origin: String,
        var username: ByteArray?,
        val mode: VaultRepository.AutomaticWriteMode,
        val generation: Long,
        val policyEpoch: Long,
        var password: ByteArray?,
        var deadline: Long,
        val prompt: Any = Any(),
        var challenge: VaultRepository.AutomaticWriteChallenge? = null,
    ) {
        fun clear() {
            username?.fill(0)
            username = null
            password?.fill(0)
            password = null
            challenge?.close()
            challenge = null
        }
    }

    private val pending = mutableMapOf<String, Pending>()
    private val expiryScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var policyEpoch: Long = 0L
    private var closed = false

    private fun plus(now: Long, duration: Long): Long =
        if (now > Long.MAX_VALUE - duration) Long.MAX_VALUE else now + duration

    private fun expire() {
        val now = elapsed()
        val expired = pending.filterValues { it.deadline <= now }.keys.toList()
        expired.forEach { token ->
            val entry = pending.remove(token) ?: return@forEach
            if (entry.challenge != null) runCatching { onReviewClosed(token) }
            entry.clear()
        }
    }

    private fun scheduleExpiry(deadline: Long) {
        expiryScope.launch {
            while (true) {
                delay((deadline - elapsed()).coerceAtLeast(1L))
                val done = vault.withWriterAuthority {
                    expire()
                    elapsed() >= deadline || closed
                }
                if (done) break
            }
        }
    }

    internal fun activeSlotCount(): Int = vault.withWriterAuthority {
        expire()
        pending.size
    }

    /** Must run inside the same writer authority as PairingStore policy updates. */
    internal fun onPolicyChanged(browserEnabled: Boolean) = vault.withWriterAuthority {
        policyEpoch++
        if (!browserEnabled) {
            pending.forEach { (token, entry) ->
                if (entry.challenge != null) runCatching { onReviewClosed(token) }
                entry.clear()
            }
            pending.clear()
        }
    }

    override fun authorizationIfEnabled(): BrowserSaveAuthorization? = vault.withWriterAuthority {
        expire()
        if (closed || !isBuildSupported() || !pairings.savePolicy().browserEnabled) {
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.BrowserSaveAuthorized(allowed = false) }
            return@withWriterAuthority null
        }
        RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.BrowserSaveAuthorized(allowed = true) }
        BrowserSaveAuthorization(vault.currentGeneration(), policyEpoch)
    }

    override fun admit(candidate: BrowserSaveCandidate): IntentSender? {
        var sender: IntentSender? = null
        admitCandidate(candidate) { token ->
            sender = runCatching { createReviewIntentSender(token) }.getOrNull()
            sender != null
        }
        return sender
    }

    internal fun admitCandidate(
        candidate: BrowserSaveCandidate,
        onTokenIssued: (String) -> Boolean = { true },
    ): String? = candidate.use {
        val modeTag = if (candidate.mode == BrowserSaveMode.CREATE) "create" else "replace"
        vault.withWriterAuthority {
            expire()
            val now = elapsed()
            if (closed || !isBuildSupported() || !pairings.savePolicy().browserEnabled) {
                RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.BrowserSaveAdmitted(modeTag, accepted = false) }
                return@withWriterAuthority null
            }
            if (candidate.authorization.generation != vault.currentGeneration() ||
                candidate.authorization.policyEpoch != policyEpoch ||
                candidate.deadlineElapsedMs <= now
            ) {
                RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.BrowserSaveAdmitted(modeTag, accepted = false) }
                return@withWriterAuthority null
            }
            if (pending.size + otherActiveCount() >= MAX_SHARED_SLOTS) {
                RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.BrowserSaveAdmitted(modeTag, accepted = false) }
                return@withWriterAuthority null
            }
            if (candidate.identity.packageName.isBlank() ||
                candidate.username.size !in 1..512 ||
                candidate.password.size !in 1..1024
            ) {
                RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.BrowserSaveAdmitted(modeTag, accepted = false) }
                return@withWriterAuthority null
            }

            val tokenBytes = ByteArray(16).also(random::nextBytes)
            val token = try {
                Base64.getUrlEncoder().withoutPadding().encodeToString(tokenBytes)
            } finally {
                tokenBytes.fill(0)
            }
            if (token in pending) {
                RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.BrowserSaveAdmitted(modeTag, accepted = false) }
                return@withWriterAuthority null
            }

            var usernameCopy: ByteArray? = candidate.username.copyOf()
            var passwordCopy: ByteArray? = candidate.password.copyOf()
            try {
                if (runCatching { onTokenIssued(token) }.getOrDefault(false).not()) {
                    RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.BrowserSaveAdmitted(modeTag, accepted = false) }
                    return@withWriterAuthority null
                }
                val deadline = minOf(candidate.deadlineElapsedMs, plus(now, CANDIDATE_TTL_MS))
                val mode = if (candidate.mode == BrowserSaveMode.CREATE) {
                    VaultRepository.AutomaticWriteMode.CREATE
                } else {
                    VaultRepository.AutomaticWriteMode.REPLACE
                }
                pending[token] = Pending(
                    source = candidate.identity.packageName,
                    origin = candidate.origin,
                    username = usernameCopy,
                    mode = mode,
                    generation = candidate.authorization.generation,
                    policyEpoch = policyEpoch,
                    password = passwordCopy,
                    deadline = deadline,
                )
                usernameCopy = null
                passwordCopy = null
                scheduleExpiry(deadline)
                RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.BrowserSaveAdmitted(modeTag, accepted = true) }
                token
            } finally {
                usernameCopy?.fill(0)
                passwordCopy?.fill(0)
            }
        }
    }

    /** Returns the frozen review challenge without decrypting the vault index. */
    internal fun prepareReview(
        token: String,
        createCipher: (VaultRepository.DeviceWrap) -> Cipher,
    ): VaultRepository.AutomaticWriteChallenge? = vault.withWriterAuthority {
        expire()
        val entry = pending[token] ?: run {
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.BrowserSaveReviewPrepared(accepted = false) }
            return@withWriterAuthority null
        }
        if (entry.challenge != null) {
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.BrowserSaveReviewPrepared(accepted = false) }
            return@withWriterAuthority null
        }
        if (closed || !pairings.savePolicy().browserEnabled ||
            entry.policyEpoch != policyEpoch ||
            entry.generation != vault.currentGeneration()
        ) {
            pending.remove(token)
            entry.clear()
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.BrowserSaveReviewPrepared(accepted = false) }
            return@withWriterAuthority null
        }
        val usernameBytes = entry.username ?: run {
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.BrowserSaveReviewPrepared(accepted = false) }
            return@withWriterAuthority null
        }
        val password = entry.password ?: run {
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.BrowserSaveReviewPrepared(accepted = false) }
            return@withWriterAuthority null
        }
        entry.username = null
        entry.password = null
        entry.deadline = minOf(entry.deadline, plus(elapsed(), REVIEW_TTL_MS))
        scheduleExpiry(entry.deadline)
        try {
            val decoded = Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(usernameBytes))
            val username = try {
                decoded.toString()
            } finally {
                if (decoded.hasArray()) decoded.array().fill('\u0000')
            }
            val challenge = vault.prepareAutomaticWrite(
                source = entry.source,
                operationId = token,
                origin = entry.origin,
                username = username,
                mode = entry.mode,
                password = password,
                expectedGeneration = entry.generation,
                promptIdentity = entry.prompt,
                createCipher = createCipher,
            ).also { entry.challenge = it }
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.BrowserSaveReviewPrepared(accepted = true) }
            challenge
        } catch (_: Exception) {
            password.fill(0)
            pending.remove(token)
            entry.clear()
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.BrowserSaveReviewPrepared(accepted = false) }
            null
        } finally {
            usernameBytes.fill(0)
        }
    }

    internal fun finishReview(
        token: String,
        challenge: VaultRepository.AutomaticWriteChallenge,
        authenticatedCipher: Cipher,
        serviceConfirmed: Boolean,
        valueConfirmed: Boolean,
    ): VaultRepository.AutomaticWriteResult = vault.withWriterAuthority {
        expire()
        val entry = pending[token] ?: run {
            RuntimeTransitionBus.emitTo(transitionObserver) {
                RuntimeTransition.BrowserSaveReviewFinished(VaultRepository.AutomaticWriteResult.NOT_SAVED.name)
            }
            return@withWriterAuthority VaultRepository.AutomaticWriteResult.NOT_SAVED
        }
        if (!serviceConfirmed || !valueConfirmed || closed || !pairings.savePolicy().browserEnabled ||
            entry.policyEpoch != policyEpoch || entry.challenge !== challenge
        ) {
            RuntimeTransitionBus.emitTo(transitionObserver) {
                RuntimeTransition.BrowserSaveReviewFinished(VaultRepository.AutomaticWriteResult.NOT_SAVED.name)
            }
            return@withWriterAuthority VaultRepository.AutomaticWriteResult.NOT_SAVED
        }

        val result = vault.finishAutomaticWrite(challenge, entry.prompt, authenticatedCipher, { source, op ->
            pending[op] === entry && source == entry.source && entry.deadline > elapsed() &&
                !closed && pairings.savePolicy().browserEnabled && entry.policyEpoch == policyEpoch
        })
        pending.remove(token)
        runCatching { onReviewClosed(token) }
        entry.clear()
        RuntimeTransitionBus.emitTo(transitionObserver) {
            RuntimeTransition.BrowserSaveReviewFinished(result.name)
        }
        if (result == VaultRepository.AutomaticWriteResult.DONE ||
            result == VaultRepository.AutomaticWriteResult.UNKNOWN
        ) {
            onResolution(result)
        }
        result
    }

    internal fun cancel(token: String) = vault.withWriterAuthority {
        expire()
        val entry = pending.remove(token) ?: return@withWriterAuthority
        if (entry.challenge != null) runCatching { onReviewClosed(token) }
        entry.clear()
    }

    override fun close() = vault.withWriterAuthority {
        closed = true
        expiryScope.cancel()
        pending.forEach { (token, entry) ->
            if (entry.challenge != null) runCatching { onReviewClosed(token) }
            entry.clear()
        }
        pending.clear()
    }

    private companion object {
        const val MAX_SHARED_SLOTS = 4
        const val CANDIDATE_TTL_MS = 60_000L
        const val REVIEW_TTL_MS = 30_000L
    }
}
