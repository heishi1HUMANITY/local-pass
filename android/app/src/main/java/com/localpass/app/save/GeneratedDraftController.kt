package com.localpass.app.save

import com.localpass.app.conformance.RuntimeTransition
import com.localpass.app.conformance.RuntimeTransitionBus
import com.localpass.app.conformance.RuntimeTransitionListener
import com.localpass.app.crypto.PasswordGenerationPolicy
import com.localpass.app.crypto.PasswordGenerator
import com.localpass.app.crypto.PolicyValidationResult
import com.localpass.app.crypto.zeroize
import com.localpass.app.protocol.CanonicalOrigin
import com.localpass.app.security.SensitiveSurfaceCoordinator
import com.localpass.app.vault.VaultRepository
import java.io.Closeable
import java.nio.CharBuffer
import java.nio.charset.CodingErrorAction
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

internal data class GeneratedDraftMetadata(
    val origin: CanonicalOrigin,
    val username: String,
    val mode: VaultRepository.GeneratedWriteMode,
    val expectedEntryId: String?,
    val allowSubdomains: Boolean,
    val totpAction: VaultRepository.GeneratedTotpAction,
    val expectedGeneration: Long,
)

internal data class GeneratedDraftUiState(
    val operationId: String,
    val revision: Long,
    val metadata: GeneratedDraftMetadata,
    val policy: PasswordGenerationPolicy,
    val policyValidation: PolicyValidationResult,
    val usedInDraft: Boolean,
    val hasCandidate: Boolean,
    val expiresAtElapsedMs: Long,
    val biometricInProgress: Boolean,
    val preview: SaveCandidatePreview,
)

internal class PreparedGeneratedSave(
    val challenge: VaultRepository.GeneratedWriteChallenge,
    val promptIdentity: Any,
    val biometricLease: SensitiveSurfaceCoordinator.BiometricLease,
)

/**
 * Runtime-owned authority for the local generated-password draft.
 * Holds a single SensitiveSurfaceCoordinator.SurfaceLease(GENERATED_EDITOR) across
 * generation, preview, regeneration, and biometric commit, with a non-extendable 60s monotonic TTL.
 */
internal class GeneratedDraftController(
    private val vault: VaultRepository,
    private val surfaceCoordinator: SensitiveSurfaceCoordinator,
    private val elapsed: () -> Long,
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Default),
    private val transitionObserver: RuntimeTransitionListener? = null,
    private val onExpiredOrClosed: ((String?) -> Unit)? = null,
) : Closeable {
    private val random = SecureRandom()

    private class ActiveDraft(
        val operationId: String,
        val metadata: GeneratedDraftMetadata,
        val lease: SensitiveSurfaceCoordinator.SurfaceLease,
        val expiresAtElapsedMs: Long,
        var revision: Long,
        var policy: PasswordGenerationPolicy,
        var policyValidation: PolicyValidationResult,
        var candidateChars: CharArray?,
        var usedInDraft: Boolean = false,
        var biometricLease: SensitiveSurfaceCoordinator.BiometricLease? = null,
        var challenge: VaultRepository.GeneratedWriteChallenge? = null,
        var promptIdentity: Any? = null,
        var expiryJob: Job? = null,
    ) {
        fun wipeCandidate() {
            candidateChars?.fill('\u0000')
            candidateChars = null
        }

        fun closeBiometric() {
            challenge?.close()
            challenge = null
            promptIdentity = null
            biometricLease?.close()
            biometricLease = null
        }

        fun closeAll() {
            expiryJob?.cancel()
            expiryJob = null
            closeBiometric()
            wipeCandidate()
            lease.close()
        }
    }

    private var active: ActiveDraft? = null
    private var closed = false
    private val _uiState = MutableStateFlow<GeneratedDraftUiState?>(null)
    val uiState: StateFlow<GeneratedDraftUiState?> = _uiState.asStateFlow()

    fun isActive(): Boolean = vault.withWriterAuthority {
        expireIfNeeded()
        active != null
    }

    fun openDraft(
        metadata: GeneratedDraftMetadata,
        initialPolicy: PasswordGenerationPolicy = PasswordGenerationPolicy(),
    ): Boolean = vault.withWriterAuthority {
        expireIfNeeded()
        val modeTag = metadata.mode.name.lowercase()
        if (closed || active != null) {
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.GeneratedDraftOpened(modeTag, accepted = false) }
            return@withWriterAuthority false
        }
        if (!vault.isUnlocked()) {
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.GeneratedDraftOpened(modeTag, accepted = false) }
            return@withWriterAuthority false
        }
        if (metadata.origin.scheme != "https") {
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.GeneratedDraftOpened(modeTag, accepted = false) }
            return@withWriterAuthority false
        }
        if (vault.currentGeneration() != metadata.expectedGeneration) {
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.GeneratedDraftOpened(modeTag, accepted = false) }
            return@withWriterAuthority false
        }
        when (metadata.mode) {
            VaultRepository.GeneratedWriteMode.CREATE -> if (metadata.expectedEntryId != null) {
                RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.GeneratedDraftOpened(modeTag, accepted = false) }
                return@withWriterAuthority false
            }
            VaultRepository.GeneratedWriteMode.REPLACE -> if (metadata.expectedEntryId.isNullOrBlank()) {
                RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.GeneratedDraftOpened(modeTag, accepted = false) }
                return@withWriterAuthority false
            }
        }

        val validation = PasswordGenerator.validatePolicy(initialPolicy)
        if (validation !is PolicyValidationResult.Valid) {
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.GeneratedDraftOpened(modeTag, accepted = false) }
            return@withWriterAuthority false
        }

        val lease = surfaceCoordinator.tryAcquire(SensitiveSurfaceCoordinator.Kind.GENERATED_EDITOR)
            ?: run {
                RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.GeneratedDraftOpened(modeTag, accepted = false) }
                return@withWriterAuthority false
            }

        val now = elapsed()
        val expiresAt = plus(now, DRAFT_TTL_MS)
        val opBytes = ByteArray(16)
        val operationId = try {
            random.nextBytes(opBytes)
            Base64.getUrlEncoder().withoutPadding().encodeToString(opBytes)
        } finally {
            opBytes.zeroize()
        }

        val generated = try {
            PasswordGenerator.generate(
                policy = initialPolicy,
                deadlineElapsedMs = expiresAt,
                elapsed = elapsed,
                isCancelled = { closed },
            )
        } catch (_: Exception) {
            lease.close()
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.GeneratedDraftOpened(modeTag, accepted = false) }
            return@withWriterAuthority false
        }

        val draft = ActiveDraft(
            operationId = operationId,
            metadata = metadata,
            lease = lease,
            expiresAtElapsedMs = expiresAt,
            revision = 1L,
            policy = initialPolicy,
            policyValidation = validation,
            candidateChars = generated,
            usedInDraft = false,
        )
        active = draft
        draft.expiryJob = scheduleExpiry(draft, expiresAt)
        publishState(draft)
        RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.GeneratedDraftOpened(modeTag, accepted = true) }
        true
    }

    fun updatePolicy(newPolicy: PasswordGenerationPolicy): Boolean = vault.withWriterAuthority {
        expireIfNeeded()
        val draft = active ?: return@withWriterAuthority false
        if (!vault.isUnlocked()) {
            closeDraft(draft, "Vault locked.")
            return@withWriterAuthority false
        }
        if (draft.biometricLease != null) return@withWriterAuthority false
        if (newPolicy != draft.policy) {
            draft.closeBiometric()
            draft.wipeCandidate()
            draft.usedInDraft = false
            draft.revision += 1L
        }
        draft.policy = newPolicy
        draft.policyValidation = PasswordGenerator.validatePolicy(newPolicy)
        publishState(draft)
        true
    }

    fun regenerate(): Boolean = vault.withWriterAuthority {
        expireIfNeeded()
        val draft = active ?: run {
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.GeneratedDraftRegenerated(accepted = false) }
            return@withWriterAuthority false
        }
        if (!vault.isUnlocked()) {
            closeDraft(draft, "Vault locked.")
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.GeneratedDraftRegenerated(accepted = false) }
            return@withWriterAuthority false
        }
        if (draft.biometricLease != null) {
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.GeneratedDraftRegenerated(accepted = false) }
            return@withWriterAuthority false
        }
        val validation = PasswordGenerator.validatePolicy(draft.policy)
        draft.policyValidation = validation
        if (validation !is PolicyValidationResult.Valid) {
            publishState(draft)
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.GeneratedDraftRegenerated(accepted = false) }
            return@withWriterAuthority false
        }
        val nextChars = try {
            PasswordGenerator.generate(
                policy = draft.policy,
                deadlineElapsedMs = draft.expiresAtElapsedMs,
                elapsed = elapsed,
                isCancelled = { closed || active !== draft },
            )
        } catch (_: Exception) {
            expireIfNeeded()
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.GeneratedDraftRegenerated(accepted = false) }
            return@withWriterAuthority false
        }
        draft.closeBiometric()
        draft.wipeCandidate()
        draft.candidateChars = nextChars
        draft.usedInDraft = false
        draft.revision += 1L
        publishState(draft)
        RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.GeneratedDraftRegenerated(accepted = true) }
        true
    }

    fun useInDraft(): Boolean = vault.withWriterAuthority {
        expireIfNeeded()
        val draft = active ?: return@withWriterAuthority false
        if (!vault.isUnlocked()) {
            closeDraft(draft, "Vault locked.")
            return@withWriterAuthority false
        }
        if (draft.candidateChars == null || draft.biometricLease != null) return@withWriterAuthority false
        draft.usedInDraft = true
        publishState(draft)
        true
    }

    fun discard(reason: String? = null) = vault.withWriterAuthority {
        val draft = active ?: return@withWriterAuthority
        closeDraft(draft, reason)
    }

    fun onMetadataEdited() = discard("Generated password draft cancelled because entry metadata changed.")

    fun prepareSave(createCipher: (VaultRepository.DeviceWrap) -> Cipher): PreparedGeneratedSave? =
        vault.withWriterAuthority {
            expireIfNeeded()
            val draft = active ?: run {
                RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.GeneratedDraftBiometricPrepared(accepted = false) }
                return@withWriterAuthority null
            }
            if (!vault.isUnlocked()) {
                closeDraft(draft, "Vault locked.")
                RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.GeneratedDraftBiometricPrepared(accepted = false) }
                return@withWriterAuthority null
            }
            val chars = draft.candidateChars ?: run {
                RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.GeneratedDraftBiometricPrepared(accepted = false) }
                return@withWriterAuthority null
            }
            if (!draft.usedInDraft || draft.biometricLease != null) {
                RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.GeneratedDraftBiometricPrepared(accepted = false) }
                return@withWriterAuthority null
            }

            val bioLease = draft.lease.tryAcquireBiometric() ?: run {
                RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.GeneratedDraftBiometricPrepared(accepted = false) }
                return@withWriterAuthority null
            }
            val promptIdentity = Any()
            val passwordBytes = encodeUtf8(chars) ?: run {
                bioLease.close()
                RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.GeneratedDraftBiometricPrepared(accepted = false) }
                return@withWriterAuthority null
            }

            val challenge = try {
                vault.prepareGeneratedWrite(
                    operationId = draft.operationId,
                    revision = draft.revision,
                    source = SOURCE_LOCAL_GENERATOR,
                    origin = draft.metadata.origin.canonicalString,
                    username = draft.metadata.username,
                    mode = draft.metadata.mode,
                    expectedEntryId = draft.metadata.expectedEntryId,
                    password = passwordBytes,
                    allowSubdomains = draft.metadata.allowSubdomains,
                    totpAction = draft.metadata.totpAction,
                    expectedGeneration = draft.metadata.expectedGeneration,
                    expiresAtElapsedMs = draft.expiresAtElapsedMs,
                    elapsedNowMs = elapsed(),
                    promptIdentity = promptIdentity,
                    createCipher = createCipher,
                )
            } catch (_: Exception) {
                passwordBytes.zeroize()
                bioLease.close()
                RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.GeneratedDraftBiometricPrepared(accepted = false) }
                return@withWriterAuthority null
            }

            draft.biometricLease = bioLease
            draft.challenge = challenge
            draft.promptIdentity = promptIdentity
            publishState(draft)
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.GeneratedDraftBiometricPrepared(accepted = true) }
            PreparedGeneratedSave(challenge, promptIdentity, bioLease)
        }

    fun finishSave(
        challenge: VaultRepository.GeneratedWriteChallenge,
        promptIdentity: Any,
        authenticatedCipher: Cipher,
        nowEpochSec: Long = System.currentTimeMillis() / 1000L,
    ): VaultRepository.GeneratedWriteResult = vault.withWriterAuthority {
        val draft = active
        if (draft == null || draft.challenge !== challenge || draft.promptIdentity !== promptIdentity) {
            challenge.close()
            RuntimeTransitionBus.emitTo(transitionObserver) {
                RuntimeTransition.GeneratedDraftCommitted(VaultRepository.GeneratedWriteResult.NOT_SAVED.name)
            }
            return@withWriterAuthority VaultRepository.GeneratedWriteResult.NOT_SAVED
        }
        if (!vault.isUnlocked()) {
            closeDraft(draft, "Vault locked.")
            RuntimeTransitionBus.emitTo(transitionObserver) {
                RuntimeTransition.GeneratedDraftCommitted(VaultRepository.GeneratedWriteResult.NOT_SAVED.name)
            }
            return@withWriterAuthority VaultRepository.GeneratedWriteResult.NOT_SAVED
        }
        val result = vault.finishGeneratedWrite(
            challenge = challenge,
            promptIdentity = promptIdentity,
            authenticatedCipher = authenticatedCipher,
            elapsedNowMs = elapsed(),
            sourceStillValid = { source, opId, rev ->
                val current = active
                current != null &&
                    !closed &&
                    vault.isUnlocked() &&
                    source == SOURCE_LOCAL_GENERATOR &&
                    current.operationId == opId &&
                    current.revision == rev &&
                    elapsed() < current.expiresAtElapsedMs
            },
            nowEpochSec = nowEpochSec,
        )
        RuntimeTransitionBus.emitTo(transitionObserver) {
            RuntimeTransition.GeneratedDraftCommitted(result.name)
        }
        closeDraft(draft, reason = null)
        result
    }

    fun cancelBiometric() = vault.withWriterAuthority {
        val draft = active ?: return@withWriterAuthority
        draft.closeBiometric()
        if (elapsed() >= draft.expiresAtElapsedMs) {
            closeDraft(draft, "Generated password draft expired.")
        } else {
            publishState(draft)
        }
    }

    private fun borrowCandidate(draft: ActiveDraft, block: (CharArray) -> Unit) {
        vault.withWriterAuthority {
            expireIfNeeded()
            if (active !== draft) return@withWriterAuthority
            val chars = draft.candidateChars ?: return@withWriterAuthority
            val copy = chars.copyOf()
            try {
                block(copy)
            } finally {
                copy.fill('\u0000')
            }
        }
    }

    private fun expireIfNeeded() {
        val draft = active ?: return
        if (elapsed() >= draft.expiresAtElapsedMs) {
            closeDraft(draft, "Generated password draft expired after 60 seconds.", expired = true)
        }
    }

    private fun scheduleExpiry(draft: ActiveDraft, deadline: Long): Job = scope.launch {
        while (true) {
            val remaining = (deadline - elapsed()).coerceAtLeast(1L)
            delay(remaining)
            val done = vault.withWriterAuthority {
                if (active !== draft || closed) {
                    true
                } else if (elapsed() >= deadline) {
                    closeDraft(draft, "Generated password draft expired after 60 seconds.", expired = true)
                    true
                } else {
                    false
                }
            }
            if (done) break
        }
    }

    private fun closeDraft(draft: ActiveDraft, reason: String?, expired: Boolean = false) {
        if (active === draft) {
            active = null
        }
        draft.closeAll()
        _uiState.value = null
        RuntimeTransitionBus.emitTo(transitionObserver) {
            RuntimeTransition.GeneratedDraftClosed(expired = expired)
        }
        if (reason != null) {
            onExpiredOrClosed?.invoke(reason)
        }
    }

    private fun publishState(draft: ActiveDraft) {
        val preview = SaveCandidatePreview { block -> borrowCandidate(draft, block) }
        _uiState.value = GeneratedDraftUiState(
            operationId = draft.operationId,
            revision = draft.revision,
            metadata = draft.metadata,
            policy = draft.policy,
            policyValidation = draft.policyValidation,
            usedInDraft = draft.usedInDraft,
            hasCandidate = draft.candidateChars != null,
            expiresAtElapsedMs = draft.expiresAtElapsedMs,
            biometricInProgress = draft.biometricLease != null,
            preview = preview,
        )
    }

    private fun encodeUtf8(chars: CharArray): ByteArray? {
        val buf = CharBuffer.wrap(chars)
        return try {
            val encoded = Charsets.UTF_8.newEncoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .encode(buf)
            try {
                ByteArray(encoded.remaining()).also { encoded.get(it) }
            } finally {
                if (encoded.hasArray()) encoded.array().zeroize()
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun plus(now: Long, duration: Long): Long =
        if (now > Long.MAX_VALUE - duration) Long.MAX_VALUE else now + duration

    override fun close() = vault.withWriterAuthority {
        closed = true
        active?.let { closeDraft(it, null) }
        scope.cancel()
    }

    companion object {
        const val DRAFT_TTL_MS = 60_000L
        const val SOURCE_LOCAL_GENERATOR = "local-generator"
    }
}
