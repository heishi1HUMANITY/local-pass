package com.localpass.app.vault

import com.localpass.app.crypto.KeystoreManager
import com.localpass.app.crypto.VaultCrypto
import com.localpass.app.crypto.zeroize
import uniffi.localpass_core_ffi.vaultUnwrapDekWithWrapper as ffiVaultUnwrapDekWithWrapper
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.util.IdentityHashMap
import java.util.UUID
import javax.crypto.Cipher

/** Session state the challenge workflows must advance; implemented by [VaultRepository]. */
internal interface VaultSessionHost {
    val generation: Long
    fun bumpGeneration()
    fun lockVault()
    fun checkGeneration(expected: Long)
}

/**
 * Owns biometric-bound write/recovery challenges and their buffered secrets.
 * Every operation synchronizes on the repository monitor passed as [lock], so challenge objects
 * handed to callers can never race with lock(), expiry, or other writers.
 */
internal class VaultChallengeManager(
    private val lock: Any,
    private val storage: VaultStorage,
    private val host: VaultSessionHost,
) {
    private data class AutomaticSnapshot(
        val source: String, val operationId: String, val origin: String, val username: String,
        val mode: VaultRepository.AutomaticWriteMode, val expectedGeneration: Long,
        val wrapper: VaultRepository.DeviceWrap, val promptIdentity: Any, val password: ByteArray
    )

    private data class GeneratedSnapshot(
        val operationId: String,
        val revision: Long,
        val source: String,
        val origin: String,
        val username: String,
        val mode: VaultRepository.GeneratedWriteMode,
        val expectedEntryId: String?,
        val password: ByteArray,
        val allowSubdomains: Boolean,
        val totpAction: VaultRepository.GeneratedTotpAction,
        val expectedGeneration: Long,
        val expiresAtElapsedMs: Long,
        val wrapper: VaultRepository.DeviceWrap,
        val promptIdentity: Any
    )

    private data class RecoverySnapshot(
        val entryId: String, val action: VaultRepository.RecoveryAction, val expectedGeneration: Long,
        val wrapper: VaultRepository.DeviceWrap, val promptIdentity: Any
    )

    private val automaticChallenges = IdentityHashMap<VaultRepository.AutomaticWriteChallenge, AutomaticSnapshot>()
    private val generatedChallenges = IdentityHashMap<VaultRepository.GeneratedWriteChallenge, GeneratedSnapshot>()
    private val recoveryChallenges = IdentityHashMap<VaultRepository.RecoveryChallenge, RecoverySnapshot>()

    fun clearAll() = synchronized(lock) {
        automaticChallenges.values.forEach { it.password.zeroize() }
        automaticChallenges.clear()
        generatedChallenges.values.forEach { it.password.zeroize() }
        generatedChallenges.clear()
        recoveryChallenges.clear()
    }

    // ---- automatic (remote / browser) saves ----

    fun closeAutomatic(challenge: VaultRepository.AutomaticWriteChallenge) = synchronized(lock) {
        automaticChallenges.remove(challenge)?.password?.zeroize()
        Unit
    }

    fun reviewAutomatic(challenge: VaultRepository.AutomaticWriteChallenge): VaultRepository.AutomaticReview =
        synchronized(lock) {
            val snapshot = checkNotNull(automaticChallenges[challenge])
            VaultRepository.AutomaticReview(snapshot.source, snapshot.operationId, snapshot.origin, snapshot.username, snapshot.mode)
        }

    fun <T> reviewAutomaticValue(challenge: VaultRepository.AutomaticWriteChallenge, block: (ByteArray) -> T): T =
        synchronized(lock) {
            val copy = checkNotNull(automaticChallenges[challenge]).password.copyOf()
            try { block(copy) } finally { copy.zeroize() }
        }

    fun prepareAutomatic(
        source: String, operationId: String, origin: String, username: String,
        mode: VaultRepository.AutomaticWriteMode, password: ByteArray, expectedGeneration: Long,
        promptIdentity: Any, createCipher: (VaultRepository.DeviceWrap) -> Cipher,
        newChallenge: (Cipher) -> VaultRepository.AutomaticWriteChallenge
    ): VaultRepository.AutomaticWriteChallenge = synchronized(lock) {
        try {
            host.checkGeneration(expectedGeneration)
            require(source.isNotEmpty() && operationId.isNotEmpty())
            require(password.size in 1..1024)
            storage.validateAutomaticDescriptor(origin, username, password)
            check(automaticChallenges.size < 4) { "Too many vault challenges" }
            val current = checkNotNull(storage.readDeviceWrap())
            val wrapper = VaultRepository.DeviceWrap(current.bytes.copyOf(), current.keyId)
            val cipher = createCipher(VaultRepository.DeviceWrap(wrapper.bytes.copyOf(), wrapper.keyId))
            val challenge = newChallenge(cipher)
            automaticChallenges[challenge] = AutomaticSnapshot(source, operationId, origin, username, mode,
                expectedGeneration, wrapper, promptIdentity, password.copyOf())
            challenge
        } finally {
            password.zeroize()
        }
    }

    fun finishAutomatic(
        challenge: VaultRepository.AutomaticWriteChallenge, promptIdentity: Any, authenticatedCipher: Cipher,
        sourceStillValid: (String, String) -> Boolean, nowEpochSec: Long
    ): VaultRepository.AutomaticWriteResult = synchronized(lock) {
        val snapshot = automaticChallenges.remove(challenge) ?: return@synchronized VaultRepository.AutomaticWriteResult.NOT_SAVED
        var dek: ByteArray? = null
        try {
            if (snapshot.promptIdentity !== promptIdentity || challenge.cipher !== authenticatedCipher ||
                snapshot.expectedGeneration != host.generation || !sourceStillValid(snapshot.source, snapshot.operationId)
            ) return@synchronized VaultRepository.AutomaticWriteResult.NOT_SAVED
            val wrap = storage.readDeviceWrap() ?: return@synchronized VaultRepository.AutomaticWriteResult.NOT_SAVED
            if (wrap.keyId != snapshot.wrapper.keyId || !wrap.bytes.contentEquals(snapshot.wrapper.bytes)) {
                return@synchronized VaultRepository.AutomaticWriteResult.NOT_SAVED
            }
            dek = ffiVaultUnwrapDekWithWrapper(
                KeystoreManager.authenticatedKeyWrapper(authenticatedCipher),
                wrap.bytes
            )
            require(dek.size == VaultCrypto.KEY_SIZE_BYTES)
            val canonical = snapshot.origin
            val password = Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(snapshot.password)).toString()
            val entries = storage.loadEntries(dek)
            val matches = entries.filter { it.metadata.canonicalOrigin == canonical && it.metadata.username == snapshot.username }
            if ((snapshot.mode == VaultRepository.AutomaticWriteMode.CREATE && matches.isNotEmpty()) ||
                (snapshot.mode == VaultRepository.AutomaticWriteMode.REPLACE && matches.size != 1)
            ) return@synchronized VaultRepository.AutomaticWriteResult.NOT_SAVED
            val existing = matches.singleOrNull()
            if (existing != null) {
                val previous = storage.decryptStoredSecret(dek, existing)
                if (previous.credential.secret == password) {
                    if (!sourceStillValid(snapshot.source, snapshot.operationId)) return@synchronized VaultRepository.AutomaticWriteResult.NOT_SAVED
                    host.bumpGeneration()
                    host.lockVault()
                    return@synchronized VaultRepository.AutomaticWriteResult.DONE
                }
                val history = previous.history.displaceStrict(previous.credential.secret, password, nowEpochSec)
                    ?: return@synchronized VaultRepository.AutomaticWriteResult.NOT_SAVED
                val metadata = existing.metadata.copy(updatedAt = nowEpochSec)
                val replacement = storage.encryptEntry(dek, metadata, previous.credential.copy(secret = password), history)
                storage.writeVault(dek, wrap, entries.map { if (it === existing) replacement else it }) {
                    sourceStillValid(snapshot.source, snapshot.operationId)
                }
            } else {
                val metadata = VaultEntryMetadata(UUID.randomUUID().toString(), canonical, false,
                    snapshot.username, false, nowEpochSec, nowEpochSec)
                val entry = storage.encryptEntry(dek, metadata, VaultEntrySecret(snapshot.username, password))
                storage.writeVault(dek, wrap, entries + entry) {
                    sourceStillValid(snapshot.source, snapshot.operationId)
                }
            }
            host.bumpGeneration()
            host.lockVault()
            VaultRepository.AutomaticWriteResult.DONE
        } catch (_: VaultRepository.UncertainVaultWriteException) {
            host.bumpGeneration()
            host.lockVault()
            VaultRepository.AutomaticWriteResult.UNKNOWN
        } catch (_: Exception) {
            VaultRepository.AutomaticWriteResult.NOT_SAVED
        } finally {
            dek?.zeroize()
            snapshot.password.zeroize()
        }
    }

    // ---- generated-password saves ----

    fun closeGenerated(challenge: VaultRepository.GeneratedWriteChallenge) = synchronized(lock) {
        generatedChallenges.remove(challenge)?.password?.zeroize()
        Unit
    }

    fun <T> reviewGeneratedValue(challenge: VaultRepository.GeneratedWriteChallenge, block: (ByteArray) -> T): T =
        synchronized(lock) {
            val copy = checkNotNull(generatedChallenges[challenge]).password.copyOf()
            try { block(copy) } finally { copy.zeroize() }
        }

    fun prepareGenerated(
        operationId: String, revision: Long, source: String, origin: String, username: String,
        mode: VaultRepository.GeneratedWriteMode, expectedEntryId: String?, password: ByteArray,
        allowSubdomains: Boolean, totpAction: VaultRepository.GeneratedTotpAction, expectedGeneration: Long,
        expiresAtElapsedMs: Long, elapsedNowMs: Long, promptIdentity: Any,
        createCipher: (VaultRepository.DeviceWrap) -> Cipher,
        newChallenge: (Cipher) -> VaultRepository.GeneratedWriteChallenge
    ): VaultRepository.GeneratedWriteChallenge = synchronized(lock) {
        try {
            host.checkGeneration(expectedGeneration)
            require(source.isNotEmpty() && operationId.isNotEmpty() && revision > 0L)
            require(expiresAtElapsedMs > elapsedNowMs)
            require(password.size in 1..1024)
            storage.validateAutomaticDescriptor(origin, username, password)
            when (mode) {
                VaultRepository.GeneratedWriteMode.CREATE -> require(expectedEntryId == null)
                VaultRepository.GeneratedWriteMode.REPLACE -> {
                    require(expectedEntryId != null)
                    storage.validateEntryId(expectedEntryId)
                }
            }
            if (totpAction is VaultRepository.GeneratedTotpAction.Set) {
                require(VaultRepository.isValidTotpSecret(totpAction.secret)) {
                    "TOTP secret must be valid Base32 and decode to at least 10 bytes"
                }
            }
            check(generatedChallenges.size < 4) { "Too many vault challenges" }
            val current = checkNotNull(storage.readDeviceWrap())
            val wrapper = VaultRepository.DeviceWrap(current.bytes.copyOf(), current.keyId)
            val cipher = createCipher(VaultRepository.DeviceWrap(wrapper.bytes.copyOf(), wrapper.keyId))
            val challenge = newChallenge(cipher)
            generatedChallenges[challenge] = GeneratedSnapshot(
                operationId = operationId,
                revision = revision,
                source = source,
                origin = origin,
                username = username,
                mode = mode,
                expectedEntryId = expectedEntryId,
                password = password.copyOf(),
                allowSubdomains = allowSubdomains,
                totpAction = totpAction,
                expectedGeneration = expectedGeneration,
                expiresAtElapsedMs = expiresAtElapsedMs,
                wrapper = wrapper,
                promptIdentity = promptIdentity
            )
            challenge
        } finally {
            password.zeroize()
        }
    }

    fun finishGenerated(
        challenge: VaultRepository.GeneratedWriteChallenge, promptIdentity: Any, authenticatedCipher: Cipher,
        elapsedNowMs: Long, sourceStillValid: (String, String, Long) -> Boolean, nowEpochSec: Long
    ): VaultRepository.GeneratedWriteResult = synchronized(lock) {
        val snapshot = generatedChallenges.remove(challenge) ?: return@synchronized VaultRepository.GeneratedWriteResult.NOT_SAVED
        var dek: ByteArray? = null
        try {
            if (snapshot.promptIdentity !== promptIdentity ||
                challenge.cipher !== authenticatedCipher ||
                elapsedNowMs >= snapshot.expiresAtElapsedMs ||
                !sourceStillValid(snapshot.source, snapshot.operationId, snapshot.revision)
            ) {
                return@synchronized VaultRepository.GeneratedWriteResult.NOT_SAVED
            }
            if (snapshot.expectedGeneration != host.generation) {
                return@synchronized VaultRepository.GeneratedWriteResult.STALE_VERSION
            }
            val wrap = storage.readDeviceWrap() ?: return@synchronized VaultRepository.GeneratedWriteResult.NOT_SAVED
            if (wrap.keyId != snapshot.wrapper.keyId || !wrap.bytes.contentEquals(snapshot.wrapper.bytes)) {
                return@synchronized VaultRepository.GeneratedWriteResult.NOT_SAVED
            }
            dek = ffiVaultUnwrapDekWithWrapper(
                KeystoreManager.authenticatedKeyWrapper(authenticatedCipher),
                wrap.bytes
            )
            require(dek.size == VaultCrypto.KEY_SIZE_BYTES)
            val password = Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(snapshot.password))
                .toString()
            val entries = storage.loadEntries(dek)
            val sameOriginAccount = entries.filter {
                it.metadata.canonicalOrigin == snapshot.origin && it.metadata.username == snapshot.username
            }
            if (snapshot.mode == VaultRepository.GeneratedWriteMode.CREATE) {
                if (sameOriginAccount.isNotEmpty()) {
                    return@synchronized VaultRepository.GeneratedWriteResult.TARGET_CONFLICT
                }
                val totpSecret = when (val action = snapshot.totpAction) {
                    is VaultRepository.GeneratedTotpAction.Set -> action.secret
                    VaultRepository.GeneratedTotpAction.Keep, VaultRepository.GeneratedTotpAction.Clear -> null
                }
                val metadata = VaultEntryMetadata(
                    entryId = UUID.randomUUID().toString(),
                    canonicalOrigin = snapshot.origin,
                    allowSubdomains = snapshot.allowSubdomains,
                    username = snapshot.username,
                    hasTotp = totpSecret != null,
                    createdAt = nowEpochSec,
                    updatedAt = nowEpochSec
                )
                val entry = storage.encryptEntry(dek, metadata, VaultEntrySecret(snapshot.username, password, totpSecret))
                storage.writeVault(dek, wrap, entries + entry) {
                    sourceStillValid(snapshot.source, snapshot.operationId, snapshot.revision)
                }
            } else {
                val existing = entries.singleOrNull { it.metadata.entryId == snapshot.expectedEntryId }
                    ?: return@synchronized VaultRepository.GeneratedWriteResult.TARGET_CONFLICT
                if (existing.metadata.canonicalOrigin != snapshot.origin ||
                    existing.metadata.username != snapshot.username ||
                    sameOriginAccount.size != 1 ||
                    sameOriginAccount.single() !== existing
                ) {
                    return@synchronized VaultRepository.GeneratedWriteResult.TARGET_CONFLICT
                }
                val previous = storage.decryptStoredSecret(dek, existing)
                val nextTotp = when (val action = snapshot.totpAction) {
                    VaultRepository.GeneratedTotpAction.Keep -> previous.credential.totpSecret
                    is VaultRepository.GeneratedTotpAction.Set -> action.secret
                    VaultRepository.GeneratedTotpAction.Clear -> null
                }
                val history = if (previous.credential.secret == password) {
                    previous.history
                } else {
                    previous.history.displaceStrict(previous.credential.secret, password, nowEpochSec)
                        ?: return@synchronized VaultRepository.GeneratedWriteResult.HISTORY_CAPACITY_EXCEEDED
                }
                val metadata = existing.metadata.copy(
                    allowSubdomains = snapshot.allowSubdomains,
                    hasTotp = nextTotp != null,
                    updatedAt = nowEpochSec
                )
                val replacement = storage.encryptEntry(
                    dek,
                    metadata,
                    previous.credential.copy(secret = password, totpSecret = nextTotp),
                    history
                )
                storage.writeVault(dek, wrap, entries.map { if (it === existing) replacement else it }) {
                    sourceStillValid(snapshot.source, snapshot.operationId, snapshot.revision)
                }
            }
            host.bumpGeneration()
            host.lockVault()
            VaultRepository.GeneratedWriteResult.DONE
        } catch (_: VaultRepository.UncertainVaultWriteException) {
            host.bumpGeneration()
            host.lockVault()
            VaultRepository.GeneratedWriteResult.UNKNOWN
        } catch (_: Exception) {
            VaultRepository.GeneratedWriteResult.NOT_SAVED
        } finally {
            dek?.zeroize()
            snapshot.password.zeroize()
        }
    }

    // ---- password-history recovery ----

    fun closeRecovery(challenge: VaultRepository.RecoveryChallenge) = synchronized(lock) {
        recoveryChallenges.remove(challenge)
        Unit
    }

    fun prepareRecovery(
        entryId: String, action: VaultRepository.RecoveryAction, expectedGeneration: Long, promptIdentity: Any,
        createCipher: (VaultRepository.DeviceWrap) -> Cipher,
        newChallenge: (Cipher) -> VaultRepository.RecoveryChallenge
    ): VaultRepository.RecoveryChallenge = synchronized(lock) {
        host.checkGeneration(expectedGeneration)
        storage.validateEntryId(entryId)
        require(action !is VaultRepository.RecoveryAction.RestoreRecent || action.index in 0..1)
        check(recoveryChallenges.size < 4)
        val current = checkNotNull(storage.readDeviceWrap())
        val wrap = VaultRepository.DeviceWrap(current.bytes.copyOf(), current.keyId)
        val challenge = newChallenge(createCipher(VaultRepository.DeviceWrap(wrap.bytes.copyOf(), wrap.keyId)))
        recoveryChallenges[challenge] = RecoverySnapshot(entryId, action, expectedGeneration, wrap, promptIdentity)
        challenge
    }

    fun finishRecovery(
        challenge: VaultRepository.RecoveryChallenge, promptIdentity: Any, authenticatedCipher: Cipher, nowEpochSec: Long
    ): VaultRepository.RecoveryResult = synchronized(lock) {
        val snapshot = recoveryChallenges.remove(challenge) ?: return@synchronized VaultRepository.RecoveryResult.NotSaved
        var dek: ByteArray? = null
        try {
            if (snapshot.promptIdentity !== promptIdentity || challenge.cipher !== authenticatedCipher ||
                snapshot.expectedGeneration != host.generation) return@synchronized VaultRepository.RecoveryResult.NotSaved
            val wrap = storage.readDeviceWrap() ?: return@synchronized VaultRepository.RecoveryResult.NotSaved
            if (wrap.keyId != snapshot.wrapper.keyId || !wrap.bytes.contentEquals(snapshot.wrapper.bytes)) {
                return@synchronized VaultRepository.RecoveryResult.NotSaved
            }
            dek = ffiVaultUnwrapDekWithWrapper(
                KeystoreManager.authenticatedKeyWrapper(authenticatedCipher),
                wrap.bytes
            )
            require(dek.size == VaultCrypto.KEY_SIZE_BYTES)
            val entries = storage.loadEntries(dek)
            val entry = entries.singleOrNull { it.metadata.entryId == snapshot.entryId }
                ?: return@synchronized VaultRepository.RecoveryResult.NotSaved
            val stored = storage.decryptStoredSecret(dek, entry)
            val history = stored.history
            if (snapshot.action == VaultRepository.RecoveryAction.ListHistory) {
                val options = buildList {
                    history.pinned?.let { add(VaultRepository.HistoryOption(true, null, it.replacedAt)) }
                    history.recent.forEachIndexed { index, value ->
                        add(VaultRepository.HistoryOption(false, index, value.replacedAt))
                    }
                }
                return@synchronized VaultRepository.RecoveryResult.History(options)
            }
            val next = when (val action = snapshot.action) {
                VaultRepository.RecoveryAction.ResetHistory -> stored.copy(history = PasswordHistory())
                VaultRepository.RecoveryAction.RestorePinned, is VaultRepository.RecoveryAction.RestoreRecent -> {
                    val selected = when (action) {
                        VaultRepository.RecoveryAction.RestorePinned -> history.pinned
                        is VaultRepository.RecoveryAction.RestoreRecent -> history.recent.getOrNull(action.index)
                        else -> null
                    } ?: return@synchronized VaultRepository.RecoveryResult.NotSaved
                    if (stored.credential.secret == selected.password) stored else {
                        val baseHistory = history.copy(recent = history.recent.filterNot { it.password == selected.password })
                        val nextHistory = baseHistory.displace(stored.credential.secret, selected.password, nowEpochSec)
                        stored.copy(credential = stored.credential.copy(secret = selected.password), history = nextHistory)
                    }
                }
                VaultRepository.RecoveryAction.ListHistory -> return@synchronized VaultRepository.RecoveryResult.NotSaved
            }
            if (next != stored) {
                val metadata = entry.metadata.copy(updatedAt = nowEpochSec)
                val replacement = storage.encryptEntry(dek, metadata, next.credential, next.history)
                storage.writeVault(dek, wrap, entries.map { if (it === entry) replacement else it })
            }
            host.bumpGeneration()
            host.lockVault()
            VaultRepository.RecoveryResult.Done
        } catch (_: VaultRepository.UncertainVaultWriteException) {
            host.bumpGeneration()
            host.lockVault()
            VaultRepository.RecoveryResult.Unknown
        } catch (_: Exception) {
            VaultRepository.RecoveryResult.NotSaved
        } finally {
            dek?.zeroize()
        }
    }
}
