package com.localpass.app.vault

import com.localpass.app.conformance.RuntimeTransition
import com.localpass.app.conformance.RuntimeTransitionBus
import com.localpass.app.conformance.RuntimeTransitionListener
import com.localpass.app.conformance.sanitizePackageTag
import com.localpass.app.crypto.BackupVaultSnapshot
import com.localpass.app.crypto.VaultCrypto
import com.localpass.app.crypto.zeroize
import com.localpass.app.protocol.CanonicalOrigin
import com.localpass.app.protocol.OriginMatcher
import uniffi.localpass_core_ffi.MobileFfiException
import uniffi.localpass_core_ffi.generateTotpCode as ffiGenerateTotpCode
import uniffi.localpass_core_ffi.isValidTotpSecret as ffiIsValidTotpSecret
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.UUID
import javax.crypto.Cipher

data class NativeAppBinding(val packageName: String, val signerSha256: Set<String>) {
    init {
        require(packageName.isNotBlank())
        require(signerSha256.isNotEmpty() && signerSha256.all { it.matches(Regex("[0-9a-f]{64}")) })
    }
}

data class VaultEntryMetadata(
    val entryId: String,
    val canonicalOrigin: String,
    val allowSubdomains: Boolean,
    val username: String,
    val hasTotp: Boolean,
    val createdAt: Long,
    val updatedAt: Long,
    val nativeAppBinding: NativeAppBinding? = null
)

data class NativeFillCredential(val username: String, val password: String)

data class VaultEntrySecret(
    val username: String,
    val secret: String,
    val totpSecret: String? = null
)

/**
 * Session facade over the hardware-wrapped vault file. Persistence lives in [VaultStorage],
 * biometric-bound write workflows in [VaultChallengeManager], and backup conversion in [VaultBackupCodec];
 * all of them are serialized on this repository's monitor.
 */
class VaultRepository internal constructor(
    vaultDir: File,
    moveVault: (File, File) -> Unit,
    beforeIndexDecrypt: () -> Unit,
    onEntryDecrypt: (String) -> Unit = {},
    private val transitionObserver: RuntimeTransitionListener? = null
) {
    constructor(vaultDir: File) : this(vaultDir, { source, target ->
        Files.move(source.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE,
            StandardCopyOption.REPLACE_EXISTING)
        Unit
    }, {})

    internal constructor(vaultDir: File, moveVault: (File, File) -> Unit) : this(vaultDir, moveVault, {})

    data class DeviceWrap(val bytes: ByteArray, val keyId: UUID? = null)

    private val storage = VaultStorage(vaultDir, moveVault, beforeIndexDecrypt, onEntryDecrypt)
    private var generation = 0L
    private var nextUnlockEpoch = 0L
    private var activeUnlockEpoch: Long? = null
    private var unlockedDek: ByteArray? = null
    private var unlockedEntries = emptyList<StoredEntry>()

    private val sessionHost = object : VaultSessionHost {
        override val generation: Long get() = this@VaultRepository.generation
        override fun bumpGeneration() { this@VaultRepository.generation++ }
        override fun lockVault() = lock()
        override fun checkGeneration(expected: Long) = this@VaultRepository.checkGeneration(expected)
    }
    private val challengeManager = VaultChallengeManager(this, storage, sessionHost)

    @Synchronized
    fun currentGeneration(): Long = generation

    @Synchronized
    fun currentUnlockEpoch(): Long? = activeUnlockEpoch

    /** Source cancellation and revocation must take this authority before changing their state. */
    @Synchronized
    internal fun <T> withWriterAuthority(action: () -> T): T = action()

    private fun checkGeneration(expected: Long) {
        check(expected == generation) { "Vault draft is stale" }
    }

    internal enum class AutomaticWriteMode { CREATE, REPLACE }
    internal enum class AutomaticWriteResult { DONE, NOT_SAVED, UNKNOWN }
    internal data class AutomaticReview(
        val source: String, val operationId: String, val origin: String,
        val username: String, val mode: AutomaticWriteMode
    )

    internal inner class AutomaticWriteChallenge internal constructor(val cipher: Cipher) : AutoCloseable {
        override fun close() = challengeManager.closeAutomatic(this)
        fun review(): AutomaticReview = challengeManager.reviewAutomatic(this)
        fun <T> reviewValue(block: (ByteArray) -> T): T = challengeManager.reviewAutomaticValue(this, block)
    }

    @Synchronized
    internal fun prepareAutomaticWrite(
        source: String, operationId: String, origin: String, username: String,
        mode: AutomaticWriteMode, password: ByteArray, expectedGeneration: Long,
        promptIdentity: Any, createCipher: (DeviceWrap) -> Cipher
    ): AutomaticWriteChallenge = challengeManager.prepareAutomatic(
        source, operationId, origin, username, mode, password, expectedGeneration, promptIdentity, createCipher
    ) { AutomaticWriteChallenge(it) }

    /** Must be called only from the successful callback for the bound CryptoObject. */
    @Synchronized
    internal fun finishAutomaticWrite(
        challenge: AutomaticWriteChallenge, promptIdentity: Any, authenticatedCipher: Cipher,
        sourceStillValid: (String, String) -> Boolean,
        nowEpochSec: Long = System.currentTimeMillis() / 1000L
    ): AutomaticWriteResult = challengeManager.finishAutomatic(
        challenge, promptIdentity, authenticatedCipher, sourceStillValid, nowEpochSec
    )

    internal enum class GeneratedWriteMode { CREATE, REPLACE }
    internal sealed class GeneratedTotpAction {
        data object Keep : GeneratedTotpAction()
        data class Set(val secret: String) : GeneratedTotpAction()
        data object Clear : GeneratedTotpAction()
    }
    internal enum class GeneratedWriteResult {
        DONE, NOT_SAVED, TARGET_CONFLICT, HISTORY_CAPACITY_EXCEEDED, STALE_VERSION, UNKNOWN
    }

    internal inner class GeneratedWriteChallenge internal constructor(val cipher: Cipher) : AutoCloseable {
        override fun close() = challengeManager.closeGenerated(this)
        fun <T> reviewValue(block: (ByteArray) -> T): T = challengeManager.reviewGeneratedValue(this, block)
    }

    @Synchronized
    internal fun prepareGeneratedWrite(
        operationId: String,
        revision: Long,
        source: String,
        origin: String,
        username: String,
        mode: GeneratedWriteMode,
        expectedEntryId: String?,
        password: ByteArray,
        allowSubdomains: Boolean,
        totpAction: GeneratedTotpAction,
        expectedGeneration: Long,
        expiresAtElapsedMs: Long,
        elapsedNowMs: Long,
        promptIdentity: Any,
        createCipher: (DeviceWrap) -> Cipher
    ): GeneratedWriteChallenge = challengeManager.prepareGenerated(
        operationId, revision, source, origin, username, mode, expectedEntryId, password, allowSubdomains,
        totpAction, expectedGeneration, expiresAtElapsedMs, elapsedNowMs, promptIdentity, createCipher
    ) { GeneratedWriteChallenge(it) }

    /** Must be called only from the successful callback for the bound CryptoObject. */
    @Synchronized
    internal fun finishGeneratedWrite(
        challenge: GeneratedWriteChallenge,
        promptIdentity: Any,
        authenticatedCipher: Cipher,
        elapsedNowMs: Long,
        sourceStillValid: (String, String, Long) -> Boolean,
        nowEpochSec: Long = System.currentTimeMillis() / 1000L
    ): GeneratedWriteResult = challengeManager.finishGenerated(
        challenge, promptIdentity, authenticatedCipher, elapsedNowMs, sourceStillValid, nowEpochSec
    )

    internal sealed class RecoveryAction {
        data object ListHistory : RecoveryAction()
        data object ResetHistory : RecoveryAction()
        data object RestorePinned : RecoveryAction()
        data class RestoreRecent(val index: Int) : RecoveryAction()
    }
    internal data class HistoryOption(val pinned: Boolean, val recentIndex: Int?, val replacedAt: Long)
    internal sealed class RecoveryResult {
        data class History(val options: List<HistoryOption>) : RecoveryResult()
        data object Done : RecoveryResult()
        data object NotSaved : RecoveryResult()
        data object Unknown : RecoveryResult()
    }

    internal inner class RecoveryChallenge internal constructor(val cipher: Cipher) : AutoCloseable {
        override fun close() = challengeManager.closeRecovery(this)
    }

    @Synchronized
    internal fun prepareRecovery(
        entryId: String, action: RecoveryAction, expectedGeneration: Long, promptIdentity: Any,
        createCipher: (DeviceWrap) -> Cipher
    ): RecoveryChallenge = challengeManager.prepareRecovery(
        entryId, action, expectedGeneration, promptIdentity, createCipher
    ) { RecoveryChallenge(it) }

    @Synchronized
    internal fun finishRecovery(
        challenge: RecoveryChallenge, promptIdentity: Any, authenticatedCipher: Cipher,
        nowEpochSec: Long = System.currentTimeMillis() / 1000L
    ): RecoveryResult = challengeManager.finishRecovery(challenge, promptIdentity, authenticatedCipher, nowEpochSec)

    @Synchronized
    fun isInitialized(): Boolean = storage.isInitialized()

    @Synchronized
    fun isUnlocked(): Boolean = unlockedDek != null

    @Synchronized
    fun readDeviceWrap(): DeviceWrap? = storage.readDeviceWrap()

    @Synchronized
    fun initializeNewVault(dek: ByteArray, wrappedDek: ByteArray) {
        require(dek.size == VaultCrypto.KEY_SIZE_BYTES) { "Invalid DEK size" }
        check(!isInitialized()) { "Vault already initialized" }
        storage.writeVault(dek, DeviceWrap(wrappedDek), emptyList())
        generation++
        lock()
        unlockedDek = dek.copyOf()
        activeUnlockEpoch = ++nextUnlockEpoch
    }

    @Synchronized
    fun unlockWithDek(dek: ByteArray): List<VaultEntryMetadata> {
        require(dek.size == VaultCrypto.KEY_SIZE_BYTES) { "Invalid DEK size" }
        val entries = storage.loadEntries(dek)
        lock()
        unlockedDek = dek.copyOf()
        activeUnlockEpoch = ++nextUnlockEpoch
        unlockedEntries = entries
        RuntimeTransitionBus.emitTo(transitionObserver) {
            RuntimeTransition.VaultUnlocked(generation)
        }
        return entries.map(StoredEntry::metadata)
    }

    @Synchronized
    fun lock() {
        val wasUnlocked = unlockedDek != null
        challengeManager.clearAll()
        unlockedDek?.zeroize()
        unlockedDek = null
        activeUnlockEpoch = null
        unlockedEntries = emptyList()
        RuntimeTransitionBus.emitTo(transitionObserver) {
            RuntimeTransition.VaultLocked(wasUnlocked)
        }
    }

    @Synchronized
    fun listEntries(): List<VaultEntryMetadata> {
        check(unlockedDek != null) { "Vault is locked" }
        return unlockedEntries.map(StoredEntry::metadata)
    }

    @Synchronized
    fun addOrUpdateEntry(
        rawOrigin: String,
        username: String,
        secret: String,
        totpSecret: String? = null,
        allowSubdomains: Boolean = false,
        allowDevLocalhost: Boolean = false,
        entryId: String = UUID.randomUUID().toString(),
        nowEpochSec: Long = System.currentTimeMillis() / 1000L,
        expectedGeneration: Long
    ): VaultEntryMetadata {
        checkGeneration(expectedGeneration)
        val dek = unlockedDek ?: error("Vault is locked")
        storage.validateEntryId(entryId)
        val canonical = storage.requireCanonicalOrigin(rawOrigin, allowDevLocalhost)
        val existing = unlockedEntries.firstOrNull { it.metadata.entryId == entryId }
        val metadata = VaultEntryMetadata(
            entryId, canonical, allowSubdomains, username, totpSecret != null,
            existing?.metadata?.createdAt ?: nowEpochSec, nowEpochSec,
            existing?.metadata?.nativeAppBinding?.takeIf { existing.metadata.canonicalOrigin == canonical }
        )
        val previous = existing?.let { decryptStoredSecret(dek, it) }
        val history = previous?.takeIf {
            existing.metadata.canonicalOrigin == canonical && it.credential.username == username && it.credential.secret == secret
        }?.history ?: PasswordHistory()
        val entry = encryptEntry(dek, metadata, VaultEntrySecret(username, secret, totpSecret), history)
        val updated = if (existing == null) unlockedEntries + entry else
            unlockedEntries.map { if (it.metadata.entryId == entryId) entry else it }
        RuntimeTransitionBus.emitTo(transitionObserver) {
            RuntimeTransition.VaultWriteStarted(generation)
        }
        persistEntries(dek, updated)
        RuntimeTransitionBus.emitTo(transitionObserver) {
            RuntimeTransition.VaultWriteCommitted(generation, updated.size)
        }
        return metadata
    }

    @Synchronized
    fun updateEntryMetadataAndSecret(
        entryId: String, rawOrigin: String, username: String,
        newSecret: String? = null, newTotpSecret: String? = null,
        clearTotp: Boolean = false, allowSubdomains: Boolean,
        allowDevLocalhost: Boolean = false,
        nowEpochSec: Long = System.currentTimeMillis() / 1000L,
        expectedGeneration: Long
    ): VaultEntryMetadata {
        checkGeneration(expectedGeneration)
        val dek = unlockedDek ?: error("Vault is locked")
        storage.validateEntryId(entryId)
        require(username.isNotBlank()) { "Username must not be blank" }
        require(!storage.hasForbiddenUsernameCodePoint(username)) { "Username contains control characters" }
        require(newSecret == null || newSecret.isNotEmpty()) { "Password must not be empty" }
        require(!(clearTotp && newTotpSecret != null)) { "Cannot set and clear TOTP simultaneously" }
        val canonical = storage.requireCanonicalOrigin(rawOrigin, allowDevLocalhost)
        val existing = unlockedEntries.firstOrNull { it.metadata.entryId == entryId } ?: error("Login no longer exists")
        val previous = decryptStoredSecret(dek, existing)
        val effectiveSecret = newSecret ?: previous.credential.secret
        val effectiveTotp = when { clearTotp -> null; newTotpSecret != null -> newTotpSecret; else -> previous.credential.totpSecret }
        val history = previous.takeIf {
            existing.metadata.canonicalOrigin == canonical && it.credential.username == username && it.credential.secret == effectiveSecret
        }?.history ?: PasswordHistory()
        val metadata = VaultEntryMetadata(entryId, canonical, allowSubdomains, username, effectiveTotp != null,
            existing.metadata.createdAt, nowEpochSec, existing.metadata.nativeAppBinding?.takeIf { existing.metadata.canonicalOrigin == canonical })
        val entry = encryptEntry(dek, metadata, VaultEntrySecret(username, effectiveSecret, effectiveTotp), history)
        val updated = unlockedEntries.map { if (it.metadata.entryId == entryId) entry else it }
        persistEntries(dek, updated)
        return metadata
    }

    @Synchronized
    fun setNativeAppBinding(entryId: String, binding: NativeAppBinding?, expectedGeneration: Long) {
        checkGeneration(expectedGeneration)
        val dek = unlockedDek ?: error("Vault is locked")
        require(unlockedEntries.any { it.metadata.entryId == entryId }) { "Unknown vault entry" }
        persistEntries(dek, unlockedEntries.map {
            if (it.metadata.entryId == entryId) it.copy(metadata = it.metadata.copy(nativeAppBinding = binding)) else it
        })
    }

    @Synchronized
    fun findNativeAppEntries(dek: ByteArray, binding: NativeAppBinding): List<VaultEntryMetadata> {
        val result = storage.loadEntriesForNativeFill(dek)
            .filter { it.metadata.nativeAppBinding == binding }
            .map(StoredEntry::metadata)
        RuntimeTransitionBus.emitTo(transitionObserver) {
            RuntimeTransition.NativeAppLookup(sanitizePackageTag(binding.packageName), result.size)
        }
        return result
    }

    @Synchronized
    fun releaseNativeAppCredential(dek: ByteArray, binding: NativeAppBinding, entryId: String): NativeFillCredential? {
        val result = storage.loadEntriesForNativeFill(dek)
            .firstOrNull { it.metadata.entryId == entryId && it.metadata.nativeAppBinding == binding }
            ?.let { storage.decryptEntry(dek, it) }
            ?.let { NativeFillCredential(it.username, it.secret) }
        RuntimeTransitionBus.emitTo(transitionObserver) {
            RuntimeTransition.NativeAppCredentialReleased(sanitizePackageTag(binding.packageName), result != null)
        }
        return result
    }

    @Synchronized
    fun deleteEntry(entryId: String, expectedGeneration: Long): Boolean {
        checkGeneration(expectedGeneration)
        val dek = unlockedDek ?: error("Vault is locked")
        val updated = unlockedEntries.filterNot { it.metadata.entryId == entryId }
        if (updated.size == unlockedEntries.size) return false
        persistEntries(dek, updated)
        return true
    }

    @Synchronized
    fun findMatchingEntries(
        dek: ByteArray,
        requestOrigin: CanonicalOrigin,
        allowDevLocalhost: Boolean = false
    ): List<VaultEntryMetadata> = matchingEntries(dek, requestOrigin, allowDevLocalhost).map(StoredEntry::metadata)

    @Synchronized
    fun releaseCredential(
        dek: ByteArray,
        requestOrigin: CanonicalOrigin,
        entryId: String,
        allowDevLocalhost: Boolean = false
    ): VaultEntrySecret? = matchingEntries(dek, requestOrigin, allowDevLocalhost)
        .firstOrNull { it.metadata.entryId == entryId }?.let { storage.decryptEntry(dek, it) }

    @Synchronized
    fun releaseSingleCredential(
        dek: ByteArray,
        requestOrigin: CanonicalOrigin,
        allowDevLocalhost: Boolean = false
    ): Pair<VaultEntryMetadata, VaultEntrySecret>? {
        val match = matchingEntries(dek, requestOrigin, allowDevLocalhost).firstOrNull() ?: return null
        return match.metadata to storage.decryptEntry(dek, match)
    }

    private fun matchingEntries(
        dek: ByteArray, requestOrigin: CanonicalOrigin, allowDevLocalhost: Boolean
    ): List<StoredEntry> {
        if (requestOrigin.scheme == "http" && !allowDevLocalhost) return emptyList()
        val entries = if (unlockedDek != null) unlockedEntries else storage.loadEntries(dek)
        return entries.filter {
            OriginMatcher.matchesEntry(requestOrigin, it.metadata.canonicalOrigin,
                it.metadata.allowSubdomains, allowDevLocalhost)
        }.sortedBy { it.metadata.canonicalOrigin != requestOrigin.canonicalString }
    }

    private fun decryptStoredSecret(dek: ByteArray, entry: StoredEntry): StoredSecret =
        storage.decryptStoredSecret(dek, entry)

    private fun encryptEntry(
        dek: ByteArray, meta: VaultEntryMetadata, secret: VaultEntrySecret, history: PasswordHistory = PasswordHistory()
    ): StoredEntry = storage.encryptEntry(dek, meta, secret, history)

    @Synchronized
    fun exportSnapshot(nowEpochSec: Long = System.currentTimeMillis() / 1000L, expectedUnlockEpoch: Long? = null): BackupVaultSnapshot {
        if (expectedUnlockEpoch != null) check(activeUnlockEpoch == expectedUnlockEpoch) { "Vault unlock session expired" }
        val dek = unlockedDek ?: error("Vault must be unlocked to export backup")
        return VaultBackupCodec.export(storage, dek, unlockedEntries, nowEpochSec)
    }

    @Synchronized
    fun planMergeSnapshot(
        snapshot: BackupVaultSnapshot,
        expectedGeneration: Long,
        expectedUnlockEpoch: Long? = null
    ): BackupMergePlan {
        if (expectedUnlockEpoch != null) check(activeUnlockEpoch == expectedUnlockEpoch) { "Vault unlock session expired" }
        checkGeneration(expectedGeneration)
        val dek = unlockedDek ?: error("Vault must be unlocked to plan backup merge")
        return VaultBackupMerge.plan(storage, dek, unlockedEntries, snapshot)
    }

    @Synchronized
    fun importSnapshot(
        snapshot: BackupVaultSnapshot,
        merge: Boolean = false,
        expectedGeneration: Long,
        expectedUnlockEpoch: Long? = null,
        mergeResolutions: Map<String, BackupMergeDecision> = emptyMap(),
        nowEpochSec: Long = System.currentTimeMillis() / 1000L
    ): Int {
        if (expectedUnlockEpoch != null) check(activeUnlockEpoch == expectedUnlockEpoch) { "Vault unlock session expired" }
        checkGeneration(expectedGeneration)
        val dek = unlockedDek ?: error("Vault must be unlocked to import backup")
        val (updated, count) = if (merge) {
            val result = VaultBackupMerge.apply(storage, dek, unlockedEntries, snapshot, mergeResolutions, nowEpochSec)
            result.entries to result.changedCount
        } else {
            val imported = VaultBackupCodec.encrypt(storage, dek, snapshot)
            imported.values.toList() to imported.size
        }
        persistEntries(dek, updated)
        RuntimeTransitionBus.emitTo(transitionObserver) {
            RuntimeTransition.BackupRestoreCommitted(count, merge)
        }
        return count
    }

    /**
     * Installs a complete replacement using one atomic envelope write. Preparing the
     * import and authorizing its new key happen before changing the active vault.
     */
    @Synchronized
    fun recoverFromSnapshot(
        expectedWrap: DeviceWrap,
        snapshot: BackupVaultSnapshot,
        dek: ByteArray,
        expectedGeneration: Long,
        wrapDek: (ByteArray) -> DeviceWrap
    ): Int {
        checkGeneration(expectedGeneration)
        require(dek.size == VaultCrypto.KEY_SIZE_BYTES) { "Invalid DEK size" }
        val current = checkNotNull(readDeviceWrap())
        check(current.keyId == expectedWrap.keyId && current.bytes.contentEquals(expectedWrap.bytes)) {
            "Vault changed during recovery"
        }
        val imported = VaultBackupCodec.encrypt(storage, dek, snapshot)
        val replacement = wrapDek(dek)
        require(replacement.keyId != null && replacement.keyId != current.keyId) { "Recovery requires a fresh key" }
        RuntimeTransitionBus.emitTo(transitionObserver) {
            RuntimeTransition.VaultRecoveryStarted(generation)
        }
        try {
            storage.writeVault(dek, replacement, imported.values.toList())
        } catch (error: UncertainVaultWriteException) {
            generation++
            lock()
            throw error
        }
        generation++
        lock()
        RuntimeTransitionBus.emitTo(transitionObserver) {
            RuntimeTransition.VaultRecoveryCommitted(generation, imported.size)
        }
        return imported.size
    }

    private fun persistEntries(dek: ByteArray, entries: List<StoredEntry>) {
        try {
            storage.writeVault(dek, checkNotNull(readDeviceWrap()), entries)
        } catch (error: UncertainVaultWriteException) {
            generation++
            lock()
            throw error
        }
        unlockedEntries = entries
        generation++
    }

    class UncertainVaultWriteException(cause: Throwable) : Exception(cause)

    companion object {
        fun isValidTotpSecret(secret: String): Boolean = ffiIsValidTotpSecret(secret)

        /**
         * Generates an RFC 6238 6-digit TOTP code from a Base32-encoded TOTP secret via Rust.
         */
        fun generateTotpCode(
            base32Secret: String,
            nowEpochSec: Long = System.currentTimeMillis() / 1000L,
            periodSec: Long = 30L
        ): String {
            require(nowEpochSec >= 0L) { "nowEpochSec must be non-negative" }
            require(periodSec > 0L) { "periodSec must be positive" }
            return try {
                ffiGenerateTotpCode(base32Secret, nowEpochSec.toULong(), periodSec.toULong())
            } catch (error: MobileFfiException) {
                throw IllegalArgumentException(error.message ?: "Invalid TOTP secret", error)
            }
        }
    }
}
