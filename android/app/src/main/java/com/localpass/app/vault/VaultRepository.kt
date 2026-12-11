package com.localpass.app.vault

import com.localpass.app.crypto.BackupVaultEntry
import com.localpass.app.crypto.BackupVaultSnapshot
import com.localpass.app.crypto.KeystoreManager
import com.localpass.app.crypto.VaultCrypto
import com.localpass.app.crypto.zeroize
import com.localpass.app.protocol.CanonicalOrigin
import com.localpass.app.protocol.OriginMatcher
import com.localpass.app.protocol.OriginValidationResult
import uniffi.localpass_core_ffi.FfiStoredVaultEntry
import uniffi.localpass_core_ffi.MobileFfiException
import uniffi.localpass_core_ffi.decodeAndroidVaultIndex as ffiDecodeAndroidVaultIndex
import uniffi.localpass_core_ffi.decodeEntrySecretCbor as ffiDecodeEntrySecretCbor
import uniffi.localpass_core_ffi.encodeAndroidVaultIndex as ffiEncodeAndroidVaultIndex
import uniffi.localpass_core_ffi.encodeEntrySecretCbor as ffiEncodeEntrySecretCbor
import uniffi.localpass_core_ffi.generateTotpCode as ffiGenerateTotpCode
import uniffi.localpass_core_ffi.isValidTotpSecret as ffiIsValidTotpSecret
import uniffi.localpass_core_ffi.vaultUnwrapDekWithWrapper as ffiVaultUnwrapDekWithWrapper
import java.io.DataInputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.channels.FileChannel
import java.util.IdentityHashMap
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
 * Stores the hardware-wrapped DEK and encrypted index together in vault.enc.
 * The index contains independently encrypted per-entry payloads.
 */
class VaultRepository internal constructor(
    private val vaultDir: File,
    private val moveVault: (File, File) -> Unit,
    private val beforeIndexDecrypt: () -> Unit,
    private val onEntryDecrypt: (String) -> Unit = {}
) {
    constructor(vaultDir: File) : this(vaultDir, { source, target ->
        Files.move(source.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE,
            StandardCopyOption.REPLACE_EXISTING)
        Unit
    }, {})

    internal constructor(vaultDir: File, moveVault: (File, File) -> Unit) : this(vaultDir, moveVault, {})

    data class DeviceWrap(val bytes: ByteArray, val keyId: UUID? = null)
    private val vaultFile = File(vaultDir, "vault.enc")
    private val legacyEntriesDir = File(vaultDir, "entries")
    private val legacyWrappedDek = File(vaultDir, "wrapped_dek.bin")
    private val legacyIndex = File(vaultDir, "vault_index.enc")

    private data class StoredEntry(val metadata: VaultEntryMetadata, val ciphertext: ByteArray)
    private var generation = 0L
    private var nextUnlockEpoch = 0L
    private var activeUnlockEpoch: Long? = null
    private var unlockedDek: ByteArray? = null
    private var unlockedEntries = emptyList<StoredEntry>()

    init {
        require(vaultDir.isDirectory || vaultDir.mkdirs()) { "Unable to create vault directory" }
    }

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

    private data class AutomaticSnapshot(
        val source: String, val operationId: String, val origin: String, val username: String,
        val mode: AutomaticWriteMode, val expectedGeneration: Long, val wrapper: DeviceWrap,
        val promptIdentity: Any, val password: ByteArray
    )
    private val automaticChallenges = IdentityHashMap<AutomaticWriteChallenge, AutomaticSnapshot>()

    internal inner class AutomaticWriteChallenge internal constructor(val cipher: Cipher) : AutoCloseable {
        override fun close() = synchronized(this@VaultRepository) {
            automaticChallenges.remove(this)?.password?.zeroize()
            Unit
        }
        fun review(): AutomaticReview = synchronized(this@VaultRepository) {
            val snapshot = checkNotNull(automaticChallenges[this])
            AutomaticReview(snapshot.source, snapshot.operationId, snapshot.origin, snapshot.username, snapshot.mode)
        }
        fun <T> reviewValue(block: (ByteArray) -> T): T = synchronized(this@VaultRepository) {
            val copy = checkNotNull(automaticChallenges[this]).password.copyOf()
            try { block(copy) } finally { copy.zeroize() }
        }
    }

    @Synchronized
    internal fun prepareAutomaticWrite(
        source: String, operationId: String, origin: String, username: String,
        mode: AutomaticWriteMode, password: ByteArray, expectedGeneration: Long,
        promptIdentity: Any, createCipher: (DeviceWrap) -> Cipher
    ): AutomaticWriteChallenge {
        try {
            checkGeneration(expectedGeneration)
            require(source.isNotEmpty() && operationId.isNotEmpty())
            require(password.size in 1..1024)
            validateAutomaticDescriptor(origin, username, password)
            check(automaticChallenges.size < 4) { "Too many vault challenges" }
            val current = checkNotNull(readDeviceWrap())
            val wrapper = DeviceWrap(current.bytes.copyOf(), current.keyId)
            val cipher = createCipher(DeviceWrap(wrapper.bytes.copyOf(), wrapper.keyId))
            val challenge = AutomaticWriteChallenge(cipher)
            automaticChallenges[challenge] = AutomaticSnapshot(source, operationId, origin, username, mode,
                expectedGeneration, wrapper, promptIdentity, password.copyOf())
            return challenge
        } finally {
            password.zeroize()
        }
    }

    private fun validateAutomaticDescriptor(origin: String, username: String, password: ByteArray) {
        val canonical = requireCanonicalOrigin(origin, false)
        require(canonical == origin && canonical.startsWith("https://"))
        val encoded = Charsets.UTF_8.newEncoder().onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT).encode(java.nio.CharBuffer.wrap(username))
        try {
            require(encoded.remaining() in 1..512)
        } finally {
            if (encoded.hasArray()) encoded.array().zeroize()
        }
        require(username.codePoints().noneMatch { code ->
            Character.isISOControl(code) || code == 0x061c || code == 0x200e || code == 0x200f ||
                code in 0x202a..0x202e || code in 0x2066..0x2069
        })
        val decoded = Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(password))
        if (decoded.hasArray()) decoded.array().zeroize()
    }

    /** Must be called only from the successful callback for the bound CryptoObject. */
    @Synchronized
    internal fun finishAutomaticWrite(
        challenge: AutomaticWriteChallenge, promptIdentity: Any, authenticatedCipher: Cipher,
        sourceStillValid: (String, String) -> Boolean,
        nowEpochSec: Long = System.currentTimeMillis() / 1000L
    ): AutomaticWriteResult {
        val snapshot = automaticChallenges.remove(challenge) ?: return AutomaticWriteResult.NOT_SAVED
        var dek: ByteArray? = null
        try {
            if (snapshot.promptIdentity !== promptIdentity || challenge.cipher !== authenticatedCipher ||
                snapshot.expectedGeneration != generation || !sourceStillValid(snapshot.source, snapshot.operationId)
            ) return AutomaticWriteResult.NOT_SAVED
            val wrap = readDeviceWrap() ?: return AutomaticWriteResult.NOT_SAVED
            if (wrap.keyId != snapshot.wrapper.keyId || !wrap.bytes.contentEquals(snapshot.wrapper.bytes)) {
                return AutomaticWriteResult.NOT_SAVED
            }
            dek = ffiVaultUnwrapDekWithWrapper(
                KeystoreManager.authenticatedKeyWrapper(authenticatedCipher),
                wrap.bytes
            )
            require(dek.size == VaultCrypto.KEY_SIZE_BYTES)
            val canonical = snapshot.origin
            val password = Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(snapshot.password)).toString()
            val entries = loadEntries(dek)
            val matches = entries.filter { it.metadata.canonicalOrigin == canonical && it.metadata.username == snapshot.username }
            if ((snapshot.mode == AutomaticWriteMode.CREATE && matches.isNotEmpty()) ||
                (snapshot.mode == AutomaticWriteMode.REPLACE && matches.size != 1)
            ) return AutomaticWriteResult.NOT_SAVED
            val existing = matches.singleOrNull()
            if (existing != null) {
                val previous = decryptStoredSecret(dek, existing)
                if (previous.credential.secret == password) {
                    if (!sourceStillValid(snapshot.source, snapshot.operationId)) return AutomaticWriteResult.NOT_SAVED
                    generation++
                    lock()
                    return AutomaticWriteResult.DONE
                }
                val history = previous.history.displaceStrict(previous.credential.secret, password, nowEpochSec)
                    ?: return AutomaticWriteResult.NOT_SAVED
                val metadata = existing.metadata.copy(updatedAt = nowEpochSec)
                val replacement = encryptEntry(dek, metadata, previous.credential.copy(secret = password), history)
                writeVault(dek, wrap, entries.map { if (it === existing) replacement else it }) {
                    sourceStillValid(snapshot.source, snapshot.operationId)
                }
            } else {
                val metadata = VaultEntryMetadata(UUID.randomUUID().toString(), canonical, false,
                    snapshot.username, false, nowEpochSec, nowEpochSec)
                val entry = encryptEntry(dek, metadata, VaultEntrySecret(snapshot.username, password))
                writeVault(dek, wrap, entries + entry) {
                    sourceStillValid(snapshot.source, snapshot.operationId)
                }
            }
            generation++
            lock()
            return AutomaticWriteResult.DONE
        } catch (_: UncertainVaultWriteException) {
            generation++
            lock()
            return AutomaticWriteResult.UNKNOWN
        } catch (_: Exception) {
            return AutomaticWriteResult.NOT_SAVED
        } finally {
            dek?.zeroize()
            snapshot.password.zeroize()
        }
    }

    internal enum class GeneratedWriteMode { CREATE, REPLACE }
    internal sealed class GeneratedTotpAction {
        data object Keep : GeneratedTotpAction()
        data class Set(val secret: String) : GeneratedTotpAction()
        data object Clear : GeneratedTotpAction()
    }
    internal enum class GeneratedWriteResult {
        DONE, NOT_SAVED, TARGET_CONFLICT, HISTORY_CAPACITY_EXCEEDED, STALE_VERSION, UNKNOWN
    }

    private data class GeneratedSnapshot(
        val operationId: String,
        val revision: Long,
        val source: String,
        val origin: String,
        val username: String,
        val mode: GeneratedWriteMode,
        val expectedEntryId: String?,
        val password: ByteArray,
        val allowSubdomains: Boolean,
        val totpAction: GeneratedTotpAction,
        val expectedGeneration: Long,
        val expiresAtElapsedMs: Long,
        val wrapper: DeviceWrap,
        val promptIdentity: Any
    )

    private val generatedChallenges = IdentityHashMap<GeneratedWriteChallenge, GeneratedSnapshot>()

    internal inner class GeneratedWriteChallenge internal constructor(val cipher: Cipher) : AutoCloseable {
        override fun close() = synchronized(this@VaultRepository) {
            generatedChallenges.remove(this)?.password?.zeroize()
            Unit
        }

        fun <T> reviewValue(block: (ByteArray) -> T): T = synchronized(this@VaultRepository) {
            val copy = checkNotNull(generatedChallenges[this]).password.copyOf()
            try {
                block(copy)
            } finally {
                copy.zeroize()
            }
        }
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
    ): GeneratedWriteChallenge {
        try {
            checkGeneration(expectedGeneration)
            require(source.isNotEmpty() && operationId.isNotEmpty() && revision > 0L)
            require(expiresAtElapsedMs > elapsedNowMs)
            require(password.size in 1..1024)
            validateAutomaticDescriptor(origin, username, password)
            when (mode) {
                GeneratedWriteMode.CREATE -> require(expectedEntryId == null)
                GeneratedWriteMode.REPLACE -> {
                    require(expectedEntryId != null)
                    validateEntryId(expectedEntryId)
                }
            }
            if (totpAction is GeneratedTotpAction.Set) {
                require(isValidTotpSecret(totpAction.secret)) {
                    "TOTP secret must be valid Base32 and decode to at least 10 bytes"
                }
            }
            check(generatedChallenges.size < 4) { "Too many vault challenges" }
            val current = checkNotNull(readDeviceWrap())
            val wrapper = DeviceWrap(current.bytes.copyOf(), current.keyId)
            val cipher = createCipher(DeviceWrap(wrapper.bytes.copyOf(), wrapper.keyId))
            val challenge = GeneratedWriteChallenge(cipher)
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
            return challenge
        } finally {
            password.zeroize()
        }
    }

    /** Must be called only from the successful callback for the bound CryptoObject. */
    @Synchronized
    internal fun finishGeneratedWrite(
        challenge: GeneratedWriteChallenge,
        promptIdentity: Any,
        authenticatedCipher: Cipher,
        elapsedNowMs: Long,
        sourceStillValid: (String, String, Long) -> Boolean,
        nowEpochSec: Long = System.currentTimeMillis() / 1000L
    ): GeneratedWriteResult {
        val snapshot = generatedChallenges.remove(challenge) ?: return GeneratedWriteResult.NOT_SAVED
        var dek: ByteArray? = null
        try {
            if (snapshot.promptIdentity !== promptIdentity ||
                challenge.cipher !== authenticatedCipher ||
                elapsedNowMs >= snapshot.expiresAtElapsedMs ||
                !sourceStillValid(snapshot.source, snapshot.operationId, snapshot.revision)
            ) {
                return GeneratedWriteResult.NOT_SAVED
            }
            if (snapshot.expectedGeneration != generation) {
                return GeneratedWriteResult.STALE_VERSION
            }
            val wrap = readDeviceWrap() ?: return GeneratedWriteResult.NOT_SAVED
            if (wrap.keyId != snapshot.wrapper.keyId || !wrap.bytes.contentEquals(snapshot.wrapper.bytes)) {
                return GeneratedWriteResult.NOT_SAVED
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
            val entries = loadEntries(dek)
            val sameOriginAccount = entries.filter {
                it.metadata.canonicalOrigin == snapshot.origin && it.metadata.username == snapshot.username
            }
            if (snapshot.mode == GeneratedWriteMode.CREATE) {
                if (sameOriginAccount.isNotEmpty()) {
                    return GeneratedWriteResult.TARGET_CONFLICT
                }
                val totpSecret = when (val action = snapshot.totpAction) {
                    is GeneratedTotpAction.Set -> action.secret
                    GeneratedTotpAction.Keep, GeneratedTotpAction.Clear -> null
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
                val entry = encryptEntry(dek, metadata, VaultEntrySecret(snapshot.username, password, totpSecret))
                writeVault(dek, wrap, entries + entry) {
                    sourceStillValid(snapshot.source, snapshot.operationId, snapshot.revision)
                }
            } else {
                val existing = entries.singleOrNull { it.metadata.entryId == snapshot.expectedEntryId }
                    ?: return GeneratedWriteResult.TARGET_CONFLICT
                if (existing.metadata.canonicalOrigin != snapshot.origin ||
                    existing.metadata.username != snapshot.username ||
                    sameOriginAccount.size != 1 ||
                    sameOriginAccount.single() !== existing
                ) {
                    return GeneratedWriteResult.TARGET_CONFLICT
                }
                val previous = decryptStoredSecret(dek, existing)
                val nextTotp = when (val action = snapshot.totpAction) {
                    GeneratedTotpAction.Keep -> previous.credential.totpSecret
                    is GeneratedTotpAction.Set -> action.secret
                    GeneratedTotpAction.Clear -> null
                }
                val history = if (previous.credential.secret == password) {
                    previous.history
                } else {
                    previous.history.displaceStrict(previous.credential.secret, password, nowEpochSec)
                        ?: return GeneratedWriteResult.HISTORY_CAPACITY_EXCEEDED
                }
                val metadata = existing.metadata.copy(
                    allowSubdomains = snapshot.allowSubdomains,
                    hasTotp = nextTotp != null,
                    updatedAt = nowEpochSec
                )
                val replacement = encryptEntry(
                    dek,
                    metadata,
                    previous.credential.copy(secret = password, totpSecret = nextTotp),
                    history
                )
                writeVault(dek, wrap, entries.map { if (it === existing) replacement else it }) {
                    sourceStillValid(snapshot.source, snapshot.operationId, snapshot.revision)
                }
            }
            generation++
            lock()
            return GeneratedWriteResult.DONE
        } catch (_: UncertainVaultWriteException) {
            generation++
            lock()
            return GeneratedWriteResult.UNKNOWN
        } catch (_: Exception) {
            return GeneratedWriteResult.NOT_SAVED
        } finally {
            dek?.zeroize()
            snapshot.password.zeroize()
        }
    }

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
    private data class RecoverySnapshot(
        val entryId: String, val action: RecoveryAction, val expectedGeneration: Long,
        val wrapper: DeviceWrap, val promptIdentity: Any
    )
    private val recoveryChallenges = IdentityHashMap<RecoveryChallenge, RecoverySnapshot>()
    internal inner class RecoveryChallenge internal constructor(val cipher: Cipher) : AutoCloseable {
        override fun close() = synchronized(this@VaultRepository) { recoveryChallenges.remove(this); Unit }
    }

    @Synchronized
    internal fun prepareRecovery(
        entryId: String, action: RecoveryAction, expectedGeneration: Long, promptIdentity: Any,
        createCipher: (DeviceWrap) -> Cipher
    ): RecoveryChallenge {
        checkGeneration(expectedGeneration)
        validateEntryId(entryId)
        require(action !is RecoveryAction.RestoreRecent || action.index in 0..1)
        check(recoveryChallenges.size < 4)
        val current = checkNotNull(readDeviceWrap())
        val wrap = DeviceWrap(current.bytes.copyOf(), current.keyId)
        val challenge = RecoveryChallenge(createCipher(DeviceWrap(wrap.bytes.copyOf(), wrap.keyId)))
        recoveryChallenges[challenge] = RecoverySnapshot(entryId, action, expectedGeneration, wrap, promptIdentity)
        return challenge
    }

    @Synchronized
    internal fun finishRecovery(
        challenge: RecoveryChallenge, promptIdentity: Any, authenticatedCipher: Cipher,
        nowEpochSec: Long = System.currentTimeMillis() / 1000L
    ): RecoveryResult {
        val snapshot = recoveryChallenges.remove(challenge) ?: return RecoveryResult.NotSaved
        var dek: ByteArray? = null
        try {
            if (snapshot.promptIdentity !== promptIdentity || challenge.cipher !== authenticatedCipher ||
                snapshot.expectedGeneration != generation) return RecoveryResult.NotSaved
            val wrap = readDeviceWrap() ?: return RecoveryResult.NotSaved
            if (wrap.keyId != snapshot.wrapper.keyId || !wrap.bytes.contentEquals(snapshot.wrapper.bytes)) {
                return RecoveryResult.NotSaved
            }
            dek = ffiVaultUnwrapDekWithWrapper(
                KeystoreManager.authenticatedKeyWrapper(authenticatedCipher),
                wrap.bytes
            )
            require(dek.size == VaultCrypto.KEY_SIZE_BYTES)
            val entries = loadEntries(dek)
            val entry = entries.singleOrNull { it.metadata.entryId == snapshot.entryId } ?: return RecoveryResult.NotSaved
            val stored = decryptStoredSecret(dek, entry)
            val history = stored.history
            if (snapshot.action == RecoveryAction.ListHistory) {
                val options = buildList {
                    history.pinned?.let { add(HistoryOption(true, null, it.replacedAt)) }
                    history.recent.forEachIndexed { index, value -> add(HistoryOption(false, index, value.replacedAt)) }
                }
                return RecoveryResult.History(options)
            }
            val next = when (val action = snapshot.action) {
                RecoveryAction.ResetHistory -> stored.copy(history = PasswordHistory())
                RecoveryAction.RestorePinned, is RecoveryAction.RestoreRecent -> {
                    val selected = when (action) {
                        RecoveryAction.RestorePinned -> history.pinned
                        is RecoveryAction.RestoreRecent -> history.recent.getOrNull(action.index)
                        else -> null
                    } ?: return RecoveryResult.NotSaved
                    if (stored.credential.secret == selected.password) stored else {
                        val baseHistory = history.copy(recent = history.recent.filterNot { it.password == selected.password })
                        val nextHistory = baseHistory.displace(stored.credential.secret, selected.password, nowEpochSec)
                        stored.copy(credential = stored.credential.copy(secret = selected.password), history = nextHistory)
                    }
                }
                RecoveryAction.ListHistory -> return RecoveryResult.NotSaved
            }
            if (next != stored) {
                val metadata = entry.metadata.copy(updatedAt = nowEpochSec)
                val replacement = encryptEntry(dek, metadata, next.credential, next.history)
                writeVault(dek, wrap, entries.map { if (it === entry) replacement else it })
            }
            generation++
            lock()
            return RecoveryResult.Done
        } catch (_: UncertainVaultWriteException) {
            generation++
            lock()
            return RecoveryResult.Unknown
        } catch (_: Exception) {
            return RecoveryResult.NotSaved
        } finally {
            dek?.zeroize()
        }
    }

    @Synchronized
    fun isInitialized(): Boolean = vaultFile.isFile || legacyWrappedDek.isFile

    @Synchronized
    fun isUnlocked(): Boolean = unlockedDek != null

    @Synchronized
    fun readDeviceWrap(): DeviceWrap? = if (vaultFile.exists()) {
        DataInputStream(vaultFile.inputStream().buffered()).use(::readWrapHeader)
    } else {
        legacyWrappedDek.takeIf(File::isFile)?.readBytes()?.let { DeviceWrap(it) }
    }

    @Synchronized
    fun initializeNewVault(dek: ByteArray, wrappedDek: ByteArray) {
        require(dek.size == VaultCrypto.KEY_SIZE_BYTES) { "Invalid DEK size" }
        check(!isInitialized()) { "Vault already initialized" }
        writeVault(dek, DeviceWrap(wrappedDek), emptyList())
        generation++
        lock()
        unlockedDek = dek.copyOf()
        activeUnlockEpoch = ++nextUnlockEpoch
    }

    @Synchronized
    fun unlockWithDek(dek: ByteArray): List<VaultEntryMetadata> {
        require(dek.size == VaultCrypto.KEY_SIZE_BYTES) { "Invalid DEK size" }
        val entries = loadEntries(dek)
        lock()
        unlockedDek = dek.copyOf()
        activeUnlockEpoch = ++nextUnlockEpoch
        unlockedEntries = entries
        return entries.map(StoredEntry::metadata)
    }

    @Synchronized
    fun lock() {
        automaticChallenges.values.forEach { it.password.zeroize() }
        automaticChallenges.clear()
        generatedChallenges.values.forEach { it.password.zeroize() }
        generatedChallenges.clear()
        recoveryChallenges.clear()
        unlockedDek?.zeroize()
        unlockedDek = null
        activeUnlockEpoch = null
        unlockedEntries = emptyList()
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
        validateEntryId(entryId)
        val canonical = requireCanonicalOrigin(rawOrigin, allowDevLocalhost)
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
        persistEntries(dek, updated)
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
        validateEntryId(entryId)
        require(username.isNotBlank()) { "Username must not be blank" }
        require(username.codePoints().noneMatch { code ->
            Character.isISOControl(code) || code == 0x061c || code == 0x200e || code == 0x200f ||
                code in 0x202a..0x202e || code in 0x2066..0x2069
        }) { "Username contains control characters" }
        require(newSecret == null || newSecret.isNotEmpty()) { "Password must not be empty" }
        require(!(clearTotp && newTotpSecret != null)) { "Cannot set and clear TOTP simultaneously" }
        val canonical = requireCanonicalOrigin(rawOrigin, allowDevLocalhost)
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
    fun findNativeAppEntries(dek: ByteArray, binding: NativeAppBinding): List<VaultEntryMetadata> =
        loadEntriesForNativeFill(dek).filter { it.metadata.nativeAppBinding == binding }.map(StoredEntry::metadata)

    @Synchronized
    fun releaseNativeAppCredential(dek: ByteArray, binding: NativeAppBinding, entryId: String): NativeFillCredential? =
        loadEntriesForNativeFill(dek).firstOrNull { it.metadata.entryId == entryId && it.metadata.nativeAppBinding == binding }
            ?.let { decryptEntry(dek, it) }?.let { NativeFillCredential(it.username, it.secret) }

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
        .firstOrNull { it.metadata.entryId == entryId }?.let { decryptEntry(dek, it) }

    @Synchronized
    fun releaseSingleCredential(
        dek: ByteArray,
        requestOrigin: CanonicalOrigin,
        allowDevLocalhost: Boolean = false
    ): Pair<VaultEntryMetadata, VaultEntrySecret>? {
        val match = matchingEntries(dek, requestOrigin, allowDevLocalhost).firstOrNull() ?: return null
        return match.metadata to decryptEntry(dek, match)
    }

    private fun matchingEntries(
        dek: ByteArray, requestOrigin: CanonicalOrigin, allowDevLocalhost: Boolean
    ): List<StoredEntry> {
        if (requestOrigin.scheme == "http" && !allowDevLocalhost) return emptyList()
        val entries = if (unlockedDek != null) unlockedEntries else loadEntries(dek)
        return entries.filter {
            OriginMatcher.matchesEntry(requestOrigin, it.metadata.canonicalOrigin,
                it.metadata.allowSubdomains, allowDevLocalhost)
        }.sortedBy { it.metadata.canonicalOrigin != requestOrigin.canonicalString }
    }

    private data class StoredSecret(val credential: VaultEntrySecret, val history: PasswordHistory)

    private fun decryptEntry(dek: ByteArray, entry: StoredEntry): VaultEntrySecret =
        decryptStoredSecret(dek, entry, includeHistory = false).credential

    private fun decryptStoredSecret(dek: ByteArray, entry: StoredEntry, includeHistory: Boolean = true): StoredSecret {
        val metadata = entry.metadata
        onEntryDecrypt(entry.metadata.entryId)
        val plain = VaultCrypto.decryptEntry(dek, metadata.entryId, metadata.canonicalOrigin, entry.ciphertext)
        return try {
            decodeEntrySecretCbor(plain, includeHistory)
        } finally {
            plain.zeroize()
        }
    }

    private fun encryptEntry(dek: ByteArray, meta: VaultEntryMetadata, secret: VaultEntrySecret, history: PasswordHistory = PasswordHistory()): StoredEntry {
        secret.totpSecret?.let {
            require(isValidTotpSecret(it)) {
                "TOTP secret must be valid Base32 and decode to at least 10 bytes"
            }
        }
        val plain = encodeEntrySecretCbor(secret, history)
        return try {
            StoredEntry(meta, VaultCrypto.encryptEntry(dek, meta.entryId, meta.canonicalOrigin, plain))
        } finally {
            plain.zeroize()
        }
    }

    @Synchronized
    fun exportSnapshot(nowEpochSec: Long = System.currentTimeMillis() / 1000L, expectedUnlockEpoch: Long? = null): BackupVaultSnapshot {
        if (expectedUnlockEpoch != null) check(activeUnlockEpoch == expectedUnlockEpoch) { "Vault unlock session expired" }
        val dek = unlockedDek ?: error("Vault must be unlocked to export backup")
        val entries = unlockedEntries.map { entry ->
            val meta = entry.metadata
            val secret = decryptEntry(dek, entry)
            BackupVaultEntry(meta.entryId, meta.canonicalOrigin, meta.allowSubdomains,
                secret.username, secret.secret, secret.totpSecret, meta.createdAt, meta.updatedAt)
        }
        return BackupVaultSnapshot(
            version = 1,
            createdAt = nowEpochSec,
            entries = entries
        )
    }

    @Synchronized
    fun importSnapshot(snapshot: BackupVaultSnapshot, merge: Boolean = false, expectedGeneration: Long, expectedUnlockEpoch: Long? = null): Int {
        if (expectedUnlockEpoch != null) check(activeUnlockEpoch == expectedUnlockEpoch) { "Vault unlock session expired" }
        checkGeneration(expectedGeneration)
        val dek = unlockedDek ?: error("Vault must be unlocked to import backup")
        val imported = encryptSnapshot(dek, snapshot)
        val updated = if (merge) {
            val entries = unlockedEntries.associateByTo(linkedMapOf()) { it.metadata.entryId }
            entries.putAll(imported)
            entries.values.toList()
        } else imported.values.toList()
        persistEntries(dek, updated)
        return imported.size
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
        val imported = encryptSnapshot(dek, snapshot)
        val replacement = wrapDek(dek)
        require(replacement.keyId != null && replacement.keyId != current.keyId) { "Recovery requires a fresh key" }
        try {
            writeVault(dek, replacement, imported.values.toList())
        } catch (error: UncertainVaultWriteException) {
            generation++
            lock()
            throw error
        }
        generation++
        lock()
        return imported.size
    }

    private fun encryptSnapshot(dek: ByteArray, snapshot: BackupVaultSnapshot): Map<String, StoredEntry> {
        require(snapshot.version == 1) { "Unsupported backup snapshot" }
        val imported = linkedMapOf<String, StoredEntry>()
        for (entry in snapshot.entries) {
            validateEntryId(entry.entryId)
            require(entry.entryId !in imported) { "Duplicate vault entry ID" }
            val canonical = requireCanonicalOrigin(entry.origin, allowDevLocalhost = true)
            val meta = VaultEntryMetadata(entry.entryId, canonical, entry.allowSubdomains,
                entry.username, entry.totpSecret != null, entry.createdAt, entry.updatedAt)
            imported[entry.entryId] = encryptEntry(dek, meta,
                VaultEntrySecret(entry.username, entry.secret, entry.totpSecret))
        }
        return imported
    }

    private fun validateEntryId(id: String) {
        require(id.codePointCount(0, id.length) in 1..128 && id.none(Char::isISOControl)) {
            "Invalid vault entry ID"
        }
    }

    private fun requireCanonicalOrigin(raw: String, allowDevLocalhost: Boolean): String =
        when (val result = OriginMatcher.canonicalize(raw, allowDevLocalhost)) {
            is OriginValidationResult.Valid -> result.origin.canonicalString
            is OriginValidationResult.Rejected -> throw IllegalArgumentException(result.reason)
        }

    private fun loadEntriesForNativeFill(dek: ByteArray): List<StoredEntry> = when {
        vaultFile.exists() -> decryptIndex(dek, readEncryptedIndex(), legacy = false)
        legacyIndex.exists() -> decryptIndex(dek, legacyIndex.readBytes(), legacy = true)
        else -> emptyList()
    }

    private fun loadEntries(dek: ByteArray): List<StoredEntry> {
        if (vaultFile.exists()) {
            val entries = decryptIndex(dek, readEncryptedIndex(), legacy = false)
            removeLegacyFiles()
            return entries
        }
        val wrapped = legacyWrappedDek.takeIf(File::isFile)?.readBytes() ?: return emptyList()
        val entries = if (legacyIndex.exists()) decryptIndex(dek, legacyIndex.readBytes(), legacy = true) else emptyList()
        writeVault(dek, DeviceWrap(wrapped), entries)
        removeLegacyFiles()
        return entries
    }

    private fun removeLegacyFiles() {
        Files.deleteIfExists(legacyIndex.toPath())
        Files.deleteIfExists(legacyWrappedDek.toPath())
        legacyEntriesDir.listFiles()?.filter { it.isFile && it.name.endsWith(".enc") }
            ?.forEach { Files.deleteIfExists(it.toPath()) }
        if (legacyEntriesDir.list()?.isEmpty() == true) Files.deleteIfExists(legacyEntriesDir.toPath())
    }

    private fun decryptIndex(dek: ByteArray, encrypted: ByteArray, legacy: Boolean): List<StoredEntry> {
        beforeIndexDecrypt()
        val plain = VaultCrypto.decryptIndex(dek, encrypted)
        return try {
            decodeIndexCbor(plain, if (legacy) dek else null)
        } finally {
            plain.zeroize()
        }
    }

    private fun readWrapHeader(input: DataInputStream): DeviceWrap {
        val magic = ByteArray(VAULT_MAGIC.size)
        input.readFully(magic)
        val keyId = when {
            magic.contentEquals(VAULT_MAGIC) -> null
            magic.contentEquals(RECOVERED_VAULT_MAGIC) -> UUID(input.readLong(), input.readLong())
            else -> error("Invalid vault file")
        }
        val wrapped = ByteArray(WRAPPED_KEY_BYTES)
        input.readFully(wrapped)
        return DeviceWrap(wrapped, keyId)
    }

    private fun readEncryptedIndex(): ByteArray =
        DataInputStream(vaultFile.inputStream().buffered()).use { input ->
            readWrapHeader(input)
            input.readBytes().also {
                require(it.size >= VaultCrypto.NONCE_SIZE_BYTES + VaultCrypto.TAG_SIZE_BYTES) { "Invalid vault file" }
            }
        }

    private fun persistEntries(dek: ByteArray, entries: List<StoredEntry>) {
        try {
            writeVault(dek, checkNotNull(readDeviceWrap()), entries)
        } catch (error: UncertainVaultWriteException) {
            generation++
            lock()
            throw error
        }
        unlockedEntries = entries
        generation++
    }

    class UncertainVaultWriteException(cause: Throwable) : Exception(cause)

    private fun writeVault(
        dek: ByteArray, wrap: DeviceWrap, entries: List<StoredEntry>, beforeCommit: () -> Boolean = { true }
    ) {
        require(wrap.bytes.size == WRAPPED_KEY_BYTES) { "Invalid wrapped vault key" }
        val plain = encodeIndexCbor(entries)
        val encrypted = try {
            VaultCrypto.encryptIndex(dek, plain)
        } finally {
            plain.zeroize()
        }
        val temp = File.createTempFile(".vault-", ".tmp", vaultDir)
        try {
            temp.outputStream().use {
                val keyId = wrap.keyId
                if (keyId == null) {
                    it.write(VAULT_MAGIC)
                } else {
                    it.write(RECOVERED_VAULT_MAGIC)
                    it.write(ByteBuffer.allocate(16).putLong(keyId.mostSignificantBits)
                        .putLong(keyId.leastSignificantBits).array())
                }
                it.write(wrap.bytes)
                it.write(encrypted)
                it.fd.sync()
            }
            if (!beforeCommit()) throw IllegalStateException("Vault authorization expired")
            try {
                moveVault(temp, vaultFile)
                if (!System.getProperty("os.name", "").orEmpty().startsWith("Windows", ignoreCase = true)) {
                    FileChannel.open(vaultDir.toPath(), StandardOpenOption.READ).use { it.force(true) }
                }
            } catch (error: Exception) {
                throw UncertainVaultWriteException(error)
            }
        } finally {
            temp.delete()
        }
    }

    private fun encodeIndexCbor(items: List<StoredEntry>): ByteArray {
        val ffiEntries = items.map { entry ->
            val m = entry.metadata
            require(m.createdAt >= 0L && m.updatedAt >= 0L) { "Invalid entry timestamp" }
            FfiStoredVaultEntry(
                entryId = m.entryId,
                canonicalOrigin = m.canonicalOrigin,
                allowSubdomains = m.allowSubdomains,
                username = m.username,
                hasTotp = m.hasTotp,
                createdAt = m.createdAt.toULong(),
                updatedAt = m.updatedAt.toULong(),
                nativePackage = m.nativeAppBinding?.packageName,
                nativeSigners = m.nativeAppBinding?.signerSha256?.sorted(),
                encryptedSecret = entry.ciphertext
            )
        }
        return try {
            ffiEncodeAndroidVaultIndex(ffiEntries)
        } catch (error: MobileFfiException) {
            throw IllegalArgumentException(error.message ?: "Failed to encode vault index", error)
        }
    }

    private fun decodeIndexCbor(bytes: ByteArray, dekForLegacyMigration: ByteArray?): List<StoredEntry> {
        val decoded = try {
            ffiDecodeAndroidVaultIndex(bytes, dekForLegacyMigration != null)
        } catch (error: MobileFfiException) {
            throw IllegalArgumentException(error.message ?: "Invalid index CBOR", error)
        }
        return decoded.map { raw ->
            val binding = if (raw.nativePackage != null && raw.nativeSigners != null) {
                NativeAppBinding(raw.nativePackage!!, raw.nativeSigners!!.toSet())
            } else {
                null
            }
            val metadata = VaultEntryMetadata(
                entryId = raw.entryId,
                canonicalOrigin = raw.canonicalOrigin,
                allowSubdomains = raw.allowSubdomains,
                username = raw.username,
                hasTotp = raw.hasTotp,
                createdAt = raw.createdAt.toLong(),
                updatedAt = raw.updatedAt.toLong(),
                nativeAppBinding = binding
            )
            validateEntryId(metadata.entryId)
            val ciphertext = if (dekForLegacyMigration != null) {
                val legacyId = metadata.entryId.replace(Regex("[^a-zA-Z0-9_-]"), "_")
                File(legacyEntriesDir, "$legacyId.enc").readBytes().also {
                    // Authenticate before dropping the legacy files.
                    VaultCrypto.decryptEntry(
                        dekForLegacyMigration,
                        metadata.entryId,
                        metadata.canonicalOrigin,
                        it
                    ).zeroize()
                }
            } else {
                raw.encryptedSecret ?: throw IllegalArgumentException("Missing encrypted_secret")
            }
            StoredEntry(metadata, ciphertext)
        }
    }

    private fun encodeEntrySecretCbor(sec: VaultEntrySecret, history: PasswordHistory): ByteArray = try {
        ffiEncodeEntrySecretCbor(sec.username, sec.secret, sec.totpSecret, history.toFfi())
    } catch (error: MobileFfiException) {
        throw IllegalArgumentException(error.message ?: "Failed to encode entry secret", error)
    }

    private fun decodeEntrySecretCbor(bytes: ByteArray, includeHistory: Boolean): StoredSecret {
        val decoded = try {
            ffiDecodeEntrySecretCbor(bytes, includeHistory)
        } catch (error: MobileFfiException) {
            throw IllegalArgumentException(error.message ?: "Invalid entry secret CBOR", error)
        }
        return StoredSecret(
            VaultEntrySecret(
                username = decoded.username,
                secret = decoded.secret,
                totpSecret = decoded.totpSecret
            ),
            if (includeHistory) PasswordHistory.fromFfi(decoded.history) else PasswordHistory()
        )
    }

    companion object {
        private val VAULT_MAGIC = byteArrayOf(0x4c, 0x50, 0x56, 0x41, 1, 0)
        private val RECOVERED_VAULT_MAGIC = byteArrayOf(0x4c, 0x50, 0x56, 0x41, 2, 0)
        private const val WRAPPED_KEY_BYTES = 60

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
