package com.localpass.app.vault

import co.nstant.`in`.cbor.CborDecoder
import co.nstant.`in`.cbor.CborEncoder
import co.nstant.`in`.cbor.model.Array as CborArray
import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.ByteString
import co.nstant.`in`.cbor.model.Map as CborMap
import co.nstant.`in`.cbor.model.SimpleValue
import co.nstant.`in`.cbor.model.SimpleValueType
import co.nstant.`in`.cbor.model.UnicodeString
import co.nstant.`in`.cbor.model.UnsignedInteger
import com.localpass.app.crypto.BackupVaultEntry
import com.localpass.app.crypto.BackupVaultSnapshot
import com.localpass.app.crypto.VaultCrypto
import com.localpass.app.crypto.zeroize
import com.localpass.app.protocol.CanonicalOrigin
import com.localpass.app.protocol.OriginMatcher
import com.localpass.app.protocol.OriginValidationResult
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.Locale
import java.util.UUID
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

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
class VaultRepository(private val vaultDir: File) {
    data class DeviceWrap(val bytes: ByteArray, val keyId: UUID? = null)
    private val vaultFile = File(vaultDir, "vault.enc")
    private val legacyEntriesDir = File(vaultDir, "entries")
    private val legacyWrappedDek = File(vaultDir, "wrapped_dek.bin")
    private val legacyIndex = File(vaultDir, "vault_index.enc")

    private data class StoredEntry(val metadata: VaultEntryMetadata, val ciphertext: ByteArray)
    private var generation = 0L
    private var unlockedDek: ByteArray? = null
    private var unlockedEntries = emptyList<StoredEntry>()

    init {
        require(vaultDir.isDirectory || vaultDir.mkdirs()) { "Unable to create vault directory" }
    }

    @Synchronized
    fun currentGeneration(): Long = generation

    /** Source cancellation and revocation must take this authority before changing their state. */
    @Synchronized
    fun <T> withWriterAuthority(action: () -> T): T = action()

    private fun checkGeneration(expected: Long) {
        check(expected == generation) { "Vault draft is stale" }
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
    }

    @Synchronized
    fun unlockWithDek(dek: ByteArray): List<VaultEntryMetadata> {
        require(dek.size == VaultCrypto.KEY_SIZE_BYTES) { "Invalid DEK size" }
        val entries = loadEntries(dek)
        lock()
        unlockedDek = dek.copyOf()
        unlockedEntries = entries
        return entries.map(StoredEntry::metadata)
    }

    @Synchronized
    fun lock() {
        unlockedDek?.zeroize()
        unlockedDek = null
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
        decryptStoredSecret(dek, entry).credential

    private fun decryptStoredSecret(dek: ByteArray, entry: StoredEntry): StoredSecret {
        val metadata = entry.metadata
        val plain = VaultCrypto.decryptEntry(dek, metadata.entryId, metadata.canonicalOrigin, entry.ciphertext)
        return try {
            decodeEntrySecretCbor(plain)
        } finally {
            plain.zeroize()
        }
    }

    private fun encryptEntry(dek: ByteArray, meta: VaultEntryMetadata, secret: VaultEntrySecret, history: PasswordHistory = PasswordHistory()): StoredEntry {
        secret.totpSecret?.let { decodeBase32(it).zeroize() }
        val plain = encodeEntrySecretCbor(secret, history)
        return try {
            StoredEntry(meta, VaultCrypto.encryptEntry(dek, meta.entryId, meta.canonicalOrigin, plain))
        } finally {
            plain.zeroize()
        }
    }

    @Synchronized
    fun exportSnapshot(nowEpochSec: Long = System.currentTimeMillis() / 1000L): BackupVaultSnapshot {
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
    fun importSnapshot(snapshot: BackupVaultSnapshot, merge: Boolean = false, expectedGeneration: Long): Int {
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
        writeVault(dek, replacement, imported.values.toList())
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
        writeVault(dek, checkNotNull(readDeviceWrap()), entries)
        unlockedEntries = entries
        generation++
    }

    private fun writeVault(dek: ByteArray, wrap: DeviceWrap, entries: List<StoredEntry>) {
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
            Files.move(temp.toPath(), vaultFile.toPath(), StandardCopyOption.ATOMIC_MOVE,
                StandardCopyOption.REPLACE_EXISTING)
        } finally {
            temp.delete()
        }
    }

    private fun encodeIndexCbor(items: List<StoredEntry>): ByteArray {
        val arr = CborArray()
        for (entry in items) {
            val m = entry.metadata
            val map = CborMap().apply {
                put(UnicodeString("entry_id"), UnicodeString(m.entryId))
                put(UnicodeString("origin"), UnicodeString(m.canonicalOrigin))
                put(
                    UnicodeString("allow_subdomains"),
                    if (m.allowSubdomains) SimpleValue.TRUE else SimpleValue.FALSE
                )
                put(UnicodeString("username"), UnicodeString(m.username))
                put(
                    UnicodeString("has_totp"),
                    if (m.hasTotp) SimpleValue.TRUE else SimpleValue.FALSE
                )
                put(UnicodeString("created_at"), UnsignedInteger(m.createdAt))
                put(UnicodeString("updated_at"), UnsignedInteger(m.updatedAt))
                m.nativeAppBinding?.let { binding ->
                    put(UnicodeString("native_package"), UnicodeString(binding.packageName))
                    val signers = CborArray()
                    binding.signerSha256.sorted().forEach { signers.add(UnicodeString(it)) }
                    put(UnicodeString("native_signers"), signers)
                }
                put(UnicodeString("encrypted_secret"), ByteString(entry.ciphertext))
            }
            arr.add(map)
        }
        val baos = ByteArrayOutputStream()
        CborEncoder(baos).encode(listOf<DataItem>(arr))
        return baos.toByteArray()
    }

    private fun decodeIndexCbor(bytes: ByteArray, dekForLegacyMigration: ByteArray?): List<StoredEntry> {
        val items = CborDecoder.decode(bytes)
        require(items.size == 1 && items[0] is CborArray) { "Invalid index CBOR" }
        val arr = items[0] as CborArray
        return arr.dataItems.map { item ->
            val m = item as CborMap
            val metadata = VaultEntryMetadata(
                entryId = (m.get(UnicodeString("entry_id")) as UnicodeString).string,
                canonicalOrigin = (m.get(UnicodeString("origin")) as UnicodeString).string,
                allowSubdomains = (m.get(UnicodeString("allow_subdomains")) as SimpleValue)
                    .simpleValueType == SimpleValueType.TRUE,
                username = (m.get(UnicodeString("username")) as UnicodeString).string,
                hasTotp = (m.get(UnicodeString("has_totp")) as? SimpleValue)
                    ?.simpleValueType == SimpleValueType.TRUE,
                createdAt = (m.get(UnicodeString("created_at")) as UnsignedInteger).value.toLong(),
                updatedAt = (m.get(UnicodeString("updated_at")) as UnsignedInteger).value.toLong(),
                nativeAppBinding = (m.get(UnicodeString("native_package")) as? UnicodeString)?.let { pkg ->
                    val signers = m.get(UnicodeString("native_signers")) as CborArray
                    NativeAppBinding(pkg.string, signers.dataItems.map { (it as UnicodeString).string }.toSet())
                }
            )
            validateEntryId(metadata.entryId)
            val ciphertext = if (dekForLegacyMigration != null) {
                val legacyId = metadata.entryId.replace(Regex("[^a-zA-Z0-9_-]"), "_")
                File(legacyEntriesDir, "$legacyId.enc").readBytes().also {
                    // Authenticate before dropping the legacy files.
                    VaultCrypto.decryptEntry(dekForLegacyMigration,
                        metadata.entryId, metadata.canonicalOrigin, it).zeroize()
                }
            } else {
                (m.get(UnicodeString("encrypted_secret")) as ByteString).bytes
            }
            StoredEntry(metadata, ciphertext)
        }.also { entries -> require(entries.map { it.metadata.entryId }.toSet().size == entries.size) { "Duplicate vault entry ID" } }
    }

    private fun encodeEntrySecretCbor(sec: VaultEntrySecret, history: PasswordHistory): ByteArray {
        val map = CborMap().apply {
            put(UnicodeString("username"), UnicodeString(sec.username))
            put(UnicodeString("secret"), UnicodeString(sec.secret))
            if (history.pinned != null || history.recent.isNotEmpty()) {
                put(UnicodeString("password_history"), ByteString(history.encode()))
            }
            if (sec.totpSecret != null) {
                put(UnicodeString("totp_secret"), UnicodeString(sec.totpSecret))
            }
        }
        val baos = ByteArrayOutputStream()
        CborEncoder(baos).encode(listOf<DataItem>(map))
        return baos.toByteArray()
    }

    private fun decodeEntrySecretCbor(bytes: ByteArray): StoredSecret {
        val items = CborDecoder.decode(bytes)
        require(items.size == 1 && items[0] is CborMap) { "Invalid entry secret CBOR" }
        val map = items[0] as CborMap
        val totpItem = map.get(UnicodeString("totp_secret")) as? UnicodeString
        return StoredSecret(
            VaultEntrySecret(
                username = (map.get(UnicodeString("username")) as UnicodeString).string,
                secret = (map.get(UnicodeString("secret")) as UnicodeString).string,
                totpSecret = totpItem?.string
            ),
            (map.get(UnicodeString("password_history")) as? ByteString)?.bytes?.let(PasswordHistory::decode)
                ?: PasswordHistory()
        )
    }

    companion object {
        private val VAULT_MAGIC = byteArrayOf(0x4c, 0x50, 0x56, 0x41, 1, 0)
        private val RECOVERED_VAULT_MAGIC = byteArrayOf(0x4c, 0x50, 0x56, 0x41, 2, 0)
        private const val WRAPPED_KEY_BYTES = 60
        /**
         * Generates an RFC 6238 6-digit TOTP code from a Base32-encoded TOTP secret.
         */
        fun generateTotpCode(
            base32Secret: String,
            nowEpochSec: Long = System.currentTimeMillis() / 1000L,
            periodSec: Long = 30L
        ): String {
            val keyBytes = decodeBase32(base32Secret)
            try {
                val counter = nowEpochSec / periodSec
                val counterBytes = ByteBuffer.allocate(8).putLong(counter).array()
                val mac = Mac.getInstance("HmacSHA1")
                mac.init(SecretKeySpec(keyBytes, "HmacSHA1"))
                val hash = mac.doFinal(counterBytes)
                val offset = hash[hash.size - 1].toInt() and 0x0F
                val binary = ((hash[offset].toInt() and 0x7F) shl 24) or
                    ((hash[offset + 1].toInt() and 0xFF) shl 16) or
                    ((hash[offset + 2].toInt() and 0xFF) shl 8) or
                    (hash[offset + 3].toInt() and 0xFF)
                hash.zeroize()
                val otp = binary % 1_000_000
                return String.format(Locale.US, "%06d", otp)
            } finally {
                keyBytes.zeroize()
            }
        }

        private fun decodeBase32(secret: String): ByteArray {
            val normalized = secret.filterNot { it == '-' || it in " \t\n\u000b\u000c\r" }
                .map { if (it in 'a'..'z') it.uppercaseChar() else it }.joinToString("")
            val data = normalized.trimEnd('=')
            val padding = normalized.length - data.length
            val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
            val error = "TOTP secret must be valid Base32 and decode to at least 10 bytes"
            require(data.length >= 16 && data.length % 8 in setOf(0, 2, 4, 5, 7) &&
                (padding == 0 || (padding == (8 - data.length % 8) && padding < 8)) &&
                data.all { it in alphabet }) { error }
            val out = ByteArray(data.length / 8 * 5 + (data.length % 8) * 5 / 8)
            var buffer = 0
            var bitsLeft = 0
            var index = 0
            for (character in data) {
                buffer = (buffer shl 5) or alphabet.indexOf(character)
                bitsLeft += 5
                if (bitsLeft >= 8) {
                    bitsLeft -= 8
                    out[index++] = (buffer ushr bitsLeft).toByte()
                }
            }
            if ((buffer and ((1 shl bitsLeft) - 1)) != 0) {
                out.zeroize()
                throw IllegalArgumentException(error)
            }
            return out
        }
    }
}
