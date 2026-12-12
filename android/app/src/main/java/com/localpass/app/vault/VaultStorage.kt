package com.localpass.app.vault

import com.localpass.app.crypto.VaultCrypto
import com.localpass.app.crypto.zeroize
import com.localpass.app.protocol.OriginMatcher
import com.localpass.app.protocol.OriginValidationResult
import uniffi.localpass_core_ffi.FfiStoredVaultEntry
import uniffi.localpass_core_ffi.MobileFfiException
import uniffi.localpass_core_ffi.decodeAndroidVaultIndex as ffiDecodeAndroidVaultIndex
import uniffi.localpass_core_ffi.decodeEntrySecretCbor as ffiDecodeEntrySecretCbor
import uniffi.localpass_core_ffi.encodeAndroidVaultIndex as ffiEncodeAndroidVaultIndex
import uniffi.localpass_core_ffi.encodeEntrySecretCbor as ffiEncodeEntrySecretCbor
import uniffi.localpass_core_ffi.isValidTotpSecret as ffiIsValidTotpSecret
import java.io.DataInputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.channels.FileChannel
import java.nio.charset.CodingErrorAction
import java.nio.file.Files
import java.nio.file.StandardOpenOption
import java.util.UUID

internal class StoredEntry(val metadata: VaultEntryMetadata, val ciphertext: ByteArray) {
    fun copy(metadata: VaultEntryMetadata = this.metadata, ciphertext: ByteArray = this.ciphertext) =
        StoredEntry(metadata, ciphertext)
}

internal data class StoredSecret(val credential: VaultEntrySecret, val history: PasswordHistory)

/**
 * File layout, atomic replacement, CBOR codecs, and input validation for vault.enc.
 * Holds no mutable vault session state; callers serialize access on the repository monitor.
 */
internal class VaultStorage(
    private val vaultDir: File,
    private val moveVault: (File, File) -> Unit,
    private val beforeIndexDecrypt: () -> Unit,
    private val onEntryDecrypt: (String) -> Unit,
) {
    private val vaultFile = File(vaultDir, "vault.enc")
    private val legacyEntriesDir = File(vaultDir, "entries")
    private val legacyWrappedDek = File(vaultDir, "wrapped_dek.bin")
    private val legacyIndex = File(vaultDir, "vault_index.enc")

    init {
        require(vaultDir.isDirectory || vaultDir.mkdirs()) { "Unable to create vault directory" }
    }

    fun isInitialized(): Boolean = vaultFile.isFile || legacyWrappedDek.isFile

    fun readDeviceWrap(): VaultRepository.DeviceWrap? = if (vaultFile.exists()) {
        DataInputStream(vaultFile.inputStream().buffered()).use(::readWrapHeader)
    } else {
        legacyWrappedDek.takeIf(File::isFile)?.readBytes()?.let { VaultRepository.DeviceWrap(it) }
    }

    fun loadEntriesForNativeFill(dek: ByteArray): List<StoredEntry> = when {
        vaultFile.exists() -> decryptIndex(dek, readEncryptedIndex(), legacy = false)
        legacyIndex.exists() -> decryptIndex(dek, legacyIndex.readBytes(), legacy = true)
        else -> emptyList()
    }

    fun loadEntries(dek: ByteArray): List<StoredEntry> {
        if (vaultFile.exists()) {
            val entries = decryptIndex(dek, readEncryptedIndex(), legacy = false)
            removeLegacyFiles()
            return entries
        }
        val wrapped = legacyWrappedDek.takeIf(File::isFile)?.readBytes() ?: return emptyList()
        val entries = if (legacyIndex.exists()) decryptIndex(dek, legacyIndex.readBytes(), legacy = true) else emptyList()
        writeVault(dek, VaultRepository.DeviceWrap(wrapped), entries)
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

    private fun readWrapHeader(input: DataInputStream): VaultRepository.DeviceWrap {
        val magic = ByteArray(VAULT_MAGIC.size)
        input.readFully(magic)
        val keyId = when {
            magic.contentEquals(VAULT_MAGIC) -> null
            magic.contentEquals(RECOVERED_VAULT_MAGIC) -> UUID(input.readLong(), input.readLong())
            else -> error("Invalid vault file")
        }
        val wrapped = ByteArray(WRAPPED_KEY_BYTES)
        input.readFully(wrapped)
        return VaultRepository.DeviceWrap(wrapped, keyId)
    }

    private fun readEncryptedIndex(): ByteArray =
        DataInputStream(vaultFile.inputStream().buffered()).use { input ->
            readWrapHeader(input)
            input.readBytes().also {
                require(it.size >= VaultCrypto.NONCE_SIZE_BYTES + VaultCrypto.TAG_SIZE_BYTES) { "Invalid vault file" }
            }
        }

    /**
     * Only the final move and directory sync are reported as uncertain; staging failures and a
     * rejected [beforeCommit] leave the committed vault untouched.
     */
    fun writeVault(
        dek: ByteArray, wrap: VaultRepository.DeviceWrap, entries: List<StoredEntry>, beforeCommit: () -> Boolean = { true }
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
                throw VaultRepository.UncertainVaultWriteException(error)
            }
        } finally {
            temp.delete()
        }
    }

    fun decryptEntry(dek: ByteArray, entry: StoredEntry): VaultEntrySecret =
        decryptStoredSecret(dek, entry, includeHistory = false).credential

    fun decryptStoredSecret(dek: ByteArray, entry: StoredEntry, includeHistory: Boolean = true): StoredSecret {
        val metadata = entry.metadata
        onEntryDecrypt(metadata.entryId)
        val plain = VaultCrypto.decryptEntry(dek, metadata.entryId, metadata.canonicalOrigin, entry.ciphertext)
        return try {
            decodeEntrySecretCbor(plain, includeHistory)
        } finally {
            plain.zeroize()
        }
    }

    fun encryptEntry(
        dek: ByteArray, meta: VaultEntryMetadata, secret: VaultEntrySecret, history: PasswordHistory = PasswordHistory()
    ): StoredEntry {
        secret.totpSecret?.let {
            require(ffiIsValidTotpSecret(it)) {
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

    fun validateEntryId(id: String) {
        require(id.codePointCount(0, id.length) in 1..128 && id.none(Char::isISOControl)) {
            "Invalid vault entry ID"
        }
    }

    fun requireCanonicalOrigin(raw: String, allowDevLocalhost: Boolean): String =
        when (val result = OriginMatcher.canonicalize(raw, allowDevLocalhost)) {
            is OriginValidationResult.Valid -> result.origin.canonicalString
            is OriginValidationResult.Rejected -> throw IllegalArgumentException(result.reason)
        }

    fun validateAutomaticDescriptor(origin: String, username: String, password: ByteArray) {
        val canonical = requireCanonicalOrigin(origin, false)
        require(canonical == origin && canonical.startsWith("https://"))
        val encoded = Charsets.UTF_8.newEncoder().onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT).encode(CharBuffer.wrap(username))
        try {
            require(encoded.remaining() in 1..512)
        } finally {
            if (encoded.hasArray()) encoded.array().zeroize()
        }
        require(!hasForbiddenUsernameCodePoint(username))
        val decoded = Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(password))
        if (decoded.hasArray()) decoded.array().zeroize()
    }

    fun hasForbiddenUsernameCodePoint(username: String): Boolean = username.codePoints().anyMatch { code ->
        Character.isISOControl(code) || code == 0x061c || code == 0x200e || code == 0x200f ||
            code in 0x202a..0x202e || code in 0x2066..0x2069
    }

    private companion object {
        val VAULT_MAGIC = byteArrayOf(0x4c, 0x50, 0x56, 0x41, 1, 0)
        val RECOVERED_VAULT_MAGIC = byteArrayOf(0x4c, 0x50, 0x56, 0x41, 2, 0)
        const val WRAPPED_KEY_BYTES = 60
    }
}
