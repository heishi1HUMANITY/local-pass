package com.localpass.app.vault

import co.nstant.`in`.cbor.CborDecoder
import co.nstant.`in`.cbor.CborEncoder
import co.nstant.`in`.cbor.model.Array as CborArray
import co.nstant.`in`.cbor.model.DataItem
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
import java.io.File
import java.nio.ByteBuffer
import java.util.Locale
import java.util.UUID
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

data class VaultEntryMetadata(
    val entryId: String,
    val canonicalOrigin: String,
    val allowSubdomains: Boolean,
    val username: String,
    val hasTotp: Boolean,
    val createdAt: Long,
    val updatedAt: Long
)

data class VaultEntrySecret(
    val username: String,
    val secret: String,
    val totpSecret: String? = null
)

/**
 * Zero-knowledge encrypted vault repository.
 *
 * Disk layout inside [vaultDir]:
 * - `wrapped_dek.bin`: Hardware-wrapped 32-byte DEK (`iv(12) || ciphertext_with_tag`).
 * - `vault_index.enc`: Entire entry index encrypted under `HKDF(DEK, "localpass-vault-v1", "__index__")`
 *   with `AAD = "localpass-vault-index-v1"`. Zero plaintext origins, domains, usernames, or secrets
 *   ever exist on disk while locked.
 * - `entries/<entryId>.enc`: Per-entry secrets encrypted under `HKDF(DEK, "localpass-vault-v1", entryId)`
 *   with `AAD = "{entryId}|{canonicalOrigin}|v1"`.
 */
class VaultRepository(private val vaultDir: File) {
    private val entriesDir = File(vaultDir, "entries")
    private val wrappedDekFile = File(vaultDir, "wrapped_dek.bin")
    private val encryptedIndexFile = File(vaultDir, "vault_index.enc")

    private var unlockedDek: ByteArray? = null
    private val unlockedIndex = mutableListOf<VaultEntryMetadata>()

    init {
        if (!vaultDir.exists()) vaultDir.mkdirs()
        if (!entriesDir.exists()) entriesDir.mkdirs()
    }

    @Synchronized
    fun isInitialized(): Boolean = wrappedDekFile.exists()

    @Synchronized
    fun isUnlocked(): Boolean = unlockedDek != null

    @Synchronized
    fun readWrappedDek(): ByteArray? =
        if (wrappedDekFile.exists()) wrappedDekFile.readBytes() else null

    @Synchronized
    fun saveWrappedDek(wrappedDek: ByteArray) {
        wrappedDekFile.writeBytes(wrappedDek)
    }

    /**
     * Initializes a new empty vault with [dek] and [wrappedDek].
     * Leaves the vault unlocked in memory until [lock] is called.
     */
    @Synchronized
    fun initializeNewVault(dek: ByteArray, wrappedDek: ByteArray) {
        require(dek.size == VaultCrypto.KEY_SIZE_BYTES) { "Invalid DEK size" }
        saveWrappedDek(wrappedDek)
        unlockedDek?.zeroize()
        unlockedDek = dek.copyOf()
        unlockedIndex.clear()
        persistEncryptedIndexLocked(dek)
    }

    /**
     * Unlocks the vault using a biometric-unwrapped [dek] and decrypts the entry index in memory.
     */
    @Synchronized
    fun unlockWithDek(dek: ByteArray): List<VaultEntryMetadata> {
        require(dek.size == VaultCrypto.KEY_SIZE_BYTES) { "Invalid DEK size" }
        val loaded = if (encryptedIndexFile.exists()) {
            val blob = encryptedIndexFile.readBytes()
            val plain = VaultCrypto.decryptIndex(dek, blob)
            try {
                decodeIndexCbor(plain)
            } finally {
                plain.zeroize()
            }
        } else {
            emptyList()
        }
        unlockedDek?.zeroize()
        unlockedDek = dek.copyOf()
        unlockedIndex.clear()
        unlockedIndex.addAll(loaded)
        return unlockedIndex.toList()
    }

    /**
     * Zeroizes the in-memory DEK and clears the decrypted index.
     */
    @Synchronized
    fun lock() {
        unlockedDek?.zeroize()
        unlockedDek = null
        unlockedIndex.clear()
    }

    @Synchronized
    fun listEntries(): List<VaultEntryMetadata> {
        check(unlockedDek != null) { "Vault is locked" }
        return unlockedIndex.toList()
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
        nowEpochSec: Long = System.currentTimeMillis() / 1000L
    ): VaultEntryMetadata {
        val dek = unlockedDek ?: error("Vault is locked")
        val canonical = when (val res = OriginMatcher.canonicalize(rawOrigin, allowDevLocalhost)) {
            is OriginValidationResult.Valid -> res.origin.canonicalString
            is OriginValidationResult.Rejected -> throw IllegalArgumentException(res.reason)
        }

        val existingIdx = unlockedIndex.indexOfFirst { it.entryId == entryId }
        val createdAt = if (existingIdx >= 0) unlockedIndex[existingIdx].createdAt else nowEpochSec
        val normalizedTotp = totpSecret?.also { decodeBase32(it).zeroize() }

        val meta = VaultEntryMetadata(
            entryId = entryId,
            canonicalOrigin = canonical,
            allowSubdomains = allowSubdomains,
            username = username,
            hasTotp = normalizedTotp != null,
            createdAt = createdAt,
            updatedAt = nowEpochSec
        )

        val secretPayload = encodeEntrySecretCbor(
            VaultEntrySecret(
                username = username,
                secret = secret,
                totpSecret = normalizedTotp
            )
        )
        try {
            val encryptedBlob = VaultCrypto.encryptEntry(
                dek = dek,
                entryId = entryId,
                canonicalOrigin = canonical,
                plaintext = secretPayload
            )
            entryFile(entryId).writeBytes(encryptedBlob)
        } finally {
            secretPayload.zeroize()
        }

        if (existingIdx >= 0) {
            unlockedIndex[existingIdx] = meta
        } else {
            unlockedIndex.add(meta)
        }
        persistEncryptedIndexLocked(dek)
        return meta
    }

    @Synchronized
    fun deleteEntry(entryId: String): Boolean {
        val dek = unlockedDek ?: error("Vault is locked")
        val removed = unlockedIndex.removeAll { it.entryId == entryId }
        entryFile(entryId).delete()
        if (removed) {
            persistEncryptedIndexLocked(dek)
        }
        return removed
    }

    /**
     * Finds and decrypts ONLY the single credential matching [requestOrigin] using [dek].
     * Does not require keeping the vault unlocked if called directly with a transient [dek]
     * from a single-shot biometric approval.
     */
    @Synchronized
    fun releaseSingleCredential(
        dek: ByteArray,
        requestOrigin: CanonicalOrigin,
        allowDevLocalhost: Boolean = false
    ): Pair<VaultEntryMetadata, VaultEntrySecret>? {
        val index = if (unlockedDek != null) {
            unlockedIndex.toList()
        } else if (encryptedIndexFile.exists()) {
            val plain = VaultCrypto.decryptIndex(dek, encryptedIndexFile.readBytes())
            try {
                decodeIndexCbor(plain)
            } finally {
                plain.zeroize()
            }
        } else {
            emptyList()
        }

        // Prefer exact host match before subdomain match
        val exactMatch = index.firstOrNull { meta ->
            OriginMatcher.matchesEntry(
                requestOrigin = requestOrigin,
                entryRawOrigin = meta.canonicalOrigin,
                allowSubdomains = false,
                allowDevLocalhost = allowDevLocalhost
            )
        }
        val matched = exactMatch ?: index.firstOrNull { meta ->
            meta.allowSubdomains && OriginMatcher.matchesEntry(
                requestOrigin = requestOrigin,
                entryRawOrigin = meta.canonicalOrigin,
                allowSubdomains = true,
                allowDevLocalhost = allowDevLocalhost
            )
        } ?: return null

        val file = entryFile(matched.entryId)
        if (!file.exists()) return null
        val decrypted = VaultCrypto.decryptEntry(
            dek = dek,
            entryId = matched.entryId,
            canonicalOrigin = matched.canonicalOrigin,
            blob = file.readBytes()
        )
        return try {
            matched to decodeEntrySecretCbor(decrypted)
        } finally {
            decrypted.zeroize()
        }
    }

    @Synchronized
    fun exportSnapshot(nowEpochSec: Long = System.currentTimeMillis() / 1000L): BackupVaultSnapshot {
        val dek = unlockedDek ?: error("Vault must be unlocked to export backup")
        val entries = unlockedIndex.map { meta ->
            val blob = entryFile(meta.entryId).readBytes()
            val plain = VaultCrypto.decryptEntry(
                dek = dek,
                entryId = meta.entryId,
                canonicalOrigin = meta.canonicalOrigin,
                blob = blob
            )
            try {
                val sec = decodeEntrySecretCbor(plain)
                BackupVaultEntry(
                    entryId = meta.entryId,
                    origin = meta.canonicalOrigin,
                    allowSubdomains = meta.allowSubdomains,
                    username = sec.username,
                    secret = sec.secret,
                    totpSecret = sec.totpSecret,
                    createdAt = meta.createdAt,
                    updatedAt = meta.updatedAt
                )
            } finally {
                plain.zeroize()
            }
        }
        return BackupVaultSnapshot(
            version = 1,
            createdAt = nowEpochSec,
            entries = entries
        )
    }

    @Synchronized
    fun importSnapshot(snapshot: BackupVaultSnapshot, allowDevLocalhost: Boolean = false): Int {
        val dek = unlockedDek ?: error("Vault must be unlocked to import backup")
        var imported = 0
        snapshot.entries.forEach { entry -> entry.totpSecret?.let { decodeBase32(it).zeroize() } }
        for (entry in snapshot.entries) {
            val canonical = when (
                val res = OriginMatcher.canonicalize(entry.origin, allowDevLocalhost)
            ) {
                is OriginValidationResult.Valid -> res.origin.canonicalString
                is OriginValidationResult.Rejected -> continue
            }
            val meta = VaultEntryMetadata(
                entryId = entry.entryId,
                canonicalOrigin = canonical,
                allowSubdomains = entry.allowSubdomains,
                username = entry.username,
                hasTotp = !entry.totpSecret.isNullOrEmpty(),
                createdAt = entry.createdAt,
                updatedAt = entry.updatedAt
            )
            val secretBytes = encodeEntrySecretCbor(
                VaultEntrySecret(
                    username = entry.username,
                    secret = entry.secret,
                    totpSecret = entry.totpSecret
                )
            )
            try {
                val blob = VaultCrypto.encryptEntry(
                    dek = dek,
                    entryId = entry.entryId,
                    canonicalOrigin = canonical,
                    plaintext = secretBytes
                )
                entryFile(entry.entryId).writeBytes(blob)
            } finally {
                secretBytes.zeroize()
            }
            val idx = unlockedIndex.indexOfFirst { it.entryId == entry.entryId }
            if (idx >= 0) {
                unlockedIndex[idx] = meta
            } else {
                unlockedIndex.add(meta)
            }
            imported++
        }
        persistEncryptedIndexLocked(dek)
        return imported
    }

    private fun entryFile(entryId: String): File {
        val safeId = entryId.replace(Regex("[^a-zA-Z0-9_-]"), "_")
        return File(entriesDir, "$safeId.enc")
    }

    private fun persistEncryptedIndexLocked(dek: ByteArray) {
        val plain = encodeIndexCbor(unlockedIndex)
        try {
            val blob = VaultCrypto.encryptIndex(dek, plain)
            encryptedIndexFile.writeBytes(blob)
        } finally {
            plain.zeroize()
        }
    }

    private fun encodeIndexCbor(items: List<VaultEntryMetadata>): ByteArray {
        val arr = CborArray()
        for (m in items) {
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
            }
            arr.add(map)
        }
        val baos = ByteArrayOutputStream()
        CborEncoder(baos).encode(listOf<DataItem>(arr))
        return baos.toByteArray()
    }

    private fun decodeIndexCbor(bytes: ByteArray): List<VaultEntryMetadata> {
        val items = CborDecoder.decode(bytes)
        require(items.size == 1 && items[0] is CborArray) { "Invalid index CBOR" }
        val arr = items[0] as CborArray
        return arr.dataItems.map { item ->
            val m = item as CborMap
            VaultEntryMetadata(
                entryId = (m.get(UnicodeString("entry_id")) as UnicodeString).string,
                canonicalOrigin = (m.get(UnicodeString("origin")) as UnicodeString).string,
                allowSubdomains = (m.get(UnicodeString("allow_subdomains")) as SimpleValue)
                    .simpleValueType == SimpleValueType.TRUE,
                username = (m.get(UnicodeString("username")) as UnicodeString).string,
                hasTotp = (m.get(UnicodeString("has_totp")) as? SimpleValue)
                    ?.simpleValueType == SimpleValueType.TRUE,
                createdAt = (m.get(UnicodeString("created_at")) as UnsignedInteger).value.toLong(),
                updatedAt = (m.get(UnicodeString("updated_at")) as UnsignedInteger).value.toLong()
            )
        }
    }

    private fun encodeEntrySecretCbor(sec: VaultEntrySecret): ByteArray {
        val map = CborMap().apply {
            put(UnicodeString("username"), UnicodeString(sec.username))
            put(UnicodeString("secret"), UnicodeString(sec.secret))
            if (sec.totpSecret != null) {
                put(UnicodeString("totp_secret"), UnicodeString(sec.totpSecret))
            }
        }
        val baos = ByteArrayOutputStream()
        CborEncoder(baos).encode(listOf<DataItem>(map))
        return baos.toByteArray()
    }

    private fun decodeEntrySecretCbor(bytes: ByteArray): VaultEntrySecret {
        val items = CborDecoder.decode(bytes)
        require(items.size == 1 && items[0] is CborMap) { "Invalid entry secret CBOR" }
        val map = items[0] as CborMap
        val totpItem = map.get(UnicodeString("totp_secret")) as? UnicodeString
        return VaultEntrySecret(
            username = (map.get(UnicodeString("username")) as UnicodeString).string,
            secret = (map.get(UnicodeString("secret")) as UnicodeString).string,
            totpSecret = totpItem?.string
        )
    }

    companion object {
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
