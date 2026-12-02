package com.localpass.app.crypto

import co.nstant.`in`.cbor.CborBuilder
import co.nstant.`in`.cbor.CborDecoder
import co.nstant.`in`.cbor.CborEncoder
import co.nstant.`in`.cbor.model.Array as CborArray
import co.nstant.`in`.cbor.model.ByteString
import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.Map as CborMap
import co.nstant.`in`.cbor.model.SimpleValue
import co.nstant.`in`.cbor.model.SimpleValueType
import co.nstant.`in`.cbor.model.UnicodeString
import co.nstant.`in`.cbor.model.UnsignedInteger
import org.bouncycastle.crypto.digests.Blake2sDigest
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

data class BackupVaultEntry(
    val entryId: String,
    val origin: String,
    val allowSubdomains: Boolean,
    val username: String,
    val secret: String,
    val totpSecret: String? = null,
    val createdAt: Long,
    val updatedAt: Long
)

data class BackupVaultSnapshot(
    val version: Int = 1,
    val createdAt: Long,
    val entries: List<BackupVaultEntry>
)

/**
 * Offline encrypted backup (`LPBK\x01\x00`) and 256-bit Recovery Key encoding/decoding
 * matching spec/protocol.md Section 7.
 */
object BackupCrypto {
    val MAGIC: ByteArray = byteArrayOf(0x4C, 0x50, 0x42, 0x4B, 0x01, 0x00) // "LPBK\x01\x00"
    const val ARGON2_M_KIB = 65536
    const val ARGON2_T = 3
    const val ARGON2_P = 1
    const val RECOVERY_KEY_BYTES = 32
    const val RECOVERY_KEY_CHARS = 56
    private const val BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    private val BACKUP_HKDF_INFO = "localpass-backup-v1".toByteArray(Charsets.UTF_8)

    fun generateRecoveryKey(): ByteArray = VaultCrypto.generateRandomBytes(RECOVERY_KEY_BYTES)

    /**
     * Encodes a 32-byte recovery key into 56 uppercase Base32 chars (52 data + 4 checksum)
     * formatted as 14 groups of 4 separated by `-`.
     */
    fun encodeRecoveryKey(rawKey: ByteArray): String {
        require(rawKey.size == RECOVERY_KEY_BYTES) {
            "Recovery key must be $RECOVERY_KEY_BYTES bytes"
        }
        val dataPart = encodeBase32NoPad(rawKey)
        require(dataPart.length == 52)
        val checksumPart = computeChecksumBase32(rawKey)
        val full = dataPart + checksumPart
        require(full.length == RECOVERY_KEY_CHARS)
        return full.chunked(4).joinToString("-")
    }

    /**
     * Parses and validates a formatted or unformatted 56-char Recovery Key.
     * Throws [IllegalArgumentException] on invalid format or checksum mismatch.
     */
    fun decodeRecoveryKey(formatted: String): ByteArray {
        val normalized = formatted
            .filterNot { it == '-' || it.isWhitespace() }
            .uppercase()
        require(normalized.length == RECOVERY_KEY_CHARS) {
            "Recovery key must contain $RECOVERY_KEY_CHARS Base32 characters (got ${normalized.length})"
        }
        for (ch in normalized) {
            require(BASE32_ALPHABET.indexOf(ch) >= 0) {
                "Invalid Base32 character in recovery key: '$ch'"
            }
        }
        val dataPart = normalized.substring(0, 52)
        val checksumPart = normalized.substring(52, 56)
        val rawKey = decodeBase32NoPad(dataPart, RECOVERY_KEY_BYTES)
        val expectedChecksum = computeChecksumBase32(rawKey)
        if (!constantTimeEquals(
                checksumPart.toByteArray(Charsets.US_ASCII),
                expectedChecksum.toByteArray(Charsets.US_ASCII)
            )
        ) {
            rawKey.zeroize()
            throw IllegalArgumentException("Recovery key checksum mismatch")
        }
        return rawKey
    }

    /**
     * Exports a [BackupVaultSnapshot] to `LPBK\x01\x00` binary format.
     */
    fun exportBackup(
        snapshot: BackupVaultSnapshot,
        recoveryKey: ByteArray,
        passphrase: String? = null,
        salt: ByteArray = VaultCrypto.generateRandomBytes(16),
        nonce: ByteArray = VaultCrypto.generateRandomBytes(VaultCrypto.NONCE_SIZE_BYTES)
    ): ByteArray {
        require(recoveryKey.size == RECOVERY_KEY_BYTES) {
            "Recovery key must be $RECOVERY_KEY_BYTES bytes"
        }
        require(salt.size == 16) { "Salt must be 16 bytes" }
        require(nonce.size == VaultCrypto.NONCE_SIZE_BYTES) {
            "Nonce must be ${VaultCrypto.NONCE_SIZE_BYTES} bytes"
        }

        val hasPassphrase = !passphrase.isNullOrEmpty()
        val headerCbor = encodeHeaderCbor(
            salt = salt,
            nonce = nonce,
            hasPassphrase = hasPassphrase
        )
        val headerLenBe = ByteBuffer.allocate(4)
            .order(ByteOrder.BIG_ENDIAN)
            .putInt(headerCbor.size)
            .array()
        val aad = MAGIC + headerLenBe + headerCbor

        val passKey = derivePassKey(passphrase, hasPassphrase, salt)
        val ikm = ByteArray(RECOVERY_KEY_BYTES + 32)
        val backupKek: ByteArray
        try {
            System.arraycopy(recoveryKey, 0, ikm, 0, RECOVERY_KEY_BYTES)
            System.arraycopy(passKey, 0, ikm, RECOVERY_KEY_BYTES, 32)
            backupKek = VaultCrypto.hkdfSha256(
                ikm = ikm,
                salt = salt,
                info = BACKUP_HKDF_INFO,
                outputLength = VaultCrypto.KEY_SIZE_BYTES
            )
        } finally {
            passKey.zeroize()
            ikm.zeroize()
        }

        val snapshotCbor = encodeSnapshotCbor(snapshot)
        return try {
            val ciphertext = VaultCrypto.encryptAesGcm(backupKek, nonce, snapshotCbor, aad)
            aad + ciphertext
        } finally {
            backupKek.zeroize()
            snapshotCbor.zeroize()
        }
    }

    /**
     * Restores a [BackupVaultSnapshot] from `LPBK\x01\x00` binary bytes.
     */
    const val MAX_BACKUP_HEADER_BYTES = 4096

    fun restoreBackup(
        backupBytes: ByteArray,
        recoveryKey: ByteArray,
        passphrase: String? = null
    ): BackupVaultSnapshot {
        require(recoveryKey.size == RECOVERY_KEY_BYTES) {
            "Recovery key must be $RECOVERY_KEY_BYTES bytes"
        }
        require(backupBytes.size > MAGIC.size + 4 + VaultCrypto.TAG_SIZE_BYTES) {
            "Backup file too short"
        }
        val fileMagic = backupBytes.copyOfRange(0, MAGIC.size)
        require(fileMagic.contentEquals(MAGIC)) {
            "Invalid backup magic header"
        }

        val headerLen = ByteBuffer.wrap(backupBytes, MAGIC.size, 4)
            .order(ByteOrder.BIG_ENDIAN)
            .int
        require(headerLen in 1..MAX_BACKUP_HEADER_BYTES &&
            MAGIC.size.toLong() + 4L + headerLen.toLong() + VaultCrypto.TAG_SIZE_BYTES <= backupBytes.size.toLong()) {
            "Invalid backup header length: $headerLen"
        }

        val headerStart = MAGIC.size + 4
        val headerEnd = headerStart + headerLen
        val headerCbor = backupBytes.copyOfRange(headerStart, headerEnd)
        val aad = backupBytes.copyOfRange(0, headerEnd)
        val ciphertext = backupBytes.copyOfRange(headerEnd, backupBytes.size)

        val header = decodeHeaderCbor(headerCbor)
        require(header.version == 1) { "Unsupported backup version: ${header.version}" }
        require(header.kdf == "argon2id") { "Unsupported KDF: ${header.kdf}" }
        require(header.mKib == ARGON2_M_KIB && header.t == ARGON2_T && header.p == ARGON2_P) {
            "Unexpected Argon2id parameters"
        }
        if (header.hasPassphrase && passphrase.isNullOrEmpty()) {
            throw IllegalArgumentException("This backup requires a passphrase")
        }

        require(header.hasPassphrase || passphrase.isNullOrEmpty()) { "Backup does not use a passphrase" }

        val passKey = derivePassKey(passphrase, header.hasPassphrase, header.salt)
        val ikm = ByteArray(RECOVERY_KEY_BYTES + 32)
        val backupKek: ByteArray
        try {
            System.arraycopy(recoveryKey, 0, ikm, 0, RECOVERY_KEY_BYTES)
            System.arraycopy(passKey, 0, ikm, RECOVERY_KEY_BYTES, 32)
            backupKek = VaultCrypto.hkdfSha256(
                ikm = ikm,
                salt = header.salt,
                info = BACKUP_HKDF_INFO,
                outputLength = VaultCrypto.KEY_SIZE_BYTES
            )
        } finally {
            passKey.zeroize()
            ikm.zeroize()
        }

        val plaintext = try {
            VaultCrypto.decryptAesGcm(backupKek, header.nonce, ciphertext, aad)
        } finally {
            backupKek.zeroize()
        }

        return try {
            decodeSnapshotCbor(plaintext)
        } finally {
            plaintext.zeroize()
        }
    }

    private fun derivePassKey(
        passphrase: String?,
        hasPassphrase: Boolean,
        salt: ByteArray
    ): ByteArray {
        if (!hasPassphrase) {
            return ByteArray(32)
        }
        val passBytes = (passphrase ?: "").toByteArray(Charsets.UTF_8)
        val out = ByteArray(32)
        try {
            val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withSalt(salt)
                .withMemoryAsKB(ARGON2_M_KIB)
                .withIterations(ARGON2_T)
                .withParallelism(ARGON2_P)
                .build()
            val gen = Argon2BytesGenerator()
            gen.init(params)
            gen.generateBytes(passBytes, out, 0, out.size)
            return out
        } finally {
            passBytes.zeroize()
        }
    }

    private fun computeChecksumBase32(rawKey: ByteArray): String {
        val digest = blake2s256(rawKey)
        val val20 = ((digest[0].toInt() and 0xFF) shl 12) or
            ((digest[1].toInt() and 0xFF) shl 4) or
            ((digest[2].toInt() and 0xFF) ushr 4)
        return buildString(4) {
            append(BASE32_ALPHABET[(val20 ushr 15) and 31])
            append(BASE32_ALPHABET[(val20 ushr 10) and 31])
            append(BASE32_ALPHABET[(val20 ushr 5) and 31])
            append(BASE32_ALPHABET[val20 and 31])
        }
    }

    internal fun blake2s256(input: ByteArray): ByteArray {
        val digest = Blake2sDigest(256)
        digest.update(input, 0, input.size)
        val out = ByteArray(32)
        digest.doFinal(out, 0)
        return out
    }

    private fun encodeBase32NoPad(bytes: ByteArray): String {
        val out = StringBuilder((bytes.size * 8 + 4) / 5)
        var buffer = 0
        var bitsLeft = 0
        for (b in bytes) {
            buffer = (buffer shl 8) or (b.toInt() and 0xFF)
            bitsLeft += 8
            while (bitsLeft >= 5) {
                val index = (buffer ushr (bitsLeft - 5)) and 31
                out.append(BASE32_ALPHABET[index])
                bitsLeft -= 5
            }
        }
        if (bitsLeft > 0) {
            val index = (buffer shl (5 - bitsLeft)) and 31
            out.append(BASE32_ALPHABET[index])
        }
        return out.toString()
    }

    private fun decodeBase32NoPad(encoded: String, expectedBytes: Int): ByteArray {
        val out = ByteArray(expectedBytes)
        var outIndex = 0
        var buffer = 0
        var bitsLeft = 0
        for (ch in encoded) {
            val value = BASE32_ALPHABET.indexOf(ch)
            require(value >= 0) { "Invalid Base32 char: '$ch'" }
            buffer = (buffer shl 5) or value
            bitsLeft += 5
            if (bitsLeft >= 8) {
                require(outIndex < expectedBytes) { "Base32 payload exceeds $expectedBytes bytes" }
                out[outIndex++] = ((buffer ushr (bitsLeft - 8)) and 0xFF).toByte()
                bitsLeft -= 8
            }
        }
        require(outIndex == expectedBytes) {
            "Decoded Base32 length $outIndex != expected $expectedBytes"
        }
        val remainderMask = (1 shl bitsLeft) - 1
        require((buffer and remainderMask) == 0) {
            "Non-zero Base32 trailing padding bits"
        }
        return out
    }

    private fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean {
        if (a.size != b.size) return false
        var diff = 0
        for (i in a.indices) {
            diff = diff or (a[i].toInt() xor b[i].toInt())
        }
        return diff == 0
    }

    private data class BackupHeader(
        val version: Int,
        val kdf: String,
        val mKib: Int,
        val t: Int,
        val p: Int,
        val salt: ByteArray,
        val nonce: ByteArray,
        val hasPassphrase: Boolean
    )

    private fun encodeHeaderCbor(
        salt: ByteArray,
        nonce: ByteArray,
        hasPassphrase: Boolean
    ): ByteArray {
        val dataItems = CborBuilder()
            .addMap()
            .put("v", 1L)
            .put("kdf", "argon2id")
            .put("m_kib", ARGON2_M_KIB.toLong())
            .put("t", ARGON2_T.toLong())
            .put("p", ARGON2_P.toLong())
            .put("salt", salt)
            .put("nonce", nonce)
            .put("has_passphrase", hasPassphrase)
            .end()
            .build()
        return encodeCbor(dataItems)
    }

    private fun decodeHeaderCbor(bytes: ByteArray): BackupHeader {
        val items = CborDecoder.decode(bytes)
        require(items.size == 1 && items[0] is CborMap) { "Expected CBOR map for backup header" }
        val map = items[0] as CborMap
        return BackupHeader(
            version = map.requireUInt("v").toInt(),
            kdf = map.requireText("kdf"),
            mKib = map.requireUInt("m_kib").toInt(),
            t = map.requireUInt("t").toInt(),
            p = map.requireUInt("p").toInt(),
            salt = map.requireBytes("salt").also {
                require(it.size == 16) { "Header salt must be 16 bytes" }
            },
            nonce = map.requireBytes("nonce").also {
                require(it.size == VaultCrypto.NONCE_SIZE_BYTES) {
                    "Header nonce must be ${VaultCrypto.NONCE_SIZE_BYTES} bytes"
                }
            },
            hasPassphrase = map.requireBool("has_passphrase")
        )
    }

    private fun encodeSnapshotCbor(snapshot: BackupVaultSnapshot): ByteArray {
        val rootMap = CborMap()
        rootMap.put(UnicodeString("v"), UnsignedInteger(snapshot.version.toLong()))
        rootMap.put(UnicodeString("created_at"), UnsignedInteger(snapshot.createdAt))
        val entriesArray = CborArray()
        for (entry in snapshot.entries) {
            val entryMap = CborMap()
            entryMap.put(UnicodeString("entry_id"), UnicodeString(entry.entryId))
            entryMap.put(UnicodeString("origin"), UnicodeString(entry.origin))
            entryMap.put(
                UnicodeString("allow_subdomains"),
                if (entry.allowSubdomains) SimpleValue.TRUE else SimpleValue.FALSE
            )
            entryMap.put(UnicodeString("username"), UnicodeString(entry.username))
            entryMap.put(UnicodeString("secret"), UnicodeString(entry.secret))
            if (entry.totpSecret != null) {
                entryMap.put(UnicodeString("totp_secret"), UnicodeString(entry.totpSecret))
            }
            entryMap.put(UnicodeString("created_at"), UnsignedInteger(entry.createdAt))
            entryMap.put(UnicodeString("updated_at"), UnsignedInteger(entry.updatedAt))
            entriesArray.add(entryMap)
        }
        rootMap.put(UnicodeString("entries"), entriesArray)
        return encodeCbor(listOf(rootMap))
    }

    private fun decodeSnapshotCbor(bytes: ByteArray): BackupVaultSnapshot {
        val items = CborDecoder.decode(bytes)
        require(items.size == 1 && items[0] is CborMap) { "Expected CBOR map for vault snapshot" }
        val map = items[0] as CborMap
        val version = map.requireUInt("v").toInt()
        require(version == 1) { "Unsupported snapshot version: $version" }
        val createdAt = map.requireUInt("created_at")
        val entriesItem = map.get(UnicodeString("entries")) as? CborArray
            ?: throw IllegalArgumentException("Missing 'entries' array in snapshot")

        val entries = entriesItem.dataItems.map { item ->
            val em = item as? CborMap
                ?: throw IllegalArgumentException("Entry item is not a CBOR map")
            BackupVaultEntry(
                entryId = em.requireText("entry_id"),
                origin = em.requireText("origin"),
                allowSubdomains = em.optionalBool("allow_subdomains") ?: false,
                username = em.requireText("username"),
                secret = em.requireText("secret"),
                totpSecret = em.optionalText("totp_secret"),
                createdAt = em.requireUInt("created_at"),
                updatedAt = em.requireUInt("updated_at")
            )
        }
        return BackupVaultSnapshot(
            version = version,
            createdAt = createdAt,
            entries = entries
        )
    }

    private fun encodeCbor(items: List<DataItem>): ByteArray {
        val baos = ByteArrayOutputStream()
        CborEncoder(baos).nonCanonical().encode(items)
        return baos.toByteArray()
    }

    private fun CborMap.requireText(key: String): String =
        (get(UnicodeString(key)) as? UnicodeString)?.string
            ?: throw IllegalArgumentException("Missing or non-text CBOR key '$key'")

    private fun CborMap.optionalText(key: String): String? {
        val v = get(UnicodeString(key)) ?: return null
        if (v is SimpleValue && v.simpleValueType == SimpleValueType.NULL) return null
        return (v as? UnicodeString)?.string
            ?: throw IllegalArgumentException("Expected text CBOR key '$key'")
    }

    private fun CborMap.requireBytes(key: String): ByteArray =
        (get(UnicodeString(key)) as? ByteString)?.bytes
            ?: throw IllegalArgumentException("Missing or non-bytes CBOR key '$key'")

    private fun CborMap.requireUInt(key: String): Long =
        (get(UnicodeString(key)) as? UnsignedInteger)?.value?.toLong()
            ?: throw IllegalArgumentException("Missing or non-uint CBOR key '$key'")

    private fun CborMap.requireBool(key: String): Boolean =
        optionalBool(key) ?: throw IllegalArgumentException("Missing or non-bool CBOR key '$key'")

    private fun CborMap.optionalBool(key: String): Boolean? {
        val v = get(UnicodeString(key)) as? SimpleValue ?: return null
        return when (v.simpleValueType) {
            SimpleValueType.TRUE -> true
            SimpleValueType.FALSE -> false
            else -> null
        }
    }
}
