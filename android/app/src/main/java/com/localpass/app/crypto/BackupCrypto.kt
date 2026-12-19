package com.localpass.app.crypto

import uniffi.localpass_core_ffi.FfiBackupVaultEntry
import uniffi.localpass_core_ffi.FfiBackupVaultSnapshot
import uniffi.localpass_core_ffi.MobileFfiException
import uniffi.localpass_core_ffi.decodeRecoveryKey as ffiDecodeRecoveryKey
import uniffi.localpass_core_ffi.encodeRecoveryKey as ffiEncodeRecoveryKey
import uniffi.localpass_core_ffi.exportLpbkBackup as ffiExportLpbkBackup
import uniffi.localpass_core_ffi.generateRecoveryKey as ffiGenerateRecoveryKey
import uniffi.localpass_core_ffi.restoreLpbkBackup as ffiRestoreLpbkBackup
import javax.crypto.AEADBadTagException

data class BackupVaultEntry(
    val entryId: String,
    val origin: String,
    val allowSubdomains: Boolean,
    val username: String,
    val secret: String,
    val totpSecret: String? = null,
    val createdAt: Long,
    val updatedAt: Long
) {
    override fun toString(): String =
        "BackupVaultEntry(entryId=$entryId, origin=$origin, allowSubdomains=$allowSubdomains, " +
            "username=$username, secret=[REDACTED], totpSecret=${if (totpSecret != null) "[REDACTED]" else "null"}, " +
            "createdAt=$createdAt, updatedAt=$updatedAt)"
}

data class BackupVaultSnapshot(
    val version: Int = 1,
    val createdAt: Long,
    val entries: List<BackupVaultEntry>
)

/**
 * Offline encrypted backup (`LPBK\x01\x00`) and 256-bit Recovery Key encoding/decoding
 * backed by Rust `localpass-vault` via UniFFI (`localpass-core-ffi`).
 */
object BackupCrypto {
    const val RECOVERY_KEY_BYTES = 32
    const val RECOVERY_KEY_CHARS = 56
    val MAGIC: ByteArray = byteArrayOf(0x4C, 0x50, 0x42, 0x4B, 0x01, 0x00)

    private inline fun <T> mapBackupErrors(block: () -> T): T = try {
        block()
    } catch (error: MobileFfiException.Crypto) {
        throw AEADBadTagException(error.reason)
    } catch (error: MobileFfiException) {
        throw IllegalArgumentException(error.message ?: "Backup error", error)
    }

    fun generateRecoveryKey(): ByteArray = ffiGenerateRecoveryKey()

    fun encodeRecoveryKey(rawKey: ByteArray): String = mapBackupErrors {
        ffiEncodeRecoveryKey(rawKey)
    }

    fun decodeRecoveryKey(formatted: String): ByteArray = mapBackupErrors {
        ffiDecodeRecoveryKey(formatted)
    }

    fun exportBackup(
        snapshot: BackupVaultSnapshot,
        recoveryKey: ByteArray,
        passphrase: String? = null,
        salt: ByteArray? = null,
        nonce: ByteArray? = null
    ): ByteArray = mapBackupErrors {
        require(snapshot.version >= 0 && snapshot.createdAt >= 0L) { "Invalid snapshot metadata" }
        val ffiEntries = snapshot.entries.map { entry ->
            require(entry.createdAt >= 0L && entry.updatedAt >= 0L) { "Invalid entry timestamp" }
            FfiBackupVaultEntry(
                entryId = entry.entryId,
                origin = entry.origin,
                allowSubdomains = entry.allowSubdomains,
                username = entry.username,
                secret = entry.secret,
                totpSecret = entry.totpSecret,
                createdAt = entry.createdAt.toULong(),
                updatedAt = entry.updatedAt.toULong()
            )
        }
        ffiExportLpbkBackup(
            snapshot = FfiBackupVaultSnapshot(
                version = snapshot.version.toUInt(),
                createdAt = snapshot.createdAt.toULong(),
                entries = ffiEntries
            ),
            recoveryKey = recoveryKey,
            passphrase = passphrase,
            salt = salt,
            nonce = nonce
        )
    }

    fun restoreBackup(
        backupBytes: ByteArray,
        recoveryKey: ByteArray,
        passphrase: String? = null
    ): BackupVaultSnapshot = mapBackupErrors {
        val restored = ffiRestoreLpbkBackup(backupBytes, recoveryKey, passphrase)
        require(restored.version <= Int.MAX_VALUE.toUInt()) { "Unsupported backup snapshot version" }
        require(restored.createdAt <= Long.MAX_VALUE.toULong()) { "Backup snapshot timestamp exceeds Long.MAX_VALUE" }
        val entries = restored.entries.map { entry ->
            require(entry.createdAt <= Long.MAX_VALUE.toULong() && entry.updatedAt <= Long.MAX_VALUE.toULong()) {
                "Backup entry timestamp exceeds Long.MAX_VALUE"
            }
            BackupVaultEntry(
                entryId = entry.entryId,
                origin = entry.origin,
                allowSubdomains = entry.allowSubdomains,
                username = entry.username,
                secret = entry.secret,
                totpSecret = entry.totpSecret,
                createdAt = entry.createdAt.toLong(),
                updatedAt = entry.updatedAt.toLong()
            )
        }
        BackupVaultSnapshot(
            version = restored.version.toInt(),
            createdAt = restored.createdAt.toLong(),
            entries = entries
        )
    }
}
