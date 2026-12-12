package com.localpass.app.vault

import com.localpass.app.crypto.BackupVaultEntry
import com.localpass.app.crypto.BackupVaultSnapshot

/** Pure snapshot conversions between the encrypted entry store and the portable backup model. */
internal object VaultBackupCodec {
    fun export(
        storage: VaultStorage, dek: ByteArray, entries: List<StoredEntry>, nowEpochSec: Long
    ): BackupVaultSnapshot {
        val exported = entries.map { entry ->
            val meta = entry.metadata
            val secret = storage.decryptEntry(dek, entry)
            BackupVaultEntry(meta.entryId, meta.canonicalOrigin, meta.allowSubdomains,
                secret.username, secret.secret, secret.totpSecret, meta.createdAt, meta.updatedAt)
        }
        return BackupVaultSnapshot(version = 1, createdAt = nowEpochSec, entries = exported)
    }

    fun encrypt(storage: VaultStorage, dek: ByteArray, snapshot: BackupVaultSnapshot): Map<String, StoredEntry> {
        require(snapshot.version == 1) { "Unsupported backup snapshot" }
        val imported = linkedMapOf<String, StoredEntry>()
        for (entry in snapshot.entries) {
            storage.validateEntryId(entry.entryId)
            require(entry.entryId !in imported) { "Duplicate vault entry ID" }
            val canonical = storage.requireCanonicalOrigin(entry.origin, allowDevLocalhost = true)
            val meta = VaultEntryMetadata(entry.entryId, canonical, entry.allowSubdomains,
                entry.username, entry.totpSecret != null, entry.createdAt, entry.updatedAt)
            imported[entry.entryId] = storage.encryptEntry(dek, meta,
                VaultEntrySecret(entry.username, entry.secret, entry.totpSecret))
        }
        return imported
    }
}
