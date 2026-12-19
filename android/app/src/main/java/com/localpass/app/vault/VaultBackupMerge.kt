package com.localpass.app.vault

import com.localpass.app.crypto.BackupVaultEntry
import com.localpass.app.crypto.BackupVaultSnapshot

enum class BackupMergeConflictKind {
    ORIGIN_DIVERGENCE,
    SAME_ID,
    SAME_ORIGIN_USERNAME
}

enum class BackupMergeResolution {
    KEEP_LOCAL,
    REPLACE_LOCAL,
    KEEP_BOTH
}

data class BackupMergeDecision(
    val resolution: BackupMergeResolution,
    val confirmed: Boolean = false,
    val originRebindConfirmed: Boolean = false
) {
    companion object {
        fun keepLocal(): BackupMergeDecision = BackupMergeDecision(BackupMergeResolution.KEEP_LOCAL)
        fun replaceLocal(confirmed: Boolean, originRebindConfirmed: Boolean = false): BackupMergeDecision =
            BackupMergeDecision(BackupMergeResolution.REPLACE_LOCAL, confirmed, originRebindConfirmed)
        fun keepBoth(): BackupMergeDecision = BackupMergeDecision(BackupMergeResolution.KEEP_BOTH)
    }
}

data class BackupMergeConflict(
    val conflictId: String,
    val kind: BackupMergeConflictKind,
    val localEntryId: String,
    val backupEntryId: String,
    val localOrigin: String,
    val backupOrigin: String,
    val localUsername: String,
    val backupUsername: String,
    val localUpdatedAt: Long,
    val backupUpdatedAt: Long,
    val localHasHistory: Boolean,
    val localHasNativeAppBinding: Boolean,
    val usernameChanged: Boolean
)

data class BackupMergePlan(
    val addCount: Int,
    val unchangedCount: Int,
    val conflicts: List<BackupMergeConflict>
)

internal data class BackupMergeCommitResult(
    val entries: List<StoredEntry>,
    val added: Int,
    val replaced: Int,
    val keptLocal: Int,
    val keptBoth: Int,
    val unchanged: Int
) {
    val changedCount: Int get() = added + replaced + keptBoth
}

/**
 * Deterministic LPBK merge conflict classifier and applier matching `spec/protocol.md` §7.3
 * and Rust `crates/vault/src/vault.rs`.
 */
internal object VaultBackupMerge {
    private data class ValidatedBackupEntry(
        val entryId: String,
        val canonicalOrigin: String,
        val allowSubdomains: Boolean,
        val username: String,
        val secret: String,
        val totpSecret: String?,
        val createdAt: Long,
        val updatedAt: Long
    ) {
        fun toMetadata(): VaultEntryMetadata = VaultEntryMetadata(
            entryId = entryId,
            canonicalOrigin = canonicalOrigin,
            allowSubdomains = allowSubdomains,
            username = username,
            hasTotp = totpSecret != null,
            createdAt = createdAt,
            updatedAt = updatedAt
        )

        fun toSecret(): VaultEntrySecret = VaultEntrySecret(username, secret, totpSecret)
    }

    private sealed class ClassifiedOutcome {
        data object AddNew : ClassifiedOutcome()
        data object Unchanged : ClassifiedOutcome()
        data class Conflict(val conflict: BackupMergeConflict) : ClassifiedOutcome()
    }

    private data class ClassifiedEntry(
        val backup: ValidatedBackupEntry,
        val outcome: ClassifiedOutcome
    )

    private data class Classification(
        val plan: BackupMergePlan,
        val items: List<ClassifiedEntry>
    )

    fun compareUtf8(a: String, b: String): Int {
        val ab = a.toByteArray(Charsets.UTF_8)
        val bb = b.toByteArray(Charsets.UTF_8)
        val minLen = minOf(ab.size, bb.size)
        for (i in 0 until minLen) {
            val av = ab[i].toInt() and 0xFF
            val bv = bb[i].toInt() and 0xFF
            if (av != bv) return av.compareTo(bv)
        }
        return ab.size.compareTo(bb.size)
    }

    private fun validateSnapshot(storage: VaultStorage, snapshot: BackupVaultSnapshot): List<ValidatedBackupEntry> {
        require(snapshot.version == 1) { "Unsupported backup snapshot" }
        require(snapshot.createdAt >= 0L) { "Invalid backup snapshot timestamp" }
        val seenIds = hashSetOf<String>()
        return snapshot.entries.map { entry -> validateEntry(storage, entry, seenIds) }
    }

    private fun validateEntry(
        storage: VaultStorage,
        entry: BackupVaultEntry,
        seenIds: MutableSet<String>
    ): ValidatedBackupEntry {
        storage.validateEntryId(entry.entryId)
        require(seenIds.add(entry.entryId)) { "Duplicate vault entry ID" }
        require(entry.createdAt >= 0L && entry.updatedAt >= 0L) { "Invalid entry timestamp" }
        require(entry.username.isNotBlank() && !storage.hasForbiddenUsernameCodePoint(entry.username)) {
            "Invalid or unsafe backup username"
        }
        require(entry.secret.isNotEmpty()) { "Backup entry secret must not be empty" }
        if (entry.totpSecret != null) {
            require(VaultRepository.isValidTotpSecret(entry.totpSecret)) { "Invalid TOTP secret in backup" }
        }
        val canonicalOrigin = storage.requireCanonicalOrigin(entry.origin, allowDevLocalhost = true)
        return ValidatedBackupEntry(
            entryId = entry.entryId,
            canonicalOrigin = canonicalOrigin,
            allowSubdomains = entry.allowSubdomains,
            username = entry.username,
            secret = entry.secret,
            totpSecret = entry.totpSecret,
            createdAt = entry.createdAt,
            updatedAt = entry.updatedAt
        )
    }

    private fun classify(
        storage: VaultStorage,
        dek: ByteArray,
        localEntries: List<StoredEntry>,
        backupEntries: List<ValidatedBackupEntry>
    ): Classification {
        val localById = localEntries.associateBy { it.metadata.entryId }
        val decryptedCache = hashMapOf<String, StoredSecret>()
        fun decryptCached(entry: StoredEntry): StoredSecret =
            decryptedCache.getOrPut(entry.metadata.entryId) { storage.decryptStoredSecret(dek, entry) }

        var addCount = 0
        var unchangedCount = 0
        val conflicts = mutableListOf<BackupMergeConflict>()
        val items = ArrayList<ClassifiedEntry>(backupEntries.size)

        for (backup in backupEntries) {
            val idMatch = localById[backup.entryId]
            if (idMatch != null) {
                val lm = idMatch.metadata
                val ls = decryptCached(idMatch)
                if (lm.canonicalOrigin != backup.canonicalOrigin) {
                    val conflict = BackupMergeConflict(
                        conflictId = backup.entryId,
                        kind = BackupMergeConflictKind.ORIGIN_DIVERGENCE,
                        localEntryId = lm.entryId,
                        backupEntryId = backup.entryId,
                        localOrigin = lm.canonicalOrigin,
                        backupOrigin = backup.canonicalOrigin,
                        localUsername = lm.username,
                        backupUsername = backup.username,
                        localUpdatedAt = lm.updatedAt,
                        backupUpdatedAt = backup.updatedAt,
                        localHasHistory = ls.history.pinned != null || ls.history.recent.isNotEmpty(),
                        localHasNativeAppBinding = lm.nativeAppBinding != null,
                        usernameChanged = lm.username != backup.username
                    )
                    conflicts += conflict
                    items += ClassifiedEntry(backup, ClassifiedOutcome.Conflict(conflict))
                } else if (
                    lm.allowSubdomains == backup.allowSubdomains &&
                    ls.credential.username == backup.username &&
                    ls.credential.secret == backup.secret &&
                    ls.credential.totpSecret == backup.totpSecret
                ) {
                    unchangedCount++
                    items += ClassifiedEntry(backup, ClassifiedOutcome.Unchanged)
                } else {
                    val conflict = BackupMergeConflict(
                        conflictId = backup.entryId,
                        kind = BackupMergeConflictKind.SAME_ID,
                        localEntryId = lm.entryId,
                        backupEntryId = backup.entryId,
                        localOrigin = lm.canonicalOrigin,
                        backupOrigin = backup.canonicalOrigin,
                        localUsername = lm.username,
                        backupUsername = backup.username,
                        localUpdatedAt = lm.updatedAt,
                        backupUpdatedAt = backup.updatedAt,
                        localHasHistory = ls.history.pinned != null || ls.history.recent.isNotEmpty(),
                        localHasNativeAppBinding = lm.nativeAppBinding != null,
                        usernameChanged = lm.username != backup.username
                    )
                    conflicts += conflict
                    items += ClassifiedEntry(backup, ClassifiedOutcome.Conflict(conflict))
                }
                continue
            }

            val originUserMatches = localEntries.filter {
                it.metadata.canonicalOrigin == backup.canonicalOrigin && it.metadata.username == backup.username
            }
            if (originUserMatches.isEmpty()) {
                addCount++
                items += ClassifiedEntry(backup, ClassifiedOutcome.AddNew)
                continue
            }

            val exactMatch = originUserMatches.any { local ->
                val ls = decryptCached(local)
                local.metadata.allowSubdomains == backup.allowSubdomains &&
                    ls.credential.secret == backup.secret &&
                    ls.credential.totpSecret == backup.totpSecret
            }
            if (exactMatch) {
                unchangedCount++
                items += ClassifiedEntry(backup, ClassifiedOutcome.Unchanged)
                continue
            }

            val best = originUserMatches.minWith { a, b ->
                val tsCmp = b.metadata.updatedAt.compareTo(a.metadata.updatedAt)
                if (tsCmp != 0) tsCmp else compareUtf8(a.metadata.entryId, b.metadata.entryId)
            }
            val bs = decryptCached(best)
            val conflict = BackupMergeConflict(
                conflictId = backup.entryId,
                kind = BackupMergeConflictKind.SAME_ORIGIN_USERNAME,
                localEntryId = best.metadata.entryId,
                backupEntryId = backup.entryId,
                localOrigin = best.metadata.canonicalOrigin,
                backupOrigin = backup.canonicalOrigin,
                localUsername = best.metadata.username,
                backupUsername = backup.username,
                localUpdatedAt = best.metadata.updatedAt,
                backupUpdatedAt = backup.updatedAt,
                localHasHistory = bs.history.pinned != null || bs.history.recent.isNotEmpty(),
                localHasNativeAppBinding = best.metadata.nativeAppBinding != null,
                usernameChanged = false
            )
            conflicts += conflict
            items += ClassifiedEntry(backup, ClassifiedOutcome.Conflict(conflict))
        }

        conflicts.sortWith { a, b ->
            val idCmp = compareUtf8(a.backupEntryId, b.backupEntryId)
            if (idCmp != 0) idCmp
            else {
                val originCmp = compareUtf8(a.backupOrigin, b.backupOrigin)
                if (originCmp != 0) originCmp else compareUtf8(a.backupUsername, b.backupUsername)
            }
        }

        return Classification(BackupMergePlan(addCount, unchangedCount, conflicts), items)
    }

    fun plan(
        storage: VaultStorage,
        dek: ByteArray,
        localEntries: List<StoredEntry>,
        snapshot: BackupVaultSnapshot
    ): BackupMergePlan {
        val validated = validateSnapshot(storage, snapshot)
        return classify(storage, dek, localEntries, validated).plan
    }

    fun apply(
        storage: VaultStorage,
        dek: ByteArray,
        localEntries: List<StoredEntry>,
        snapshot: BackupVaultSnapshot,
        resolutions: Map<String, BackupMergeDecision>,
        nowEpochSec: Long
    ): BackupMergeCommitResult {
        require(nowEpochSec >= 0L) { "nowEpochSec must be non-negative" }
        val validated = validateSnapshot(storage, snapshot)
        val classification = classify(storage, dek, localEntries, validated)
        val conflictMap = classification.plan.conflicts.associateBy { it.conflictId }

        val replaceTargets = hashSetOf<String>()
        for ((conflictId, decision) in resolutions) {
            val conflict = conflictMap[conflictId]
                ?: throw IllegalArgumentException("Unknown merge conflict ID: $conflictId")
            when (decision.resolution) {
                BackupMergeResolution.KEEP_LOCAL -> Unit
                BackupMergeResolution.KEEP_BOTH -> {
                    require(conflict.kind == BackupMergeConflictKind.SAME_ORIGIN_USERNAME) {
                        "KEEP_BOTH is not allowed for conflict kind ${conflict.kind}"
                    }
                }
                BackupMergeResolution.REPLACE_LOCAL -> {
                    require(decision.confirmed) {
                        "REPLACE_LOCAL requires explicit confirmation for $conflictId"
                    }
                    if (conflict.kind == BackupMergeConflictKind.ORIGIN_DIVERGENCE) {
                        require(decision.originRebindConfirmed) {
                            "ORIGIN_DIVERGENCE REPLACE_LOCAL requires originRebindConfirmed for $conflictId"
                        }
                    }
                    require(replaceTargets.add(conflict.localEntryId)) {
                        "Multiple REPLACE_LOCAL decisions target local entry ${conflict.localEntryId}"
                    }
                }
            }
        }

        val nextEntries = localEntries.toMutableList()
        var added = 0
        var replaced = 0
        var keptLocal = 0
        var keptBoth = 0
        var unchanged = 0

        for (item in classification.items) {
            when (val outcome = item.outcome) {
                ClassifiedOutcome.AddNew -> {
                    nextEntries += storage.encryptEntry(dek, item.backup.toMetadata(), item.backup.toSecret(), PasswordHistory())
                    added++
                }
                ClassifiedOutcome.Unchanged -> unchanged++
                is ClassifiedOutcome.Conflict -> {
                    val conflict = outcome.conflict
                    val decision = resolutions[conflict.conflictId] ?: BackupMergeDecision.keepLocal()
                    when (decision.resolution) {
                        BackupMergeResolution.KEEP_LOCAL -> keptLocal++
                        BackupMergeResolution.KEEP_BOTH -> {
                            nextEntries += storage.encryptEntry(dek, item.backup.toMetadata(), item.backup.toSecret(), PasswordHistory())
                            keptBoth++
                        }
                        BackupMergeResolution.REPLACE_LOCAL -> {
                            val targetIdx = nextEntries.indexOfFirst { it.metadata.entryId == conflict.localEntryId }
                            check(targetIdx >= 0) { "Target local entry disappeared during merge" }
                            val local = nextEntries[targetIdx]
                            val localStored = storage.decryptStoredSecret(dek, local)
                            val clearBinding = conflict.kind == BackupMergeConflictKind.ORIGIN_DIVERGENCE
                            val clearHistory = clearBinding || local.metadata.username != item.backup.username
                            val nextHistory = when {
                                clearHistory -> PasswordHistory()
                                localStored.credential.secret == item.backup.secret -> localStored.history
                                else -> localStored.history.displaceStrict(
                                    localStored.credential.secret,
                                    item.backup.secret,
                                    nowEpochSec
                                ) ?: localStored.history
                            }
                            val nextOrigin = if (clearBinding) item.backup.canonicalOrigin else local.metadata.canonicalOrigin
                            val nextCreatedAt = if (clearBinding) item.backup.createdAt else local.metadata.createdAt
                            val nextBinding = if (clearBinding) null else local.metadata.nativeAppBinding
                            val nextMeta = VaultEntryMetadata(
                                entryId = local.metadata.entryId,
                                canonicalOrigin = nextOrigin,
                                allowSubdomains = item.backup.allowSubdomains,
                                username = item.backup.username,
                                hasTotp = item.backup.totpSecret != null,
                                createdAt = nextCreatedAt,
                                updatedAt = item.backup.updatedAt,
                                nativeAppBinding = nextBinding
                            )
                            nextEntries[targetIdx] = storage.encryptEntry(dek, nextMeta, item.backup.toSecret(), nextHistory)
                            replaced++
                        }
                    }
                }
            }
        }

        return BackupMergeCommitResult(nextEntries, added, replaced, keptLocal, keptBoth, unchanged)
    }
}
