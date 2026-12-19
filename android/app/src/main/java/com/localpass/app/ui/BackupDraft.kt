package com.localpass.app.ui

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.localpass.app.VaultUnlockSession
import com.localpass.app.conformance.RuntimeTransition
import com.localpass.app.conformance.RuntimeTransitionBus
import com.localpass.app.crypto.BackupVaultSnapshot
import com.localpass.app.vault.BackupMergeConflictKind
import com.localpass.app.vault.BackupMergePlan
import com.localpass.app.vault.BackupMergeResolution
import kotlinx.coroutines.launch

internal class PendingBackupMerge(
    val snapshot: BackupVaultSnapshot,
    val plan: BackupMergePlan,
    val expectedGeneration: Long,
    val expectedUnlockEpoch: Long
) {
    override fun toString(): String =
        "PendingBackupMerge(add=${plan.addCount}, unchanged=${plan.unchangedCount}, " +
            "conflicts=${plan.conflicts.size}, expectedGeneration=$expectedGeneration, expectedUnlockEpoch=$expectedUnlockEpoch)"
}

internal class BackupDraft(private val session: VaultUnlockSession?) {
    var generatedRecoveryKeyDisplay by mutableStateOf<String?>(null)
    var exportPassphrase by mutableStateOf("")
    var importRecoveryKeyInput by mutableStateOf("")
    var importPassphrase by mutableStateOf("")
    var mergeEntries by mutableStateOf(false)
    var pendingMerge by mutableStateOf<PendingBackupMerge?>(null)
        private set
    var pendingMergeDecisions by mutableStateOf<Map<String, BackupMergeResolution>>(emptyMap())

    fun stagePendingMerge(currentSession: VaultUnlockSession?, pending: PendingBackupMerge): Boolean {
        if (!belongsTo(currentSession)) {
            clearPendingMerge()
            return false
        }
        pendingMerge = pending
        pendingMergeDecisions = pending.plan.conflicts.associate { it.conflictId to BackupMergeResolution.KEEP_LOCAL }
        return true
    }

    fun setMergeResolution(conflictId: String, resolution: BackupMergeResolution) {
        val current = pendingMerge ?: return
        val conflict = current.plan.conflicts.firstOrNull { it.conflictId == conflictId } ?: return
        val next = pendingMergeDecisions.toMutableMap()
        if (resolution == BackupMergeResolution.KEEP_BOTH &&
            conflict.kind != BackupMergeConflictKind.SAME_ORIGIN_USERNAME
        ) {
            return
        }
        if (resolution == BackupMergeResolution.REPLACE_LOCAL) {
            // Enforce mutual exclusion when multiple conflicts target the same localEntryId.
            for (other in current.plan.conflicts) {
                if (other.conflictId != conflictId &&
                    other.localEntryId == conflict.localEntryId &&
                    next[other.conflictId] == BackupMergeResolution.REPLACE_LOCAL
                ) {
                    next[other.conflictId] = BackupMergeResolution.KEEP_LOCAL
                }
            }
        }
        next[conflictId] = resolution
        pendingMergeDecisions = next
    }

    fun setAllMergeResolutions(resolution: BackupMergeResolution) {
        val current = pendingMerge ?: return
        if (resolution == BackupMergeResolution.REPLACE_LOCAL) {
            val uniqueTargets = current.plan.conflicts.map { it.localEntryId }.toSet()
            if (uniqueTargets.size != current.plan.conflicts.size) return
        }
        if (resolution == BackupMergeResolution.KEEP_BOTH) return
        pendingMergeDecisions = current.plan.conflicts.associate { it.conflictId to resolution }
    }

    fun clearPendingMerge() {
        pendingMerge = null
        pendingMergeDecisions = emptyMap()
    }

    fun belongsTo(currentSession: VaultUnlockSession?): Boolean =
        session != null && session === currentSession

    fun clearIfSessionEnded(currentSession: VaultUnlockSession?) {
        if (!belongsTo(currentSession)) {
            RuntimeTransitionBus.emit { RuntimeTransition.BackupSessionLocked }
            clear()
        }
    }

    fun clear() {
        generatedRecoveryKeyDisplay = null
        exportPassphrase = ""
        importRecoveryKeyInput = ""
        importPassphrase = ""
        mergeEntries = false
        clearPendingMerge()
    }
}

internal enum class BackupPicker { Export, Import }

internal class PendingBackupPicker(
    val kind: BackupPicker,
    private val session: VaultUnlockSession,
    val expectedGeneration: Long = 0L
) {
    init {
        RuntimeTransitionBus.emit { RuntimeTransition.BackupPickerLaunched(kind.name.lowercase()) }
    }

    fun canComplete(draft: BackupDraft, currentSession: VaultUnlockSession?): Boolean {
        val allowed = session === currentSession && draft.belongsTo(currentSession)
        RuntimeTransitionBus.emit { RuntimeTransition.BackupPickerEvaluated(kind.name.lowercase(), allowed) }
        return allowed
    }
}

internal const val RECOVERY_KEY_CLIP_LABEL = "LocalPass Recovery Key"

internal interface RecoveryKeyClipboard {
    fun setSensitivePlainText(label: String, text: String): Long?
    fun currentClipDescription(): Pair<String?, Long?>?
    fun clearPrimaryClip()
    fun hasWindowFocus(): Boolean
}

internal class AndroidRecoveryKeyClipboard(
    private val clipboard: android.content.ClipboardManager?,
    private val focused: () -> Boolean
) : RecoveryKeyClipboard {
    override fun setSensitivePlainText(label: String, text: String): Long? {
        val clip = android.content.ClipData.newPlainText(label, text)
        val key = if (android.os.Build.VERSION.SDK_INT >= 33) android.content.ClipDescription.EXTRA_IS_SENSITIVE
            else "android.content.extra.IS_SENSITIVE"
        clip.description.extras = android.os.PersistableBundle().apply { putBoolean(key, true) }
        return runCatching { clipboard?.setPrimaryClip(clip); clipboard?.primaryClipDescription?.timestamp }.getOrNull()
    }
    override fun currentClipDescription(): Pair<String?, Long?>? = runCatching {
        clipboard?.primaryClipDescription?.let { it.label?.toString() to it.timestamp }
    }.getOrNull()
    override fun clearPrimaryClip() { runCatching { clipboard?.clearPrimaryClip() } }
    override fun hasWindowFocus(): Boolean = focused()
}

internal class RecoveryKeyClipboardController(
    private val clipboard: RecoveryKeyClipboard,
    private val scope: kotlinx.coroutines.CoroutineScope,
    private val autoClearDelayMs: Long = 60_000L
) {
    private var autoClearJob: kotlinx.coroutines.Job? = null
    private var copiedTimestamp: Long? = null
    private var hasActiveClip = false
    private var pendingClearOnFocus = false

    fun copy(recoveryKey: String) {
        autoClearJob?.cancel()
        copiedTimestamp = clipboard.setSensitivePlainText(RECOVERY_KEY_CLIP_LABEL, recoveryKey)
        hasActiveClip = true
        pendingClearOnFocus = false
        autoClearJob = scope.launch {
            kotlinx.coroutines.delay(autoClearDelayMs)
            clearNow()
        }
    }

    private fun matchesCopiedClip(desc: Pair<String?, Long?>): Boolean =
        if (copiedTimestamp != null) desc.second == copiedTimestamp && (desc.first == null || desc.first == RECOVERY_KEY_CLIP_LABEL)
        else desc.first == RECOVERY_KEY_CLIP_LABEL

    fun clearNow() {
        autoClearJob?.cancel()
        autoClearJob = null
        if (!hasActiveClip) return
        val focused = clipboard.hasWindowFocus()
        val desc = runCatching { clipboard.currentClipDescription() }.getOrNull()
        if (!focused) {
            if (desc != null && !matchesCopiedClip(desc)) {
                hasActiveClip = false
                copiedTimestamp = null
                pendingClearOnFocus = false
                return
            }
            if (desc != null) runCatching { clipboard.clearPrimaryClip() }
            pendingClearOnFocus = true
            return
        }
        pendingClearOnFocus = false
        if (desc == null || matchesCopiedClip(desc)) runCatching { clipboard.clearPrimaryClip() }
        hasActiveClip = false
        copiedTimestamp = null
    }

    fun onWindowFocusGained() {
        if (pendingClearOnFocus) clearNow()
    }
}
