package com.localpass.app.ui

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.localpass.app.VaultUnlockSession
import com.localpass.app.conformance.RuntimeTransition
import com.localpass.app.conformance.RuntimeTransitionBus
import kotlinx.coroutines.launch

internal class BackupDraft(private val session: VaultUnlockSession?) {
    var generatedRecoveryKeyDisplay by mutableStateOf<String?>(null)
    var exportPassphrase by mutableStateOf("")
    var importRecoveryKeyInput by mutableStateOf("")
    var importPassphrase by mutableStateOf("")
    var mergeEntries by mutableStateOf(false)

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
