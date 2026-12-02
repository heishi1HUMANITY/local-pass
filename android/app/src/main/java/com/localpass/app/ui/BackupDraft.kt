package com.localpass.app.ui

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.localpass.app.VaultUnlockSession

internal class BackupDraft(private val session: VaultUnlockSession?) {
    var generatedRecoveryKeyDisplay by mutableStateOf<String?>(null)
    var exportPassphrase by mutableStateOf("")
    var importRecoveryKeyInput by mutableStateOf("")
    var importPassphrase by mutableStateOf("")
    var mergeEntries by mutableStateOf(false)

    fun belongsTo(currentSession: VaultUnlockSession?): Boolean =
        session != null && session === currentSession

    fun clearIfSessionEnded(currentSession: VaultUnlockSession?) {
        if (!belongsTo(currentSession)) clear()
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

internal class PendingBackupPicker(val kind: BackupPicker, private val session: VaultUnlockSession) {
    fun canComplete(draft: BackupDraft, currentSession: VaultUnlockSession?): Boolean =
        session === currentSession && draft.belongsTo(currentSession)
}
