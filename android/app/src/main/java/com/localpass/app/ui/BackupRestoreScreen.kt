package com.localpass.app.ui

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.KeyboardArrowRight
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Upload
import androidx.compose.material.icons.outlined.Inventory2
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.localpass.app.VaultSessionState
import com.localpass.app.VaultUnlockSession
import com.localpass.app.crypto.BackupCrypto
import com.localpass.app.crypto.zeroize
import kotlinx.coroutines.flow.StateFlow

internal enum class BackupSubpage { HUB, EXPORT, RESTORE }

/**
 * Offline Encrypted Backup (`LPBK\x01\x00`) & Recovery Key management screen
 * using Android Storage Access Framework (SAF) for user-controlled export/import.
 */
@Composable
internal fun BackupRestoreScreen(
    vault: StateFlow<VaultSessionState>,
    statusMessage: String?,
    onExportBackupBytes: (recoveryKey: ByteArray, passphrase: String?) -> ByteArray,
    currentGeneration: () -> Long,
    onImportBackupBytes: (backupBytes: ByteArray, recoveryKey: ByteArray, passphrase: String?, merge: Boolean, generation: Long) -> Int,
    onStatusMessage: (String) -> Unit,
    onFilePickerActive: (Boolean) -> Unit,
    onGoToVault: () -> Unit = {},
    initialSubpage: BackupSubpage = BackupSubpage.HUB,
    modifier: Modifier = Modifier
) {
    val strings = LocalAppStrings.current
    val colors = MaterialTheme.colorScheme
    val context = LocalContext.current
    val clipboard = context.getSystemService(ClipboardManager::class.java)

    val vaultState by vault.collectAsState()
    val session = vaultState.unlockSession
    val draft = remember(session) { BackupDraft(session) }
    val draftGeneration = remember(session) { currentGeneration() }
    var pendingPicker by remember { mutableStateOf<PendingBackupPicker?>(null) }
    var subpage by remember(session) { mutableStateOf(initialSubpage) }

    LaunchedEffect(vault, draft) {
        vault.collect { state ->
            draft.clearIfSessionEnded(state.unlockSession)
        }
    }
    DisposableEffect(draft) {
        onDispose { draft.clear() }
    }

    fun sessionIsCurrent() = draft.belongsTo(vault.value.unlockSession)

    fun takePickerResult(kind: BackupPicker): Boolean {
        val picker = pendingPicker ?: return false
        if (picker.kind != kind) return false
        pendingPicker = null
        return picker.canComplete(draft, vault.value.unlockSession)
    }

    fun launchPicker(kind: BackupPicker, currentSession: VaultUnlockSession, launch: () -> Unit) {
        if (pendingPicker != null || currentSession !== vault.value.unlockSession) return
        pendingPicker = PendingBackupPicker(kind, currentSession)
        try {
            onFilePickerActive(true)
            launch()
        } catch (e: Exception) {
            pendingPicker = null
            onFilePickerActive(false)
            onStatusMessage("Unable to open the backup file picker: ${e.message}")
        }
    }

    val exportLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        if (!takePickerResult(BackupPicker.Export) || uri == null) {
            onFilePickerActive(false)
            return@rememberLauncherForActivityResult
        }
        val keyDisplay = draft.generatedRecoveryKeyDisplay
        if (keyDisplay == null) {
            onStatusMessage("Generate a Recovery Key before exporting.")
            onFilePickerActive(false)
            return@rememberLauncherForActivityResult
        }
        try {
            val rawKey = BackupCrypto.decodeRecoveryKey(keyDisplay)
            try {
                val backupBytes = onExportBackupBytes(
                    rawKey,
                    draft.exportPassphrase.ifEmpty { null }
                )
                context.contentResolver.openOutputStream(uri)?.use { out ->
                    out.write(backupBytes)
                } ?: error("Unable to open output stream")
                onStatusMessage("Encrypted LPBK backup exported (${backupBytes.size} bytes).")
            } finally {
                rawKey.zeroize()
            }
        } catch (e: Exception) {
            onStatusMessage("Backup export failed: ${e.message}")
        } finally {
            onFilePickerActive(false)
        }
    }

    val importLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (!takePickerResult(BackupPicker.Import) || uri == null) {
            onFilePickerActive(false)
            return@rememberLauncherForActivityResult
        }
        try {
            val rawKey = BackupCrypto.decodeRecoveryKey(draft.importRecoveryKeyInput)
            try {
                val backupBytes = context.contentResolver.openInputStream(uri)?.use { input ->
                    input.readBytes()
                } ?: error("Unable to read backup file")
                val count = onImportBackupBytes(
                    backupBytes,
                    rawKey,
                    draft.importPassphrase.ifEmpty { null },
                    draft.mergeEntries,
                    draftGeneration
                )
                onStatusMessage("Restored $count entries from encrypted backup.")
            } finally {
                rawKey.zeroize()
            }
        } catch (e: Exception) {
            onStatusMessage("Backup restore failed: ${e.message}")
        } finally {
            onFilePickerActive(false)
        }
    }

    if (session == null) {
        Column(
            modifier = modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            FeaturePanel(
                title = strings.vaultBackupTitle,
                description = strings.vaultBackupLockedDesc,
                artwork = { FeatureSymbol(Icons.Outlined.Inventory2) }
            ) {
                LocalPassButton(
                    onClick = onGoToVault,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Outlined.Lock, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text(strings.goToVault)
                }
            }
            if (statusMessage != null) StatusNote(statusMessage)
        }
        return
    }

    when (subpage) {
        BackupSubpage.EXPORT -> {
            Column(
                modifier = modifier
                    .fillMaxSize()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 20.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                BackButtonRow(onBack = { subpage = BackupSubpage.HUB })
                if (statusMessage != null) StatusNote(statusMessage)
                Text(strings.exportBackupCardTitle, style = MaterialTheme.typography.headlineSmall)

                Panel {
                    Text(strings.exportStep1Title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    Text(strings.exportStep1Desc, style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant)
                    LocalPassButton(
                        onClick = {
                            if (!sessionIsCurrent()) return@LocalPassButton
                            val raw = BackupCrypto.generateRecoveryKey()
                            try {
                                draft.generatedRecoveryKeyDisplay = BackupCrypto.encodeRecoveryKey(raw)
                            } finally {
                                raw.zeroize()
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Default.Key, contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        Text(strings.generateRecoveryKey)
                    }

                    val keyDisplay = draft.generatedRecoveryKeyDisplay
                    if (keyDisplay != null) {
                        Text(
                            text = keyDisplay,
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.Bold
                        )
                        LocalPassOutlinedButton(
                            onClick = {
                                if (!sessionIsCurrent()) return@LocalPassOutlinedButton
                                val currentKey = draft.generatedRecoveryKeyDisplay ?: return@LocalPassOutlinedButton
                                val clip = ClipData.newPlainText("LocalPass Recovery Key", currentKey)
                                val sensitive = if (Build.VERSION.SDK_INT >= 33) ClipDescription.EXTRA_IS_SENSITIVE
                                else "android.content.extra.IS_SENSITIVE"
                                clip.description.extras = PersistableBundle().apply { putBoolean(sensitive, true) }
                                clipboard.setPrimaryClip(clip)
                                val timestamp = clipboard.primaryClipDescription?.timestamp
                                Handler(Looper.getMainLooper()).postDelayed({
                                    if (timestamp != null && clipboard.primaryClipDescription?.timestamp == timestamp) {
                                        clipboard.clearPrimaryClip()
                                    }
                                }, 60_000L)
                                onStatusMessage(strings.recoveryKeyCopied)
                            }
                        ) {
                            Text(strings.copyRecoveryKey)
                        }
                    }
                }

                Panel {
                    Text(strings.exportStep2Title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    OutlinedTextField(
                        value = draft.exportPassphrase,
                        onValueChange = { if (sessionIsCurrent()) draft.exportPassphrase = it },
                        label = { Text(strings.optionalPassphrase) },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    LocalPassButton(
                        onClick = {
                            launchPicker(BackupPicker.Export, session) {
                                exportLauncher.launch("localpass-backup.lpbk")
                            }
                        },
                        enabled = pendingPicker == null && draft.generatedRecoveryKeyDisplay != null,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Default.Upload, contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        Text(strings.exportViaSaf)
                    }
                }
            }
        }

        BackupSubpage.RESTORE -> {
            Column(
                modifier = modifier
                    .fillMaxSize()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 20.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                BackButtonRow(onBack = { subpage = BackupSubpage.HUB })
                if (statusMessage != null) StatusNote(statusMessage)
                Text(strings.restoreBackupCardTitle, style = MaterialTheme.typography.headlineSmall)

                Panel {
                    OutlinedTextField(
                        value = draft.importRecoveryKeyInput,
                        onValueChange = { if (sessionIsCurrent()) draft.importRecoveryKeyInput = it },
                        label = { Text(strings.recoveryKeyHint) },
                        singleLine = false,
                        maxLines = 3,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = draft.importPassphrase,
                        onValueChange = { if (sessionIsCurrent()) draft.importPassphrase = it },
                        label = { Text(strings.backupPassphraseHint) },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Text(
                        strings.restoreModeLabel,
                        style = MaterialTheme.typography.labelMedium,
                        color = colors.onSurfaceVariant
                    )
                    LocalPassSegmentedControl(
                        options = listOf(strings.restoreMerge, strings.restoreReplace),
                        selectedIndex = if (draft.mergeEntries) 0 else 1,
                        onSelect = { idx -> if (sessionIsCurrent()) draft.mergeEntries = (idx == 0) }
                    )
                    Text(
                        text = if (draft.mergeEntries) strings.restoreMergeDesc else strings.restoreReplaceDesc,
                        style = MaterialTheme.typography.bodySmall,
                        color = if (draft.mergeEntries) colors.onSurfaceVariant else colors.tertiary
                    )
                    LocalPassButton(
                        onClick = {
                            launchPicker(BackupPicker.Import, session) {
                                importLauncher.launch(arrayOf("*/*"))
                            }
                        },
                        enabled = pendingPicker == null && draft.importRecoveryKeyInput.isNotBlank(),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Default.Download, contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        Text(strings.selectLpbkAndRestore)
                    }
                }
            }
        }

        BackupSubpage.HUB -> {
            Column(
                modifier = modifier
                    .fillMaxSize()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 20.dp, vertical = 16.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                FeaturePanel(
                    title = strings.vaultBackupTitle,
                    description = strings.vaultBackupUnlockedDesc,
                    artwork = { FeatureSymbol(Icons.Outlined.Inventory2) }
                )
                if (statusMessage != null) StatusNote(statusMessage)
                Panel(onClick = { subpage = BackupSubpage.EXPORT }) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        IconTile(Icons.Default.Upload)
                        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(strings.exportBackupCardTitle, style = MaterialTheme.typography.titleMedium)
                            Text(strings.exportBackupCardDesc, style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant)
                        }
                        Icon(
                            Icons.AutoMirrored.Outlined.KeyboardArrowRight,
                            contentDescription = null,
                            modifier = Modifier.size(20.dp),
                            tint = colors.onSurfaceVariant
                        )
                    }
                }
                Panel(onClick = { subpage = BackupSubpage.RESTORE }) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        IconTile(Icons.Default.Download)
                        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(strings.restoreBackupCardTitle, style = MaterialTheme.typography.titleMedium)
                            Text(strings.restoreBackupCardDesc, style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant)
                        }
                        Icon(
                            Icons.AutoMirrored.Outlined.KeyboardArrowRight,
                            contentDescription = null,
                            modifier = Modifier.size(20.dp),
                            tint = colors.onSurfaceVariant
                        )
                    }
                }
            }
        }
    }
}
