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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Upload
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.localpass.app.crypto.BackupCrypto
import com.localpass.app.crypto.zeroize

/**
 * Offline Encrypted Backup (`LPBK\x01\x00`) & Recovery Key management screen
 * using Android Storage Access Framework (SAF) for user-controlled export/import.
 */
@Composable
fun BackupRestoreScreen(
    isVaultUnlocked: Boolean,
    statusMessage: String?,
    onExportBackupBytes: (recoveryKey: ByteArray, passphrase: String?) -> ByteArray,
    onImportBackupBytes: (backupBytes: ByteArray, recoveryKey: ByteArray, passphrase: String?, merge: Boolean) -> Int,
    onStatusMessage: (String) -> Unit,
    onFilePickerActive: (Boolean) -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val clipboard = context.getSystemService(ClipboardManager::class.java)

    var generatedRecoveryKeyDisplay by remember { mutableStateOf<String?>(null) }
    var exportPassphrase by remember { mutableStateOf("") }

    var importRecoveryKeyInput by remember { mutableStateOf("") }
    var importPassphrase by remember { mutableStateOf("") }
    var mergeEntries by remember { mutableStateOf(false) }

    val exportLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        if (uri == null) {
            onFilePickerActive(false)
            return@rememberLauncherForActivityResult
        }
        val keyDisplay = generatedRecoveryKeyDisplay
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
                    exportPassphrase.ifEmpty { null }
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
        if (uri == null) {
            onFilePickerActive(false)
            return@rememberLauncherForActivityResult
        }
        try {
            val rawKey = BackupCrypto.decodeRecoveryKey(importRecoveryKeyInput)
            try {
                val backupBytes = context.contentResolver.openInputStream(uri)?.use { input ->
                    input.readBytes()
                } ?: error("Unable to read backup file")
                val count = onImportBackupBytes(
                    backupBytes,
                    rawKey,
                    importPassphrase.ifEmpty { null },
                    mergeEntries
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

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Text(
            text = "Offline Encrypted Backup",
            style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.Bold
        )

        if (!isVaultUnlocked) {
            Card(
                colors = CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.secondaryContainer
                ),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = "Unlock your vault on the Vault tab before exporting or restoring backups.",
                    modifier = Modifier.padding(14.dp),
                    style = MaterialTheme.typography.bodyMedium
                )
            }
        }

        if (statusMessage != null) {
            Text(
                text = statusMessage,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.primary
            )
        }

        // Export section
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = "Export Encrypted Backup (LPBK v1)",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold
                )
                Text(
                    text = "Requires a 256-bit Recovery Key (56 Base32 chars with BLAKE2s checksum). Store it offline on paper or hardware.",
                    style = MaterialTheme.typography.bodySmall
                )

                Button(
                    onClick = {
                        val raw = BackupCrypto.generateRecoveryKey()
                        try {
                            generatedRecoveryKeyDisplay = BackupCrypto.encodeRecoveryKey(raw)
                        } finally {
                            raw.zeroize()
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Default.Key, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text("Generate New 256-bit Recovery Key")
                }

                if (generatedRecoveryKeyDisplay != null) {
                    Text(
                        text = generatedRecoveryKeyDisplay!!,
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.Bold
                    )
                    OutlinedButton(
                        onClick = {
                            val clip = ClipData.newPlainText("LocalPass Recovery Key", generatedRecoveryKeyDisplay!!)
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
                            onStatusMessage("Recovery Key copied.")
                        }
                    ) {
                        Text("Copy Recovery Key")
                    }
                }

                OutlinedTextField(
                    value = exportPassphrase,
                    onValueChange = { exportPassphrase = it },
                    label = { Text("Optional Passphrase (Argon2id)") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )

                Button(
                    onClick = {
                        onFilePickerActive(true)
                        exportLauncher.launch("localpass-backup.lpbk")
                    },
                    enabled = isVaultUnlocked && generatedRecoveryKeyDisplay != null,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Default.Upload, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text("Export .lpbk via SAF")
                }
            }
        }

        // Restore section
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = "Restore from Backup",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold
                )
                OutlinedTextField(
                    value = importRecoveryKeyInput,
                    onValueChange = { importRecoveryKeyInput = it },
                    label = { Text("56-char Recovery Key (XXXX-XXXX-...)") },
                    singleLine = false,
                    maxLines = 3,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = importPassphrase,
                    onValueChange = { importPassphrase = it },
                    label = { Text("Backup Passphrase (if set)") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                    Checkbox(checked = mergeEntries, onCheckedChange = { mergeEntries = it })
                    Text(if (mergeEntries) "Merge with existing entries" else "Replace existing entries")
                }
                Row(modifier = Modifier.fillMaxWidth()) {
                    Button(
                        onClick = {
                            onFilePickerActive(true)
                            importLauncher.launch(arrayOf("*/*"))
                        },
                        enabled = isVaultUnlocked && importRecoveryKeyInput.isNotBlank(),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Default.Download, contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        Text("Select .lpbk File & Restore")
                    }
                }
            }
        }
    }
}
