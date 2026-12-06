package com.localpass.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.requiredSize
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.ExpandLess
import androidx.compose.material.icons.outlined.ExpandMore
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.Language
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import com.localpass.app.protocol.CanonicalOrigin
import com.localpass.app.protocol.OriginMatcher
import com.localpass.app.protocol.OriginValidationResult
import com.localpass.app.save.GeneratedDraftMetadata
import com.localpass.app.vault.VaultEntryMetadata
import com.localpass.app.vault.VaultRepository

data class PendingSaveItem(
    val operationIdHex: String,
    val source: String
)

@Composable
internal fun VaultScreen(
    isInitialized: Boolean,
    isUnlocked: Boolean,
    isStrongBoxBacked: Boolean,
    entries: List<VaultEntryMetadata>,
    statusMessage: String?,
    backgroundListening: Boolean,
    experimentalBle: Boolean,
    allowDevLocalhost: Boolean,
    onSetBackgroundListening: (Boolean) -> Unit,
    onSetExperimentalBle: (Boolean) -> Unit,
    onSetDevLocalhost: (Boolean) -> Unit,
    onUnlockVault: () -> Unit,
    onRecoverVault: (() -> Unit)? = null,
    vaultOperationInProgress: Boolean = false,
    onLockVault: () -> Unit,
    currentGeneration: () -> Long,
    onAddEntry: (origin: String, username: String, password: String, totpSecret: String?, allowSubdomains: Boolean, generation: Long) -> Unit,
    onDeleteEntry: (entryId: String) -> Unit,
    onBindEntry: (entryId: String) -> Unit,
    onEnableAutofill: () -> Unit,
    pendingSaves: List<PendingSaveItem> = emptyList(),
    pcSaveEnabled: Boolean = false,
    browserSaveEnabled: Boolean = false,
    onSetPcSaveEnabled: (Boolean) -> Unit = {},
    onSetBrowserSaveEnabled: (Boolean) -> Unit = {},
    onReviewPendingSave: (operationIdHex: String) -> Unit = {},
    onDismissPendingSave: (operationIdHex: String) -> Unit = {},
    onEditEntry: (entryId: String, origin: String, username: String, password: String?, totpSecret: String?, clearTotp: Boolean, allowSubdomains: Boolean, generation: Long) -> Unit = { _, _, _, _, _, _, _, _ -> },
    onOpenPasswordHistory: (VaultEntryMetadata) -> Unit = {},
    onOpenGeneratedPassword: (GeneratedDraftMetadata) -> Unit = {},
    modifier: Modifier = Modifier
) {
    var showAddDialog by remember(isUnlocked) { mutableStateOf(false) }
    var addGeneration by remember(isUnlocked) { mutableStateOf(0L) }
    var editingEntry by remember(isUnlocked) { mutableStateOf<VaultEntryMetadata?>(null) }
    var editGeneration by remember(isUnlocked) { mutableStateOf(0L) }
    var settingsExpanded by remember(isUnlocked) { mutableStateOf(!isUnlocked) }
    val listState = key(isUnlocked) { rememberLazyListState() }
    val hardwareLabel = if (isStrongBoxBacked) "StrongBox Keystore" else "TEE Keystore"

    Column(modifier.fillMaxSize()) {
        LazyColumn(
            modifier = Modifier.weight(1f),
            state = listState,
            contentPadding = PaddingValues(horizontal = 20.dp, vertical = 16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            if (pendingSaves.isNotEmpty()) {
                item {
                    Panel {
                        Text("Pending password saves (${pendingSaves.size})", style = MaterialTheme.typography.titleLarge)
                        Text(
                            "Review each request explicitly before saving to your vault.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        pendingSaves.forEachIndexed { index, pending ->
                            if (index > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text("From ${pending.source}", style = MaterialTheme.typography.titleMedium)
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    LocalPassButton(
                                        onClick = { onReviewPendingSave(pending.operationIdHex) },
                                        modifier = Modifier.weight(1f)
                                    ) {
                                        Text("Review")
                                    }
                                    OutlinedButton(
                                        shape = MaterialTheme.shapes.extraSmall,
                                        onClick = { onDismissPendingSave(pending.operationIdHex) },
                                        modifier = Modifier.weight(1f)
                                    ) {
                                        Text("Dismiss")
                                    }
                                }
                            }
                        }
                    }
                }
            }

            item {
                if (isUnlocked) {
                    Panel {
                        Text("Your vault", style = MaterialTheme.typography.headlineMedium)
                        Text(hardwareLabel, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        LocalPassButton(
                            onClick = { addGeneration = currentGeneration(); showAddDialog = true },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Icon(Icons.Outlined.Add, contentDescription = null)
                            Spacer(Modifier.width(8.dp))
                            Text("Add login")
                        }
                    }
                } else {
                    FeaturePanel(
                        title = if (isInitialized) "Vault locked" else "Set up your vault",
                        description = if (isInitialized) {
                            "Unlock with biometrics to access the logins stored on this phone."
                        } else {
                            "Use biometrics to create an encrypted vault on this phone."
                        },
                        artwork = { FeatureMark(Modifier.requiredSize(107.dp)) },
                        status = hardwareLabel.takeIf { isInitialized }
                    ) {
                        LocalPassButton(
                            onClick = onUnlockVault,
                            enabled = !vaultOperationInProgress,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Icon(Icons.Outlined.Fingerprint, contentDescription = null)
                            Spacer(Modifier.width(8.dp))
                            Text(if (isInitialized) "Unlock with biometrics" else "Create vault")
                        }
                        if (onRecoverVault != null) {
                            OutlinedButton(
                                shape = MaterialTheme.shapes.extraSmall,
                                onClick = onRecoverVault,
                                enabled = !vaultOperationInProgress,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text("Recover from backup")
                            }
                        }
                    }
                }
            }

            if (statusMessage != null) item { StatusNote(statusMessage) }

            item {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    if (isUnlocked) {
                        OutlinedButton(
                            shape = MaterialTheme.shapes.extraSmall,
                            onClick = { settingsExpanded = !settingsExpanded },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("Connection settings", modifier = Modifier.weight(1f))
                            Icon(
                                if (settingsExpanded) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore,
                                contentDescription = if (settingsExpanded) "Collapse" else "Expand"
                            )
                        }
                    } else {
                        Text("Connection settings", style = MaterialTheme.typography.titleLarge)
                    }
                    if (settingsExpanded) Panel {
                        OutlinedButton(onClick = onEnableAutofill, modifier = Modifier.fillMaxWidth()) { Text("Set up Android autofill") }
                        SettingSwitch("Background listening", "Receive autofill requests in the background.", backgroundListening, onSetBackgroundListening)
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        SettingSwitch("PC password saving", "Allow authorized paired PCs to propose password saves over LAN.", pcSaveEnabled, onSetPcSaveEnabled)
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        SettingSwitch("Android browser saving", "Allow verified Android browsers to propose password saves.", browserSaveEnabled, onSetBrowserSaveEnabled)
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        SettingSwitch("Experimental Bluetooth", "Allow PC connections over BLE.", experimentalBle, onSetExperimentalBle)
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        SettingSwitch("Localhost development", "Allow HTTP localhost and 127.0.0.1 for this session.", allowDevLocalhost, onSetDevLocalhost)
                    }
                    if (allowDevLocalhost) {
                        Text("Development mode is active.", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.error)
                    }
                }
            }

            if (isUnlocked) {
                item { Text("Saved logins", style = MaterialTheme.typography.titleLarge) }
                if (entries.isEmpty()) item {
                    Panel { Text("No logins saved yet.", style = MaterialTheme.typography.bodyMedium) }
                }
                items(entries, key = { it.entryId }) { entry ->
                    Panel {
                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.CenterVertically) {
                            IconTile(Icons.Outlined.Language)
                            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(entry.canonicalOrigin, style = MaterialTheme.typography.bodyMedium, fontFamily = FontFamily.Monospace)
                                Text(entry.username, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                entry.nativeAppBinding?.let { Text("App: ${it.packageName}", style = MaterialTheme.typography.bodySmall) }
                                val tags = buildList {
                                    if (entry.allowSubdomains) add("Subdomains")
                                    if (entry.hasTotp) add("TOTP")
                                }
                                if (tags.isNotEmpty()) {
                                    Text(tags.joinToString(" · "), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                                }
                                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                    TextButton(onClick = {
                                        editGeneration = currentGeneration()
                                        editingEntry = entry
                                    }) { Text("Edit") }
                                    TextButton(onClick = { onOpenPasswordHistory(entry) }) { Text("Password history") }
                                }
                                TextButton(onClick = { onBindEntry(entry.entryId) }) { Text("Choose Android app") }
                            }
                            IconButton(onClick = { onDeleteEntry(entry.entryId) }) {
                                Icon(Icons.Outlined.DeleteOutline, contentDescription = "Delete login")
                            }
                        }
                    }
                }
            }

        }
        if (isUnlocked) {
            OutlinedButton(
                shape = MaterialTheme.shapes.extraSmall,
                onClick = onLockVault,
                modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 4.dp)
            ) {
                Icon(Icons.Outlined.Lock, contentDescription = null)
                Spacer(Modifier.width(8.dp))
                Text("Lock vault")
            }
        }
    }

    if (showAddDialog) {
        AddCredentialDialog(
            generation = addGeneration,
            onDismiss = { showAddDialog = false },
            onGenerate = { metadata ->
                showAddDialog = false
                onOpenGeneratedPassword(metadata)
            },
            onSave = { origin, username, password, totp, allowSubdomains ->
                onAddEntry(origin, username, password, totp, allowSubdomains, addGeneration)
                showAddDialog = false
            }
        )
    }

    editingEntry?.let { current ->
        EditCredentialDialog(
            entry = current,
            generation = editGeneration,
            onDismiss = { editingEntry = null },
            onGenerate = { metadata ->
                editingEntry = null
                onOpenGeneratedPassword(metadata)
            },
            onSave = { origin, username, password, totp, clearTotp, allowSubdomains ->
                onEditEntry(current.entryId, origin, username, password, totp, clearTotp, allowSubdomains, editGeneration)
                editingEntry = null
            }
        )
    }
}

@Composable
private fun SettingSwitch(
    title: String,
    description: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier.fillMaxWidth()
            .toggleable(value = checked, role = Role.Switch, onValueChange = onCheckedChange)
            .padding(vertical = 4.dp),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, style = MaterialTheme.typography.titleMedium)
            Text(description, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Switch(checked = checked, onCheckedChange = null)
    }
}

private fun validatedHttpsTarget(
    rawOrigin: String,
    rawUsername: String,
    rawTotp: String?,
): Pair<CanonicalOrigin, String>? {
    val originResult = OriginMatcher.canonicalize(rawOrigin.trim(), allowDevLocalhost = false)
    val canonicalOrigin = (originResult as? OriginValidationResult.Valid)?.origin ?: return null
    if (canonicalOrigin.scheme != "https") return null
    val username = rawUsername.trim()
    val utf8Bytes = username.toByteArray(Charsets.UTF_8)
    if (utf8Bytes.size !in 1..512) return null
    val hasControlOrBidi = username.codePoints().anyMatch { code ->
        Character.isISOControl(code) || code == 0x061c || code == 0x200e || code == 0x200f ||
            code in 0x202a..0x202e || code in 0x2066..0x2069
    }
    if (hasControlOrBidi) return null
    val cleanTotp = rawTotp?.trim()?.ifEmpty { null }
    if (cleanTotp != null && !VaultRepository.isValidTotpSecret(cleanTotp)) return null
    return canonicalOrigin to username
}

@Composable
private fun AddCredentialDialog(
    generation: Long,
    onDismiss: () -> Unit,
    onGenerate: (GeneratedDraftMetadata) -> Unit,
    onSave: (origin: String, username: String, password: String, totp: String?, allowSubdomains: Boolean) -> Unit
) {
    var origin by remember { mutableStateOf("https://") }
    var username by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var totp by remember { mutableStateOf("") }
    var allowSubdomains by remember { mutableStateOf(false) }
    val validTarget = validatedHttpsTarget(origin, username, totp)

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Add Credential") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = origin,
                    onValueChange = { origin = it },
                    label = { Text("Origin (https://example.com)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = username,
                    onValueChange = { username = it },
                    label = { Text("Username") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = { Text("Password") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = totp,
                    onValueChange = { totp = it },
                    label = { Text("TOTP Secret (optional Base32)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(
                        checked = allowSubdomains,
                        onCheckedChange = { allowSubdomains = it }
                    )
                    Text("Allow subdomains (eTLD+1 safe)")
                }
                OutlinedButton(
                    onClick = {
                        val target = validTarget ?: return@OutlinedButton
                        val cleanTotp = totp.trim().ifEmpty { null }
                        onGenerate(
                            GeneratedDraftMetadata(
                                origin = target.first,
                                username = target.second,
                                mode = VaultRepository.GeneratedWriteMode.CREATE,
                                expectedEntryId = null,
                                allowSubdomains = allowSubdomains,
                                totpAction = if (cleanTotp != null) VaultRepository.GeneratedTotpAction.Set(cleanTotp) else VaultRepository.GeneratedTotpAction.Keep,
                                expectedGeneration = generation,
                            )
                        )
                    },
                    enabled = validTarget != null,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Generate strong password")
                }
                Spacer(Modifier.height(2.dp))
            }
        },
        confirmButton = {
            LocalPassButton(
                onClick = {
                    onSave(
                        origin.trim(),
                        username.trim(),
                        password,
                        totp.trim().ifEmpty { null },
                        allowSubdomains
                    )
                },
                enabled = origin.isNotBlank() && username.isNotBlank() && password.isNotEmpty()
            ) {
                Text("Save")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel")
            }
        },
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn)
    )
}

@Composable
private fun EditCredentialDialog(
    entry: VaultEntryMetadata,
    generation: Long,
    onDismiss: () -> Unit,
    onGenerate: (GeneratedDraftMetadata) -> Unit,
    onSave: (origin: String, username: String, password: String?, totp: String?, clearTotp: Boolean, allowSubdomains: Boolean) -> Unit
) {
    var origin by remember(entry.entryId) { mutableStateOf(entry.canonicalOrigin) }
    var username by remember(entry.entryId) { mutableStateOf(entry.username) }
    var password by remember(entry.entryId) { mutableStateOf("") }
    var totp by remember(entry.entryId) { mutableStateOf("") }
    var clearTotp by remember(entry.entryId) { mutableStateOf(false) }
    var allowSubdomains by remember(entry.entryId) { mutableStateOf(entry.allowSubdomains) }
    val validTarget = validatedHttpsTarget(origin, username, if (clearTotp) null else totp)
        ?.takeIf { it.first.canonicalString == entry.canonicalOrigin && it.second == entry.username }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Edit Credential") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = origin,
                    onValueChange = { origin = it },
                    label = { Text("Origin (https://example.com)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = username,
                    onValueChange = { username = it },
                    label = { Text("Username") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = { Text("New password (leave blank to keep current)") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = totp,
                    onValueChange = {
                        totp = it
                        if (it.isNotBlank()) clearTotp = false
                    },
                    label = {
                        Text(
                            if (entry.hasTotp) "New TOTP Secret (leave blank to keep current)"
                            else "TOTP Secret (optional Base32)"
                        )
                    },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                if (entry.hasTotp) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(
                            checked = clearTotp,
                            onCheckedChange = {
                                clearTotp = it
                                if (it) totp = ""
                            }
                        )
                        Text("Remove TOTP secret")
                    }
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(
                        checked = allowSubdomains,
                        onCheckedChange = { allowSubdomains = it }
                    )
                    Text("Allow subdomains (eTLD+1 safe)")
                }
                OutlinedButton(
                    onClick = {
                        val target = validTarget ?: return@OutlinedButton
                        val cleanTotp = totp.trim().ifEmpty { null }
                        val totpAction = when {
                            clearTotp -> VaultRepository.GeneratedTotpAction.Clear
                            cleanTotp != null -> VaultRepository.GeneratedTotpAction.Set(cleanTotp)
                            else -> VaultRepository.GeneratedTotpAction.Keep
                        }
                        onGenerate(
                            GeneratedDraftMetadata(
                                origin = target.first,
                                username = target.second,
                                mode = VaultRepository.GeneratedWriteMode.REPLACE,
                                expectedEntryId = entry.entryId,
                                allowSubdomains = allowSubdomains,
                                totpAction = totpAction,
                                expectedGeneration = generation,
                            )
                        )
                    },
                    enabled = validTarget != null,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Generate replacement password")
                }
                Spacer(Modifier.height(2.dp))
            }
        },
        confirmButton = {
            LocalPassButton(
                onClick = {
                    onSave(
                        origin.trim(),
                        username.trim(),
                        password.ifEmpty { null },
                        totp.trim().ifEmpty { null },
                        clearTotp,
                        allowSubdomains
                    )
                },
                enabled = origin.isNotBlank() && username.isNotBlank()
            ) {
                Text("Save")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel")
            }
        },
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn)
    )
}
