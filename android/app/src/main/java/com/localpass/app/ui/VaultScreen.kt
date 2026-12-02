package com.localpass.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.localpass.app.vault.VaultEntryMetadata

@Composable
fun VaultScreen(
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
    onAddEntry: (origin: String, username: String, password: String, totpSecret: String?, allowSubdomains: Boolean) -> Unit,
    onDeleteEntry: (entryId: String) -> Unit,
    modifier: Modifier = Modifier
) {
    var showAddDialog by remember { mutableStateOf(false) }

    Scaffold(
        modifier = modifier.fillMaxSize(),
        floatingActionButton = {
            if (isUnlocked) {
                FloatingActionButton(onClick = { showAddDialog = true }) {
                    Icon(Icons.Default.Add, contentDescription = "Add Credential")
                }
            }
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column {
                    Text(
                        text = "LocalPass Vault",
                        style = MaterialTheme.typography.headlineSmall,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = if (isStrongBoxBacked) "Hardware: StrongBox Keystore" else "Hardware: TEE Keystore",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                if (isUnlocked) {
                    OutlinedButton(onClick = onLockVault) {
                        Icon(Icons.Default.Lock, contentDescription = null)
                        Spacer(Modifier.width(6.dp))
                        Text("Lock")
                    }
                }
            }

            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(checked = backgroundListening, onCheckedChange = onSetBackgroundListening)
                Text("Listen in background")
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(checked = experimentalBle, onCheckedChange = onSetExperimentalBle)
                Text("Enable experimental BLE")
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(checked = allowDevLocalhost, onCheckedChange = onSetDevLocalhost)
                Text("Allow HTTP localhost and 127.0.0.1 for this session")
            }
            if (allowDevLocalhost) {
                Text("Development mode is active.", color = MaterialTheme.colorScheme.error)
            }

            if (statusMessage != null) {
                Text(
                    text = statusMessage,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.primary
                )
            }

            if (!isUnlocked) {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(20.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                        horizontalAlignment = Alignment.CenterHorizontally
                    ) {
                        Icon(
                            imageVector = Icons.Default.Lock,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary
                        )
                        Text(
                            text = if (isInitialized) {
                                "Vault is encrypted and locked. No origins, usernames, or passwords are readable until biometric unlock."
                            } else {
                                "Create your hardware-backed LocalPass Vault using Biometric authentication."
                            },
                            style = MaterialTheme.typography.bodyMedium
                        )
                        Button(onClick = onUnlockVault, enabled = !vaultOperationInProgress) {
                            Icon(Icons.Default.Fingerprint, contentDescription = null)
                            Spacer(Modifier.width(8.dp))
                            Text(if (isInitialized) "Unlock with Biometric" else "Initialize Vault")
                        }
                        if (onRecoverVault != null) {
                            OutlinedButton(onClick = onRecoverVault, enabled = !vaultOperationInProgress) {
                                Text("Recover from backup")
                            }
                        }
                    }
                }
            } else if (entries.isEmpty()) {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(20.dp)) {
                        Text(
                            text = "No credentials stored yet. Tap + to add a login.",
                            style = MaterialTheme.typography.bodyMedium
                        )
                    }
                }
            } else {
                LazyColumn(
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.fillMaxSize()
                ) {
                    items(entries, key = { it.entryId }) { entry ->
                        Card(modifier = Modifier.fillMaxWidth()) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(14.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(
                                    modifier = Modifier.weight(1f),
                                    verticalArrangement = Arrangement.spacedBy(2.dp)
                                ) {
                                    Text(
                                        text = entry.canonicalOrigin,
                                        fontFamily = FontFamily.Monospace,
                                        fontWeight = FontWeight.SemiBold,
                                        style = MaterialTheme.typography.bodyLarge
                                    )
                                    Text(
                                        text = entry.username,
                                        style = MaterialTheme.typography.bodyMedium,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                    val tags = buildList {
                                        if (entry.allowSubdomains) add("Subdomains")
                                        if (entry.hasTotp) add("TOTP")
                                    }
                                    if (tags.isNotEmpty()) {
                                        Text(
                                            text = tags.joinToString(" • "),
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.primary
                                        )
                                    }
                                }
                                IconButton(onClick = { onDeleteEntry(entry.entryId) }) {
                                    Icon(
                                        imageVector = Icons.Default.Delete,
                                        contentDescription = "Delete Entry"
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (showAddDialog) {
        AddCredentialDialog(
            onDismiss = { showAddDialog = false },
            onSave = { origin, username, password, totp, allowSubdomains ->
                onAddEntry(origin, username, password, totp, allowSubdomains)
                showAddDialog = false
            }
        )
    }
}

@Composable
private fun AddCredentialDialog(
    onDismiss: () -> Unit,
    onSave: (origin: String, username: String, password: String, totp: String?, allowSubdomains: Boolean) -> Unit
) {
    var origin by remember { mutableStateOf("https://") }
    var username by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var totp by remember { mutableStateOf("") }
    var allowSubdomains by remember { mutableStateOf(false) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Add Credential") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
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
                Spacer(Modifier.height(2.dp))
            }
        },
        confirmButton = {
            Button(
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
        }
    )
}
