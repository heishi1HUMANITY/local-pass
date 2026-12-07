package com.localpass.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.requiredSize
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.KeyboardArrowRight
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.Language
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material3.Checkbox
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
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

internal enum class VaultSubpage { LIST, DETAIL, ADD, EDIT }

@Composable
internal fun VaultScreen(
    isInitialized: Boolean,
    isUnlocked: Boolean,
    isStrongBoxBacked: Boolean,
    entries: List<VaultEntryMetadata>,
    statusMessage: String?,
    onUnlockVault: () -> Unit,
    onRecoverVault: (() -> Unit)? = null,
    vaultOperationInProgress: Boolean = false,
    onLockVault: () -> Unit,
    currentGeneration: () -> Long,
    onAddEntry: (origin: String, username: String, password: String, totpSecret: String?, allowSubdomains: Boolean, generation: Long) -> Boolean,
    onDeleteEntry: (entryId: String) -> Unit,
    onBindEntry: (entryId: String) -> Unit,
    pendingSaves: List<PendingSaveItem> = emptyList(),
    onReviewPendingSave: (operationIdHex: String) -> Unit = {},
    onDismissPendingSave: (operationIdHex: String) -> Unit = {},
    onEditEntry: (entryId: String, origin: String, username: String, password: String?, totpSecret: String?, clearTotp: Boolean, allowSubdomains: Boolean, generation: Long) -> Boolean = { _, _, _, _, _, _, _, _ -> true },
    onOpenPasswordHistory: (VaultEntryMetadata) -> Unit = {},
    onOpenGeneratedPassword: (GeneratedDraftMetadata) -> Unit = {},
    initialSubpage: VaultSubpage = VaultSubpage.LIST,
    initialSelectedEntryId: String? = null,
    modifier: Modifier = Modifier
) {
    val strings = LocalAppStrings.current
    val colors = MaterialTheme.colorScheme
    var subpage by remember(isUnlocked) { mutableStateOf(initialSubpage) }
    var selectedEntryId by remember(isUnlocked) { mutableStateOf(initialSelectedEntryId) }
    var searchQuery by remember(isUnlocked) { mutableStateOf("") }
    var formGeneration by remember(isUnlocked) { mutableStateOf(0L) }
    var pendingDeleteEntry by remember(isUnlocked) { mutableStateOf<VaultEntryMetadata?>(null) }
    val listState = key(isUnlocked) { rememberLazyListState() }
    val hardwareLabel = if (isStrongBoxBacked) strings.keystoreStrongBox else strings.keystoreTee

    if (!isUnlocked) {
        LazyColumn(
            modifier = modifier.fillMaxSize(),
            contentPadding = PaddingValues(horizontal = 20.dp, vertical = 16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            if (pendingSaves.isNotEmpty()) {
                item {
                    PendingSavesPanel(
                        pendingSaves = pendingSaves,
                        onReview = onReviewPendingSave,
                        onDismiss = onDismissPendingSave
                    )
                }
            }
            item {
                FeaturePanel(
                    title = if (isInitialized) strings.vaultLockedTitle else strings.vaultSetupTitle,
                    description = if (isInitialized) strings.vaultLockedDesc else strings.vaultSetupDesc,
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
                        Text(if (isInitialized) strings.unlockWithBiometrics else strings.createVault)
                    }
                    if (onRecoverVault != null) {
                        LocalPassOutlinedButton(
                            onClick = onRecoverVault,
                            enabled = !vaultOperationInProgress,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(strings.recoverFromBackup)
                        }
                    }
                }
            }
            if (statusMessage != null) item { StatusNote(statusMessage) }
        }
        return
    }

    val selectedEntry = entries.firstOrNull { it.entryId == selectedEntryId }

    when (subpage) {
        VaultSubpage.DETAIL -> {
            if (selectedEntry == null) {
                subpage = VaultSubpage.LIST
            } else {
                Column(
                    modifier = modifier
                        .fillMaxSize()
                        .verticalScroll(rememberScrollState())
                        .padding(horizontal = 20.dp, vertical = 12.dp),
                    verticalArrangement = Arrangement.spacedBy(14.dp)
                ) {
                    BackButtonRow(onBack = { subpage = VaultSubpage.LIST })
                    if (statusMessage != null) StatusNote(statusMessage)
                    Panel {
                        DetailField(strings.detailOriginLabel, selectedEntry.canonicalOrigin, monospace = true)
                        HorizontalDivider(color = colors.outlineVariant)
                        DetailField(strings.usernameLabel, selectedEntry.username)
                        HorizontalDivider(color = colors.outlineVariant)
                        val flags = buildList {
                            if (selectedEntry.hasTotp) add("TOTP")
                            if (selectedEntry.allowSubdomains) add(strings.tagSubdomains)
                        }.ifEmpty { listOf(strings.tagStandard) }.joinToString(" · ")
                        DetailField(strings.detailOptionsLabel, flags)
                        HorizontalDivider(color = colors.outlineVariant)
                        DetailField(
                            strings.androidAppLabel,
                            selectedEntry.nativeAppBinding?.packageName ?: strings.notBound,
                            monospace = selectedEntry.nativeAppBinding != null
                        )
                    }
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        LocalPassButton(
                            onClick = {
                                formGeneration = currentGeneration()
                                subpage = VaultSubpage.EDIT
                            },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(strings.editLogin)
                        }
                        LocalPassOutlinedButton(
                            onClick = { onOpenPasswordHistory(selectedEntry) },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(strings.passwordHistory)
                        }
                        LocalPassOutlinedButton(
                            onClick = { onBindEntry(selectedEntry.entryId) },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(strings.chooseAndroidApp)
                        }
                        LocalPassOutlinedButton(
                            onClick = { pendingDeleteEntry = selectedEntry },
                            isDestructive = true,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Icon(Icons.Outlined.DeleteOutline, contentDescription = null)
                            Spacer(Modifier.width(8.dp))
                            Text(strings.deleteLogin)
                        }
                    }
                }
            }
        }

        VaultSubpage.ADD -> {
            AddCredentialPage(
                generation = formGeneration,
                statusMessage = statusMessage,
                onBack = { subpage = VaultSubpage.LIST },
                onGenerate = { metadata ->
                    subpage = VaultSubpage.LIST
                    onOpenGeneratedPassword(metadata)
                },
                onSave = { origin, username, password, totp, allowSubdomains ->
                    val saved = onAddEntry(origin, username, password, totp, allowSubdomains, formGeneration)
                    if (saved) subpage = VaultSubpage.LIST
                },
                modifier = modifier
            )
        }

        VaultSubpage.EDIT -> {
            if (selectedEntry == null) {
                subpage = VaultSubpage.LIST
            } else {
                EditCredentialPage(
                    entry = selectedEntry,
                    generation = formGeneration,
                    statusMessage = statusMessage,
                    onBack = { subpage = VaultSubpage.DETAIL },
                    onGenerate = { metadata ->
                        subpage = VaultSubpage.LIST
                        onOpenGeneratedPassword(metadata)
                    },
                    onSave = { origin, username, password, totp, clearTotp, allowSubdomains ->
                        val saved = onEditEntry(selectedEntry.entryId, origin, username, password, totp, clearTotp, allowSubdomains, formGeneration)
                        if (saved) subpage = VaultSubpage.DETAIL
                    },
                    modifier = modifier
                )
            }
        }

        VaultSubpage.LIST -> {
            val filtered = remember(entries, searchQuery) {
                val q = searchQuery.trim()
                if (q.isEmpty()) entries
                else entries.filter {
                    it.canonicalOrigin.contains(q, ignoreCase = true) ||
                        it.username.contains(q, ignoreCase = true)
                }
            }

            Column(modifier.fillMaxSize()) {
                LazyColumn(
                    modifier = Modifier.weight(1f),
                    state = listState,
                    contentPadding = PaddingValues(horizontal = 20.dp, vertical = 14.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    if (pendingSaves.isNotEmpty()) {
                        item {
                            PendingSavesPanel(
                                pendingSaves = pendingSaves,
                                onReview = onReviewPendingSave,
                                onDismiss = onDismissPendingSave
                            )
                        }
                    }

                    if (statusMessage != null) item { StatusNote(statusMessage) }

                    item {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            OutlinedTextField(
                                value = searchQuery,
                                onValueChange = { searchQuery = it },
                                placeholder = { Text(strings.searchPlaceholder, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                                singleLine = true,
                                modifier = Modifier.weight(1f)
                            )
                            LocalPassButton(
                                onClick = {
                                    formGeneration = currentGeneration()
                                    subpage = VaultSubpage.ADD
                                }
                            ) {
                                Icon(Icons.Outlined.Add, contentDescription = null)
                                Spacer(Modifier.width(4.dp))
                                Text(strings.addShort, maxLines = 1)
                            }
                        }
                    }

                    if (filtered.isEmpty()) {
                        item {
                            Panel {
                                Text(
                                    if (entries.isEmpty()) strings.noLoginsYet else strings.noMatchingLogins,
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = colors.onSurfaceVariant
                                )
                            }
                        }
                    }

                    items(filtered, key = { it.entryId }) { entry ->
                        Panel(onClick = {
                            selectedEntryId = entry.entryId
                            subpage = VaultSubpage.DETAIL
                        }) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                IconTile(Icons.Outlined.Language)
                                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                    Text(
                                        entry.canonicalOrigin,
                                        style = MaterialTheme.typography.bodyMedium,
                                        fontFamily = FontFamily.Monospace
                                    )
                                    Text(
                                        entry.username,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = colors.onSurfaceVariant
                                    )
                                    val tags = buildList {
                                        if (entry.hasTotp) add("TOTP")
                                        if (entry.allowSubdomains) add(strings.tagSubdomains)
                                        if (entry.nativeAppBinding != null) add(strings.tagApp)
                                    }
                                    if (tags.isNotEmpty()) {
                                        Text(
                                            tags.joinToString(" · "),
                                            style = MaterialTheme.typography.labelSmall,
                                            color = colors.secondary
                                        )
                                    }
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

                LocalPassOutlinedButton(
                    onClick = onLockVault,
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 6.dp)
                ) {
                    Icon(Icons.Outlined.Lock, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text(strings.lockVault)
                }
            }
        }
    }

    pendingDeleteEntry?.let { target ->
        LocalPassConfirmDialog(
            title = strings.deleteLoginTitle,
            description = strings.deleteLoginDesc,
            targetDetail = "${target.canonicalOrigin} (${target.username})",
            confirmLabel = strings.delete,
            onConfirm = {
                pendingDeleteEntry = null
                onDeleteEntry(target.entryId)
                subpage = VaultSubpage.LIST
            },
            onDismiss = { pendingDeleteEntry = null }
        )
    }
}

@Composable
private fun PendingSavesPanel(
    pendingSaves: List<PendingSaveItem>,
    onReview: (String) -> Unit,
    onDismiss: (String) -> Unit
) {
    val strings = LocalAppStrings.current
    Panel {
        Text(strings.pendingSavesCount(pendingSaves.size), style = MaterialTheme.typography.titleLarge)
        Text(
            strings.pendingSavesDesc,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        pendingSaves.forEachIndexed { index, pending ->
            if (index > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(pending.source, style = MaterialTheme.typography.titleMedium)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    LocalPassButton(
                        onClick = { onReview(pending.operationIdHex) },
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(strings.review)
                    }
                    LocalPassOutlinedButton(
                        onClick = { onDismiss(pending.operationIdHex) },
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(strings.dismiss)
                    }
                }
            }
        }
    }
}

@Composable
private fun DetailField(label: String, value: String, monospace: Boolean = false) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(
            value,
            style = MaterialTheme.typography.bodyMedium,
            fontFamily = if (monospace) FontFamily.Monospace else null
        )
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
private fun AddCredentialPage(
    generation: Long,
    statusMessage: String?,
    onBack: () -> Unit,
    onGenerate: (GeneratedDraftMetadata) -> Unit,
    onSave: (origin: String, username: String, password: String, totp: String?, allowSubdomains: Boolean) -> Unit,
    modifier: Modifier = Modifier
) {
    val strings = LocalAppStrings.current
    var origin by remember { mutableStateOf("https://") }
    var username by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var totp by remember { mutableStateOf("") }
    var allowSubdomains by remember { mutableStateOf(false) }
    val validTarget = validatedHttpsTarget(origin, username, totp)

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        BackButtonRow(onBack = onBack)
        if (statusMessage != null) StatusNote(statusMessage)
        Text(strings.addCredentialTitle, style = MaterialTheme.typography.headlineMedium)
        Panel {
            OutlinedTextField(
                value = origin,
                onValueChange = { origin = it },
                label = { Text(strings.originLabel) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            OutlinedTextField(
                value = username,
                onValueChange = { username = it },
                label = { Text(strings.usernameLabel) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            OutlinedTextField(
                value = password,
                onValueChange = { password = it },
                label = { Text(strings.passwordLabel) },
                visualTransformation = PasswordVisualTransformation(),
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            OutlinedTextField(
                value = totp,
                onValueChange = { totp = it },
                label = { Text(strings.totpLabel) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(checked = allowSubdomains, onCheckedChange = { allowSubdomains = it })
                Text(strings.allowSubdomainsLabel, style = MaterialTheme.typography.bodySmall)
            }
            LocalPassOutlinedButton(
                onClick = {
                    val target = validTarget ?: return@LocalPassOutlinedButton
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
                Text(strings.generateStrongPassword)
            }
        }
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
            enabled = origin.isNotBlank() && username.isNotBlank() && password.isNotEmpty(),
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(strings.save)
        }
    }
}

@Composable
private fun EditCredentialPage(
    entry: VaultEntryMetadata,
    generation: Long,
    statusMessage: String?,
    onBack: () -> Unit,
    onGenerate: (GeneratedDraftMetadata) -> Unit,
    onSave: (origin: String, username: String, password: String?, totp: String?, clearTotp: Boolean, allowSubdomains: Boolean) -> Unit,
    modifier: Modifier = Modifier
) {
    val strings = LocalAppStrings.current
    var origin by remember(entry.entryId) { mutableStateOf(entry.canonicalOrigin) }
    var username by remember(entry.entryId) { mutableStateOf(entry.username) }
    var password by remember(entry.entryId) { mutableStateOf("") }
    var totp by remember(entry.entryId) { mutableStateOf("") }
    var clearTotp by remember(entry.entryId) { mutableStateOf(false) }
    var allowSubdomains by remember(entry.entryId) { mutableStateOf(entry.allowSubdomains) }
    val validTarget = validatedHttpsTarget(origin, username, if (clearTotp) null else totp)
        ?.takeIf { it.first.canonicalString == entry.canonicalOrigin && it.second == entry.username }

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        BackButtonRow(onBack = onBack)
        if (statusMessage != null) StatusNote(statusMessage)
        Text(strings.editCredentialTitle, style = MaterialTheme.typography.headlineMedium)
        Panel {
            OutlinedTextField(
                value = origin,
                onValueChange = { origin = it },
                label = { Text(strings.originLabel) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            OutlinedTextField(
                value = username,
                onValueChange = { username = it },
                label = { Text(strings.usernameLabel) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            OutlinedTextField(
                value = password,
                onValueChange = { password = it },
                label = { Text(strings.newPasswordLabel) },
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
                label = { Text(if (entry.hasTotp) strings.newTotpLabel else strings.totpLabel) },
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
                    Text(strings.removeTotpLabel, style = MaterialTheme.typography.bodySmall)
                }
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(checked = allowSubdomains, onCheckedChange = { allowSubdomains = it })
                Text(strings.allowSubdomainsLabel, style = MaterialTheme.typography.bodySmall)
            }
            LocalPassOutlinedButton(
                onClick = {
                    val target = validTarget ?: return@LocalPassOutlinedButton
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
                Text(strings.generateReplacementPassword)
            }
        }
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
            enabled = origin.isNotBlank() && username.isNotBlank(),
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(strings.save)
        }
    }
}
