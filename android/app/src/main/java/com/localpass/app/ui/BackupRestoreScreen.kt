package com.localpass.app.ui

import android.content.ClipboardManager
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
import androidx.compose.material3.Checkbox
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
import androidx.compose.runtime.rememberCoroutineScope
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
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import com.localpass.app.vault.BackupMergeConflictKind
import com.localpass.app.vault.BackupMergeDecision
import com.localpass.app.vault.BackupMergeResolution
import com.localpass.app.vault.VaultRepository

internal enum class BackupSubpage { HUB, EXPORT, RESTORE }

/**
 * Offline Encrypted Backup (`LPBK\x01\x00`) & Recovery Key management screen
 * using Android Storage Access Framework (SAF) for user-controlled export/import.
 */
@Composable
internal fun BackupRestoreScreen(
    vault: StateFlow<VaultSessionState>,
    statusMessage: String?,
    onExportBackupBytes: suspend (recoveryKey: ByteArray, passphrase: String?) -> ByteArray,
    currentGeneration: () -> Long,
    onImportBackupBytes: suspend (backupBytes: ByteArray, recoveryKey: ByteArray, passphrase: String?, merge: Boolean, generation: Long) -> Int,
    onStatusMessage: (String) -> Unit,
    onFilePickerActive: (Boolean) -> Unit,
    onGoToVault: () -> Unit = {},
    initialSubpage: BackupSubpage = BackupSubpage.HUB,
    modifier: Modifier = Modifier,
    ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    clipboardController: RecoveryKeyClipboardController? = null,
    onExportBackupBytesWithEpoch: (suspend (ByteArray, String?, Long?) -> ByteArray)? = null,
    onImportBackupBytesWithEpoch: (suspend (ByteArray, ByteArray, String?, Boolean, Long, Long?) -> Int)? = null,
    onPrepareBackupMergeWithEpoch: (suspend (ByteArray, ByteArray, String?, Long, Long?) -> PendingBackupMerge)? = null,
    onCommitBackupMergeWithEpoch: (suspend (PendingBackupMerge, Map<String, BackupMergeDecision>) -> Int)? = null
) {
    val strings = LocalAppStrings.current
    val colors = MaterialTheme.colorScheme
    val context = LocalContext.current
    val coroutineScope = rememberCoroutineScope()
    val effectiveClipboardController = clipboardController ?: remember(context, coroutineScope) {
        RecoveryKeyClipboardController(AndroidRecoveryKeyClipboard(context.getSystemService(ClipboardManager::class.java)) { true }, coroutineScope)
    }

    val vaultState by vault.collectAsState()
    val session = vaultState.unlockSession
    val draft = remember(session) { BackupDraft(session) }
    val draftGeneration = remember(session, vaultState.generation) { currentGeneration() }
    var activeBackupJob by remember(session) { mutableStateOf<Job?>(null) }
    var backupInProgress by remember(session) { mutableStateOf(false) }
    var pendingPicker by remember { mutableStateOf<PendingBackupPicker?>(null) }
    var subpage by remember(session) { mutableStateOf(initialSubpage) }
    var showMergeConfirmDialog by remember(session) { mutableStateOf(false) }
    var originRebindChecked by remember(session) { mutableStateOf(false) }
    val currentPickerActive = pendingPicker?.canComplete(draft, session) == true
    val controlsEnabled = !backupInProgress && !currentPickerActive

    LaunchedEffect(vault, draft) {
        vault.collect { state ->
            if (!draft.belongsTo(state.unlockSession)) {
                activeBackupJob?.cancel()
                activeBackupJob = null
                backupInProgress = false
                showMergeConfirmDialog = false
                originRebindChecked = false
                effectiveClipboardController.clearNow()
                draft.clearIfSessionEnded(state.unlockSession)
            }
        }
    }
    DisposableEffect(draft) {
        onDispose { activeBackupJob?.cancel(); activeBackupJob = null; effectiveClipboardController.clearNow(); draft.clear() }
    }

    DisposableEffect(Unit) {
        onDispose {
            if (pendingPicker != null) {
                pendingPicker = null
                onFilePickerActive(false)
            }
        }
    }

    fun sessionIsCurrent() = draft.belongsTo(vault.value.unlockSession)

    fun takePickerResult(kind: BackupPicker): PendingBackupPicker? {
        val picker = pendingPicker ?: return null
        if (picker.kind != kind) return null
        pendingPicker = null
        return picker.takeIf { it.canComplete(draft, vault.value.unlockSession) }
    }

    fun launchPicker(kind: BackupPicker, currentSession: VaultUnlockSession, launch: () -> Unit) {
        if (pendingPicker != null || backupInProgress || currentSession !== vault.value.unlockSession) return
        pendingPicker = PendingBackupPicker(kind, currentSession, draftGeneration)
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
        val picker = takePickerResult(BackupPicker.Export)
        onFilePickerActive(false)
        if (picker == null || uri == null) return@rememberLauncherForActivityResult
        val keyDisplay = draft.generatedRecoveryKeyDisplay
        val passphrase = draft.exportPassphrase.ifEmpty { null }
        val capturedSession = session
        val capturedEpoch = capturedSession?.epoch
        if (keyDisplay == null || capturedSession == null) {
            onStatusMessage("Generate a Recovery Key before exporting.")
            return@rememberLauncherForActivityResult
        }
        backupInProgress = true
        activeBackupJob = coroutineScope.launch {
            try {
                val backupBytes = withContext(ioDispatcher) {
                    val rawKey = BackupCrypto.decodeRecoveryKey(keyDisplay)
                    try {
                        val bytes = onExportBackupBytesWithEpoch?.invoke(rawKey, passphrase, capturedEpoch)
                            ?: onExportBackupBytes(rawKey, passphrase)
                        currentCoroutineContext().ensureActive()
                        check(sessionIsCurrent()) { "Vault unlock session expired" }
                        context.contentResolver.openOutputStream(uri)?.use { it.write(bytes) }
                            ?: error("Unable to open output stream")
                        bytes
                    } finally { rawKey.zeroize() }
                }
                if (sessionIsCurrent()) onStatusMessage("Encrypted LPBK backup exported (${backupBytes.size} bytes).")
            } catch (e: CancellationException) { throw e }
            catch (e: Exception) { if (sessionIsCurrent()) onStatusMessage("Backup export failed: ${e.message}") }
            finally { backupInProgress = false; activeBackupJob = null }
        }
    }

    fun commitPendingMerge(pending: PendingBackupMerge) {
        val commitFn = onCommitBackupMergeWithEpoch ?: return
        val decisions = pending.plan.conflicts.associate { conflict ->
            val selected = draft.pendingMergeDecisions[conflict.conflictId] ?: BackupMergeResolution.KEEP_LOCAL
            val decision = when (selected) {
                BackupMergeResolution.KEEP_LOCAL -> BackupMergeDecision.keepLocal()
                BackupMergeResolution.KEEP_BOTH -> BackupMergeDecision.keepBoth()
                BackupMergeResolution.REPLACE_LOCAL -> BackupMergeDecision.replaceLocal(
                    confirmed = true,
                    originRebindConfirmed = conflict.kind == BackupMergeConflictKind.ORIGIN_DIVERGENCE && originRebindChecked
                )
            }
            conflict.conflictId to decision
        }
        showMergeConfirmDialog = false
        originRebindChecked = false
        backupInProgress = true
        activeBackupJob = coroutineScope.launch {
            try {
                val count = withContext(ioDispatcher) {
                    commitFn(pending, decisions)
                }
                draft.clearPendingMerge()
                if (sessionIsCurrent()) onStatusMessage("Restored $count entries from encrypted backup.")
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (e is IllegalStateException) {
                    draft.clearPendingMerge()
                }
                if (sessionIsCurrent() || e is VaultRepository.UncertainVaultWriteException) {
                    onStatusMessage("Backup restore failed: ${e.message}")
                }
            } finally {
                backupInProgress = false
                activeBackupJob = null
            }
        }
    }

    val importLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        val picker = takePickerResult(BackupPicker.Import)
        onFilePickerActive(false)
        if (picker == null || uri == null) return@rememberLauncherForActivityResult
        val keyInput = draft.importRecoveryKeyInput
        val passphrase = draft.importPassphrase.ifEmpty { null }
        val merge = draft.mergeEntries
        val expectedGen = picker.expectedGeneration
        val capturedSession = session ?: return@rememberLauncherForActivityResult
        val capturedEpoch = capturedSession.epoch
        val prepareMergeFn = if (merge) onPrepareBackupMergeWithEpoch else null
        backupInProgress = true
        activeBackupJob = coroutineScope.launch {
            try {
                if (prepareMergeFn != null) {
                    val staged = withContext(ioDispatcher) {
                        val rawKey = BackupCrypto.decodeRecoveryKey(keyInput)
                        try {
                            val bytes = context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                                ?: error("Unable to read backup file")
                            currentCoroutineContext().ensureActive()
                            prepareMergeFn(bytes, rawKey, passphrase, expectedGen, capturedEpoch)
                        } finally { rawKey.zeroize() }
                    }
                    draft.stagePendingMerge(vault.value.unlockSession, staged)
                } else {
                    val count = withContext(ioDispatcher) {
                        val rawKey = BackupCrypto.decodeRecoveryKey(keyInput)
                        try {
                            val bytes = context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                                ?: error("Unable to read backup file")
                            currentCoroutineContext().ensureActive()
                            onImportBackupBytesWithEpoch?.invoke(bytes, rawKey, passphrase, merge, expectedGen, capturedEpoch)
                                ?: onImportBackupBytes(bytes, rawKey, passphrase, merge, expectedGen)
                        } finally { rawKey.zeroize() }
                    }
                    if (sessionIsCurrent()) onStatusMessage("Restored $count entries from encrypted backup.")
                }
            } catch (e: CancellationException) { throw e }
            catch (e: Exception) {
                if (sessionIsCurrent() || e is VaultRepository.UncertainVaultWriteException)
                    onStatusMessage("Backup restore failed: ${e.message}")
            } finally { backupInProgress = false; activeBackupJob = null }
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
                BackButtonRow(onBack = {
                    if (!backupInProgress) {
                        draft.clearPendingMerge()
                        showMergeConfirmDialog = false
                        originRebindChecked = false
                        subpage = BackupSubpage.HUB
                    }
                })
                if (statusMessage != null) StatusNote(statusMessage)
                Text(strings.exportBackupCardTitle, style = MaterialTheme.typography.headlineSmall)

                Panel {
                    Text(strings.exportStep1Title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    Text(strings.exportStep1Desc, style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant)
                    LocalPassButton(
                        onClick = {
                            if (!controlsEnabled || !sessionIsCurrent()) return@LocalPassButton
                            val raw = BackupCrypto.generateRecoveryKey()
                            try {
                                draft.generatedRecoveryKeyDisplay = BackupCrypto.encodeRecoveryKey(raw)
                            } finally {
                                raw.zeroize()
                            }
                        },
                        enabled = controlsEnabled,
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
                                if (!controlsEnabled || !sessionIsCurrent()) return@LocalPassOutlinedButton
                                val currentKey = draft.generatedRecoveryKeyDisplay ?: return@LocalPassOutlinedButton
                                effectiveClipboardController.copy(currentKey)
                                onStatusMessage(strings.recoveryKeyCopied)
                            },
                            enabled = controlsEnabled
                        ) {
                            Text(strings.copyRecoveryKey)
                        }
                    }
                }

                Panel {
                    Text(strings.exportStep2Title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    OutlinedTextField(
                        value = draft.exportPassphrase,
                        onValueChange = { if (controlsEnabled && sessionIsCurrent()) draft.exportPassphrase = it },
                        enabled = controlsEnabled,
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
                        enabled = pendingPicker == null && !backupInProgress && draft.generatedRecoveryKeyDisplay != null,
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
                BackButtonRow(onBack = {
                    if (!backupInProgress) {
                        draft.clearPendingMerge()
                        showMergeConfirmDialog = false
                        originRebindChecked = false
                        subpage = BackupSubpage.HUB
                    }
                })
                if (statusMessage != null) StatusNote(statusMessage)
                Text(strings.restoreBackupCardTitle, style = MaterialTheme.typography.headlineSmall)

                Panel {
                    OutlinedTextField(
                        value = draft.importRecoveryKeyInput,
                        onValueChange = { if (controlsEnabled && sessionIsCurrent()) draft.importRecoveryKeyInput = it },
                        enabled = controlsEnabled,
                        label = { Text(strings.recoveryKeyHint) },
                        singleLine = false,
                        maxLines = 3,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = draft.importPassphrase,
                        onValueChange = { if (controlsEnabled && sessionIsCurrent()) draft.importPassphrase = it },
                        enabled = controlsEnabled,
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
                        onSelect = { idx ->
                            if (controlsEnabled && sessionIsCurrent()) {
                                val nextMerge = (idx == 0)
                                draft.mergeEntries = nextMerge
                                if (!nextMerge) {
                                    draft.clearPendingMerge()
                                    showMergeConfirmDialog = false
                                    originRebindChecked = false
                                }
                            }
                        },
                        enabled = controlsEnabled
                    )
                    Text(
                        text = if (draft.mergeEntries) strings.restoreMergeDesc else strings.restoreReplaceDesc,
                        style = MaterialTheme.typography.bodySmall,
                        color = if (draft.mergeEntries) colors.onSurfaceVariant else colors.tertiary
                    )
                    LocalPassButton(
                        onClick = {
                            draft.clearPendingMerge()
                            showMergeConfirmDialog = false
                            originRebindChecked = false
                            launchPicker(BackupPicker.Import, session) {
                                importLauncher.launch(arrayOf("*/*"))
                            }
                        },
                        enabled = pendingPicker == null && !backupInProgress && draft.importRecoveryKeyInput.isNotBlank(),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Default.Download, contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        Text(strings.selectLpbkAndRestore)
                    }
                }

                val pendingMerge = draft.pendingMerge
                if (pendingMerge != null) {
                    val plan = pendingMerge.plan
                    val decisions = draft.pendingMergeDecisions
                    val hasSharedLocalTarget = plan.conflicts.map { it.localEntryId }.toSet().size != plan.conflicts.size
                    val replaceConflicts = plan.conflicts.filter {
                        (decisions[it.conflictId] ?: BackupMergeResolution.KEEP_LOCAL) == BackupMergeResolution.REPLACE_LOCAL
                    }
                    val needsOriginRebind = replaceConflicts.any {
                        it.kind == BackupMergeConflictKind.ORIGIN_DIVERGENCE
                    }

                    Panel {
                        Text(strings.mergeReviewTitle, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                        Text(
                            text = strings.mergeSummaryCounts(plan.addCount, plan.unchangedCount, plan.conflicts.size),
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.onSurfaceVariant
                        )

                        if (plan.conflicts.isNotEmpty()) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                LocalPassOutlinedButton(
                                    onClick = {
                                        if (controlsEnabled && sessionIsCurrent()) {
                                            draft.setAllMergeResolutions(BackupMergeResolution.KEEP_LOCAL)
                                        }
                                    },
                                    enabled = controlsEnabled,
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Text(strings.mergeKeepAllLocal)
                                }
                                LocalPassOutlinedButton(
                                    onClick = {
                                        if (controlsEnabled && sessionIsCurrent()) {
                                            draft.setAllMergeResolutions(BackupMergeResolution.REPLACE_LOCAL)
                                        }
                                    },
                                    enabled = controlsEnabled && !hasSharedLocalTarget,
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Text(strings.mergeReplaceAll)
                                }
                            }
                            if (hasSharedLocalTarget) {
                                Text(
                                    text = strings.mergeSharedTargetNote,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = colors.tertiary
                                )
                            }
                        }

                        plan.conflicts.forEach { conflict ->
                            val selected = decisions[conflict.conflictId] ?: BackupMergeResolution.KEEP_LOCAL
                            val options = if (conflict.kind == BackupMergeConflictKind.SAME_ORIGIN_USERNAME) {
                                listOf(
                                    BackupMergeResolution.KEEP_LOCAL to strings.mergeKeepLocal,
                                    BackupMergeResolution.REPLACE_LOCAL to strings.mergeReplaceLocal,
                                    BackupMergeResolution.KEEP_BOTH to strings.mergeKeepBoth
                                )
                            } else {
                                listOf(
                                    BackupMergeResolution.KEEP_LOCAL to strings.mergeKeepLocal,
                                    BackupMergeResolution.REPLACE_LOCAL to strings.mergeReplaceLocal
                                )
                            }
                            val tsLabel = when {
                                conflict.localUpdatedAt > conflict.backupUpdatedAt -> strings.mergeLocalNewer
                                conflict.backupUpdatedAt > conflict.localUpdatedAt -> strings.mergeBackupNewer
                                else -> strings.mergeSameTimestamp
                            }
                            Panel {
                                val originLine = if (conflict.kind == BackupMergeConflictKind.ORIGIN_DIVERGENCE) {
                                    "${conflict.localOrigin} -> ${conflict.backupOrigin}"
                                } else {
                                    conflict.localOrigin
                                }
                                Text(originLine, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                                val userLine = if (conflict.usernameChanged) {
                                    "${conflict.localUsername} -> ${conflict.backupUsername}"
                                } else {
                                    conflict.localUsername
                                }
                                Text(userLine, style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant)
                                Text(tsLabel, style = MaterialTheme.typography.labelSmall, color = colors.tertiary)
                                if (conflict.kind == BackupMergeConflictKind.ORIGIN_DIVERGENCE) {
                                    Text(strings.mergeOriginChangedBadge, style = MaterialTheme.typography.bodySmall, color = colors.error)
                                } else if (conflict.usernameChanged) {
                                    Text(strings.mergeUsernameChangedBadge, style = MaterialTheme.typography.bodySmall, color = colors.error)
                                }
                                if (conflict.localHasHistory) {
                                    Text(strings.mergeHasHistoryBadge, style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant)
                                }
                                if (conflict.localHasNativeAppBinding) {
                                    Text(strings.mergeHasBindingBadge, style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant)
                                }
                                LocalPassSegmentedControl(
                                    options = options.map { it.second },
                                    selectedIndex = options.indexOfFirst { it.first == selected }.coerceAtLeast(0),
                                    onSelect = { idx ->
                                        if (controlsEnabled && sessionIsCurrent()) {
                                            draft.setMergeResolution(conflict.conflictId, options[idx].first)
                                        }
                                    },
                                    enabled = controlsEnabled
                                )
                            }
                        }

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            LocalPassOutlinedButton(
                                onClick = {
                                    draft.clearPendingMerge()
                                    showMergeConfirmDialog = false
                                    originRebindChecked = false
                                },
                                enabled = controlsEnabled,
                                modifier = Modifier.weight(1f)
                            ) {
                                Text(strings.mergeCancelButton)
                            }
                            LocalPassButton(
                                onClick = {
                                    if (!controlsEnabled || !sessionIsCurrent()) return@LocalPassButton
                                    if (replaceConflicts.isNotEmpty()) {
                                        originRebindChecked = false
                                        showMergeConfirmDialog = true
                                    } else {
                                        commitPendingMerge(pendingMerge)
                                    }
                                },
                                enabled = controlsEnabled,
                                modifier = Modifier.weight(1f)
                            ) {
                                Text(strings.mergeCommitButton)
                            }
                        }
                    }

                    if (showMergeConfirmDialog && replaceConflicts.isNotEmpty()) {
                        SecureAlertDialog(
                            onDismissRequest = { showMergeConfirmDialog = false; originRebindChecked = false },
                            onRemask = { showMergeConfirmDialog = false; originRebindChecked = false },
                            title = { Text(strings.mergeConfirmTitle) },
                            text = {
                                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Text(strings.mergeConfirmDesc(replaceConflicts.size))
                                    if (needsOriginRebind) {
                                        Row(verticalAlignment = Alignment.CenterVertically) {
                                            Checkbox(
                                                checked = originRebindChecked,
                                                onCheckedChange = { originRebindChecked = it }
                                            )
                                            Text(
                                                strings.mergeConfirmOriginRebind,
                                                style = MaterialTheme.typography.bodySmall
                                            )
                                        }
                                    }
                                }
                            },
                            confirmButton = {
                                LocalPassButton(
                                    onClick = { commitPendingMerge(pendingMerge) },
                                    enabled = !needsOriginRebind || originRebindChecked
                                ) {
                                    Text(strings.mergeConfirmAction)
                                }
                            },
                            dismissButton = {
                                LocalPassOutlinedButton(
                                    onClick = { showMergeConfirmDialog = false; originRebindChecked = false }
                                ) {
                                    Text(strings.mergeCancelButton)
                                }
                            }
                        )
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
