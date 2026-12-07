package com.localpass.app.ui

import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.tooling.preview.Preview
import com.localpass.app.VaultSessionState
import com.localpass.app.VaultUnlockSession
import com.localpass.app.vault.NativeAppBinding
import com.localpass.app.vault.PairedPcRecord
import com.localpass.app.vault.VaultEntryMetadata
import kotlinx.coroutines.flow.MutableStateFlow

private val sampleEntries = listOf(
    VaultEntryMetadata(
        entryId = "e1",
        canonicalOrigin = "https://accounts.example.com",
        allowSubdomains = true,
        username = "alex@example.com",
        hasTotp = true,
        createdAt = 1_765_000_000L,
        updatedAt = 1_765_100_000L,
        nativeAppBinding = NativeAppBinding("com.example.auth", setOf("00".repeat(32)))
    ),
    VaultEntryMetadata(
        entryId = "e2",
        canonicalOrigin = "https://git.studio.local",
        allowSubdomains = false,
        username = "iwann-dev",
        hasTotp = false,
        createdAt = 1_765_000_000L,
        updatedAt = 1_765_050_000L,
        nativeAppBinding = null
    )
)

private val samplePcs = listOf(
    PairedPcRecord(
        pcId = "pc-7f3a91c2",
        pcName = "Studio Laptop",
        pcPub = ByteArray(32) { 1 },
        pairedAtEpochSec = 1_765_000_000L,
        lastEndpoint = "192.168.1.24:48210"
    )
)

@Preview(showBackground = true, widthDp = 390, heightDp = 780)
@Composable
fun OnboardingStep1Preview() {
    CompositionLocalProvider(LocalAppStrings provides JapaneseStrings) {
        LocalPassTheme(darkTheme = true) {
            OnboardingScreen(
                isVaultInitialized = false,
                pairedPcCount = 0,
                vaultOperationInProgress = false,
                onCreateVault = {},
                onRecoverVault = null,
                onPairPcNow = {},
                onEnableAutofill = {},
                onFinish = {}
            )
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 780)
@Composable
fun VaultLockedDarkPreview() {
    CompositionLocalProvider(LocalAppStrings provides EnglishStrings) {
        LocalPassTheme(darkTheme = true) {
            LocalPassScaffold(activeTab = 0, onSelectTab = {}) {
                VaultScreen(
                    isInitialized = true,
                    isUnlocked = false,
                    isStrongBoxBacked = true,
                    entries = emptyList(),
                    statusMessage = null,
                    onUnlockVault = {},
                    onLockVault = {},
                    currentGeneration = { 1L },
                    onAddEntry = { _, _, _, _, _, _ -> true },
                    onDeleteEntry = {},
                    onBindEntry = {}
                )
            }
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 780)
@Composable
fun VaultLockedLightPreview() {
    CompositionLocalProvider(LocalAppStrings provides EnglishStrings) {
        LocalPassTheme(darkTheme = false) {
            LocalPassScaffold(activeTab = 0, onSelectTab = {}) {
                VaultScreen(
                    isInitialized = true,
                    isUnlocked = false,
                    isStrongBoxBacked = true,
                    entries = emptyList(),
                    statusMessage = null,
                    onUnlockVault = {},
                    onLockVault = {},
                    currentGeneration = { 1L },
                    onAddEntry = { _, _, _, _, _, _ -> true },
                    onDeleteEntry = {},
                    onBindEntry = {}
                )
            }
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 780)
@Composable
fun VaultUnlockedPreview() {
    CompositionLocalProvider(LocalAppStrings provides JapaneseStrings) {
        LocalPassTheme(darkTheme = true) {
            LocalPassScaffold(activeTab = 0, onSelectTab = {}) {
                VaultScreen(
                    isInitialized = true,
                    isUnlocked = true,
                    isStrongBoxBacked = true,
                    entries = sampleEntries,
                    statusMessage = null,
                    onUnlockVault = {},
                    onLockVault = {},
                    currentGeneration = { 1L },
                    onAddEntry = { _, _, _, _, _, _ -> true },
                    onDeleteEntry = {},
                    onBindEntry = {}
                )
            }
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 780)
@Composable
fun LoginDetailPreview() {
    CompositionLocalProvider(LocalAppStrings provides JapaneseStrings) {
        LocalPassTheme(darkTheme = true) {
            LocalPassScaffold(activeTab = 0, onSelectTab = {}) {
                VaultScreen(
                    isInitialized = true,
                    isUnlocked = true,
                    isStrongBoxBacked = true,
                    entries = sampleEntries,
                    statusMessage = null,
                    onUnlockVault = {},
                    onLockVault = {},
                    currentGeneration = { 1L },
                    onAddEntry = { _, _, _, _, _, _ -> true },
                    onDeleteEntry = {},
                    onBindEntry = {},
                    initialSubpage = VaultSubpage.DETAIL,
                    initialSelectedEntryId = "e1"
                )
            }
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 780)
@Composable
fun DevicesHubPreview() {
    CompositionLocalProvider(LocalAppStrings provides EnglishStrings) {
        LocalPassTheme(darkTheme = true) {
            LocalPassScaffold(activeTab = 1, onSelectTab = {}) {
                QrPairingScreen(
                    pairedPcs = samplePcs,
                    pendingHandshake = null,
                    pairingStatus = null,
                    onQrScanned = {},
                    onConfirmSas = {},
                    onCancelSas = {},
                    onRemovePc = {}
                )
            }
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 780)
@Composable
fun BackupRestoreSubpagePreview() {
    val flow = MutableStateFlow(VaultSessionState(true, VaultUnlockSession(), true, sampleEntries, 1L))
    CompositionLocalProvider(LocalAppStrings provides JapaneseStrings) {
        LocalPassTheme(darkTheme = true) {
            LocalPassScaffold(activeTab = 2, onSelectTab = {}) {
                BackupRestoreScreen(
                    vault = flow,
                    statusMessage = null,
                    onExportBackupBytes = { _, _ -> ByteArray(0) },
                    currentGeneration = { 1L },
                    onImportBackupBytes = { _, _, _, _, _ -> 0 },
                    onStatusMessage = {},
                    onFilePickerActive = {},
                    initialSubpage = BackupSubpage.RESTORE
                )
            }
        }
    }
}

@Preview(showBackground = true, widthDp = 390, heightDp = 780)
@Composable
fun SettingsScreenPreview() {
    CompositionLocalProvider(LocalAppStrings provides JapaneseStrings) {
        LocalPassTheme(darkTheme = true) {
            LocalPassScaffold(activeTab = 3, onSelectTab = {}) {
                SettingsScreen(
                    language = AppLanguage.JA,
                    onSelectLanguage = {},
                    backgroundListening = true,
                    pcSaveEnabled = true,
                    browserSaveEnabled = true,
                    experimentalBle = false,
                    allowDevLocalhost = false,
                    onSetBackgroundListening = {},
                    onSetPcSaveEnabled = {},
                    onSetBrowserSaveEnabled = {},
                    onSetExperimentalBle = {},
                    onSetDevLocalhost = {},
                    onEnableAutofill = {},
                    onReplayTutorial = {}
                )
            }
        }
    }
}
