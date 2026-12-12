package com.localpass.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.KeyboardArrowRight
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp

@Composable
internal fun SettingsScreen(
    language: AppLanguage,
    onSelectLanguage: (AppLanguage) -> Unit,
    backgroundListening: Boolean,
    pcSaveEnabled: Boolean,
    browserSaveEnabled: Boolean,
    experimentalBle: Boolean,
    allowDevLocalhost: Boolean,
    onSetBackgroundListening: (Boolean) -> Unit,
    onSetPcSaveEnabled: (Boolean) -> Unit,
    onSetBrowserSaveEnabled: (Boolean) -> Unit,
    onSetExperimentalBle: (Boolean) -> Unit,
    onSetDevLocalhost: (Boolean) -> Unit,
    onEnableAutofill: () -> Unit,
    onReplayTutorial: () -> Unit,
    statusMessage: String? = null,
    modifier: Modifier = Modifier,
    browserSaveSupported: Boolean = false,
) {
    val strings = LocalAppStrings.current
    val colors = MaterialTheme.colorScheme
    var showLanguageDialog by remember { mutableStateOf(false) }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 20.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item {
            Text(strings.settingsTitle, style = MaterialTheme.typography.headlineMedium)
        }

        if (statusMessage != null) {
            item { StatusNote(statusMessage) }
        }

        item {
            Panel(onClick = { showLanguageDialog = true }) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(strings.languageLabel, style = MaterialTheme.typography.titleMedium)
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            language.nativeLabel,
                            style = MaterialTheme.typography.bodyMedium,
                            color = colors.secondary
                        )
                        Icon(
                            Icons.AutoMirrored.Outlined.KeyboardArrowRight,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp),
                            tint = colors.onSurfaceVariant
                        )
                    }
                }
            }
        }

        item {
            Panel {
                LocalPassOutlinedButton(
                    onClick = onEnableAutofill,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(strings.setupAndroidAutofill)
                }
                HorizontalDivider(color = colors.outlineVariant)
                SettingSwitchRow(strings.backgroundListening, strings.backgroundListeningDesc, backgroundListening, onSetBackgroundListening)
                HorizontalDivider(color = colors.outlineVariant)
                SettingSwitchRow(strings.pcSave, strings.pcSaveDesc, pcSaveEnabled, onSetPcSaveEnabled)
                HorizontalDivider(color = colors.outlineVariant)
                SettingSwitchRow(
                    strings.browserSave,
                    if (browserSaveSupported) strings.browserSaveDesc else strings.browserSaveUnsupportedDesc,
                    browserSaveEnabled && browserSaveSupported,
                    onSetBrowserSaveEnabled,
                    enabled = browserSaveSupported,
                )
                HorizontalDivider(color = colors.outlineVariant)
                SettingSwitchRow(strings.experimentalBle, strings.experimentalBleDesc, experimentalBle, onSetExperimentalBle)
                HorizontalDivider(color = colors.outlineVariant)
                SettingSwitchRow(strings.localhostDev, strings.localhostDevDesc, allowDevLocalhost, onSetDevLocalhost)
            }
        }

        if (allowDevLocalhost) {
            item {
                Text(
                    strings.devModeActiveWarning,
                    style = MaterialTheme.typography.labelMedium,
                    color = colors.error
                )
            }
        }

        item {
            LocalPassOutlinedButton(
                onClick = onReplayTutorial,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(strings.replayTutorial)
            }
        }
    }

    if (showLanguageDialog) {
        LocalPassSelectionDialog(
            title = strings.languageLabel,
            options = AppLanguage.entries.map { it to it.nativeLabel },
            selected = language,
            onSelect = { chosen ->
                showLanguageDialog = false
                onSelectLanguage(chosen)
            },
            onDismiss = { showLanguageDialog = false }
        )
    }
}

@Composable
private fun SettingSwitchRow(
    title: String,
    description: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    enabled: Boolean = true,
) {
    val dim = if (enabled) 1f else 0.38f
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .toggleable(value = checked, enabled = enabled, role = Role.Switch, onValueChange = onCheckedChange)
            .padding(vertical = 4.dp),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurface.copy(alpha = dim))
            Text(description, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = dim))
        }
        Switch(checked = checked, onCheckedChange = null, enabled = enabled)
    }
}
