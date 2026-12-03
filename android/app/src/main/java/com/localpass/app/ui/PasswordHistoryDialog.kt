package com.localpass.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle

data class PasswordHistoryItem(
    val pinned: Boolean,
    val recentIndex: Int?,
    val replacedAtEpochSec: Long
)

@Composable
fun PasswordHistoryDialog(
    origin: String,
    username: String,
    items: List<PasswordHistoryItem>,
    busy: Boolean,
    onRestore: (PasswordHistoryItem) -> Unit,
    onResetHistory: () -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        title = { Text("Password history") },
        text = {
            Column(
                modifier = Modifier.heightIn(max = 360.dp).verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(origin, style = MaterialTheme.typography.bodyMedium, fontFamily = FontFamily.Monospace)
                Text(username, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                if (items.isEmpty()) {
                    Text(
                        "No previous passwords are stored for this login.",
                        style = MaterialTheme.typography.bodyMedium
                    )
                } else {
                    Text(
                        "Restoring a previous password or resetting history requires fresh biometric confirmation.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    items.forEach { item ->
                        val title = if (item.pinned) {
                            "Pinned original password"
                        } else {
                            "Recent replaced password #${(item.recentIndex ?: 0) + 1}"
                        }
                        val timestamp = formatReplacedAt(item.replacedAtEpochSec)
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(title, style = MaterialTheme.typography.titleSmall)
                                Text(
                                    "Replaced $timestamp",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            OutlinedButton(
                                onClick = { onRestore(item) },
                                enabled = !busy
                            ) {
                                Text("Restore")
                            }
                        }
                    }
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    OutlinedButton(
                        onClick = onResetHistory,
                        enabled = !busy,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Reset history")
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss, enabled = !busy) {
                Text("Close")
            }
        },
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn)
    )
}

private fun formatReplacedAt(epochSec: Long): String {
    val formatter = DateTimeFormatter.ofLocalizedDateTime(FormatStyle.MEDIUM)
        .withZone(ZoneId.systemDefault())
    return formatter.format(Instant.ofEpochSecond(epochSec))
}
