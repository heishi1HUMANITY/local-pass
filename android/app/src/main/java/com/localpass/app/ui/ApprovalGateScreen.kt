package com.localpass.app.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.localpass.app.protocol.CanonicalOrigin
import com.localpass.app.protocol.FillAction

data class PendingApprovalUiModel(
    val requestIdHex: String,
    val pcName: String,
    val rawOrigin: String,
    val rawTopLevelOrigin: String,
    val canonicalOrigin: CanonicalOrigin?,
    val isCrossOrigin: Boolean,
    val action: FillAction,
    val rejectionReason: String? = null
)

/**
 * Per-request Biometric Approval Gate screen.
 * Displays PC name, full canonical origin, Punycode/IDN homograph warning banner,
 * cross-origin iframe warning, and triggers BiometricPrompt CryptoObject release
 * for a single credential only.
 */
@Composable
fun ApprovalGateScreen(
    request: PendingApprovalUiModel,
    onApproveWithBiometric: () -> Unit,
    onDeny: () -> Unit,
    modifier: Modifier = Modifier
) {
    val canApprove = !request.isCrossOrigin &&
        request.canonicalOrigin != null &&
        request.rejectionReason == null

    Surface(
        modifier = modifier.fillMaxSize(),
        color = MaterialTheme.colorScheme.background
    ) {
        Column(Modifier.safeDrawingPadding()) {
            LocalPassBrandBar()
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.TopCenter) {
                ApprovalDetails(request, canApprove, onApproveWithBiometric, onDeny)
            }
        }
    }
}

@Composable
private fun ApprovalDetails(
    request: PendingApprovalUiModel,
    canApprove: Boolean,
    onApproveWithBiometric: () -> Unit,
    onDeny: () -> Unit
) {
    Column(
        modifier = Modifier
            .widthIn(max = 560.dp)
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            IconTile(Icons.Outlined.Lock)
            Text(
                text = "Approve autofill",
                style = MaterialTheme.typography.headlineMedium
            )
        }

        if (request.isCrossOrigin || request.rejectionReason != null) {
            Card(
                colors = CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.errorContainer
                ),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.error),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = Icons.Default.Warning,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.error
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = "Request blocked",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onErrorContainer
                        )
                    }
                    Text(
                        text = request.rejectionReason
                            ?: "Embedded frame origin (${request.rawOrigin}) does not match top-level tab (${request.rawTopLevelOrigin}).",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onErrorContainer
                    )
                }
            }
        }

        if (request.canonicalOrigin?.idnWarning == true) {
            Card(
                colors = CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.tertiaryContainer
                ),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.tertiary),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = Icons.Default.Warning,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.tertiary
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = "Punycode / IDN Homograph Warning",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onTertiaryContainer
                        )
                    }
                    Text(
                        text = "This domain contains internationalized labels (xn--). Verify the raw ASCII Punycode host carefully:",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onTertiaryContainer
                    )
                    Text(
                        text = "Raw Punycode: ${request.canonicalOrigin.asciiHost}",
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onTertiaryContainer
                    )
                    Text(
                        text = "Display IDN:  ${request.canonicalOrigin.unicodeHost}",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onTertiaryContainer
                    )
                }
            }
        }

        Panel {
            DetailRow(
                label = "Target origin",
                value = request.canonicalOrigin?.canonicalString ?: request.rawOrigin,
                monospace = true
            )
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            DetailRow(label = "Requesting PC", value = request.pcName)
            DetailRow(
                label = "Requested Action",
                value = when (request.action) {
                    FillAction.LOGIN -> "Release Single Login Credential"
                    FillAction.TOTP -> "Release Single TOTP Code"
                }
            )
            DetailRow(
                label = "Top-Level Tab",
                value = request.rawTopLevelOrigin,
                monospace = true
            )
            DetailRow(
                label = "Release Scope",
                value = "Single credential only (ephemeral TTL <= 5s)",
                monospace = false
            )
        }

        Spacer(modifier = Modifier.height(8.dp))

        Row(
            modifier = Modifier.fillMaxWidth().height(IntrinsicSize.Min),
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            OutlinedButton(
                shape = MaterialTheme.shapes.extraSmall,
                onClick = onDeny,
                modifier = Modifier.weight(1f).fillMaxHeight()
            ) {
                Text("Deny")
            }

            LocalPassButton(
                onClick = onApproveWithBiometric,
                enabled = canApprove,
                modifier = Modifier.weight(1.4f).fillMaxHeight()
            ) {
                Icon(
                    imageVector = Icons.Outlined.Fingerprint,
                    contentDescription = null
                )
                Spacer(Modifier.width(8.dp))
                Text("Approve")
            }
        }
    }
}

@Composable
private fun DetailRow(
    label: String,
    value: String,
    monospace: Boolean = false
) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodyLarge,
            fontFamily = if (monospace) FontFamily.Monospace else null,
            fontWeight = FontWeight.Medium
        )
    }
}
