package com.localpass.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.requiredSize
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

@Composable
internal fun OnboardingScreen(
    isVaultInitialized: Boolean,
    pairedPcCount: Int,
    vaultOperationInProgress: Boolean,
    onCreateVault: () -> Unit,
    onRecoverVault: (() -> Unit)?,
    onPairPcNow: () -> Unit,
    onEnableAutofill: () -> Unit,
    onFinish: () -> Unit,
    statusMessage: String? = null,
    initialStep: Int = 1,
    modifier: Modifier = Modifier
) {
    var step by rememberSaveable { mutableIntStateOf(initialStep.coerceIn(1, 4)) }
    val strings = LocalAppStrings.current
    val colors = MaterialTheme.colorScheme

    LaunchedEffect(isVaultInitialized) {
        if (step == 2 && isVaultInitialized) {
            step = 3
        }
    }

    Scaffold(
        modifier = modifier.fillMaxSize(),
        topBar = { LocalPassBrandBar(Modifier.statusBarsPadding()) }
    ) { insets ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(insets)
                .navigationBarsPadding(),
            contentAlignment = Alignment.TopCenter
        ) {
            Column(
                modifier = Modifier
                    .widthIn(max = 560.dp)
                    .fillMaxSize()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 20.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "0$step / 04",
                        style = MaterialTheme.typography.labelMedium,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.secondary
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        for (i in 1..4) {
                            Surface(
                                modifier = Modifier
                                    .width(if (i == step) 24.dp else 6.dp)
                                    .height(6.dp),
                                shape = RoundedCornerShape(999.dp),
                                color = if (i == step) colors.primary else colors.outlineVariant
                            ) {}
                        }
                    }
                }

                if (statusMessage != null) {
                    StatusNote(statusMessage)
                }

                when (step) {
                    1 -> {
                        FeaturePanel(
                            title = strings.onboardingWelcomeTitle,
                            description = strings.onboardingWelcomeDesc,
                            artwork = { FeatureMark(Modifier.requiredSize(107.dp)) }
                        ) {
                            if (onRecoverVault != null) {
                                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    LocalPassButton(
                                        onClick = { step = if (isVaultInitialized) 3 else 2 },
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Icon(Icons.Outlined.Fingerprint, contentDescription = null)
                                        Spacer(Modifier.width(8.dp))
                                        Text(strings.onboardingSetUpVault)
                                    }
                                    LocalPassOutlinedButton(
                                        onClick = onRecoverVault,
                                        enabled = !vaultOperationInProgress,
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Text(strings.recoverFromBackup)
                                    }
                                }
                            } else {
                                LocalPassButton(
                                    onClick = { step = if (isVaultInitialized) 3 else 2 },
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Icon(Icons.Outlined.Fingerprint, contentDescription = null)
                                    Spacer(Modifier.width(8.dp))
                                    Text(strings.onboardingSetUpVault)
                                }
                            }
                        }
                    }

                    2 -> {
                        Text(strings.onboardingCreateTitle, style = MaterialTheme.typography.headlineMedium)
                        Text(
                            strings.onboardingCreateDesc,
                            style = MaterialTheme.typography.bodyMedium,
                            color = colors.onSurfaceVariant
                        )
                        Spacer(Modifier.weight(1f, fill = false))
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            LocalPassButton(
                                onClick = onCreateVault,
                                enabled = !vaultOperationInProgress,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Icon(Icons.Outlined.Fingerprint, contentDescription = null)
                                Spacer(Modifier.width(8.dp))
                                Text(strings.createVault)
                            }
                            LocalPassOutlinedButton(
                                onClick = { step = 1 },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(strings.back)
                            }
                        }
                    }

                    3 -> {
                        Text(strings.onboardingPairTitle, style = MaterialTheme.typography.headlineMedium)
                        Text(
                            strings.onboardingPairDesc,
                            style = MaterialTheme.typography.bodyMedium,
                            color = colors.onSurfaceVariant
                        )
                        if (pairedPcCount > 0) {
                            Panel {
                                Text(
                                    text = strings.pairedDevicesCount(pairedPcCount),
                                    style = MaterialTheme.typography.titleMedium
                                )
                            }
                        }
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            LocalPassButton(
                                onClick = onPairPcNow,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Icon(Icons.Outlined.QrCodeScanner, contentDescription = null)
                                Spacer(Modifier.width(8.dp))
                                Text(strings.onboardingPairNow)
                            }
                            LocalPassOutlinedButton(
                                onClick = { step = 4 },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(strings.onboardingSkip)
                            }
                        }
                    }

                    else -> {
                        Text(strings.onboardingReadyTitle, style = MaterialTheme.typography.headlineMedium)
                        Text(
                            strings.onboardingReadyDesc,
                            style = MaterialTheme.typography.bodyMedium,
                            color = colors.onSurfaceVariant
                        )
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            LocalPassButton(
                                onClick = onFinish,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(strings.onboardingOpenVault)
                            }
                            LocalPassOutlinedButton(
                                onClick = onEnableAutofill,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(strings.setupAndroidAutofill)
                            }
                        }
                    }
                }
            }
        }
    }
}
