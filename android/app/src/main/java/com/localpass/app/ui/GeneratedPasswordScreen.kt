package com.localpass.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Checkbox
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Slider
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.key
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.localpass.app.crypto.CharacterClassPolicy
import com.localpass.app.crypto.PasswordGenerationPolicy
import com.localpass.app.crypto.PasswordGenerator
import com.localpass.app.crypto.PolicyValidationResult
import com.localpass.app.save.GeneratedDraftUiState
import com.localpass.app.save.RevealPanel
import com.localpass.app.save.SaveRevealController
import com.localpass.app.vault.VaultRepository
import kotlin.math.roundToInt

/**
 * Protected local password generator screen.
 * Render only while the runtime holds SensitiveSurfaceCoordinator.Kind.GENERATED_EDITOR.
 */
@Composable
internal fun GeneratedPasswordScreen(
    state: GeneratedDraftUiState,
    revealController: SaveRevealController,
    onPolicyChange: (PasswordGenerationPolicy) -> Unit,
    onUseInDraft: () -> Unit,
    onRegenerate: () -> Unit,
    onDiscard: () -> Unit,
    onSaveWithBiometric: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    DisposableEffect(lifecycle, revealController) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_PAUSE || event == Lifecycle.Event.ON_STOP) {
                revealController.remask()
            }
        }
        lifecycle.addObserver(observer)
        onDispose {
            lifecycle.removeObserver(observer)
            revealController.remask()
        }
    }

    val strings = LocalAppStrings.current
    val metadata = state.metadata
    val policy = state.policy
    val validation = state.policyValidation

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text(strings.genTitle, style = MaterialTheme.typography.headlineMedium)

        Text(strings.genServiceLabel, style = MaterialTheme.typography.labelMedium)
        Text("\u2068${metadata.origin.canonicalString}\u2069", fontFamily = FontFamily.Monospace)
        if (metadata.origin.idnWarning) {
            Text(
                strings.genIdnWarning,
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodySmall
            )
        }

        Text(strings.genAccountLabel, style = MaterialTheme.typography.labelMedium)
        Text("\u2068${metadata.username}\u2069")

        Text(strings.genOperationLabel, style = MaterialTheme.typography.labelMedium)
        Text(
            if (metadata.mode == VaultRepository.GeneratedWriteMode.CREATE) strings.genOpCreate
            else strings.genOpReplace
        )

        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        Text(strings.genCandidateTitle, style = MaterialTheme.typography.titleMedium)
        Text(
            strings.genCandidateDesc,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )

        key(state.operationId, state.revision, state.preview, revealController) {
            AndroidView(
                factory = { RevealPanel(it, revealController, state.preview) },
                modifier = Modifier.fillMaxWidth().clearAndSetSemantics { }
            )
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            LocalPassButton(
                onClick = {
                    revealController.remask()
                    onUseInDraft()
                },
                enabled = state.hasCandidate && !state.usedInDraft && !state.biometricInProgress,
                modifier = Modifier.weight(1f)
            ) {
                Text(if (state.usedInDraft) strings.genUsingInDraft else strings.genUseInDraft)
            }
            LocalPassOutlinedButton(
                onClick = {
                    revealController.remask()
                    onRegenerate()
                },
                enabled = validation is PolicyValidationResult.Valid && !state.biometricInProgress,
                modifier = Modifier.weight(1f)
            ) {
                Text(strings.genRegenerate)
            }
        }

        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        Text(strings.genPolicyTitle(policy.length), style = MaterialTheme.typography.titleMedium)
        Slider(
            value = policy.length.toFloat(),
            onValueChange = { value ->
                onPolicyChange(policy.copy(length = value.roundToInt().coerceIn(
                    PasswordGenerationPolicy.MIN_LENGTH,
                    PasswordGenerationPolicy.MAX_LENGTH
                )))
            },
            valueRange = PasswordGenerationPolicy.MIN_LENGTH.toFloat()..PasswordGenerationPolicy.MAX_LENGTH.toFloat(),
            enabled = !state.biometricInProgress
        )

        ClassPolicyRow(
            label = strings.genUpperLabel,
            classPolicy = policy.uppercase,
            enabled = !state.biometricInProgress,
            onChange = { onPolicyChange(policy.copy(uppercase = it)) }
        )
        ClassPolicyRow(
            label = strings.genLowerLabel,
            classPolicy = policy.lowercase,
            enabled = !state.biometricInProgress,
            onChange = { onPolicyChange(policy.copy(lowercase = it)) }
        )
        ClassPolicyRow(
            label = strings.genDigitsLabel,
            classPolicy = policy.digits,
            enabled = !state.biometricInProgress,
            onChange = { onPolicyChange(policy.copy(digits = it)) }
        )
        ClassPolicyRow(
            label = strings.genSymbolsLabel,
            classPolicy = policy.symbols,
            enabled = !state.biometricInProgress,
            onChange = { onPolicyChange(policy.copy(symbols = it)) }
        )

        OutlinedTextField(
            value = policy.excludedChars,
            onValueChange = { raw ->
                onPolicyChange(policy.copy(excludedChars = PasswordGenerator.sanitizeExclusions(raw)))
            },
            label = { Text(strings.genExcludeLabel) },
            singleLine = true,
            enabled = !state.biometricInProgress,
            modifier = Modifier.fillMaxWidth()
        )

        val requiredSummary = buildList {
            if (policy.uppercase.required) add(strings.genUpperLabel)
            if (policy.lowercase.required) add(strings.genLowerLabel)
            if (policy.digits.required) add(strings.genDigitsLabel)
            if (policy.symbols.required) add(strings.genSymbolsLabel)
        }.ifEmpty { listOf(strings.genNone) }.joinToString(", ")

        when (validation) {
            is PolicyValidationResult.Valid -> {
                Text(
                    "Length: ${policy.length} | Strength: ${validation.strengthBits} bits (${validation.alphabetSize} chars)",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.primary
                )
                Text(
                    "Required: $requiredSummary",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Text(
                    "Alphabet: ${String(validation.alphabet)}",
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            is PolicyValidationResult.Invalid -> {
                Text(
                    validation.reason,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
            }
        }

        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        Text(
            strings.genSaveNote,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )

        LocalPassButton(
            onClick = {
                revealController.remask()
                onSaveWithBiometric()
            },
            enabled = metadata.origin.scheme == "https" &&
                state.hasCandidate &&
                state.usedInDraft &&
                validation is PolicyValidationResult.Valid &&
                !state.biometricInProgress,
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(strings.genSaveButton)
        }

        LocalPassOutlinedButton(
            onClick = {
                revealController.remask()
                onDiscard()
            },
            enabled = !state.biometricInProgress,
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(strings.genDiscardButton)
        }
    }
}

@Composable
private fun ClassPolicyRow(
    label: String,
    classPolicy: CharacterClassPolicy,
    enabled: Boolean,
    onChange: (CharacterClassPolicy) -> Unit,
) {
    val strings = LocalAppStrings.current
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(label, modifier = Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(strings.genAllowLabel, style = MaterialTheme.typography.labelSmall)
            Switch(
                checked = classPolicy.enabled,
                enabled = enabled,
                onCheckedChange = { allow ->
                    onChange(classPolicy.copy(enabled = allow, required = if (allow) classPolicy.required else false))
                }
            )
            Checkbox(
                checked = classPolicy.required,
                enabled = enabled && classPolicy.enabled,
                onCheckedChange = { req ->
                    onChange(classPolicy.copy(required = req))
                }
            )
            Text(strings.genReqLabel, style = MaterialTheme.typography.labelSmall)
        }
    }
}
