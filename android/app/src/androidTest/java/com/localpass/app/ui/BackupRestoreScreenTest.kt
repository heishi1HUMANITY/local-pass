package com.localpass.app.ui

import android.net.Uri
import androidx.activity.ComponentActivity
import androidx.activity.compose.LocalActivityResultRegistryOwner
import androidx.activity.result.ActivityResultRegistry
import androidx.activity.result.ActivityResultRegistryOwner
import androidx.activity.result.contract.ActivityResultContract
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.text.AnnotatedString
import androidx.core.app.ActivityOptionsCompat
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.localpass.app.VaultSessionState
import com.localpass.app.VaultUnlockSession
import kotlinx.coroutines.flow.MutableStateFlow
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class BackupRestoreScreenTest {
    @get:Rule
    val compose = createAndroidComposeRule<ComponentActivity>()

    @Test
    fun lockClearsSecretsAndRejectsPickerResultInNextSession() {
        val vault = MutableStateFlow(VaultSessionState(true, VaultUnlockSession(), false, emptyList(), 0L))
        val statuses = mutableListOf<String>()
        val pickerTransitions = mutableListOf<Boolean>()
        val registry = object : ActivityResultRegistry() {
            var launchedRequestCode: Int? = null

            override fun <I, O> onLaunch(
                requestCode: Int,
                contract: ActivityResultContract<I, O>,
                input: I,
                options: ActivityOptionsCompat?
            ) {
                launchedRequestCode = requestCode
            }
        }
        val registryOwner = object : ActivityResultRegistryOwner {
            override val activityResultRegistry = registry
        }
        compose.setContent {
            CompositionLocalProvider(LocalActivityResultRegistryOwner provides registryOwner) {
                MaterialTheme {
                    BackupRestoreScreen(
                        vault = vault,
                        statusMessage = null,
                        onExportBackupBytes = { _, _ -> error("Unexpected export") },
                        currentGeneration = { 0L },
                        onImportBackupBytes = { _, _, _, _, _ -> error("Unexpected restore") },
                        onStatusMessage = { statuses += it },
                        onFilePickerActive = { pickerTransitions += it }
                    )
                }
            }
        }

        val generate = compose.onNodeWithText("Generate New 256-bit Recovery Key")
        val copyKey = compose.onNodeWithText("Copy Recovery Key")
        val exportPassphrase = compose.onNodeWithText("Optional Passphrase (Argon2id)")
        val importKey = compose.onNodeWithText("56-char Recovery Key (XXXX-XXXX-...)")
        val importPassphrase = compose.onNodeWithText("Backup Passphrase (if set)")
        val export = compose.onNodeWithText("Export .lpbk via SAF")

        generate.performScrollTo().performClick()
        copyKey.assertExists()
        exportPassphrase.performScrollTo().performTextInput("export secret")
        importKey.performScrollTo().performTextInput("entered recovery key")
        importPassphrase.performScrollTo().performTextInput("import secret")
        export.performScrollTo().performClick()

        compose.runOnIdle { vault.value = vault.value.copy(unlockSession = null) }
        compose.onNodeWithText("Unlock your vault on the Vault tab before exporting or restoring backups.")
            .assertExists()
        listOf(generate, copyKey, exportPassphrase, importKey, importPassphrase).forEach {
            it.assertDoesNotExist()
        }

        compose.runOnIdle { vault.value = vault.value.copy(unlockSession = VaultUnlockSession()) }
        val emptyText = SemanticsMatcher.expectValue(SemanticsProperties.EditableText, AnnotatedString(""))
        listOf(exportPassphrase, importKey, importPassphrase).forEach { it.assert(emptyText) }
        copyKey.assertDoesNotExist()

        // A fresh key and passphrase must never be used to finish the earlier export.
        generate.performScrollTo().performClick()
        compose.runOnIdle {
            registry.dispatchResult(checkNotNull(registry.launchedRequestCode), Uri.parse("content://test/old-backup"))
            assertEquals(listOf(true, false), pickerTransitions)
            assertEquals(emptyList<String>(), statuses)
        }
        compose.onNodeWithText("Select .lpbk File & Restore").assertIsNotEnabled()
    }
}
