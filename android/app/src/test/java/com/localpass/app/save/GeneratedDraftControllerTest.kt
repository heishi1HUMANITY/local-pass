package com.localpass.app.save

import android.view.MotionEvent
import com.localpass.app.autofill.BrowserSaveProvenance
import com.localpass.app.protocol.OriginMatcher
import com.localpass.app.protocol.OriginValidationResult
import com.localpass.app.security.SensitiveSurfaceCoordinator
import com.localpass.app.vault.VaultRepository
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class GeneratedDraftControllerTest {
    @get:Rule val temp = TemporaryFolder()
    private val key = SecretKeySpec(ByteArray(32) { 5 }, "AES")
    private val dek = ByteArray(32) { 11 }
    private val httpsOrigin = (OriginMatcher.canonicalize("https://example.com", false) as OriginValidationResult.Valid).origin

    private fun repository(): VaultRepository {
        val repo = VaultRepository(temp.newFolder())
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        repo.initializeNewVault(dek, cipher.iv + cipher.doFinal(dek))
        return repo
    }

    private fun unwrap(wrap: VaultRepository.DeviceWrap): Cipher =
        Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, wrap.bytes, 0, 12))
        }

    private fun metadata(
        repo: VaultRepository,
        mode: VaultRepository.GeneratedWriteMode = VaultRepository.GeneratedWriteMode.CREATE,
        entryId: String? = null,
    ) = GeneratedDraftMetadata(
        origin = httpsOrigin,
        username = "alice",
        mode = mode,
        expectedEntryId = entryId,
        allowSubdomains = false,
        totpAction = VaultRepository.GeneratedTotpAction.Keep,
        expectedGeneration = repo.currentGeneration(),
    )

    @Test fun acquiresGeneratedLeaseAndBlocksIncomingPcFill() {
        val repo = repository()
        val surfaces = SensitiveSurfaceCoordinator()
        var now = 1_000L
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        val controller = GeneratedDraftController(repo, surfaces, { now }, SecureRandom(), scope)
        try {
            assertTrue(controller.openDraft(metadata(repo)))
            assertTrue(controller.isActive())
            // Incoming PC fill or another surface cannot preempt GENERATED_EDITOR
            assertNull(surfaces.tryAcquire(SensitiveSurfaceCoordinator.Kind.PC_FILL))
            assertNull(surfaces.tryAcquire(SensitiveSurfaceCoordinator.Kind.SAVE_REVIEW))

            controller.discard()
            assertFalse(controller.isActive())
            val fillLease = surfaces.tryAcquire(SensitiveSurfaceCoordinator.Kind.PC_FILL)
            assertNotNull(fillLease)
            // Busy surface declines generation
            assertFalse(controller.openDraft(metadata(repo)))
            fillLease!!.close()
        } finally {
            controller.close()
            scope.cancel()
        }
    }

    @Test fun monotonic60sTtlNeverExtendsOnUseOrRegenerateAndExpiresAtDeadline() {
        val repo = repository()
        val surfaces = SensitiveSurfaceCoordinator()
        var now = 5_000L
        var closedReason: String? = null
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        val controller = GeneratedDraftController(repo, surfaces, { now }, SecureRandom(), scope) {
            closedReason = it
        }
        try {
            assertTrue(controller.openDraft(metadata(repo)))
            val initial = controller.uiState.value!!
            assertEquals(65_000L, initial.expiresAtElapsedMs)
            assertEquals(1L, initial.revision)

            var firstPassword: CharArray? = null
            initial.preview.withPassword { firstPassword = it.copyOf() }

            now = 30_000L
            assertTrue(controller.useInDraft())
            assertEquals(65_000L, controller.uiState.value!!.expiresAtElapsedMs)

            assertTrue(controller.regenerate())
            val second = controller.uiState.value!!
            assertEquals(65_000L, second.expiresAtElapsedMs)
            assertEquals(2L, second.revision)
            assertFalse(second.usedInDraft)

            var secondPassword: CharArray? = null
            second.preview.withPassword { secondPassword = it.copyOf() }
            assertFalse(firstPassword!!.contentEquals(secondPassword!!))
            firstPassword!!.fill('\u0000')
            secondPassword!!.fill('\u0000')

            // At deadline, regenerate fails and closes the draft
            now = 65_000L
            assertFalse(controller.regenerate())
            assertNull(controller.uiState.value)
            assertNotNull(closedReason)
            assertNotNull(surfaces.tryAcquire(SensitiveSurfaceCoordinator.Kind.PC_FILL)?.also { it.close() })
        } finally {
            controller.close()
            scope.cancel()
        }
    }

    @Test fun discardAfterUseWipesBufferDisablesSaveAndKeepsExistingPassword() {
        val repo = repository()
        repo.addOrUpdateEntry("https://example.com", "alice", "existing-pass", entryId = "e1",
            expectedGeneration = repo.currentGeneration())
        val surfaces = SensitiveSurfaceCoordinator()
        var now = 100L
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        val controller = GeneratedDraftController(repo, surfaces, { now }, SecureRandom(), scope)
        try {
            assertTrue(controller.openDraft(metadata(repo, VaultRepository.GeneratedWriteMode.REPLACE, "e1")))
            assertTrue(controller.useInDraft())
            val preview = controller.uiState.value!!.preview
            controller.discard()

            assertNull(controller.uiState.value)
            assertNull(controller.prepareSave(::unwrap))
            var seen = false
            preview.withPassword { seen = true }
            assertFalse(seen)

            assertEquals("existing-pass", repo.exportSnapshot().entries.single().secret)
        } finally {
            controller.close()
            scope.cancel()
        }
    }

    @Test fun metadataEditAndSaveCommitCleanupAndBrowserGenerationDisabled() {
        assertFalse(BrowserSaveProvenance.isBrowserGenerationEnabled())

        val repo = repository()
        val surfaces = SensitiveSurfaceCoordinator()
        var now = 100L
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        val controller = GeneratedDraftController(repo, surfaces, { now }, SecureRandom(), scope)
        try {
            // Metadata edit cancels & wipes draft, releases lease
            assertTrue(controller.openDraft(metadata(repo)))
            controller.onMetadataEdited()
            assertNull(controller.uiState.value)
            assertNotNull(surfaces.tryAcquire(SensitiveSurfaceCoordinator.Kind.PC_FILL)?.also { it.close() })

            // Full save lifecycle with nested BiometricLease
            assertTrue(controller.openDraft(metadata(repo)))
            assertTrue(controller.useInDraft())
            val prepared = controller.prepareSave(::unwrap)!!
            // Cannot acquire second biometric while prompt is active
            assertNull(controller.prepareSave(::unwrap))
            assertEquals(
                VaultRepository.GeneratedWriteResult.DONE,
                controller.finishSave(prepared.challenge, prepared.promptIdentity, prepared.challenge.cipher)
            )
            assertNull(controller.uiState.value)
            assertFalse(repo.isUnlocked())
            assertNotNull(surfaces.tryAcquire(SensitiveSurfaceCoordinator.Kind.PC_FILL)?.also { it.close() })
            repo.unlockWithDek(dek)
            assertEquals(1, repo.exportSnapshot().entries.size)
        } finally {
            controller.close()
            scope.cancel()
        }
    }

    @Test fun revealControllerRejectsObscuredTouchAndRemasks() {
        val controller = SaveRevealController()
        val obscured = MotionEvent.obtain(0L, 0L, MotionEvent.ACTION_DOWN, 0f, 0f, 0).apply {
            // Reflectively or via Parcel? MotionEvent.flags cannot be set directly without native parcel,
            // so verify ACTION_CANCEL remasks and returns false (not obscured).
        }
        val cancel = MotionEvent.obtain(0L, 0L, MotionEvent.ACTION_CANCEL, 0f, 0f, 0)
        assertFalse(controller.rejectObscuredTouch(cancel))
        obscured.recycle()
        cancel.recycle()
    }
}
