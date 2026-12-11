package com.localpass.app.ui

import com.localpass.app.VaultUnlockSession
import com.localpass.app.focusedWindowAfterChange
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent

class BackupDraftTest {
    private class FakeClipboard : RecoveryKeyClipboard {
        var description: Pair<String?, Long?>? = null
        var focused = true
        var clearCount = 0
        var copies = 0
        override fun setSensitivePlainText(label: String, text: String): Long? {
            copies++
            description = label to copies.toLong()
            return copies.toLong()
        }
        override fun currentClipDescription() = description
        override fun clearPrimaryClip() { clearCount++; description = null }
        override fun hasWindowFocus() = focused
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test fun clipboardTimerRecopyAndReplacement() = runTest {
        val clipboard = FakeClipboard()
        val controller = RecoveryKeyClipboardController(clipboard, this, 100)
        controller.copy("one")
        assertEquals(RECOVERY_KEY_CLIP_LABEL, clipboard.description?.first)
        runCurrent()
        advanceTimeBy(50)
        controller.copy("two")
        runCurrent()
        advanceTimeBy(50)
        runCurrent()
        assertEquals(0, clipboard.clearCount)
        advanceTimeBy(50)
        runCurrent()
        assertEquals(1, clipboard.clearCount)
        controller.copy("three")
        clipboard.description = "other" to 99L
        controller.clearNow()
        assertEquals(1, clipboard.clearCount)
        controller.copy("four")
        controller.clearNow()
        assertEquals(2, clipboard.clearCount)
        advanceTimeBy(200)
        runCurrent()
        assertEquals(2, clipboard.clearCount)
    }

    @Test fun clipboardDefersUnfocusedClearAndDoesNotClobberReplacement() = runTest {
        val clipboard = FakeClipboard()
        val controller = RecoveryKeyClipboardController(clipboard, this)
        controller.copy("key")
        clipboard.focused = false
        controller.clearNow()
        assertEquals(1, clipboard.clearCount)
        clipboard.focused = true
        controller.onWindowFocusGained()
        assertEquals(2, clipboard.clearCount)
        controller.copy("key")
        clipboard.focused = false
        clipboard.description = null
        controller.clearNow()
        clipboard.description = "other" to 99L
        clipboard.focused = true
        controller.onWindowFocusGained()
        assertEquals(2, clipboard.clearCount)
    }

    @Test fun clipboardFocusHandoffSurvivesActivityRecreation() = runTest {
        val clipboard = FakeClipboard()
        val controller = RecoveryKeyClipboardController(clipboard, this)
        var focusedOwner: Any? = null
        fun focusChanged(owner: Any, focused: Boolean) {
            focusedOwner = focusedWindowAfterChange(focusedOwner, owner, focused)
            clipboard.focused = focusedOwner != null
            if (focused) controller.onWindowFocusGained()
        }
        val ownerA = Any()
        val ownerB = Any()
        focusChanged(ownerA, true)
        controller.copy("key")
        focusChanged(ownerA, false)
        clipboard.description = null
        controller.clearNow()
        assertEquals(0, clipboard.clearCount)
        focusChanged(ownerA, false)
        focusChanged(ownerB, true)
        assertEquals(1, clipboard.clearCount)
        focusChanged(ownerA, false)
        assertTrue(focusedOwner === ownerB)
        controller.copy("next")
        controller.clearNow()
        assertEquals(2, clipboard.clearCount)
    }

    @Test fun pickerCapturesGenerationIndependently() {
        val session = VaultUnlockSession()
        val first = PendingBackupPicker(BackupPicker.Import, session, 12L)
        val next = PendingBackupPicker(BackupPicker.Import, session, 13L)
        assertEquals(12L, first.expectedGeneration)
        assertEquals(13L, next.expectedGeneration)
        assertEquals(0L, PendingBackupPicker(BackupPicker.Export, session).expectedGeneration)
    }

    @Test
    fun lockClearsAllBackupFormState() {
        val session = VaultUnlockSession()
        val draft = BackupDraft(session).apply {
            generatedRecoveryKeyDisplay = "generated recovery key"
            exportPassphrase = "export passphrase"
            importRecoveryKeyInput = "entered recovery key"
            importPassphrase = "import passphrase"
            mergeEntries = true
        }

        draft.clearIfSessionEnded(session)
        assertEquals("generated recovery key", draft.generatedRecoveryKeyDisplay)
        assertTrue(draft.mergeEntries)

        draft.clearIfSessionEnded(null)
        assertNull(draft.generatedRecoveryKeyDisplay)
        assertEquals("", draft.exportPassphrase)
        assertEquals("", draft.importRecoveryKeyInput)
        assertEquals("", draft.importPassphrase)
        assertFalse(draft.mergeEntries)
    }

    @Test
    fun delayedPickerOnlyCompletesInItsOriginalUnlockSession() {
        val session = VaultUnlockSession()
        val draft = BackupDraft(session)
        val nextSession = VaultUnlockSession()
        val nextDraft = BackupDraft(nextSession)

        for (kind in BackupPicker.entries) {
            val picker = PendingBackupPicker(kind, session)
            assertTrue(picker.canComplete(draft, session))
            assertFalse(picker.canComplete(draft, null))
            assertFalse(picker.canComplete(draft, nextSession))
            assertFalse(picker.canComplete(nextDraft, nextSession))
            assertFalse(picker.canComplete(nextDraft, session))
        }
    }
}
