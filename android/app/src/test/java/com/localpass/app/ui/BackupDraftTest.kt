package com.localpass.app.ui

import com.localpass.app.VaultUnlockSession
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BackupDraftTest {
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
