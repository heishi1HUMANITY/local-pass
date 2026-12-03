package com.localpass.app.security

import android.view.MotionEvent
import org.junit.Assert.*
import org.junit.Test

class SensitiveWindowTest {
    @Test fun bothObscurationFlagsRejectAndRemaskBeforeReturning() {
        for (flag in listOf(MotionEvent.FLAG_WINDOW_IS_OBSCURED, MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED)) {
            var remasked = false
            assertTrue(SensitiveWindow.rejectTouchFlags(flag, MotionEvent.ACTION_DOWN) { remasked = true })
            assertTrue(remasked)
        }
    }
    @Test fun cancellationRemasksAndOrdinaryTouchPasses() {
        var calls = 0
        assertFalse(SensitiveWindow.rejectTouchFlags(0, MotionEvent.ACTION_CANCEL) { calls++ })
        assertEquals(1, calls)
        assertFalse(SensitiveWindow.rejectTouchFlags(0, MotionEvent.ACTION_DOWN) { calls++ })
        assertEquals(1, calls)
    }
}
