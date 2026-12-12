package com.localpass.app.security

import android.view.MotionEvent
import android.view.Window
import java.lang.reflect.Proxy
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
    @Test fun guardedCallbackIsNeverWrappedTwice() {
        val plain = Proxy.newProxyInstance(
            Window.Callback::class.java.classLoader, arrayOf(Window.Callback::class.java)
        ) { _, _, _ -> null } as Window.Callback
        val guarded = SensitiveWindow.guardedCallback(plain) { }
        assertNotSame(plain, guarded)
        assertSame(guarded, SensitiveWindow.guardedCallback(guarded) { })
    }
}
