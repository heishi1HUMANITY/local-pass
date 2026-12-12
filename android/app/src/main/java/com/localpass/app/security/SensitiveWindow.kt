package com.localpass.app.security

import android.app.Dialog
import android.os.Build
import android.view.MotionEvent
import android.view.Window
import android.view.WindowManager

/** Marks callbacks installed by [SensitiveWindow.guardedCallback] so they are never wrapped twice. */
private interface GuardedWindowCallback : Window.Callback

/** Apply to every sensitive activity and dialog window before showing protected content. */
object SensitiveWindow {
    fun protect(window: Window) {
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        if (Build.VERSION.SDK_INT >= 31) window.setHideOverlayWindows(true)
    }

    /** Call at activity dispatch before child views; true means the event was rejected. */
    fun rejectTouch(event: MotionEvent, remask: () -> Unit): Boolean =
        rejectTouchFlags(event.flags, event.actionMasked, remask)

    internal fun rejectTouchFlags(flags: Int, action: Int, remask: () -> Unit): Boolean {
        val obscured = flags and (MotionEvent.FLAG_WINDOW_IS_OBSCURED or MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED) != 0
        if (obscured || action == MotionEvent.ACTION_CANCEL) remask()
        return obscured
    }

    /** Install on protected dialog windows so obscured touches are rejected before dialog children. */
    fun guardedCallback(delegate: Window.Callback, remask: () -> Unit): Window.Callback {
        if (delegate is GuardedWindowCallback) return delegate
        return object : GuardedWindowCallback, Window.Callback by delegate {
            override fun dispatchTouchEvent(event: MotionEvent): Boolean {
                if (rejectTouch(event, remask)) return true
                return delegate.dispatchTouchEvent(event)
            }
            override fun onWindowFocusChanged(hasFocus: Boolean) {
                if (!hasFocus) remask()
                delegate.onWindowFocusChanged(hasFocus)
            }
            override fun onDetachedFromWindow() {
                remask()
                delegate.onDetachedFromWindow()
            }
        }
    }

    /** Creates the dialog window, applies protection, and guards touches before the window is attached. */
    fun protectDialog(dialog: Dialog, remask: () -> Unit) {
        dialog.create()
        val dialogWindow = checkNotNull(dialog.window) { "Dialog has no window" }
        protect(dialogWindow)
        dialogWindow.decorView.filterTouchesWhenObscured = true
        dialogWindow.callback?.let { dialogWindow.callback = guardedCallback(it, remask) }
    }
}
