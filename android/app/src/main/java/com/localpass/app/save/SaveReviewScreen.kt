package com.localpass.app.save

import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.key
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.ibm.icu.lang.UCharacter
import com.ibm.icu.lang.UProperty
import com.localpass.app.protocol.CanonicalOrigin
import com.localpass.app.ui.LocalPassButton

/** Implemented by the frozen challenge; the value is borrowed only during the callback. */
fun interface SaveCandidatePreview {
    fun withPassword(block: (CharArray) -> Unit)
}

/** Activity dispatch, focus, lifecycle and biometric paths must call [remask]. */
class SaveRevealController {
    private val handler = Handler(Looper.getMainLooper())
    private var display: TextView? = null
    private var rendered: CharArray? = null
    private val expire = Runnable { remask() }

    internal fun attach(view: TextView) {
        remask()
        display = view
    }
    internal fun detach(view: TextView) {
        remask()
        if (display === view) display = null
    }
    internal fun reveal(provider: SaveCandidatePreview) {
        remask()
        val target = display ?: return
        var active = true
        var used = false
        handler.postDelayed(expire, 5_000)
        try {
            provider.withPassword { password ->
                if (active && !used && Looper.myLooper() == Looper.getMainLooper()) {
                    used = true
                    val visible = escapePasswordForPreview(password)
                    rendered = visible
                    try { target.setText(visible, 0, visible.size) } catch (error: Exception) {
                        rendered = null
                        visible.fill('\u0000')
                        throw error
                    }
                }
            }
        } catch (_: Exception) {
            remask()
        } finally {
            active = false
        }
    }
    fun remask() {
        handler.removeCallbacks(expire)
        try {
            display?.text = MASK
        } finally {
            rendered?.fill('\u0000')
            rendered = null
        }
    }
    /** Call before activity dispatch; true means the event must be rejected. */
    fun rejectObscuredTouch(event: MotionEvent): Boolean {
        val blocked = event.flags and (MotionEvent.FLAG_WINDOW_IS_OBSCURED or MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED) != 0
        if (blocked || event.actionMasked == MotionEvent.ACTION_CANCEL) remask()
        return blocked
    }
    private companion object { const val MASK = "••••••••" }
}

/** Produces a temporary, clearable buffer; controls and directional characters are visible escapes. */
internal fun escapePasswordForPreview(password: CharArray): CharArray {
    require(password.isNotEmpty() && password.size <= 1024)
    val output = CharArray(password.size * 10)
    var used = 0
    var index = 0
    val digits = "0123456789ABCDEF"
    while (index < password.size) {
        val code = Character.codePointAt(password, index)
        val count = Character.charCount(code)
        val type = Character.getType(code)
        val escape = code == '\\'.code || UCharacter.hasBinaryProperty(code, UProperty.DEFAULT_IGNORABLE_CODE_POINT) ||
            Character.isISOControl(code) || Character.isWhitespace(code) ||
            type == Character.SPACE_SEPARATOR.toInt() || type == Character.FORMAT.toInt() ||
            type == Character.SURROGATE.toInt() || type == Character.LINE_SEPARATOR.toInt() ||
            type == Character.PARAGRAPH_SEPARATOR.toInt() || !Character.isDefined(code)
        if (escape) {
            output[used++] = '\\'; output[used++] = 'u'; output[used++] = '{'
            var shift = 20
            while (shift > 0 && (code ushr shift) == 0) shift -= 4
            while (shift >= 0) { output[used++] = digits[(code ushr shift) and 15]; shift -= 4 }
            output[used++] = '}'
        } else {
            repeat(count) { output[used++] = password[index + it] }
        }
        index += count
    }
    return output.copyOf(used).also { output.fill('\u0000') }
}

private fun isolatedSource(source: String): String = buildString {
    append('\u2068')
    var i = 0
    while (i < source.length) {
        val code = Character.codePointAt(source, i)
        if (Character.isISOControl(code) || UCharacter.hasBinaryProperty(code, UProperty.DEFAULT_IGNORABLE_CODE_POINT)) {
            append("\\u{"); append(code.toString(16).uppercase()); append('}')
        } else {
            appendCodePoint(code)
        }
        i += Character.charCount(code)
    }
    append('\u2069')
}

internal class RevealPanel(context: Context, private val controller: SaveRevealController, private val provider: SaveCandidatePreview) : LinearLayout(context) {
    private val value = TextView(context)
    init {
        orientation = VERTICAL
        value.importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
        value.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        if (Build.VERSION.SDK_INT >= 29) value.importantForContentCapture = View.IMPORTANT_FOR_CONTENT_CAPTURE_NO_EXCLUDE_DESCENDANTS
        if (Build.VERSION.SDK_INT >= 34) value.setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_YES)
        addView(value, LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        controller.attach(value)
        addView(Button(context).apply {
            text = "Hold to reveal"
            setOnTouchListener { _, event ->
                if (controller.rejectObscuredTouch(event)) return@setOnTouchListener true
                when (event.actionMasked) {
                    MotionEvent.ACTION_DOWN -> controller.reveal(provider)
                    MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL,
                    MotionEvent.ACTION_POINTER_DOWN, MotionEvent.ACTION_POINTER_UP -> controller.remask()
                }
                true
            }
        })
    }
    override fun dispatchTouchEvent(event: MotionEvent): Boolean {
        if (controller.rejectObscuredTouch(event)) return true
        return super.dispatchTouchEvent(event)
    }
    override fun onWindowFocusChanged(hasWindowFocus: Boolean) {
        super.onWindowFocusChanged(hasWindowFocus)
        if (!hasWindowFocus) controller.remask()
    }
    override fun onDetachedFromWindow() {
        controller.detach(value)
        super.onDetachedFromWindow()
    }
}

enum class SaveReviewMode { CREATE, REPLACE }

/** Render only after the host has acquired the shared protected surface. */
@Composable
fun SaveReviewScreen(
    origin: CanonicalOrigin,
    account: String,
    source: String,
    operation: SaveReviewMode,
    preview: SaveCandidatePreview,
    revealController: SaveRevealController,
    onApproveWithBiometric: () -> Unit,
    onCancel: () -> Unit,
    modifier: Modifier = Modifier,
) = key(origin, account, source, operation, preview, revealController) {
    var serviceConfirmed by remember { mutableStateOf(false) }
    var valueConfirmed by remember { mutableStateOf(false) }
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    DisposableEffect(lifecycle, revealController) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_PAUSE || event == Lifecycle.Event.ON_STOP) revealController.remask()
        }
        lifecycle.addObserver(observer)
        onDispose { lifecycle.removeObserver(observer); revealController.remask() }
    }
    Column(modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Review password save", style = MaterialTheme.typography.headlineMedium)
        Text("Service", style = MaterialTheme.typography.labelMedium)
        Text("\u2068${origin.canonicalString}\u2069", fontFamily = FontFamily.Monospace)
        if (origin.idnWarning) Text("Internationalized domain: the raw Punycode host is shown above.", color = MaterialTheme.colorScheme.error)
        Text("Account", style = MaterialTheme.typography.labelMedium)
        Text("\u2068$account\u2069")
        Text("Source", style = MaterialTheme.typography.labelMedium)
        Text(isolatedSource(source))
        Text("Operation", style = MaterialTheme.typography.labelMedium)
        Text(if (operation == SaveReviewMode.CREATE) "Create login" else "Replace password")
        Text("Compare the candidate with the password you intended to save.")
        AndroidView(factory = { RevealPanel(it, revealController, preview) }, modifier = Modifier.fillMaxWidth().clearAndSetSemantics { })
        androidx.compose.foundation.layout.Row { Checkbox(checked = serviceConfirmed, onCheckedChange = { serviceConfirmed = it }); Text("I checked that the service accepted this password.") }
        androidx.compose.foundation.layout.Row { Checkbox(checked = valueConfirmed, onCheckedChange = { valueConfirmed = it }); Text("This is the password I intend to save.") }
        LocalPassButton(onClick = { revealController.remask(); onApproveWithBiometric() }, enabled = origin.scheme == "https" && serviceConfirmed && valueConfirmed, modifier = Modifier.fillMaxWidth()) { Text("Continue with biometrics") }
        OutlinedButton(onClick = { revealController.remask(); onCancel() }, modifier = Modifier.fillMaxWidth()) { Text("Cancel") }
    }
}
