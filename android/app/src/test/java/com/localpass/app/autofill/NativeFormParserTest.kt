package com.localpass.app.autofill

import android.text.InputType
import android.view.View
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NativeFormParserTest {
    private val reader = ParsedViewNodeReader<Int>()
    private val passwordType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD

    private fun username(id: Int = 1, focused: Boolean = false) = ParsedViewNode(
        autofillId = id, autofillType = View.AUTOFILL_TYPE_TEXT, autofillHints = listOf("username"), isFocused = focused
    )

    private fun password(id: Int = 2, focused: Boolean = false) = ParsedViewNode(
        autofillId = id, autofillType = View.AUTOFILL_TYPE_TEXT, inputType = passwordType, isFocused = focused
    )

    private fun form(vararg children: ParsedViewNode<Int>) = ParsedViewNode<Int>(children = children.toList())
    private fun parse(root: ParsedViewNode<Int>) = parseTree(root, reader)

    @Test
    fun acceptsVisibleEnabledLoginWithFocusedPassword() {
        val parsed = parse(form(username(), password(focused = true)))
        assertNotNull(parsed)
        assertEquals(1, parsed!!.username)
        assertEquals(2, parsed.password)
    }

    @Test
    fun rejectsWebContentIncludingSubclassesEvenWhenInvisible() {
        for (className in listOf(
            "android.webkit.WebView", "com.example.CustomWebView", "org.mozilla.geckoview.GeckoView",
            "org.chromium.android_webview.AwContents", "org.xwalk.core.XWalkView",
        )) {
            val web = ParsedViewNode<Int>(className = className, visibility = View.INVISIBLE)
            assertNull(className, parse(form(web, password(focused = true))))
        }
        assertNull(parse(form(ParsedViewNode(webDomain = "example.com"), password(focused = true))))
        assertNull(parse(form(ParsedViewNode(webScheme = "https"), password(focused = true))))
        assertNull(parse(form(ParsedViewNode(hasHtmlInfo = true), password(focused = true))))
        assertFalse(isDisallowedWebViewClass("android.widget.EditText"))
        assertTrue(isDisallowedWebViewClass("androidx.webkit.Something"))
    }

    @Test
    fun rejectsInvisibleTinyTransparentOrDisabledCredentialFields() {
        val focusedUser = username(focused = true)
        assertNotNull(parse(form(focusedUser, password())))
        // A hidden password beside a visible username must not be collected, leaving no password to fill.
        assertNull(parse(form(focusedUser, password().copy(visibility = View.INVISIBLE))))
        assertNull(parse(form(focusedUser, password().copy(visibility = View.GONE))))
        assertNull(parse(form(focusedUser, password().copy(alpha = 0.01f))))
        assertNull(parse(form(focusedUser, password().copy(alpha = Float.NaN))))
        assertNull(parse(form(focusedUser, password().copy(width = 1, height = 1))))
        // A visible but disabled confirmation field must not collapse a sign-up form into a login.
        assertNull(parse(form(focusedUser, password(), password(3).copy(isEnabled = false))))
        // Hidden ancestors hide their children.
        assertNull(parse(form(focusedUser, ParsedViewNode(visibility = View.INVISIBLE, children = listOf(password())))))
        assertNull(parse(form(focusedUser, ParsedViewNode(alpha = 0.04f, children = listOf(password())))))
    }

    @Test
    fun rejectsFocusedFieldThatIsHiddenDisabledOrAmbiguous() {
        assertNull(parse(form(username(), password(focused = true).copy(isEnabled = false))))
        assertNull(parse(form(username(), password(focused = true).copy(alpha = 0.0f))))
        assertNull(parse(form(username(focused = true), password(focused = true))))
        assertNull(parse(form(username(), password())))
    }

    @Test
    fun rejectsRegistrationAndOneTimeCodeHints() {
        for (hint in listOf("newPassword", "newUsername", "confirmPassword", "otp", "oneTimeCode")) {
            val tagged = password(focused = true).copy(autofillHints = listOf("password", hint))
            assertNull(hint, parse(form(username(), tagged)))
        }
    }

    @Test
    fun enforcesNodeAndDepthBudgets() {
        var deep: ParsedViewNode<Int> = password(focused = true)
        repeat(MAX_FORM_DEPTH + 1) { deep = ParsedViewNode(children = listOf(deep)) }
        assertNull(parse(deep))
        val wide = ParsedViewNode<Int>(children = List(MAX_FORM_NODES) { ParsedViewNode<Int>() } + password(focused = true))
        assertNull(parse(wide))
    }
}
