package com.localpass.app.autofill

import android.app.assist.AssistStructure
import android.text.InputType
import android.view.autofill.AutofillId

internal data class NativeForm(val packageName: String, val username: AutofillId?, val password: AutofillId)

/** Accept only an unambiguous native sign-in form with a focused credential field. */
internal object NativeFormParser {
    fun parse(structure: AssistStructure): NativeForm? {
        val packageName = structure.activityComponent?.packageName ?: return null
        if (structure.windowNodeCount != 1) return null
        var rejected = false
        var nodeCount = 0
        var focused: AutofillId? = null
        val usernames = mutableListOf<AutofillId>()
        val passwords = mutableListOf<AutofillId>()
        fun visit(node: AssistStructure.ViewNode, depth: Int) {
            if (rejected) return
            if (++nodeCount > 2000 || depth > 100) { rejected = true; return }
            if (node.webDomain != null || node.htmlInfo != null || node.className == "android.webkit.WebView") rejected = true
            val hints = node.autofillHints?.map { it.lowercase() }.orEmpty()
            if (hints.any { it.contains("newusername") || it.contains("newpassword") || it.contains("confirmpassword") || it.contains("confirm_password") || it.contains("new_password") || it.contains("otp") || it.contains("onetime") }) rejected = true
            val id = node.autofillId
            if (id != null && node.isFocused) { if (focused != null) rejected = true; focused = id }
            if (id != null && node.autofillType == android.view.View.AUTOFILL_TYPE_TEXT) {
                val variation = node.inputType and (InputType.TYPE_MASK_CLASS or InputType.TYPE_MASK_VARIATION)
                val explicitPassword = hints.any { it == "password" }
                val passwordType = variation == (InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD) ||
                    variation == (InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD) ||
                    variation == (InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD)
                val explicitUsername = hints.any { it == "username" || it == "emailaddress" }
                if ((explicitPassword || passwordType) && explicitUsername) rejected = true
                if (explicitPassword || passwordType) passwords.add(id)
                else if (explicitUsername) usernames.add(id)
            }
            for (i in 0 until node.childCount) visit(node.getChildAt(i), depth + 1)
        }
        for (i in 0 until structure.windowNodeCount) visit(structure.getWindowNodeAt(i).rootViewNode, 0)
        if (rejected || !acceptedFields(focused, usernames, passwords)) return null
        return NativeForm(packageName, usernames.singleOrNull(), passwords.single())
    }
}
