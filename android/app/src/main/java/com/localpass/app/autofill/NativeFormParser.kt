package com.localpass.app.autofill

import android.app.assist.AssistStructure
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId

internal data class NativeForm(val packageName: String, val username: AutofillId?, val password: AutofillId)

internal const val MAX_FORM_NODES = 2000
internal const val MAX_FORM_DEPTH = 100
internal const val MIN_VISIBLE_ALPHA = 0.05f
internal const val MIN_FIELD_DIMENSION_PX = 8

internal data class ParsedForm<I : Any>(val username: I?, val password: I)

/** Streaming view of an untrusted node tree; nothing is copied before the traversal caps apply. */
internal interface NodeReader<N, I : Any> {
    fun webDomain(node: N): String?
    fun webScheme(node: N): String?
    fun hasHtmlInfo(node: N): Boolean
    fun className(node: N): String?
    fun autofillHints(node: N): List<String>
    fun autofillId(node: N): I?
    fun isFocused(node: N): Boolean
    fun autofillType(node: N): Int
    fun inputType(node: N): Int
    fun visibility(node: N): Int
    fun alpha(node: N): Float
    fun width(node: N): Int
    fun height(node: N): Int
    fun isEnabled(node: N): Boolean
    fun childCount(node: N): Int
    fun childAt(node: N, index: Int): N
}

/** Lightweight node used by JVM tests and adapters. */
internal data class ParsedViewNode<I : Any>(
    val webDomain: String? = null,
    val webScheme: String? = null,
    val hasHtmlInfo: Boolean = false,
    val className: String? = null,
    val autofillHints: List<String> = emptyList(),
    val autofillId: I? = null,
    val isFocused: Boolean = false,
    val autofillType: Int = View.AUTOFILL_TYPE_NONE,
    val inputType: Int = 0,
    val visibility: Int = View.VISIBLE,
    val alpha: Float = 1f,
    val width: Int = 100,
    val height: Int = 40,
    val isEnabled: Boolean = true,
    val children: List<ParsedViewNode<I>> = emptyList(),
)

internal class ParsedViewNodeReader<I : Any> : NodeReader<ParsedViewNode<I>, I> {
    override fun webDomain(node: ParsedViewNode<I>) = node.webDomain
    override fun webScheme(node: ParsedViewNode<I>) = node.webScheme
    override fun hasHtmlInfo(node: ParsedViewNode<I>) = node.hasHtmlInfo
    override fun className(node: ParsedViewNode<I>) = node.className
    override fun autofillHints(node: ParsedViewNode<I>) = node.autofillHints
    override fun autofillId(node: ParsedViewNode<I>) = node.autofillId
    override fun isFocused(node: ParsedViewNode<I>) = node.isFocused
    override fun autofillType(node: ParsedViewNode<I>) = node.autofillType
    override fun inputType(node: ParsedViewNode<I>) = node.inputType
    override fun visibility(node: ParsedViewNode<I>) = node.visibility
    override fun alpha(node: ParsedViewNode<I>) = node.alpha
    override fun width(node: ParsedViewNode<I>) = node.width
    override fun height(node: ParsedViewNode<I>) = node.height
    override fun isEnabled(node: ParsedViewNode<I>) = node.isEnabled
    override fun childCount(node: ParsedViewNode<I>) = node.children.size
    override fun childAt(node: ParsedViewNode<I>, index: Int) = node.children[index]
}

private object AssistNodeReader : NodeReader<AssistStructure.ViewNode, AutofillId> {
    override fun webDomain(node: AssistStructure.ViewNode) = node.webDomain
    override fun webScheme(node: AssistStructure.ViewNode) = node.webScheme
    override fun hasHtmlInfo(node: AssistStructure.ViewNode) = node.htmlInfo != null
    override fun className(node: AssistStructure.ViewNode) = node.className
    override fun autofillHints(node: AssistStructure.ViewNode) = node.autofillHints?.toList().orEmpty()
    override fun autofillId(node: AssistStructure.ViewNode) = node.autofillId
    override fun isFocused(node: AssistStructure.ViewNode) = node.isFocused
    override fun autofillType(node: AssistStructure.ViewNode) = node.autofillType
    override fun inputType(node: AssistStructure.ViewNode) = node.inputType
    override fun visibility(node: AssistStructure.ViewNode) = node.visibility
    override fun alpha(node: AssistStructure.ViewNode) = node.alpha
    override fun width(node: AssistStructure.ViewNode) = node.width.toInt()
    override fun height(node: AssistStructure.ViewNode) = node.height.toInt()
    override fun isEnabled(node: AssistStructure.ViewNode) = node.isEnabled
    override fun childCount(node: AssistStructure.ViewNode) = node.childCount
    override fun childAt(node: AssistStructure.ViewNode, index: Int): AssistStructure.ViewNode = node.getChildAt(index)
}

internal fun isDisallowedWebViewClass(className: String?): Boolean {
    if (className == null) return false
    val name = className.lowercase()
    return "webview" in name || "geckoview" in name || "xwalkview" in name || "chromium" in name ||
        name.startsWith("android.webkit.") || name.startsWith("androidx.webkit.")
}

private val REGISTRATION_HINTS = listOf(
    "newusername", "newpassword", "confirmpassword", "confirm_password", "new_password", "otp", "onetime",
)

/** Accepts only one visible, enabled, unambiguous sign-in form; any web content or registration signal fails closed. */
internal fun <N, I : Any> parseTree(root: N, reader: NodeReader<N, I>): ParsedForm<I>? {
    var rejected = false
    var nodeCount = 0
    var focused: I? = null
    val usernames = mutableListOf<I>()
    val passwords = mutableListOf<I>()

    fun visit(node: N, depth: Int, ancestorVisible: Boolean, ancestorAlpha: Float) {
        if (rejected) return
        if (++nodeCount > MAX_FORM_NODES || depth > MAX_FORM_DEPTH) { rejected = true; return }
        if (reader.webDomain(node) != null || reader.webScheme(node) != null || reader.hasHtmlInfo(node) ||
            isDisallowedWebViewClass(reader.className(node))
        ) { rejected = true; return }
        val hints = reader.autofillHints(node).map { it.lowercase() }
        if (hints.any { hint -> REGISTRATION_HINTS.any { hint.contains(it) } }) { rejected = true; return }

        val alpha = reader.alpha(node)
        val validAlpha = !alpha.isNaN() && alpha in MIN_VISIBLE_ALPHA..1.0f
        val effectiveAlpha = if (validAlpha) ancestorAlpha * alpha else 0f
        val nodeVisible = ancestorVisible && reader.visibility(node) == View.VISIBLE && validAlpha &&
            effectiveAlpha >= MIN_VISIBLE_ALPHA
        val leafSized = reader.width(node) >= MIN_FIELD_DIMENSION_PX && reader.height(node) >= MIN_FIELD_DIMENSION_PX
        val id = reader.autofillId(node)

        if (id != null && reader.isFocused(node)) {
            if (focused != null || !nodeVisible || !leafSized || !reader.isEnabled(node)) { rejected = true; return }
            focused = id
        }
        if (id != null && reader.autofillType(node) == View.AUTOFILL_TYPE_TEXT) {
            val variation = reader.inputType(node) and (InputType.TYPE_MASK_CLASS or InputType.TYPE_MASK_VARIATION)
            val explicitPassword = hints.any { it == "password" }
            val passwordType = variation == (InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD) ||
                variation == (InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD) ||
                variation == (InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD)
            val explicitUsername = hints.any { it == "username" || it == "emailaddress" }
            if ((explicitPassword || passwordType || explicitUsername) && nodeVisible && leafSized) {
                if (!reader.isEnabled(node)) { rejected = true; return }
                if ((explicitPassword || passwordType) && explicitUsername) { rejected = true; return }
                if (explicitPassword || passwordType) passwords.add(id) else usernames.add(id)
            }
        }
        for (i in 0 until reader.childCount(node)) {
            visit(reader.childAt(node, i), depth + 1, nodeVisible, effectiveAlpha)
            if (rejected) return
        }
    }

    visit(root, 0, ancestorVisible = true, ancestorAlpha = 1f)
    if (rejected || !acceptedFields(focused, usernames, passwords)) return null
    return ParsedForm(usernames.singleOrNull(), passwords.single())
}

/** Accept only an unambiguous native sign-in form with a focused credential field. */
internal object NativeFormParser {
    fun parse(structure: AssistStructure): NativeForm? {
        val packageName = structure.activityComponent?.packageName ?: return null
        if (structure.windowNodeCount != 1) return null
        val parsed = parseTree(structure.getWindowNodeAt(0).rootViewNode, AssistNodeReader) ?: return null
        return NativeForm(packageName, parsed.username, parsed.password)
    }
}
