package com.localpass.app.autofill

import com.localpass.app.conformance.RuntimeTransition
import com.localpass.app.conformance.RuntimeTransitionBus

/** The focus must be a unique credential field, and roles may not overlap. */
internal fun <T : Any> acceptedFields(focused: T?, usernames: List<T>, passwords: List<T>): Boolean {
    val ok = if (focused == null || passwords.size != 1 || usernames.size > 1) {
        false
    } else {
        val password = passwords.single()
        val username = usernames.singleOrNull()
        username != password && (focused == password || focused == username)
    }
    RuntimeTransitionBus.emit { RuntimeTransition.NativeFieldsEvaluated(accepted = ok) }
    return ok
}
