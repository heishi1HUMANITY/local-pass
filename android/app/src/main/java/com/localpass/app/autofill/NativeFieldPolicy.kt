package com.localpass.app.autofill

/** The focus must be a unique credential field, and roles may not overlap. */
internal fun <T : Any> acceptedFields(focused: T?, usernames: List<T>, passwords: List<T>): Boolean {
    if (focused == null || passwords.size != 1 || usernames.size > 1) return false
    val password = passwords.single()
    val username = usernames.singleOrNull()
    return username != password && (focused == password || focused == username)
}
