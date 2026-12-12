package com.localpass.app.ui.viewmodel

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** One shared status line so outcomes posted by any feature stay visible after the screen routes back. */
internal class UiStatusHolder {
    private val _message = MutableStateFlow<String?>(null)
    val statusMessage: StateFlow<String?> = _message.asStateFlow()

    fun post(message: String?) { _message.value = message }

    fun clear() { _message.value = null }
}
