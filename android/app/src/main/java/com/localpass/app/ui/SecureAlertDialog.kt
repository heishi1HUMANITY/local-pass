package com.localpass.app.ui

import android.view.View
import android.view.ViewParent
import android.view.Window
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AlertDialogDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.platform.LocalInspectionMode
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.DialogWindowProvider
import androidx.compose.ui.window.SecureFlagPolicy
import com.localpass.app.security.SensitiveWindow

/** Hides sensitive content in the host screen when a dialog window loses focus or sees an obscured touch. */
internal val LocalRemaskSensitiveContent = staticCompositionLocalOf<() -> Unit> { {} }

internal fun findDialogWindow(view: View): Window? {
    var current: Any? = view
    while (current != null) {
        (current as? DialogWindowProvider)?.let { return it.window }
        current = when (current) {
            is View -> current.parent
            is ViewParent -> current.parent
            else -> null
        }
    }
    return null
}

@Composable
internal fun SecureDialogWindowEffect(onRemask: () -> Unit) {
    val view = LocalView.current
    val inspectionMode = LocalInspectionMode.current
    val hostRemask = LocalRemaskSensitiveContent.current
    val latestRemask by rememberUpdatedState({ hostRemask(); onRemask() })
    DisposableEffect(view) {
        val dialogWindow = findDialogWindow(view)
        if (dialogWindow == null) {
            check(inspectionMode) { "SecureAlertDialog requires a DialogWindowProvider window" }
            return@DisposableEffect onDispose {}
        }
        SensitiveWindow.protect(dialogWindow)
        dialogWindow.decorView.filterTouchesWhenObscured = true
        val original = dialogWindow.callback
        val guarded = original?.let { SensitiveWindow.guardedCallback(it) { latestRemask() } }
        if (guarded != null) dialogWindow.callback = guarded
        onDispose {
            if (original != null && dialogWindow.callback === guarded) dialogWindow.callback = original
        }
    }
}

/** The only permitted Compose alert dialog: secure flag, overlay hiding, and obscured-touch rejection. */
@Composable
internal fun SecureAlertDialog(
    onDismissRequest: () -> Unit,
    confirmButton: @Composable () -> Unit,
    modifier: Modifier = Modifier,
    dismissButton: @Composable (() -> Unit)? = null,
    icon: @Composable (() -> Unit)? = null,
    title: @Composable (() -> Unit)? = null,
    text: @Composable (() -> Unit)? = null,
    shape: Shape = AlertDialogDefaults.shape,
    containerColor: Color = AlertDialogDefaults.containerColor,
    iconContentColor: Color = AlertDialogDefaults.iconContentColor,
    titleContentColor: Color = AlertDialogDefaults.titleContentColor,
    textContentColor: Color = AlertDialogDefaults.textContentColor,
    tonalElevation: Dp = AlertDialogDefaults.TonalElevation,
    dismissOnBackPress: Boolean = true,
    dismissOnClickOutside: Boolean = true,
    onRemask: () -> Unit = {},
) {
    AlertDialog(
        onDismissRequest = onDismissRequest,
        confirmButton = {
            SecureDialogWindowEffect(onRemask)
            confirmButton()
        },
        modifier = modifier,
        dismissButton = dismissButton,
        icon = icon,
        title = title,
        text = text,
        shape = shape,
        containerColor = containerColor,
        iconContentColor = iconContentColor,
        titleContentColor = titleContentColor,
        textContentColor = textContentColor,
        tonalElevation = tonalElevation,
        properties = DialogProperties(
            dismissOnBackPress = dismissOnBackPress,
            dismissOnClickOutside = dismissOnClickOutside,
            securePolicy = SecureFlagPolicy.SecureOn,
        ),
    )
}
