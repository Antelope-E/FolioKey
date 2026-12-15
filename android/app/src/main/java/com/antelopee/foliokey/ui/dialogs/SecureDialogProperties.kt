package com.antelopee.foliokey.ui.dialogs

import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy

fun secureDialogProperties(
    flagSecureEnabled: Boolean,
    dismissOnBackPress: Boolean = true,
    dismissOnClickOutside: Boolean = true,
): DialogProperties = DialogProperties(
    dismissOnBackPress = dismissOnBackPress,
    dismissOnClickOutside = dismissOnClickOutside,
    securePolicy = if (flagSecureEnabled) {
        SecureFlagPolicy.SecureOn
    } else {
        SecureFlagPolicy.SecureOff
    },
)
