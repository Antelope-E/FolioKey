package com.antelopee.foliokey.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import com.antelopee.foliokey.ui.dialogs.secureDialogProperties
import com.antelopee.foliokey.ui.theme.LocalFolioKeyColors

/**
 * Unified desktop-aligned modal dialog with guaranteed `SecureFlagPolicy` binding.
 */
@Composable
fun FolioDialog(
    title: String,
    onDismissRequest: () -> Unit,
    flagSecureEnabled: Boolean,
    subtitle: String? = null,
    confirmText: String? = null,
    onConfirm: (() -> Unit)? = null,
    confirmEnabled: Boolean = true,
    confirmDestructive: Boolean = false,
    confirmLoading: Boolean = false,
    confirmLoadingText: String? = null,
    dismissText: String? = "取消",
    dismissEnabled: Boolean = true,
    dismissOnBackPress: Boolean = true,
    dismissOnClickOutside: Boolean = true,
    customActions: (@Composable () -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    val fk = LocalFolioKeyColors.current

    Dialog(
        onDismissRequest = onDismissRequest,
        properties = secureDialogProperties(
            flagSecureEnabled = flagSecureEnabled,
            dismissOnBackPress = dismissOnBackPress,
            dismissOnClickOutside = dismissOnClickOutside,
        ),
    ) {
        Surface(
            color = fk.modal,
            shape = RoundedCornerShape(20.dp),
            border = BorderStroke(1.dp, fk.border),
            shadowElevation = 12.dp,
            tonalElevation = 0.dp,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(modifier = Modifier.padding(22.dp)) {
                Text(
                    text = title,
                    color = fk.textPrimary,
                    fontSize = 17.5.sp,
                    fontWeight = FontWeight.SemiBold,
                    lineHeight = 23.sp,
                )
                if (!subtitle.isNullOrBlank()) {
                    Spacer(modifier = Modifier.height(3.dp))
                    Text(
                        text = subtitle,
                        color = fk.textSecondary,
                        fontSize = 12.5.sp,
                    )
                }

                Spacer(modifier = Modifier.height(14.dp))
                content()

                if (customActions != null) {
                    Spacer(modifier = Modifier.height(18.dp))
                    customActions()
                } else if (confirmText != null && onConfirm != null || dismissText != null) {
                    Spacer(modifier = Modifier.height(18.dp))
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        if (dismissText != null) {
                            TextButton(
                                onClick = onDismissRequest,
                                enabled = dismissEnabled && !confirmLoading,
                                shape = RoundedCornerShape(10.dp),
                            ) {
                                Text(
                                    text = dismissText,
                                    color = if (dismissEnabled && !confirmLoading) fk.textSecondary else fk.textMuted,
                                    fontWeight = FontWeight.Medium,
                                )
                            }
                        }
                        if (confirmText != null && onConfirm != null) {
                            val primaryBg = if (confirmDestructive) fk.danger else fk.accent
                            Button(
                                onClick = onConfirm,
                                enabled = confirmEnabled && !confirmLoading,
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = primaryBg,
                                    contentColor = Color.White,
                                    disabledContainerColor = primaryBg.copy(alpha = 0.42f),
                                    disabledContentColor = Color.White.copy(alpha = 0.72f),
                                ),
                                shape = RoundedCornerShape(10.dp),
                                contentPadding = PaddingValues(horizontal = 16.dp, vertical = 9.dp),
                                modifier = Modifier.heightIn(min = 38.dp),
                            ) {
                                if (confirmLoading) {
                                    CircularProgressIndicator(
                                        strokeWidth = 2.dp,
                                        color = LocalContentColor.current,
                                        modifier = Modifier.size(15.dp),
                                    )
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text(
                                        text = confirmLoadingText ?: confirmText,
                                        fontWeight = FontWeight.Medium,
                                        fontSize = 13.5.sp,
                                    )
                                } else {
                                    Text(
                                        text = confirmText,
                                        fontWeight = FontWeight.Medium,
                                        fontSize = 13.5.sp,
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
