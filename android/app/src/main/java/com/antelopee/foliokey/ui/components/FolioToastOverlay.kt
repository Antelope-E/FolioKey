package com.antelopee.foliokey.ui.components

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.wrapContentWidth
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Check
import androidx.compose.material.icons.outlined.ErrorOutline
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.zIndex
import com.antelopee.foliokey.ui.theme.LocalFolioKeyColors
import com.antelopee.foliokey.viewmodel.FolioToastState
import com.antelopee.foliokey.viewmodel.ToastKind

/**
 * Single non-intercepting top-center semantic micro-pill overlay shared across all screens.
 */
@Composable
fun FolioToastOverlay(
    toast: FolioToastState?,
    modifier: Modifier = Modifier,
) {
    val fk = LocalFolioKeyColors.current
    var lastToast by remember { mutableStateOf<FolioToastState?>(null) }
    if (toast != null) {
        lastToast = toast
    }

    Box(
        contentAlignment = Alignment.TopCenter,
        modifier = modifier
            .statusBarsPadding()
            .padding(top = 8.dp, start = 16.dp, end = 16.dp)
            .zIndex(100f),
    ) {
        AnimatedVisibility(
            visible = toast != null,
            enter = fadeIn(tween(180)) + slideInVertically(tween(180)) { -it / 3 },
            exit = fadeOut(tween(160)),
        ) {
            val active = toast ?: lastToast ?: return@AnimatedVisibility
            val iconColor = when (active.kind) {
                ToastKind.SUCCESS -> if (fk.isDark) Color(0xFF059669) else Color(0xFF34D399)
                ToastKind.INFO -> if (fk.isDark) Color(0xFF2563EB) else Color(0xFF60A5FA)
                ToastKind.ERROR -> if (fk.isDark) Color(0xFFDC2626) else Color(0xFFF87171)
            }
            val borderColor = when (active.kind) {
                ToastKind.ERROR -> iconColor.copy(alpha = 0.42f)
                else -> if (fk.isDark) Color(0x140F172A) else Color(0x24FFFFFF)
            }

            Surface(
                color = fk.toastContainer,
                shape = RoundedCornerShape(50),
                border = BorderStroke(1.dp, borderColor),
                shadowElevation = 6.dp,
                tonalElevation = 0.dp,
                modifier = Modifier
                    .heightIn(min = 34.dp)
                    .widthIn(max = 360.dp)
                    .wrapContentWidth(),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 7.dp),
                ) {
                    when (active.kind) {
                        ToastKind.SUCCESS -> {
                            Icon(
                                imageVector = Icons.Outlined.Check,
                                contentDescription = null,
                                tint = iconColor,
                                modifier = Modifier.size(14.dp),
                            )
                        }

                        ToastKind.INFO -> {
                            Box(
                                contentAlignment = Alignment.Center,
                                modifier = Modifier.size(14.dp),
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(8.dp)
                                        .clip(CircleShape)
                                        .background(iconColor),
                                )
                            }
                        }

                        ToastKind.ERROR -> {
                            Icon(
                                imageVector = Icons.Outlined.ErrorOutline,
                                contentDescription = null,
                                tint = iconColor,
                                modifier = Modifier.size(14.dp),
                            )
                        }
                    }
                    Spacer(modifier = Modifier.width(7.dp))
                    Text(
                        text = active.text,
                        color = fk.toastContent,
                        fontSize = 12.5.sp,
                        fontWeight = FontWeight.Medium,
                        lineHeight = 17.sp,
                        maxLines = if (active.kind == ToastKind.ERROR) 2 else 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        }
    }
}
