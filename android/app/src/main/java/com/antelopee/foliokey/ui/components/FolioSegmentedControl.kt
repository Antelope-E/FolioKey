package com.antelopee.foliokey.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.antelopee.foliokey.ui.theme.LocalFolioKeyColors

/**
 * Lightweight translucent segmented control matching desktop capsule tabs.
 */
@Composable
fun <T> FolioSegmentedControl(
    items: List<Pair<T, String>>,
    selectedValue: T,
    onSelect: (T) -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
) {
    val fk = LocalFolioKeyColors.current
    val trackColor = if (fk.isDark) fk.canvas else fk.input
    val activePillColor = if (fk.isDark) fk.elevated else fk.card

    Surface(
        color = trackColor,
        shape = RoundedCornerShape(12.dp),
        border = BorderStroke(1.dp, fk.border),
        tonalElevation = 0.dp,
        shadowElevation = 0.dp,
        modifier = modifier
            .fillMaxWidth()
            .height(40.dp),
    ) {
        Row(
            horizontalArrangement = Arrangement.spacedBy(3.dp),
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier
                .fillMaxSize()
                .padding(3.dp),
        ) {
            items.forEach { (value, label) ->
                val selected = value == selectedValue
                Surface(
                    color = if (selected) activePillColor else Color.Transparent,
                    shape = RoundedCornerShape(9.dp),
                    border = if (selected) BorderStroke(0.5.dp, fk.border) else null,
                    shadowElevation = if (selected && !fk.isDark) 1.dp else 0.dp,
                    tonalElevation = 0.dp,
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxHeight()
                        .clip(RoundedCornerShape(9.dp))
                        .clickable(enabled = enabled) { onSelect(value) },
                ) {
                    Box(
                        contentAlignment = Alignment.Center,
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(horizontal = 6.dp),
                    ) {
                        Text(
                            text = label,
                            color = when {
                                !enabled && !selected -> fk.textMuted
                                !enabled -> fk.accent.copy(alpha = 0.65f)
                                selected -> fk.accent
                                else -> fk.textSecondary
                            },
                            fontSize = 12.5.sp,
                            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                            maxLines = 1,
                            softWrap = false,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
            }
        }
    }
}
