package com.antelopee.foliokey.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/**
 * Monochrome geometric folded-folio & keyhole logo matching desktop/public/icon.svg.
 */
@Composable
fun BrandLogo(
    modifier: Modifier = Modifier,
    size: Dp = 44.dp,
) {
    Canvas(modifier = modifier.size(size)) {
        val w = this.size.width
        val h = this.size.height
        val sx = w / 512f
        val sy = h / 512f

        val bgColor = Color(0xFF141518)
        val borderColor = Color.White.copy(alpha = 0.22f)

        drawRoundRect(
            color = bgColor,
            topLeft = Offset(24f * sx, 24f * sy),
            size = Size(464f * sx, 464f * sy),
            cornerRadius = CornerRadius(112f * sx, 112f * sy),
        )
        drawRoundRect(
            color = borderColor,
            topLeft = Offset(24f * sx, 24f * sy),
            size = Size(464f * sx, 464f * sy),
            cornerRadius = CornerRadius(112f * sx, 112f * sy),
            style = Stroke(width = 10f * sx),
        )

        val folioPath = Path().apply {
            moveTo(156f * sx, 120f * sy)
            lineTo(308f * sx, 120f * sy)
            lineTo(388f * sx, 200f * sy)
            lineTo(388f * sx, 364f * sy)
            cubicTo(388f * sx, 379.464f * sy, 375.464f * sx, 392f * sy, 360f * sx, 392f * sy)
            lineTo(156f * sx, 392f * sy)
            cubicTo(140.536f * sx, 392f * sy, 128f * sx, 379.464f * sy, 128f * sx, 364f * sy)
            lineTo(128f * sx, 148f * sy)
            cubicTo(128f * sx, 132.536f * sy, 140.536f * sx, 120f * sy, 156f * sx, 120f * sy)
            close()
        }
        drawPath(path = folioPath, color = Color.White)

        val notchPath = Path().apply {
            moveTo(308f * sx, 120f * sy)
            lineTo(388f * sx, 200f * sy)
            lineTo(328f * sx, 200f * sy)
            cubicTo(316.954f * sx, 200f * sy, 308f * sx, 191.046f * sy, 308f * sx, 180f * sy)
            close()
        }
        drawPath(path = notchPath, color = bgColor.copy(alpha = 0.28f))

        drawCircle(
            color = bgColor,
            radius = 36f * sx,
            center = Offset(258f * sx, 236f * sy),
        )

        val keyholeStem = Path().apply {
            moveTo(238f * sx, 258f * sy)
            lineTo(278f * sx, 258f * sy)
            lineTo(288f * sx, 342f * sy)
            lineTo(228f * sx, 342f * sy)
            close()
        }
        drawPath(path = keyholeStem, color = bgColor)
    }
}
