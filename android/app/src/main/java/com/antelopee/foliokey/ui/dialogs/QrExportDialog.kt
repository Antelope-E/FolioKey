package com.antelopee.foliokey.ui.dialogs

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import com.antelopee.foliokey.ui.components.FolioDialog
import com.antelopee.foliokey.ui.theme.LocalFolioKeyColors
import com.antelopee.foliokey.viewmodel.QrExportState
import kotlin.math.ceil

@Composable
fun QrExportDialog(
    state: QrExportState,
    flagSecureEnabled: Boolean,
    onDismiss: () -> Unit,
) {
    val fk = LocalFolioKeyColors.current

    FolioDialog(
        title = state.title,
        subtitle = state.subtitle.ifBlank { null },
        onDismissRequest = onDismiss,
        flagSecureEnabled = flagSecureEnabled,
        confirmText = "关闭并擦除",
        onConfirm = onDismiss,
        dismissText = null,
    ) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState()),
        ) {
            val width = state.matrix.width.toInt()
            val modules = state.matrix.modules
            val quietZone = 4
            val totalModules = width + quietZone * 2

            Canvas(
                modifier = Modifier
                    .sizeIn(maxWidth = 240.dp, maxHeight = 240.dp)
                    .fillMaxWidth(0.86f)
                    .aspectRatio(1f)
                    .clip(RoundedCornerShape(12.dp))
                    .background(Color.White)
                    .padding(8.dp),
            ) {
                drawRect(color = Color.White)
                if (width > 0 && modules.size >= width * width) {
                    val cellSize = size.minDimension / totalModules.toFloat()
                    val drawSize = ceil(cellSize)
                    for (row in 0 until width) {
                        val rowOffset = row * width
                        for (col in 0 until width) {
                            if (modules[rowOffset + col].toInt() != 0) {
                                drawRect(
                                    color = Color.Black,
                                    topLeft = Offset(
                                        x = (col + quietZone) * cellSize,
                                        y = (row + quietZone) * cellSize,
                                    ),
                                    size = Size(drawSize, drawSize),
                                )
                            }
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(12.dp))
            Text(
                text = "二维码包含敏感密钥，关闭窗口、锁屏或退至后台后将立即从内存擦除。",
                color = fk.textSecondary,
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}
