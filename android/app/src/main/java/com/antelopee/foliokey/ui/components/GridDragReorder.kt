package com.antelopee.foliokey.ui.components

import android.os.SystemClock
import androidx.compose.foundation.gestures.detectDragGesturesAfterLongPress
import androidx.compose.foundation.gestures.scrollBy
import androidx.compose.foundation.lazy.grid.LazyGridItemInfo
import androidx.compose.foundation.lazy.grid.LazyGridState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.hapticfeedback.HapticFeedback
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.dp
import com.antelopee.foliokey.ffi.FfiVaultEntry
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

@Stable
class GridDragState {
    var draggingUuid by mutableStateOf<String?>(null)
        internal set
    var dragOffsetX by mutableFloatStateOf(0f)
        internal set
    var dragOffsetY by mutableFloatStateOf(0f)
        internal set
}

@Composable
fun rememberGridDragState(): GridDragState = remember { GridDragState() }

/**
 * Outer-container 2D long-press drag reorder attached to the wrapper around [LazyVerticalGrid].
 * Deducts `beforeContentPadding` for hit-testing and uses an `awaitingIndex` frame lock to
 * prevent 120Hz ping-pong jitter while layout positions settle.
 */
fun Modifier.gridDragReorder(
    enabled: Boolean,
    gridState: LazyGridState,
    dragState: GridDragState,
    visibleEntries: List<FfiVaultEntry>,
    haptic: HapticFeedback,
    scope: CoroutineScope,
    onDragStart: () -> Unit,
    onSwap: (visibleSnapshot: List<String>, fromIndex: Int, toIndex: Int) -> Unit,
    onDragEnd: () -> Unit,
    onDragCancel: () -> Unit,
): Modifier = composed {
    val latestEnabled by rememberUpdatedState(enabled)
    val latestEntries by rememberUpdatedState(visibleEntries)
    val latestOnDragStart by rememberUpdatedState(onDragStart)
    val latestOnSwap by rememberUpdatedState(onSwap)
    val latestOnDragEnd by rememberUpdatedState(onDragEnd)
    val latestOnDragCancel by rememberUpdatedState(onDragCancel)
    val edgeThresholdPx = with(LocalDensity.current) { 56.dp.toPx() }
    val maxScrollStepPx = with(LocalDensity.current) { 18.dp.toPx() }

    this.pointerInput(gridState, dragState) {
        var autoScrollJob: Job? = null
        var currentPointerY = 0f
        var awaitingIndex: Int? = null
        var awaitingSetAtMs: Long = 0L

        fun stopAutoScroll() {
            autoScrollJob?.cancel()
            autoScrollJob = null
        }

        fun findItemAt(pointerX: Float, pointerY: Float): LazyGridItemInfo? {
            val contentY = pointerY - gridState.layoutInfo.beforeContentPadding.toFloat()
            return gridState.layoutInfo.visibleItemsInfo.firstOrNull { info ->
                pointerX >= info.offset.x &&
                    pointerX <= info.offset.x + info.size.width &&
                    contentY >= info.offset.y &&
                    contentY <= info.offset.y + info.size.height
            }
        }

        fun trySwapIfNeeded(uuid: String) {
            val entriesSnapshot = latestEntries
            val visibleInfos = gridState.layoutInfo.visibleItemsInfo
            val currentInfo = visibleInfos.firstOrNull { it.key == uuid } ?: return

            val pendingIdx = awaitingIndex
            if (pendingIdx != null) {
                if (currentInfo.index == pendingIdx) {
                    awaitingIndex = null
                } else if (SystemClock.uptimeMillis() - awaitingSetAtMs < 140L) {
                    return
                } else {
                    awaitingIndex = null
                }
            }

            val fromIndex = entriesSnapshot.indexOfFirst { it.uuid == uuid }
            if (fromIndex < 0) return

            val centerX = currentInfo.offset.x + currentInfo.size.width / 2f + dragState.dragOffsetX
            val centerY = currentInfo.offset.y + currentInfo.size.height / 2f + dragState.dragOffsetY

            val targetInfo = visibleInfos.firstOrNull { info ->
                info.key != uuid &&
                    centerX >= info.offset.x &&
                    centerX <= info.offset.x + info.size.width &&
                    centerY >= info.offset.y &&
                    centerY <= info.offset.y + info.size.height
            } ?: return

            val toIndex = entriesSnapshot.indexOfFirst { it.uuid == targetInfo.key }
            if (toIndex < 0 || toIndex == fromIndex) return

            awaitingIndex = toIndex
            awaitingSetAtMs = SystemClock.uptimeMillis()
            dragState.dragOffsetX += (currentInfo.offset.x - targetInfo.offset.x).toFloat()
            dragState.dragOffsetY += (currentInfo.offset.y - targetInfo.offset.y).toFloat()
            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
            latestOnSwap(entriesSnapshot.map { it.uuid }, fromIndex, toIndex)
        }

        fun updateAutoScroll() {
            val activeUuid = dragState.draggingUuid
            if (activeUuid == null) {
                stopAutoScroll()
                return
            }
            val viewportHeight = gridState.layoutInfo.viewportSize.height.toFloat()
            val scrollDelta = when {
                currentPointerY < edgeThresholdPx && edgeThresholdPx > 0f -> {
                    val ratio = ((edgeThresholdPx - currentPointerY) / edgeThresholdPx).coerceIn(0f, 1f)
                    -maxScrollStepPx * ratio
                }
                currentPointerY > viewportHeight - edgeThresholdPx && edgeThresholdPx > 0f -> {
                    val ratio = ((currentPointerY - (viewportHeight - edgeThresholdPx)) / edgeThresholdPx).coerceIn(0f, 1f)
                    maxScrollStepPx * ratio
                }
                else -> 0f
            }

            if (scrollDelta == 0f) {
                stopAutoScroll()
            } else if (autoScrollJob?.isActive != true) {
                autoScrollJob = scope.launch {
                    while (isActive && dragState.draggingUuid != null) {
                        val vh = gridState.layoutInfo.viewportSize.height.toFloat()
                        val delta = when {
                            currentPointerY < edgeThresholdPx && edgeThresholdPx > 0f -> {
                                val r = ((edgeThresholdPx - currentPointerY) / edgeThresholdPx).coerceIn(0f, 1f)
                                -maxScrollStepPx * r
                            }
                            currentPointerY > vh - edgeThresholdPx && edgeThresholdPx > 0f -> {
                                val r = ((currentPointerY - (vh - edgeThresholdPx)) / edgeThresholdPx).coerceIn(0f, 1f)
                                maxScrollStepPx * r
                            }
                            else -> 0f
                        }
                        if (delta == 0f) break
                        val consumed = gridState.scrollBy(delta)
                        if (consumed != 0f) {
                            dragState.dragOffsetY += consumed
                            dragState.draggingUuid?.let { trySwapIfNeeded(it) }
                        }
                        delay(16L)
                    }
                }
            }
        }

        detectDragGesturesAfterLongPress(
            onDragStart = { startOffset ->
                if (!latestEnabled || latestEntries.size <= 1) return@detectDragGesturesAfterLongPress
                val hit = findItemAt(startOffset.x, startOffset.y) ?: return@detectDragGesturesAfterLongPress
                val uuid = hit.key as? String ?: return@detectDragGesturesAfterLongPress
                awaitingIndex = null
                currentPointerY = startOffset.y
                dragState.draggingUuid = uuid
                dragState.dragOffsetX = 0f
                dragState.dragOffsetY = 0f
                haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                latestOnDragStart()
            },
            onDrag = { change, dragAmount ->
                val activeUuid = dragState.draggingUuid ?: return@detectDragGesturesAfterLongPress
                change.consume()
                currentPointerY = change.position.y
                dragState.dragOffsetX += dragAmount.x
                dragState.dragOffsetY += dragAmount.y
                trySwapIfNeeded(activeUuid)
                updateAutoScroll()
            },
            onDragEnd = {
                stopAutoScroll()
                awaitingIndex = null
                if (dragState.draggingUuid != null) {
                    dragState.draggingUuid = null
                    dragState.dragOffsetX = 0f
                    dragState.dragOffsetY = 0f
                    latestOnDragEnd()
                }
            },
            onDragCancel = {
                stopAutoScroll()
                awaitingIndex = null
                if (dragState.draggingUuid != null) {
                    dragState.draggingUuid = null
                    dragState.dragOffsetX = 0f
                    dragState.dragOffsetY = 0f
                    latestOnDragCancel()
                }
            },
        )
    }
}
