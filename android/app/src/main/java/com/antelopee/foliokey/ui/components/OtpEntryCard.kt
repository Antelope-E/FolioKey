package com.antelopee.foliokey.ui.components

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.SizeTransform
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicText
import androidx.compose.foundation.text.TextAutoSize
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material.icons.outlined.MoreVert
import androidx.compose.material.icons.outlined.QrCode2
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Star
import androidx.compose.material.icons.outlined.StarBorder
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.ripple
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.PlatformTextStyle
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.LineHeightStyle
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.TextUnit
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.zIndex
import com.antelopee.foliokey.data.CardDensity
import com.antelopee.foliokey.data.NextOtpMode
import com.antelopee.foliokey.ffi.FfiOtpSnapshot
import com.antelopee.foliokey.ffi.FfiOtpType
import com.antelopee.foliokey.ffi.FfiVaultEntry
import com.antelopee.foliokey.ui.theme.FolioKeyColors
import com.antelopee.foliokey.ui.theme.LocalFolioKeyColors
import com.antelopee.foliokey.ui.theme.MonogramPalette

@Immutable
data class CardStyleSpec(
    val columns: Int,
    val density: CardDensity,
    val horizontalPadding: Dp,
    val verticalPadding: Dp,
    val cornerRadius: Dp,
    val showAvatar: Boolean,
    val avatarSize: Dp,
    val showAccountName: Boolean,
    val ringSize: Dp,
    val issuerFontSize: TextUnit,
    val accountFontSize: TextUnit,
    val codeFontSize: TextUnit,
    val codeLetterSpacing: TextUnit,
    val nextCodeFontSize: TextUnit,
    val nextCodeSlotHeight: Dp,
)

fun resolveCardStyle(columns: Int, density: CardDensity): CardStyleSpec {
    val cols = columns.coerceIn(1, 3)
    return when (cols) {
        1 -> when (density) {
            CardDensity.STANDARD -> CardStyleSpec(
                columns = 1,
                density = density,
                horizontalPadding = 12.dp,
                verticalPadding = 10.dp,
                cornerRadius = 16.dp,
                showAvatar = true,
                avatarSize = 36.dp,
                showAccountName = true,
                ringSize = 32.dp,
                issuerFontSize = 13.5.sp,
                accountFontSize = 11.5.sp,
                codeFontSize = 26.sp,
                codeLetterSpacing = 1.4.sp,
                nextCodeFontSize = 10.5.sp,
                nextCodeSlotHeight = 15.dp,
            )
            CardDensity.COMPACT -> CardStyleSpec(
                columns = 1,
                density = density,
                horizontalPadding = 11.dp,
                verticalPadding = 7.dp,
                cornerRadius = 12.dp,
                showAvatar = true,
                avatarSize = 28.dp,
                showAccountName = true,
                ringSize = 24.dp,
                issuerFontSize = 13.5.sp,
                accountFontSize = 11.sp,
                codeFontSize = 22.sp,
                codeLetterSpacing = 0.9.sp,
                nextCodeFontSize = 10.sp,
                nextCodeSlotHeight = 14.dp,
            )
            CardDensity.MINIMAL -> CardStyleSpec(
                columns = 1,
                density = density,
                horizontalPadding = 10.dp,
                verticalPadding = 5.dp,
                cornerRadius = 10.dp,
                showAvatar = false,
                avatarSize = 0.dp,
                showAccountName = true,
                ringSize = 0.dp,
                issuerFontSize = 12.5.sp,
                accountFontSize = 10.5.sp,
                codeFontSize = 20.sp,
                codeLetterSpacing = 0.6.sp,
                nextCodeFontSize = 9.5.sp,
                nextCodeSlotHeight = 13.dp,
            )
        }
        2 -> when (density) {
            CardDensity.STANDARD -> CardStyleSpec(
                columns = 2,
                density = density,
                horizontalPadding = 10.dp,
                verticalPadding = 8.dp,
                cornerRadius = 12.dp,
                showAvatar = true,
                avatarSize = 20.dp,
                showAccountName = true,
                ringSize = 0.dp,
                issuerFontSize = 12.5.sp,
                accountFontSize = 11.sp,
                codeFontSize = 22.sp,
                codeLetterSpacing = 0.8.sp,
                nextCodeFontSize = 10.sp,
                nextCodeSlotHeight = 15.dp,
            )
            CardDensity.COMPACT -> CardStyleSpec(
                columns = 2,
                density = density,
                horizontalPadding = 9.dp,
                verticalPadding = 5.dp,
                cornerRadius = 12.dp,
                showAvatar = false,
                avatarSize = 0.dp,
                showAccountName = true,
                ringSize = 0.dp,
                issuerFontSize = 12.sp,
                accountFontSize = 10.sp,
                codeFontSize = 20.5.sp,
                codeLetterSpacing = 0.5.sp,
                nextCodeFontSize = 9.5.sp,
                nextCodeSlotHeight = 15.dp,
            )
            CardDensity.MINIMAL -> CardStyleSpec(
                columns = 2,
                density = density,
                horizontalPadding = 8.dp,
                verticalPadding = 4.5.dp,
                cornerRadius = 10.dp,
                showAvatar = false,
                avatarSize = 0.dp,
                showAccountName = false,
                ringSize = 0.dp,
                issuerFontSize = 11.5.sp,
                accountFontSize = 10.sp,
                codeFontSize = 19.5.sp,
                codeLetterSpacing = 0.4.sp,
                nextCodeFontSize = 8.5.sp,
                nextCodeSlotHeight = 11.dp,
            )
        }
        else -> when (density) {
            CardDensity.STANDARD -> CardStyleSpec(
                columns = 3,
                density = density,
                horizontalPadding = 8.dp,
                verticalPadding = 6.dp,
                cornerRadius = 10.dp,
                showAvatar = false,
                avatarSize = 0.dp,
                showAccountName = true,
                ringSize = 0.dp,
                issuerFontSize = 11.5.sp,
                accountFontSize = 9.5.sp,
                codeFontSize = 19.sp,
                codeLetterSpacing = 0.3.sp,
                nextCodeFontSize = 9.sp,
                nextCodeSlotHeight = 14.dp,
            )
            CardDensity.COMPACT -> CardStyleSpec(
                columns = 3,
                density = density,
                horizontalPadding = 7.dp,
                verticalPadding = 4.5.dp,
                cornerRadius = 10.dp,
                showAvatar = false,
                avatarSize = 0.dp,
                showAccountName = true,
                ringSize = 0.dp,
                issuerFontSize = 11.sp,
                accountFontSize = 9.sp,
                codeFontSize = 18.5.sp,
                codeLetterSpacing = 0.2.sp,
                nextCodeFontSize = 9.sp,
                nextCodeSlotHeight = 13.dp,
            )
            CardDensity.MINIMAL -> CardStyleSpec(
                columns = 3,
                density = density,
                horizontalPadding = 6.dp,
                verticalPadding = 4.dp,
                cornerRadius = 10.dp,
                showAvatar = false,
                avatarSize = 0.dp,
                showAccountName = false,
                ringSize = 0.dp,
                issuerFontSize = 10.5.sp,
                accountFontSize = 9.sp,
                codeFontSize = 17.5.sp,
                codeLetterSpacing = 0.2.sp,
                nextCodeFontSize = 8.5.sp,
                nextCodeSlotHeight = 11.dp,
            )
        }
    }
}

private val NoFontPaddingPlatformStyle = PlatformTextStyle(includeFontPadding = false)

@Composable
fun OtpEntryCard(
    entry: FfiVaultEntry,
    snapshot: FfiOtpSnapshot?,
    isMasked: Boolean,
    globalMasked: Boolean,
    isFocused: Boolean,
    hasActiveFocus: Boolean,
    nextOtpMode: NextOtpMode,
    nextOtpThresholdSecs: Int,
    gridColumns: Int,
    cardDensity: CardDensity,
    justCopied: Boolean,
    copiedPulseSeq: Int,
    isDragging: Boolean,
    dragOffsetXProvider: () -> Float,
    dragOffsetYProvider: () -> Float,
    currentSec: Long,
    frameTimeMsProvider: () -> Long,
    onCardClick: () -> Unit,
    onCopyNextCode: (String) -> Unit,
    onToggleReveal: () -> Unit,
    onToggleFavorite: () -> Unit,
    onIncrementHotp: () -> Unit,
    onEdit: () -> Unit,
    onExportQr: () -> Unit,
    onDelete: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val fk = LocalFolioKeyColors.current
    val haptic = LocalHapticFeedback.current
    val density = LocalDensity.current
    var menuExpanded by remember { mutableStateOf(false) }

    val style = remember(gridColumns, cardDensity) {
        resolveCardStyle(gridColumns, cardDensity)
    }

    val primaryTitle = entry.issuer.ifBlank { entry.name.ifBlank { "未命名账号" } }
    val secondaryTitle = when {
        entry.issuer.isNotBlank() && entry.name.isNotBlank() -> entry.name
        else -> ""
    }

    val rawCode = snapshot?.code
    val compactSpaceOmit = style.columns >= 3 && (rawCode?.length ?: 0) >= 8
    val displayCode = remember(rawCode, isMasked, compactSpaceOmit) {
        if (rawCode == null) {
            "— —"
        } else if (isMasked) {
            formatMaskedCode(rawCode, compactSpaceOmit)
        } else {
            formatOtpCode(rawCode, compactSpaceOmit)
        }
    }

    val periodSecs = remember(entry.period, snapshot?.period) {
        val fromSnap = snapshot?.period?.toInt() ?: 0
        if (fromSnap > 0) fromSnap else entry.period.toInt().coerceAtLeast(1)
    }

    val isOtherType = entry.otpType == FfiOtpType.OTHER
    val isTimedOtp = entry.otpType == FfiOtpType.TOTP || entry.otpType == FfiOtpType.STEAM
    val remainingSecs = remember(currentSec, periodSecs, isTimedOtp) {
        if (!isTimedOtp) {
            0
        } else {
            val safeSec = currentSec.coerceAtLeast(0L)
            (periodSecs - (safeSec % periodSecs).toInt()).let { rem ->
                if (rem <= 0) periodSecs else rem
            }
        }
    }

    val hasValidNextCode = isTimedOtp && !snapshot?.nextCode.isNullOrBlank()
    val showNextCode = remember(
        hasValidNextCode,
        nextOtpMode,
        nextOtpThresholdSecs,
        remainingSecs,
    ) {
        if (!hasValidNextCode) {
            false
        } else {
            when (nextOtpMode) {
                NextOtpMode.OFF -> false
                NextOtpMode.ALWAYS -> true
                NextOtpMode.THRESHOLD -> remainingSecs <= nextOtpThresholdSecs
            }
        }
    }

    val targetCodeColor = when {
        isOtherType -> fk.textSecondary
        isMasked -> fk.textSecondary
        isTimedOtp && remainingSecs <= 3 -> fk.danger
        isTimedOtp && remainingSecs <= 5 -> fk.warning
        else -> fk.codeHero
    }
    val codeColor by animateColorAsState(
        targetValue = targetCodeColor,
        animationSpec = tween(durationMillis = 200),
        label = "otpCodeColor",
    )

    val nextCodeAlpha by animateFloatAsState(
        targetValue = if (remainingSecs <= 5) 0.80f else 0.42f,
        animationSpec = tween(durationMillis = 220),
        label = "nextCodeAlpha",
    )

    val palette = remember(primaryTitle, fk.monograms) {
        val idx = (primaryTitle.lowercase().hashCode() and Int.MAX_VALUE) % fk.monograms.size
        fk.monograms[idx]
    }
    val monogramChar = remember(primaryTitle) {
        primaryTitle.trim().firstOrNull()?.uppercaseChar()?.toString() ?: "F"
    }

    val interactionSource = remember { MutableInteractionSource() }
    val isPressed by interactionSource.collectIsPressedAsState()

    val targetAlpha = if (hasActiveFocus && !isFocused && !isDragging) {
        if (fk.isDark) 0.45f else 0.38f
    } else {
        1f
    }
    val animatedAlpha by animateFloatAsState(
        targetValue = targetAlpha,
        animationSpec = tween(durationMillis = 180),
        label = "cardFocusAlpha",
    )
    val targetScale = when {
        isDragging -> 1.03f
        isPressed -> 0.975f
        isFocused -> 1.015f
        else -> 1f
    }
    val animatedScale by animateFloatAsState(
        targetValue = targetScale,
        animationSpec = spring(stiffness = Spring.StiffnessMediumLow),
        label = "cardScale",
    )
    val dragShadowPx = with(density) { 10.dp.toPx() }
    val focusShadowPx = with(density) { 4.dp.toPx() }

    val pulseProgress = remember { Animatable(0f) }
    LaunchedEffect(copiedPulseSeq, justCopied) {
        if (justCopied && copiedPulseSeq > 0) {
            pulseProgress.snapTo(1f)
            pulseProgress.animateTo(0f, animationSpec = tween(durationMillis = 320))
        }
    }

    val cardShape = remember(style.cornerRadius) { RoundedCornerShape(style.cornerRadius) }
    val cornerRadiusPx = with(density) { style.cornerRadius.toPx() }
    val pulseStrokePx = with(density) { 2.dp.toPx() }
    val borderColor = when {
        isDragging -> fk.accent
        isFocused -> fk.accent.copy(alpha = 0.72f)
        else -> fk.border
    }

    Surface(
        modifier = modifier
            .fillMaxWidth()
            .zIndex(if (isDragging) 10f else if (isFocused) 2f else 0f)
            .graphicsLayer {
                alpha = animatedAlpha
                scaleX = animatedScale
                scaleY = animatedScale
                translationX = if (isDragging) dragOffsetXProvider() else 0f
                translationY = if (isDragging) dragOffsetYProvider() else 0f
                shadowElevation = when {
                    isDragging -> dragShadowPx
                    isFocused -> focusShadowPx
                    else -> 0f
                }
                shape = cardShape
                clip = true
            }
            .border(
                width = if (isFocused || isDragging) 1.3.dp else 1.dp,
                color = borderColor,
                shape = cardShape,
            )
            .drawWithContent {
                drawContent()
                val p = pulseProgress.value
                if (p > 0f) {
                    val currentStroke = pulseStrokePx * (1f + 0.5f * p)
                    val inset = currentStroke / 2f
                    drawRoundRect(
                        color = fk.accent.copy(alpha = 0.85f * p),
                        topLeft = Offset(inset, inset),
                        size = Size(
                            width = (size.width - currentStroke).coerceAtLeast(0f),
                            height = (size.height - currentStroke).coerceAtLeast(0f),
                        ),
                        cornerRadius = CornerRadius(
                            (cornerRadiusPx - inset).coerceAtLeast(0f),
                            (cornerRadiusPx - inset).coerceAtLeast(0f),
                        ),
                        style = Stroke(width = currentStroke),
                    )
                }
            }
            .clickable(
                interactionSource = interactionSource,
                indication = ripple(),
                onClick = onCardClick,
            ),
        color = fk.card,
        shape = cardShape,
        tonalElevation = 0.dp,
    ) {
        val nextCodeValue = snapshot?.nextCode
        when {
            style.columns == 1 && style.density == CardDensity.STANDARD -> {
                SingleStandardContent(
                    entry = entry,
                    snapshot = snapshot,
                    style = style,
                    primaryTitle = primaryTitle,
                    secondaryTitle = secondaryTitle,
                    monogramChar = monogramChar,
                    palette = palette,
                    displayCode = displayCode,
                    codeColor = codeColor,
                    isMasked = isMasked,
                    globalMasked = globalMasked,
                    nextOtpMode = nextOtpMode,
                    showNextCode = showNextCode,
                    nextCodeValue = nextCodeValue,
                    nextCodeAlpha = nextCodeAlpha,
                    compactSpaceOmit = compactSpaceOmit,
                    periodSecs = periodSecs,
                    remainingSecs = remainingSecs,
                    frameTimeMsProvider = frameTimeMsProvider,
                    menuExpanded = menuExpanded,
                    onMenuExpandChange = { menuExpanded = it },
                    onCopyNextCode = { next ->
                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        onCopyNextCode(next)
                    },
                    onToggleReveal = onToggleReveal,
                    onToggleFavorite = onToggleFavorite,
                    onIncrementHotp = {
                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        onIncrementHotp()
                    },
                    onEdit = onEdit,
                    onExportQr = onExportQr,
                    onDelete = onDelete,
                    fk = fk,
                )
            }

            style.columns == 1 -> {
                SingleCompactOrMinimalContent(
                    entry = entry,
                    style = style,
                    primaryTitle = primaryTitle,
                    secondaryTitle = secondaryTitle,
                    monogramChar = monogramChar,
                    palette = palette,
                    displayCode = displayCode,
                    codeColor = codeColor,
                    isMasked = isMasked,
                    globalMasked = globalMasked,
                    nextOtpMode = nextOtpMode,
                    showNextCode = showNextCode,
                    nextCodeValue = nextCodeValue,
                    nextCodeAlpha = nextCodeAlpha,
                    compactSpaceOmit = compactSpaceOmit,
                    periodSecs = periodSecs,
                    remainingSecs = remainingSecs,
                    frameTimeMsProvider = frameTimeMsProvider,
                    menuExpanded = menuExpanded,
                    onMenuExpandChange = { menuExpanded = it },
                    onCopyNextCode = { next ->
                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        onCopyNextCode(next)
                    },
                    onToggleReveal = onToggleReveal,
                    onToggleFavorite = onToggleFavorite,
                    onIncrementHotp = {
                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        onIncrementHotp()
                    },
                    onEdit = onEdit,
                    onExportQr = onExportQr,
                    onDelete = onDelete,
                    fk = fk,
                )
            }

            else -> {
                MultiColumnContent(
                    entry = entry,
                    style = style,
                    primaryTitle = primaryTitle,
                    secondaryTitle = secondaryTitle,
                    monogramChar = monogramChar,
                    palette = palette,
                    displayCode = displayCode,
                    codeColor = codeColor,
                    isMasked = isMasked,
                    globalMasked = globalMasked,
                    nextOtpMode = nextOtpMode,
                    showNextCode = showNextCode,
                    nextCodeValue = nextCodeValue,
                    nextCodeAlpha = nextCodeAlpha,
                    compactSpaceOmit = compactSpaceOmit,
                    periodSecs = periodSecs,
                    remainingSecs = remainingSecs,
                    frameTimeMsProvider = frameTimeMsProvider,
                    menuExpanded = menuExpanded,
                    onMenuExpandChange = { menuExpanded = it },
                    onCopyNextCode = { next ->
                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        onCopyNextCode(next)
                    },
                    onToggleReveal = onToggleReveal,
                    onToggleFavorite = onToggleFavorite,
                    onIncrementHotp = {
                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        onIncrementHotp()
                    },
                    onEdit = onEdit,
                    onExportQr = onExportQr,
                    onDelete = onDelete,
                    fk = fk,
                )
            }
        }
    }
}

@Composable
private fun SingleStandardContent(
    entry: FfiVaultEntry,
    snapshot: FfiOtpSnapshot?,
    style: CardStyleSpec,
    primaryTitle: String,
    secondaryTitle: String,
    monogramChar: String,
    palette: MonogramPalette,
    displayCode: String,
    codeColor: Color,
    isMasked: Boolean,
    globalMasked: Boolean,
    nextOtpMode: NextOtpMode,
    showNextCode: Boolean,
    nextCodeValue: String?,
    nextCodeAlpha: Float,
    compactSpaceOmit: Boolean,
    periodSecs: Int,
    remainingSecs: Int,
    frameTimeMsProvider: () -> Long,
    menuExpanded: Boolean,
    onMenuExpandChange: (Boolean) -> Unit,
    onCopyNextCode: (String) -> Unit,
    onToggleReveal: () -> Unit,
    onToggleFavorite: () -> Unit,
    onIncrementHotp: () -> Unit,
    onEdit: () -> Unit,
    onExportQr: () -> Unit,
    onDelete: () -> Unit,
    fk: FolioKeyColors,
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = style.horizontalPadding, vertical = style.verticalPadding),
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.fillMaxWidth(),
        ) {
            MonogramBadge(
                letter = monogramChar,
                palette = palette,
                size = style.avatarSize,
                fontSize = 15.sp,
            )
            Spacer(modifier = Modifier.width(10.dp))
            Column(modifier = Modifier.weight(1f)) {
                IssuerWithGroupAndStar(
                    issuer = primaryTitle,
                    firstGroup = entry.groups.firstOrNull(),
                    favorite = entry.favorite,
                    fontSize = style.issuerFontSize,
                    fk = fk,
                )
                val acctText = secondaryTitle.ifBlank { entry.note }
                if (acctText.isNotBlank()) {
                    Text(
                        text = acctText,
                        color = fk.textSecondary,
                        fontSize = style.accountFontSize,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
            EntryActionMenuButton(
                expanded = menuExpanded,
                onExpandChange = onMenuExpandChange,
                isMasked = isMasked,
                globalMasked = globalMasked,
                isOtherType = entry.otpType == FfiOtpType.OTHER,
                isFavorite = entry.favorite,
                nextCode = if (entry.otpType == FfiOtpType.TOTP || entry.otpType == FfiOtpType.STEAM) nextCodeValue else null,
                onCopyNextCode = onCopyNextCode,
                onToggleReveal = onToggleReveal,
                onToggleFavorite = onToggleFavorite,
                onEdit = onEdit,
                onExportQr = onExportQr,
                onDelete = onDelete,
                tint = fk.textSecondary,
                dangerColor = fk.danger,
                buttonSize = 30.dp,
                iconSize = 18.dp,
            )
        }

        Spacer(modifier = Modifier.height(6.dp))

        if (entry.otpType == FfiOtpType.OTHER) {
            OtherOtpTypeBadge(fk = fk, compact = false)
        } else {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    horizontalAlignment = Alignment.Start,
                    modifier = Modifier.weight(1f),
                ) {
                    AnimatedOtpCodeText(
                        displayCode = displayCode,
                        color = codeColor,
                        maxFontSize = style.codeFontSize,
                        letterSpacing = style.codeLetterSpacing,
                        textAlign = TextAlign.Start,
                    )

                    if (!snapshot?.error.isNullOrBlank()) {
                        Text(
                            text = snapshot?.error.orEmpty(),
                            color = fk.danger,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }

                    if (entry.otpType != FfiOtpType.HOTP && nextOtpMode != NextOtpMode.OFF) {
                        Spacer(modifier = Modifier.height(1.dp))
                        Box(
                            contentAlignment = Alignment.CenterStart,
                            modifier = Modifier.heightIn(min = style.nextCodeSlotHeight),
                        ) {
                            if (showNextCode && !nextCodeValue.isNullOrBlank()) {
                                ReadOnlyNextCodeText(
                                    nextCode = nextCodeValue,
                                    isMasked = isMasked,
                                    compactSpaceOmit = compactSpaceOmit,
                                    fontSize = style.nextCodeFontSize,
                                    color = fk.textSecondary.copy(alpha = nextCodeAlpha),
                                    textAlign = TextAlign.Start,
                                )
                            }
                        }
                    }
                }

                if (entry.otpType == FfiOtpType.HOTP) {
                    HotpStepControl(
                        counter = entry.counter,
                        fk = fk,
                        compact = false,
                        onClick = onIncrementHotp,
                    )
                } else {
                    CountdownRing(
                        periodSecs = periodSecs,
                        remainingSecs = remainingSecs,
                        frameTimeMsProvider = frameTimeMsProvider,
                        accentColor = fk.accent,
                        warningColor = fk.warning,
                        dangerColor = fk.danger,
                        trackColor = fk.border,
                        ringSize = style.ringSize,
                        strokeWidth = 2.8.dp,
                        fontSizeSp = 10,
                    )
                }
            }
        }
    }
}

@Composable
private fun SingleCompactOrMinimalContent(
    entry: FfiVaultEntry,
    style: CardStyleSpec,
    primaryTitle: String,
    secondaryTitle: String,
    monogramChar: String,
    palette: MonogramPalette,
    displayCode: String,
    codeColor: Color,
    isMasked: Boolean,
    globalMasked: Boolean,
    nextOtpMode: NextOtpMode,
    showNextCode: Boolean,
    nextCodeValue: String?,
    nextCodeAlpha: Float,
    compactSpaceOmit: Boolean,
    periodSecs: Int,
    remainingSecs: Int,
    frameTimeMsProvider: () -> Long,
    menuExpanded: Boolean,
    onMenuExpandChange: (Boolean) -> Unit,
    onCopyNextCode: (String) -> Unit,
    onToggleReveal: () -> Unit,
    onToggleFavorite: () -> Unit,
    onIncrementHotp: () -> Unit,
    onEdit: () -> Unit,
    onExportQr: () -> Unit,
    onDelete: () -> Unit,
    fk: FolioKeyColors,
) {
    val isMinimal = style.density == CardDensity.MINIMAL
    Column(modifier = Modifier.fillMaxWidth()) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = if (isMinimal) 44.dp else 54.dp)
                .padding(horizontal = style.horizontalPadding, vertical = style.verticalPadding),
        ) {
            if (style.showAvatar) {
                MonogramBadge(
                    letter = monogramChar,
                    palette = palette,
                    size = style.avatarSize,
                    fontSize = 13.sp,
                    cornerRadius = 8.dp,
                )
                Spacer(modifier = Modifier.width(8.dp))
            }

            Column(modifier = Modifier.weight(1f)) {
                IssuerWithGroupAndStar(
                    issuer = primaryTitle,
                    firstGroup = entry.groups.firstOrNull(),
                    favorite = entry.favorite,
                    fontSize = style.issuerFontSize,
                    fk = fk,
                )
                val acctText = secondaryTitle.ifBlank {
                    entry.note.ifBlank { if (entry.otpType == FfiOtpType.STEAM) "Steam" else "" }
                }
                if (acctText.isNotBlank()) {
                    Text(
                        text = acctText,
                        color = fk.textSecondary,
                        fontSize = style.accountFontSize,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        style = TextStyle(platformStyle = NoFontPaddingPlatformStyle),
                    )
                }
            }

            Spacer(modifier = Modifier.width(8.dp))

            val isOtherType = entry.otpType == FfiOtpType.OTHER
            val isTimedOtp = entry.otpType == FfiOtpType.TOTP || entry.otpType == FfiOtpType.STEAM
            val reserveNextSlot = isTimedOtp && nextOtpMode != NextOtpMode.OFF
            if (isOtherType) {
                OtherOtpTypeBadge(fk = fk, compact = true)
            } else {
                Column(
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.Center,
                ) {
                    AnimatedOtpCodeText(
                        displayCode = displayCode,
                        color = codeColor,
                        maxFontSize = style.codeFontSize,
                        letterSpacing = style.codeLetterSpacing,
                        textAlign = TextAlign.Center,
                    )
                    if (reserveNextSlot) {
                        Box(
                            contentAlignment = Alignment.Center,
                            modifier = Modifier.heightIn(min = style.nextCodeSlotHeight),
                        ) {
                            if (showNextCode && !nextCodeValue.isNullOrBlank()) {
                                ReadOnlyNextCodeText(
                                    nextCode = nextCodeValue,
                                    isMasked = isMasked,
                                    compactSpaceOmit = compactSpaceOmit,
                                    fontSize = style.nextCodeFontSize,
                                    color = fk.textSecondary.copy(alpha = nextCodeAlpha),
                                    textAlign = TextAlign.Center,
                                )
                            }
                        }
                    }
                }
            }

            if (entry.otpType == FfiOtpType.HOTP) {
                Spacer(modifier = Modifier.width(6.dp))
                HotpStepControl(
                    counter = entry.counter,
                    fk = fk,
                    compact = true,
                    onClick = onIncrementHotp,
                )
            } else if (isTimedOtp && !isMinimal && style.ringSize > 0.dp) {
                Spacer(modifier = Modifier.width(6.dp))
                CountdownRing(
                    periodSecs = periodSecs,
                    remainingSecs = remainingSecs,
                    frameTimeMsProvider = frameTimeMsProvider,
                    accentColor = fk.accent,
                    warningColor = fk.warning,
                    dangerColor = fk.danger,
                    trackColor = fk.border,
                    ringSize = style.ringSize,
                    strokeWidth = 2.4.dp,
                    fontSizeSp = 9,
                )
            }

            EntryActionMenuButton(
                expanded = menuExpanded,
                onExpandChange = onMenuExpandChange,
                isMasked = isMasked,
                globalMasked = globalMasked,
                isOtherType = isOtherType,
                isFavorite = entry.favorite,
                nextCode = if (isTimedOtp) nextCodeValue else null,
                onCopyNextCode = onCopyNextCode,
                onToggleReveal = onToggleReveal,
                onToggleFavorite = onToggleFavorite,
                onEdit = onEdit,
                onExportQr = onExportQr,
                onDelete = onDelete,
                tint = fk.textMuted,
                dangerColor = fk.danger,
                buttonSize = if (isMinimal) 24.dp else 26.dp,
                iconSize = if (isMinimal) 15.dp else 17.dp,
            )
        }

        if (isMinimal) {
            if (entry.otpType == FfiOtpType.TOTP || entry.otpType == FfiOtpType.STEAM) {
                LinearCountdownBar(
                    periodSecs = periodSecs,
                    frameTimeMsProvider = frameTimeMsProvider,
                    accentColor = fk.accent,
                    warningColor = fk.warning,
                    dangerColor = fk.danger,
                    trackColor = fk.border,
                    modifier = Modifier.fillMaxWidth(),
                )
            } else {
                Spacer(modifier = Modifier.height(3.5.dp))
            }
        }
    }
}

@Composable
private fun MultiColumnContent(
    entry: FfiVaultEntry,
    style: CardStyleSpec,
    primaryTitle: String,
    secondaryTitle: String,
    monogramChar: String,
    palette: MonogramPalette,
    displayCode: String,
    codeColor: Color,
    isMasked: Boolean,
    globalMasked: Boolean,
    nextOtpMode: NextOtpMode,
    showNextCode: Boolean,
    nextCodeValue: String?,
    nextCodeAlpha: Float,
    compactSpaceOmit: Boolean,
    periodSecs: Int,
    remainingSecs: Int,
    frameTimeMsProvider: () -> Long,
    menuExpanded: Boolean,
    onMenuExpandChange: (Boolean) -> Unit,
    onCopyNextCode: (String) -> Unit,
    onToggleReveal: () -> Unit,
    onToggleFavorite: () -> Unit,
    onIncrementHotp: () -> Unit,
    onEdit: () -> Unit,
    onExportQr: () -> Unit,
    onDelete: () -> Unit,
    fk: FolioKeyColors,
) {
    val isMinimal = style.density == CardDensity.MINIMAL
    val isCompact = style.density == CardDensity.COMPACT
    val isThreeCol = style.columns >= 3
    val minHeight = when {
        style.columns == 2 && style.density == CardDensity.STANDARD -> 96.dp
        style.columns == 2 && isCompact -> 70.dp
        style.columns == 2 && isMinimal -> 54.dp
        isThreeCol && style.density == CardDensity.STANDARD -> 86.dp
        isThreeCol && isCompact -> 62.dp
        isThreeCol && isMinimal -> 46.dp
        else -> 0.dp
    }
    val footer = secondaryTitle.ifBlank { entry.note }

    Column(
        verticalArrangement = Arrangement.SpaceBetween,
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = minHeight),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = style.horizontalPadding, vertical = style.verticalPadding),
        ) {
            // Top header row: optional 20.dp avatar (2-col Standard only) + issuer + star + compact menu
            val headerMinHeight = when {
                isThreeCol && isMinimal -> 16.dp
                isCompact || isMinimal -> 18.dp
                else -> 20.dp
            }
            val menuBtnSize = if (isCompact || isMinimal) 18.dp else 20.dp
            val menuIconSize = if (isCompact || isMinimal) 13.dp else 14.dp
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = headerMinHeight),
            ) {
                if (style.showAvatar) {
                    MonogramBadge(
                        letter = monogramChar,
                        palette = palette,
                        size = style.avatarSize,
                        fontSize = 10.sp,
                        cornerRadius = 6.dp,
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                }

                IssuerWithGroupAndStar(
                    issuer = primaryTitle,
                    firstGroup = null,
                    favorite = entry.favorite,
                    fontSize = style.issuerFontSize,
                    fk = fk,
                    modifier = Modifier.weight(1f),
                )

                EntryActionMenuButton(
                    expanded = menuExpanded,
                    onExpandChange = onMenuExpandChange,
                    isMasked = isMasked,
                    globalMasked = globalMasked,
                    isOtherType = entry.otpType == FfiOtpType.OTHER,
                    isFavorite = entry.favorite,
                    nextCode = if (entry.otpType == FfiOtpType.TOTP || entry.otpType == FfiOtpType.STEAM) nextCodeValue else null,
                    onCopyNextCode = onCopyNextCode,
                    onToggleReveal = onToggleReveal,
                    onToggleFavorite = onToggleFavorite,
                    onEdit = onEdit,
                    onExportQr = onExportQr,
                    onDelete = onDelete,
                    tint = fk.textMuted,
                    dangerColor = fk.danger,
                    buttonSize = menuBtnSize,
                    iconSize = menuIconSize,
                )
            }

            Spacer(modifier = Modifier.height(if (isMinimal) 1.5.dp else 3.dp))

            when {
                entry.otpType == FfiOtpType.OTHER -> {
                    OtherOtpTypeBadge(fk = fk, compact = true)
                    if (!isMinimal && footer.isNotBlank()) {
                        Spacer(modifier = Modifier.height(3.dp))
                        Text(
                            text = footer,
                            color = fk.textSecondary,
                            fontSize = style.accountFontSize,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            style = TextStyle(platformStyle = NoFontPaddingPlatformStyle),
                        )
                    }
                }

                // 2-col & 3-col STANDARD: 4 full rows
                style.density == CardDensity.STANDARD -> {
                    AnimatedOtpCodeText(
                        displayCode = displayCode,
                        color = codeColor,
                        maxFontSize = style.codeFontSize,
                        letterSpacing = style.codeLetterSpacing,
                        textAlign = TextAlign.Start,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(modifier = Modifier.height(1.dp))
                    val subRowMinHeight = maxOf(style.nextCodeSlotHeight, 16.dp)
                    if (entry.otpType == FfiOtpType.HOTP) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = subRowMinHeight),
                        ) {
                            HotpStepControl(
                                counter = entry.counter,
                                fk = fk,
                                compact = true,
                                onClick = onIncrementHotp,
                            )
                        }
                    } else {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = subRowMinHeight),
                        ) {
                            Box(
                                contentAlignment = Alignment.CenterStart,
                                modifier = Modifier.weight(1f),
                            ) {
                                if (showNextCode && !nextCodeValue.isNullOrBlank()) {
                                    ReadOnlyNextCodeText(
                                        nextCode = nextCodeValue,
                                        isMasked = isMasked,
                                        compactSpaceOmit = compactSpaceOmit,
                                        fontSize = style.nextCodeFontSize,
                                        color = fk.textSecondary.copy(alpha = nextCodeAlpha),
                                        textAlign = TextAlign.Start,
                                    )
                                }
                            }
                            val secColor = when {
                                remainingSecs <= 3 -> fk.danger
                                remainingSecs <= 5 -> fk.warning
                                else -> fk.textMuted
                            }
                            Text(
                                text = "${remainingSecs}s",
                                color = secColor,
                                fontFamily = FontFamily.Monospace,
                                fontSize = if (isThreeCol) 9.sp else 9.5.sp,
                                fontWeight = FontWeight.Medium,
                                style = TextStyle(platformStyle = NoFontPaddingPlatformStyle),
                            )
                        }
                    }
                    Spacer(modifier = Modifier.height(2.dp))
                    Box(
                        contentAlignment = Alignment.CenterStart,
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 14.dp),
                    ) {
                        if (footer.isNotBlank()) {
                            Text(
                                text = footer,
                                color = fk.textSecondary,
                                fontSize = style.accountFontSize,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                style = TextStyle(platformStyle = NoFontPaddingPlatformStyle),
                            )
                        }
                    }
                }

                // 2-col COMPACT: 3 rows — header / hero code / merged footer (account + quiet next-code)
                !isThreeCol && isCompact -> {
                    AnimatedOtpCodeText(
                        displayCode = displayCode,
                        color = codeColor,
                        maxFontSize = style.codeFontSize,
                        letterSpacing = style.codeLetterSpacing,
                        textAlign = TextAlign.Start,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(modifier = Modifier.height(2.dp))
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 16.dp),
                    ) {
                        if (footer.isNotBlank()) {
                            Text(
                                text = footer,
                                color = fk.textSecondary,
                                fontSize = style.accountFontSize,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                style = TextStyle(platformStyle = NoFontPaddingPlatformStyle),
                                modifier = Modifier.weight(1f),
                            )
                        } else {
                            Spacer(modifier = Modifier.weight(1f))
                        }

                        if (entry.otpType == FfiOtpType.HOTP) {
                            Spacer(modifier = Modifier.width(4.dp))
                            HotpStepControl(
                                counter = entry.counter,
                                fk = fk,
                                compact = true,
                                onClick = onIncrementHotp,
                            )
                        } else if (showNextCode && !nextCodeValue.isNullOrBlank()) {
                            Spacer(modifier = Modifier.width(6.dp))
                            ReadOnlyNextCodeText(
                                nextCode = nextCodeValue,
                                isMasked = isMasked,
                                compactSpaceOmit = compactSpaceOmit,
                                fontSize = style.nextCodeFontSize,
                                color = fk.textSecondary.copy(alpha = nextCodeAlpha),
                                textAlign = TextAlign.End,
                            )
                        }
                    }
                }

                // 3-col COMPACT: 3 rows — header / hero code / account (switches to quiet next-code <= 5s)
                isThreeCol && isCompact -> {
                    AnimatedOtpCodeText(
                        displayCode = displayCode,
                        color = codeColor,
                        maxFontSize = style.codeFontSize,
                        letterSpacing = style.codeLetterSpacing,
                        textAlign = TextAlign.Start,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(modifier = Modifier.height(2.dp))
                    Box(
                        contentAlignment = Alignment.CenterStart,
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 15.dp),
                    ) {
                        if (entry.otpType == FfiOtpType.HOTP) {
                            HotpStepControl(
                                counter = entry.counter,
                                fk = fk,
                                compact = true,
                                onClick = onIncrementHotp,
                            )
                        } else {
                            val showImminentNext = nextOtpMode != NextOtpMode.OFF &&
                                remainingSecs <= 5 &&
                                !nextCodeValue.isNullOrBlank()
                            AnimatedContent(
                                targetState = showImminentNext,
                                transitionSpec = {
                                    fadeIn(tween(180)) togetherWith fadeOut(tween(150))
                                },
                                label = "threeColCompactFooter",
                            ) { showingNext ->
                                if (showingNext && !nextCodeValue.isNullOrBlank()) {
                                    ReadOnlyNextCodeText(
                                        nextCode = nextCodeValue,
                                        isMasked = isMasked,
                                        compactSpaceOmit = compactSpaceOmit,
                                        fontSize = style.nextCodeFontSize,
                                        color = fk.textSecondary.copy(alpha = nextCodeAlpha),
                                        textAlign = TextAlign.Start,
                                    )
                                } else if (footer.isNotBlank()) {
                                    Text(
                                        text = footer,
                                        color = fk.textSecondary,
                                        fontSize = style.accountFontSize,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        style = TextStyle(platformStyle = NoFontPaddingPlatformStyle),
                                    )
                                }
                            }
                        }
                    }
                }

                // 2-col MINIMAL: 2 rows — header / hero code (+ tight optional next-code preview)
                !isThreeCol && isMinimal -> {
                    if (entry.otpType == FfiOtpType.HOTP) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            AnimatedOtpCodeText(
                                displayCode = displayCode,
                                color = codeColor,
                                maxFontSize = style.codeFontSize,
                                letterSpacing = style.codeLetterSpacing,
                                textAlign = TextAlign.Start,
                                modifier = Modifier.weight(1f),
                            )
                            Spacer(modifier = Modifier.width(4.dp))
                            HotpStepControl(
                                counter = entry.counter,
                                fk = fk,
                                compact = true,
                                onClick = onIncrementHotp,
                            )
                        }
                    } else {
                        AnimatedOtpCodeText(
                            displayCode = displayCode,
                            color = codeColor,
                            maxFontSize = style.codeFontSize,
                            letterSpacing = style.codeLetterSpacing,
                            textAlign = TextAlign.Start,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        if (nextOtpMode != NextOtpMode.OFF) {
                            Spacer(modifier = Modifier.height(1.dp))
                            Box(
                                contentAlignment = Alignment.CenterStart,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = style.nextCodeSlotHeight),
                            ) {
                                if (showNextCode && !nextCodeValue.isNullOrBlank()) {
                                    ReadOnlyNextCodeText(
                                        nextCode = nextCodeValue,
                                        isMasked = isMasked,
                                        compactSpaceOmit = compactSpaceOmit,
                                        fontSize = style.nextCodeFontSize,
                                        color = fk.textSecondary.copy(alpha = nextCodeAlpha),
                                        textAlign = TextAlign.Start,
                                    )
                                }
                            }
                        }
                    }
                }

                // 3-col MINIMAL: 2 rows pure code wall — header / hero code
                else -> {
                    if (entry.otpType == FfiOtpType.HOTP) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            AnimatedOtpCodeText(
                                displayCode = displayCode,
                                color = codeColor,
                                maxFontSize = style.codeFontSize,
                                letterSpacing = style.codeLetterSpacing,
                                textAlign = TextAlign.Start,
                                modifier = Modifier.weight(1f),
                            )
                            Spacer(modifier = Modifier.width(3.dp))
                            HotpStepControl(
                                counter = entry.counter,
                                fk = fk,
                                compact = true,
                                onClick = onIncrementHotp,
                            )
                        }
                    } else {
                        AnimatedOtpCodeText(
                            displayCode = displayCode,
                            color = codeColor,
                            maxFontSize = style.codeFontSize,
                            letterSpacing = style.codeLetterSpacing,
                            textAlign = TextAlign.Start,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }
            }
        }

        if (entry.otpType == FfiOtpType.TOTP || entry.otpType == FfiOtpType.STEAM) {
            LinearCountdownBar(
                periodSecs = periodSecs,
                frameTimeMsProvider = frameTimeMsProvider,
                accentColor = fk.accent,
                warningColor = fk.warning,
                dangerColor = fk.danger,
                trackColor = fk.border,
                modifier = Modifier.fillMaxWidth(),
            )
        } else {
            Spacer(modifier = Modifier.height(3.5.dp))
        }
    }
}

@Composable
private fun IssuerWithGroupAndStar(
    issuer: String,
    firstGroup: String?,
    favorite: Boolean,
    fontSize: TextUnit,
    fk: FolioKeyColors,
    modifier: Modifier = Modifier,
) {
    val labelText = remember(issuer, firstGroup, fk.textPrimary, fk.textMuted) {
        buildAnnotatedString {
            withStyle(SpanStyle(color = fk.textPrimary, fontWeight = FontWeight.SemiBold)) {
                append(issuer)
            }
            if (!firstGroup.isNullOrBlank()) {
                withStyle(SpanStyle(color = fk.textMuted, fontWeight = FontWeight.Normal)) {
                    append(" · ")
                    append(firstGroup)
                }
            }
        }
    }
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = modifier,
    ) {
        Text(
            text = labelText,
            fontSize = fontSize,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            style = TextStyle(platformStyle = NoFontPaddingPlatformStyle),
            modifier = Modifier.weight(1f, fill = false),
        )
        if (favorite) {
            Spacer(modifier = Modifier.width(4.dp))
            Icon(
                imageVector = Icons.Filled.Star,
                contentDescription = "已收藏",
                tint = fk.warning,
                modifier = Modifier.size(11.dp),
            )
        }
    }
}

@Composable
private fun AnimatedOtpCodeText(
    displayCode: String,
    color: Color,
    maxFontSize: TextUnit,
    letterSpacing: TextUnit,
    textAlign: TextAlign,
    modifier: Modifier = Modifier,
) {
    AnimatedContent(
        targetState = displayCode,
        transitionSpec = {
            (fadeIn(tween(160)) + slideInVertically(tween(160)) { it / 6 }) togetherWith
                fadeOut(tween(120)) using SizeTransform(clip = false)
        },
        modifier = modifier,
        label = "otpCodeTransition",
    ) { targetCode ->
        BasicText(
            text = targetCode,
            maxLines = 1,
            softWrap = false,
            autoSize = TextAutoSize.StepBased(
                minFontSize = 11.sp,
                maxFontSize = maxFontSize,
                stepSize = 0.5.sp,
            ),
            style = TextStyle(
                color = color,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                fontFeatureSettings = "tnum",
                letterSpacing = letterSpacing,
                textAlign = textAlign,
                platformStyle = NoFontPaddingPlatformStyle,
            ),
        )
    }
}

/**
 * Pure read-only preview of the next-period OTP code (no clickable hit target).
 */
@Composable
private fun ReadOnlyNextCodeText(
    nextCode: String,
    isMasked: Boolean,
    compactSpaceOmit: Boolean,
    fontSize: TextUnit,
    color: Color,
    textAlign: TextAlign,
) {
    val formatted = if (isMasked) {
        formatMaskedCode(nextCode, compactSpaceOmit)
    } else {
        formatOtpCode(nextCode, compactSpaceOmit)
    }
    BasicText(
        text = "› $formatted",
        maxLines = 1,
        softWrap = false,
        autoSize = TextAutoSize.StepBased(
            minFontSize = 8.sp,
            maxFontSize = fontSize,
            stepSize = 0.5.sp,
        ),
        style = TextStyle(
            color = color,
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.Normal,
            fontFeatureSettings = "tnum",
            textAlign = textAlign,
            platformStyle = NoFontPaddingPlatformStyle,
        ),
    )
}

@Composable
private fun MonogramBadge(
    letter: String,
    palette: MonogramPalette,
    size: Dp,
    fontSize: TextUnit,
    cornerRadius: Dp = 10.dp,
) {
    Box(
        contentAlignment = Alignment.Center,
        modifier = Modifier
            .size(size)
            .clip(RoundedCornerShape(cornerRadius))
            .background(palette.background)
            .border(1.dp, palette.border, RoundedCornerShape(cornerRadius)),
    ) {
        Text(
            text = letter,
            color = palette.foreground,
            maxLines = 1,
            softWrap = false,
            style = TextStyle(
                fontSize = fontSize,
                fontWeight = FontWeight.Bold,
                lineHeight = fontSize,
                platformStyle = NoFontPaddingPlatformStyle,
                lineHeightStyle = LineHeightStyle(
                    alignment = LineHeightStyle.Alignment.Center,
                    trim = LineHeightStyle.Trim.Both,
                ),
            ),
        )
    }
}

@Composable
private fun EntryActionMenuButton(
    expanded: Boolean,
    onExpandChange: (Boolean) -> Unit,
    isMasked: Boolean,
    globalMasked: Boolean,
    isOtherType: Boolean,
    isFavorite: Boolean,
    nextCode: String?,
    onCopyNextCode: (String) -> Unit,
    onToggleReveal: () -> Unit,
    onToggleFavorite: () -> Unit,
    onEdit: () -> Unit,
    onExportQr: () -> Unit,
    onDelete: () -> Unit,
    tint: Color,
    dangerColor: Color,
    buttonSize: Dp,
    iconSize: Dp,
) {
    val fk = LocalFolioKeyColors.current
    Box {
        IconButton(
            onClick = { onExpandChange(true) },
            modifier = Modifier.size(buttonSize),
        ) {
            Icon(
                imageVector = Icons.Outlined.MoreVert,
                contentDescription = "更多操作",
                tint = tint,
                modifier = Modifier.size(iconSize),
            )
        }

        FolioDropdownMenu(
            expanded = expanded,
            onDismissRequest = { onExpandChange(false) },
        ) {
            if (globalMasked && !isOtherType) {
                FolioDropdownItem(
                    text = if (isMasked) "显示验证码" else "隐藏验证码",
                    icon = if (isMasked) Icons.Outlined.Visibility else Icons.Outlined.VisibilityOff,
                    onClick = {
                        onExpandChange(false)
                        onToggleReveal()
                    },
                )
            }
            if (!isOtherType && !nextCode.isNullOrBlank()) {
                FolioDropdownItem(
                    text = "复制下一周期码",
                    icon = Icons.Outlined.ContentCopy,
                    onClick = {
                        onExpandChange(false)
                        onCopyNextCode(nextCode)
                    },
                )
            }
            FolioDropdownItem(
                text = if (isFavorite) "取消收藏" else "收藏",
                icon = if (isFavorite) Icons.Outlined.Star else Icons.Outlined.StarBorder,
                iconTint = if (isFavorite) fk.warning else fk.textSecondary,
                onClick = {
                    onExpandChange(false)
                    onToggleFavorite()
                },
            )
            FolioDropdownItem(
                text = "编辑账号",
                icon = Icons.Outlined.Edit,
                onClick = {
                    onExpandChange(false)
                    onEdit()
                },
            )
            if (!isOtherType) {
                FolioDropdownItem(
                    text = "离线迁移二维码",
                    icon = Icons.Outlined.QrCode2,
                    onClick = {
                        onExpandChange(false)
                        onExportQr()
                    },
                )
            }
            FolioDropdownItem(
                text = "删除",
                icon = Icons.Outlined.Delete,
                textColor = dangerColor,
                iconTint = dangerColor,
                onClick = {
                    onExpandChange(false)
                    onDelete()
                },
            )
        }
    }
}

@Composable
private fun OtherOtpTypeBadge(
    fk: FolioKeyColors,
    compact: Boolean,
) {
    Surface(
        color = fk.input,
        shape = RoundedCornerShape(if (compact) 6.dp else 8.dp),
        modifier = Modifier.border(
            width = 1.dp,
            color = fk.border,
            shape = RoundedCornerShape(if (compact) 6.dp else 8.dp),
        ),
    ) {
        Text(
            text = if (compact) "非标准" else "非标准类型",
            color = fk.textSecondary,
            fontSize = if (compact) 10.sp else 11.5.sp,
            fontWeight = FontWeight.Medium,
            maxLines = 1,
            softWrap = false,
            style = TextStyle(platformStyle = NoFontPaddingPlatformStyle),
            modifier = Modifier.padding(
                horizontal = if (compact) 6.dp else 9.dp,
                vertical = if (compact) 2.dp else 5.dp,
            ),
        )
    }
}

@Composable
private fun HotpStepControl(
    counter: ULong,
    fk: FolioKeyColors,
    compact: Boolean,
    onClick: () -> Unit,
) {
    Surface(
        onClick = onClick,
        color = fk.accent.copy(alpha = 0.12f),
        shape = RoundedCornerShape(if (compact) 6.dp else 9.dp),
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.padding(
                horizontal = if (compact) 5.dp else 9.dp,
                vertical = if (compact) 2.dp else 5.dp,
            ),
        ) {
            Icon(
                imageVector = Icons.Outlined.Refresh,
                contentDescription = "递增 HOTP 计数器",
                tint = fk.accent,
                modifier = Modifier.size(if (compact) 10.dp else 15.dp),
            )
            Spacer(modifier = Modifier.width(3.dp))
            Text(
                text = if (compact) "#$counter" else "步进 #$counter",
                color = fk.accent,
                fontSize = if (compact) 9.sp else 11.sp,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                softWrap = false,
                style = TextStyle(platformStyle = NoFontPaddingPlatformStyle),
            )
        }
    }
}

/**
 * 60fps smooth countdown ring: [frameTimeMsProvider] is read ONLY inside Canvas draw scope,
 * while [remainingSecs] updates at 1Hz so Compose never recomposes at 60Hz.
 */
@Composable
private fun CountdownRing(
    periodSecs: Int,
    remainingSecs: Int,
    frameTimeMsProvider: () -> Long,
    accentColor: Color,
    warningColor: Color,
    dangerColor: Color,
    trackColor: Color,
    ringSize: Dp,
    strokeWidth: Dp,
    fontSizeSp: Int,
) {
    Box(
        contentAlignment = Alignment.Center,
        modifier = Modifier.size(ringSize + 4.dp),
    ) {
        Canvas(modifier = Modifier.size(ringSize)) {
            val periodMs = (periodSecs.coerceAtLeast(1)) * 1_000L
            val elapsedMs = frameTimeMsProvider() % periodMs
            val remainingMs = periodMs - elapsedMs
            val progress = (remainingMs.toFloat() / periodMs.toFloat()).coerceIn(0f, 1f)
            val remainingSec = remainingMs / 1_000f

            val ringColor = when {
                remainingSec <= 3f -> dangerColor
                remainingSec <= 5f -> warningColor
                else -> accentColor
            }

            val stroke = Stroke(width = strokeWidth.toPx(), cap = StrokeCap.Round)
            drawArc(
                color = trackColor,
                startAngle = -90f,
                sweepAngle = 360f,
                useCenter = false,
                style = stroke,
            )
            drawArc(
                color = ringColor,
                startAngle = -90f,
                sweepAngle = 360f * progress,
                useCenter = false,
                style = stroke,
            )
        }

        val textColor = when {
            remainingSecs <= 3 -> dangerColor
            remainingSecs <= 5 -> warningColor
            else -> LocalFolioKeyColors.current.textSecondary
        }
        Text(
            text = remainingSecs.toString(),
            color = textColor,
            fontFamily = FontFamily.Monospace,
            fontSize = fontSizeSp.sp,
            fontWeight = FontWeight.SemiBold,
            style = TextStyle(platformStyle = NoFontPaddingPlatformStyle),
        )
    }
}

/**
 * Ultra-thin 2.dp 60fps horizontal countdown bar; reads [frameTimeMsProvider] ONLY in Canvas draw.
 */
@Composable
private fun LinearCountdownBar(
    periodSecs: Int,
    frameTimeMsProvider: () -> Long,
    accentColor: Color,
    warningColor: Color,
    dangerColor: Color,
    trackColor: Color,
    modifier: Modifier = Modifier,
) {
    Canvas(
        modifier = modifier
            .padding(start = 2.dp, end = 2.dp, bottom = 1.5.dp)
            .height(2.dp),
    ) {
        val periodMs = (periodSecs.coerceAtLeast(1)) * 1_000L
        val elapsedMs = frameTimeMsProvider() % periodMs
        val remainingMs = periodMs - elapsedMs
        val progress = (remainingMs.toFloat() / periodMs.toFloat()).coerceIn(0f, 1f)
        val remainingSec = remainingMs / 1_000f
        val barColor = when {
            remainingSec <= 3f -> dangerColor
            remainingSec <= 5f -> warningColor
            else -> accentColor
        }
        val barRadius = CornerRadius(size.height / 2f, size.height / 2f)

        drawRoundRect(
            color = trackColor,
            topLeft = Offset.Zero,
            size = size,
            cornerRadius = barRadius,
        )
        val activeWidth = size.width * progress
        if (activeWidth > 0f) {
            drawRoundRect(
                color = barColor,
                topLeft = Offset.Zero,
                size = Size(width = activeWidth, height = size.height),
                cornerRadius = barRadius,
            )
        }
    }
}

private fun formatOtpCode(code: String, omitSpace: Boolean): String {
    if (omitSpace) return code
    return when {
        code.length == 6 -> "${code.substring(0, 3)} ${code.substring(3)}"
        code.length == 8 -> "${code.substring(0, 4)} ${code.substring(4)}"
        else -> code
    }
}

private fun formatMaskedCode(code: String, omitSpace: Boolean): String {
    if (omitSpace) return "•".repeat(code.length.coerceIn(4, 8))
    return when {
        code.length == 6 -> "••• •••"
        code.length == 8 -> "•••• ••••"
        else -> "•".repeat(code.length.coerceIn(4, 8))
    }
}
