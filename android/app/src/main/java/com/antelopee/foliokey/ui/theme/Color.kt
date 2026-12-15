package com.antelopee.foliokey.ui.theme

import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color

// Light palette aligned with desktop/src/styles/index.css
val LightCanvas = Color(0xFFF4F6F9)
val LightSidebar = Color(0xFFEEF1F6)
val LightCard = Color(0xFFFFFFFF)
val LightCardHover = Color(0xFFF3F6FB)
val LightModal = Color(0xFFFFFFFF)
val LightInput = Color(0xFFF3F4F6)
val LightTextPrimary = Color(0xFF111827)
val LightTextSecondary = Color(0xFF4B5563)
val LightTextMuted = Color(0xFF6B7280)
val LightAccent = Color(0xFF2563EB)
val LightSecondaryContainer = Color(0xFFE0ECFF)
val LightOnSecondaryContainer = LightAccent
val LightTertiary = LightAccent
val LightTertiaryContainer = Color(0xFFDBEAFE)
val LightOnTertiaryContainer = Color(0xFF1E3A8A)
val LightDanger = Color(0xFFDC2626)
val LightWarning = Color(0xFFB45309)
val LightSuccess = Color(0xFF059669)
val LightBorder = Color(0x140F172A)
val LightCodeHero = Color(0xFF1D4ED8)
val LightToastContainer = Color(0xEB1E293B)
val LightToastContent = Color.White

// Dark palette aligned with desktop/src/styles/index.css (strict monotonic elevation)
val DarkCanvas = Color(0xFF0F1115)
val DarkSidebar = Color(0xFF13161C)
val DarkCard = Color(0xFF181C24)
val DarkModal = Color(0xFF1B202A)
val DarkElevated = Color(0xFF222836)
val DarkInput = Color(0xFF0F1115)
val DarkTextPrimary = Color(0xFFF3F4F6)
val DarkTextSecondary = Color(0xFF8E95A5)
val DarkTextMuted = Color(0xFF5C6373)
val DarkAccent = Color(0xFF3B82F6)
val DarkSecondaryContainer = Color(0xFF1D3557)
val DarkOnSecondaryContainer = Color(0xFFBFDBFE)
val DarkTertiary = DarkAccent
val DarkTertiaryContainer = Color(0xFF1E3A8A)
val DarkOnTertiaryContainer = Color(0xFFDBEAFE)
val DarkDanger = Color(0xFFEF4444)
val DarkWarning = Color(0xFFF59E0B)
val DarkSuccess = Color(0xFF10B981)
val DarkBorder = Color(0x17FFFFFF)
val DarkCodeHero = Color(0xFF60A5FA)
val DarkToastContainer = Color(0xF2F1F5F9)
val DarkToastContent = Color(0xFF0F172A)

@Immutable
data class MonogramPalette(
    val background: Color,
    val foreground: Color,
    val border: Color,
)

val LightMonograms = listOf(
    MonogramPalette(Color(0xFFEFF6FF), Color(0xFF1D4ED8), Color(0xFFDBEAFE)),
    MonogramPalette(Color(0xFFECFDF5), Color(0xFF047857), Color(0xFFD1FAE5)),
    MonogramPalette(Color(0xFFFFFBEB), Color(0xFFB45309), Color(0xFFFEF3C7)),
    MonogramPalette(Color(0xFFF5F3FF), Color(0xFF6D28D9), Color(0xFFEDE9FE)),
    MonogramPalette(Color(0xFFFEF2F2), Color(0xFFB91C1C), Color(0xFFFEE2E2)),
    MonogramPalette(Color(0xFFF1F5F9), Color(0xFF334155), Color(0xFFE2E8F0)),
)

val DarkMonograms = listOf(
    MonogramPalette(Color(0xFF1D2536), Color(0xFF8AB4F8), Color(0xFF2C3A57)),
    MonogramPalette(Color(0xFF1C2829), Color(0xFF7DD3C8), Color(0xFF293D3F)),
    MonogramPalette(Color(0xFF27231E), Color(0xFFE5B869), Color(0xFF3C3429)),
    MonogramPalette(Color(0xFF25202D), Color(0xFFC4A7E7), Color(0xFF382F46)),
    MonogramPalette(Color(0xFF292024), Color(0xFFE5989B), Color(0xFF402E35)),
    MonogramPalette(Color(0xFF20262B), Color(0xFF9BB1C9), Color(0xFF303A43)),
)

@Immutable
data class FolioKeyColors(
    val isDark: Boolean,
    val canvas: Color,
    val sidebar: Color,
    val card: Color,
    val modal: Color,
    val elevated: Color,
    val input: Color,
    val textPrimary: Color,
    val textSecondary: Color,
    val textMuted: Color,
    val accent: Color,
    val danger: Color,
    val warning: Color,
    val success: Color,
    val border: Color,
    val codeHero: Color,
    val toastContainer: Color,
    val toastContent: Color,
    val monograms: List<MonogramPalette>,
)

val LightFolioKeyColors = FolioKeyColors(
    isDark = false,
    canvas = LightCanvas,
    sidebar = LightSidebar,
    card = LightCard,
    modal = LightModal,
    elevated = LightCardHover,
    input = LightInput,
    textPrimary = LightTextPrimary,
    textSecondary = LightTextSecondary,
    textMuted = LightTextMuted,
    accent = LightAccent,
    danger = LightDanger,
    warning = LightWarning,
    success = LightSuccess,
    border = LightBorder,
    codeHero = LightCodeHero,
    toastContainer = LightToastContainer,
    toastContent = LightToastContent,
    monograms = LightMonograms,
)

val DarkFolioKeyColors = FolioKeyColors(
    isDark = true,
    canvas = DarkCanvas,
    sidebar = DarkSidebar,
    card = DarkCard,
    modal = DarkModal,
    elevated = DarkElevated,
    input = DarkInput,
    textPrimary = DarkTextPrimary,
    textSecondary = DarkTextSecondary,
    textMuted = DarkTextMuted,
    accent = DarkAccent,
    danger = DarkDanger,
    warning = DarkWarning,
    success = DarkSuccess,
    border = DarkBorder,
    codeHero = DarkCodeHero,
    toastContainer = DarkToastContainer,
    toastContent = DarkToastContent,
    monograms = DarkMonograms,
)

val LocalFolioKeyColors = staticCompositionLocalOf { LightFolioKeyColors }
