package com.antelopee.foliokey.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.graphics.Color
import com.antelopee.foliokey.data.ThemeMode

private val LightMaterialScheme = lightColorScheme(
    primary = LightAccent,
    onPrimary = Color.White,
    primaryContainer = Color(0xFFDBEAFE),
    onPrimaryContainer = Color(0xFF1E3A8A),
    secondary = LightTextSecondary,
    onSecondary = Color.White,
    secondaryContainer = LightSecondaryContainer,
    onSecondaryContainer = LightOnSecondaryContainer,
    tertiary = LightTertiary,
    onTertiary = Color.White,
    tertiaryContainer = LightTertiaryContainer,
    onTertiaryContainer = LightOnTertiaryContainer,
    background = LightCanvas,
    onBackground = LightTextPrimary,
    surface = LightCard,
    onSurface = LightTextPrimary,
    surfaceVariant = LightInput,
    onSurfaceVariant = LightTextSecondary,
    surfaceTint = Color.Transparent,
    surfaceContainerLow = LightSidebar,
    surfaceContainer = LightCard,
    surfaceContainerHigh = LightCardHover,
    outline = Color(0x330F172A),
    outlineVariant = LightBorder,
    error = LightDanger,
    onError = Color.White,
)

private val DarkMaterialScheme = darkColorScheme(
    primary = DarkAccent,
    onPrimary = Color.White,
    primaryContainer = Color(0xFF1E3A8A),
    onPrimaryContainer = Color(0xFFDBEAFE),
    secondary = DarkTextSecondary,
    onSecondary = DarkCanvas,
    secondaryContainer = DarkSecondaryContainer,
    onSecondaryContainer = DarkOnSecondaryContainer,
    tertiary = DarkTertiary,
    onTertiary = Color.White,
    tertiaryContainer = DarkTertiaryContainer,
    onTertiaryContainer = DarkOnTertiaryContainer,
    background = DarkCanvas,
    onBackground = DarkTextPrimary,
    surface = DarkCard,
    onSurface = DarkTextPrimary,
    surfaceVariant = DarkInput,
    onSurfaceVariant = DarkTextSecondary,
    surfaceTint = Color.Transparent,
    surfaceContainerLow = DarkSidebar,
    surfaceContainer = DarkCard,
    surfaceContainerHigh = DarkModal,
    surfaceContainerHighest = DarkElevated,
    outline = Color(0x33FFFFFF),
    outlineVariant = DarkBorder,
    error = DarkDanger,
    onError = Color.White,
)

@Composable
fun isThemeDark(themeMode: ThemeMode): Boolean = when (themeMode) {
    ThemeMode.SYSTEM -> isSystemInDarkTheme()
    ThemeMode.DARK -> true
    ThemeMode.LIGHT -> false
}

@Composable
fun FolioKeyTheme(
    themeMode: ThemeMode,
    content: @Composable () -> Unit,
) {
    val dark = isThemeDark(themeMode)
    val fkColors = if (dark) DarkFolioKeyColors else LightFolioKeyColors
    val materialScheme = if (dark) DarkMaterialScheme else LightMaterialScheme

    CompositionLocalProvider(LocalFolioKeyColors provides fkColors) {
        MaterialTheme(
            colorScheme = materialScheme,
            typography = Typography(),
            content = content,
        )
    }
}
