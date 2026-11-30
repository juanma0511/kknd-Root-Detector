package com.juanma0511.rootdetector.ui

import android.app.Activity
import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.font.FontVariation
import androidx.compose.ui.text.ExperimentalTextApi
import com.juanma0511.rootdetector.R
import androidx.core.view.WindowCompat

enum class ThemeMode { SYSTEM, LIGHT, DARK }

private val LightColors = lightColorScheme(
    primary            = Color(0xFF1565C0),
    onPrimary          = Color.White,
    primaryContainer   = Color(0xFFDCE8FF),
    onPrimaryContainer = Color(0xFF001849),
    secondary          = Color(0xFF555F71),
    secondaryContainer = Color(0xFFD9E3F8),
    tertiary           = Color(0xFF805610),
    onTertiary         = Color.White,
    onTertiaryContainer = Color(0xFF291800),
    tertiaryContainer  = Color(0xFFFFDBC8),
    error              = Color(0xFFB71C1C),
    errorContainer     = Color(0xFFFFDAD6),
    background         = Color(0xFFFFFAFA),
    surface            = Color(0xFFFFFAFA),
    surfaceVariant     = Color(0xFFE1E2EC),
    surfaceContainerLow = Color(0xFFF3F3FA),
    surfaceContainer   = Color(0xFFEEEEF5),
    surfaceContainerHigh = Color(0xFFE8E8EF),
)

private val DarkColors = darkColorScheme(
    primary            = Color(0xFF90CAF9),
    onPrimary          = Color(0xFF003064),
    primaryContainer   = Color(0xFF004494),
    onPrimaryContainer = Color(0xFFD6E3FF),
    secondary          = Color(0xFFBBC7DB),
    secondaryContainer = Color(0xFF3D4758),
    tertiary           = Color(0xFFFFB77C),
    tertiaryContainer  = Color(0xFF624000),
    onTertiary         = Color(0xFF442C00),
    onTertiaryContainer = Color(0xFFFFDDB0),
    error              = Color(0xFFFF6B6B),
    errorContainer     = Color(0xFF930006),
    background         = Color(0xFF272727),
    surface            = Color(0xFF272727),
    surfaceVariant     = Color(0xFF43474E),
    surfaceContainerLow = Color(0xFF1A1C22),
    surfaceContainer   = Color(0xFF1E2026),
    surfaceContainerHigh = Color(0xFF282A30),
)

@Composable
fun RootDetectorTheme(
    themeMode: ThemeMode = ThemeMode.SYSTEM,
    content: @Composable () -> Unit
) {
    val systemDark = isSystemInDarkTheme()
    val isDark = when (themeMode) {
        ThemeMode.DARK   -> true
        ThemeMode.LIGHT  -> false
        ThemeMode.SYSTEM -> systemDark
    }

    val colorScheme = when {
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
            val ctx = LocalContext.current
            if (isDark) dynamicDarkColorScheme(ctx) else dynamicLightColorScheme(ctx)
        }
        isDark -> DarkColors
        else   -> LightColors
    }

    val view = LocalView.current
    if (!view.isInEditMode) {
        SideEffect {
            val window = (view.context as Activity).window
            WindowCompat.getInsetsController(window, view)
                .isAppearanceLightStatusBars = !isDark
            WindowCompat.getInsetsController(window, view)
                .isAppearanceLightNavigationBars = !isDark
        }
    }

    MaterialTheme(
        colorScheme = colorScheme,
        typography  = GoogleSansTypography,
        content     = content
    )
}

@OptIn(ExperimentalTextApi::class)
private val GoogleSans = FontFamily(
    *listOf(400, 500, 600, 700).map { weight ->
        Font(
            R.font.google_sans,
            weight = FontWeight(weight),
            variationSettings = FontVariation.Settings(FontVariation.weight(weight))
        )
    }.toTypedArray()
)

private val GoogleSansTypography = Typography().let { base ->
    Typography(
        displayLarge = base.displayLarge.copy(fontFamily = GoogleSans),
        displayMedium = base.displayMedium.copy(fontFamily = GoogleSans),
        displaySmall = base.displaySmall.copy(fontFamily = GoogleSans),
        headlineLarge = base.headlineLarge.copy(fontFamily = GoogleSans),
        headlineMedium = base.headlineMedium.copy(fontFamily = GoogleSans),
        headlineSmall = base.headlineSmall.copy(fontFamily = GoogleSans),
        titleLarge = base.titleLarge.copy(fontFamily = GoogleSans),
        titleMedium = base.titleMedium.copy(fontFamily = GoogleSans),
        titleSmall = base.titleSmall.copy(fontFamily = GoogleSans),
        bodyLarge = base.bodyLarge.copy(fontFamily = GoogleSans),
        bodyMedium = base.bodyMedium.copy(fontFamily = GoogleSans),
        bodySmall = base.bodySmall.copy(fontFamily = GoogleSans),
        labelLarge = base.labelLarge.copy(fontFamily = GoogleSans),
        labelMedium = base.labelMedium.copy(fontFamily = GoogleSans),
        labelSmall = base.labelSmall.copy(fontFamily = GoogleSans)
    )
}
