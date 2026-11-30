package com.juanma0511.rootdetector.ui

import android.app.Application
import android.graphics.Bitmap
import android.graphics.Canvas
import androidx.activity.ComponentActivity
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import com.juanma0511.rootdetector.model.*
import com.juanma0511.rootdetector.MainShell
import com.juanma0511.rootdetector.MainViewModel
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.io.File

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], qualifiers = "w393dp-h852dp-xxhdpi")
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class ScanUiTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()

    @Test fun `idle scan has one working action`() {
        var clicks = 0
        compose.setContent {
            RootDetectorTheme(ThemeMode.LIGHT) {
                StatusHeroCard(false, false, 0, null) { clicks++ }
            }
        }
        compose.onNodeWithText("Start Scan").assertIsDisplayed().performClick()
        assertEquals(1, clicks)
        screenshot("root-light")
    }

    @Test fun `a high severity heuristic shows review instead of root detected`() {
        val item = DetectionItem(
            "dangerous_props", "Bootloader unlocked", "Verified Boot state",
            DetectionCategory.SYSTEM_PROPS, Severity.HIGH, detected = true
        )
        compose.setContent {
            RootDetectorTheme(ThemeMode.LIGHT) {
                StatusHeroCard(false, false, 100, ScanResult(listOf(item), 100)) {}
            }
        }
        compose.onNodeWithText("Indicators to review").assertIsDisplayed()
        compose.onNodeWithText("Root Detected").assertDoesNotExist()
    }

    @Test fun `unavailable hardware never displays all checks passed`() {
        val result = HwScanResult(listOf(HwCheckItem(
            "tee", "TEE", "Probe", HwGroup.KEYSTORE, CheckStatus.UNKNOWN, "Unavailable"
        )), 100)
        var clicks = 0
        compose.setContent {
            RootDetectorTheme(ThemeMode.DARK) {
                HwHeroCard(false, false, 100, result) { clicks++ }
            }
        }
        compose.onNodeWithText("Some checks unavailable").assertIsDisplayed()
        compose.onNodeWithText("All Checks Passed").assertDoesNotExist()
        compose.onNodeWithText("Scan Again").performClick()
        assertEquals(1, clicks)
        screenshot("hardware-dark")
    }

    @Test fun `failure provides retry and no success message`() {
        var clicks = 0
        compose.setContent {
            RootDetectorTheme(ThemeMode.LIGHT) {
                StatusHeroCard(false, true, 0, null) { clicks++ }
            }
        }
        compose.onNodeWithText("Scan interrupted").assertIsDisplayed()
        compose.onNodeWithText("Try again").performClick()
        assertEquals(1, clicks)
    }

    @Test fun `running scan exposes progress and prevents another start`() {
        compose.setContent {
            RootDetectorTheme(ThemeMode.LIGHT) {
                StatusHeroCard(true, false, 42, null) {}
            }
        }
        compose.onNodeWithText("42% complete").assertIsDisplayed()
        compose.onNodeWithText("Start Scan").assertDoesNotExist()
        compose.onNode(hasProgressBarRangeInfo(androidx.compose.ui.semantics.ProgressBarRangeInfo(0.42f, 0f..1f))).assertExists()
    }

    @Test fun `phone navigation reaches hardware and appearance settings`() {
        val viewModel = MainViewModel(ApplicationProvider.getApplicationContext<Application>())
        compose.setContent {
            RootDetectorTheme(ThemeMode.LIGHT) {
                MainShell(viewModel, ThemeMode.LIGHT) {}
            }
        }
        screenshot("phone-light")
        compose.onNodeWithText("Hardware Security").performClick()
        compose.onNodeWithText("Analyze Hardware Security").assertIsDisplayed()
        compose.onNodeWithText("Settings").performClick()
        compose.onNodeWithText("Theme").assertIsDisplayed()
        compose.onNodeWithText("Dark").assertHasClickAction()
    }

    @Test
    @Config(sdk = [34], qualifiers = "w900dp-h700dp-xhdpi")
    fun `wide layout keeps navigation and scan action visible`() {
        val viewModel = MainViewModel(ApplicationProvider.getApplicationContext<Application>())
        compose.setContent {
            RootDetectorTheme(ThemeMode.DARK) {
                MainShell(viewModel, ThemeMode.DARK) {}
            }
        }
        compose.onNodeWithText("Start Scan").assertIsDisplayed()
        compose.onNodeWithText("Hardware Security").assertIsDisplayed()
        screenshot("tablet-dark")
    }

    private fun screenshot(name: String) {
        compose.runOnIdle {
            val view = compose.activity.window.decorView
            val bitmap = Bitmap.createBitmap(view.width, view.height, Bitmap.Config.ARGB_8888)
            view.draw(Canvas(bitmap))
            val output = File("build/screenshots/$name.png").apply { parentFile?.mkdirs() }
            output.outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }
            bitmap.recycle()
        }
    }
}
