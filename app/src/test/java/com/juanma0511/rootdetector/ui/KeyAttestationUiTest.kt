package com.juanma0511.rootdetector.ui

import android.app.Application
import android.graphics.Bitmap
import android.graphics.Canvas
import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.test.core.app.ApplicationProvider
import com.juanma0511.rootdetector.MainViewModel
import com.juanma0511.rootdetector.model.*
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
class KeyAttestationUiTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()

    @Test fun `app-only options are selectable and export requires a chain`() {
        val model = MainViewModel(ApplicationProvider.getApplicationContext<Application>())
        compose.setContent { RootDetectorTheme(ThemeMode.LIGHT) { HwSecurityScreen(model) } }
        compose.onNodeWithText("Import chain").assertIsEnabled()
        compose.onNodeWithText("Export chain").assertIsNotEnabled()
        screenshot("keyattestation-phone")
        compose.onNodeWithText("Attestation options").performClick()
        compose.onNodeWithText("RSA").performScrollTo().performClick().assertIsSelected()
        assertEquals(AttestationAlgorithm.RSA, model.attestationOptions.value.algorithm)
        compose.onNodeWithText("Shizuku").assertDoesNotExist()
    }

    @Test fun `revoked certificate exposes complete copyable details without a passing badge`() {
        compose.setContent { RootDetectorTheme(ThemeMode.DARK) {
            Column(Modifier.verticalScroll(rememberScrollState())) { AttestationCertificateCard(certificate(), 0, 2) }
        } }
        compose.onNodeWithText("Revoked").assertIsDisplayed()
        compose.onNodeWithText("Valid", substring = false).assertDoesNotExist()
        compose.onNodeWithText("Root certificate").performClick()
        compose.onNodeWithText("a1b2c3").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Complete certificate details").performScrollTo().performClick()
        compose.onNodeWithText("Complete certificate body including every extension").performScrollTo().assertIsDisplayed()
        compose.onNodeWithContentDescription("Copy details").assertHasClickAction()
        screenshot("keyattestation-certificate-dark")
    }

    @Test fun `recognized issuer with a revoked chain never gets a verification success message`() {
        val report = AttestationReport(AttestationAuthority.GOOGLE, listOf(certificate()), "ASN.1", "KeyMint 3.0", "TEE",
            "KeyMint 3.0", "TEE", "010203", true, null, null, "Software fields", "Hardware fields", "Full record", "BUNDLED", null, byteArrayOf())
        val result = HwScanResult(emptyList(), 0, attestation = report)
        compose.setContent { RootDetectorTheme(ThemeMode.LIGHT) { HwHeroCard(false, false, 100, result) {} } }
        compose.onNodeWithText("Google attestation").assertIsDisplayed()
        compose.onNodeWithText("Review the certificate results before relying on these attested fields.").assertIsDisplayed()
        compose.onNodeWithText("Certificate signatures, dates and revocation status checked.").assertDoesNotExist()
    }

    @Test
    @Config(sdk = [34], qualifiers = "w900dp-h700dp-xhdpi")
    fun `tablet hardware screen keeps the scan and file actions visible`() {
        val model = MainViewModel(ApplicationProvider.getApplicationContext<Application>())
        compose.setContent { RootDetectorTheme(ThemeMode.DARK) { HwSecurityScreen(model) } }
        compose.onNodeWithText("Analyze Hardware Security").assertIsDisplayed()
        compose.onNodeWithText("Import chain").assertIsDisplayed()
        screenshot("keyattestation-tablet")
    }

    private fun certificate() = AttestationCertificate("CN=Google Hardware Attestation Root,O=Google LLC", "CN=Google Hardware Attestation Root,O=Google LLC",
        "a1b2c3", AttestationCertificateStatus.REVOKED, "SHA256withRSA", "RSA", 0, 1, "ab".repeat(32),
        "Complete certificate body including every extension", "REVOKED")

    private fun screenshot(name: String) {
        compose.runOnIdle {
            val view = compose.activity.window.decorView
            val bitmap = Bitmap.createBitmap(view.width, view.height, Bitmap.Config.ARGB_8888)
            view.draw(Canvas(bitmap))
            File("build/screenshots/$name.png").apply { parentFile?.mkdirs() }.outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }
            bitmap.recycle()
        }
    }
}
