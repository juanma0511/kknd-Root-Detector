package com.juanma0511.rootdetector.keyattestation

import android.media.MediaDrm
import com.juanma0511.rootdetector.model.HwCheckItem
import com.juanma0511.rootdetector.model.HwCheckStatus
import com.juanma0511.rootdetector.model.HwGroup
import java.util.Locale
import java.util.UUID

/** Read-only Widevine diagnostics; no sessions, provisioning or license requests. */
internal object WidevineCheck {
    const val ID = "widevine_system_id"
    private val uuid = UUID.fromString("edef8ba9-79d6-4ace-a3c8-27dcd51d21ed")

    @Suppress("DEPRECATION")
    fun read(): HwCheckItem = try {
        val drm = MediaDrm(uuid)
        try {
            // A vendor may expose one property without exposing the other.
            evaluate(
                runCatching { drm.getPropertyString("securityLevel") }.getOrNull(),
                runCatching { drm.getPropertyString("systemId") }.getOrNull()
            )
        } finally {
            drm.release()
        }
    } catch (error: Exception) {
        item(HwCheckStatus.UNKNOWN, "Unavailable", "Widevine properties could not be read: ${error.message ?: error.javaClass.simpleName}")
    }

    internal fun evaluate(securityLevel: String?, systemId: String?): HwCheckItem {
        val level = securityLevel?.trim()?.uppercase(Locale.ROOT).orEmpty()
        val rawId = systemId?.trim().orEmpty()
        // Treat the ID as decimal text, avoiding integer overflow and leading-zero warnings.
        val decimal = rawId.takeIf { it.isNotEmpty() && it.all { ch -> ch in '0'..'9' } }
            ?.trimStart('0')?.takeIf(String::isNotEmpty)
        val unusualL1 = level == "L1" && decimal != null && decimal.length > 5
        val detail = when {
            unusualL1 -> "L1 is reported, but the System ID has more than five digits. " +
                "This has been reported with DRM provisioning problems. L1 alone does not establish valid provisioning; " +
                "check DRM provisioning and protected playback. The ID length is a warning, not proof of invalid DRM or root."
            decimal == null -> "The System ID is unavailable or is not a positive decimal value. Provisioning could not be assessed."
            level == "L1" -> "No over-five-digit L1 System ID warning. ID length alone does not verify factory provisioning or streaming-service approval."
            else -> "The over-five-digit warning applies to reported L1 devices. No L1 provisioning conclusion is made from these values."
        }
        return item(if (unusualL1) HwCheckStatus.WARN else HwCheckStatus.UNKNOWN,
            "${level.ifEmpty { "Unknown level" }} · System ID: ${rawId.ifEmpty { "Unavailable" }}", detail)
    }

    private fun item(status: HwCheckStatus, value: String, detail: String) = HwCheckItem(
        ID, "Widevine DRM", "Reported Widevine security level and System ID length",
        HwGroup.KEYSTORE, status, value, detail = detail
    )
}
