package com.juanma0511.rootdetector.detector

import android.content.Context
import android.os.Build
import com.juanma0511.rootdetector.model.CheckStatus
import com.juanma0511.rootdetector.model.HwCheckItem
import com.juanma0511.rootdetector.model.HwGroup

class HwSecurityDetector(private val context: Context) {
    fun runAllChecks(progressCallback: (Int) -> Unit = {}): List<HwCheckItem> {
        // Each scan owns its attested keys and property snapshot.
        val attestation = KeyAttestationChecker(context)
        val properties = mutableMapOf<String, String>()
        fun prop(key: String) = properties.getOrPut(key) { DetectorTrust.getProp(key) }
        val checks = listOf<() -> HwCheckItem>(
            { attestation.checkKeystoreBacking() },
            {
                val supported = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
                    context.packageManager.hasSystemFeature("android.hardware.strongbox_keystore")
                item("strongbox_feature", "StrongBox Feature", HwGroup.KEYSTORE,
                    if (supported) CheckStatus.PASS else CheckStatus.UNKNOWN,
                    if (supported) "Present" else "Not advertised", "Optional dedicated security hardware")
            },
            {
                val value = prop("ro.boot.verifiedbootstate").lowercase()
                item("verified_boot_state", "Verified Boot State", HwGroup.BOOT,
                    when (value) {
                        "green" -> CheckStatus.PASS
                        "yellow", "orange" -> CheckStatus.WARN
                        "red" -> CheckStatus.FAIL
                        else -> CheckStatus.UNKNOWN
                    }, value, "Runtime boot property; compare with signed attestation")
            },
            {
                val value = prop("ro.boot.bootkey")
                item("verified_boot_key", "Verified Boot Key", HwGroup.BOOT,
                    HardwareSecurityPolicy.digestStatus(value), value,
                    "Runtime boot-key property; missing values are unavailable")
            },
            {
                val locked = prop("ro.boot.flash.locked")
                val state = prop("ro.boot.vbmeta.device_state")
                item("bootloader_state", "Bootloader Lock State", HwGroup.BOOT,
                    HardwareSecurityPolicy.bootloaderStatus(locked, state),
                    "flash.locked=$locked, vbmeta.device_state=$state", "Runtime bootloader lock indicators")
            },
            {
                val mode = prop("ro.boot.veritymode").lowercase()
                item("dm_verity", "dm-verity Mode", HwGroup.BOOT,
                    when (mode) {
                        "enforcing", "eio", "restart" -> CheckStatus.PASS
                        "disabled", "logging" -> CheckStatus.WARN
                        else -> CheckStatus.UNKNOWN
                    }, mode, "Runtime partition verification mode")
            },
            {
                val value = prop("ro.boot.vbmeta.digest")
                item("vbmeta_digest", "VBMeta Digest (AVB)", HwGroup.VBMETA,
                    HardwareSecurityPolicy.digestStatus(value), value,
                    "Runtime vbmeta digest; a non-zero digest alone does not establish trust")
            },
            {
                val version = prop("ro.boot.avb_version").ifEmpty { prop("ro.avb.version") }
                item("avb_version", "Android Verified Boot Version", HwGroup.VBMETA,
                    HardwareSecurityPolicy.avbStatus(version), version, "Reports the runtime AVB version")
            },
            {
                val crypto = prop("ro.crypto.state")
                item("encryption", "Storage Encryption", HwGroup.SYSTEM_PROPS,
                    when (crypto) {
                        "encrypted" -> CheckStatus.PASS
                        "unencrypted" -> CheckStatus.WARN
                        else -> CheckStatus.UNKNOWN
                    }, crypto, "Reports storage encryption state")
            },
            {
                val patch = Build.VERSION.SECURITY_PATCH
                item("security_patch", "Security Patch Level", HwGroup.SYSTEM_PROPS,
                    HardwareSecurityPolicy.patchStatus(patch), patch,
                    "Checks that the patch date is valid, not future-dated and within 12 months")
            },
            { attestation.checkKeyAttestationChain(strongBox = false) },
            { attestation.checkKeyAttestationChain(strongBox = true) },
            { attestation.checkRootCertTrust() },
            { attestation.checkAttestedBoot() },
            { attestation.checkBootConsistency(prop("ro.boot.vbmeta.digest")) }
        )
        return buildList {
            checks.forEachIndexed { index, check ->
                add(check())
                progressCallback((index + 1) * 100 / checks.size)
            }
        }
    }

    private fun item(id: String, name: String, group: HwGroup, status: CheckStatus,
                     value: String, description: String) = HwCheckItem(
        id, name, description, group, status, value.ifEmpty { "Unavailable" }
    )
}
