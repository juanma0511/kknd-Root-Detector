package com.juanma0511.rootdetector.detector

import com.juanma0511.rootdetector.model.DetectionCategory
import com.juanma0511.rootdetector.model.DetectionItem
import com.juanma0511.rootdetector.model.RootEvidence
import com.juanma0511.rootdetector.model.Severity

class NativeChecks {

    companion object {
        private var libLoaded = false
        private var libError: String? = null

        init {
            try {
                System.loadLibrary("rootdetector")
                libLoaded = true
            } catch (e: UnsatisfiedLinkError) {
                libError = e.message
            }
        }

        fun isAvailable() = libLoaded
        fun loadError() = libError
    }

    private external fun runNativeChecks(): Array<String>

    fun run(): List<DetectionItem> {
        if (!libLoaded) return listOf(unavailable(libError))

        return try {
            parseFindings(runNativeChecks())
        } catch (e: Exception) {
            listOf(unavailable(e.message))
        } catch (e: LinkageError) {
            listOf(unavailable(e.message))
        }
    }

    internal fun parseFindings(entries: Array<String>): List<DetectionItem> = buildList {
        var malformed = false
        for (entry in entries) {
            val fields = entry.split('|', limit = 3)
            if (fields.size != 3 || fields[0].isBlank() || fields[1].isBlank()) {
                malformed = true
                continue
            }
            val (id, name, detail) = fields
            val evidence = when (id) {
                "uid_root_direct" -> RootEvidence.ROOT_PROCESS
                "magisk_root_peer", "apatch_root_peer" -> RootEvidence.ROOT_DAEMON
                "magisk_mirror" -> RootEvidence.MAGISK_MOUNT
                "ksu_sysfs" -> RootEvidence.KERNELSU_NODE
                "apatch_node" -> RootEvidence.APATCH_NODE
                else -> null
            }
            add(DetectionItem(
                id = "native_$id",
                name = name,
                description = detail,
                category = classifyCategory(name),
                severity = if (evidence != null) Severity.HIGH else Severity.WARNING,
                detected = true,
                detail = detail,
                rootEvidence = setOfNotNull(evidence)
            ))
        }
        if (malformed) add(unavailable("Invalid native finding format"))
    }

    private fun unavailable(detail: String?) = DetectionItem(
        id = "native_error",
        name = "Native checks unavailable",
        description = "The native detection layer could not run.",
        category = DetectionCategory.MAGISK,
        severity = Severity.WARNING,
        detected = false,
        detail = detail,
        available = false
    )

    private fun classifyCategory(name: String): DetectionCategory = when {
        name.contains("Frida", ignoreCase = true) ||
        name.contains("Port", ignoreCase = true)            -> DetectionCategory.FRIDA
        name.contains("Magisk", ignoreCase = true) ||
        name.contains("Zygisk", ignoreCase = true) ||
        name.contains("Socket", ignoreCase = true) ||
        name.contains("Mount", ignoreCase = true) ||
        name.contains("Cgroup", ignoreCase = true) ||
        name.contains("Hidden Process", ignoreCase = true)  -> DetectionCategory.MAGISK
        name.contains("KernelSU", ignoreCase = true) ||
        name.contains("KSU", ignoreCase = true) ||
        name.contains("APatch", ignoreCase = true) ||
        name.contains("jbd2", ignoreCase = true)            -> DetectionCategory.MAGISK
        name.contains("SU", ignoreCase = true) ||
        name.contains("Root File", ignoreCase = true) ||
        name.contains("Root Binar", ignoreCase = true) ||
        name.contains("Root Process", ignoreCase = true) ||
        name.contains("Root Daemon", ignoreCase = true)     -> DetectionCategory.SU_BINARIES
        name.contains("Prop", ignoreCase = true) ||
        name.contains("resetprop", ignoreCase = true) ||
        name.contains("SELinux", ignoreCase = true) ||
        name.contains("Kernel", ignoreCase = true) ||
        name.contains("AVB", ignoreCase = true) ||
        name.contains("Bootloader", ignoreCase = true) ||
        name.contains("dm-verity", ignoreCase = true)       -> DetectionCategory.SYSTEM_PROPS
        name.contains("Custom ROM", ignoreCase = true) ||
        name.contains("LineageOS", ignoreCase = true) ||
        name.contains("ROM", ignoreCase = true)             -> DetectionCategory.CUSTOM_ROM
        name.contains("Injected", ignoreCase = true) ||
        name.contains("RWX", ignoreCase = true) ||
        name.contains("Hook", ignoreCase = true) ||
        name.contains("Bridge", ignoreCase = true) ||
        name.contains("Trace", ignoreCase = true) ||
        name.contains("PTY", ignoreCase = true) ||
        name.contains("Env", ignoreCase = true)             -> DetectionCategory.MAGISK
        else                                                 -> DetectionCategory.MAGISK
    }
}
