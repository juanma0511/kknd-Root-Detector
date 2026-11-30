package com.juanma0511.rootdetector.model

enum class DetectionCategory {
    SU_BINARIES,
    ROOT_APPS,
    SYSTEM_PROPS,
    MOUNT_POINTS,
    BUILD_TAGS,
    BUSYBOX,
    WRITABLE_PATHS,
    MAGISK,
    FRIDA,
    EMULATOR,
    CUSTOM_ROM
}

enum class Severity { HIGH, WARNING }

enum class RootEvidence {
    ROOT_PROCESS,
    ROOT_DAEMON,
    MAGISK_MOUNT,
    MAGISK_POLICY,
    KERNELSU_NODE,
    KERNELSU_POLICY,
    APATCH_NODE,
    APATCH_POLICY
}

data class DetectionItem(
    val id: String,
    val name: String,
    val description: String,
    val category: DetectionCategory,
    val severity: Severity,
    val detected: Boolean,
    val detail: String? = null,
    val available: Boolean = true,
    val rootEvidence: Set<RootEvidence> = emptySet()
)

data class ScanResult(
    val items: List<DetectionItem>,
    val scanDurationMs: Long,
    val timestamp: Long = System.currentTimeMillis()
) {
    val unavailableCount: Int get() = items.count { !it.available }
    val isRooted: Boolean
        get() {
            val evidence = items.asSequence()
                .filter { it.available && it.detected }
                .flatMap { it.rootEvidence.asSequence() }
                .toSet()

            return RootEvidence.ROOT_PROCESS in evidence || RootEvidence.ROOT_DAEMON in evidence ||
                (RootEvidence.MAGISK_MOUNT in evidence && RootEvidence.MAGISK_POLICY in evidence) ||
                (RootEvidence.KERNELSU_NODE in evidence && RootEvidence.KERNELSU_POLICY in evidence) ||
                (RootEvidence.APATCH_NODE in evidence && RootEvidence.APATCH_POLICY in evidence)
        }
    val isSuspicious: Boolean get() = items.any { it.available && it.detected }
    val detectedCount: Int get() = items.count { it.available && it.detected }
    val highRiskCount: Int get() = items.count { it.available && it.detected && it.severity == Severity.HIGH }
    val warningCount: Int get() = items.count { it.available && it.detected && it.severity == Severity.WARNING }
}
