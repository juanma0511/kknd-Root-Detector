package com.juanma0511.rootdetector.detector

import com.juanma0511.rootdetector.model.RootEvidence

/** Decodes the framework names in AppZygote's context-validity result. */
internal fun readPolicyEvidence(result: String): Set<RootEvidence> {
    val prefix = "ROOT: "
    val suffix = " via SELinux context validity oracle"
    if (!result.startsWith(prefix) || !result.endsWith(suffix)) return emptySet()

    return result.removePrefix(prefix).removeSuffix(suffix).split(", ").mapNotNull {
        when (it) {
            "Magisk" -> RootEvidence.MAGISK_POLICY
            "KernelSU" -> RootEvidence.KERNELSU_POLICY
            "APatch" -> RootEvidence.APATCH_POLICY
            else -> null
        }
    }.toSet()
}
