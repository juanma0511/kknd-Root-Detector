package com.juanma0511.rootdetector.internal

import com.juanma0511.rootdetector.model.CheckResult
import com.juanma0511.rootdetector.model.CheckStatus
import com.juanma0511.rootdetector.model.ScanResult
import com.juanma0511.rootdetector.model.ScanStatus
import com.juanma0511.rootdetector.model.ScanSummary
import com.juanma0511.rootdetector.model.Severity
import com.juanma0511.rootdetector.model.RootEvidence

internal object ResultAggregator {

    fun build(
        checks: List<CheckResult>,
        scanDurationMs: Long,
        timestamp: Long = System.currentTimeMillis()
    ): ScanResult {
        val summary = ScanSummary(
            totalChecks = checks.size,
            detectedChecks = checks.count { it.detected },
            highRiskDetections = checks.count { it.detected && it.severity == Severity.HIGH },
            warningDetections = checks.count { it.detected && it.severity == Severity.WARNING },
            failedChecks = checks.count { it.status == CheckStatus.ERROR },
            skippedChecks = checks.count { it.status == CheckStatus.SKIPPED },
            unsupportedChecks = checks.count { it.status == CheckStatus.UNSUPPORTED }
        )

        val rootEvidence = checks.asSequence().filter { it.detected }
            .flatMap { it.rootEvidence.asSequence() }.toSet()
        val confirmedRoot = RootEvidence.ROOT_PROCESS in rootEvidence || RootEvidence.ROOT_DAEMON in rootEvidence ||
            (RootEvidence.MAGISK_MOUNT in rootEvidence && RootEvidence.MAGISK_POLICY in rootEvidence) ||
            (RootEvidence.KERNELSU_NODE in rootEvidence && RootEvidence.KERNELSU_POLICY in rootEvidence) ||
            (RootEvidence.APATCH_NODE in rootEvidence && RootEvidence.APATCH_POLICY in rootEvidence)
        val status = when {
            confirmedRoot -> ScanStatus.ROOTED
            summary.detectedChecks > 0 -> ScanStatus.SUSPICIOUS
            checks.isEmpty() || summary.failedChecks > 0 || summary.skippedChecks > 0 || summary.unsupportedChecks > 0 -> ScanStatus.INCOMPLETE
            else -> ScanStatus.CLEAN
        }

        return ScanResult(
            status = status,
            checks = checks,
            summary = summary,
            scanDurationMs = scanDurationMs,
            timestamp = timestamp
        )
    }
}
