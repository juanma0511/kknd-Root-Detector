package com.juanma0511.rootdetector.internal

import com.juanma0511.rootdetector.model.*
import org.junit.Assert.*
import org.junit.Test

class ResultAggregatorTest {
    private fun check(status: CheckStatus, severity: Severity = Severity.HIGH) = CheckResult(
        "probe", "Probe", "Fixture", CheckCategory.SCANNER, severity, status
    )

    @Test fun unavailableChecksPreventCleanVerdicts() {
        assertEquals(ScanStatus.INCOMPLETE, ResultAggregator.build(emptyList(), 0).status)
        for (status in listOf(CheckStatus.ERROR, CheckStatus.SKIPPED, CheckStatus.UNSUPPORTED)) {
            val result = ResultAggregator.build(listOf(check(CheckStatus.NOT_DETECTED), check(status)), 0)
            assertEquals(ScanStatus.INCOMPLETE, result.status)
        }
    }

    @Test fun completedNegativeChecksCanBeClean() {
        assertEquals(ScanStatus.CLEAN,
            ResultAggregator.build(listOf(check(CheckStatus.NOT_DETECTED)), 0).status)
    }

    @Test fun findingsRemainVisibleWithIncompleteCoverage() {
        val checks = listOf(check(CheckStatus.UNSUPPORTED), check(CheckStatus.DETECTED).copy(rootEvidence = setOf(RootEvidence.ROOT_PROCESS)))
        assertEquals(ScanStatus.ROOTED, ResultAggregator.build(checks, 0).status)
        assertEquals(1, ResultAggregator.build(checks, 0).summary.unsupportedChecks)
        assertEquals(ScanStatus.SUSPICIOUS, ResultAggregator.build(
            listOf(check(CheckStatus.ERROR), check(CheckStatus.DETECTED, Severity.WARNING)), 0).status)
    }
    @Test fun unknownHardwareCannotBeOverallOk() {
        val unknown = HwCheckItem("probe", "Probe", "Fixture", HwGroup.KEYSTORE, HwCheckStatus.UNKNOWN, "Unknown")
        assertFalse(HwScanResult(emptyList(), 0).overallOk)
        assertFalse(HwScanResult(listOf(unknown), 0).overallOk)
        assertTrue(HwScanResult(listOf(unknown.copy(status = HwCheckStatus.PASS)), 0).overallOk)
    }
}
