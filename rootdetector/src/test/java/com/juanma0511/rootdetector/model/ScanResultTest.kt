package com.juanma0511.rootdetector.model

import org.junit.Assert.*
import com.juanma0511.rootdetector.internal.ResultAggregator
import org.junit.Test

class ScanResultTest {
    private fun hardware(status: HwCheckStatus) = HwCheckItem(
        "probe", "Probe", "Description", HwGroup.KEYSTORE, status, "value"
    )

    @Test fun `unknown and empty hardware results never mean all passed`() {
        assertFalse(HwScanResult(emptyList(), 0).overallOk)
        val result = HwScanResult(listOf(hardware(HwCheckStatus.PASS), hardware(HwCheckStatus.UNKNOWN)), 10)
        assertEquals(1, result.unknownCount)
        assertFalse(result.overallOk)
    }

    @Test fun `only a nonempty set of passing hardware checks is overall ok`() {
        assertTrue(HwScanResult(listOf(hardware(HwCheckStatus.PASS)), 10).overallOk)
        for (status in listOf(HwCheckStatus.WARN, HwCheckStatus.FAIL, HwCheckStatus.UNKNOWN)) {
            assertFalse(HwScanResult(listOf(hardware(HwCheckStatus.PASS), hardware(status)), 10).overallOk)
        }
    }

    @Test fun `stock and debugging signals never add up to root`() {
        val stockSignals = listOf("root_apps", "su_binary", "dangerous_props", "frida", "custom_rom")
        val result = ResultAggregator.build(stockSignals.map { indicator(it) }, 10)
        assertTrue(result.isSuspicious)
        assertFalse(result.isRooted)
        assertEquals(stockSignals.size, result.detectedCount)
    }

    @Test fun `matching framework evidence confirms root while duplicates and mismatches do not`() {
        val pairs = listOf(
            RootEvidence.MAGISK_MOUNT to RootEvidence.MAGISK_POLICY,
            RootEvidence.KERNELSU_NODE to RootEvidence.KERNELSU_POLICY,
            RootEvidence.APATCH_NODE to RootEvidence.APATCH_POLICY
        )
        for ((artifact, policy) in pairs) {
            val runtime = indicator("runtime", artifact)
            val context = indicator("policy", policy)
            val anotherPolicy = pairs.first { it.second != policy }.second
            assertFalse(ResultAggregator.build(listOf(runtime, runtime.copy(id = "duplicate")), 10).isRooted)
            assertFalse(ResultAggregator.build(listOf(runtime, context.copy(rootEvidence = setOf(anotherPolicy))), 10).isRooted)
            assertFalse(ResultAggregator.build(listOf(context), 10).isRooted)
            assertFalse(ResultAggregator.build(listOf(runtime, context.copy(status = CheckStatus.NOT_DETECTED)), 10).isRooted)
            assertFalse(ResultAggregator.build(listOf(runtime, context.copy(status = CheckStatus.ERROR)), 10).isRooted)
            assertTrue(ResultAggregator.build(listOf(runtime, context), 10).isRooted)
        }
    }

    @Test fun `verified process and daemon privileges confirm root`() {
        for (evidence in listOf(RootEvidence.ROOT_PROCESS, RootEvidence.ROOT_DAEMON)) {
            val detector = indicator("uid", evidence)
            assertTrue(ResultAggregator.build(listOf(detector), 10).isRooted)
            assertFalse(ResultAggregator.build(listOf(detector.copy(status = CheckStatus.ERROR)), 10).isRooted)
            assertFalse(ResultAggregator.build(listOf(detector.copy(status = CheckStatus.NOT_DETECTED)), 10).isRooted)
        }
    }

    private fun indicator(id: String, evidence: RootEvidence? = null) = CheckResult(
        id, id, "Description", CheckCategory.SU_BINARIES, Severity.HIGH,
        status = CheckStatus.DETECTED, rootEvidence = setOfNotNull(evidence)
    )
}
