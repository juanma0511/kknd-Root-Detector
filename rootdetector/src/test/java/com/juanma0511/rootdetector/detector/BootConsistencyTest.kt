package com.juanma0511.rootdetector.detector

import com.juanma0511.rootdetector.attestation.AttestedBoot
import com.juanma0511.rootdetector.attestation.inspectBootConsistency
import com.juanma0511.rootdetector.model.HwCheckStatus.*
import org.junit.Assert.*
import org.junit.Test

class BootConsistencyTest {
    private val boot = AttestedBoot(ByteArray(32) { 1 }, true, 0, ByteArray(32) { 2 })

    @Test fun `verified boot hash comparison accepts formatting and flags mismatches`() {
        assertEquals(PASS, inspectBootConsistency(boot, "02:".repeat(31) + "02").status)
        assertEquals(WARN, inspectBootConsistency(boot, "03".repeat(32)).status)
        assertEquals(PASS, inspectBootConsistency(boot.copy(state = 1), "02".repeat(32)).status)
    }

    @Test fun `unverified or failed boot cannot generate zero hash false positives`() {
        for (state in listOf(2, 3, 99)) {
            val unverified = boot.copy(state = state, key = ByteArray(32), hash = ByteArray(32))
            assertEquals(UNKNOWN, inspectBootConsistency(unverified, "ff".repeat(32)).status)
        }
    }

    @Test fun `unknown metadata cannot pass and verified zero hashes are flagged`() {
        for (value in listOf("", "unknown", "zz", "f")) {
            assertEquals(UNKNOWN, inspectBootConsistency(boot, value).status)
        }
        assertEquals(UNKNOWN, inspectBootConsistency(boot.copy(hash = null), "02".repeat(32)).status)
        assertEquals(UNKNOWN, inspectBootConsistency(boot.copy(key = byteArrayOf()), "02".repeat(32)).status)
        assertEquals(UNKNOWN, inspectBootConsistency(null, "02".repeat(32)).status)
        assertEquals(WARN, inspectBootConsistency(boot.copy(hash = ByteArray(32)), "02".repeat(32)).status)
    }
}
