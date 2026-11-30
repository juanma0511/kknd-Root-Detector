package com.juanma0511.rootdetector.detector

import com.juanma0511.rootdetector.model.HwCheckStatus.*
import java.time.LocalDate
import org.junit.Assert.assertEquals
import org.junit.Test

class HardwareSecurityPolicyTest {
    @Test fun `missing or malformed boot metadata stays unknown`() {
        for (digest in listOf("", "unknown", "not-a-digest", "abcd")) {
            assertEquals(UNKNOWN, HardwareSecurityPolicy.digestStatus(digest))
        }
        assertEquals(WARN, HardwareSecurityPolicy.digestStatus("00".repeat(32)))
        assertEquals(PASS, HardwareSecurityPolicy.digestStatus("ab".repeat(32)))
        assertEquals(UNKNOWN, HardwareSecurityPolicy.bootloaderStatus("", "unlock_vendor_bootloader_v1"))
        assertEquals(WARN, HardwareSecurityPolicy.bootloaderStatus("1", "unlocked"))
    }

    @Test fun `numeric versions and real patch dates are evaluated correctly`() {
        assertEquals(PASS, HardwareSecurityPolicy.avbStatus("1.10"))
        assertEquals(UNKNOWN, HardwareSecurityPolicy.avbStatus("2garbage"))
        val today = LocalDate.of(2026, 11, 30)
        assertEquals(UNKNOWN, HardwareSecurityPolicy.patchStatus("2026-13-01", today))
        assertEquals(WARN, HardwareSecurityPolicy.patchStatus("2027-01-01", today))
        assertEquals(WARN, HardwareSecurityPolicy.patchStatus("2024-01-01", today))
        assertEquals(PASS, HardwareSecurityPolicy.patchStatus("2026-11-01", today))
    }
}
