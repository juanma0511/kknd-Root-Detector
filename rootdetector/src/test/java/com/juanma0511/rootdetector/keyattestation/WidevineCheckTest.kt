package com.juanma0511.rootdetector.keyattestation

import com.juanma0511.rootdetector.model.HwCheckStatus
import org.junit.Assert.assertEquals
import org.junit.Test

class WidevineCheckTest {
    @Test fun `reported L1 with more than five decimal digits warns without integer overflow`() {
        for (id in listOf("123456", "12345678", "4294967295", "999999999999999999999")) {
            assertEquals(HwCheckStatus.WARN, WidevineCheck.evaluate("L1", id).status)
        }
    }

    @Test fun `short IDs do not by themselves establish valid provisioning`() {
        for (id in listOf("1234", "12345", "00012345")) {
            assertEquals(HwCheckStatus.UNKNOWN, WidevineCheck.evaluate("L1", id).status)
        }
    }

    @Test fun `missing malformed and non-L1 values do not trigger the L1 warning`() {
        for (id in listOf(null, "", "0", "00000", "unknown", "1234x678")) {
            assertEquals(HwCheckStatus.UNKNOWN, WidevineCheck.evaluate("L1", id).status)
        }
        assertEquals(HwCheckStatus.UNKNOWN, WidevineCheck.evaluate("L3", "4294967295").status)
        assertEquals(HwCheckStatus.UNKNOWN, WidevineCheck.evaluate(null, "4294967295").status)
        assertEquals(HwCheckStatus.WARN, WidevineCheck.evaluate(" l1 ", " 12345678 ").status)
    }
}
