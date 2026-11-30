package com.juanma0511.rootdetector.detector

import com.juanma0511.rootdetector.model.RootEvidence
import com.juanma0511.rootdetector.model.ScanResult
import org.junit.Assert.*
import org.junit.Test

class NativeChecksTest {
    @Test fun `missing native library is reported as unavailable rather than passing`() {
        // The host JVM cannot load the Android shared library.
        val items = NativeChecks().run()
        assertEquals(1, items.size)
        assertFalse(items.single().available)
        val result = ScanResult(items, 0)
        assertEquals(1, result.unavailableCount)
        assertEquals(0, result.detectedCount)
        assertFalse(result.isRooted)
    }
    @Test fun `native evidence is driven by stable IDs and keeps delimiters in details`() {
        val items = NativeChecks().parseFindings(arrayOf(
            "ksu_prctl|Running as Root|Unrecognized syscall result",
            "magisk_root_peer|Privileged Magisk Daemon|uid=0 | observed peer",
            "broken record"
        ))
        assertTrue(items[0].rootEvidence.isEmpty())
        assertEquals(setOf(RootEvidence.ROOT_DAEMON), items[1].rootEvidence)
        assertEquals("uid=0 | observed peer", items[1].detail)
        assertFalse(items[2].available)
    }

    @Test fun `only exact policy findings corroborate the matching framework`() {
        val suffix = " via SELinux context validity oracle"
        assertEquals(
            setOf(RootEvidence.KERNELSU_POLICY, RootEvidence.MAGISK_POLICY, RootEvidence.APATCH_POLICY),
            readPolicyEvidence("ROOT: KernelSU, Magisk, APatch, LSPosed$suffix")
        )
        assertTrue(readPolicyEvidence("ERROR: ROOT: KernelSU$suffix").isEmpty())
        assertTrue(readPolicyEvidence("ROOT: KernelSU test$suffix").isEmpty())
        assertTrue(readPolicyEvidence("CLEAN: no root SELinux contexts found in live policy").isEmpty())
    }
}
