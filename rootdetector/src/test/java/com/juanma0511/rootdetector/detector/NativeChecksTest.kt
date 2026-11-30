package com.juanma0511.rootdetector.detector

import com.juanma0511.rootdetector.model.RootEvidence
import com.juanma0511.rootdetector.internal.ResultAggregator
import org.junit.Assert.*
import org.junit.Test

class NativeChecksTest {
    @Test fun `missing native library is reported as unavailable rather than passing`() {
        // The host JVM cannot load the Android shared library.
        val items = NativeChecks().run()
        assertEquals(1, items.size)
        assertFalse(items.single().available)
        val result = ResultAggregator.build(items, 0)
        assertEquals(1, result.unavailableCount)
        assertEquals(0, result.detectedCount)
        assertFalse(result.isRooted)
    }

    @Test fun `malformed task counts and contradictory native states are rejected`() {
        val detector = NativeChecks()
        fun record(status: String, count: String, vararg signals: String) =
            (listOf("task", status, "Task", "", count) + signals).joinToString("\u001f")
        assertNull(detector.parseTaskResult(record("DETECTED", "2147483647")))
        assertNull(detector.parseTaskResult(record("DETECTED", "0")))
        assertNull(detector.parseTaskResult(record("NOT_DETECTED", "1", "uid_root_direct", "Root", "uid=0")))
        assertNull(detector.parseTaskResult(record("unknown", "0")))
        assertNull(detector.parseTaskResult(record("ERROR", "-1")))
    }
    @Test fun `native evidence is driven by stable IDs and keeps delimiters in details`() {
        val detector = NativeChecks()
        fun record(id: String, name: String, detail: String) =
            listOf("task", "DETECTED", "Task", "", "1", id, name, detail).joinToString("\u001f")
        val heuristic = detector.parseTaskResult(record("ksu_prctl", "Running as Root", "Unrecognized syscall result"))!!
        val privileged = detector.parseTaskResult(record("magisk_root_peer", "Privileged Magisk Daemon", "uid=0 | observed peer"))!!
        assertTrue(heuristic.rootEvidence.isEmpty())
        assertEquals(setOf(RootEvidence.ROOT_DAEMON), privileged.rootEvidence)
        assertEquals("uid=0 | observed peer", privileged.evidence["signal.0.detail"])
        assertNull(detector.parseTaskResult("broken record"))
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
