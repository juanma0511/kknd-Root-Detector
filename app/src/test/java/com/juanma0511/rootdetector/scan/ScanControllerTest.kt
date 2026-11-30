package com.juanma0511.rootdetector.scan

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import org.junit.Assert.*
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class ScanControllerTest {
    @Test fun `rapid starts execute one scan and publish a complete snapshot`() = runTest {
        var calls = 0
        val controller = ScanController(this, StandardTestDispatcher(testScheduler)) { progress ->
            calls++
            progress(60)
            delay(10)
            "result"
        }
        controller.start()
        controller.start()
        assertTrue(controller.state.value.running)
        runCurrent()
        assertEquals(60, controller.state.value.progress)
        advanceUntilIdle()
        assertEquals(1, calls)
        assertEquals(ScanUiState(result = "result", progress = 100), controller.state.value)
    }

    @Test fun `progress never regresses or exceeds its bounds`() = runTest {
        val seen = mutableListOf<Int>()
        lateinit var controller: ScanController<String>
        controller = ScanController(this, StandardTestDispatcher(testScheduler)) { progress ->
            listOf(-20, 60, 30, 200).forEach {
                progress(it)
                seen += controller.state.value.progress
            }
            "result"
        }
        controller.start()
        advanceUntilIdle()
        assertEquals(listOf(0, 60, 60, 100), seen)
    }

    @Test fun `failure can be retried without leaving a scan running`() = runTest {
        var fail = true
        val controller = ScanController(this, StandardTestDispatcher(testScheduler)) { _ ->
            if (fail) error("probe failed")
            "recovered"
        }
        controller.start()
        advanceUntilIdle()
        assertTrue(controller.state.value.error)
        assertFalse(controller.state.value.running)
        assertNull(controller.state.value.result)
        fail = false
        controller.start()
        advanceUntilIdle()
        assertEquals("recovered", controller.state.value.result)
        assertFalse(controller.state.value.error)
    }

    @Test fun `reset prevents a late blocking result from overwriting a new scan`() = runTest {
        val releaseOldScan = CompletableDeferred<Unit>()
        var calls = 0
        val controller = ScanController(this, StandardTestDispatcher(testScheduler)) { _ ->
            if (++calls == 1) {
                withContext(NonCancellable) { releaseOldScan.await() }
                "stale"
            } else "fresh"
        }
        controller.start()
        runCurrent()
        controller.reset()
        assertEquals(ScanUiState<String>(), controller.state.value)
        controller.start()
        runCurrent()
        assertEquals("fresh", controller.state.value.result)
        releaseOldScan.complete(Unit)
        advanceUntilIdle()
        assertEquals("fresh", controller.state.value.result)
    }

    @Test fun `cancelled scan cannot emit late progress`() = runTest {
        val release = CompletableDeferred<Unit>()
        val controller = ScanController(this, StandardTestDispatcher(testScheduler)) { progress ->
            withContext(NonCancellable) { release.await() }
            progress(90)
            "stale"
        }
        controller.start()
        runCurrent()
        controller.reset()
        release.complete(Unit)
        advanceUntilIdle()
        assertEquals(ScanUiState<String>(), controller.state.value)
    }
}
