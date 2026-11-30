package com.juanma0511.rootdetector.scan

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** One atomic snapshot keeps progress, results and failures consistent. */
data class ScanUiState<T>(
    val running: Boolean = false,
    val progress: Int = 0,
    val result: T? = null,
    val error: Boolean = false
)

internal class ScanController<T>(
    private val scope: CoroutineScope,
    private val dispatcher: CoroutineDispatcher,
    private val scan: suspend ((Int) -> Unit) -> T
) {
    private val mutableState = MutableStateFlow(ScanUiState<T>())
    val state = mutableState.asStateFlow()
    private var job: Job? = null

    // Called on the main thread, like ViewModel actions.
    fun start() {
        if (job?.isActive == true) return
        mutableState.value = ScanUiState(running = true)
        job = scope.launch {
            try {
                val result = withContext(dispatcher) {
                    val context = currentCoroutineContext()
                    scan { progress ->
                        context.ensureActive()
                        mutableState.update { it.copy(progress = progress.coerceIn(it.progress, 100)) }
                    }
                }
                mutableState.value = ScanUiState(result = result, progress = 100)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                mutableState.value = ScanUiState(error = true)
            }
        }
    }

    fun reset() {
        job?.cancel()
        job = null
        mutableState.value = ScanUiState()
    }
}
