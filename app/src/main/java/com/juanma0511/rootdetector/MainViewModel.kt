package com.juanma0511.rootdetector

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.juanma0511.rootdetector.model.HwScanResult
import com.juanma0511.rootdetector.model.ScanResult
import com.juanma0511.rootdetector.scan.ScanController
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume

class MainViewModel(application: Application) : AndroidViewModel(application) {
    private val rootScan = ScanController<ScanResult>(viewModelScope, Dispatchers.IO) { progress ->
        suspendCancellableCoroutine { continuation ->
            RootDetector.scan(application, ScanProgressListener { value ->
                if (continuation.isActive) progress(value)
            }, ScanCallback { result ->
                continuation.resume(result)
            })
        }
    }
    private val hardwareScan = ScanController<HwScanResult>(viewModelScope, Dispatchers.IO) { progress ->
        suspendCancellableCoroutine { continuation ->
            RootDetector.scanHardware(application, ScanProgressListener { value ->
                if (continuation.isActive) progress(value)
            }, HwScanCallback { result ->
                continuation.resume(result)
            })
        }
    }

    val scanState = rootScan.state
    val hwScanState = hardwareScan.state

    fun startScan() = rootScan.start()
    fun resetRootScan() = rootScan.reset()
    fun startHwScan() = hardwareScan.start()
    fun resetHwScan() = hardwareScan.reset()
}
