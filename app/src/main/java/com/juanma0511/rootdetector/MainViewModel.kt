package com.juanma0511.rootdetector

import android.app.Application
import android.os.SystemClock
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.juanma0511.rootdetector.detector.HwSecurityDetector
import com.juanma0511.rootdetector.detector.RootDetector
import com.juanma0511.rootdetector.model.HwScanResult
import com.juanma0511.rootdetector.model.ScanResult
import com.juanma0511.rootdetector.scan.ScanController
import com.juanma0511.rootdetector.zygote.DirtySepolicyClient
import kotlinx.coroutines.Dispatchers

class MainViewModel(application: Application) : AndroidViewModel(application) {
    private val rootScan = ScanController(viewModelScope, Dispatchers.IO) { progress ->
        DirtySepolicyClient.reset()
        val start = SystemClock.elapsedRealtime()
        val items = RootDetector(application).runAllChecks(progress)
        ScanResult(items, SystemClock.elapsedRealtime() - start)
    }
    private val hardwareScan = ScanController(viewModelScope, Dispatchers.IO) { progress ->
        val start = SystemClock.elapsedRealtime()
        val items = HwSecurityDetector(application).runAllChecks(progress)
        HwScanResult(items, SystemClock.elapsedRealtime() - start)
    }

    val scanState = rootScan.state
    val hwScanState = hardwareScan.state

    fun startScan() = rootScan.start()
    fun resetRootScan() = rootScan.reset()
    fun startHwScan() = hardwareScan.start()
    fun resetHwScan() = hardwareScan.reset()
}
