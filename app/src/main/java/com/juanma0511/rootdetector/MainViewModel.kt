package com.juanma0511.rootdetector

import android.app.Application
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.juanma0511.rootdetector.model.HwScanResult
import com.juanma0511.rootdetector.model.ScanResult
import com.juanma0511.rootdetector.model.AttestationOptions
import com.juanma0511.rootdetector.scan.ScanController
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.ByteArrayOutputStream
import kotlin.coroutines.resume

class MainViewModel(application: Application) : AndroidViewModel(application) {
    private val mutableAttestationOptions = MutableStateFlow(AttestationOptions())
    val attestationOptions = mutableAttestationOptions.asStateFlow()
    private var certificateUri: Uri? = null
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
        val options = mutableAttestationOptions.value
        val bytes = certificateUri?.let { uri ->
            application.contentResolver.openInputStream(uri)?.use { input ->
                val output = ByteArrayOutputStream()
                val buffer = ByteArray(8192)
                var count = input.read(buffer)
                while (count != -1) {
                    require(output.size() + count <= 4 * 1024 * 1024) { "Certificate file exceeds 4 MiB" }
                    output.write(buffer, 0, count)
                    count = input.read(buffer)
                }
                output.toByteArray()
            } ?: error("Cannot open certificate file")
        }
        suspendCancellableCoroutine { continuation ->
            val listener = ScanProgressListener { value ->
                if (continuation.isActive) progress(value)
            }
            val callback = HwScanCallback { result ->
                continuation.resume(result)
            }
            if (bytes == null) HardwareSecurity.scan(application, options, listener, callback)
            else HardwareSecurity.loadCertificates(application, bytes, options.refreshRevocation, listener, callback)
        }
    }

    val scanState = rootScan.state
    val hwScanState = hardwareScan.state

    fun startScan() = rootScan.start()
    fun resetRootScan() = rootScan.reset()
    fun updateAttestationOptions(options: AttestationOptions) {
        if (!hardwareScan.state.value.running) mutableAttestationOptions.value = options.copy(resetKeys = false)
    }
    fun startHwScan(resetKeys: Boolean = false) {
        if (hardwareScan.state.value.running) return
        certificateUri = null
        mutableAttestationOptions.value = mutableAttestationOptions.value.copy(resetKeys = resetKeys)
        hardwareScan.start()
    }
    fun loadHwCertificates(uri: Uri) {
        if (hardwareScan.state.value.running) return
        certificateUri = uri
        hardwareScan.start()
    }
    fun resetHwScan() = hardwareScan.reset()
}
