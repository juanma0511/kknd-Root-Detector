package com.juanma0511.rootdetector

import android.content.Context
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import com.juanma0511.rootdetector.keyattestation.KeyAttestationEngine
import com.juanma0511.rootdetector.keyattestation.attestationError
import com.juanma0511.rootdetector.keyattestation.AppApplication
import com.juanma0511.rootdetector.model.*
import java.util.concurrent.Executors

/** App-only KeyAttestation scans; callbacks are delivered on the main thread. */
object HardwareSecurity {
    private val executor = Executors.newSingleThreadExecutor()
    private val mainHandler = Handler(Looper.getMainLooper())

    @JvmStatic
    fun scan(context: Context, callback: HwScanCallback) = scan(context, ScanProgressListener {}, callback)

    @JvmStatic
    fun scan(context: Context, progressListener: ScanProgressListener, callback: HwScanCallback) =
        scan(context, AttestationOptions(), progressListener, callback)

    @JvmStatic
    fun scan(context: Context, options: AttestationOptions, progressListener: ScanProgressListener, callback: HwScanCallback) {
        val app = context.applicationContext ?: context
        submit(progressListener, callback) { progress -> KeyAttestationEngine(app).attest(options, progress) }
    }

    /** Parses PEM, DER, PKCS#7 and PkiPath chains. No key material is imported into Keystore. */
    @JvmStatic
    fun loadCertificates(context: Context, bytes: ByteArray, refreshRevocation: Boolean,
                         progressListener: ScanProgressListener, callback: HwScanCallback) {
        val app = context.applicationContext ?: context
        val snapshot = bytes.copyOf(minOf(bytes.size, KeyAttestationEngine.MAX_CERTIFICATE_BYTES + 1))
        submit(progressListener, callback) { progress -> KeyAttestationEngine(app).load(snapshot, refreshRevocation, progress) }
    }

    private fun submit(listener: ScanProgressListener, callback: HwScanCallback,
                       work: ((Int) -> Unit) -> HwScanResult) {
        executor.execute {
            val start = SystemClock.elapsedRealtime()
            val result = try {
                work { progress -> mainHandler.post { listener.onProgress(progress.coerceIn(0, 100)) } }
            } catch (error: Exception) {
                val description = attestationError(error)
                HwScanResult(listOf(HwCheckItem(
                    "hardware_scanner_error", AppApplication.app.getString(description.titleResId), AppApplication.app.getString(description.descriptionResId),
                    HwGroup.KEYSTORE, HwCheckStatus.UNKNOWN, error.message ?: error.javaClass.simpleName,
                    detail = error.toString()
                )), SystemClock.elapsedRealtime() - start)
            }
            mainHandler.post {
                listener.onProgress(100)
                callback.onComplete(result)
            }
        }
    }
}
