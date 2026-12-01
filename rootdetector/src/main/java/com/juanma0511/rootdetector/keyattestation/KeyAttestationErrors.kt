package com.juanma0511.rootdetector.keyattestation

import android.os.Build
import android.security.KeyStoreException
import android.security.keystore.StrongBoxUnavailableException
import com.juanma0511.rootdetector.keyattestation.lang.AttestationException
import java.security.ProviderException
import java.security.cert.CertificateException

/** Error mapping adapted from KeyAttestation's AttestationRepository. */
internal fun attestationError(error: Throwable): AttestationException {
    if (error is AttestationException) return error
    val code = when {
        Build.VERSION.SDK_INT >= 28 && error is StrongBoxUnavailableException -> AttestationException.CODE_STRONGBOX_UNAVAILABLE
        error is CertificateException -> AttestationException.CODE_CANT_PARSE_CERT
        Build.VERSION.SDK_INT >= 33 && error.cause is KeyStoreException -> {
            val cause = error.cause as KeyStoreException
            val number = cause.numericErrorCode
            when {
                number == KeyStoreException.ERROR_ID_ATTESTATION_FAILURE -> AttestationException.CODE_DEVICEIDS_UNAVAILABLE
                number >= KeyStoreException.ERROR_ATTESTATION_KEYS_UNAVAILABLE ->
                    if (cause.isTransientFailure) AttestationException.CODE_OUT_OF_KEYS_TRANSIENT else AttestationException.CODE_OUT_OF_KEYS
                number == KeyStoreException.ERROR_KEYMINT_FAILURE && cause.toString().contains("ATTESTATION_KEYS_NOT_PROVISIONED") -> AttestationException.CODE_KEYS_NOT_PROVISIONED
                cause.isTransientFailure -> AttestationException.CODE_UNAVAILABLE_TRANSIENT
                else -> AttestationException.CODE_UNAVAILABLE
            }
        }
        error is ProviderException -> AttestationException.CODE_UNAVAILABLE
        else -> AttestationException.CODE_UNKNOWN
    }
    return AttestationException(code, error)
}
