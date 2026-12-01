package com.juanma0511.rootdetector.keyattestation.lang

import com.juanma0511.rootdetector.R

class AttestationException(code: Int, cause: Throwable?) : RuntimeException(cause) {
    val hasDetailedMessage: Boolean = cause != null

    companion object {
        const val CODE_UNKNOWN = -1
        const val CODE_UNAVAILABLE = 0
        const val CODE_CANT_PARSE_CERT = 2
        const val CODE_STRONGBOX_UNAVAILABLE = 3
        const val CODE_DEVICEIDS_UNAVAILABLE = 4
        const val CODE_OUT_OF_KEYS = 5
        const val CODE_OUT_OF_KEYS_TRANSIENT = 6
        const val CODE_UNAVAILABLE_TRANSIENT = 7
        const val CODE_KEYS_NOT_PROVISIONED = 8
        const val CODE_RKP = 9
		const val CODE_ATTEST_RSA_KEY_EC_ONLY = 10
		const val CODE_ATTEST_EC_KEY_RSA_ONLY = 11
		const val CODE_INVALID_FILE = 12
    }

    val titleResId: Int = when (code) {
        CODE_UNAVAILABLE -> R.string.ka_error_unavailable
        CODE_CANT_PARSE_CERT -> R.string.ka_error_cant_parse_cert
        CODE_STRONGBOX_UNAVAILABLE -> R.string.ka_error_strongbox_unavailable
        CODE_DEVICEIDS_UNAVAILABLE -> R.string.ka_error_deviceids_unavailable
        CODE_OUT_OF_KEYS -> R.string.ka_error_out_of_keys
        CODE_OUT_OF_KEYS_TRANSIENT -> R.string.ka_error_out_of_keys_transient
        CODE_UNAVAILABLE_TRANSIENT -> R.string.ka_error_unavailable_transient
        CODE_KEYS_NOT_PROVISIONED -> R.string.ka_error_keys_not_provisioned
        CODE_RKP -> R.string.ka_error_remote_key_provisioning
		CODE_ATTEST_RSA_KEY_EC_ONLY -> R.string.ka_error_attest_rsa_key_ec_only
		CODE_ATTEST_EC_KEY_RSA_ONLY -> R.string.ka_error_attest_ec_key_rsa_only
		CODE_INVALID_FILE -> R.string.ka_error_invalid_file
        else -> R.string.ka_error_unknown
    }

    val descriptionResId: Int = when (code) {
        CODE_UNAVAILABLE -> R.string.ka_error_unavailable_summary
        CODE_CANT_PARSE_CERT -> R.string.ka_error_cant_parse_cert_summary
        CODE_STRONGBOX_UNAVAILABLE -> R.string.ka_error_strongbox_unavailable_summary
        CODE_DEVICEIDS_UNAVAILABLE -> R.string.ka_error_deviceids_unavailable_summary
        CODE_OUT_OF_KEYS -> R.string.ka_error_out_of_keys_summary
        CODE_OUT_OF_KEYS_TRANSIENT -> R.string.ka_error_out_of_keys_transient_summary
        CODE_UNAVAILABLE_TRANSIENT -> R.string.ka_error_unavailable_transient_summary
        CODE_KEYS_NOT_PROVISIONED -> R.string.ka_error_keys_not_provisioned_summary
        CODE_RKP -> R.string.ka_error_remote_key_provisioning_summary
		CODE_ATTEST_RSA_KEY_EC_ONLY -> R.string.ka_error_attest_rsa_key_ec_only_summary
		CODE_ATTEST_EC_KEY_RSA_ONLY -> R.string.ka_error_attest_ec_key_rsa_only_summary
		CODE_INVALID_FILE -> R.string.ka_error_invalid_file_summary
        else -> R.string.ka_error_unknown
    }

    override fun fillInStackTrace() = this
}
