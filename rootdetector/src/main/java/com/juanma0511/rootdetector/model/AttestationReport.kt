package com.juanma0511.rootdetector.model

enum class AttestationAlgorithm { EC, RSA }

data class AttestationOptions(
    val algorithm: AttestationAlgorithm = AttestationAlgorithm.EC,
    val strongBox: Boolean = false,
    val useAttestationKey: Boolean = false,
    val includeDeviceProperties: Boolean = false,
    val refreshRevocation: Boolean = true,
    val resetKeys: Boolean = false
)

/** Names match KeyAttestation's RootPublicKey.Status; recognition is separate from validity. */
enum class AttestationAuthority { NULL, FAILED, UNKNOWN, AOSP, GOOGLE, GOOGLE_RKP, KNOX, OEM }
enum class AttestationCertificateStatus { UNKNOWN, INVALID_SIGNATURE, REVOKED, EXPIRED, VALID }

data class AttestationCertificate(
    val subject: String,
    val issuer: String,
    val serialNumber: String,
    val status: AttestationCertificateStatus,
    val signatureAlgorithm: String,
    val publicKeyAlgorithm: String,
    val notBefore: Long,
    val notAfter: Long,
    val sha256Fingerprint: String,
    val details: String,
    val validationError: String? = null,
    val attestationDetails: String? = null,
    val provisioningDetails: String? = null
)

data class AttestedBoot(
    val locked: Boolean,
    val state: String,
    val key: String,
    val hash: String?,
    val suspiciousKey: Boolean
)

data class AttestationReport(
    val authority: AttestationAuthority,
    val certificates: List<AttestationCertificate>,
    val format: String?,
    val attestationVersion: String?,
    val securityLevel: String?,
    val keymasterVersion: String?,
    val keymasterSecurityLevel: String?,
    val challenge: String?,
    val challengeMatches: Boolean?,
    val uniqueId: String?,
    val boot: AttestedBoot?,
    val softwareEnforced: String?,
    val hardwareEnforced: String?,
    val fullAttestation: String?,
    val revocationSource: String,
    val revocationPublishedAt: Long?,
    /** PKCS#7 certificate chain, containing no private keys. */
    val certificateBundle: ByteArray
) {
    val recognizedAuthority: Boolean get() = authority in setOf(
        AttestationAuthority.GOOGLE, AttestationAuthority.GOOGLE_RKP,
        AttestationAuthority.KNOX, AttestationAuthority.OEM
    )
    val validChain: Boolean get() = certificates.isNotEmpty() &&
        certificates.all { it.status == AttestationCertificateStatus.VALID }
    val trusted: Boolean get() = format != null && recognizedAuthority && validChain && challengeMatches != false
}
