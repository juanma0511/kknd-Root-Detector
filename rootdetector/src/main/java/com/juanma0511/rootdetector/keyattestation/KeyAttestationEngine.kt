package com.juanma0511.rootdetector.keyattestation

import android.content.Context
import android.os.Build
import android.os.SystemClock
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.juanma0511.rootdetector.keyattestation.attestation.*
import com.juanma0511.rootdetector.keyattestation.repository.AttestationData
import com.juanma0511.rootdetector.keyattestation.repository.BaseData
import com.juanma0511.rootdetector.keyattestation.repository.KeyboxData
import com.juanma0511.rootdetector.model.*
import java.io.ByteArrayInputStream
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Date
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import javax.security.auth.x500.X500Principal

/** App-only key generation follows VisionR1/KeyAttestation's AndroidKeyStore.genParameter. */
internal class KeyAttestationEngine(context: Context) {
    init { AppApplication.initialize(context) }

    fun attest(options: AttestationOptions, progress: (Int) -> Unit): HwScanResult {
        val started = SystemClock.elapsedRealtime()
        require(!options.strongBox || Build.VERSION.SDK_INT >= 28) { "StrongBox requires Android 9 or later" }
        require(!options.useAttestationKey || Build.VERSION.SDK_INT >= 31) { "App attestation keys require Android 12 or later" }
        require(!options.includeDeviceProperties || Build.VERSION.SDK_INT >= 31) { "Device property attestation requires Android 12 or later" }
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val prefix = "kknd_attestation_${options.algorithm.name.lowercase()}" + if (options.strongBox) "_strongbox" else "_tee"
        val leafAlias = "${prefix}_leaf"
        val attestAlias = if (options.useAttestationKey) "${prefix}_persistent" else null
        val now = Date()
        val challenge = now.toString().toByteArray(Charsets.UTF_8)
        try {
            // Only kknd's selected attestation aliases may be reset, including in AAR consumers.
            if (options.resetKeys) {
                store.deleteEntry(leafAlias)
                store.deleteEntry("${prefix}_persistent")
            }
            if (attestAlias != null && !store.containsAlias(attestAlias)) {
                generate(attestAlias, attestAlias, options, now, challenge)
            }
            generate(leafAlias, attestAlias, options, now, challenge)
            progress(45)
            val certs = store.getCertificateChain(leafAlias)?.map { it as X509Certificate }
                ?.toMutableList() ?: error("Android Keystore returned no certificate chain")
            if (attestAlias != null) {
                val parent = store.getCertificateChain(attestAlias) ?: error("Attestation-key certificate chain is missing")
                certs.addAll(parent.map { it as X509Certificate })
            }
            return inspect(certs, challenge, options.refreshRevocation, started, progress)
        } finally {
            store.deleteEntry(leafAlias)
        }
    }

    private fun generate(alias: String, attestAlias: String?, options: AttestationOptions, now: Date, challenge: ByteArray) {
        val isAttestKey = alias == attestAlias
        val builder = KeyGenParameterSpec.Builder(alias,
            if (isAttestKey) KeyProperties.PURPOSE_ATTEST_KEY else KeyProperties.PURPOSE_SIGN)
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setCertificateNotBefore(now)
            .setAttestationChallenge(challenge)
        val algorithm = if (options.algorithm == AttestationAlgorithm.EC) {
            builder.setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            KeyProperties.KEY_ALGORITHM_EC
        } else {
            builder.setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
            KeyProperties.KEY_ALGORITHM_RSA
        }
        if (Build.VERSION.SDK_INT >= 28 && options.strongBox) builder.setIsStrongBoxBacked(true)
        if (Build.VERSION.SDK_INT >= 31) {
            if (options.includeDeviceProperties) builder.setDevicePropertiesAttestationIncluded(true)
            if (isAttestKey) builder.setCertificateSubject(X500Principal("CN=App Attest Key"))
            else if (attestAlias != null) builder.setAttestKeyAlias(attestAlias)
        }
        KeyPairGenerator.getInstance(algorithm, "AndroidKeyStore").apply {
            initialize(builder.build())
            generateKeyPair()
        }
    }

    fun load(bytes: ByteArray, refreshRevocation: Boolean, progress: (Int) -> Unit): HwScanResult {
        require(bytes.size in 1..MAX_CERTIFICATE_BYTES) { "Certificate file must be between 1 byte and 4 MiB" }
        val started = SystemClock.elapsedRealtime()
        val factory = CertificateFactory.getInstance("X.509")
        val certs = runCatching {
            factory.generateCertificates(ByteArrayInputStream(bytes)).map { it as X509Certificate }
                .also { require(it.isNotEmpty()) { "No certificates found" } }
        }.getOrElse {
            factory.generateCertPath(ByteArrayInputStream(bytes), "PkiPath").certificates.map { it as X509Certificate }
        }
        progress(45)
        return inspect(certs, null, refreshRevocation, started, progress)
    }

    private fun inspect(certs: List<X509Certificate>, expectedChallenge: ByteArray?, refresh: Boolean,
                        started: Long, progress: (Int) -> Unit): HwScanResult {
        require(certs.isNotEmpty()) { "No certificates found" }
        if (refresh) {
            val done = CountDownLatch(1)
            RevocationList.refreshAsync { done.countDown() }
            done.await(3500, TimeUnit.MILLISECONDS)
        }
        progress(70)
        val data: BaseData = runCatching { AttestationData.parseCertificateChain(certs) }
            .getOrElse { KeyboxData.fromCerts(certs) }
        val parsed = (data as? AttestationData)?.showAttestation
        val report = report(data, parsed, certs, expectedChallenge)
        val checks = summary(report)
        progress(100)
        return HwScanResult(checks, SystemClock.elapsedRealtime() - started, attestation = report)
    }

    internal fun report(data: BaseData, parsed: Attestation?, certs: List<X509Certificate>, expectedChallenge: ByteArray?): AttestationReport {
        val boot = parsed?.rootOfTrust
        val certificates = data.certs.map { info ->
            val certificate = info.cert
            AttestationCertificate(
                subject = certificate.subjectX500Principal.name,
                issuer = certificate.issuerX500Principal.name,
                serialNumber = certificate.serialNumber.toString(16),
                status = when (info.status) {
                    CertificateInfo.CERT_NORMAL -> AttestationCertificateStatus.VALID
                    CertificateInfo.CERT_EXPIRED -> AttestationCertificateStatus.EXPIRED
                    CertificateInfo.CERT_REVOKED -> AttestationCertificateStatus.REVOKED
                    CertificateInfo.CERT_SIGN -> AttestationCertificateStatus.INVALID_SIGNATURE
                    else -> AttestationCertificateStatus.UNKNOWN
                },
                signatureAlgorithm = certificate.sigAlgName,
                publicKeyAlgorithm = certificate.publicKey.algorithm,
                notBefore = certificate.notBefore.time,
                notAfter = certificate.notAfter.time,
                sha256Fingerprint = hex(MessageDigest.getInstance("SHA-256").digest(certificate.encoded))!!,
                details = certificate.toString(),
                validationError = info.securityException?.toString(),
                attestationDetails = info.attestation?.toString(),
                provisioningDetails = info.provisioningInfo?.let { "Certificates issued: ${it.certsIssued}\nManufacturer: ${it.manufacturer}" }
            )
        }
        val factory = CertificateFactory.getInstance("X.509")
        return AttestationReport(
            authority = AttestationAuthority.valueOf(data.status.name),
            certificates = certificates,
            format = when (parsed) {
                is KnoxAttestation -> "Samsung Knox"
                is EatAttestation -> "EAT / CBOR"
                is Asn1Attestation -> "ASN.1"
                else -> null
            },
            attestationVersion = parsed?.let { Attestation.attestationVersionToString(it.attestationVersion) },
            securityLevel = parsed?.let { Attestation.securityLevelToString(it.attestationSecurityLevel) },
            keymasterVersion = parsed?.let { Attestation.keymasterVersionToString(it.keymasterVersion) },
            keymasterSecurityLevel = parsed?.let { Attestation.securityLevelToString(it.keymasterSecurityLevel) },
            challenge = hex(parsed?.attestationChallenge),
            challengeMatches = expectedChallenge?.let { parsed?.attestationChallenge?.contentEquals(it) == true },
            uniqueId = hex(parsed?.uniqueId)?.takeIf(String::isNotEmpty),
            boot = boot?.let { AttestedBoot(it.isDeviceLocked, RootOfTrust.verifiedBootStateToString(it.verifiedBootState),
                hex(it.verifiedBootKey).orEmpty(), hex(it.verifiedBootHash), it.isVerifiedBootKeySuspicious) },
            softwareEnforced = parsed?.softwareEnforced?.toString()?.trim(),
            hardwareEnforced = parsed?.teeEnforced?.toString()?.trim(),
            fullAttestation = parsed?.toString(),
            revocationSource = RevocationList.getCurrentSource().name,
            revocationPublishedAt = RevocationList.getPublishTime()?.time,
            certificateBundle = factory.generateCertPath(certs).getEncoded("PKCS7")
        )
    }

    private fun summary(report: AttestationReport): List<HwCheckItem> = buildList {
        add(HwCheckItem("attestation_chain", "Certificate chain", "KeyAttestation issuer recognition, signature, validity and revocation checks", HwGroup.KEYSTORE,
            when {
                report.challengeMatches == false || report.authority == AttestationAuthority.FAILED -> HwCheckStatus.FAIL
                report.certificates.any { it.status in setOf(AttestationCertificateStatus.INVALID_SIGNATURE, AttestationCertificateStatus.REVOKED) } -> HwCheckStatus.FAIL
                report.certificates.any { it.status == AttestationCertificateStatus.EXPIRED } -> HwCheckStatus.WARN
                report.trusted -> HwCheckStatus.PASS
                else -> HwCheckStatus.UNKNOWN
            }, report.authority.name, detail = "Revocation data: ${report.revocationSource}"))
        add(HwCheckItem("attestation_security", "Attestation security level", "Security level from the certificate attestation extension", HwGroup.KEYSTORE,
            when {
                report.format == null -> HwCheckStatus.UNKNOWN
                report.securityLevel == "Software" -> HwCheckStatus.WARN
                report.trusted && report.securityLevel in setOf("TEE", "StrongBox") -> HwCheckStatus.PASS
                else -> HwCheckStatus.UNKNOWN
            }, report.securityLevel ?: "No attestation extension", detail = report.fullAttestation))
    }

    companion object {
        const val MAX_CERTIFICATE_BYTES = 4 * 1024 * 1024
        private fun hex(bytes: ByteArray?): String? = bytes?.joinToString("") { "%02x".format(it.toInt() and 255) }
    }
}
