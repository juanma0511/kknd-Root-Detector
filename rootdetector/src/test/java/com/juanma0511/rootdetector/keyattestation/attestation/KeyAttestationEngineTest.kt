package com.juanma0511.rootdetector.keyattestation.attestation

import com.juanma0511.rootdetector.keyattestation.AppApplication
import com.juanma0511.rootdetector.keyattestation.KeyAttestationEngine

import org.robolectric.RuntimeEnvironment
import com.juanma0511.rootdetector.R
import com.juanma0511.rootdetector.keyattestation.attestation.*
import com.juanma0511.rootdetector.keyattestation.repository.AttestationData
import com.juanma0511.rootdetector.model.*
import co.nstant.`in`.cbor.CborEncoder
import co.nstant.`in`.cbor.model.*
import org.bouncycastle.asn1.*
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.cert.CertificateFactory
import java.security.cert.CertificateParsingException
import java.security.cert.X509Certificate
import java.util.Date

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [28])
class KeyAttestationEngineTest {
    private val context get() = RuntimeEnvironment.getApplication()
    private val engine get() = KeyAttestationEngine(context)
    private val challenge = byteArrayOf(1, 2, 3)
    private val provider = BouncyCastleProvider()

    @Before fun initialize() { AppApplication.initialize(context) }

    @Test fun `full upstream ASN1 parser retains application identities and hardware authorizations`() {
        val (_, leaf) = chain()
        val record = Attestation.loadFromCertificate(leaf)
        assertEquals(1, record.attestationSecurityLevel)
        assertEquals(300, record.keymasterVersion)
        assertArrayEquals(challenge, record.attestationChallenge)
        assertEquals("example.app", record.softwareEnforced.attestationApplicationId.attestationPackageInfos.single().packageName)
        assertEquals("test-brand", record.teeEnforced.brand)
        assertEquals(202611, record.teeEnforced.osPatchLevel)
        assertEquals(20261105, record.teeEnforced.vendorPatchLevel)
        assertTrue(record.rootOfTrust.isDeviceLocked)
        assertArrayEquals(ByteArray(32) { 2 }, record.rootOfTrust.verifiedBootHash)
    }

    @Test fun `Google names alone never confer trust and complete certificates survive export`() {
        val (root, leaf) = chain()
        val result = engine.load(pkcs7(listOf(leaf, root)), false) {}
        val report = result.attestation!!
        assertEquals(AttestationAuthority.UNKNOWN, report.authority)
        assertTrue(report.validChain)
        assertFalse(report.trusted)
        assertNull(report.challengeMatches)
        assertEquals(2, report.certificates.size)
        assertTrue(report.certificates.all { it.details.isNotBlank() && it.sha256Fingerprint.length == 64 })
        assertTrue(report.softwareEnforced!!.contains("example.app"))
        assertTrue(report.hardwareEnforced!!.contains("test-brand"))
        val reloaded = engine.load(report.certificateBundle, false) {}.attestation!!
        assertEquals(report.certificates.map { it.sha256Fingerprint }.toSet(), reloaded.certificates.map { it.sha256Fingerprint }.toSet())
    }

    @Test fun `wrong signatures and revoked certificates are surfaced by upstream verification`() {
        val (root, leaf) = chain(wrongSigner = true)
        val report = engine.load(pkcs7(listOf(leaf, root)), false) {}.attestation!!
        assertEquals(AttestationAuthority.FAILED, report.authority)
        assertTrue(report.certificates.any { it.status == AttestationCertificateStatus.INVALID_SIGNATURE })
        assertFalse(report.trusted)
        val json = context.resources.openRawResource(R.raw.ka_attestation_status).bufferedReader().use { it.readText() }
        val serial = BigInteger(JSONObject(json).getJSONObject("entries").keys().next(), 16)
        val revoked = chain(serial = serial)
        val revokedReport = engine.load(pkcs7(listOf(revoked.second, revoked.first)), false) {}.attestation!!
        assertTrue(revokedReport.certificates.any { it.status == AttestationCertificateStatus.REVOKED })
        assertFalse(revokedReport.validChain)
    }

    @Test fun `expired certificates stay distinct from signature and revocation failures`() {
        val (root, leaf) = chain(expired = true)
        val report = engine.load(pkcs7(listOf(leaf, root)), false) {}.attestation!!
        assertTrue(report.certificates.any { it.status == AttestationCertificateStatus.EXPIRED })
        assertFalse(report.validChain)
        assertFalse(report.trusted)
    }

    @Test fun `generated request challenge mismatch is retained without trusting a replay`() {
        val (root, leaf) = chain()
        val data = AttestationData.parseCertificateChain(listOf(leaf, root))
        assertTrue(engine.report(data, data.showAttestation, listOf(leaf, root), challenge).challengeMatches!!)
        val replay = engine.report(data, data.showAttestation, listOf(leaf, root), byteArrayOf(9))
        assertFalse(replay.challengeMatches!!)
        assertFalse(replay.trusted)
    }

    @Test fun `standard PEM DER and PkiPath chains import without inventing hardware attestation`() {
        val root = certificate(rootKey, rootKey, rootName, rootName, BigInteger.valueOf(50), null)
        val factory = CertificateFactory.getInstance("X.509")
        val formats = listOf(root.encoded, factory.generateCertPath(listOf(root)).getEncoded("PkiPath"),
            ("-----BEGIN CERTIFICATE-----\n" + java.util.Base64.getMimeEncoder().encodeToString(root.encoded) + "\n-----END CERTIFICATE-----").toByteArray())
        for (bytes in formats) {
            val result = engine.load(bytes, false) {}
            assertNull(result.attestation!!.format)
            assertFalse(result.overallOk)
        }
    }

    @Test fun `upstream Knox extension and EAT CBOR both decode`() {
        val knox = DERSequence(arrayOf<ASN1Encodable>(DERTaggedObject(true, 0, DERPrintableString("knox-challenge"))))
        val (_, leaf) = chain(extra = mapOf(Attestation.KNOX_OID to knox.encoded))
        assertEquals("knox-challenge", (Attestation.loadFromCertificate(leaf) as KnoxAttestation).knoxChallenge)
        val tee = co.nstant.`in`.cbor.model.Map().put(num(EatClaim.SECURITY_LEVEL), num(EatClaim.SECURITY_LEVEL_SECURE_RESTRICTED))
            .put(num(EatClaim.ALGORITHM), num(3)).put(num(EatClaim.PURPOSE), co.nstant.`in`.cbor.model.Array().add(num(2)))
        val submods = co.nstant.`in`.cbor.model.Map().put(UnicodeString(EatClaim.SUBMOD_SOFTWARE), co.nstant.`in`.cbor.model.Map())
            .put(UnicodeString(EatClaim.SUBMOD_TEE), tee)
        val eat = co.nstant.`in`.cbor.model.Map().put(num(EatClaim.ATTESTATION_VERSION), num(300))
            .put(num(EatClaim.KEYMASTER_VERSION), num(300)).put(num(EatClaim.SECURITY_LEVEL), num(EatClaim.SECURITY_LEVEL_SECURE_RESTRICTED))
            .put(num(EatClaim.SUBMODS), submods).put(num(EatClaim.NONCE), ByteString(challenge))
        val output = ByteArrayOutputStream(); CborEncoder(output).encode(eat)
        val eatCert = certificate(leafKey, rootKey, leafName, rootName, BigInteger.valueOf(51), null,
            mapOf(Attestation.EAT_OID to output.toByteArray()))
        val decoded = Attestation.loadFromCertificate(eatCert)
        assertTrue(decoded is EatAttestation)
        assertEquals(1, decoded.attestationSecurityLevel)
        assertArrayEquals(challenge, decoded.attestationChallenge)
    }

    @Test fun `conflicting formats and oversized enums are rejected`() {
        val (_, both) = chain(extra = mapOf(Attestation.EAT_OID to byteArrayOf(0)))
        assertThrows(CertificateParsingException::class.java) { Attestation.loadFromCertificate(both) }
        assertThrows(CertificateParsingException::class.java) { Asn1Utils.getIntegerFromAsn1(ASN1Enumerated(BigInteger.ONE.shiftLeft(32))) }
        assertThrows(Exception::class.java) { engine.load(byteArrayOf(0, 1, 2), false) {} }
    }

    private fun chain(wrongSigner: Boolean = false, expired: Boolean = false, serial: BigInteger = BigInteger.valueOf(49),
                      extra: kotlin.collections.Map<String, ByteArray> = emptyMap()): Pair<X509Certificate, X509Certificate> {
        val root = certificate(rootKey, rootKey, rootName, rootName, BigInteger.valueOf(48), null)
        val leaf = certificate(leafKey, if (wrongSigner) leafKey else rootKey, leafName, rootName, serial, record(), extra, expired)
        return root to leaf
    }

    private fun certificate(subjectKey: KeyPair, signerKey: KeyPair, subject: X500Name, issuer: X500Name, serial: BigInteger,
                            record: ByteArray?, extra: kotlin.collections.Map<String, ByteArray> = emptyMap(), expired: Boolean = false): X509Certificate {
        val now = System.currentTimeMillis()
        val builder = JcaX509v3CertificateBuilder(issuer, serial, Date(now - 86_400_000), Date(now + if (expired) -3_600_000 else 86_400_000), subject, subjectKey.public)
        builder.addExtension(org.bouncycastle.asn1.x509.Extension.keyUsage, true, org.bouncycastle.asn1.x509.KeyUsage(org.bouncycastle.asn1.x509.KeyUsage.digitalSignature))
        record?.let { builder.addExtension(ASN1ObjectIdentifier(Attestation.ASN1_OID), false, it) }
        extra.forEach { (oid, bytes) -> builder.addExtension(ASN1ObjectIdentifier(oid), false, bytes) }
        val signer = JcaContentSignerBuilder("SHA256withRSA").setProvider(provider).build(signerKey.private)
        return JcaX509CertificateConverter().setProvider(provider).getCertificate(builder.build(signer))
    }

    private fun record(): ByteArray {
        val boot = DERSequence(arrayOf<ASN1Encodable>(DEROctetString(ByteArray(32) { 1 }), ASN1Boolean.TRUE, ASN1Enumerated(0), DEROctetString(ByteArray(32) { 2 })))
        val app = DERSequence(arrayOf<ASN1Encodable>(DERSet(DERSequence(arrayOf<ASN1Encodable>(DEROctetString("example.app".toByteArray()), ASN1Integer(123)))), DERSet(DEROctetString(ByteArray(32) { 7 }))))
        val sw = DERSequence(DERTaggedObject(true, 709, DEROctetString(app.encoded)))
        val hw = DERSequence(arrayOf<ASN1Encodable>(DERTaggedObject(true, 1, DERSet(ASN1Integer(2))), DERTaggedObject(true, 2, ASN1Integer(3)),
            DERTaggedObject(true, 704, boot), DERTaggedObject(true, 706, ASN1Integer(202611)), DERTaggedObject(true, 718, ASN1Integer(20261105)),
            DERTaggedObject(true, 710, DEROctetString("test-brand".toByteArray()))))
        return DERSequence(arrayOf<ASN1Encodable>(ASN1Integer(300), ASN1Enumerated(1), ASN1Integer(300), ASN1Enumerated(1), DEROctetString(challenge), DEROctetString(byteArrayOf()), sw, hw)).encoded
    }
    private fun pkcs7(certs: List<X509Certificate>) = CertificateFactory.getInstance("X.509").generateCertPath(certs).getEncoded("PKCS7")
    private fun num(value: Int): DataItem = if (value < 0) NegativeInteger(value.toLong()) else UnsignedInteger(value.toLong())

    companion object {
        private val rootKey = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        private val leafKey = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        private val rootName = X500Name("CN=Google Hardware Attestation Root,O=Google LLC")
        private val leafName = X500Name("CN=Android Keystore Key")
    }
}
