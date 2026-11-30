package com.juanma0511.rootdetector.detector

import com.juanma0511.rootdetector.attestation.AttestationRecord
import org.bouncycastle.asn1.*
import org.junit.Assert.*
import org.junit.Test
import java.math.BigInteger

class AttestationRecordTest {
    @Test fun `extracts signed challenge and hardware root of trust`() {
        val record = AttestationRecord.parse(extension())
        assertEquals(1, record.securityLevel)
        assertEquals(1, record.keymasterLevel)
        assertArrayEquals(byteArrayOf(1, 2, 3), record.challenge)
        assertTrue(record.boot!!.locked)
        assertEquals(0, record.boot.state)
        assertArrayEquals(ByteArray(32) { 2 }, record.boot.hash)
    }

    @Test fun `software supplied boot data cannot masquerade as hardware enforced`() {
        assertNull(AttestationRecord.parse(extension(softwareBoot = true)).boot)
    }

    @Test fun `older attestation may omit boot hash`() {
        assertNull(AttestationRecord.parse(extension(includeHash = false)).boot!!.hash)
    }

    @Test(expected = IllegalArgumentException::class)
    fun `duplicate hardware boot tags are rejected`() {
        AttestationRecord.parse(extension(duplicate = true))
    }

    @Test(expected = IllegalArgumentException::class)
    fun `oversized security levels cannot wrap into hardware values`() {
        AttestationRecord.parse(extension(level = BigInteger.ONE.shiftLeft(32).add(BigInteger.ONE)))
    }

    private fun extension(softwareBoot: Boolean = false, includeHash: Boolean = true,
                          duplicate: Boolean = false, level: BigInteger = BigInteger.ONE): ByteArray {
        val boot = mutableListOf<ASN1Encodable>(
            DEROctetString(ByteArray(32) { 1 }), ASN1Boolean.TRUE, ASN1Enumerated(0)
        )
        if (includeHash) boot += DEROctetString(ByteArray(32) { 2 })
        val tag = DERTaggedObject(true, 704, DERSequence(boot.toTypedArray()))
        val tags = if (duplicate) arrayOf<ASN1Encodable>(tag, tag) else arrayOf(tag)
        val record = DERSequence(arrayOf<ASN1Encodable>(
            ASN1Integer(300), ASN1Enumerated(level), ASN1Integer(300), ASN1Enumerated(1),
            DEROctetString(byteArrayOf(1, 2, 3)), DEROctetString(byteArrayOf()),
            if (softwareBoot) DERSequence(tags) else DERSequence(),
            if (softwareBoot) DERSequence() else DERSequence(tags)
        ))
        return DEROctetString(record.encoded).encoded
    }
}
