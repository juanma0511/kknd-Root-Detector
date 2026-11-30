/*
 * Copyright (C) 2016 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// Adapted from VisionR1/KeyAttestation Asn1Attestation.java and RootOfTrust.java.
// Upstream b7bf95444482ef1750a4595b05a02c4d319c68aa. Modified for kknd.
package com.juanma0511.rootdetector.attestation

import org.bouncycastle.asn1.*

internal data class AttestedBoot(
    val key: ByteArray,
    val locked: Boolean,
    val state: Int,
    val hash: ByteArray?
)

internal data class AttestationRecord(
    val securityLevel: Int,
    val keymasterLevel: Int,
    val challenge: ByteArray,
    val boot: AttestedBoot?
) {
    companion object {
        const val OID = "1.3.6.1.4.1.11129.2.1.17"

        fun parse(extension: ByteArray): AttestationRecord {
            val inner = ASN1OctetString.getInstance(extension).octets
            val record = ASN1Sequence.getInstance(ASN1Primitive.fromByteArray(inner))
            require(record.size() == 8) { "Invalid KeyDescription field count" }
            val hardware = ASN1Sequence.getInstance(record.getObjectAt(7))
            val bootFields = hardware.toArray().filterIsInstance<ASN1TaggedObject>()
                .filter { it.tagNo == 704 }
            require(bootFields.size <= 1) { "Duplicate hardware root of trust" }
            val boot = bootFields.singleOrNull()?.let { tagged ->
                val fields = ASN1Sequence.getInstance(tagged.explicitBaseObject)
                require(fields.size() in 3..4) { "Invalid RootOfTrust field count" }
                AttestedBoot(
                    ASN1OctetString.getInstance(fields.getObjectAt(0)).octets,
                    ASN1Boolean.getInstance(fields.getObjectAt(1)).isTrue,
                    fields.getObjectAt(2).enumValue(),
                    if (fields.size() == 4) ASN1OctetString.getInstance(fields.getObjectAt(3)).octets
                        .takeIf { it.isNotEmpty() } else null
                )
            }
            return AttestationRecord(
                record.getObjectAt(1).enumValue(),
                record.getObjectAt(3).enumValue(),
                ASN1OctetString.getInstance(record.getObjectAt(4)).octets,
                boot
            )
        }
    }
}

private fun ASN1Encodable.enumValue(): Int {
    val value = ASN1Enumerated.getInstance(this).value
    require(value.signum() >= 0 && value.bitLength() <= 31) { "Attestation enum outside integer range" }
    return value.toInt()
}
