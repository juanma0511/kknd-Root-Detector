/*
 * Copyright 2026 Duck Apps Contributor
 * If you have any questions, suggestions, or other inquiries, please email Eltavine <me@eltavine.com>.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// Adapted from GoogleAttestationRootStore.kt, Duck-Detector-Refactoring
// bd3ca84ec5d5560bb2ad46505c8a347bb6f0004b. Modified to use kknd's bundled assets.
package com.juanma0511.rootdetector.attestation

import android.content.Context
import org.json.JSONArray
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

internal class GoogleAttestationRoots(context: Context) {
    private val appContext = context.applicationContext
    private val keys by lazy {
        val factory = CertificateFactory.getInstance("X.509")
        val data = appContext.assets.open("google_attestation_roots.json").bufferedReader().use { it.readText() }
        val roots = JSONArray(data)
        (0 until roots.length()).map { index ->
            roots.getString(index).byteInputStream().use {
                (factory.generateCertificate(it) as X509Certificate).publicKey.encoded
            }
        }
    }

    fun contains(certificate: X509Certificate): Boolean = keys.any {
        it.contentEquals(certificate.publicKey.encoded)
    }
}
