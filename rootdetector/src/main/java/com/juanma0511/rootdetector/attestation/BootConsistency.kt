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

// Adapted from BootConsistencyProbe.kt, Duck-Detector-Refactoring
// bd3ca84ec5d5560bb2ad46505c8a347bb6f0004b. Modified for kknd's result model.
package com.juanma0511.rootdetector.attestation

import com.juanma0511.rootdetector.model.HwCheckStatus

internal data class BootConsistency(val status: HwCheckStatus, val detail: String)

internal fun inspectBootConsistency(boot: AttestedBoot?, runtimeDigest: String): BootConsistency {
    if (boot == null) return BootConsistency(HwCheckStatus.UNKNOWN, "Signed boot data unavailable")
    if (boot.state !in 0..1) {
        return BootConsistency(HwCheckStatus.UNKNOWN,
            "Digest comparison skipped for unverified, failed or unknown boot state")
    }
    val key = boot.key
    val hash = boot.hash
    if (key.isEmpty()) return BootConsistency(HwCheckStatus.UNKNOWN, "Signed boot key unavailable")
    if (key.isNotEmpty() && key.all { it == 0.toByte() } ||
        hash != null && hash.isNotEmpty() && hash.all { it == 0.toByte() }) {
        return BootConsistency(HwCheckStatus.WARN, "Verified or self-signed boot exposes an all-zero key or hash")
    }
    val runtime = normalizeBootHex(runtimeDigest)
    if (hash == null || runtime == null) {
        return BootConsistency(HwCheckStatus.UNKNOWN, "Signed or runtime boot digest unavailable for comparison")
    }
    val signed = hash.joinToString("") { "%02x".format(it) }
    return if (signed == runtime) BootConsistency(HwCheckStatus.PASS, "Signed boot hash matches runtime vbmeta digest")
    else BootConsistency(HwCheckStatus.WARN, "Signed boot hash differs from runtime vbmeta digest")
}

internal fun normalizeBootHex(raw: String): String? {
    val value = raw.filterNot { it.isWhitespace() || it == ':' }.lowercase()
    return value.takeIf { it.isNotEmpty() && it.length % 2 == 0 && it.all { c -> c in '0'..'9' || c in 'a'..'f' } }
}
