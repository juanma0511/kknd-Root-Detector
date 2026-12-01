# Kknd Root Detector

![Banner](art/banner.png)

Kknd Root Detector is an Android application that performs deep, multi-layer detection of root access, hook frameworks, SELinux policy tampering, and system integrity violations — using both Kotlin and native C++ checks.

---

## Features — v3.1

### Native (C++) — 71 checks

| Category | Description |
|---|---|
| Binary scan | `su`, root manager packages, suspicious paths |
| Mount namespace | Bind-mounts, overlayfs, namespace isolation |
| Property tampering | Resetprop scan across all partition prop files; `__system_property_serial` drift; PIF/TrickyStore spoof configs |
| SELinux | `attr/current` write probe (root contexts in policy); DirtySepolicy `selinux_check_access` rule checks |
| Zygisk / LSPosed | Module presence, memory maps, JNI hook traces |
| Hardware security | KeyAttestation certificate verification, signed boot data and full authorization lists |

### Kotlin — 68 checks

Mirrors the native layer with JVM-level checks: package manager scans, reflection-based `SELinux.checkSELinuxAccess`, prop reads, Play Integrity API integration, and certificate chain validation.

---

## Installation

Download the latest signed APK from the **Releases page**:

https://github.com/juanma0511/Kknd_Root_Detector/releases

Two APK variants are provided per release — pick the one matching your device:

| File | ABI |
|---|---|
| `RootDetector-3.1-arm64-v8a-release.apk` | 64-bit (most modern devices) |
| `RootDetector-3.1-armeabi-v7a-release.apk` | 32-bit |

Or grab the latest CI artifact from **Actions**.

---

## Build From Source

### Requirements

- Android Studio Hedgehog or later
- Android SDK (API 36)
- NDK 27
- JDK 17
- CMake 3.22.1

### Steps

```bash
git clone https://github.com/juanma0511/Kknd_Root_Detector.git
cd Kknd_Root_Detector
./gradlew assembleDebug
```

The debug APK will be at:

    app/build/outputs/apk/debug/*.apk

### Build the reusable AAR

The detection core is also available as the headless `:rootdetector` Android library module.
It contains the Kotlin checks, native C++ checks, AIDL/app-zygote integration, and the
consumer ProGuard rules required by the JNI entry points.

Build the normal release AAR:

```bash
./gradlew :rootdetector:assembleRelease
```

The AAR will be generated at:

    rootdetector/build/outputs/aar/rootdetector-release.aar

#### Optional custom package build

By default, the library keeps its original package and behavior:

    com.juanma0511.rootdetector

For applications that want a build-specific package name, the library can be relocated at
build time with a single Gradle property:

```bash
./gradlew :rootdetector:assembleRelease \
  -ProotDetectorPackage=com.example.security
```

The custom build relocates the Android/Kotlin/Java package, AIDL package, manifest components,
and JNI bindings together so the generated AAR remains functional.

For example, the public API becomes:

```kotlin
import com.example.security.RootDetector
import com.example.security.ScanCallback
import com.example.security.ScanProgressListener
```

The App Zygote and isolated service entries are also generated under the custom package.
If `-ProotDetectorPackage` is not provided, the normal build remains unchanged and uses the
original package.

Legacy native probes without explicit completion reporting return `SKIPPED`
when they produce no finding. Such scans are `INCOMPLETE`, including when any
check is `UNSUPPORTED`; they cannot establish a clean device. Findings remain
visible alongside incomplete coverage. Native probes can return `NOT_DETECTED`
only after explicitly confirming successful execution.

When consuming the AAR directly rather than using the Gradle project dependency,
add its runtime dependency to the host application:

```kotlin
implementation("org.bouncycastle:bcprov-jdk18on:1.80")
implementation("com.google.guava:guava:33.4.0-android")
implementation("co.nstant.in:cbor:0.9")
coreLibraryDesugaring("com.android.tools:desugar_jdk_libs:2.1.5")
```

Enable `isCoreLibraryDesugaringEnabled = true` in the host Android module's
`compileOptions` and use Java/Kotlin target 17 when consuming the AAR directly.

### Library API

The public entry point is `RootDetector.scan(...)`. No Activity, Fragment, Compose UI,
initialization call, or retained last-result state is required. Scans execute off the main
thread; progress and completion callbacks are delivered on the main thread.

```kotlin
RootDetector.scan(
    context,
    ScanProgressListener { progress ->
        // Optional progress: 0..100
    },
    ScanCallback { result ->
        if (result.isRooted) {
            // Confirmed privileged execution or matching framework evidence was detected.
        }

        // Full structured result remains available when more detail is needed.
        val status = result.status
        val checks = result.checks
        val summary = result.summary
    }
)
```

Each `CheckResult` exposes a stable `id`, category, severity, status, detail, and evidence.
`CheckStatus` distinguishes `DETECTED`, `NOT_DETECTED`, `ERROR`, `SKIPPED`, and
`UNSUPPORTED`, so a check that could not run is not silently treated as a clean result.
The aggregate `ScanStatus` is one of `CLEAN`, `SUSPICIOUS`, `ROOTED`, or `INCOMPLETE`.
`ROOTED` requires verified root process/daemon privileges or matching framework
runtime and policy evidence. Severity alone never establishes root.

The API is Kotlin-first but Java-friendly: `scan(...)` is exposed as a static method and the
callbacks are SAM interfaces.

Hardware checks are a separate operation on the same public facade. They return `HwScanResult` without changing the root scan verdict:

```kotlin
RootDetector.scanHardware(
    context,
    ScanProgressListener { progress -> /* 0..100 */ },
    HwScanCallback { result ->
        val items = result.items
        val failures = result.failCount
    }
)
```

The root app calls `RootDetector.scan(...)` and `RootDetector.scanHardware(...)` separately. Both
APIs are provided by this AAR; the hardware checks are not folded into the root verdict.

#### Integration notes

- The AAR merges its required manifest entries, including `QUERY_ALL_PACKAGES`, the isolated
  App Zygote service, and `zygotePreloadName`, into the consuming application's manifest.
  Applications distributed through Google Play should review the policy requirements for
  `QUERY_ALL_PACKAGES` before publishing.
- An application that already defines its own `zygotePreloadName` must resolve that
  manifest-level conflict explicitly.
- Custom package builds created with `-ProotDetectorPackage=...` relocate the library package,
  AIDL declarations, manifest components, and JNI bindings together. The consuming application
  must import the API from that custom package.
- Native binaries currently target `arm64-v8a` and `armeabi-v7a`, matching the existing app's
  supported ABIs. On an unsupported ABI, the native layer reports an explicit error rather than
  silently treating the device as clean.
- JVM/Android and native scan tasks return structured statuses. Each executed native detector
  contributes one `CheckResult` (`DETECTED`, `NOT_DETECTED`, `ERROR`, `SKIPPED`, or `UNSUPPORTED`); when a native task
  detects one or more lower-level signals, their stable IDs and descriptions are preserved in
  that check's `evidence` map. A native library/JNI failure is reported as `native_engine=ERROR`.

For a signed release build see the **Release workflow** section below.

---

## Key attestation

The hardware screen uses KeyAttestation's ASN.1, EAT/CBOR and Samsung Knox parsers,
certificate-chain verification, Google/Google RKP/Knox/OEM/AOSP issuer recognition,
and bundled, cached or online revocation data. It displays every certificate's
subject, issuer, serial, signature/key algorithms, dates, fingerprint, validation
status and complete certificate text, plus the attestation challenge, signed root
of trust and full software/hardware authorization lists. Provisioning extensions
are displayed when present in the returned chain.

App-only options include EC or RSA, TEE or supported StrongBox hardware, persistent
app attestation keys and device-property attestation on supported Android 12+
devices. Keys are generated with the same standard parameters as KeyAttestation;
reset only removes kknd's selected aliases. Temporary leaf keys are removed after
the chain has been collected. Root/Shizuku, privileged device identifiers and
remote-provisioning requests are not included.

```kotlin
HardwareSecurity.scan(
    context,
    AttestationOptions(algorithm = AttestationAlgorithm.EC, strongBox = false),
    ScanProgressListener { progress -> },
    HwScanCallback { result ->
        val report = result.attestation
        // The root-detector verdict remains a separate result.
    }
)
```

Certificate files can be imported as PEM, DER, PKCS#7 or PkiPath (up to 4 MiB).
Export writes a PKCS#7 chain without private keys. Imported challenges are shown
as unverified for freshness; a generated chain is checked against its request.
Recognized issuer names do not substitute for pinned public keys, valid signatures
or revocation checks. The UI identifies the actual revocation-data source and its
publication date when available; bundled and cached snapshots are not presented
as a successful online refresh.

Live device scans also read Widevine's reported security level and System ID.
Reported L1 with a positive decimal System ID longer than five significant digits
produces a provisioning **warning**, based on
[community provisioning reports](https://www.reddit.com/r/Magisk/comments/1fm1frk/help_netflix_not_working_even_with_widevine_l1/).
This is a heuristic, not a universal certificate-validity rule or root evidence.
Shorter IDs are informational; they do not prove factory provisioning is valid.
Missing properties remain unavailable. The DRM probe does not open a session,
provision the device or request a license, and is not attached to imported chains.

As in KeyAttestation, on-device inspection is diagnostic. Export a chain and
inspect it on another device when the generating system itself is not trusted.

## Development checks

```bash
./gradlew testDebugUnitTest lintDebug assembleDebug
```

Unit tests cover scan concurrency, cancellation, retries and result aggregation.
Robolectric Compose tests cover the scan actions, progress, error recovery and
unknown hardware results; rendered examples are written to `app/build/screenshots/`.
Root and hardware detection still need validation on physical stock and rooted
devices; JVM tests do not validate kernel, SELinux or hardware attestation behavior.

The UI uses Material 3 with system dynamic colors on Android 12+, light/dark
themes, bottom navigation on phones and a navigation rail at 600dp and above.
Google Sans is bundled for offline use; its source revision and SIL Open Font
License are included in `app/src/main/assets/licenses/`.

## Release Workflow

Releases are built and signed automatically via GitHub Actions when a `v*` tag is pushed:

```bash
git tag v3.1
git push origin v3.1
```

Or trigger manually from the **Actions** tab using the **Release Build** workflow.

### Required GitHub Secrets

| Secret | Value |
|---|---|
| `KEYSTORE_BASE64` | Base64-encoded `.jks` keystore file |
| `STORE_PASSWORD` | Keystore password |
| `KEY_ALIAS` | Key alias inside the keystore |
| `KEY_PASSWORD` | Key password |

Generate a keystore if you don't have one:

```bash
keytool -genkey -v -keystore keystore.jks -alias mykey \
  -keyalg RSA -keysize 2048 -validity 10000
base64 -w0 keystore.jks
```

---

## Project Preview

<p align="center">
  <img src="art/ui/root-scan-phone-light.png" alt="Material 3 root scan on a phone in light mode" width="300">
  <img src="art/ui/key-attestation-phone-light.png" alt="Key attestation view with options and certificate import and export" width="300">
</p>

<p align="center">Phone root scan and key attestation views.</p>

<p align="center">
  <img src="art/ui/root-scan-tablet-dark.png" alt="Material 3 tablet layout in dark mode with centered navigation rail" width="800">
</p>

---

## Use Cases

- Testing rooted Android devices
- Studying root and hook framework detection techniques
- Learning Android native security (SELinux, properties, mount namespaces)
- Developing root detection in production apps

---

## Credits

Project contributions: [Juan Ma](https://github.com/juanma0511),
[OukaroMF](https://github.com/OukaroMF) (artwork),
[salihefee](https://github.com/salihefee) (descriptions),
[WaggBR](https://github.com/WaggBR) (Portuguese translation), and
[originalFactor](https://github.com/originalFactor) (artwork compatibility).
[yasinowo](https://github.com/yasinowo) contributed the reusable AAR API in
[PR #18](https://github.com/juanma0511/kknd_Root_Detector/pull/18).

The interface uses Google's Material Design 3 and Google Sans by The Google Sans
Project Authors. The font source and SIL Open Font License are included in
`app/src/main/assets/licenses/`. Development guidance came from
[hamen/material-3-skill](https://github.com/hamen/material-3-skill); the installed
skill files are kept local.

Hardware attestation vendors the Apache-2.0 parsing and certificate-verification
engine from [VisionR1/KeyAttestation](https://github.com/VisionR1/KeyAttestation),
revision `b7bf95444482ef1750a4595b05a02c4d319c68aa`. Credits: VisionR1, vvb2060,
The Android Open Source Project and KeyAttestation contributors. Original
copyright headers are retained; the source inventory, integration changes and
license are included in `rootdetector/src/main/assets/licenses/`.

Native detection ideas inspired by:

- [Native Detector](https://github.com/reveny/Android-Native-Root-Detector) by reveny and contributors
- [Duck Detector](https://github.com/eltavine/Duck-Detector-Refactoring)

---

## Reporting Issues

- Open an issue: https://github.com/juanma0511/Kknd_Root_Detector/issues
- Telegram: https://t.me/juanma0511

---

## Disclaimer

This project is provided for **educational and research purposes only**.
Do not use it to bypass security protections in applications without authorization.
