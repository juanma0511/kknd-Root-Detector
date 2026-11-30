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
| Hardware security | Keystore attestation, TEE status, boot state |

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
- NDK 28.0.12433566
- JDK 17 (use `JAVA_HOME` if your system defaults to a newer JDK)
- CMake 3.22.1

### Steps

```bash
git clone https://github.com/juanma0511/Kknd_Root_Detector.git
cd Kknd_Root_Detector
./gradlew assembleDebug
```

The debug APK will be at:

    app/build/outputs/apk/debug/*.apk

For a signed release build see the **Release workflow** section below.

---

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

<img src="art/rootdetection.jpg" width="350">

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

Hardware security integrates selected Apache-2.0 components adapted from
[VisionR1/KeyAttestation](https://github.com/VisionR1/KeyAttestation) (AOSP and
vvb2060 contributors) and [Duck Detector](https://github.com/eltavine/Duck-Detector-Refactoring)
(Eltavine and Duck Apps contributors). These provide signed ASN.1 attestation
parsing, boot digest consistency checks and Google root public-key pins. Exact
upstream revisions, retained copyrights and licenses ship in
`app/src/main/assets/licenses/`. Unsupported attestation formats and unrecognized
roots remain unavailable. Revocation is not checked online.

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
