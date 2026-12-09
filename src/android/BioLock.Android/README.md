# BioLock Companion (Android)

Kotlin + Jetpack Compose + Material 3 Android companion app for BioLock on Windows 11.

## Implemented Features
- **QR Code Pairing (`QrScannerScreen`):** CameraX + on-device ML Kit QR code scanner (`CAMERA` permission), automatic QR JSON validation (`version`, `sessionId`, `hostId`, `addresses`, `port`, `pairingToken`, `expiresAt`, `certFingerprint`), and manual payload troubleshooting fallback.
- **TLS 1.2 / 1.3 Certificate Pinning (`CompanionTcpClient`):** Connects over `SSLSocket` with strict SHA-256 leaf certificate fingerprint pinning matching the QR code and multi-address LAN fallback.
- **Hardware-Backed ECDSA P-256 Keystore (`BioLockKeystoreManager`):** Generates an `AndroidKeyStore` `secp256r1` key requiring strong biometric authentication (`BiometricPrompt.CryptoObject`) for pairing Proof-of-Possession and unlock challenge signatures.
- **6-Digit SAS Verification & Unlock Requests (`CompanionViewModel`, `BioLockCompanionScreen`):** Computes the deterministic 6-digit SAS code for visual confirmation alongside Windows Desktop, then polls and signs biometric unlock challenges cleanly.

## Build & Install APK (Requires Android Studio / Android SDK)
1. Install **Android Studio** (includes JDK 17, Gradle, and Android SDK Platform 35).
2. Open folder `d:\BioLock\src\android\BioLock.Android` in Android Studio.
3. Let Gradle sync and download AndroidX / CameraX / ML Kit dependencies.
4. Connect your Android 9+ (API 28+) phone with USB Debugging enabled (or select **Build -> Build App Bundle(s) / APK(s) -> Build APK(s)** to sideload `app-debug.apk`).
5. Ensure both your PC and Android phone are on the same Wi-Fi network and Windows Defender Firewall allows TCP port `47831` for `BioLock.Agent.exe`.
