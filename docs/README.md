# BioLock Documentation Index

> **Milestone 8 Status:** The Windows-side QR pairing host, TLS 1.2/1.3 certificate-pinned TCP listener (`BioLock.Agent`), Desktop two-column QR pairing & unlock UI, shared wire schemas (`src/shared/protocol/`), and Android Kotlin/Compose app source with CameraX + ML Kit QR scanner & TLS pinning (`src/android/BioLock.Android/`) are implemented. Compiling/installing the APK requires Android Studio (JDK 17 + Android SDK Platform 35).

## Android Companion & Pairing
- [Android Companion Architecture](android/ANDROID_ARCHITECTURE.md)
- [Android Biometric Unlock](features/android-biometric/README.md)
- [Device Pairing Workflow](features/device-pairing/README.md)

## Architecture & Decisions
- [Process Enforcement](architecture/PROCESS_ENFORCEMENT.md)
- [ADR-001: WPF Desktop UI](architecture/ARCHITECTURE_DECISIONS/ADR-001-WPF-DESKTOP.md)
- [ADR-002: User Session Agent](architecture/ARCHITECTURE_DECISIONS/ADR-002-USER-SESSION-AGENT.md)
- [ADR-003: Authentication](architecture/ARCHITECTURE_DECISIONS/ADR-003-AUTHENTICATION.md)
- [ADR-004: Application Enforcement](architecture/ARCHITECTURE_DECISIONS/ADR-004-APPLICATION-ENFORCEMENT.md)
- [ADR-005: Recovery Design](architecture/ARCHITECTURE_DECISIONS/ADR-005-RECOVERY-DESIGN.md)

## Security
- [Security Review Report](security/SECURITY_REVIEW_REPORT.md)
- [Threat Model](security/THREAT_MODEL.md)
- [Security Limitations](security/SECURITY_LIMITATIONS.md)

## Release
- [Release Checklist](release/RELEASE_CHECKLIST.md)
- [Changelog](../CHANGELOG.md)
