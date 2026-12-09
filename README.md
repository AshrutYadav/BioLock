# BioLock

> **Android Companion APK:** [Download BioLock Android Companion APK (Google Drive)](https://drive.google.com/drive/folders/1Qu7MVDB64tSF9kYGVCIIMQNjRLb0GHj3?usp=drive_link)

BioLock is a local-first Windows 11 desktop application locker built with C# and .NET 10 (WPF + WPF-UI), with an architecture designed to support optional Android fingerprint authentication in a future milestone.

## Current Development Status

- **Milestone 0:** Documentation & Architecture Review — Completed
- **Milestone 1:** Enforcement Feasibility Proof of Concept — Completed
- **Milestone 2:** Project Foundation — Completed
- **Milestone 3:** Core Application & UI — Completed
- **Milestone 4:** Authentication — Completed
- **Milestone 5:** Relocking & Enforcement — Completed
- **Milestone 6:** Recovery — Completed
- **Milestone 7:** Security Hardening — Completed
- **Milestone 8:** Android Companion App — Windows Companion Host, Protocol & Android Kotlin/Compose Source Completed (compile/install APK via Android Studio / JDK 17 + Android SDK)
- **Milestone 9:** Installer and Release — Completed (Windows v1.0.0)

## Release & Packaging

Build and package the Windows v1.0.0 release artifacts:

```powershell
# Publish, verify all tests, stage installer bundle, and create portable ZIP:
.\installer\Build-Release.ps1
```

Staged output is written to `artifacts/release/BioLock-1.0.0-win-x64/`. End users can install without Administrator rights via `Install.cmd` (or `Install-BioLock.ps1`).

## Key Documentation

- [Documentation Index](docs/README.md)
- [Changelog](CHANGELOG.md)
- [Release Checklist](docs/release/RELEASE_CHECKLIST.md)
- [Security Review Report](docs/security/SECURITY_REVIEW_REPORT.md)
- [System Threat Model](docs/security/THREAT_MODEL.md)
- [Process Enforcement & Limitations](docs/architecture/PROCESS_ENFORCEMENT.md)
- [Architecture Decision Records](docs/architecture/ARCHITECTURE_DECISIONS/)
