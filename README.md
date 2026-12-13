# BioLock

> **Android Companion APK:** [Download BioLock Android Companion APK (Google Drive)](https://drive.google.com/drive/folders/1Qu7MVDB64tSF9kYGVCIIMQNjRLb0GHj3?usp=drive_link)

BioLock is a local-first Windows 10/11 desktop application locker built with C# and .NET 10 (WPF + WPF-UI), with an Android Companion app for biometric unlock over local Wi-Fi (including optional Windows Lock-Screen / Sign-In unlock on Boot, Sleep, and `Win + L`).

## Prerequisites

- **OS:** Windows 10 or Windows 11 (64-bit)
- **.NET:** [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0) (includes the .NET 10 Desktop Runtime)
- **Android Companion (Optional):** Android device with fingerprint/biometric authentication enabled on the same Wi-Fi network
- **Administrator Privileges (Optional):** Required only if you enable **Windows Unlock from Phone** (to register `BioLockLogonService`, `BioLock.CredentialProvider.dll`, and the firewall rule)
- **C++ Compiler (Optional):** Only needed if you want to recompile `BioLock.CredentialProvider.dll` from source (MinGW-w64 `g++` or Visual Studio Build Tools with Windows SDK)

## How to Run the Application

### Option 1: Build and Run from Source (PowerShell)

```powershell
# 1. Build the Windows solution
dotnet build BioLock.sln -c Release

# 2. Start the Desktop UI (and start the Agent from within the Desktop UI),
#    OR start both the Agent and Desktop UI with separate commands:
Start-Process ".\src\windows\BioLock.Agent\bin\Release\net10.0-windows10.0.22621.0\BioLock.Agent.exe"
Start-Process ".\src\windows\BioLock.Desktop\bin\Release\net10.0-windows10.0.22621.0\BioLock.Desktop.exe"
```

> **Note:** If you only launch `BioLock.Desktop.exe`, you can start the background Agent directly from inside the Desktop UI. Alternatively, running the separate `BioLock.Agent.exe` command above also works fine.

### Option 2: Install the Release Bundle

```powershell
# Publish, verify all tests, stage installer bundle, and create portable ZIP:
.\installer\Build-Release.ps1
```

Staged output is written to `artifacts/release/BioLock-1.0.0-win-x64/`. End users can install without Administrator rights via `Install.cmd` (or `Install-BioLock.ps1`).

### Optional: Enable Windows Lock-Screen Unlock from Phone (Boot / Sleep / `Win + L`)

1. Install the **Android Companion APK** (link at top) and pair your phone via **BioLock Desktop → Authentication → Pair Android Device**.
2. Open **BioLock Desktop → Settings → Windows Unlock from Phone**.
3. Enter your Windows username and Windows account password, then click **Enable & Register (Admin)** and approve the UAC prompt.
4. Lock your PC (`Win + L`), sleep/wake, or reboot, then tap **Unlock Windows PC** in the Android app on the same Wi-Fi network.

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
