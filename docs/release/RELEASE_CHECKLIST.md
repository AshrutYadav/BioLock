# BioLock Windows v1 Release Checklist

## 1. Pre-Release Build & Verification
- [x] Version updated to `1.0.0` in [Directory.Build.props](../../Directory.Build.props).
- [x] `BioLock.Agent` configured with `OutputType=WinExe` and per-user `Mutex` single-instance guard.
- [x] Clean build under `Release` configuration with `TreatWarningsAsErrors=true` and `0` warnings/errors.
- [x] All unit, security integration, recovery, and end-to-end tests pass in `Release` configuration (`0` failed, `0` skipped).
- [x] Security review report updated in [SECURITY_REVIEW_REPORT.md](../security/SECURITY_REVIEW_REPORT.md).

## 2. Packaging & Integrity Artifacts
Run from PowerShell at the repository root:
```powershell
# Offline / framework-dependent release bundle (.NET 10 Windows Desktop Runtime on target PC):
.\installer\Build-Release.ps1 -NoRestore -DisableBuildServers

# Full self-contained win-x64 release bundle (requires internet / cached runtime packs):
.\installer\Build-Release.ps1 -SelfContained
```
Artifacts produced under `artifacts\release\`:
- `BioLock-1.0.0-win-x64\app\` (`BioLock.Desktop.exe`, `BioLock.Agent.exe`, configuration files, and dependencies)
- `BioLock-1.0.0-win-x64\Install.cmd`, `Install-BioLock.ps1`, `Uninstall-BioLock.ps1`, `SHA256SUMS.txt`
- `BioLock-1.0.0-win-x64-portable.zip`
- `BioLock-Setup-1.0.0-win-x64.exe` (generated automatically if Inno Setup `iscc.exe` is installed on `PATH`)

## 3. Clean-Machine Installation & Smoke Verification
1. Extract `BioLock-1.0.0-win-x64-portable.zip` (or run `BioLock-Setup-1.0.0-win-x64.exe`).
2. Verify SHA-256 hashes against `SHA256SUMS.txt`.
3. Run `Install.cmd` (or `Install-BioLock.ps1 -LaunchAfterInstall`) as a **standard non-admin Windows 11 Home user**.
4. Verify installation path `%LocalAppData%\Programs\BioLock`, Start Menu shortcut `BioLock`, Apps & Features entry, and `HKCU\...\Run\BioLockAgent`.
5. Complete the first-run Setup Wizard, add a sample `.exe`, lock/unlock with Password/PIN/Windows Hello, and generate + confirm the Master Recovery Key & Backup Codes.
6. Run `Uninstall-BioLock.ps1` (and test `-PurgeData` optionally) and verify shortcuts, startup key, and install folder are removed cleanly.

## 4. Distribution & Code Signing Notes
- Code signing certificates are not bundled in the repository. Before public distribution outside trusted local machines, sign `BioLock.Desktop.exe`, `BioLock.Agent.exe`, and any generated setup executable using an Authenticode certificate (`signtool.exe`) to prevent Windows SmartScreen warnings.
