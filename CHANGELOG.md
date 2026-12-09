# Changelog

## [1.0.0] - 2026-12-06 (Windows v1 Release)

### Highlights
- **Windows 11 Home Application Locking:** User-mode background enforcement agent (`BioLock.Agent`) combining fast `CreateToolhelp32Snapshot` launch suspension, `SetWinEventHook` window detection, window hiding (`SW_HIDE`), and process suspension (`NtSuspendProcess`) with `CrashRecoveryStore` resume safety.
- **WPF & WPF-UI Desktop Manager (`BioLock.Desktop`):** First-run setup wizard, dashboard with live agent status & one-click agent launch, protected application registry & health check/relocation, security audit event viewer, and settings.
- **Local-First Authentication & Recovery:**
  - Salted PBKDF2-HMAC-SHA256 + Windows DPAPI `CurrentUser` credential wrapping.
  - Password, numeric PIN, and Windows Hello (`UserConsentVerifierInterop`) unlock support.
  - Persistent SQLite-backed exponential rate limiting (`30s` to `15m`).
  - Separated recovery workflow with 256-bit Master Recovery Key and 10 single-use Backup Codes, 5-minute in-memory recovery tickets, automatic PIN clearing, and full application relock.
- **Flexible Relock Policies:** Session lock (`WTSRegisterSessionNotification`), process exit watching (`WaitForSingleObject`), and three independent inactivity timers (in-app idle, background idle, system-wide idle).
- **Security Hardening:** Restricted `%LocalAppData%\BioLock` NTFS ACLs, current-user SID Named Pipe ACLs, bounded 64 KiB IPC framing, caller process verification for `ShutdownAgent`, crash-guard resume handlers, privacy-aware notifications, and zero-secret structured logging.
- **Release & Per-User Installer:** Framework-dependent / self-contained `win-x64` release bundler (`installer/Build-Release.ps1`), per-user Windows installer/uninstaller (`installer/Install-BioLock.ps1`, `installer/Uninstall-BioLock.ps1`, `installer/Install.cmd`), and Inno Setup definition (`installer/BioLock.iss`).

### Milestone 8 (Android Companion Support)
- **Shared Companion Wire Protocol (`src/shared/protocol/`, `BioLock.Protocol.Companion`):** Bounded UTF-8 JSON framing over local TCP (`47831`), canonical pairing proof-of-possession strings, 6-digit SAS confirmation code derivation, and replay-resistant challenge-response payloads.
- **Windows Pairing & Verification (`BioLock.Storage`, `BioLock.Security`, `BioLock.Agent`):** `PairedDeviceRepository`, `CompanionDeviceService`, `CompanionBroker`, `CompanionProtocolProcessor`, `CompanionTcpServer`, and Agent IPC commands for live pairing, challenge polling, and ECDSA P-256 (`SubjectPublicKeyInfo` + ASN.1 DER) verification gated by `IRateLimiter`.
- **Desktop Companion UI (`BioLock.Desktop`):** Pair/approve/revoke/remove device management in Authentication, clipboard-ready pairing payload & 6-digit SAS confirmation display, and "Unlock with Paired Phone" flow in `UnlockPromptWindow`.
- **Android Companion App (`src/android/BioLock.Android/`):** Kotlin + Jetpack Compose + Material 3 app with `AndroidKeyStore` hardware-backed ECDSA P-256 signing gated by `BiometricPrompt.CryptoObject`, local TCP polling/signing, and pairing workflow (ready for Gradle/Android Studio build).
