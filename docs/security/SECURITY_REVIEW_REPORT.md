# BioLock Milestone 7 Security Review Report

## 1. Executive Summary
This report documents the security review, hardening controls, and end-to-end verification completed for **BioLock Windows v1** (`.NET 10 LTS`, WPF + WPF-UI, local user-session enforcement agent, SQLite/EF Core + DPAPI). All 18 solution projects build with 0 warnings and 0 errors (`TreatWarningsAsErrors=true`, `AnalysisLevel=latest-recommended`), and all **60 tests across 10 test projects** pass without skipped or relaxed assertions.

## 2. Threat Boundary & Security Controls Verified

| Control Area | Implementation | Verified Behavior |
| --- | --- | --- |
| **Named Pipe & IPC Framing** | `WindowsPipeSecurityFactory`, `IpcCommandDispatcher` | Pipe ACL restricts access exclusively to the current user's SID. `ReadBoundedLineAsync` enforces `MaxIpcLineLength = 65_536` (`PAYLOAD_TOO_LARGE`) without blocking `StreamReader.Peek()` calls, malformed JSON fails closed, and `ShutdownAgent` verifies caller image identity (`BioLock.Desktop.exe`, returning `UNAUTHORIZED_IPC_CALLER` otherwise). |
| **Data Directory & Storage Protection** | `WindowsDataDirectorySecurity`, `ProtectedApplicationRepository`, `CredentialRepository`, `SqlitePragmaConnectionInterceptor` | `%LocalAppData%\BioLock` disables inheritance and grants NTFS access strictly to the current user, `LocalSystem`, and `BuiltinAdministrators`. SQLite operates in WAL mode with foreign keys and `busy_timeout`. Read queries in `CredentialRepository` and `ProtectedApplicationRepository` use `.AsNoTracking()` (with entity graph detachment after writes) so cross-process agent updates are immediately visible to `BioLock.Desktop`. |
| **Cryptographic Secret Storage & Auth** | `Pbkdf2PasswordHasher`, `DpapiSecretProtector`, `LocalAuthenticationService`, `CredentialPolicyValidator` | Weak PBKDF2 iteration counts, trivial PINs, and empty/short passwords are rejected. Salted PBKDF2 verifiers and 256-bit Master Recovery Keys / single-use Backup Codes are sealed with `ProtectedData` (`DataProtectionScope.CurrentUser`) and optional entropy; no plaintext credentials are stored or emitted in structured logs. |
| **Brute-Force Rate Limiting** | `PersistentRateLimiter` | Tracks failed password, PIN, and recovery attempts in SQLite with exponential backoff (`30s` up to `15m`), persisting lockout state across DI scopes and database reopens. |
| **Recovery Separation & Replay Prevention** | `RecoveryService`, `RecoveryTicketStore` | Recovery authorization validates Master Recovery Keys, Backup Codes (consumed atomically and strictly single-use), or Windows Hello (`UserConsentVerifier` / `IUserConsentVerifierInterop`), issuing an in-memory 5-minute ticket. Password reset replaces the verifier, clears any active PIN, relocks unlocked protected applications, and notifies the agent. |
| **Crash Recovery & Process Safety** | `CrashRecoveryStore`, `Program.cs` (`BioLock.Agent`), `App.xaml.cs` (`BioLock.Desktop`) | `BioLock.Agent` registers `AppDomain.UnhandledException` and `TaskScheduler.UnobservedTaskException` handlers alongside persisted `CrashRecoveryStore` tracking so BioLock-suspended processes can be resumed safely. `BioLock.Desktop` guards UI thread faults via `DispatcherUnhandledException`. |
| **Notification & Startup Hardening** | `ProtectionCoordinator.NotifyLockEventPrivacyAwareAsync`, `WindowsStartupRegistrationService` | Security notifications respect `UserSettings.ShowSecurityNotifications` and mask executable names when `HideSensitiveAppNamesInNotifications` is enabled. Sign-in persistence (`HKCU\...\Run\BioLockAgent`) is toggleable in Setup Wizard and Settings. |

## 3. Residual Risks & Out-of-Scope Threats
Consistent with [THREAT_MODEL.md](THREAT_MODEL.md) and [SECURITY_LIMITATIONS.md](SECURITY_LIMITATIONS.md):
- **Standard-User Threat Boundary:** Local Administrators, elevated Task Manager/PowerShell sessions, and malware running under the same Windows user account operate within or above BioLock's privilege boundary.
- **UIPI / Elevated Targets:** Standard-user BioLock cannot suspend or overlay Administrator-elevated target applications and records `ElevationUnsupported` rather than failing silently.
- **User-Mode Launch Window:** Early snapshot polling suspends newly launched GUI processes before window rendering in observed tests (~10–25 ms window), but cannot block instantaneous non-GUI CLI execution before detection.
- **Direct File Access & Offline Disk Access:** Third-party data files and browser profiles are not encrypted by BioLock v1.

## 4. Verification Summary (Latest Solution Run)
Command: `dotnet build "d:\BioLock\BioLock.sln" --no-restore --disable-build-servers -m:1` followed by `dotnet test "d:\BioLock\BioLock.sln" --no-build --disable-build-servers -m:1 --verbosity normal` (Build: 0 warnings, 0 errors; Exit code: 0).

| Test Project | Passed | Failed | Skipped |
| --- | ---: | ---: | ---: |
| `BioLock.Agent.Tests` | 5 | 0 | 0 |
| `BioLock.Core.Tests` | 7 | 0 | 0 |
| `BioLock.Enforcement.Tests` | 2 | 0 | 0 |
| `BioLock.Integration.Tests` | 2 | 0 | 0 |
| `BioLock.Security.Tests` | 25 | 0 | 0 |
| `BioLock.Storage.Tests` | 2 | 0 | 0 |
| `BioLock.Windows.Tests` | 7 | 0 | 0 |
| `BioLock.Recovery.Tests` | 4 | 0 | 0 |
| `BioLock.Security.Integration.Tests` | 4 | 0 | 0 |
| `BioLock.EndToEnd.Tests` | 2 | 0 | 0 |
| **Total** | **60** | **0** | **0** |
