# BioLock Threat Model

## 1. Security Boundary
BioLock is a **per-user, interactive-session application locker** for **Windows 11 Home**.

### What BioLock Protects Against
- Casual physical access to an unlocked Windows desktop session (e.g., stepping away from the PC or sharing a session temporarily) when a protected application is launched or left idle.
- Unauthorized reuse of already-running protected applications after session lock, application exit, or inactivity timeouts.
- Offline extraction of BioLock Password, PIN, Master Recovery Key, or Backup Codes from the local SQLite database or log files (protected via PBKDF2-HMAC-SHA256 + Windows DPAPI `CurrentUser` scope, with zero plaintext credential storage or logging).
- Brute-force guessing of BioLock Password, PIN, or Recovery codes via persistent DB-backed rate limiting and lockouts.
- Cross-user local IPC tampering via Named Pipe ACLs restricted to the current user's SID, bounded IPC frame sizes (`64 KiB` / `65,536` characters), and caller executable verification for privileged `ShutdownAgent` commands.
- Unprivileged sibling-process inspection/tampering of `%LocalAppData%\BioLock` mitigated by explicit NTFS directory ACLs (`WindowsDataDirectorySecurity` granting access only to the current user, `LocalSystem`, and `BuiltinAdministrators`).
- Casual reboot bypass mitigated by user-level Windows sign-in startup registration (`HKCU\...\Run\BioLockAgent`), and agent crash/hang process-freeze risk mitigated by persisted crash-recovery tracking plus `AppDomain.UnhandledException` and `TaskScheduler.UnobservedTaskException` resume guards.
- Lock-screen shoulder-surfing leakage reduced by notification privacy controls (`ShowSecurityNotifications` and `HideSensitiveAppNamesInNotifications`).

### What BioLock Explicitly Does NOT Protect Against
- **Local Administrators or elevated processes:** A user with local Administrator privileges (or an elevated Task Manager / PowerShell) can terminate `BioLock.Agent`, inspect user memory, or launch elevated targets that UIPI prevents BioLock from suspending or hiding.
- **Malware or OS compromise:** Any malicious code running under the same user account or as SYSTEM has full access to user-level handles, DPAPI `CurrentUser` decryption, and target executables.
- **Direct file/profile access:** BioLock does not encrypt application data folders, browser profiles, SQLite files of third-party apps, or prevent opening those files with another unprotected program.
- **Physical reboot / offline disk access:** Protected applications are enforced only while `BioLock.Agent` is running in the user session (with startup registration mitigating casual reboots).

## 2. Trust Boundaries
1. **Desktop UI (`BioLock.Desktop`) ↔ Agent (`BioLock.Agent`):** Local Named Pipe secured by `PipeSecurity` allowing only `WindowsIdentity.GetCurrent().User`, bounded message framing (`MaxIpcLineLength = 65_536`, rejecting oversized lines with `PAYLOAD_TOO_LARGE`), and `ShutdownAgent` caller PID image path verification (`BioLock.Desktop.exe`, rejecting unauthorized callers with `UNAUTHORIZED_IPC_CALLER`).
2. **Storage (`SQLite` + DPAPI):** Located in `%LocalAppData%\BioLock` with explicit NTFS ACLs (`WindowsDataDirectorySecurity`: inheritance disabled, current user + `LocalSystem` + `BuiltinAdministrators` only), storing only salted PBKDF2 verifiers wrapped with `ProtectedData` (`DataProtectionScope.CurrentUser`), never plaintext secrets or plaintext recovery tickets.
3. **OS Authentication (`Windows Hello`):** Delegated to `UserConsentVerifierInterop` via the prompt window `HWND`; BioLock never accesses raw biometric templates.
4. **Crash & Lifecycle Boundary:** Unhandled exceptions in `BioLock.Agent` trigger best-effort synchronous process resume before termination, and `BioLock.Desktop` guards the UI dispatcher thread via `DispatcherUnhandledException`.
