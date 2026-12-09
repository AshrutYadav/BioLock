# BioLock SQLite Database Schema

## 1. Storage Location & Connection Settings
- **Default database path:** `%LocalAppData%\BioLock\biolock.db`
- **Engine:** SQLite via Entity Framework Core 10 (`Microsoft.EntityFrameworkCore.Sqlite`)
- **Connection pragmas (applied on every open via `SqlitePragmaConnectionInterceptor`):**
  - `PRAGMA foreign_keys = ON;`
  - `PRAGMA journal_mode = WAL;`
  - `PRAGMA busy_timeout = 5000;`

## 2. Tables

| Table | Entity (`BioLock.Core.Entities`) | Purpose |
|---|---|---|
| `ProtectedApplications` | `ProtectedApplication` | Registered protected executables, SHA-256 identity, enablement, lock status. |
| `ApplicationRelockSettings` | `ApplicationRelockSettings` | 1:1 per-application relock triggers (session lock, exit, 3 independent inactivity timers). |
| `AuthenticationSettings` | `AuthenticationSettings` | Enabled authentication methods and persistent lockout/attempt counter. |
| `CredentialVerifiers` | `CredentialVerifier` | DPAPI-protected PBKDF2 verifiers + random salts for Password and PIN. |
| `RecoveryKeyVerifiers` | `RecoveryKeyVerifier` | DPAPI-protected PBKDF2 verifier for the 256-bit Master Recovery Key. |
| `BackupCodeVerifiers` | `BackupCodeVerifier` | Individual DPAPI-protected verifiers for 10 single-use backup codes. |
| `PairedDevices` | `PairedDevice` | Trusted/revoked Android companion ECDSA P-256 (`SubjectPublicKeyInfo`) records (Milestone 8). |
| `SecurityEvents` | `SecurityEvent` | Local audit log of authentication, enforcement, and recovery events (zero secrets). |
| `UserSettings` | `UserSettings` | General preferences, notification privacy, and default relock durations. |
| `__EFMigrationsHistory` | EF Core internal | Tracks applied schema migrations. |
