# ADR-003: Multi-Method Local Authentication

- **Status:** Accepted
- **Date:** 2026-12-06

## Context
BioLock v1 must work completely offline on Windows 11 Home with independent BioLock Password, independent BioLock PIN, and Windows Hello, while remaining extensible for future Android biometric challenge-response authentication.

## Decision
- **BioLock Password:** PBKDF2-HMAC-SHA256 with a 128-bit+ cryptographically random per-credential salt, high iteration count, and constant-time comparison (`CryptographicOperations.FixedTimeEquals`), sealed under Windows DPAPI (`DataProtectionScope.CurrentUser`).
- **BioLock PIN:** PBKDF2-HMAC-SHA256 + DPAPI (`DataProtectionScope.CurrentUser`) to prevent offline brute-force of short PINs from a copied SQLite database, paired with persistent DB-backed rate limiting.
- **Windows Hello:** `UserConsentVerifierInterop.RequestVerificationForWindowAsync` using the prompt window's `HWND`.
- **Android Biometric (Deferred):** Abstracted behind `IAuthenticationProvider` for Milestone 8; no Android dependencies or dead UI in v1.

## Consequences
- Zero plaintext credentials stored in SQLite or logs.
- Windows Hello availability depends on OS configuration; Password/PIN always remain available as offline fallbacks.
