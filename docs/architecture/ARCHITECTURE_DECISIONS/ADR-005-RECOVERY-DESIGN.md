# ADR-005: Recovery System Design

- **Status:** Accepted
- **Date:** 2026-12-06

## Context
Users who forget their BioLock Password or PIN must be able to regain access offline without backdoors, security questions, or a universal master password.

## Decision
- Generate a 256-bit cryptographically random **Master Recovery Key** during initial setup; store only a PBKDF2 + DPAPI verifier.
- Generate **10 single-use Backup Codes**; store individual verifiers and mark each consumed atomically inside a SQLite transaction upon use.
- Support Windows Hello (when configured) as an additional recovery authorization factor.
- Separate recovery authorization from credential replacement, enforce rate limiting, relock all protected applications, and log security events.

## Consequences
- Recovery remains impossible without at least one valid user-held recovery factor (or OS-verified Windows Hello where enabled).
