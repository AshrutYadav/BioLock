# ADR-004: Hybrid User-Mode Application Enforcement Strategy

- **Status:** Accepted (Validated by Milestone 1 PoC)
- **Date:** 2026-12-06

## Context
BioLock targets Windows 11 Home without kernel drivers or undocumented hooking. Pre-launch `CreateProcess` interception is not available to standard user-mode processes, and AppLocker enforcement is not supported on Windows 11 Home.

## Decision
Use a **hybrid user-session enforcement model** validated in `tools/development/EnforcementPoc` (see [PROCESS_ENFORCEMENT.md](../PROCESS_ENFORCEMENT.md)):
1. **Adaptive `CreateToolhelp32Snapshot` polling (15–25 ms)** when protected apps are locked, suspending matching processes (`NtSuspendProcess`) within ~10 ms before window rendering.
2. **`SetWinEventHook` (`EVENT_OBJECT_SHOW`, `EVENT_SYSTEM_FOREGROUND`)** to catch already-running single-instance apps opening new windows and self-restoring windows.
3. **`ShowWindow(SW_HIDE)` + `NtSuspendProcess`** while locked, with `WaitForSingleObject` (`SYNCHRONIZE`) for zero-polling exit tracking and persisted suspended-PID recovery in case of agent crash.
4. **Explicit elevation/UIPI boundary checks** (`ERROR_ACCESS_DENIED` surfaced to user and audit log).

## Consequences
- Empirically prevents UI rendering before unlock for standard user-mode targets (~10 ms detection) and defeats self-restoring windows.
- Explicitly does not enforce against elevated (`Run as Administrator`) processes or local administrators.
