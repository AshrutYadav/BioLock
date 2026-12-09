# Process Enforcement Architecture & Milestone 1 PoC Findings

## 1. Purpose
This document records the empirical findings from the Milestone 1 Enforcement Proof of Concept (`tools/development/EnforcementPoc`) on Windows 11 (`Microsoft Windows NT 10.0.26300.0`) and defines the validated v1 enforcement model for `BioLock.Agent` and `BioLock.Enforcement`.

## 2. Empirical PoC Results Summary

| Test | Mechanism / Scenario | Observed Result |
|---|---|---|
| `[1]` `SetWinEventHook` (`EVENT_OBJECT_SHOW` / `FOREGROUND`) | Window-event detection on launch | Detected at `~464–699 ms` (warm) / `~2570 ms` (cold); target `Loaded` already executed before freeze. |
| `[2]` `CreateToolhelp32Snapshot` (25ms / 100ms poll) | Unprivileged process polling | Detected process creation in `~7–17 ms`. |
| `[3]` Minimize-only vs. Hide + Suspend | Self-restoring WPF target | `SW_MINIMIZE` alone failed (`Visible=True, AppSelfRestored=True`). `SW_HIDE` + `NtSuspendProcess` kept `VisibleWhileLocked=False` and restored cleanly on unlock. |
| `[4]` Child Launcher & Multi-Instance | Launcher spawning child + 2 simultaneous instances | All 3 spawned target PIDs caught and enforced. |
| `[5]` Single-Instance Handoff | Secondary instance signals primary & exits | Secondary exited (`exited=True`); `SetWinEventHook(EVENT_OBJECT_SHOW)` caught the new window on the primary PID (`before=1, after=2`). |
| `[6]` Renamed/Copied Executable | Apphost copied to temp path | `pathMatches=False`, `sha256Matches=True` — demonstrates why path-only matching is insufficient. |
| `[7]` Process Exit Detection | `WaitForSingleObject` (`SYNCHRONIZE` handle) | Signaled `WAIT_OBJECT_0` in `~14–17 ms` after termination with zero polling. |
| `[8]` Integrity / UIPI Boundary | `OpenProcess(PROCESS_SUSPEND_RESUME)` on System (PID 4) | Failed with `ERROR_ACCESS_DENIED (5)`, confirming standard user-mode boundary against higher-integrity/system targets. |
| `[9]` Agent Crash While Target Suspended | Agent exits without resuming target | Target remains frozen (`Wait:Suspended`) until explicitly resumed by recovery/watchdog (`NtResumeProcess`). |
| `[10]` Early Snapshot Suspend (20ms poll) | Suspend immediately on snapshot hit | Suspended in `~8–10 ms` with `0` target window events before unlock; resumed cleanly after unlock (`TARGET_LOADED` + `TARGET_FIRST_TICK`). |

## 3. Validated Hybrid Enforcement Model (Windows 11 Home, User Mode)

1. **Fast Launch Detection (`CreateToolhelp32Snapshot`):**
   - When one or more protected applications are active and locked, `BioLock.Agent` runs an adaptive process-snapshot loop (15–25ms) matching executable path and/or SHA-256 identity, suspending newly spawned matching processes *before* their UI renders.
2. **Window & Single-Instance Detection (`SetWinEventHook`):**
   - Out-of-context `SetWinEventHook` (`EVENT_OBJECT_SHOW`, `EVENT_SYSTEM_FOREGROUND`) monitors windows of already-running processes so single-instance apps (e.g., browsers, Electron apps) handing off new windows to an existing process are still caught and locked when policy requires.
3. **Window Hiding + Process Suspension (`ShowWindow(SW_HIDE)` + `NtSuspendProcess`):**
   - Hides existing visible windows and suspends target process threads while the BioLock authentication prompt is shown.
   - On successful authentication, `NtResumeProcess` + `ShowWindow(SW_SHOWNORMAL)` restores access.
4. **Zero-Polling Exit Tracking (`WaitForSingleObject` / `Process.Exited`):**
   - Tracks unlocked PIDs via OS `SYNCHRONIZE` handles for near-instant Trigger B (Application Exit) relocking.
5. **Crash-Safe Recovery:**
   - `BioLock.Agent` persists active suspended PID/start-time pairs locally and installs unhandled-exception/shutdown hooks plus startup reconciliation so an unexpected agent crash does not leave user applications permanently frozen.

## 4. Documented Limitations (Non-Bypassable in Standard User Mode)

- **No pre-execution kernel interception:** Standard user-mode code on Windows 11 Home cannot block `CreateProcess` before the OS creates the process. A sub-25ms execution window exists between OS process start and snapshot suspension.
- **No enforcement on elevated (`Run as Administrator`) processes:** UIPI/MIC blocks `OpenProcess(PROCESS_SUSPEND_RESUME)` and `ShowWindow` with `ERROR_ACCESS_DENIED`. BioLock detects elevation mismatches and reports them explicitly instead of silently failing.
- **Multi-process / background service apps:** Apps with shared background workers (e.g., WebView2, browser GPU/network processes) or apps unlocked in another window require careful process-tree vs. window-level handling.
- **Data/file access outside the protected app:** BioLock protects application UI/execution at the session level, not underlying files, browser profiles, or command-line tools.
