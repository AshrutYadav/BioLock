# BioLock Security & Technical Limitations

1. **Windows 11 Home Edition Constraints:** AppLocker enforcement is unavailable on Windows 11 Home, and BioLock uses no kernel drivers or undocumented API hooking.
2. **User-Mode Timing Window:** Early snapshot polling (`~10–25 ms`) suspends newly launched processes before WPF/UI windows render in PoC tests, but cannot prevent a non-GUI CLI tool or script from executing brief operations before detection.
3. **Elevated Target Applications:** Standard user-mode BioLock cannot suspend, hide, or overlay processes running with Administrator elevation (`ERROR_ACCESS_DENIED`). BioLock surfaces this as an explicit warning/audit event.
4. **Single-Instance & Multi-Process Applications:** Browsers and Electron apps that delegate new windows to an already-unlocked background process rely on window-event (`SetWinEventHook`) detection rather than process launch alone.
5. **Suspended Process Crash Hazard:** Suspending a process freezes all of its threads; BioLock includes crash-recovery tracking to resume any BioLock-suspended processes on agent shutdown or restart.
6. **File & Data Protection Out of Scope:** Protecting raw files, browser profiles, or saved credentials inside third-party apps is outside v1 scope.
