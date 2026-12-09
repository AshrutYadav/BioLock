using System.Diagnostics;
using System.Runtime.InteropServices;

namespace PocRunner;

internal static class Program
{
    private static double ToMs(long startTicks, long endTicks) =>
        (endTicks - startTicks) * 1000.0 / Stopwatch.Frequency;

    public static int Main(string[] args)
    {
        var targetExe = args.Length > 0
            ? Path.GetFullPath(args[0])
            : Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "PocTargetApp", "bin", "Debug", "net10.0-windows", "PocTargetApp.exe"));

        if (!File.Exists(targetExe))
        {
            Console.Error.WriteLine($"Target executable not found: {targetExe}");
            return 1;
        }

        Console.WriteLine("=== BioLock Milestone 1 Enforcement PoC ===");
        Console.WriteLine($"Target: {targetExe}");
        Console.WriteLine($"Target SHA-256: {Win32Interop.ComputeSha256(targetExe)}");
        Console.WriteLine();

        TestWinEventHookLatency(targetExe);
        TestSnapshotPollingLatency(targetExe, 25);
        TestSnapshotPollingLatency(targetExe, 100);
        TestSelfReopenStrategyComparison(targetExe);
        TestChildLauncherAndMultipleInstances(targetExe);
        TestSingleInstanceHandoff(targetExe);
        TestExecutableCopyDetection(targetExe);
        TestExitDetectionLatency(targetExe);
        TestHigherIntegrityBoundary();
        TestCrashWhileSuspended(targetExe);
        TestEarlySnapshotSuspendBeforeWindow(targetExe);

        Console.WriteLine("=== PoC Complete ===");
        return 0;
    }

    private static string NewTempLog() => Path.Combine(Path.GetTempPath(), $"biolock_poc_{Guid.NewGuid():N}.log");

    private static void SafeKill(Process? p)
    {
        if (p is null) return;
        try
        {
            if (!p.HasExited)
            {
                Win32Interop.TryResume((uint)p.Id, out _, out _);
                p.Kill(entireProcessTree: true);
                p.WaitForExit(3000);
            }
        }
        catch { }
    }

    private static void TestWinEventHookLatency(string targetExe)
    {
        Console.WriteLine("[1] SetWinEventHook (EVENT_OBJECT_CREATE/SHOW, EVENT_SYSTEM_FOREGROUND) Latency");
        var logPath = NewTempLog();
        var detectedTcs = new TaskCompletionSource<(uint EventType, IntPtr Hwnd, uint Pid, long Ts)>(TaskCreationOptions.RunContinuationsAsynchronously);
        uint hookThreadId = 0;
        var ready = new ManualResetEventSlim(false);
        uint targetPid = 0;

        Win32Interop.WinEventDelegate? callback = null;
        var thread = new Thread(() =>
        {
            hookThreadId = Win32Interop.GetCurrentThreadId();
            callback = (_, eventType, hwnd, idObject, _, _, _) =>
            {
                if (idObject != Win32Interop.OBJID_WINDOW || hwnd == IntPtr.Zero) return;
                Win32Interop.GetWindowThreadProcessId(hwnd, out uint pid);
                if (pid != 0 && Volatile.Read(ref targetPid) == pid)
                {
                    if (eventType is Win32Interop.EVENT_OBJECT_SHOW or Win32Interop.EVENT_SYSTEM_FOREGROUND)
                    {
                        detectedTcs.TrySetResult((eventType, hwnd, pid, Stopwatch.GetTimestamp()));
                    }
                }
            };

            var h1 = Win32Interop.SetWinEventHook(
                Win32Interop.EVENT_SYSTEM_FOREGROUND,
                Win32Interop.EVENT_SYSTEM_FOREGROUND,
                IntPtr.Zero, callback, 0, 0,
                Win32Interop.WINEVENT_OUTOFCONTEXT | Win32Interop.WINEVENT_SKIPOWNPROCESS);
            var h2 = Win32Interop.SetWinEventHook(
                Win32Interop.EVENT_OBJECT_CREATE,
                Win32Interop.EVENT_OBJECT_SHOW,
                IntPtr.Zero, callback, 0, 0,
                Win32Interop.WINEVENT_OUTOFCONTEXT | Win32Interop.WINEVENT_SKIPOWNPROCESS);

            ready.Set();
            while (Win32Interop.GetMessage(out var msg, IntPtr.Zero, 0, 0) > 0)
            {
                Win32Interop.TranslateMessage(ref msg);
                Win32Interop.DispatchMessage(ref msg);
            }
            if (h1 != IntPtr.Zero) Win32Interop.UnhookWinEvent(h1);
            if (h2 != IntPtr.Zero) Win32Interop.UnhookWinEvent(h2);
            GC.KeepAlive(callback);
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        ready.Wait();

        Process? proc = null;
        try
        {
            long launchTs = Stopwatch.GetTimestamp();
            proc = Process.Start(new ProcessStartInfo(targetExe, $"normal \"{logPath}\"") { UseShellExecute = false })!;
            Volatile.Write(ref targetPid, (uint)proc.Id);

            if (detectedTcs.Task.Wait(5000))
            {
                var hit = detectedTcs.Task.Result;
                Win32Interop.ShowWindow(hit.Hwnd, Win32Interop.SW_HIDE);
                Win32Interop.TrySuspend(hit.Pid, out int ntStatus, out int win32Err);
                long enforcedTs = Stopwatch.GetTimestamp();

                Console.WriteLine($"  Launch -> Window Hook (0x{hit.EventType:X}): {ToMs(launchTs, hit.Ts):F2} ms");
                Console.WriteLine($"  Launch -> Hide+Suspend Enforced: {ToMs(launchTs, enforcedTs):F2} ms (NtStatus=0x{ntStatus:X}, Win32Err={win32Err})");
                Thread.Sleep(250);
                var lines = File.Exists(logPath) ? File.ReadAllLines(logPath) : [];
                Console.WriteLine($"  Target log lines captured before freeze ({lines.Length}): {string.Join(" | ", lines)}");
            }
            else
            {
                Console.WriteLine("  TIMEOUT waiting for SetWinEventHook");
            }
        }
        finally
        {
            SafeKill(proc);
            Win32Interop.PostThreadMessage(hookThreadId, Win32Interop.WM_QUIT, IntPtr.Zero, IntPtr.Zero);
            thread.Join(2000);
            try { File.Delete(logPath); } catch { }
        }
        Console.WriteLine();
    }

    private static void TestSnapshotPollingLatency(string targetExe, int intervalMs)
    {
        Console.WriteLine($"[2] CreateToolhelp32Snapshot Polling ({intervalMs} ms interval)");
        var logPath = NewTempLog();
        Process? proc = null;
        try
        {
            long launchTs = Stopwatch.GetTimestamp();
            proc = Process.Start(new ProcessStartInfo(targetExe, $"normal \"{logPath}\"") { UseShellExecute = false })!;
            uint targetPid = (uint)proc.Id;
            long detectedTs = 0;

            var sw = Stopwatch.StartNew();
            while (sw.ElapsedMilliseconds < 5000)
            {
                var procs = Win32Interop.SnapshotProcesses();
                if (procs.Any(p => p.Pid == targetPid))
                {
                    detectedTs = Stopwatch.GetTimestamp();
                    break;
                }
                Thread.Sleep(intervalMs);
            }

            Console.WriteLine($"  Launch -> Snapshot Hit: {ToMs(launchTs, detectedTs):F2} ms");
            Thread.Sleep(350);
            var lines = File.Exists(logPath) ? File.ReadAllLines(logPath) : [];
            Console.WriteLine($"  Target activity without enforcement: {lines.Length} events ({string.Join(" | ", lines)})");
        }
        finally
        {
            SafeKill(proc);
            try { File.Delete(logPath); } catch { }
        }
        Console.WriteLine();
    }

    private static void TestSelfReopenStrategyComparison(string targetExe)
    {
        Console.WriteLine("[3] Strategy Comparison on Self-Restoring App (SW_MINIMIZE vs SW_HIDE+NtSuspendProcess)");
        RunSelfReopenCase(targetExe, suspend: false);
        RunSelfReopenCase(targetExe, suspend: true);
        Console.WriteLine();
    }

    private static void RunSelfReopenCase(string targetExe, bool suspend)
    {
        var logPath = NewTempLog();
        Process? proc = null;
        IntPtr foundHwnd = IntPtr.Zero;
        uint targetPid = 0;
        var ready = new ManualResetEventSlim(false);
        var windowReady = new ManualResetEventSlim(false);
        uint hookThreadId = 0;

        Win32Interop.WinEventDelegate? cb = null;
        var thread = new Thread(() =>
        {
            hookThreadId = Win32Interop.GetCurrentThreadId();
            cb = (_, eventType, hwnd, idObj, _, _, _) =>
            {
                if (idObj != Win32Interop.OBJID_WINDOW || hwnd == IntPtr.Zero) return;
                Win32Interop.GetWindowThreadProcessId(hwnd, out uint pid);
                if (pid != 0 && pid == Volatile.Read(ref targetPid) && eventType == Win32Interop.EVENT_OBJECT_SHOW)
                {
                    foundHwnd = hwnd;
                    windowReady.Set();
                }
            };
            var h = Win32Interop.SetWinEventHook(Win32Interop.EVENT_OBJECT_SHOW, Win32Interop.EVENT_OBJECT_SHOW, IntPtr.Zero, cb, 0, 0, Win32Interop.WINEVENT_OUTOFCONTEXT);
            ready.Set();
            while (Win32Interop.GetMessage(out var m, IntPtr.Zero, 0, 0) > 0)
            {
                Win32Interop.TranslateMessage(ref m);
                Win32Interop.DispatchMessage(ref m);
            }
            if (h != IntPtr.Zero) Win32Interop.UnhookWinEvent(h);
            GC.KeepAlive(cb);
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        ready.Wait();

        try
        {
            proc = Process.Start(new ProcessStartInfo(targetExe, $"self-reopen \"{logPath}\"") { UseShellExecute = false })!;
            Volatile.Write(ref targetPid, (uint)proc.Id);
            windowReady.Wait(5000);
            Thread.Sleep(200);

            if (!suspend)
            {
                Win32Interop.ShowWindow(foundHwnd, Win32Interop.SW_MINIMIZE);
                Thread.Sleep(250);
                bool stillVisible = Win32Interop.IsWindowVisible(foundHwnd);
                var lines = File.Exists(logPath) ? File.ReadAllLines(logPath) : [];
                bool selfRestored = lines.Any(l => l.Contains("TARGET_RESTORED_SELF"));
                Console.WriteLine($"  Minimize-only -> Visible={stillVisible}, AppSelfRestored={selfRestored}");
            }
            else
            {
                Win32Interop.ShowWindow(foundHwnd, Win32Interop.SW_HIDE);
                Win32Interop.TrySuspend(targetPid, out int nt, out _);
                Thread.Sleep(250);
                bool visibleWhileSuspended = Win32Interop.IsWindowVisible(foundHwnd);
                Win32Interop.TryResume(targetPid, out _, out _);
                Win32Interop.ShowWindow(foundHwnd, Win32Interop.SW_SHOWNORMAL);
                Thread.Sleep(150);
                bool visibleAfterResume = Win32Interop.IsWindowVisible(foundHwnd);
                Console.WriteLine($"  Hide+Suspend (NtStatus=0x{nt:X}) -> VisibleWhileLocked={visibleWhileSuspended}, VisibleAfterUnlock={visibleAfterResume}");
            }
        }
        finally
        {
            SafeKill(proc);
            Win32Interop.PostThreadMessage(hookThreadId, Win32Interop.WM_QUIT, IntPtr.Zero, IntPtr.Zero);
            thread.Join(2000);
            try { File.Delete(logPath); } catch { }
        }
    }

    private static void TestChildLauncherAndMultipleInstances(string targetExe)
    {
        Console.WriteLine("[4] Child Launcher & Multiple Instances");
        var logPath = NewTempLog();
        Process? launcher = null;
        Process? p1 = null;
        Process? p2 = null;
        var seenPids = new HashSet<uint>();
        var lockObj = new object();
        uint hookThreadId = 0;
        var ready = new ManualResetEventSlim(false);
        string exeName = Path.GetFileName(targetExe);

        Win32Interop.WinEventDelegate? cb = null;
        var thread = new Thread(() =>
        {
            hookThreadId = Win32Interop.GetCurrentThreadId();
            cb = (_, eventType, hwnd, idObj, _, _, _) =>
            {
                if (idObj != Win32Interop.OBJID_WINDOW || hwnd == IntPtr.Zero) return;
                if (eventType != Win32Interop.EVENT_OBJECT_SHOW) return;
                Win32Interop.GetWindowThreadProcessId(hwnd, out uint pid);
                var img = Win32Interop.TryGetProcessImagePath(pid);
                if (img is not null && string.Equals(Path.GetFileName(img), exeName, StringComparison.OrdinalIgnoreCase))
                {
                    lock (lockObj) { seenPids.Add(pid); }
                    Win32Interop.ShowWindow(hwnd, Win32Interop.SW_HIDE);
                    Win32Interop.TrySuspend(pid, out _, out _);
                }
            };
            var h = Win32Interop.SetWinEventHook(Win32Interop.EVENT_OBJECT_SHOW, Win32Interop.EVENT_OBJECT_SHOW, IntPtr.Zero, cb, 0, 0, Win32Interop.WINEVENT_OUTOFCONTEXT);
            ready.Set();
            while (Win32Interop.GetMessage(out var m, IntPtr.Zero, 0, 0) > 0)
            {
                Win32Interop.TranslateMessage(ref m);
                Win32Interop.DispatchMessage(ref m);
            }
            if (h != IntPtr.Zero) Win32Interop.UnhookWinEvent(h);
            GC.KeepAlive(cb);
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        ready.Wait();

        try
        {
            launcher = Process.Start(new ProcessStartInfo(targetExe, $"child-launcher \"{logPath}\"") { UseShellExecute = false })!;
            launcher.WaitForExit(3000);
            Thread.Sleep(600);
            int childCount;
            lock (lockObj) { childCount = seenPids.Count; }

            p1 = Process.Start(new ProcessStartInfo(targetExe, $"normal \"{logPath}\"") { UseShellExecute = false })!;
            p2 = Process.Start(new ProcessStartInfo(targetExe, $"normal \"{logPath}\"") { UseShellExecute = false })!;
            Thread.Sleep(700);

            int totalSeen;
            lock (lockObj) { totalSeen = seenPids.Count; }
            Console.WriteLine($"  Child-launcher spawned window PIDs caught={childCount}; Total unique PIDs caught including 2 simultaneous instances={totalSeen}");
        }
        finally
        {
            SafeKill(p1);
            SafeKill(p2);
            foreach (var p in Process.GetProcessesByName(Path.GetFileNameWithoutExtension(targetExe)))
            {
                SafeKill(p);
            }
            Win32Interop.PostThreadMessage(hookThreadId, Win32Interop.WM_QUIT, IntPtr.Zero, IntPtr.Zero);
            thread.Join(2000);
            try { File.Delete(logPath); } catch { }
        }
        Console.WriteLine();
    }

    private static void TestSingleInstanceHandoff(string targetExe)
    {
        Console.WriteLine("[5] Single-Instance App Handoff (Primary Unlocked -> Secondary Launch Opens New Window)");
        var logPath = NewTempLog();
        Process? primary = null;
        Process? secondary = null;
        var primaryWindowReady = new ManualResetEventSlim(false);
        var secondaryWindowReady = new ManualResetEventSlim(false);
        int showEventsForPrimary = 0;
        uint primaryPid = 0;
        uint hookThreadId = 0;
        var ready = new ManualResetEventSlim(false);

        Win32Interop.WinEventDelegate? cb = null;
        var thread = new Thread(() =>
        {
            hookThreadId = Win32Interop.GetCurrentThreadId();
            cb = (_, eventType, hwnd, idObj, _, _, _) =>
            {
                if (idObj != Win32Interop.OBJID_WINDOW || hwnd == IntPtr.Zero) return;
                if (eventType != Win32Interop.EVENT_OBJECT_SHOW) return;
                Win32Interop.GetWindowThreadProcessId(hwnd, out uint pid);
                if (pid != 0 && pid == Volatile.Read(ref primaryPid))
                {
                    int count = Interlocked.Increment(ref showEventsForPrimary);
                    if (count == 1) primaryWindowReady.Set();
                    else if (count >= 2) secondaryWindowReady.Set();
                }
            };
            var h = Win32Interop.SetWinEventHook(Win32Interop.EVENT_OBJECT_SHOW, Win32Interop.EVENT_OBJECT_SHOW, IntPtr.Zero, cb, 0, 0, Win32Interop.WINEVENT_OUTOFCONTEXT);
            ready.Set();
            while (Win32Interop.GetMessage(out var m, IntPtr.Zero, 0, 0) > 0)
            {
                Win32Interop.TranslateMessage(ref m);
                Win32Interop.DispatchMessage(ref m);
            }
            if (h != IntPtr.Zero) Win32Interop.UnhookWinEvent(h);
            GC.KeepAlive(cb);
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        ready.Wait();

        try
        {
            primary = Process.Start(new ProcessStartInfo(targetExe, $"single-instance \"{logPath}\"") { UseShellExecute = false })!;
            Volatile.Write(ref primaryPid, (uint)primary.Id);
            primaryWindowReady.Wait(6000);
            Thread.Sleep(200);
            int beforeSecondary = Volatile.Read(ref showEventsForPrimary);

            secondary = Process.Start(new ProcessStartInfo(targetExe, $"single-instance \"{logPath}\"") { UseShellExecute = false })!;
            secondary.WaitForExit(5000);
            secondaryWindowReady.Wait(3000);
            int afterSecondary = Volatile.Read(ref showEventsForPrimary);

            Console.WriteLine($"  Secondary PID={secondary.Id} exited={secondary.HasExited}; Primary PID={primary.Id} window SHOW events before={beforeSecondary}, after={afterSecondary}");
        }
        finally
        {
            SafeKill(secondary);
            SafeKill(primary);
            Win32Interop.PostThreadMessage(hookThreadId, Win32Interop.WM_QUIT, IntPtr.Zero, IntPtr.Zero);
            thread.Join(2000);
            try { File.Delete(logPath); } catch { }
        }
        Console.WriteLine();
    }

    private static void TestExecutableCopyDetection(string targetExe)
    {
        Console.WriteLine("[6] Executable Rename / Copy Identity Detection");
        var copiedExe = Path.Combine(Path.GetTempPath(), $"RenamedTarget_{Guid.NewGuid():N}.exe");
        var copiedDll = Path.ChangeExtension(copiedExe, ".dll");
        var copiedCfg = Path.ChangeExtension(copiedExe, ".runtimeconfig.json");
        var srcDll = Path.ChangeExtension(targetExe, ".dll");
        var srcCfg = Path.ChangeExtension(targetExe, ".runtimeconfig.json");

        try
        {
            File.Copy(targetExe, copiedExe, true);
            if (File.Exists(srcDll)) File.Copy(srcDll, copiedDll, true);
            if (File.Exists(srcCfg)) File.Copy(srcCfg, copiedCfg, true);

            string origHash = Win32Interop.ComputeSha256(targetExe);
            string copyHash = Win32Interop.ComputeSha256(copiedExe);
            bool pathMatches = string.Equals(targetExe, copiedExe, StringComparison.OrdinalIgnoreCase);
            bool hashMatches = string.Equals(origHash, copyHash, StringComparison.OrdinalIgnoreCase);
            Console.WriteLine($"  Copied apphost pathMatches={pathMatches}, sha256Matches={hashMatches}");
        }
        finally
        {
            try { File.Delete(copiedExe); } catch { }
            try { File.Delete(copiedDll); } catch { }
            try { File.Delete(copiedCfg); } catch { }
        }
        Console.WriteLine();
    }

    private static void TestExitDetectionLatency(string targetExe)
    {
        Console.WriteLine("[7] Process Exit Detection via WaitForSingleObject");
        Process? proc = null;
        IntPtr handle = IntPtr.Zero;
        try
        {
            proc = Process.Start(new ProcessStartInfo(targetExe, "normal") { UseShellExecute = false })!;
            handle = Win32Interop.OpenProcess(Win32Interop.SYNCHRONIZE, false, (uint)proc.Id);
            Thread.Sleep(400);

            long killTs = Stopwatch.GetTimestamp();
            proc.Kill();
            uint waitResult = Win32Interop.WaitForSingleObject(handle, 5000);
            long signaledTs = Stopwatch.GetTimestamp();

            Console.WriteLine($"  WaitForSingleObject result={waitResult} (0=WAIT_OBJECT_0), Kill -> Signaled latency={ToMs(killTs, signaledTs):F2} ms");
        }
        finally
        {
            if (handle != IntPtr.Zero) Win32Interop.CloseHandle(handle);
            SafeKill(proc);
        }
        Console.WriteLine();
    }

    private static void TestHigherIntegrityBoundary()
    {
        Console.WriteLine("[8] Higher-Integrity / Protected Process Boundary (UIPI / Access Check)");
        // Test OpenProcess(PROCESS_SUSPEND_RESUME) against System (PID 4) without touching our parent shell.
        IntPtr handle = Win32Interop.OpenProcess(
            Win32Interop.PROCESS_SUSPEND_RESUME | Win32Interop.PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            4);
        int err = handle == IntPtr.Zero ? Marshal.GetLastWin32Error() : 0;
        if (handle != IntPtr.Zero) Win32Interop.CloseHandle(handle);

        Console.WriteLine($"  OpenProcess(PROCESS_SUSPEND_RESUME) on System (PID 4) -> handle=0x{handle:X}, Win32Error={err} (5=ERROR_ACCESS_DENIED)");
        Console.WriteLine();
    }

    private static void TestEarlySnapshotSuspendBeforeWindow(string targetExe)
    {
        Console.WriteLine("[10] Early Snapshot Suspend (20ms Poll) Before Window Renders");
        var logPath = NewTempLog();
        Process? proc = null;
        try
        {
            long launchTs = Stopwatch.GetTimestamp();
            proc = Process.Start(new ProcessStartInfo(targetExe, $"normal \"{logPath}\"") { UseShellExecute = false })!;
            uint pid = (uint)proc.Id;
            long suspendedTs = 0;
            int ntStatus = -1;

            var sw = Stopwatch.StartNew();
            while (sw.ElapsedMilliseconds < 3000)
            {
                if (Win32Interop.SnapshotProcesses().Any(p => p.Pid == pid))
                {
                    Win32Interop.TrySuspend(pid, out ntStatus, out _);
                    suspendedTs = Stopwatch.GetTimestamp();
                    break;
                }
                Thread.Sleep(20);
            }

            Thread.Sleep(500);
            var linesBeforeUnlock = File.Exists(logPath) ? File.ReadAllLines(logPath) : [];
            Console.WriteLine($"  Launch -> Snapshot+Suspend: {ToMs(launchTs, suspendedTs):F2} ms (NtStatus=0x{ntStatus:X}); Target window events before unlock={linesBeforeUnlock.Length}");

            Win32Interop.TryResume(pid, out _, out _);
            Thread.Sleep(3000);
            var linesAfterUnlock = File.Exists(logPath) ? File.ReadAllLines(logPath) : [];
            Console.WriteLine($"  After unlock NtResumeProcess -> Target window events={linesAfterUnlock.Length} ({string.Join(" | ", linesAfterUnlock)})");
        }
        finally
        {
            SafeKill(proc);
            try { File.Delete(logPath); } catch { }
        }
        Console.WriteLine();
    }

    private static void TestCrashWhileSuspended(string targetExe)
    {
        Console.WriteLine("[9] Agent Crash Safety While Target Is Suspended");
        Process? target = null;
        try
        {
            target = Process.Start(new ProcessStartInfo(targetExe, "normal") { UseShellExecute = false })!;
            Thread.Sleep(300);

            Win32Interop.TrySuspend((uint)target.Id, out int nt, out _);
            target.Refresh();
            var statesWhileSuspended = target.Threads.Cast<ProcessThread>()
                .Select(t => $"{t.ThreadState}:{t.WaitReason}")
                .Distinct()
                .ToArray();

            Console.WriteLine($"  Suspended PID {target.Id} (NtStatus=0x{nt:X}); Thread states={string.Join(", ", statesWhileSuspended)}");
            Console.WriteLine($"  Simulated agent exit without resume -> Target HasExited={target.HasExited} (remains frozen until resumed/killed)");

            Win32Interop.TryResume((uint)target.Id, out int resumeNt, out _);
            Thread.Sleep(150);
            target.Refresh();
            var statesAfterResume = target.Threads.Cast<ProcessThread>()
                .Select(t => $"{t.ThreadState}")
                .Distinct()
                .ToArray();
            Console.WriteLine($"  After watchdog/recovery NtResumeProcess (NtStatus=0x{resumeNt:X}) -> Thread states={string.Join(", ", statesAfterResume)}");
        }
        finally
        {
            SafeKill(target);
        }
        Console.WriteLine();
    }
}
