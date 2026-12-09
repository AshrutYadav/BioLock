using System.Runtime.InteropServices;
using BioLock.Core.Interfaces;
using Microsoft.Extensions.Logging;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.UI.WindowsAndMessaging;

namespace BioLock.Windows.Session;

/// <summary>
/// Monitors Windows interactive session lock and unlock events via WTSRegisterSessionNotification.
/// </summary>
public sealed partial class WindowsSessionMonitor(ILogger<WindowsSessionMonitor> logger) : ISessionMonitor
{
    private const uint WmWtsSessionChange = 0x02B1;
    private const uint WmClose = 0x0010;
    private const uint NotifyForThisSession = 0;
    private const uint WtsSessionLock = 0x7;
    private const uint WtsSessionUnlock = 0x8;

    private readonly Lock _gate = new();
    private Thread? _thread;
    private HWND _hwnd;
    private uint _threadId;
    private bool _started;
    private bool _disposed;

    public event EventHandler? SessionLocked;
    public event EventHandler? SessionUnlocked;

    public void Start()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        lock (_gate)
        {
            if (_started)
            {
                return;
            }

            _started = true;
            using var ready = new ManualResetEventSlim(false);
            _thread = new Thread(() => RunMessageLoop(ready))
            {
                IsBackground = true,
                Name = "BioLock.SessionMonitor"
            };
            _thread.Start();
            ready.Wait(TimeSpan.FromSeconds(3));
        }
    }

    internal void ProcessWtsSessionChange(uint sessionEvent)
    {
        if (sessionEvent == WtsSessionLock)
        {
            LogSessionLocked(logger);
            SessionLocked?.Invoke(this, EventArgs.Empty);
        }
        else if (sessionEvent == WtsSessionUnlock)
        {
            LogSessionUnlocked(logger);
            SessionUnlocked?.Invoke(this, EventArgs.Empty);
        }
    }

    private unsafe void RunMessageLoop(ManualResetEventSlim ready)
    {
        _threadId = PInvoke.GetCurrentThreadId();
        string className = $"BioLockSessionMonitor_{Guid.NewGuid():N}";
        using FreeLibrarySafeHandle hModule = PInvoke.GetModuleHandle((string?)null);
        var hInstance = new HINSTANCE(hModule.DangerousGetHandle());

        WNDPROC wndProc = HandleWindowMessage;
        fixed (char* pClassName = className)
        {
            var wc = new WNDCLASSEXW
            {
                cbSize = (uint)Marshal.SizeOf<WNDCLASSEXW>(),
                lpfnWndProc = wndProc,
                hInstance = hInstance,
                lpszClassName = pClassName
            };

            ushort atom = PInvoke.RegisterClassEx(in wc);
            if (atom == 0)
            {
                LogMonitorInitError(logger, Marshal.GetLastWin32Error());
                ready.Set();
                return;
            }

            _hwnd = PInvoke.CreateWindowEx(
                0,
                className,
                string.Empty,
                0,
                0,
                0,
                0,
                0,
                new HWND((void*)(nint)(-3)),
                null,
                hModule,
                null);

            if (_hwnd.IsNull)
            {
                LogMonitorInitError(logger, Marshal.GetLastWin32Error());
                PInvoke.UnregisterClass(className, hModule);
                ready.Set();
                return;
            }
        }

        bool registered = PInvoke.WTSRegisterSessionNotification(_hwnd, NotifyForThisSession);
        if (!registered)
        {
            LogWtsRegisterError(logger, Marshal.GetLastWin32Error());
        }

        ready.Set();

        while (PInvoke.GetMessage(out MSG msg, HWND.Null, 0, 0) > 0)
        {
            PInvoke.TranslateMessage(in msg);
            PInvoke.DispatchMessage(in msg);
        }

        if (registered && !_hwnd.IsNull)
        {
            PInvoke.WTSUnRegisterSessionNotification(_hwnd);
        }

        if (!_hwnd.IsNull)
        {
            PInvoke.DestroyWindow(_hwnd);
            _hwnd = HWND.Null;
        }

        PInvoke.UnregisterClass(className, hModule);
        GC.KeepAlive(wndProc);
    }

    private LRESULT HandleWindowMessage(HWND hwnd, uint msg, WPARAM wParam, LPARAM lParam)
    {
        if (msg == WmWtsSessionChange)
        {
            ProcessWtsSessionChange(unchecked((uint)wParam.Value));
            return new LRESULT(0);
        }

        if (msg == WmClose)
        {
            PInvoke.DestroyWindow(hwnd);
            return new LRESULT(0);
        }

        return PInvoke.DefWindowProc(hwnd, msg, wParam, lParam);
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            if (_threadId != 0)
            {
                PInvoke.PostThreadMessage(_threadId, 0x0012 /* WM_QUIT */, default, default);
            }
        }

        _thread?.Join(TimeSpan.FromSeconds(2));
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Windows session locked")]
    private static partial void LogSessionLocked(ILogger logger);

    [LoggerMessage(Level = LogLevel.Information, Message = "Windows session unlocked")]
    private static partial void LogSessionUnlocked(ILogger logger);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Session monitor window initialization failed (Win32={Win32Error})")]
    private static partial void LogMonitorInitError(ILogger logger, int win32Error);

    [LoggerMessage(Level = LogLevel.Warning, Message = "WTSRegisterSessionNotification failed (Win32={Win32Error})")]
    private static partial void LogWtsRegisterError(ILogger logger, int win32Error);
}
