using BioLock.Core.Interfaces;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.UI.Accessibility;

namespace BioLock.Windows.Processes;

/// <summary>
/// Tracks window show and foreground focus transitions using out-of-context WinEvent hooks.
/// </summary>
public sealed class WindowsWindowFocusMonitor : IWindowFocusMonitor
{
    private const uint EventSystemForeground = 0x0003;
    private const uint EventObjectShow = 0x8002;
    private const uint WineventOutOfContext = 0x0000;
    private const uint WineventSkipOwnProcess = 0x0002;
    private const int ObjidWindow = 0;

    private readonly Lock _gate = new();
    private Thread? _thread;
    private uint _threadId;
    private bool _started;
    private bool _disposed;

    public event EventHandler<(int ProcessId, nint WindowHandle)>? WindowShown;
    public event EventHandler<(int ProcessId, nint WindowHandle)>? ForegroundChanged;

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
            _thread = new Thread(() => RunHookLoop(ready))
            {
                IsBackground = true,
                Name = "BioLock.WindowFocusMonitor"
            };
            _thread.SetApartmentState(ApartmentState.STA);
            _thread.Start();
            ready.Wait(TimeSpan.FromSeconds(3));
        }
    }

    public unsafe int? GetForegroundProcessId()
    {
        HWND hwnd = PInvoke.GetForegroundWindow();
        if (hwnd.IsNull)
        {
            return null;
        }

        uint pid = 0;
        _ = PInvoke.GetWindowThreadProcessId(hwnd, &pid);
        return pid == 0 ? null : unchecked((int)pid);
    }

    private unsafe void RunHookLoop(ManualResetEventSlim ready)
    {
        _threadId = PInvoke.GetCurrentThreadId();
        WINEVENTPROC callback = OnWinEvent;

        HWINEVENTHOOK foregroundHook = PInvoke.SetWinEventHook(
            EventSystemForeground,
            EventSystemForeground,
            HMODULE.Null,
            callback,
            0,
            0,
            WineventOutOfContext | WineventSkipOwnProcess);

        HWINEVENTHOOK showHook = PInvoke.SetWinEventHook(
            EventObjectShow,
            EventObjectShow,
            HMODULE.Null,
            callback,
            0,
            0,
            WineventOutOfContext | WineventSkipOwnProcess);

        ready.Set();

        while (PInvoke.GetMessage(out var msg, HWND.Null, 0, 0) > 0)
        {
            PInvoke.TranslateMessage(in msg);
            PInvoke.DispatchMessage(in msg);
        }

        if (!foregroundHook.IsNull)
        {
            PInvoke.UnhookWinEvent(foregroundHook);
        }

        if (!showHook.IsNull)
        {
            PInvoke.UnhookWinEvent(showHook);
        }

        GC.KeepAlive(callback);
    }

    private unsafe void OnWinEvent(
        HWINEVENTHOOK hWinEventHook,
        uint eventType,
        HWND hwnd,
        int idObject,
        int idChild,
        uint idEventThread,
        uint dwmsEventTime)
    {
        if (idObject != ObjidWindow || hwnd.IsNull)
        {
            return;
        }

        uint pid = 0;
        _ = PInvoke.GetWindowThreadProcessId(hwnd, &pid);
        if (pid == 0)
        {
            return;
        }

        int processId = unchecked((int)pid);
        nint handle = (nint)hwnd.Value;

        if (eventType == EventObjectShow)
        {
            WindowShown?.Invoke(this, (processId, handle));
        }
        else if (eventType == EventSystemForeground)
        {
            ForegroundChanged?.Invoke(this, (processId, handle));
        }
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
}
