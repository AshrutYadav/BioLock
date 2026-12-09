using System.Runtime.InteropServices;
using BioLock.Windows.Interop;
using Microsoft.Win32.SafeHandles;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.System.Threading;
using Windows.Win32.UI.WindowsAndMessaging;

namespace BioLock.Windows.Processes;

/// <summary>
/// Low-level Win32 process suspension and window visibility primitives used by BioLock.Enforcement.
/// </summary>
public interface INativeProcessController
{
    (bool Succeeded, int Win32Error, int NtStatus, bool IsAccessDenied) SuspendProcess(int processId);
    (bool Succeeded, int Win32Error, int NtStatus) ResumeProcess(int processId);
    bool HideWindow(nint windowHandle);
    bool ShowWindowNormal(nint windowHandle);
    bool IsWindowMinimized(nint windowHandle);
    nint FindPrimaryVisibleWindow(int processId, bool excludeMinimized = false);
}

public sealed class NativeProcessController : INativeProcessController
{
    public (bool Succeeded, int Win32Error, int NtStatus, bool IsAccessDenied) SuspendProcess(int processId)
    {
        if (processId <= 4)
        {
            return (false, 5, -1, true);
        }

        using SafeFileHandle handle = PInvoke.OpenProcess_SafeHandle(
            PROCESS_ACCESS_RIGHTS.PROCESS_SUSPEND_RESUME | PROCESS_ACCESS_RIGHTS.PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            (uint)processId);

        if (handle.IsInvalid)
        {
            int err = Marshal.GetLastWin32Error();
            return (false, err, -1, err == 5);
        }

        int ntStatus = NtDllInterop.NtSuspendProcess(handle.DangerousGetHandle());
        return (ntStatus == 0, 0, ntStatus, false);
    }

    public (bool Succeeded, int Win32Error, int NtStatus) ResumeProcess(int processId)
    {
        if (processId <= 4)
        {
            return (false, 5, -1);
        }

        using SafeFileHandle handle = PInvoke.OpenProcess_SafeHandle(
            PROCESS_ACCESS_RIGHTS.PROCESS_SUSPEND_RESUME | PROCESS_ACCESS_RIGHTS.PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            (uint)processId);

        if (handle.IsInvalid)
        {
            return (false, Marshal.GetLastWin32Error(), -1);
        }

        int ntStatus = NtDllInterop.NtResumeProcess(handle.DangerousGetHandle());
        return (ntStatus == 0, 0, ntStatus);
    }

    public bool HideWindow(nint windowHandle)
    {
        if (windowHandle == 0)
        {
            return false;
        }

        return PInvoke.ShowWindow(new HWND(windowHandle), SHOW_WINDOW_CMD.SW_HIDE);
    }

    public bool ShowWindowNormal(nint windowHandle)
    {
        if (windowHandle == 0)
        {
            return false;
        }

        return PInvoke.ShowWindow(new HWND(windowHandle), SHOW_WINDOW_CMD.SW_SHOWNORMAL);
    }

    public bool IsWindowMinimized(nint windowHandle)
    {
        if (windowHandle == 0)
        {
            return false;
        }

        return PInvoke.IsIconic(new HWND(windowHandle));
    }

    public unsafe nint FindPrimaryVisibleWindow(int processId, bool excludeMinimized = false)
    {
        if (processId <= 0)
        {
            return 0;
        }

        nint found = 0;
        uint targetPid = unchecked((uint)processId);

        PInvoke.EnumWindows((hwnd, lParam) =>
        {
            if (!PInvoke.IsWindowVisible(hwnd))
            {
                return true;
            }

            if (excludeMinimized && PInvoke.IsIconic(hwnd))
            {
                return true;
            }

            uint windowPid = 0;
            _ = PInvoke.GetWindowThreadProcessId(hwnd, &windowPid);
            if (windowPid == targetPid)
            {
                found = (nint)hwnd.Value;
                return false;
            }

            return true;
        }, default);

        return found;
    }
}
