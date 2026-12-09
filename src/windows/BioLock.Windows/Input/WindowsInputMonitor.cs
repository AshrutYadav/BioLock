using System.Runtime.InteropServices;
using BioLock.Core.Interfaces;
using Windows.Win32;
using Windows.Win32.UI.Input.KeyboardAndMouse;

namespace BioLock.Windows.Input;

public sealed class WindowsInputMonitor : IWindowsInputMonitor
{
    public TimeSpan GetSystemIdleDuration()
    {
        var info = new LASTINPUTINFO { cbSize = (uint)Marshal.SizeOf<LASTINPUTINFO>() };
        if (!PInvoke.GetLastInputInfo(ref info))
        {
            return TimeSpan.Zero;
        }

        ulong tickCount = PInvoke.GetTickCount64();
        uint currentLowTick = unchecked((uint)tickCount);
        uint elapsedMs = unchecked(currentLowTick - info.dwTime);
        return TimeSpan.FromMilliseconds(elapsedMs);
    }
}
