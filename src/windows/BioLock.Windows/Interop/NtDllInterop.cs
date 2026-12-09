using System.Runtime.InteropServices;

namespace BioLock.Windows.Interop;

internal static partial class NtDllInterop
{
    [LibraryImport("ntdll.dll")]
    internal static partial int NtSuspendProcess(IntPtr processHandle);

    [LibraryImport("ntdll.dll")]
    internal static partial int NtResumeProcess(IntPtr processHandle);
}
