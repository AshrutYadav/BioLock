using System.Runtime.InteropServices;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.System.Com;
using Windows.Win32.UI.Shell;

namespace BioLock.Windows.Processes;

/// <summary>
/// Resolves Windows .lnk shortcut targets via IShellLinkW on an STA-compatible thread.
/// </summary>
internal static class ShellLinkResolver
{
    public static string? TryResolveShortcutTarget(string shortcutPath)
    {
        if (string.IsNullOrWhiteSpace(shortcutPath) || !File.Exists(shortcutPath))
        {
            return null;
        }

        if (Thread.CurrentThread.GetApartmentState() == ApartmentState.STA)
        {
            return ResolveOnCurrentStaThread(shortcutPath);
        }

        string? resolved = null;
        var thread = new Thread(() => resolved = ResolveOnCurrentStaThread(shortcutPath));
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join(TimeSpan.FromSeconds(2));
        return resolved;
    }

    private static unsafe string? ResolveOnCurrentStaThread(string shortcutPath)
    {
        try
        {
            HRESULT hr = PInvoke.CoCreateInstance(
                typeof(ShellLink).GUID,
                null,
                CLSCTX.CLSCTX_INPROC_SERVER,
                out IShellLinkW? shellLink);

            if (hr.Failed || shellLink is null)
            {
                return null;
            }

            try
            {
                if (shellLink is not IPersistFile persistFile)
                {
                    return null;
                }

                persistFile.Load(shortcutPath, (uint)STGM.STGM_READ);

                Span<char> pathBuffer = stackalloc char[1024];
                fixed (char* pBuffer = pathBuffer)
                {
                    shellLink.GetPath(new PWSTR(pBuffer), pathBuffer.Length, null, 0);
                }

                string target = new string(pathBuffer).TrimEnd('\0');
                return string.IsNullOrWhiteSpace(target) ? null : target;
            }
            finally
            {
                if (Marshal.IsComObject(shellLink))
                {
                    Marshal.ReleaseComObject(shellLink);
                }
            }
        }
        catch (Exception ex) when (ex is COMException or UnauthorizedAccessException or IOException)
        {
            return null;
        }
    }
}
