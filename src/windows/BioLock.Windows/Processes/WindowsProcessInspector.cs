using System.Runtime.InteropServices;
using System.Security.Cryptography;
using BioLock.Core.Interfaces;
using BioLock.Core.Models;
using Microsoft.Win32.SafeHandles;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Security;
using Windows.Win32.System.Diagnostics.ToolHelp;
using Windows.Win32.System.Threading;

namespace BioLock.Windows.Processes;

public sealed class WindowsProcessInspector : IProcessInspector
{
    public unsafe IReadOnlyList<ProcessIdentity> EnumerateProcesses()
    {
        var results = new List<ProcessIdentity>();
        using SafeFileHandle snapshot = PInvoke.CreateToolhelp32Snapshot_SafeHandle(
            CREATE_TOOLHELP_SNAPSHOT_FLAGS.TH32CS_SNAPPROCESS,
            0);

        if (snapshot.IsInvalid)
        {
            return results;
        }

        var entry = new PROCESSENTRY32W { dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32W>() };
        if (!PInvoke.Process32FirstW(snapshot, ref entry))
        {
            return results;
        }

        do
        {
            int pid = unchecked((int)entry.th32ProcessID);
            int parentPid = unchecked((int)entry.th32ParentProcessID);
            string exeName = new string(entry.szExeFile.AsReadOnlySpan()).TrimEnd('\0');

            (string? exePath, bool isElevated) = TryInspectProcessHandle(entry.th32ProcessID);
            results.Add(new ProcessIdentity(pid, parentPid, exeName, exePath, null, isElevated));
        }
        while (PInvoke.Process32NextW(snapshot, ref entry));

        return results;
    }

    public ProcessIdentity? GetProcessIdentity(int processId)
    {
        if (processId <= 0)
        {
            return null;
        }

        (string? exePath, bool isElevated) = TryInspectProcessHandle((uint)processId);
        if (exePath is null)
        {
            return null;
        }

        string name = Path.GetFileName(exePath);
        string? sha256 = ComputeFileSha256(exePath);
        return new ProcessIdentity(processId, 0, name, exePath, sha256, isElevated);
    }

    public string? ComputeFileSha256(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
        {
            return null;
        }

        try
        {
            using FileStream stream = new(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            byte[] hash = SHA256.HashData(stream);
            return Convert.ToHexString(hash);
        }
        catch (IOException)
        {
            return null;
        }
        catch (UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static (string? ExecutablePath, bool IsElevated) TryInspectProcessHandle(uint pid)
    {
        if (pid == 0)
        {
            return (null, false);
        }

        using SafeFileHandle processHandle = PInvoke.OpenProcess_SafeHandle(
            PROCESS_ACCESS_RIGHTS.PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            pid);

        if (processHandle.IsInvalid)
        {
            return (null, false);
        }

        string? path = null;
        Span<char> buffer = stackalloc char[1024];
        uint size = (uint)buffer.Length;
        if (PInvoke.QueryFullProcessImageName(processHandle, PROCESS_NAME_FORMAT.PROCESS_NAME_WIN32, buffer, ref size))
        {
            path = new string(buffer[..(int)size]);
        }

        bool isElevated = IsHandleElevated(processHandle);
        return (path, isElevated);
    }

    private static unsafe bool IsHandleElevated(SafeFileHandle processHandle)
    {
        if (!PInvoke.OpenProcessToken(processHandle, TOKEN_ACCESS_MASK.TOKEN_QUERY, out SafeFileHandle tokenHandle))
        {
            return false;
        }

        using (tokenHandle)
        {
            Span<byte> buffer = stackalloc byte[sizeof(TOKEN_ELEVATION)];
            if (PInvoke.GetTokenInformation(
                tokenHandle,
                TOKEN_INFORMATION_CLASS.TokenElevation,
                buffer,
                out _))
            {
                TOKEN_ELEVATION elevation = MemoryMarshal.Read<TOKEN_ELEVATION>(buffer);
                return elevation.TokenIsElevated != 0;
            }
        }

        return false;
    }
}
