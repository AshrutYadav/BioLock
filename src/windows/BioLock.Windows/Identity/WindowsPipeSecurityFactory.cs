using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using BioLock.Core.Constants;
using Windows.Win32;

namespace BioLock.Windows.Identity;

/// <summary>
/// Builds per-user Named Pipe names, ACLs, and client PID inspection helpers.
/// </summary>
public static class WindowsPipeSecurityFactory
{
    public static string GetCurrentUserPipeName()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        string sidValue = identity.User?.Value ?? Environment.UserName;
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(sidValue));
        string suffix = Convert.ToHexString(hash[..8]);
        return $"{BioLockConstants.IpcPipePrefix}.{suffix}";
    }

    public static PipeSecurity CreateCurrentUserPipeSecurity()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        SecurityIdentifier userSid = identity.User
            ?? throw new InvalidOperationException("Current Windows user SID could not be resolved.");

        var security = new PipeSecurity();
        security.AddAccessRule(new PipeAccessRule(
            userSid,
            PipeAccessRights.FullControl,
            AccessControlType.Allow));
        return security;
    }

    public static int? TryGetClientProcessId(NamedPipeServerStream serverPipe)
    {
        ArgumentNullException.ThrowIfNull(serverPipe);
        return PInvoke.GetNamedPipeClientProcessId(serverPipe.SafePipeHandle, out uint clientPid)
            ? unchecked((int)clientPid)
            : null;
    }
}
