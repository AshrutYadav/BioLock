using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using BioLock.Core.Constants;

namespace BioLock.LogonService;

public sealed record LogonPairedDevice(
    string DeviceIdentifier,
    string DeviceName,
    string PublicKeySpkiBase64);

public sealed record LogonServiceConfig(
    string HostId,
    string WindowsUsername,
    string ProtectedPasswordBase64,
    string TlsPfxPath,
    string? TlsPfxPassword,
    IReadOnlyList<LogonPairedDevice> PairedDevices);

public sealed class LogonConfigStore
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("BioLock.LogonService.Credentials.v1");

    public static string DefaultDataDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        BioLockConstants.LocalDataDirectoryName,
        BioLockConstants.LogonProgramDataSubdir);

    public string DataDirectory { get; }
    public string ConfigFilePath => Path.Combine(DataDirectory, "logon-config.json");
    public string DefaultTlsPfxPath => Path.Combine(DataDirectory, "companion-tls.pfx");

    public LogonConfigStore(string? dataDirectory = null)
    {
        DataDirectory = string.IsNullOrWhiteSpace(dataDirectory) ? DefaultDataDirectory : dataDirectory;
    }

    public void EnsureRestrictedDirectory()
    {
        DirectoryInfo dir = Directory.CreateDirectory(DataDirectory);
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

        security.AddAccessRule(new FileSystemAccessRule(
            systemSid,
            FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(
            adminsSid,
            FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));

        dir.SetAccessControl(security);
    }

    public LogonServiceConfig? Load()
    {
        if (!File.Exists(ConfigFilePath))
        {
            return null;
        }

        string json = File.ReadAllText(ConfigFilePath, Encoding.UTF8);
        return JsonSerializer.Deserialize<LogonServiceConfig>(json, JsonOptions);
    }

    public void Save(
        string hostId,
        string windowsUsername,
        string plainPassword,
        string sourceTlsPfxPath,
        string? tlsPfxPassword,
        IReadOnlyList<LogonPairedDevice> pairedDevices)
    {
        EnsureRestrictedDirectory();

        byte[] passwordBytes = Encoding.UTF8.GetBytes(plainPassword);
        byte[] protectedBytes = ProtectedData.Protect(passwordBytes, Entropy, DataProtectionScope.LocalMachine);
        CryptographicOperations.ZeroMemory(passwordBytes);

        string destPfx = DefaultTlsPfxPath;
        if (!string.Equals(Path.GetFullPath(sourceTlsPfxPath), Path.GetFullPath(destPfx), StringComparison.OrdinalIgnoreCase) &&
            File.Exists(sourceTlsPfxPath))
        {
            File.Copy(sourceTlsPfxPath, destPfx, overwrite: true);
        }

        var config = new LogonServiceConfig(
            hostId,
            windowsUsername,
            Convert.ToBase64String(protectedBytes),
            destPfx,
            tlsPfxPassword,
            pairedDevices);

        File.WriteAllText(ConfigFilePath, JsonSerializer.Serialize(config, JsonOptions), new UTF8Encoding(false));
    }

    public static string? DecryptPassword(LogonServiceConfig config)
    {
        if (string.IsNullOrWhiteSpace(config.ProtectedPasswordBase64))
        {
            return null;
        }

        byte[] protectedBytes = Convert.FromBase64String(config.ProtectedPasswordBase64);
        byte[] plainBytes = ProtectedData.Unprotect(protectedBytes, Entropy, DataProtectionScope.LocalMachine);
        try
        {
            return Encoding.UTF8.GetString(plainBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plainBytes);
        }
    }

    public void Clear()
    {
        if (File.Exists(ConfigFilePath))
        {
            File.Delete(ConfigFilePath);
        }
    }
}
