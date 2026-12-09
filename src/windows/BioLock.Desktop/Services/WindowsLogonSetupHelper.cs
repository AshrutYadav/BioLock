using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using BioLock.Core.Constants;
using BioLock.Core.Entities;
using BioLock.Core.Interfaces;
using BioLock.Security.Companion;

namespace BioLock.Desktop.Services;

public sealed class WindowsLogonSetupHelper(
    IPairedDeviceRepository pairedDeviceRepository,
    CompanionTlsCertificateProvider tlsCertificateProvider)
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("BioLock.LogonService.Credentials.v1");

    public static string ConfigFilePath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        BioLockConstants.LocalDataDirectoryName,
        BioLockConstants.LogonProgramDataSubdir,
        "logon-config.json");

    public static bool IsConfigured() => File.Exists(ConfigFilePath);

    public async Task<(bool Succeeded, string Message)> EnableAsync(
        string windowsUsername,
        string windowsPassword,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(windowsUsername) || string.IsNullOrWhiteSpace(windowsPassword))
        {
            return (false, "Windows username and password are required.");
        }

        string? serviceExe = ResolveBinary("BioLock.LogonService.exe", "BioLock.LogonService");
        string? providerDll = ResolveCredentialProviderDll();
        if (serviceExe is null || providerDll is null)
        {
            return (false, "BioLock.LogonService.exe or BioLock.CredentialProvider.dll could not be found. Build both projects first.");
        }

        IReadOnlyList<PairedDevice> devices = await pairedDeviceRepository.GetActiveAsync(cancellationToken).ConfigureAwait(false);
        if (devices.Count == 0)
        {
            return (false, "Pair at least one Android device first before enabling Windows phone unlock.");
        }

        _ = tlsCertificateProvider.GetOrCreateCertificate();
        string pfxSource = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            BioLockConstants.LocalDataDirectoryName,
            "companion-tls.pfx");
        if (!File.Exists(pfxSource))
        {
            return (false, "Companion TLS certificate was not found.");
        }

        string hostId = Environment.MachineName;
        byte[] passwordBytes = Encoding.UTF8.GetBytes(windowsPassword);
        byte[] protectedBytes = ProtectedData.Protect(passwordBytes, Entropy, DataProtectionScope.LocalMachine);
        CryptographicOperations.ZeroMemory(passwordBytes);

        string targetDir = Path.GetDirectoryName(ConfigFilePath)!;
        string destPfx = Path.Combine(targetDir, "companion-tls.pfx");

        var configObj = new
        {
            HostId = hostId,
            WindowsUsername = windowsUsername.Trim(),
            ProtectedPasswordBase64 = Convert.ToBase64String(protectedBytes),
            TlsPfxPath = destPfx,
            TlsPfxPassword = (string?)null,
            PairedDevices = devices.Select(d => new
            {
                d.DeviceIdentifier,
                d.DeviceName,
                PublicKeySpkiBase64 = Convert.ToBase64String(d.PublicKeySubjectInfo)
            }).ToList()
        };

        string stagingDir = Path.Combine(Path.GetTempPath(), $"BioLock_LogonSetup_{Guid.NewGuid():N}");
        Directory.CreateDirectory(stagingDir);
        string stagedConfig = Path.Combine(stagingDir, "logon-config.json");
        string stagedPfx = Path.Combine(stagingDir, "companion-tls.pfx");
        string scriptPath = Path.Combine(stagingDir, "install.ps1");

        try
        {
            await File.WriteAllTextAsync(stagedConfig, JsonSerializer.Serialize(configObj, JsonOptions), new UTF8Encoding(false), cancellationToken).ConfigureAwait(false);
            File.Copy(pfxSource, stagedPfx, overwrite: true);

            string psScript = $@"
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path '{targetDir}' | Out-Null
icacls '{targetDir}' /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' | Out-Null
Copy-Item -Force '{stagedConfig}' '{ConfigFilePath}'
Copy-Item -Force '{stagedPfx}' '{destPfx}'
sc.exe stop '{BioLockConstants.LogonServiceName}' 2>$null | Out-Null
sc.exe delete '{BioLockConstants.LogonServiceName}' 2>$null | Out-Null
Start-Sleep -Milliseconds 500
sc.exe create '{BioLockConstants.LogonServiceName}' binPath= '""{serviceExe}""' start= auto obj= LocalSystem DisplayName= 'BioLock Windows Logon Service' | Out-Null
sc.exe start '{BioLockConstants.LogonServiceName}' | Out-Null
regsvr32.exe /s '{providerDll}'
netsh advfirewall firewall delete rule name='BioLock LogonService' 2>$null | Out-Null
netsh advfirewall firewall add rule name='BioLock LogonService' dir=in action=allow protocol=TCP localport={BioLockConstants.DefaultLogonCompanionPort} | Out-Null
";
            await File.WriteAllTextAsync(scriptPath, psScript, Encoding.UTF8, cancellationToken).ConfigureAwait(false);

            using var proc = Process.Start(new ProcessStartInfo("powershell.exe", $"-NoProfile -ExecutionPolicy Bypass -File \"{scriptPath}\"")
            {
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden
            });
            if (proc is null)
            {
                return (false, "Failed to launch elevated installer.");
            }

            await proc.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
            return proc.ExitCode == 0
                ? (true, "Windows Phone Unlock is enabled and registered. You can now unlock from your phone on Win+L, Sleep, or Boot.")
                : (false, $"Installer exited with code {proc.ExitCode}.");
        }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            return (false, "Administrator permission (UAC) was canceled.");
        }
        finally
        {
            try { Directory.Delete(stagingDir, recursive: true); } catch { }
        }
    }

    public static async Task<(bool Succeeded, string Message)> DisableAsync(CancellationToken cancellationToken = default)
    {
        string? providerDll = ResolveCredentialProviderDll();
        string scriptPath = Path.Combine(Path.GetTempPath(), $"BioLock_LogonRemove_{Guid.NewGuid():N}.ps1");
        try
        {
            string unregCmd = providerDll is not null ? $"regsvr32.exe /u /s '{providerDll}'" : "";
            string psScript = $@"
sc.exe stop '{BioLockConstants.LogonServiceName}' 2>$null | Out-Null
sc.exe delete '{BioLockConstants.LogonServiceName}' 2>$null | Out-Null
{unregCmd}
Remove-Item -Force -ErrorAction SilentlyContinue '{ConfigFilePath}'
netsh advfirewall firewall delete rule name='BioLock LogonService' 2>$null | Out-Null
";
            await File.WriteAllTextAsync(scriptPath, psScript, Encoding.UTF8, cancellationToken).ConfigureAwait(false);

            using var proc = Process.Start(new ProcessStartInfo("powershell.exe", $"-NoProfile -ExecutionPolicy Bypass -File \"{scriptPath}\"")
            {
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden
            });
            if (proc is null)
            {
                return (false, "Failed to launch elevated uninstaller.");
            }

            await proc.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
            return (true, "Windows Phone Unlock has been disabled and unregistered.");
        }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            return (false, "Administrator permission (UAC) was canceled.");
        }
        finally
        {
            try { File.Delete(scriptPath); } catch { }
        }
    }

    private static string? ResolveBinary(string exeName, string projectFolder)
    {
        string baseDir = AppContext.BaseDirectory;
        string sibling = Path.Combine(baseDir, exeName);
        if (File.Exists(sibling)) return sibling;

        string release = Path.GetFullPath(Path.Combine(baseDir, "..", "..", "..", "..", projectFolder, "bin", "Release", "net10.0-windows10.0.22621.0", exeName));
        if (File.Exists(release)) return release;

        string debug = Path.GetFullPath(Path.Combine(baseDir, "..", "..", "..", "..", projectFolder, "bin", "Debug", "net10.0-windows10.0.22621.0", exeName));
        return File.Exists(debug) ? debug : null;
    }

    private static string? ResolveCredentialProviderDll()
    {
        string baseDir = AppContext.BaseDirectory;
        string sibling = Path.Combine(baseDir, "BioLock.CredentialProvider.dll");
        if (File.Exists(sibling)) return sibling;

        string repoBin = Path.GetFullPath(Path.Combine(baseDir, "..", "..", "..", "..", "BioLock.CredentialProvider", "bin", "BioLock.CredentialProvider.dll"));
        return File.Exists(repoBin) ? repoBin : null;
    }
}
