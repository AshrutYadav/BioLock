using System.Security;
using BioLock.Core.Interfaces;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace BioLock.Windows.Session;

/// <summary>
/// Manages per-user HKCU Windows sign-in startup registration for BioLock.Agent.
/// </summary>
public sealed partial class WindowsStartupRegistrationService : IStartupRegistrationService
{
    private const string DefaultRunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string DefaultValueName = "BioLockAgent";

    private readonly string _runKeyPath;
    private readonly string _valueName;
    private readonly ILogger<WindowsStartupRegistrationService> _logger;

    public WindowsStartupRegistrationService(
        ILogger<WindowsStartupRegistrationService> logger,
        string runKeyPath = DefaultRunKeyPath,
        string valueName = DefaultValueName)
    {
        _logger = logger;
        _runKeyPath = runKeyPath;
        _valueName = valueName;
    }

    public bool IsEnabled()
    {
        try
        {
            using RegistryKey? key = Registry.CurrentUser.OpenSubKey(_runKeyPath, writable: false);
            return key?.GetValue(_valueName) is string s && !string.IsNullOrWhiteSpace(s);
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException)
        {
            LogRegistryWarning(_logger, ex.Message);
            return false;
        }
    }

    public void SetEnabled(bool enabled, string? executablePath = null)
    {
        try
        {
            using RegistryKey? key = Registry.CurrentUser.CreateSubKey(_runKeyPath, writable: true);
            if (key is null)
            {
                return;
            }

            if (enabled)
            {
                string resolved = ResolveDefaultAgentExecutablePath(executablePath);
                key.SetValue(_valueName, $"\"{resolved}\"", RegistryValueKind.String);
                LogStartupEnabled(_logger, resolved);
            }
            else
            {
                if (key.GetValue(_valueName) is not null)
                {
                    key.DeleteValue(_valueName, throwOnMissingValue: false);
                }
                LogStartupDisabled(_logger);
            }
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException)
        {
            LogRegistryWarning(_logger, ex.Message);
        }
    }

    public static string ResolveDefaultAgentExecutablePath(string? explicitPath = null)
    {
        if (!string.IsNullOrWhiteSpace(explicitPath))
        {
            return Path.GetFullPath(explicitPath);
        }

        string sibling = Path.Combine(AppContext.BaseDirectory, "BioLock.Agent.exe");
        if (File.Exists(sibling))
        {
            return sibling;
        }

        string releaseCandidate = Path.GetFullPath(Path.Combine(
            AppContext.BaseDirectory, "..", "..", "..", "..", "BioLock.Agent", "bin", "Release", "net10.0-windows10.0.22621.0", "BioLock.Agent.exe"));
        if (File.Exists(releaseCandidate))
        {
            return releaseCandidate;
        }

        string devCandidate = Path.GetFullPath(Path.Combine(
            AppContext.BaseDirectory, "..", "..", "..", "..", "BioLock.Agent", "bin", "Debug", "net10.0-windows10.0.22621.0", "BioLock.Agent.exe"));
        return File.Exists(devCandidate) ? devCandidate : sibling;
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Registered BioLock Agent for Windows sign-in startup: {ExecutablePath}")]
    private static partial void LogStartupEnabled(ILogger logger, string executablePath);

    [LoggerMessage(Level = LogLevel.Information, Message = "Removed BioLock Agent Windows sign-in startup registration")]
    private static partial void LogStartupDisabled(ILogger logger);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Could not access HKCU Run registry key: {Reason}")]
    private static partial void LogRegistryWarning(ILogger logger, string reason);
}
