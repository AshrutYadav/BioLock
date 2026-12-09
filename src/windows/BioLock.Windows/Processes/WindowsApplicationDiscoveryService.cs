using BioLock.Core.Enums;
using BioLock.Core.Interfaces;
using BioLock.Core.Models;

namespace BioLock.Windows.Processes;

public sealed class WindowsApplicationDiscoveryService(
    IProcessInspector processInspector,
    IExecutableMetadataReader metadataReader,
    IProtectedApplicationRepository applicationRepository) : IApplicationDiscoveryService
{
    private static readonly string SystemRootDir = Environment.GetFolderPath(Environment.SpecialFolder.System);

    public async Task<IReadOnlyList<DiscoveredApplication>> DiscoverAsync(CancellationToken cancellationToken = default)
    {
        IReadOnlyList<Core.Entities.ProtectedApplication> registered =
            await applicationRepository.GetAllAsync(cancellationToken).ConfigureAwait(false);

        var protectedPaths = new HashSet<string>(
            registered.Select(a => NormalizePath(a.ExecutablePath)),
            StringComparer.OrdinalIgnoreCase);

        string? currentExe = Environment.ProcessPath is { } p ? NormalizePath(p) : null;

        return await Task.Run(() =>
        {
            var discoveredByPath = new Dictionary<string, DiscoveredApplication>(StringComparer.OrdinalIgnoreCase);

            foreach (ProcessIdentity proc in processInspector.EnumerateProcesses())
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (string.IsNullOrWhiteSpace(proc.ExecutablePath))
                {
                    continue;
                }

                string normalized = NormalizePath(proc.ExecutablePath);
                if (!IsDiscoverableUserExecutable(normalized, currentExe) || discoveredByPath.ContainsKey(normalized))
                {
                    continue;
                }

                ExecutableMetadata? meta = metadataReader.ReadMetadata(normalized);
                if (meta is null)
                {
                    continue;
                }

                discoveredByPath[normalized] = new DiscoveredApplication(
                    meta.DisplayName,
                    normalized,
                    ApplicationDiscoverySource.RunningProcess,
                    meta.PublisherName,
                    meta.Sha256Hash,
                    protectedPaths.Contains(normalized),
                    proc.IsElevated);
            }

            foreach (string programsFolder in GetStartMenuProgramFolders())
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (!Directory.Exists(programsFolder))
                {
                    continue;
                }

                foreach (string lnk in EnumerateShortcutsSafe(programsFolder))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    string? target = ShellLinkResolver.TryResolveShortcutTarget(lnk);
                    if (string.IsNullOrWhiteSpace(target) ||
                        !target.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    string normalized = NormalizePath(target);
                    if (!IsDiscoverableUserExecutable(normalized, currentExe) || discoveredByPath.ContainsKey(normalized))
                    {
                        continue;
                    }

                    ExecutableMetadata? meta = metadataReader.ReadMetadata(normalized);
                    if (meta is null)
                    {
                        continue;
                    }

                    string shortcutName = Path.GetFileNameWithoutExtension(lnk);
                    string displayName = string.IsNullOrWhiteSpace(shortcutName) ? meta.DisplayName : shortcutName;

                    discoveredByPath[normalized] = new DiscoveredApplication(
                        displayName,
                        normalized,
                        ApplicationDiscoverySource.InstalledShortcut,
                        meta.PublisherName,
                        meta.Sha256Hash,
                        protectedPaths.Contains(normalized),
                        IsElevated: false);
                }
            }

            return discoveredByPath.Values
                .OrderBy(a => a.DisplayName, StringComparer.OrdinalIgnoreCase)
                .ToList();
        }, cancellationToken).ConfigureAwait(false);
    }

    private static IEnumerable<string> GetStartMenuProgramFolders()
    {
        string commonPrograms = Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms);
        string userPrograms = Environment.GetFolderPath(Environment.SpecialFolder.Programs);

        if (!string.IsNullOrWhiteSpace(commonPrograms)) yield return commonPrograms;
        if (!string.IsNullOrWhiteSpace(userPrograms)) yield return userPrograms;
    }

    private static IEnumerable<string> EnumerateShortcutsSafe(string root)
    {
        try
        {
            return Directory.EnumerateFiles(root, "*.lnk", SearchOption.AllDirectories);
        }
        catch (UnauthorizedAccessException)
        {
            return [];
        }
        catch (IOException)
        {
            return [];
        }
    }

    private static bool IsDiscoverableUserExecutable(string normalizedPath, string? currentExe)
    {
        if (!normalizedPath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || !File.Exists(normalizedPath))
        {
            return false;
        }

        if (currentExe is not null && string.Equals(normalizedPath, currentExe, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        string fileName = Path.GetFileName(normalizedPath);
        if (fileName.StartsWith("BioLock.", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        // Skip uninstaller/updater helper shortcuts that confuse users
        if (fileName.Contains("unins", StringComparison.OrdinalIgnoreCase) ||
            fileName.Contains("uninstall", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        // Skip core Windows system host binaries under System32
        if (!string.IsNullOrWhiteSpace(SystemRootDir) &&
            normalizedPath.StartsWith(SystemRootDir, StringComparison.OrdinalIgnoreCase) &&
            (string.Equals(fileName, "svchost.exe", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(fileName, "conhost.exe", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(fileName, "dllhost.exe", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(fileName, "RuntimeBroker.exe", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(fileName, "backgroundTaskHost.exe", StringComparison.OrdinalIgnoreCase)))
        {
            return false;
        }

        return true;
    }

    private static string NormalizePath(string path)
    {
        try
        {
            return Path.GetFullPath(path);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return path;
        }
    }
}
