using System.Diagnostics;
using BioLock.Core.Interfaces;
using BioLock.Core.Models;

namespace BioLock.Windows.Processes;

public sealed class WindowsExecutableMetadataReader(IProcessInspector processInspector) : IExecutableMetadataReader
{
    public ExecutableMetadata? ReadMetadata(string executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            return null;
        }

        string normalizedPath;
        try
        {
            normalizedPath = Path.GetFullPath(executablePath);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return null;
        }

        if (!File.Exists(normalizedPath))
        {
            return null;
        }

        string displayName = Path.GetFileNameWithoutExtension(normalizedPath);
        string? publisherName = null;

        try
        {
            FileVersionInfo versionInfo = FileVersionInfo.GetVersionInfo(normalizedPath);
            if (!string.IsNullOrWhiteSpace(versionInfo.FileDescription))
            {
                displayName = versionInfo.FileDescription.Trim();
            }
            else if (!string.IsNullOrWhiteSpace(versionInfo.ProductName))
            {
                displayName = versionInfo.ProductName.Trim();
            }

            if (!string.IsNullOrWhiteSpace(versionInfo.CompanyName))
            {
                publisherName = versionInfo.CompanyName.Trim();
            }
        }
        catch (FileNotFoundException)
        {
            return null;
        }

        string? sha256 = processInspector.ComputeFileSha256(normalizedPath);
        return new ExecutableMetadata(displayName, normalizedPath, publisherName, sha256);
    }
}
