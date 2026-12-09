using BioLock.Core.Constants;

namespace BioLock.Protocol.Versioning;

public static class ProtocolMetadata
{
    public const string CurrentVersion = BioLockConstants.ProtocolVersion;

    public static bool IsSupportedVersion(string? version) =>
        string.Equals(version, CurrentVersion, StringComparison.Ordinal);
}
