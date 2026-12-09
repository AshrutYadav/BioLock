namespace BioLock.Core.Constants;

/// <summary>
/// Application-wide constants for BioLock storage, security, and IPC.
/// </summary>
public static class BioLockConstants
{
    public const string ProductName = "BioLock";
    public const string LocalDataDirectoryName = "BioLock";
    public const string DatabaseFileName = "biolock.db";
    public const string IpcPipePrefix = "BioLock.Agent.Ipc";
    public const string ProtocolVersion = "1.0";

    // Cryptography defaults (PBKDF2-HMAC-SHA256)
    public const int Pbkdf2Iterations = 600_000;
    public const int SaltByteLength = 32;
    public const int HashByteLength = 32;

    // Recovery defaults
    public const int RecoveryKeyBitLength = 256;
    public const int BackupCodeCount = 10;

    // Rate limiting defaults
    public const int MaxConsecutiveFailuresBeforeCooldown = 5;

    // Android companion defaults
    public const int DefaultCompanionPort = 47831;
    public const int DefaultLogonCompanionPort = 47832;
    public const int CompanionPairingTtlSeconds = 180;
    public const int CompanionChallengeTtlSeconds = 60;

    // Windows logon / unlock service defaults
    public const string LogonServiceName = "BioLockLogonService";
    public const string LogonPipeName = "BioLock.Logon.Pipe";
    public const string LogonProgramDataSubdir = "LogonService";
}
