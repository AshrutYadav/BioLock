using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Text.Json;
using BioLock.Core.Constants;
using BioLock.Windows.Processes;
using Microsoft.Extensions.Logging;

namespace BioLock.Enforcement.Recovery;

public sealed record SuspendedProcessRecord(
    int ProcessId,
    long ProcessStartTimeUtcTicks,
    long PrimaryWindowHandleValue,
    Guid ApplicationId);

/// <summary>
/// Persists BioLock-suspended process metadata so an agent crash does not leave user apps permanently frozen.
/// </summary>
public sealed partial class CrashRecoveryStore
{
    private readonly string _stateFilePath;
    private readonly ILogger<CrashRecoveryStore> _logger;
    private readonly ConcurrentDictionary<int, SuspendedProcessRecord> _records = new();
    private readonly Lock _fileGate = new();

    public CrashRecoveryStore(ILogger<CrashRecoveryStore> logger, string? stateFilePath = null)
    {
        _logger = logger;
        if (string.IsNullOrWhiteSpace(stateFilePath))
        {
            string dir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                BioLockConstants.LocalDataDirectoryName);
            Directory.CreateDirectory(dir);
            _stateFilePath = Path.Combine(dir, "suspended-recovery.json");
        }
        else
        {
            _stateFilePath = Path.GetFullPath(stateFilePath);
            string? dir = Path.GetDirectoryName(_stateFilePath);
            if (!string.IsNullOrWhiteSpace(dir))
            {
                Directory.CreateDirectory(dir);
            }
        }
    }

    public void RecordSuspended(int processId, nint windowHandle, Guid applicationId)
    {
        long startTicks = TryGetProcessStartTicks(processId);
        if (startTicks == 0)
        {
            return;
        }

        _records[processId] = new SuspendedProcessRecord(processId, startTicks, (long)windowHandle, applicationId);
        PersistToDisk();
    }

    public void Remove(int processId)
    {
        if (_records.TryRemove(processId, out _))
        {
            PersistToDisk();
        }
    }

    public int RecoverOrphanedProcesses(INativeProcessController controller)
    {
        ArgumentNullException.ThrowIfNull(controller);

        List<SuspendedProcessRecord> persisted = LoadFromDisk();
        if (persisted.Count == 0)
        {
            return 0;
        }

        int recovered = 0;
        foreach (SuspendedProcessRecord record in persisted)
        {
            long currentTicks = TryGetProcessStartTicks(record.ProcessId);
            if (currentTicks != 0 && currentTicks == record.ProcessStartTimeUtcTicks)
            {
                (bool resumed, _, _) = controller.ResumeProcess(record.ProcessId);
                if (resumed)
                {
                    if (record.PrimaryWindowHandleValue != 0)
                    {
                        controller.ShowWindowNormal((nint)record.PrimaryWindowHandleValue);
                    }

                    recovered++;
                    LogRecoveredProcess(_logger, record.ProcessId, record.ApplicationId);
                }
            }
        }

        _records.Clear();
        PersistToDisk();
        return recovered;
    }

    private static long TryGetProcessStartTicks(int processId)
    {
        try
        {
            using Process proc = Process.GetProcessById(processId);
            return proc.StartTime.ToUniversalTime().Ticks;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Win32Exception or NotSupportedException)
        {
            return 0;
        }
    }

    private List<SuspendedProcessRecord> LoadFromDisk()
    {
        lock (_fileGate)
        {
            if (!File.Exists(_stateFilePath))
            {
                return [];
            }

            try
            {
                string json = File.ReadAllText(_stateFilePath);
                return JsonSerializer.Deserialize<List<SuspendedProcessRecord>>(json) ?? [];
            }
            catch (Exception ex) when (ex is IOException or JsonException)
            {
                LogRecoveryReadFailed(_logger, ex.Message);
                return [];
            }
        }
    }

    private void PersistToDisk()
    {
        lock (_fileGate)
        {
            try
            {
                List<SuspendedProcessRecord> snapshot = _records.Values.ToList();
                if (snapshot.Count == 0)
                {
                    if (File.Exists(_stateFilePath))
                    {
                        File.Delete(_stateFilePath);
                    }
                    return;
                }

                string tempPath = _stateFilePath + ".tmp";
                string json = JsonSerializer.Serialize(snapshot);
                File.WriteAllText(tempPath, json);
                File.Move(tempPath, _stateFilePath, overwrite: true);
            }
            catch (IOException ex)
            {
                LogRecoveryWriteFailed(_logger, ex.Message);
            }
        }
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Crash recovery resumed orphaned suspended PID {ProcessId} for app {ApplicationId}")]
    private static partial void LogRecoveredProcess(ILogger logger, int processId, Guid applicationId);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Failed to read crash recovery state: {Reason}")]
    private static partial void LogRecoveryReadFailed(ILogger logger, string reason);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Failed to persist crash recovery state: {Reason}")]
    private static partial void LogRecoveryWriteFailed(ILogger logger, string reason);
}
