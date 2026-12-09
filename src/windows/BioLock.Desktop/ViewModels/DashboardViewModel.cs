using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Text.Json;
using BioLock.Core.Entities;
using BioLock.Core.Enums;
using BioLock.Core.Interfaces;
using BioLock.Desktop.Services;
using BioLock.Protocol.Messages;
using BioLock.Windows.Session;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace BioLock.Desktop.ViewModels;

public sealed partial class DashboardViewModel(
    IApplicationManagementService managementService,
    ISecurityEventRepository securityEventRepository,
    IAgentIpcClient ipcClient) : ObservableObject
{
    public event EventHandler<string>? NavigationRequested;

    [ObservableProperty]
    private int _totalApplicationsCount;

    [ObservableProperty]
    private int _enabledApplicationsCount;

    [ObservableProperty]
    private int _warningApplicationsCount;

    [ObservableProperty]
    private string _agentStatusTitle = "Checking Agent...";

    [ObservableProperty]
    private string _agentStatusDetail = "Querying background session agent.";

    [ObservableProperty]
    private bool _isAgentOnline;

    [ObservableProperty]
    private bool _isAgentError;

    [ObservableProperty]
    private bool _isBusy;

    public ObservableCollection<SecurityEventItemViewModel> RecentEvents { get; } = [];

    [RelayCommand]
    public async Task RefreshAsync(CancellationToken cancellationToken = default)
    {
        IsBusy = true;
        try
        {
            IReadOnlyList<ProtectedApplication> apps =
                await managementService.GetApplicationsWithHealthCheckAsync(cancellationToken).ConfigureAwait(true);

            TotalApplicationsCount = apps.Count;
            EnabledApplicationsCount = apps.Count(a => a.IsEnabled && a.CurrentStatus != ProtectionStatus.MissingExecutable);
            WarningApplicationsCount = apps.Count(a => a.CurrentStatus is ProtectionStatus.MissingExecutable or ProtectionStatus.ElevationUnsupported);

            IReadOnlyList<SecurityEvent> events = await securityEventRepository.GetRecentAsync(8, cancellationToken).ConfigureAwait(true);
            RecentEvents.Clear();
            foreach (SecurityEvent ev in events)
            {
                RecentEvents.Add(new SecurityEventItemViewModel(ev));
            }

            IpcResponse ipcResponse = await ipcClient
                .SendAsync(IpcRequest.Create(IpcCommandType.GetStatus), TimeSpan.FromSeconds(1), cancellationToken)
                .ConfigureAwait(true);

            if (ipcResponse.Succeeded && !string.IsNullOrWhiteSpace(ipcResponse.PayloadJson))
            {
                AgentStatusSnapshot? snapshot = JsonSerializer.Deserialize<AgentStatusSnapshot>(ipcResponse.PayloadJson);
                IsAgentOnline = snapshot?.IsRunning ?? true;
                IsAgentError = false;
                AgentStatusTitle = "BioLock Agent Connected";
                AgentStatusDetail = snapshot is not null
                    ? $"{snapshot.ActiveProtectedAppCount} active policy(ies) monitored, {snapshot.SuspendedProcessCount} process(es) awaiting unlock."
                    : "Background session enforcement is active.";
            }
            else
            {
                IsAgentOnline = false;
                IsAgentError = !string.IsNullOrWhiteSpace(ipcResponse.ErrorCode)
                    && !string.Equals(ipcResponse.ErrorCode, "AGENT_UNREACHABLE", StringComparison.OrdinalIgnoreCase);
                AgentStatusTitle = IsAgentError ? "BioLock Agent Error" : "BioLock Agent Offline";
                AgentStatusDetail = ipcResponse.Message ?? "Start BioLock.Agent to enforce application locks in your Windows session.";
            }
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand]
    public async Task StartAgentAsync(CancellationToken cancellationToken = default)
    {
        string agentExe = WindowsStartupRegistrationService.ResolveDefaultAgentExecutablePath();
        if (!File.Exists(agentExe))
        {
            IsAgentError = true;
            AgentStatusTitle = "BioLock Agent Executable Missing";
            AgentStatusDetail = $"Could not locate BioLock.Agent.exe at '{agentExe}'. Reinstall or repair BioLock.";
            return;
        }

        try
        {
            Process.Start(new ProcessStartInfo(agentExe)
            {
                UseShellExecute = false,
                WorkingDirectory = Path.GetDirectoryName(agentExe) ?? AppContext.BaseDirectory
            });
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or IOException)
        {
            IsAgentError = true;
            AgentStatusTitle = "Failed to Start BioLock Agent";
            AgentStatusDetail = ex.Message;
            return;
        }

        await Task.Delay(TimeSpan.FromMilliseconds(750), cancellationToken).ConfigureAwait(true);
        await RefreshAsync(cancellationToken).ConfigureAwait(true);
    }

    [RelayCommand]
    public void NavigateToApplications() => NavigationRequested?.Invoke(this, "Applications");

    [RelayCommand]
    public void NavigateToAddApplication() => NavigationRequested?.Invoke(this, "AddApplication");

    [RelayCommand]
    public void NavigateToAuditLogs() => NavigationRequested?.Invoke(this, "Security");
}

public sealed record SecurityEventItemViewModel
{
    public SecurityEventItemViewModel(SecurityEvent entity)
    {
        OccurredAtLocal = entity.OccurredAtUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.CurrentCulture);
        EventTypeName = entity.EventType.ToString();
        Summary = entity.Summary;
        Details = entity.Details;
        StatusLabel = entity.Succeeded ? "OK" : "Alert";
    }

    public string OccurredAtLocal { get; }
    public string EventTypeName { get; }
    public string Summary { get; }
    public string? Details { get; }
    public string StatusLabel { get; }
}
