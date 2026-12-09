using System.Collections.ObjectModel;
using BioLock.Core.Entities;
using BioLock.Core.Enums;
using BioLock.Core.Exceptions;
using BioLock.Core.Interfaces;
using BioLock.Desktop.Services;
using BioLock.Protocol.Messages;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace BioLock.Desktop.ViewModels;

public sealed partial class ApplicationsViewModel(
    IApplicationManagementService managementService,
    IFilePickerService filePickerService,
    IAgentIpcClient ipcClient,
    IConfirmationDialogService confirmationDialogService) : ObservableObject
{
    private List<ProtectedApplication> _allApplications = [];

    public event EventHandler? AddApplicationRequested;

    [ObservableProperty]
    private string _searchQuery = string.Empty;

    [ObservableProperty]
    private string _selectedStatusFilter = "All";

    [ObservableProperty]
    private bool _isBusy;

    [ObservableProperty]
    private int _totalCount;

    [ObservableProperty]
    private string? _statusMessage;

    [ObservableProperty]
    private string? _errorMessage;

    public ObservableCollection<ProtectedApplicationItemViewModel> Applications { get; } = [];

    partial void OnSearchQueryChanged(string value) => ApplyFilter();
    partial void OnSelectedStatusFilterChanged(string value) => ApplyFilter();

    [RelayCommand]
    public void SetStatusFilter(string filter) =>
        SelectedStatusFilter = string.IsNullOrWhiteSpace(filter) ? "All" : filter;

    [RelayCommand]
    public async Task LoadAsync(CancellationToken cancellationToken = default)
    {
        ErrorMessage = null;
        IsBusy = true;
        try
        {
            IReadOnlyList<ProtectedApplication> apps =
                await managementService.GetApplicationsWithHealthCheckAsync(cancellationToken).ConfigureAwait(true);
            _allApplications = [.. apps];
            TotalCount = _allApplications.Count;
            ApplyFilter();
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            ErrorMessage = $"Failed to load protected applications: {ex.Message}";
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand]
    public async Task ToggleProtectionAsync(ProtectedApplicationItemViewModel? item, CancellationToken cancellationToken = default)
    {
        if (item is null)
        {
            return;
        }

        ErrorMessage = null;
        StatusMessage = null;

        bool targetState = !item.IsEnabled;
        if (!targetState)
        {
            bool confirmed = await confirmationDialogService.ConfirmAsync(
                $"Disable protection for {item.DisplayName}?",
                "BioLock will stop prompting for authentication when this application launches until you enable protection again.",
                "Disable Protection",
                isDestructive: false).ConfigureAwait(true);
            if (!confirmed)
            {
                return;
            }
        }

        try
        {
            await managementService.SetProtectionEnabledAsync(item.Id, targetState, cancellationToken).ConfigureAwait(true);
            StatusMessage = $"{item.DisplayName} protection {(targetState ? "enabled" : "disabled")}.";
            await LoadAsync(cancellationToken).ConfigureAwait(true);
        }
        catch (BioLockException ex)
        {
            ErrorMessage = ex.Message;
        }
    }

    [RelayCommand]
    public async Task RelocateExecutableAsync(ProtectedApplicationItemViewModel? item, CancellationToken cancellationToken = default)
    {
        if (item is null)
        {
            return;
        }

        ErrorMessage = null;
        StatusMessage = null;
        string? newPath = filePickerService.PickExecutableFile();
        if (string.IsNullOrWhiteSpace(newPath))
        {
            return;
        }

        try
        {
            await managementService.RelocateApplicationAsync(item.Id, newPath, cancellationToken).ConfigureAwait(true);
            StatusMessage = $"Updated executable path for {item.DisplayName}.";
            await LoadAsync(cancellationToken).ConfigureAwait(true);
        }
        catch (BioLockException ex)
        {
            ErrorMessage = ex.Message;
        }
    }

    [RelayCommand]
    public async Task RemoveApplicationAsync(ProtectedApplicationItemViewModel? item, CancellationToken cancellationToken = default)
    {
        if (item is null)
        {
            return;
        }

        ErrorMessage = null;
        StatusMessage = null;

        bool confirmed = await confirmationDialogService.ConfirmAsync(
            $"Remove {item.DisplayName}?",
            "BioLock will remove this application and its automatic relocking rules from protection. The application itself will not be uninstalled.",
            "Remove Application",
            isDestructive: true).ConfigureAwait(true);
        if (!confirmed)
        {
            return;
        }

        try
        {
            await managementService.RemoveApplicationAsync(item.Id, cancellationToken).ConfigureAwait(true);
            StatusMessage = $"Removed {item.DisplayName} from protected applications.";
            await LoadAsync(cancellationToken).ConfigureAwait(true);
        }
        catch (BioLockException ex)
        {
            ErrorMessage = ex.Message;
        }
    }

    [RelayCommand]
    public async Task LockNowAsync(ProtectedApplicationItemViewModel? item, CancellationToken cancellationToken = default)
    {
        if (item is null || !item.IsEnabled)
        {
            return;
        }

        ErrorMessage = null;
        StatusMessage = null;
        IpcResponse response = await ipcClient.SendAsync(
            IpcRequest.Create(IpcCommandType.LockApplication, item.Id),
            TimeSpan.FromSeconds(2),
            cancellationToken).ConfigureAwait(true);

        if (response.Succeeded)
        {
            StatusMessage = $"Locked {item.DisplayName}.";
            await LoadAsync(cancellationToken).ConfigureAwait(true);
        }
        else
        {
            ErrorMessage = response.Message ?? "Agent unavailable to lock application.";
        }
    }

    [RelayCommand]
    public void RequestAddApplication() => AddApplicationRequested?.Invoke(this, EventArgs.Empty);

    private void ApplyFilter()
    {
        string filter = SearchQuery.Trim();
        IEnumerable<ProtectedApplication> filtered = _allApplications;

        filtered = SelectedStatusFilter switch
        {
            "Protected" => filtered.Where(a => a.IsEnabled && a.CurrentStatus != ProtectionStatus.MissingExecutable),
            "Disabled" => filtered.Where(a => !a.IsEnabled || a.CurrentStatus == ProtectionStatus.Disabled),
            "Attention" => filtered.Where(a => a.CurrentStatus is ProtectionStatus.MissingExecutable or ProtectionStatus.ElevationUnsupported),
            _ => filtered
        };

        if (!string.IsNullOrEmpty(filter))
        {
            filtered = filtered.Where(a =>
                a.DisplayName.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                a.ExecutablePath.Contains(filter, StringComparison.OrdinalIgnoreCase));
        }

        Applications.Clear();
        foreach (ProtectedApplication app in filtered)
        {
            Applications.Add(new ProtectedApplicationItemViewModel(app));
        }
    }
}

public sealed class ProtectedApplicationItemViewModel(ProtectedApplication entity)
{
    public Guid Id { get; } = entity.Id;
    public string DisplayName { get; } = entity.DisplayName;
    public string ExecutablePath { get; } = entity.ExecutablePath;
    public string PublisherDisplay { get; } = string.IsNullOrWhiteSpace(entity.PublisherName) ? "Unknown publisher" : entity.PublisherName;
    public string Sha256Preview { get; } = string.IsNullOrWhiteSpace(entity.ExecutableSha256)
        ? "Hash unavailable"
        : $"SHA-256: {entity.ExecutableSha256[..Math.Min(16, entity.ExecutableSha256.Length)]}...";
    public bool IsEnabled { get; } = entity.IsEnabled;
    public string ToggleActionLabel { get; } = entity.IsEnabled ? "Disable" : "Enable";
    public ProtectionStatus CurrentStatus { get; } = entity.CurrentStatus;
    public bool IsMissingExecutable { get; } = entity.CurrentStatus == ProtectionStatus.MissingExecutable;
}
