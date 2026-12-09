using System.Collections.ObjectModel;
using System.IO;
using BioLock.Core.Enums;
using BioLock.Core.Exceptions;
using BioLock.Core.Interfaces;
using BioLock.Core.Models;
using BioLock.Desktop.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace BioLock.Desktop.ViewModels;

public sealed partial class AddApplicationViewModel(
    IApplicationDiscoveryService discoveryService,
    IApplicationManagementService managementService,
    IFilePickerService filePickerService) : ObservableObject
{
    private List<DiscoveredApplication> _allDiscovered = [];

    public event EventHandler? ApplicationRegistered;

    [ObservableProperty]
    private string _searchQuery = string.Empty;

    [ObservableProperty]
    private string _manualExecutablePath = string.Empty;

    [ObservableProperty]
    private string _customDisplayName = string.Empty;

    [ObservableProperty]
    private bool _showRunningOnly;

    [ObservableProperty]
    private bool _isBusy;

    [ObservableProperty]
    private string? _statusMessage;

    [ObservableProperty]
    private string? _errorMessage;

    public ObservableCollection<DiscoveredApplicationItemViewModel> DiscoveredApplications { get; } = [];

    partial void OnSearchQueryChanged(string value) => ApplyFilter();
    partial void OnShowRunningOnlyChanged(bool value) => ApplyFilter();

    [RelayCommand]
    public async Task DiscoverAsync(CancellationToken cancellationToken = default)
    {
        ErrorMessage = null;
        IsBusy = true;
        try
        {
            IReadOnlyList<DiscoveredApplication> discovered =
                await discoveryService.DiscoverAsync(cancellationToken).ConfigureAwait(true);
            _allDiscovered = [.. discovered];
            ApplyFilter();
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            ErrorMessage = $"Application discovery failed: {ex.Message}";
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand]
    public void BrowseExecutable()
    {
        ErrorMessage = null;
        string? picked = filePickerService.PickExecutableFile();
        if (!string.IsNullOrWhiteSpace(picked))
        {
            ManualExecutablePath = picked;
            if (string.IsNullOrWhiteSpace(CustomDisplayName))
            {
                CustomDisplayName = Path.GetFileNameWithoutExtension(picked);
            }
        }
    }

    [RelayCommand]
    public async Task RegisterManualAsync(CancellationToken cancellationToken = default)
    {
        await RegisterPathAsync(ManualExecutablePath, CustomDisplayName, cancellationToken).ConfigureAwait(true);
        if (ErrorMessage is null)
        {
            ManualExecutablePath = string.Empty;
            CustomDisplayName = string.Empty;
        }
    }

    [RelayCommand]
    public async Task RegisterDiscoveredAsync(DiscoveredApplicationItemViewModel? item, CancellationToken cancellationToken = default)
    {
        if (item is null)
        {
            return;
        }

        await RegisterPathAsync(item.ExecutablePath, item.DisplayName, cancellationToken).ConfigureAwait(true);
    }

    private async Task RegisterPathAsync(string executablePath, string? displayName, CancellationToken cancellationToken)
    {
        ErrorMessage = null;
        StatusMessage = null;

        try
        {
            Core.Entities.ProtectedApplication created =
                await managementService.RegisterApplicationAsync(executablePath, displayName, cancellationToken).ConfigureAwait(true);
            StatusMessage = $"Added '{created.DisplayName}' to BioLock protection.";
            await DiscoverAsync(cancellationToken).ConfigureAwait(true);
            ApplicationRegistered?.Invoke(this, EventArgs.Empty);
        }
        catch (BioLockException ex)
        {
            ErrorMessage = ex.Message;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            ErrorMessage = $"Unable to register application: {ex.Message}";
        }
    }

    private void ApplyFilter()
    {
        string filter = SearchQuery.Trim();
        IEnumerable<DiscoveredApplication> items = _allDiscovered;

        if (ShowRunningOnly)
        {
            items = items.Where(x => x.Source == ApplicationDiscoverySource.RunningProcess);
        }

        if (!string.IsNullOrEmpty(filter))
        {
            items = items.Where(x =>
                x.DisplayName.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                x.ExecutablePath.Contains(filter, StringComparison.OrdinalIgnoreCase));
        }

        DiscoveredApplications.Clear();
        foreach (DiscoveredApplication app in items)
        {
            DiscoveredApplications.Add(new DiscoveredApplicationItemViewModel(app));
        }
    }
}

public sealed class DiscoveredApplicationItemViewModel(DiscoveredApplication model)
{
    public string DisplayName { get; } = model.DisplayName;
    public string ExecutablePath { get; } = model.ExecutablePath;
    public string SourceBadge { get; } = model.Source == ApplicationDiscoverySource.RunningProcess ? "Running" : "Installed";
    public string PublisherDisplay { get; } = string.IsNullOrWhiteSpace(model.PublisherName) ? "Unknown publisher" : model.PublisherName;
    public bool IsAlreadyProtected { get; } = model.IsAlreadyProtected;
    public bool CanAdd { get; } = !model.IsAlreadyProtected;
    public bool IsElevated { get; } = model.IsElevated;
    public string ActionLabel { get; } = model.IsAlreadyProtected ? "Protected" : "Protect";
}
