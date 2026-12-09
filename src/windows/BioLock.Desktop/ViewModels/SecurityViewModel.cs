using System.Collections.ObjectModel;
using BioLock.Core.Entities;
using BioLock.Core.Enums;
using BioLock.Core.Interfaces;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace BioLock.Desktop.ViewModels;

public sealed partial class SecurityViewModel(ISecurityEventRepository securityEventRepository) : ObservableObject
{
    private List<SecurityEvent> _allEvents = [];

    [ObservableProperty]
    private string _searchQuery = string.Empty;

    [ObservableProperty]
    private string _selectedFilter = "All";

    [ObservableProperty]
    private bool _isBusy;

    [ObservableProperty]
    private string? _errorMessage;

    public ObservableCollection<SecurityEventItemViewModel> Events { get; } = [];

    partial void OnSearchQueryChanged(string value) => ApplyFilter();
    partial void OnSelectedFilterChanged(string value) => ApplyFilter();

    [RelayCommand]
    public void SetFilter(string filter) =>
        SelectedFilter = string.IsNullOrWhiteSpace(filter) ? "All" : filter;

    [RelayCommand]
    public async Task LoadAsync(CancellationToken cancellationToken = default)
    {
        ErrorMessage = null;
        IsBusy = true;
        try
        {
            IReadOnlyList<SecurityEvent> recent = await securityEventRepository.GetRecentAsync(200, cancellationToken).ConfigureAwait(true);
            _allEvents = [.. recent];
            ApplyFilter();
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            ErrorMessage = $"Unable to load audit log records: {ex.Message}";
        }
        finally
        {
            IsBusy = false;
        }
    }

    private void ApplyFilter()
    {
        string filter = SearchQuery.Trim();
        IEnumerable<SecurityEvent> items = _allEvents;

        items = SelectedFilter switch
        {
            "Alerts" => items.Where(e =>
                !e.Succeeded ||
                e.EventType is SecurityEventType.AuthenticationFailed
                    or SecurityEventType.AuthenticationRateLimited
                    or SecurityEventType.EnforcementFailure
                    or SecurityEventType.ElevationBoundaryBlocked
                    or SecurityEventType.ApplicationHashMismatch),
            "Auth" => items.Where(e => e.EventType is SecurityEventType.AuthenticationSucceeded
                or SecurityEventType.AuthenticationFailed
                or SecurityEventType.AuthenticationRateLimited
                or SecurityEventType.CredentialsRotated
                or SecurityEventType.RecoveryKeyUsed
                or SecurityEventType.BackupCodeUsed),
            "Lifecycle" => items.Where(e => e.EventType is SecurityEventType.AgentStarted
                or SecurityEventType.AgentStopped
                or SecurityEventType.ApplicationAdded
                or SecurityEventType.ApplicationRemoved
                or SecurityEventType.ApplicationLocked
                or SecurityEventType.ApplicationUnlocked
                or SecurityEventType.SetupCompleted
                or SecurityEventType.CrashRecoveryResumedProcess),
            _ => items
        };

        if (!string.IsNullOrEmpty(filter))
        {
            items = items.Where(e =>
                e.Summary.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                e.EventType.ToString().Contains(filter, StringComparison.OrdinalIgnoreCase));
        }

        Events.Clear();
        foreach (SecurityEvent ev in items)
        {
            Events.Add(new SecurityEventItemViewModel(ev));
        }
    }
}
