using System.Collections.ObjectModel;
using BioLock.Core.Entities;
using BioLock.Core.Enums;
using BioLock.Core.Exceptions;
using BioLock.Core.Interfaces;
using BioLock.Core.Models;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace BioLock.Desktop.ViewModels;

public sealed partial class SetupWizardViewModel(
    IUserSettingsRepository userSettingsRepository,
    ISecurityEventRepository securityEventRepository,
    IAuthenticationService authenticationService,
    IApplicationDiscoveryService discoveryService,
    IApplicationManagementService managementService,
    IStartupRegistrationService startupRegistrationService,
    TimeProvider timeProvider) : ObservableObject
{
    public Func<Task>? SetupCompletedAsync { get; set; }

    [ObservableProperty]
    private int _currentStep = 1;

    [ObservableProperty]
    private bool _launchAgentOnWindowsSignIn = true;

    [ObservableProperty]
    private bool _showSecurityNotifications = true;

    [ObservableProperty]
    private bool _hideSensitiveAppNamesInNotifications = true;

    [ObservableProperty]
    private int _defaultInactivityMinutes = 5;

    [ObservableProperty]
    private string _setupPassword = string.Empty;

    [ObservableProperty]
    private string _confirmSetupPassword = string.Empty;

    [ObservableProperty]
    private bool _isPasswordAlreadyConfigured;

    [ObservableProperty]
    private bool _isBusy;

    [ObservableProperty]
    private string? _errorMessage;

    public ObservableCollection<SelectableDiscoveredAppViewModel> DiscoveredApplications { get; } = [];

    [RelayCommand]
    public async Task InitializeAsync(CancellationToken cancellationToken = default)
    {
        ErrorMessage = null;
        UserSettings settings = await userSettingsRepository.GetOrCreateAsync(cancellationToken).ConfigureAwait(true);
        LaunchAgentOnWindowsSignIn = settings.LaunchAgentOnWindowsSignIn;
        ShowSecurityNotifications = settings.ShowSecurityNotifications;
        HideSensitiveAppNamesInNotifications = settings.HideSensitiveAppNamesInNotifications;
        DefaultInactivityMinutes = Math.Max(1, settings.DefaultInAppInactivitySeconds / 60);

        AuthenticationStatusSummary auth = await authenticationService.GetStatusAsync(cancellationToken).ConfigureAwait(true);
        IsPasswordAlreadyConfigured = auth.IsPasswordConfigured;
        SetupPassword = string.Empty;
        ConfirmSetupPassword = string.Empty;
    }

    [RelayCommand]
    public async Task NextStepAsync(CancellationToken cancellationToken = default)
    {
        ErrorMessage = null;

        if (CurrentStep == 2 && DefaultInactivityMinutes < 1)
        {
            ErrorMessage = "Default inactivity timeout must be at least 1 minute.";
            return;
        }

        if (CurrentStep == 3 && !IsPasswordAlreadyConfigured)
        {
            if (string.IsNullOrWhiteSpace(SetupPassword) || SetupPassword.Length < 8)
            {
                ErrorMessage = "Create a BioLock password of at least 8 characters to continue.";
                return;
            }

            if (!string.Equals(SetupPassword, ConfirmSetupPassword, StringComparison.Ordinal))
            {
                ErrorMessage = "Password and confirmation do not match.";
                return;
            }
        }

        if (CurrentStep < 4)
        {
            CurrentStep++;
            if (CurrentStep == 4 && DiscoveredApplications.Count == 0)
            {
                await LoadDiscoverableAppsAsync(cancellationToken).ConfigureAwait(true);
            }
        }
    }

    [RelayCommand]
    public void PreviousStep()
    {
        ErrorMessage = null;
        if (CurrentStep > 1)
        {
            CurrentStep--;
        }
    }

    [RelayCommand]
    public async Task CompleteSetupAsync(CancellationToken cancellationToken = default)
    {
        ErrorMessage = null;
        IsBusy = true;

        try
        {
            if (!IsPasswordAlreadyConfigured)
            {
                if (!string.Equals(SetupPassword, ConfirmSetupPassword, StringComparison.Ordinal))
                {
                    ErrorMessage = "Password and confirmation do not match.";
                    return;
                }

                await authenticationService.SetPasswordAsync(SetupPassword, null, cancellationToken).ConfigureAwait(true);
                IsPasswordAlreadyConfigured = true;
                SetupPassword = string.Empty;
                ConfirmSetupPassword = string.Empty;
            }

            int timeoutSeconds = Math.Clamp(DefaultInactivityMinutes, 1, 1440) * 60;
            UserSettings settings = await userSettingsRepository.GetOrCreateAsync(cancellationToken).ConfigureAwait(true);
            settings.LaunchAgentOnWindowsSignIn = LaunchAgentOnWindowsSignIn;
            settings.ShowSecurityNotifications = ShowSecurityNotifications;
            settings.HideSensitiveAppNamesInNotifications = HideSensitiveAppNamesInNotifications;
            settings.DefaultInAppInactivitySeconds = timeoutSeconds;
            settings.DefaultBackgroundInactivitySeconds = timeoutSeconds;
            settings.DefaultSystemInactivitySeconds = timeoutSeconds;
            settings.IsInitialSetupCompleted = true;

            await userSettingsRepository.SaveAsync(settings, cancellationToken).ConfigureAwait(true);
            startupRegistrationService.SetEnabled(LaunchAgentOnWindowsSignIn);

            foreach (SelectableDiscoveredAppViewModel item in DiscoveredApplications.Where(x => x.IsSelected && !x.IsAlreadyProtected))
            {
                try
                {
                    await managementService.RegisterApplicationAsync(item.ExecutablePath, item.DisplayName, cancellationToken)
                        .ConfigureAwait(true);
                }
                catch (BioLockException)
                {
                    // Skip duplicates or unavailable binaries during batch wizard registration.
                }
            }

            await securityEventRepository.AddAsync(new SecurityEvent
            {
                EventType = SecurityEventType.SetupCompleted,
                Summary = "Initial BioLock setup completed.",
                Succeeded = true,
                OccurredAtUtc = timeProvider.GetUtcNow()
            }, cancellationToken).ConfigureAwait(true);

            if (SetupCompletedAsync is not null)
            {
                await SetupCompletedAsync().ConfigureAwait(true);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            ErrorMessage = $"Unable to complete setup: {ex.Message}";
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task LoadDiscoverableAppsAsync(CancellationToken cancellationToken)
    {
        IsBusy = true;
        try
        {
            IReadOnlyList<DiscoveredApplication> discovered = await discoveryService.DiscoverAsync(cancellationToken).ConfigureAwait(true);
            DiscoveredApplications.Clear();
            foreach (DiscoveredApplication app in discovered.Take(50))
            {
                DiscoveredApplications.Add(new SelectableDiscoveredAppViewModel(app));
            }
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
}

public sealed partial class SelectableDiscoveredAppViewModel(DiscoveredApplication model) : ObservableObject
{
    public string DisplayName { get; } = model.DisplayName;
    public string ExecutablePath { get; } = model.ExecutablePath;
    public string? PublisherName { get; } = model.PublisherName;
    public bool IsAlreadyProtected { get; } = model.IsAlreadyProtected;
    public bool IsElevated { get; } = model.IsElevated;

    [ObservableProperty]
    private bool _isSelected = model.IsAlreadyProtected;
}
