using BioLock.Core.Entities;
using BioLock.Core.Interfaces;
using BioLock.Desktop.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace BioLock.Desktop.ViewModels;

public sealed partial class SettingsViewModel(
    IUserSettingsRepository userSettingsRepository,
    IStartupRegistrationService startupRegistrationService,
    WindowsLogonSetupHelper logonSetupHelper) : ObservableObject
{
    public event EventHandler? ReopenSetupRequested;

    [ObservableProperty]
    private bool _launchAgentOnWindowsSignIn;

    [ObservableProperty]
    private bool _showSecurityNotifications;

    [ObservableProperty]
    private bool _hideSensitiveAppNamesInNotifications;

    [ObservableProperty]
    private int _defaultInAppInactivityMinutes = 5;

    [ObservableProperty]
    private int _defaultBackgroundInactivityMinutes = 5;

    [ObservableProperty]
    private int _defaultSystemInactivityMinutes = 5;

    [ObservableProperty]
    private bool _isBusy;

    [ObservableProperty]
    private string? _statusMessage;

    [ObservableProperty]
    private string? _errorMessage;

    [ObservableProperty]
    private bool _isWindowsPhoneUnlockEnabled;

    [ObservableProperty]
    private string _windowsUsername = Environment.UserName;

    [ObservableProperty]
    private string _windowsPassword = string.Empty;

    public string ProductVersion { get; } = "1.0.0 (Windows 11 Home)";

    [RelayCommand]
    public async Task LoadAsync(CancellationToken cancellationToken = default)
    {
        ErrorMessage = null;
        StatusMessage = null;
        IsBusy = true;

        try
        {
            UserSettings settings = await userSettingsRepository.GetOrCreateAsync(cancellationToken).ConfigureAwait(true);
            LaunchAgentOnWindowsSignIn = settings.LaunchAgentOnWindowsSignIn;
            ShowSecurityNotifications = settings.ShowSecurityNotifications;
            HideSensitiveAppNamesInNotifications = settings.HideSensitiveAppNamesInNotifications;
            DefaultInAppInactivityMinutes = Math.Max(1, settings.DefaultInAppInactivitySeconds / 60);
            DefaultBackgroundInactivityMinutes = Math.Max(1, settings.DefaultBackgroundInactivitySeconds / 60);
            DefaultSystemInactivityMinutes = Math.Max(1, settings.DefaultSystemInactivitySeconds / 60);
            IsWindowsPhoneUnlockEnabled = WindowsLogonSetupHelper.IsConfigured();
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            ErrorMessage = $"Unable to load settings: {ex.Message}";
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand]
    public async Task SaveAsync(CancellationToken cancellationToken = default)
    {
        ErrorMessage = null;
        StatusMessage = null;

        if (DefaultInAppInactivityMinutes < 1 || DefaultBackgroundInactivityMinutes < 1 || DefaultSystemInactivityMinutes < 1)
        {
            ErrorMessage = "All inactivity timeout defaults must be at least 1 minute.";
            return;
        }

        IsBusy = true;
        try
        {
            UserSettings settings = await userSettingsRepository.GetOrCreateAsync(cancellationToken).ConfigureAwait(true);
            settings.LaunchAgentOnWindowsSignIn = LaunchAgentOnWindowsSignIn;
            settings.ShowSecurityNotifications = ShowSecurityNotifications;
            settings.HideSensitiveAppNamesInNotifications = HideSensitiveAppNamesInNotifications;
            settings.DefaultInAppInactivitySeconds = Math.Clamp(DefaultInAppInactivityMinutes, 1, 1440) * 60;
            settings.DefaultBackgroundInactivitySeconds = Math.Clamp(DefaultBackgroundInactivityMinutes, 1, 1440) * 60;
            settings.DefaultSystemInactivitySeconds = Math.Clamp(DefaultSystemInactivityMinutes, 1, 1440) * 60;

            await userSettingsRepository.SaveAsync(settings, cancellationToken).ConfigureAwait(true);
            startupRegistrationService.SetEnabled(LaunchAgentOnWindowsSignIn);
            StatusMessage = "Settings saved successfully.";
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            ErrorMessage = $"Unable to save settings: {ex.Message}";
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand]
    public void ReopenSetupWizard() => ReopenSetupRequested?.Invoke(this, EventArgs.Empty);

    [RelayCommand]
    public async Task EnableWindowsPhoneUnlockAsync(CancellationToken cancellationToken = default)
    {
        ErrorMessage = null;
        StatusMessage = null;
        IsBusy = true;
        try
        {
            (bool ok, string message) = await logonSetupHelper
                .EnableAsync(WindowsUsername, WindowsPassword, cancellationToken)
                .ConfigureAwait(true);

            WindowsPassword = string.Empty;
            IsWindowsPhoneUnlockEnabled = WindowsLogonSetupHelper.IsConfigured();
            if (ok)
            {
                StatusMessage = message;
            }
            else
            {
                ErrorMessage = message;
            }
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand]
    public async Task DisableWindowsPhoneUnlockAsync(CancellationToken cancellationToken = default)
    {
        ErrorMessage = null;
        StatusMessage = null;
        IsBusy = true;
        try
        {
            (bool ok, string message) = await WindowsLogonSetupHelper
                .DisableAsync(cancellationToken)
                .ConfigureAwait(true);

            IsWindowsPhoneUnlockEnabled = WindowsLogonSetupHelper.IsConfigured();
            if (ok)
            {
                StatusMessage = message;
            }
            else
            {
                ErrorMessage = message;
            }
        }
        finally
        {
            IsBusy = false;
        }
    }
}
