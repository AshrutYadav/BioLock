using System.Collections.ObjectModel;
using BioLock.Core.Entities;
using BioLock.Core.Exceptions;
using BioLock.Core.Interfaces;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace BioLock.Desktop.ViewModels;

public sealed partial class RelockSettingsViewModel(
    IProtectedApplicationRepository applicationRepository,
    IRelockConfigurationService relockConfigurationService) : ObservableObject
{
    public ObservableCollection<ProtectedApplication> Applications { get; } = [];

    [ObservableProperty]
    private bool _relockOnSessionLock = true;

    [ObservableProperty]
    private bool _relockOnAppExit = true;

    [ObservableProperty]
    private bool _enableInAppInactivity = true;

    [ObservableProperty]
    private int _inAppInactivityMinutes = 5;

    [ObservableProperty]
    private bool _enableBackgroundInactivity = true;

    [ObservableProperty]
    private int _backgroundInactivityMinutes = 5;

    [ObservableProperty]
    private bool _enableSystemInactivity = true;

    [ObservableProperty]
    private int _systemInactivityMinutes = 5;

    [ObservableProperty]
    private bool _hasApplications;

    [ObservableProperty]
    private string? _statusMessage;

    [ObservableProperty]
    private string? _errorMessage;

    public string InAppSummaryText => EnableInAppInactivity ? $"Relocks after {Math.Max(1, InAppInactivityMinutes)} min" : "Disabled";
    public string BackgroundSummaryText => EnableBackgroundInactivity ? $"Relocks after {Math.Max(1, BackgroundInactivityMinutes)} min" : "Disabled";
    public string SystemSummaryText => EnableSystemInactivity ? $"Relocks after {Math.Max(1, SystemInactivityMinutes)} min" : "Disabled";

    partial void OnEnableInAppInactivityChanged(bool value) => OnPropertyChanged(nameof(InAppSummaryText));
    partial void OnInAppInactivityMinutesChanged(int value) => OnPropertyChanged(nameof(InAppSummaryText));
    partial void OnEnableBackgroundInactivityChanged(bool value) => OnPropertyChanged(nameof(BackgroundSummaryText));
    partial void OnBackgroundInactivityMinutesChanged(int value) => OnPropertyChanged(nameof(BackgroundSummaryText));
    partial void OnEnableSystemInactivityChanged(bool value) => OnPropertyChanged(nameof(SystemSummaryText));
    partial void OnSystemInactivityMinutesChanged(int value) => OnPropertyChanged(nameof(SystemSummaryText));

    [RelayCommand]
    public async Task LoadAsync(CancellationToken cancellationToken = default)
    {
        ErrorMessage = null;

        IReadOnlyList<ProtectedApplication> list = await applicationRepository.GetAllAsync(cancellationToken).ConfigureAwait(true);
        Applications.Clear();
        foreach (ProtectedApplication app in list)
        {
            Applications.Add(app);
        }

        HasApplications = Applications.Count > 0;
        if (!HasApplications)
        {
            return;
        }

        ApplicationRelockSettings r = Applications.FirstOrDefault(a => a.RelockSettings is not null)?.RelockSettings
            ?? new ApplicationRelockSettings { ProtectedApplicationId = Applications[0].Id };

        RelockOnSessionLock = r.RelockOnSessionLock;
        RelockOnAppExit = r.RelockOnAppExit;

        EnableInAppInactivity = r.InAppInactivitySeconds is > 0;
        InAppInactivityMinutes = r.InAppInactivitySeconds is > 0 ? Math.Max(1, r.InAppInactivitySeconds.Value / 60) : 5;

        EnableBackgroundInactivity = r.BackgroundInactivitySeconds is > 0;
        BackgroundInactivityMinutes = r.BackgroundInactivitySeconds is > 0 ? Math.Max(1, r.BackgroundInactivitySeconds.Value / 60) : 5;

        EnableSystemInactivity = r.SystemInactivitySeconds is > 0;
        SystemInactivityMinutes = r.SystemInactivitySeconds is > 0 ? Math.Max(1, r.SystemInactivitySeconds.Value / 60) : 5;
    }

    [RelayCommand]
    public void SetInAppPreset(string minutesText)
    {
        if (int.TryParse(minutesText, out int m))
        {
            EnableInAppInactivity = true;
            InAppInactivityMinutes = m;
        }
    }

    [RelayCommand]
    public void SetBackgroundPreset(string minutesText)
    {
        if (int.TryParse(minutesText, out int m))
        {
            EnableBackgroundInactivity = true;
            BackgroundInactivityMinutes = m;
        }
    }

    [RelayCommand]
    public void SetSystemPreset(string minutesText)
    {
        if (int.TryParse(minutesText, out int m))
        {
            EnableSystemInactivity = true;
            SystemInactivityMinutes = m;
        }
    }

    [RelayCommand]
    public async Task SaveAsync(CancellationToken cancellationToken = default)
    {
        ErrorMessage = null;
        StatusMessage = null;

        if (Applications.Count == 0)
        {
            ErrorMessage = "Add at least one protected application first.";
            return;
        }

        try
        {
            var settings = new ApplicationRelockSettings
            {
                ProtectedApplicationId = Applications[0].Id,
                RelockOnSessionLock = RelockOnSessionLock,
                RelockOnAppExit = RelockOnAppExit,
                InAppInactivitySeconds = EnableInAppInactivity ? InAppInactivityMinutes * 60 : null,
                BackgroundInactivitySeconds = EnableBackgroundInactivity ? BackgroundInactivityMinutes * 60 : null,
                SystemInactivitySeconds = EnableSystemInactivity ? SystemInactivityMinutes * 60 : null
            };

            await relockConfigurationService.SaveRelockSettingsAsync(settings, cancellationToken).ConfigureAwait(true);
            await LoadAsync(cancellationToken).ConfigureAwait(true);
            StatusMessage = "Saved relock rules for all protected applications.";
        }
        catch (BioLockException ex)
        {
            ErrorMessage = ex.Message;
        }
    }
}
