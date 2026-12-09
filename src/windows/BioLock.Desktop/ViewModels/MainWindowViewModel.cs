using BioLock.Core.Entities;
using BioLock.Core.Interfaces;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace BioLock.Desktop.ViewModels;

public sealed partial class MainWindowViewModel : ObservableObject
{
    private readonly IUserSettingsRepository _userSettingsRepository;

    public MainWindowViewModel(
        IUserSettingsRepository userSettingsRepository,
        SetupWizardViewModel setupWizardViewModel,
        DashboardViewModel dashboardViewModel,
        ApplicationsViewModel applicationsViewModel,
        AddApplicationViewModel addApplicationViewModel,
        AuthenticationViewModel authenticationViewModel,
        RelockSettingsViewModel relockSettingsViewModel,
        RecoveryViewModel recoveryViewModel,
        SecurityViewModel securityViewModel,
        SettingsViewModel settingsViewModel)
    {
        _userSettingsRepository = userSettingsRepository;
        SetupWizard = setupWizardViewModel;
        Dashboard = dashboardViewModel;
        Applications = applicationsViewModel;
        AddApplication = addApplicationViewModel;
        Authentication = authenticationViewModel;
        RelockSettings = relockSettingsViewModel;
        Recovery = recoveryViewModel;
        Security = securityViewModel;
        Settings = settingsViewModel;

        SetupWizard.SetupCompletedAsync = async () =>
        {
            IsNavigationVisible = true;
            await NavigateAsync("Dashboard").ConfigureAwait(true);
        };
        Dashboard.NavigationRequested += async (_, route) => await NavigateAsync(route).ConfigureAwait(true);
        Applications.AddApplicationRequested += async (_, _) => await NavigateAsync("AddApplication").ConfigureAwait(true);
        Settings.ReopenSetupRequested += async (_, _) =>
        {
            IsNavigationVisible = false;
            await SetupWizard.InitializeAsync().ConfigureAwait(true);
            CurrentRoute = "Setup";
            CurrentPageTitle = "Initial Setup";
            CurrentViewModel = SetupWizard;
        };
        Dashboard.PropertyChanged += (_, args) =>
        {
            if (args.PropertyName is nameof(DashboardViewModel.WarningApplicationsCount) or nameof(DashboardViewModel.IsAgentOnline))
            {
                OnPropertyChanged(nameof(HasAttentionNotifications));
                OnPropertyChanged(nameof(AttentionCount));
            }
        };
    }

    public SetupWizardViewModel SetupWizard { get; }
    public DashboardViewModel Dashboard { get; }
    public ApplicationsViewModel Applications { get; }
    public AddApplicationViewModel AddApplication { get; }
    public AuthenticationViewModel Authentication { get; }
    public RelockSettingsViewModel RelockSettings { get; }
    public RecoveryViewModel Recovery { get; }
    public SecurityViewModel Security { get; }
    public SettingsViewModel Settings { get; }

    [ObservableProperty]
    private string _applicationTitle = "BioLock";

    [ObservableProperty]
    private ObservableObject? _currentViewModel;

    [ObservableProperty]
    private string _currentRoute = "Dashboard";

    [ObservableProperty]
    private string _currentPageTitle = "Dashboard";

    [ObservableProperty]
    private bool _isNavigationVisible = true;

    [ObservableProperty]
    private string _productVersionDisplay = "v1.0.0";

    public bool HasAttentionNotifications => Dashboard.WarningApplicationsCount > 0;
    public int AttentionCount => Dashboard.WarningApplicationsCount;

    [RelayCommand]
    public async Task InitializeAsync(CancellationToken cancellationToken = default)
    {
        UserSettings settings = await _userSettingsRepository.GetOrCreateAsync(cancellationToken).ConfigureAwait(true);
        if (!settings.IsInitialSetupCompleted)
        {
            IsNavigationVisible = false;
            CurrentRoute = "Setup";
            CurrentPageTitle = "Initial Setup";
            await SetupWizard.InitializeAsync(cancellationToken).ConfigureAwait(true);
            CurrentViewModel = SetupWizard;
            return;
        }

        IsNavigationVisible = true;
        await NavigateAsync("Dashboard", cancellationToken).ConfigureAwait(true);
    }

    [RelayCommand]
    public async Task NavigateAsync(string? route, CancellationToken cancellationToken = default)
    {
        string target = string.IsNullOrWhiteSpace(route) ? "Dashboard" : route;
        CurrentRoute = target;

        switch (target)
        {
            case "Dashboard":
                CurrentPageTitle = "Dashboard";
                CurrentViewModel = Dashboard;
                await Dashboard.RefreshAsync(cancellationToken).ConfigureAwait(true);
                break;

            case "Applications":
                CurrentPageTitle = "Protected Applications";
                CurrentViewModel = Applications;
                await Applications.LoadAsync(cancellationToken).ConfigureAwait(true);
                break;

            case "AddApplication":
                CurrentPageTitle = "Add Application";
                CurrentViewModel = AddApplication;
                await AddApplication.DiscoverAsync(cancellationToken).ConfigureAwait(true);
                break;

            case "Authentication":
                CurrentPageTitle = "Authentication";
                CurrentViewModel = Authentication;
                await Authentication.LoadAsync(cancellationToken).ConfigureAwait(true);
                break;

            case "RelockSettings":
                CurrentPageTitle = "Relock Rules";
                CurrentViewModel = RelockSettings;
                await RelockSettings.LoadAsync(cancellationToken).ConfigureAwait(true);
                break;

            case "Recovery":
                CurrentPageTitle = "Recovery & Backup Access";
                CurrentViewModel = Recovery;
                await Recovery.LoadAsync(cancellationToken).ConfigureAwait(true);
                break;

            case "Security":
                CurrentPageTitle = "Security & Audit Logs";
                CurrentViewModel = Security;
                await Security.LoadAsync(cancellationToken).ConfigureAwait(true);
                break;

            case "Settings":
                CurrentPageTitle = "Settings & About";
                CurrentViewModel = Settings;
                await Settings.LoadAsync(cancellationToken).ConfigureAwait(true);
                break;
        }
    }
}
