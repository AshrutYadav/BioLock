using BioLock.Core.Enums;
using BioLock.Core.Interfaces;
using BioLock.Desktop;
using BioLock.Desktop.ViewModels;
using BioLock.Storage.Context;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Xunit;

namespace BioLock.Integration.Tests;

public sealed class DesktopWorkflowIntegrationTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _dbPath;
    private readonly string _sampleExePath;

    public DesktopWorkflowIntegrationTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"BioLock_DesktopTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
        _dbPath = Path.Combine(_tempDir, "desktop_test.db");
        _sampleExePath = Path.Combine(_tempDir, "TestTarget.exe");
        File.WriteAllBytes(_sampleExePath, [0x4D, 0x5A, 0x90, 0x00]);
    }

    [Fact]
    public async Task DesktopHost_CompletesSetupWizardRegistersAppUpdatesSettingsAndAuditLogs()
    {
        using IHost host = App.BuildHost([], _dbPath);
        using IServiceScope scope = host.Services.CreateScope();

        BioLockDbContext db = scope.ServiceProvider.GetRequiredService<BioLockDbContext>();
        await db.Database.MigrateAsync();

        MainWindowViewModel shell = scope.ServiceProvider.GetRequiredService<MainWindowViewModel>();
        await shell.InitializeAsync();

        Assert.Equal("Setup", shell.CurrentRoute);
        Assert.False(shell.IsNavigationVisible);

        shell.SetupWizard.LaunchAgentOnWindowsSignIn = false;
        shell.SetupWizard.DefaultInactivityMinutes = 10;
        shell.SetupWizard.SetupPassword = "DesktopTestPassword!1";
        shell.SetupWizard.ConfirmSetupPassword = "DesktopTestPassword!1";
        await shell.SetupWizard.CompleteSetupAsync();

        Assert.True(shell.IsNavigationVisible);
        Assert.Equal("Dashboard", shell.CurrentRoute);

        await shell.NavigateAsync("Authentication");
        Assert.True(shell.Authentication.IsPasswordConfigured);

        shell.Authentication.CurrentCredentialForPin = "DesktopTestPassword!1";
        shell.Authentication.NewPin = "4829";
        shell.Authentication.ConfirmPin = "4829";
        await shell.Authentication.SavePinAsync();
        Assert.True(shell.Authentication.IsPinConfigured);

        UnlockPromptViewModel promptVm = scope.ServiceProvider.GetRequiredService<UnlockPromptViewModel>();
        await promptVm.InitializeAsync();
        Assert.True(promptVm.IsPasswordEnabled);
        Assert.True(promptVm.IsPinEnabled);

        bool promptUnlocked = false;
        promptVm.Completed += (_, ok) => promptUnlocked = ok;
        promptVm.PinInput = "4829";
        await promptVm.SubmitPinAsync();
        Assert.True(promptUnlocked);

        IApplicationManagementService management = scope.ServiceProvider.GetRequiredService<IApplicationManagementService>();
        await management.RegisterApplicationAsync(_sampleExePath, "Test Target");

        await shell.NavigateAsync("Applications");
        ProtectedApplicationItemViewModel item = Assert.Single(shell.Applications.Applications);
        Assert.Equal("Test Target", item.DisplayName);
        Assert.Equal(ProtectionStatus.Locked, item.CurrentStatus);

        await shell.Applications.ToggleProtectionAsync(item);
        Assert.Equal(ProtectionStatus.Disabled, Assert.Single(shell.Applications.Applications).CurrentStatus);

        await shell.NavigateAsync("Settings");
        shell.Settings.DefaultInAppInactivityMinutes = 15;
        await shell.Settings.SaveAsync();
        Assert.Equal("Settings saved successfully.", shell.Settings.StatusMessage);

        await shell.NavigateAsync("RelockSettings");
        Assert.True(shell.RelockSettings.HasApplications);
        shell.RelockSettings.SetInAppPreset("1");
        shell.RelockSettings.SetBackgroundPreset("10");
        shell.RelockSettings.SetSystemPreset("30");
        await shell.RelockSettings.SaveAsync();
        Assert.Contains("Saved relock rules", shell.RelockSettings.StatusMessage, StringComparison.Ordinal);

        await shell.NavigateAsync("Recovery");
        shell.Recovery.CurrentPasswordForGeneration = "DesktopTestPassword!1";
        await shell.Recovery.GenerateRecoveryMaterialAsync();
        Assert.True(shell.Recovery.HasDisplayedRecoveryMaterial);
        Assert.Equal(10, shell.Recovery.DisplayedBackupCodes.Count);
        shell.Recovery.UserCheckedSafeStorage = true;
        await shell.Recovery.ConfirmStoredAsync();
        Assert.True(shell.Recovery.IsRecoveryKeyConfirmed);

        await shell.NavigateAsync("Security");
        Assert.True(shell.Security.Events.Count >= 3);
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_tempDir))
        {
            try { Directory.Delete(_tempDir, recursive: true); } catch { }
        }
    }
}
