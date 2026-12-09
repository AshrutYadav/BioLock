using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Text.Json;
using System.Windows;
using BioLock.Agent;
using BioLock.Agent.Communication;
using BioLock.Agent.Enforcement;
using BioLock.Core.Enums;
using BioLock.Core.Interfaces;
using BioLock.Core.Models;
using BioLock.Desktop;
using BioLock.Desktop.Services;
using BioLock.Desktop.ViewModels;
using BioLock.Desktop.Views;
using BioLock.Protocol.Messages;
using BioLock.Storage.Context;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Xunit;

namespace BioLock.EndToEnd.Tests;

public sealed class EndToEndWorkflowTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _dbPath;
    private readonly string _targetExePath;

    public EndToEndWorkflowTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"BioLock_E2E_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
        _dbPath = Path.Combine(_tempDir, "e2e.db");
        _targetExePath = Path.Combine(_tempDir, "E2ETarget.exe");
        File.WriteAllBytes(_targetExePath, [0x4D, 0x5A, 0x90, 0x00]);
    }

    [Fact]
    public async Task FullLifecycle_SetupProtectLockUnlockRecoverAndRelock_WorksEndToEnd()
    {
        using IHost agentHost = AgentHost.BuildHost([], _dbPath);
        await AgentHost.InitializeDatabaseAsync(agentHost.Services);

        using IHost desktopHost = App.BuildHost([], _dbPath);

        // 1. Setup Wizard + Password + Recovery Setup on Desktop
        using (IServiceScope desktopScope = desktopHost.Services.CreateScope())
        {
            MainWindowViewModel shell = desktopScope.ServiceProvider.GetRequiredService<MainWindowViewModel>();
            await shell.InitializeAsync();
            Assert.Equal("Setup", shell.CurrentRoute);

            shell.SetupWizard.LaunchAgentOnWindowsSignIn = false;
            shell.SetupWizard.SetupPassword = "E2EInitialPassword!1";
            shell.SetupWizard.ConfirmSetupPassword = "E2EInitialPassword!1";
            await shell.SetupWizard.CompleteSetupAsync();
            Assert.Equal("Dashboard", shell.CurrentRoute);

            IApplicationManagementService appMgmt = desktopScope.ServiceProvider.GetRequiredService<IApplicationManagementService>();
            var registered = await appMgmt.RegisterApplicationAsync(_targetExePath, "E2E App");

            await shell.NavigateAsync("Recovery");
            shell.Recovery.CurrentPasswordForGeneration = "E2EInitialPassword!1";
            await shell.Recovery.GenerateRecoveryMaterialAsync();
            string masterKey = shell.Recovery.DisplayedMasterRecoveryKey!;
            shell.Recovery.UserCheckedSafeStorage = true;
            await shell.Recovery.ConfirmStoredAsync();

            // 2. Agent reloads policies and verifies live IPC Lock/Unlock flow
            IpcCommandDispatcher dispatcher = agentHost.Services.GetRequiredService<IpcCommandDispatcher>();
            IpcResponse reload = await RoundTripAsync(dispatcher, IpcRequest.Create(IpcCommandType.ReloadPolicies));
            Assert.True(reload.Succeeded);

            IpcResponse unlock = await RoundTripAsync(
                dispatcher,
                IpcRequest.Create(
                    IpcCommandType.UnlockApplication,
                    registered.Id,
                    JsonSerializer.Serialize(new UnlockApplicationPayload(registered.Id, AuthenticationMethodType.Password, "E2EInitialPassword!1"))));
            Assert.True(unlock.Succeeded);

            IProtectedApplicationRepository repo = desktopScope.ServiceProvider.GetRequiredService<IProtectedApplicationRepository>();
            Assert.Equal(ProtectionStatus.Unlocked, (await repo.GetByIdAsync(registered.Id))!.CurrentStatus);

            // 3. Recover forgotten password -> relocks protected applications
            await shell.NavigateAsync("Recovery");
            shell.Recovery.RecoveryKeyInput = masterKey;
            await shell.Recovery.AuthorizeWithRecoveryKeyAsync();
            Assert.True(shell.Recovery.IsRecoveryAuthorized);

            shell.Recovery.NewPassword = "E2ERecoveredPassword!2";
            shell.Recovery.ConfirmNewPassword = "E2ERecoveredPassword!2";
            await shell.Recovery.CompletePasswordResetAsync();

            Assert.Equal(ProtectionStatus.Locked, (await repo.GetByIdAsync(registered.Id))!.CurrentStatus);
        }
    }

    [Fact]
    public async Task WpfViews_InstantiateAndBindCleanlyOnStaThread()
    {
        Exception? uiFailure = null;
        var done = new ManualResetEventSlim(false);

        var thread = new Thread(() =>
        {
            try
            {
                Application wpfApp = Application.Current ?? new Application();

                wpfApp.Resources.MergedDictionaries.Add(new ResourceDictionary
                {
                    Source = new Uri("pack://application:,,,/BioLock.Desktop;component/Themes/DesignTokens.xaml", UriKind.Absolute)
                });
                wpfApp.Resources.MergedDictionaries.Add(new ResourceDictionary
                {
                    Source = new Uri("pack://application:,,,/BioLock.Desktop;component/Themes/SharedControls.xaml", UriKind.Absolute)
                });
                wpfApp.Resources.Add("BoolToVisibilityConverter", new Desktop.Converters.BoolToVisibilityConverter());
                wpfApp.Resources.Add("InverseBoolToVisibilityConverter", new Desktop.Converters.InverseBoolToVisibilityConverter());
                wpfApp.Resources.Add("NullOrEmptyToVisibilityConverter", new Desktop.Converters.NullOrEmptyToVisibilityConverter());
                wpfApp.Resources.Add("NullToVisibilityConverter", new Desktop.Converters.NullToVisibilityConverter());
                wpfApp.Resources.Add("CountToZeroVisibilityConverter", new Desktop.Converters.CountToZeroVisibilityConverter());
                wpfApp.Resources.Add("RouteActiveTagConverter", new Desktop.Converters.RouteActiveTagConverter());
                wpfApp.Resources.Add("ProtectionStatusToTextConverter", new Desktop.Converters.ProtectionStatusToTextConverter());
                wpfApp.Resources.Add("ProtectionStatusToBrushConverter", new Desktop.Converters.ProtectionStatusToBrushConverter());
                wpfApp.Resources.Add("ProtectionStatusToSubtleBrushConverter", new Desktop.Converters.ProtectionStatusToSubtleBrushConverter());
                wpfApp.Resources.Add("ExecutablePathToIconConverter", new Desktop.Converters.ExecutablePathToIconConverter());

                using IHost desktopHost = App.BuildHost([], _dbPath);
                using IServiceScope scope = desktopHost.Services.CreateScope();
                scope.ServiceProvider.GetRequiredService<BioLockDbContext>().Database.Migrate();

                MainWindowViewModel shell = scope.ServiceProvider.GetRequiredService<MainWindowViewModel>();
                _ = new SetupWizardView { DataContext = shell.SetupWizard };
                _ = new DashboardView { DataContext = shell.Dashboard };
                _ = new ApplicationsView { DataContext = shell.Applications };
                _ = new AddApplicationView { DataContext = shell.AddApplication };
                _ = new AuthenticationView { DataContext = shell.Authentication };
                _ = new RelockSettingsView { DataContext = shell.RelockSettings };
                _ = new RecoveryView { DataContext = shell.Recovery };
                _ = new SecurityView { DataContext = shell.Security };
                _ = new SettingsView { DataContext = shell.Settings };
                _ = new MainWindow(shell);
                _ = new UnlockPromptWindow(scope.ServiceProvider.GetRequiredService<UnlockPromptViewModel>());
                _ = new ConfirmDialogWindow("Test Title", "Test Message", "Confirm", isDestructive: true);

                var qrMatrix = BioLock.Protocol.Companion.QrCodeGenerator.Generate("{\"version\":\"1.0\"}");
                var qrBitmap = BioLock.Desktop.Services.QrCodeImageRenderer.Render(qrMatrix);
                Assert.True(qrBitmap.IsFrozen);
                Assert.True(qrBitmap.PixelWidth >= 200);
            }
            catch (Exception ex)
            {
                uiFailure = ex;
            }
            finally
            {
                done.Set();
            }
        });

        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        done.Wait(TimeSpan.FromSeconds(15));
        await Task.CompletedTask;

        Assert.Null(uiFailure);
    }

    private static async Task<IpcResponse> RoundTripAsync(IpcCommandDispatcher dispatcher, IpcRequest request)
    {
        using var serverToClient = new AnonymousPipeServerStream(PipeDirection.Out);
        using var clientToServer = new AnonymousPipeServerStream(PipeDirection.In);
        using var clientIn = new AnonymousPipeClientStream(PipeDirection.In, serverToClient.ClientSafePipeHandle);
        using var clientOut = new AnonymousPipeClientStream(PipeDirection.Out, clientToServer.ClientSafePipeHandle);

        Task serverTask = dispatcher.HandleStreamsAsync(clientToServer, serverToClient, CancellationToken.None);
        IpcResponse response = await AgentIpcClient.SendOverStreamsAsync(clientIn, clientOut, request);
        await serverTask;
        return response;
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
