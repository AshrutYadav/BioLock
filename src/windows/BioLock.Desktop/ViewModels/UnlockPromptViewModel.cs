using System.Text.Json;
using BioLock.Core.Enums;
using BioLock.Core.Interfaces;
using BioLock.Core.Models;
using BioLock.Desktop.Services;
using BioLock.Protocol.Messages;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace BioLock.Desktop.ViewModels;

public sealed partial class UnlockPromptViewModel(
    IAuthenticationService authenticationService,
    IAgentIpcClient ipcClient) : ObservableObject, IDisposable
{
    private CancellationTokenSource? _companionPollCts;

    public event EventHandler<bool>? Completed;

    public Guid? TargetApplicationId { get; set; }

    [ObservableProperty]
    private string _targetDisplayName = "BioLock";

    [ObservableProperty]
    private string _passwordInput = string.Empty;

    [ObservableProperty]
    private string _pinInput = string.Empty;

    [ObservableProperty]
    private bool _isPasswordEnabled;

    [ObservableProperty]
    private bool _isPinEnabled;

    [ObservableProperty]
    private bool _isWindowsHelloEnabled;

    [ObservableProperty]
    private bool _isAndroidBiometricEnabled;

    [ObservableProperty]
    private int _activePairedDeviceCount;

    [ObservableProperty]
    private bool _isWaitingForCompanion;

    [ObservableProperty]
    private string? _companionStatusMessage;

    [ObservableProperty]
    private bool _isBusy;

    [ObservableProperty]
    private string? _errorMessage;

    public bool CanUseAndroidCompanion => IsAndroidBiometricEnabled && ActivePairedDeviceCount > 0;

    partial void OnIsAndroidBiometricEnabledChanged(bool value) => OnPropertyChanged(nameof(CanUseAndroidCompanion));

    partial void OnActivePairedDeviceCountChanged(int value) => OnPropertyChanged(nameof(CanUseAndroidCompanion));

    public nint OwnerWindowHandle { get; set; }

    [RelayCommand]
    public async Task InitializeAsync(CancellationToken cancellationToken = default)
    {
        ErrorMessage = null;
        AuthenticationStatusSummary status = await authenticationService.GetStatusAsync(cancellationToken).ConfigureAwait(true);
        IsPasswordEnabled = status.IsPasswordEnabled;
        IsPinEnabled = status.IsPinEnabled;
        IsWindowsHelloEnabled = status.IsWindowsHelloEnabled;
        IsAndroidBiometricEnabled = status.IsAndroidBiometricEnabled;
        ActivePairedDeviceCount = status.ActivePairedDeviceCount;

        if (!IsPasswordEnabled && !IsPinEnabled && !IsWindowsHelloEnabled && !CanUseAndroidCompanion)
        {
            ErrorMessage = "No authentication method is currently configured or enabled.";
        }
    }

    [RelayCommand]
    public async Task SubmitPasswordAsync(CancellationToken cancellationToken = default)
    {
        ErrorMessage = null;
        IsBusy = true;
        try
        {
            if (TargetApplicationId is { } appId)
            {
                await UnlockViaAgentAsync(
                    new UnlockApplicationPayload(appId, AuthenticationMethodType.Password, PasswordInput),
                    cancellationToken).ConfigureAwait(true);
                return;
            }

            AuthenticationResult result = await authenticationService
                .VerifyPasswordAsync(PasswordInput, cancellationToken)
                .ConfigureAwait(true);

            if (result.Succeeded)
            {
                Completed?.Invoke(this, true);
                return;
            }

            ErrorMessage = result.Message ?? "Password verification failed.";
        }
        finally
        {
            PasswordInput = string.Empty;
            IsBusy = false;
        }
    }

    [RelayCommand]
    public async Task SubmitPinAsync(CancellationToken cancellationToken = default)
    {
        ErrorMessage = null;
        IsBusy = true;
        try
        {
            if (TargetApplicationId is { } appId)
            {
                await UnlockViaAgentAsync(
                    new UnlockApplicationPayload(appId, AuthenticationMethodType.Pin, PinInput),
                    cancellationToken).ConfigureAwait(true);
                return;
            }

            AuthenticationResult result = await authenticationService
                .VerifyPinAsync(PinInput, cancellationToken)
                .ConfigureAwait(true);

            if (result.Succeeded)
            {
                Completed?.Invoke(this, true);
                return;
            }

            ErrorMessage = result.Message ?? "PIN verification failed.";
        }
        finally
        {
            PinInput = string.Empty;
            IsBusy = false;
        }
    }

    [RelayCommand]
    public async Task VerifyWithWindowsHelloAsync(CancellationToken cancellationToken = default)
    {
        ErrorMessage = null;
        IsBusy = true;
        try
        {
            AuthenticationResult result = await authenticationService
                .VerifyWindowsHelloAsync(OwnerWindowHandle, $"Unlock {TargetDisplayName}", cancellationToken)
                .ConfigureAwait(true);

            if (!result.Succeeded)
            {
                if (result.FailureReason != AuthenticationFailureReason.Canceled)
                {
                    ErrorMessage = result.Message ?? "Windows Hello verification failed.";
                }
                return;
            }

            if (TargetApplicationId is { } appId)
            {
                await UnlockViaAgentAsync(
                    new UnlockApplicationPayload(appId, AuthenticationMethodType.WindowsHello, WindowsHelloVerifiedByDesktop: true),
                    cancellationToken).ConfigureAwait(true);
                return;
            }

            Completed?.Invoke(this, true);
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand]
    public async Task VerifyWithAndroidCompanionAsync(CancellationToken cancellationToken = default)
    {
        CancelCompanionWait();
        ErrorMessage = null;
        CompanionStatusMessage = null;
        IsBusy = true;
        IsWaitingForCompanion = true;

        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        _companionPollCts = linkedCts;

        try
        {
            var issuePayload = new IssueCompanionChallengePayload(TargetApplicationId, TargetDisplayName);
            IpcResponse issueResponse = await ipcClient.SendAsync(
                IpcRequest.Create(
                    IpcCommandType.IssueCompanionChallenge,
                    TargetApplicationId,
                    JsonSerializer.Serialize(issuePayload)),
                TimeSpan.FromSeconds(5),
                linkedCts.Token).ConfigureAwait(true);

            if (!issueResponse.Succeeded || string.IsNullOrWhiteSpace(issueResponse.PayloadJson))
            {
                ErrorMessage = issueResponse.Message ?? "BioLock Agent must be running to use Android Companion unlock.";
                return;
            }

            CompanionChallengeStatus? challenge = JsonSerializer.Deserialize<CompanionChallengeStatus>(issueResponse.PayloadJson);
            if (challenge is null)
            {
                ErrorMessage = "Failed to initiate Android Companion challenge.";
                return;
            }

            CompanionStatusMessage = "Approve the unlock prompt with your fingerprint in BioLock Companion on Android...";

            using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(500));
            while (await timer.WaitForNextTickAsync(linkedCts.Token).ConfigureAwait(true))
            {
                IpcResponse pollResponse = await ipcClient.SendAsync(
                    IpcRequest.Create(
                        IpcCommandType.GetCompanionChallengeStatus,
                        TargetApplicationId,
                        JsonSerializer.Serialize(new CompanionChallengeQueryPayload(challenge.ChallengeId))),
                    TimeSpan.FromSeconds(5),
                    linkedCts.Token).ConfigureAwait(true);

                if (!pollResponse.Succeeded || string.IsNullOrWhiteSpace(pollResponse.PayloadJson))
                {
                    continue;
                }

                CompanionChallengeStatus? status = JsonSerializer.Deserialize<CompanionChallengeStatus>(pollResponse.PayloadJson);
                if (status is null)
                {
                    continue;
                }

                if (status.State == CompanionChallengeState.Approved)
                {
                    Completed?.Invoke(this, true);
                    return;
                }

                if (status.State is CompanionChallengeState.Rejected or CompanionChallengeState.Expired or CompanionChallengeState.Canceled)
                {
                    ErrorMessage = status.Message ?? "Android Companion verification did not succeed.";
                    return;
                }
            }
        }
        catch (OperationCanceledException)
        {
            // User canceled or switched methods
        }
        finally
        {
            IsWaitingForCompanion = false;
            IsBusy = false;
            CancelCompanionWait();
        }
    }

    [RelayCommand]
    public void Cancel()
    {
        CancelCompanionWait();
        Completed?.Invoke(this, false);
    }

    private void CancelCompanionWait()
    {
        if (_companionPollCts is null)
        {
            return;
        }

        try
        {
            _companionPollCts.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // Already disposed
        }
        _companionPollCts = null;
    }

    private async Task UnlockViaAgentAsync(UnlockApplicationPayload payload, CancellationToken cancellationToken)
    {
        IpcResponse response = await ipcClient.SendAsync(
            IpcRequest.Create(IpcCommandType.UnlockApplication, payload.ApplicationId, JsonSerializer.Serialize(payload)),
            TimeSpan.FromSeconds(5),
            cancellationToken).ConfigureAwait(true);

        if (response.Succeeded)
        {
            Completed?.Invoke(this, true);
            return;
        }

        ErrorMessage = response.Message ?? "Failed to unlock protected application.";
    }

    public void Dispose() => CancelCompanionWait();
}
